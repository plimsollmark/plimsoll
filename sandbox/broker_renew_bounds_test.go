package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scriptMinter is a minter whose every call is decided by step, which gets the call's
// number, from 1. Its tokens live an hour unless step says otherwise, so no test waits
// for one to age: dueIn moves the held token's times instead.
type scriptMinter struct {
	step func(ctx context.Context, n int) (MintedToken, error)

	mu sync.Mutex
	n  int
}

func (m *scriptMinter) Mint(ctx context.Context, _ MintScope) (MintedToken, error) {
	m.mu.Lock()
	m.n++
	n := m.n
	m.mu.Unlock()
	return m.step(ctx, n)
}

func (m *scriptMinter) mints() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n
}

func hourToken(v string) MintedToken {
	return MintedToken{Value: v, ExpiresAt: time.Now().Add(time.Hour)}
}

// scriptTransport stands in for the API with no network between. It records the
// credential on every request, answers GET /v1/stream with an event stream whose body
// is body (read in the pieces the test names), and anything else with a small answer.
type scriptTransport struct {
	body io.ReadCloser

	mu   sync.Mutex
	seen []string
}

func (s *scriptTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.seen = append(s.seen, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	s.mu.Unlock()
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, ContentLength: -1}
	if r.URL.Path == "/v1/stream" {
		resp.Header.Set("Content-Type", "text/event-stream")
		resp.Body = s.body
		return resp, nil
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Body = io.NopCloser(strings.NewReader(`{"ok":true}`))
	return resp, nil
}

func (s *scriptTransport) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

// steppedBody is an answer's body read one piece a Read: each Read runs the next step
// and returns what it returns, and after the last step the body ends. A step may wait,
// so a test decides what happens between two pieces.
type steppedBody struct{ steps []func() string }

func (b *steppedBody) Read(p []byte) (int, error) {
	if len(b.steps) == 0 {
		return 0, io.EOF
	}
	piece := b.steps[0]()
	b.steps = b.steps[1:]
	if len(piece) > len(p) {
		panic("a piece longer than one read")
	}
	return copy(p, piece), nil
}

func (b *steppedBody) Close() error { return nil }

// scriptSession is a run's broker for one caller whose credential comes from m and whose
// requests go to tr.
func scriptSession(t *testing.T, m TokenMinter, tr http.RoundTripper, caps map[HostRoute]int) *brokerSession {
	t.Helper()
	grant := &HostAPIGrant{BaseURL: "https://api.example.test", Minter: m, RouteMaxCalls: caps,
		Allow: []HostRoute{{Method: "GET", Path: "/v1/things"}, {Method: "GET", Path: "/v1/stream"}}}
	core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:renew"), grant, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	core.transport = tr
	t.Cleanup(core.Close)
	return core
}

// dueIn makes the token the run holds one that was minted an hour ago and has left to
// live. The broker judges a token by those two times alone, so this is a token that has
// aged, with no waiting.
func dueIn(core *brokerSession, left time.Duration) {
	now := time.Now()
	core.cred.renewable("user:renew", time.Time{}, now.Add(-time.Hour), now.Add(left))
}

// setRenewBound shortens the time one renewal may take, for this run alone.
func setRenewBound(core *brokerSession, d time.Duration) {
	core.cred.mu.Lock()
	defer core.cred.mu.Unlock()
	core.cred.bound = d
}

// setClock replaces the clock this run reads a token's age and remaining life from.
func setClock(core *brokerSession, now func() time.Time) {
	core.cred.mu.Lock()
	defer core.cred.mu.Unlock()
	core.cred.now = now
}

// mintOutstanding reports whether a renewal's Mint call has not returned.
func mintOutstanding(core *brokerSession) bool {
	core.cred.mu.Lock()
	defer core.cred.mu.Unlock()
	return core.cred.minting != nil
}

var things = brokerCall{Method: "GET", RawTarget: "/v1/things"}

// streamAcrossARenewal streams an answer whose body is read as the pieces of before,
// then, only once the guest's side has been handed all the scan released of those,
// renews the run's token from first to second through another call, then lets the body
// go on with the pieces of after and end. It returns what the guest read. Each prepare
// is run on the run's broker before the stream begins.
func streamAcrossARenewal(t *testing.T, first, second string, before, after []string, prepare ...func(*brokerSession)) (string, *brokerSession) {
	t.Helper()
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		switch n {
		case 1:
			return hourToken(first), nil
		case 2:
			return hourToken(second), nil
		}
		return MintedToken{}, errors.New("a third mint")
	}}
	reached, renewed := make(chan struct{}), make(chan struct{})
	body := &steppedBody{}
	for _, p := range before {
		body.steps = append(body.steps, func() string { return p })
	}
	for i, p := range after {
		body.steps = append(body.steps, func() string {
			if i == 0 {
				// The broker asks for this piece only after it has scanned every piece
				// before it and written what it released: the stream has begun.
				close(reached)
				<-renewed
			}
			return p
		})
	}
	tr := &scriptTransport{body: body}
	core := scriptSession(t, m, tr, nil)
	for _, p := range prepare {
		p(core)
	}
	sink := &renewSink{}
	done := make(chan brokerResponse, 1)
	go func() {
		done <- core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/stream", Stream: sink})
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream never asked for the piece after the renewal")
	}
	dueIn(core, time.Second)
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("the renewing call got %d %q", r.Status, r.Body)
	}
	if sent := tr.sent(); m.mints() != 2 || sent[len(sent)-1] != second {
		t.Fatalf("%d mints, last request carried %q; want the renewed token sent", m.mints(), sent[len(sent)-1])
	}
	close(renewed)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream did not end")
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return sink.buf.String(), core
}

// checkWithheld fails unless the guest read exactly want of a streamed answer that held
// the token, the stream's row is marked, and the run's grant has ended.
func checkWithheld(t *testing.T, core *brokerSession, got, token, want string) {
	t.Helper()
	if strings.Contains(got, token) {
		t.Fatalf("the guest read the renewed token whole (%d bytes of answer)", len(got))
	}
	if got != want {
		t.Fatalf("the guest read %d bytes, %q...; want only %q", len(got), got[:min(len(got), 40)], want)
	}
	matched := false
	for _, row := range core.traceSnapshot().Calls {
		matched = matched || row.CredentialMatched
	}
	if !matched {
		t.Fatal("no row is marked CredentialMatched")
	}
	if next := core.Call(context.Background(), things); next.Status != http.StatusServiceUnavailable {
		t.Fatalf("the next call got %d, want 503: the grant has ended", next.Status)
	}
}

// TestBrokerStreamWithholdsATokenMintedWhileNothingIsLookedFor: nothing is looked for
// when the stream begins; the token minted while it streams is then reflected by the
// answer. The scan must be running from the stream's start whenever the run sends a
// credential, whatever the list holds then, or it never takes up the new token and the
// guest reads it whole.
//
// This was found with a first token under minScrubbedCredential bytes, which has no
// copy to look for. Such a token no longer gets a run (the first check below, and
// TestBrokerRefusesAShortCredentialBeforeTheRun), so the list is emptied by hand here:
// the scan is not to depend on that refusal.
func TestBrokerStreamWithholdsATokenMintedWhileNothingIsLookedFor(t *testing.T) {
	t.Parallel()
	const first, second = "first-token-0123456789", "renewed-token-5f3a9c1e7b2d4a60"
	short := &scriptMinter{step: func(context.Context, int) (MintedToken, error) { return hourToken("short"), nil }}
	if core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:renew"), credentialGrant(short, CredentialPlacement{}), time.Minute, nil); err == nil {
		core.Close()
		t.Fatal("a run whose first token is 5 bytes got a broker, and with it a stream nothing is looked for in")
	}
	nothingLookedFor := func(core *brokerSession) {
		var none [][]byte
		core.cred.copies.Store(&none)
	}
	for name, after := range map[string][]string{
		"one piece":     {"data: " + second + "\n\n"},
		"split":         {"data: " + second[:10], second[10:] + "\n\n"},
		"ends the body": {"data: " + second[:29], second[29:]},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, core := streamAcrossARenewal(t, first, second, []string{"data: start\n\n"}, after, nothingLookedFor)
			want := "data: start\n\n"
			if len(after) > 1 {
				want += "data: " // a piece that holds no whole copy: what came before the token goes
			}
			checkWithheld(t, core, got, second, want)
		})
	}
}

// TestBrokerStreamWithholdsATokenWhoseStartWentBeforeItWasMinted: code that can shape an answer and can predict how the next token starts
// (a JWT's header and most of its claims) has the API send that start before the token
// is minted, in one unbroken word longer than the 1024 bytes the scan used to hold back,
// and the rest after. The bytes released early could not be taken back, so the guest
// read the whole token in two parts. Now a word waits up to the longest copy any
// credential can have, from the stream's first byte, so no token can lie across what
// was released.
func TestBrokerStreamWithholdsATokenWhoseStartWentBeforeItWasMinted(t *testing.T) {
	t.Parallel()
	const first = "first-token-0123456789"
	start, rest := strings.Repeat("A", 1100), ".9f8a7b6c5d4e3f2a1b0c"
	second := start + rest
	for name, pieces := range map[string][2][]string{
		"the start, then the rest":   {{"data: " + start}, {rest + "\n\n"}},
		"the start in three reads":   {{"data: ", start[:600], start[600:]}, {rest + "\n\n"}},
		"the rest in two reads":      {{"data: " + start}, {rest[:5], rest[5:] + "\n\n"}},
		"the rest ends the body":     {{"data: " + start}, {rest}},
		"a longer word, then a rest": {{"data: " + strings.Repeat("z", 3000) + start}, {rest + " \n\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, core := streamAcrossARenewal(t, first, second, pieces[0], pieces[1])
			checkWithheld(t, core, got, second, "data: ")
		})
	}
}

// TestStreamScrubberWithholdsACopyThatBecameOneMidStream: the scan itself, with the
// token taken up at a forced point of the stream. Whatever comes before the token in the
// same word, however long the token is (up to the longest a run may have), and wherever
// in the stream it becomes a copy before its last byte arrives, the stream is cut and
// what was sent is a part of what came before the token.
func TestStreamScrubberWithholdsACopyThatBecameOneMidStream(t *testing.T) {
	t.Parallel()
	long := func(n int) string {
		var b strings.Builder
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, "%07d.", i) // digits and dots: no x, the bytes before it
		}
		return b.String()[:n]
	}
	basic := &HostAPIGrant{CredentialPlacement: CredentialPlacement{Kind: CredentialBasic, Username: strings.Repeat("u", maxBasicUsernameBytes)}}
	for _, c := range []struct {
		grant *HostAPIGrant
		n     int
	}{{&HostAPIGrant{}, minScrubbedCredential}, {&HostAPIGrant{}, 1025}, {&HostAPIGrant{}, 1100}, {&HostAPIGrant{}, maxCredentialBytes}, {basic, maxCredentialBytes}} {
		copies := credentialCopies(c.grant, long(c.n))
		token := string(copies[0]) // the longest form: the header's base64 value for basic
		for _, lead := range []int{0, 1, scrubHold - len(token), scrubHold - 1, scrubHold, scrubHold + 1, 2*scrubHold + 7} {
			if lead < 0 {
				continue
			}
			text := "data: " + strings.Repeat("x", lead) + token + "\n\n"
			at := strings.Index(text, token)
			for _, cut := range []int{0, 1, at - 1, at, at + 1, at + len(token)/2, at + len(token) - 1} {
				s := newStreamScrubber(nil)
				if s == nil {
					t.Fatal("no scan for a stream that began with nothing to look for")
				}
				out := string(s.next([]byte(text[:cut])))
				s.use(copies)
				out += string(s.next([]byte(text[cut:])))
				out += string(s.end())
				if !s.hit || len(out) > at || out != text[:len(out)] {
					t.Fatalf("a %d-byte copy after %d bytes of the same word, taken up at byte %d: found %v, %d bytes sent, want it found and at most the %d bytes before it sent",
						len(token), lead, cut, s.hit, len(out), at)
				}
			}
		}
	}
}

// TestScrubHoldCoversEveryCopy: the hold is the length of the longest copy a run's
// credential can have, in any placement, so the two limits it is made of cannot move
// apart from it: the longest credential CheckCredential takes, and the longest user
// name a basic placement takes.
func TestScrubHoldCoversEveryCopy(t *testing.T) {
	t.Parallel()
	token := strings.Repeat("k", maxCredentialBytes)
	user := strings.Repeat("u", maxBasicUsernameBytes)
	if err := CheckCredential(token); err != nil {
		t.Fatalf("the longest credential is refused: %v", err)
	}
	longest := 0
	for _, p := range []CredentialPlacement{{}, {Kind: CredentialHeader, Header: "x-api-key"}, {Kind: CredentialBasic, Username: user}} {
		grant := &HostAPIGrant{BaseURL: "https://api.example.test", Minter: StaticToken(token), CredentialPlacement: p}
		if err := grant.Validate(); err != nil {
			t.Fatalf("%s: %v", p.where(), err)
		}
		for _, c := range credentialCopies(grant, token) {
			longest = max(longest, len(c))
		}
	}
	if longest != scrubHold {
		t.Fatalf("the longest copy is %d bytes and the hold %d; they must be the same number", longest, scrubHold)
	}
	over := &HostAPIGrant{BaseURL: "https://api.example.test", Minter: StaticToken(token),
		CredentialPlacement: CredentialPlacement{Kind: CredentialBasic, Username: user + "u"}}
	if over.Validate() == nil {
		t.Fatal("a user name one byte past the limit is taken: its copy is longer than the hold")
	}
}

// TestCredentialLongerThanTheLimitIsRefused: a credential of more than
// maxCredentialBytes is refused wherever one is checked, in words that do not hold it:
// by CheckCredential (the grants loader's check of a static token), before a run (no
// code is dispatched), and at a renewal, which then counts as failed, so the token held
// goes on and the long one is never sent.
func TestCredentialLongerThanTheLimitIsRefused(t *testing.T) {
	t.Parallel()
	over := strings.Repeat("k", maxCredentialBytes+1)
	err := CheckCredential(over)
	if err == nil || strings.Contains(err.Error(), "kkkk") || !strings.Contains(err.Error(), fmt.Sprint(maxCredentialBytes)) {
		t.Fatalf("CheckCredential of %d bytes = %v, want a refusal that names the limit and not the value", len(over), err)
	}
	grant := &HostAPIGrant{BaseURL: "https://api.example.test", Minter: StaticToken(over), Allow: []HostRoute{{Method: "GET", Path: "/v1/things"}}}
	if _, err := brokerSessionForGrant(context.Background(), grant, time.Minute, nil); err == nil || strings.Contains(err.Error(), "kkkk") {
		t.Fatalf("a run whose first token is too long: err = %v, want it refused before any code runs, in words that do not hold it", err)
	}
	const first = "first-token-0123456789"
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		if n == 1 {
			return hourToken(first), nil
		}
		return hourToken(over), nil
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	dueIn(core, 20*time.Second)
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("the call got %d %q, want the held token used", r.Status, r.Body)
	}
	if sent := tr.sent(); m.mints() != 2 || len(sent) != 1 || sent[0] != first {
		t.Fatalf("%d mints, %d requests sent; want one renewal tried and the held token sent", m.mints(), len(sent))
	}
}

// TestBrokerRenewalFreesACallWhoseContextEnded: a call waiting for a renewal gives up
// when its own context ends, while the minter still has not answered. Until this, the
// call that started the mint held a lock across it, and the minter here, which never
// looks at its context, held that call and every later one.
func TestBrokerRenewalFreesACallWhoseContextEnded(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}, 4), make(chan struct{})
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		if n == 1 {
			return hourToken("first-token-0123456789"), nil
		}
		entered <- struct{}{}
		<-release // a minter that does not watch its context
		return MintedToken{}, errors.New("released")
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	t.Cleanup(func() { close(release) })
	dueIn(core, 20*time.Second)
	for i := range 2 { // the call that starts the mint, then one that finds it running
		ctx, cancel := context.WithCancel(context.Background())
		got := make(chan brokerResponse, 1)
		go func() { got <- core.Call(ctx, things) }()
		if i == 0 {
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("no renewal was started")
			}
		}
		cancel()
		select {
		case r := <-got:
			if r.Status != http.StatusServiceUnavailable || !r.FromBroker {
				t.Fatalf("call %d got %d %q, want the broker's 503", i, r.Status, r.Body)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("call %d still waits for the minter after its context ended", i)
		}
	}
	if len(tr.sent()) != 0 {
		t.Fatal("a call whose context had ended reached the API")
	}
}

// TestBrokerRenewalThatBlocksFailsAtItsBound: a minter that has not answered within the
// renewal's bound fails that renewal, and the calls waiting on it go on with the token
// held (here with 20 s left, more than the last-use margin). While that Mint call has
// not returned, no other is started, however many calls come; a call that finds the
// held token inside the last-use margin is refused, not held. When the slow Mint does
// return a token, it is taken.
func TestBrokerRenewalThatBlocksFailsAtItsBound(t *testing.T) {
	t.Parallel()
	const first, second = "first-token-0123456789", "second-token-0123456789"
	release := make(chan struct{})
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		if n == 1 {
			return hourToken(first), nil
		}
		<-release // a minter that does not watch its context
		return hourToken(second), nil
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	setRenewBound(core, 100*time.Millisecond)
	call := func(want int) {
		t.Helper()
		got := make(chan brokerResponse, 1)
		go func() { got <- core.Call(context.Background(), things) }()
		select {
		case r := <-got:
			if r.Status != want {
				t.Fatalf("a call got %d %q, want %d", r.Status, r.Body, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a call is held by the blocked minter")
		}
	}
	dueIn(core, 20*time.Second)
	for range 3 {
		call(http.StatusOK)
	}
	dueIn(core, 2*time.Second)
	call(http.StatusServiceUnavailable)
	if sent := tr.sent(); m.mints() != 2 || len(sent) != 3 || sent[2] != first {
		t.Fatalf("%d mints and %d requests; want one renewal in all, and three calls sent with the held token", m.mints(), len(sent))
	}
	free()
	deadline := time.Now().Add(10 * time.Second)
	for mintOutstanding(core) {
		if time.Now().After(deadline) {
			t.Fatal("the released mint never finished")
		}
		time.Sleep(time.Millisecond)
	}
	call(http.StatusOK)
	if sent := tr.sent(); m.mints() != 2 || sent[len(sent)-1] != second {
		t.Fatalf("%d mints, last request carried %q; want the slow mint's token taken and sent", m.mints(), sent[len(sent)-1])
	}
}

// TestBrokerRenewalSurvivesAMinterThatPanics: a renewal's Mint runs on a goroutine of
// the broker's own, where a panic would end the process. It is a failed renewal: the
// call goes on with the token held, and the next call tries again.
func TestBrokerRenewalSurvivesAMinterThatPanics(t *testing.T) {
	t.Parallel()
	const first, third = "first-token-0123456789", "third-token-0123456789"
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		switch n {
		case 1:
			return hourToken(first), nil
		case 2:
			panic("the minter's own fault")
		}
		return hourToken(third), nil
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	dueIn(core, 20*time.Second)
	for i, want := range []string{first, third} {
		if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
			t.Fatalf("call %d got %d %q", i, r.Status, r.Body)
		}
		if sent := tr.sent(); sent[len(sent)-1] != want {
			t.Fatalf("call %d carried %q, want %q", i, sent[len(sent)-1], want)
		}
	}
}

// TestBrokerRenewalEndsWithTheGrant: a renewal in flight when the run's grant ends is
// told so through its context, long before its own bound, so a minter that watches its
// context does not go on minting for a run that is over.
func TestBrokerRenewalEndsWithTheGrant(t *testing.T) {
	t.Parallel()
	entered, returned := make(chan struct{}), make(chan struct{})
	m := &scriptMinter{step: func(ctx context.Context, n int) (MintedToken, error) {
		if n == 1 {
			return hourToken("first-token-0123456789"), nil
		}
		close(entered)
		<-ctx.Done()
		close(returned)
		return MintedToken{}, ctx.Err()
	}}
	core := scriptSession(t, m, &scriptTransport{}, nil)
	dueIn(core, 20*time.Second)
	go core.Call(context.Background(), things)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no renewal was started")
	}
	core.End()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("the renewal's context did not end with the grant")
	}
}

// TestBrokerDoesNotSendATokenThatArrivedAboutToExpire: a token's life is counted from
// when the broker asked for it. One that took nearly all of its life to arrive is not a
// fresh token with a short life: it is about to expire. At a renewal it is not sent,
// and as a run's first token it is renewed before the first call.
func TestBrokerDoesNotSendATokenThatArrivedAboutToExpire(t *testing.T) {
	t.Parallel()
	// slow mints a token of the given life and hands it over 2.2 s later.
	slow := func(life time.Duration) (MintedToken, error) {
		exp := time.Now().Add(life)
		// fixed-wait: a mint that takes most of the token's life is the thing under test
		time.Sleep(2200 * time.Millisecond)
		return MintedToken{Value: "late-token-0123456789", ExpiresAt: exp}, nil
	}
	t.Run("at a renewal", func(t *testing.T) {
		t.Parallel()
		m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
			if n == 1 {
				return hourToken("first-token-0123456789"), nil
			}
			return slow(2400 * time.Millisecond) // at most a twelfth of its life is left
		}}
		tr := &scriptTransport{}
		core := scriptSession(t, m, tr, nil)
		dueIn(core, time.Second) // gone by the time the mint returns
		if r := core.Call(context.Background(), things); r.Status != http.StatusServiceUnavailable || !r.FromBroker {
			t.Fatalf("the call got %d %q, want the broker's refusal", r.Status, r.Body)
		}
		if n := len(tr.sent()); n != 0 {
			t.Fatalf("the API got %d requests: a token with a twelfth of its life left was sent", n)
		}
	})
	t.Run("before the run", func(t *testing.T) {
		t.Parallel()
		m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
			if n == 1 {
				// 0.8 s of 3 s left: not expired, however slow this machine is today, and
				// due by its real life, though not by the 0.8 s it has been in hand
				return slow(3 * time.Second)
			}
			return hourToken("second-token-0123456789"), nil
		}}
		tr := &scriptTransport{}
		core := scriptSession(t, m, tr, nil)
		if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
			t.Fatalf("the call got %d %q", r.Status, r.Body)
		}
		if sent := tr.sent(); len(sent) != 1 || sent[0] != "second-token-0123456789" {
			t.Fatalf("the API got %q, want one request with a renewed token", sent)
		}
	})
}

// TestBrokerRenewalRefusalLeavesTheRouteAllowance: a call refused because the token
// could not be renewed never reached the API, so it does not use up the route's cap.
// The route allows two calls; between them one is refused for the credential, and the
// second still goes through.
func TestBrokerRenewalRefusalLeavesTheRouteAllowance(t *testing.T) {
	t.Parallel()
	var down atomic.Bool
	m := &scriptMinter{step: func(ctx context.Context, n int) (MintedToken, error) {
		if down.Load() {
			return MintedToken{}, errors.New("the minter is down")
		}
		if subjectFromContext(ctx) != "user:renew" {
			return MintedToken{}, errors.New("the mint's context does not carry the caller")
		}
		return hourToken(fmt.Sprintf("token-%02d-0123456789", n)), nil
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, map[HostRoute]int{{Method: "GET", Path: "/v1/things"}: 2})
	want := func(status int, what string) {
		t.Helper()
		if r := core.Call(context.Background(), things); r.Status != status {
			t.Fatalf("%s: got %d %q, want %d", what, r.Status, r.Body, status)
		}
	}
	want(http.StatusOK, "the first call")
	dueIn(core, -time.Second) // the token has expired
	down.Store(true)
	want(http.StatusServiceUnavailable, "a call while the token cannot be renewed")
	down.Store(false)
	want(http.StatusOK, "the second call to reach the API")
	want(http.StatusTooManyRequests, "a third call to reach the API")
	if n := len(tr.sent()); n != 2 {
		t.Fatalf("the API got %d requests, want 2", n)
	}
}

// TestBrokerNeverSendsATokenAboutToExpire: when a renewal fails, the token held is sent
// only while it has more than the last-use margin (5 s for a token that lives a minute
// or more) left by the broker's clock. With less, the call is refused: by the time the
// request reached an API whose clock runs a little ahead, the token would be dead.
func TestBrokerNeverSendsATokenAboutToExpire(t *testing.T) {
	t.Parallel()
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		if n == 1 {
			return hourToken("first-token-0123456789"), nil
		}
		return MintedToken{}, errors.New("the minter is down")
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	dueIn(core, 20*time.Second)
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("with 20 s left the call got %d %q, want the held token used", r.Status, r.Body)
	}
	dueIn(core, 4*time.Second)
	r := core.Call(context.Background(), things)
	if r.Status != http.StatusServiceUnavailable || !r.FromBroker || !strings.Contains(string(r.Body), errCredentialRenewal) {
		t.Fatalf("with 4 s left the call got %d %q, want the broker's refusal", r.Status, r.Body)
	}
	if n := len(tr.sent()); n != 1 {
		t.Fatalf("the API got %d requests, want 1: a token with 4 s left was sent", n)
	}
}
