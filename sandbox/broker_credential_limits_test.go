package sandbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// credentialGrant is a grant for the routes scriptTransport answers, with m as its
// minter and placement as its credential placement.
func credentialGrant(m TokenMinter, placement CredentialPlacement) *HostAPIGrant {
	return &HostAPIGrant{BaseURL: "https://api.example.test", Minter: m, CredentialPlacement: placement,
		Allow: []HostRoute{{Method: "GET", Path: "/v1/things"}, {Method: "GET", Path: "/v1/stream"}}}
}

// TestCheckCredentialRefusesACredentialTooShortToLookFor: a credential under
// minScrubbedCredential bytes is one the scan of an answer never looks for, so a route
// that echoes its request would hand it to the guest whole. CheckCredential refuses it,
// at every length under the bound, in words that give the bound and not the value; the
// bound itself passes.
func TestCheckCredentialRefusesACredentialTooShortToLookFor(t *testing.T) {
	t.Parallel()
	const secret = "Zq7#kP2x" // 8 bytes; its prefixes are the short credentials
	for n := 1; n < minScrubbedCredential; n++ {
		err := CheckCredential(secret[:n])
		if err == nil {
			t.Fatalf("CheckCredential of %d bytes = nil, want a refusal: the scan of an answer looks for nothing under %d bytes", n, minScrubbedCredential)
		}
		if strings.Contains(err.Error(), secret[:n]) && n > 1 {
			t.Fatalf("the refusal of a %d-byte credential holds it: %q", n, err)
		}
		if !strings.Contains(err.Error(), fmt.Sprint(minScrubbedCredential)) {
			t.Fatalf("the refusal of a %d-byte credential does not give the least length: %q", n, err)
		}
	}
	if err := CheckCredential(secret); err != nil {
		t.Fatalf("CheckCredential of %d bytes = %v, want it accepted", len(secret), err)
	}
}

// TestBrokerRefusesAShortCredentialBeforeTheRun: a run whose first credential is under
// the bound gets no broker, so none of its code is dispatched, whichever placement
// would send it and whether the grant's own static minter or another minter issued it.
// The refusal says where the credential would have gone and never holds it.
func TestBrokerRefusesAShortCredentialBeforeTheRun(t *testing.T) {
	t.Parallel()
	const short = "Zq7#kP2" // 7 bytes
	for name, placement := range map[string]CredentialPlacement{
		"bearer": {},
		"header": {Kind: CredentialHeader, Header: "X-Api-Key"},
		"basic":  {Kind: CredentialBasic, Username: "svc"},
	} {
		for kind, m := range map[string]TokenMinter{
			"static": StaticToken(short),
			"minted": &scriptMinter{step: func(context.Context, int) (MintedToken, error) { return hourToken(short), nil }},
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:short"), credentialGrant(m, placement), time.Minute, nil)
				if err == nil {
					core.Close()
					t.Fatalf("a run whose credential is %d bytes got a broker; want it refused before any code runs", len(short))
				}
				var refusal *NotDispatchedError
				if !errors.As(err, &refusal) || refusal.Reason != RefusalPermission {
					t.Fatalf("err = %v, want a not-dispatched refusal with reason permission", err)
				}
				if strings.Contains(err.Error(), short) {
					t.Fatalf("the refusal holds the credential: %q", err)
				}
				if !strings.Contains(err.Error(), placement.where()) {
					t.Fatalf("the refusal does not say where the credential goes (%s): %q", placement.where(), err)
				}
			})
		}
	}
	if _, err := newBrokerSession(credentialGrant(nil, CredentialPlacement{}), short, nil); err == nil || strings.Contains(err.Error(), short) {
		t.Fatalf("newBrokerSession with a %d-byte credential: err = %v, want a refusal that does not hold it", len(short), err)
	}
}

// TestBrokerRefusesAShortCredentialAtARenewal: a renewal that brings a credential under
// the bound has failed. The short one is never sent and never held: the calls go on
// with the token they have, and the next renewal, which brings a good one, is taken.
func TestBrokerRefusesAShortCredentialAtARenewal(t *testing.T) {
	t.Parallel()
	const first, short, third = "first-token-0123456789", "Zq7#kP2", "third-token-0123456789"
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		switch n {
		case 1:
			return hourToken(first), nil
		case 2:
			return hourToken(short), nil
		}
		return hourToken(third), nil
	}}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	dueIn(core, 20*time.Second)
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("the call got %d %q, want the held token used", r.Status, r.Body)
	}
	if sent := tr.sent(); m.mints() != 2 || len(sent) != 1 || sent[0] != first {
		t.Fatalf("%d mints, requests carried %q; want one renewal tried and the held token sent", m.mints(), sent)
	}
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("the next call got %d %q", r.Status, r.Body)
	}
	if sent := tr.sent(); m.mints() != 3 || len(sent) != 2 || sent[1] != third {
		t.Fatalf("%d mints, requests carried %q; want the next renewal's token taken and sent", m.mints(), sent)
	}
	for _, c := range core.cred.scrubCopies() {
		if string(c) == short {
			t.Fatal("the short credential joined the values the run looks for: it was taken")
		}
	}
}

// renewTimes makes the run's token due and has one call renew it, n times over, with
// no waiting between: a run that has lived through n token lives.
func renewTimes(t *testing.T, core *brokerSession, n int) {
	t.Helper()
	for i := range n {
		dueIn(core, time.Second)
		if _, err := core.cred.current(context.Background()); err != nil {
			t.Fatalf("renewal %d of %d failed: %v", i+1, n, err)
		}
	}
}

// TestBrokerEndsTheGrantAtTheRenewalBound: every credential a run has had stays in the
// list the scan of an answer looks for, so that list, and the work of each scan, grows
// with each renewal. A run may renew maxCredentialRenewals times. The call that would
// need one more gets a refusal that says so, no Mint call is made for it, the run's
// grant has ended for every later call with the same words, and no earlier credential
// has been dropped from the list to make room.
func TestBrokerEndsTheGrantAtTheRenewalBound(t *testing.T) {
	t.Parallel()
	value := func(n int) string { return fmt.Sprintf("token-%04d-0123456789abcdef", n) }
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) { return hourToken(value(n)), nil }}
	tr := &scriptTransport{}
	core := scriptSession(t, m, tr, nil)
	renewTimes(t, core, maxCredentialRenewals)
	if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
		t.Fatalf("a call after %d renewals got %d %q; want it sent: the bound is not yet passed", maxCredentialRenewals, r.Status, r.Body)
	}
	if sent := tr.sent(); len(sent) != 1 || sent[0] != value(maxCredentialRenewals+1) {
		t.Fatalf("the call carried %q, want the token of renewal %d", sent, maxCredentialRenewals)
	}
	copies := core.cred.scrubCopies()
	if len(copies) != maxCredentialRenewals+1 {
		t.Fatalf("the run looks for %d values, want all %d it has had", len(copies), maxCredentialRenewals+1)
	}
	for n := 1; n <= maxCredentialRenewals+1; n++ {
		if !containsCopy(copies, []byte(value(n))) {
			t.Fatalf("token %d of the run is no longer looked for", n)
		}
	}

	dueIn(core, time.Second)
	// Eight calls at once find the token due past the bound, then one more comes after
	// the grant has ended: the same answer for each.
	answers := make(chan brokerResponse, 9)
	for range 8 {
		go func() { answers <- core.Call(context.Background(), things) }()
	}
	for i := range 9 {
		if i == 8 {
			answers <- core.Call(context.Background(), things)
		}
		r := <-answers
		if r.Status != http.StatusServiceUnavailable || !r.FromBroker {
			t.Fatalf("call %d past the bound got %d %q, want the broker's 503", i+1, r.Status, r.Body)
		}
		if body := string(r.Body); !strings.Contains(body, "renewed") || !strings.Contains(body, fmt.Sprint(maxCredentialRenewals)) || !strings.Contains(body, "ended") {
			t.Fatalf("call %d past the bound was refused with %q; want words that give the bound and say the grant has ended", i+1, body)
		}
	}
	if m.mints() != maxCredentialRenewals+1 {
		t.Fatalf("%d Mint calls, want %d: none for the renewal past the bound", m.mints(), maxCredentialRenewals+1)
	}
	if len(tr.sent()) != 1 {
		t.Fatalf("%d requests reached the API, want 1: none after the bound", len(tr.sent()))
	}
	if core.enter() {
		core.inflight.Done()
		t.Fatal("the run's grant has not ended")
	}
	if got := len(core.cred.scrubCopies()); got != maxCredentialRenewals+1 {
		t.Fatalf("the run looks for %d values after the bound, want %d", got, maxCredentialRenewals+1)
	}
}

// openStream is the body of a streamed answer that sends one event and then stays open,
// as an API's event stream does, until the request it answers is cut. reached is closed
// when the broker asks for what follows the first event: the stream has begun.
type openStream struct {
	ctx     context.Context
	sent    bool
	reached chan struct{}
}

func (b *openStream) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, "data: start\n\n"), nil
	}
	close(b.reached)
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *openStream) Close() error { return nil }

// TestBrokerHealthCheckAtTheRenewalBoundEndsTheGrant: the health check sends the run's
// credential too, so it is one more place that finds the token due past the renewal
// bound. A run at the bound whose breaker is open and whose next call is the one that
// checks the API's health is told what a call past the bound is always told, in the
// same words; its grant ends at once, an answer still streaming with it; and no health
// request is sent. Before this, the check read the bound as an API that is down: the
// call was told "shedding load: upstream reported degraded", the breaker was held open
// a second longer, and the grant and the stream went on, each later check doing the
// same.
func TestBrokerHealthCheckAtTheRenewalBoundEndsTheGrant(t *testing.T) {
	t.Parallel()
	value := func(n int) string { return fmt.Sprintf("token-%04d-0123456789abcdef", n) }
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) { return hourToken(value(n)), nil }}
	var healthChecks atomic.Int32
	reached := make(chan struct{})
	tr := brokerRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/health":
			healthChecks.Add(1)
			return jsonResp(http.StatusOK, "", `{"ok":true}`), nil
		case "/v1/stream":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}},
				Request: r, ContentLength: -1, Body: &openStream{ctx: r.Context(), reached: reached}}, nil
		}
		return jsonResp(http.StatusServiceUnavailable, "30", `{"error":"overloaded"}`), nil
	})
	grant := credentialGrant(m, CredentialPlacement{})
	grant.HealthCheck = &HostRoute{Method: "GET", Path: "/health"}
	core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:renew"), grant, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	core.transport = tr
	t.Cleanup(core.Close)
	renewTimes(t, core, maxCredentialRenewals)

	streamed := make(chan brokerResponse, 1)
	go func() {
		streamed <- core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/stream", Stream: &renewSink{}})
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream never began")
	}
	// The API answers 503 and the breaker opens for 30 seconds: the next call is the one
	// that checks the API's health before it is shed.
	if r := core.Call(context.Background(), things); r.Status != http.StatusServiceUnavailable || r.FromBroker {
		t.Fatalf("the call that trips the breaker got %d %q (from the broker: %v), want the API's 503", r.Status, r.Body, r.FromBroker)
	}
	dueIn(core, time.Second)

	r := core.Call(context.Background(), things)
	if r.Status != http.StatusServiceUnavailable || !r.FromBroker || strings.TrimSpace(string(r.Body)) != errCredentialRenewals {
		t.Fatalf("the call whose health check found the token due past the bound got %d %q, want the broker's 503 %q", r.Status, r.Body, errCredentialRenewals)
	}
	if core.enter() {
		core.inflight.Done()
		t.Fatal("the run's grant has not ended")
	}
	select {
	case <-streamed:
	case <-time.After(10 * time.Second):
		t.Fatal("the answer that was streaming went on after the grant ended")
	}
	if next := core.Call(context.Background(), things); next.Status != http.StatusServiceUnavailable || strings.TrimSpace(string(next.Body)) != errCredentialRenewals {
		t.Fatalf("the next call got %d %q, want the same words", next.Status, next.Body)
	}
	if n := healthChecks.Load(); n != 0 {
		t.Fatalf("%d health requests were sent, want none: the run had no credential it could send", n)
	}
	if m.mints() != maxCredentialRenewals+1 {
		t.Fatalf("%d Mint calls, want %d: none past the bound", m.mints(), maxCredentialRenewals+1)
	}
	if trace := core.traceSnapshot(); trace.Shed != 0 {
		t.Fatalf("%d calls counted as shed, want none: the API's health was never the reason", trace.Shed)
	}
}

// TestRunCredentialTakesNoTokenInItsLastMoments: take is the one place a renewal's
// token becomes the run's, also when the Mint call that brought it returned long after
// the calls that waited for it had gone on. It takes a token only when the token can
// still be sent: one with no more than its last-use margin left, and one that fails
// CheckCredential, are refused, and the token held stays.
func TestRunCredentialTakesNoTokenInItsLastMoments(t *testing.T) {
	t.Parallel()
	const first = "first-token-0123456789"
	for name, c := range map[string]struct {
		value string
		asked time.Duration // how long ago the token was asked for
		left  time.Duration // how long until it expires
		taken bool
	}{
		"an hour's token with 4 s left":       {"late-token-0123456789", time.Hour, 4 * time.Second, false},
		"an hour's token with 6 s left":       {"late-token-0123456789", time.Hour, 6 * time.Second, true},
		"a 12 s token with half a second":     {"late-token-0123456789", 11500 * time.Millisecond, 500 * time.Millisecond, false},
		"a 12 s token with 2 s left":          {"late-token-0123456789", 10 * time.Second, 2 * time.Second, true},
		"a token under the least length":      {"Zq7#kP2", time.Second, time.Hour, false},
		"a token with a space in it":          {"late token 0123456789", time.Second, time.Hour, false},
		"a token over the longest length":     {strings.Repeat("k", maxCredentialBytes+1), time.Second, time.Hour, false},
		"a good token asked for a second ago": {"late-token-0123456789", time.Second, time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := &scriptMinter{step: func(context.Context, int) (MintedToken, error) { return hourToken(first), nil }}
			core := scriptSession(t, m, &scriptTransport{}, nil)
			now := time.Now()
			core.cred.mu.Lock()
			taken := core.cred.take(MintedToken{Value: c.value, ExpiresAt: now.Add(c.left)}, now.Add(-c.asked)) == ""
			held := core.cred.token
			core.cred.mu.Unlock()
			if taken != c.taken {
				t.Fatalf("take = %v, want %v", taken, c.taken)
			}
			if want := map[bool]string{true: c.value, false: first}[c.taken]; held != want {
				t.Fatalf("the run holds a token of %d bytes, want the one of %d bytes", len(held), len(want))
			}
			if containsCopy(core.cred.scrubCopies(), []byte(c.value)) != c.taken {
				t.Fatalf("the token is looked for in answers: %v, want %v", !c.taken, c.taken)
			}
		})
	}
}

// TestBrokerRefusesALateTokenAboutToExpire: a Mint call that overran the renewal's
// bound returns, long after the calls that waited for it went on with the token held,
// a token in the last twelfth of the life it was asked for. Taking it would put a token
// that cannot be sent in place of one that can: the held token still has 11 seconds.
// It is refused, and the run keeps the held token. The same Mint call returning a
// token with life to spare is taken, so what refuses the first is the margin and
// nothing else on the late path.
//
// The run's clock is the test's (setClock), and the token's lateness is a step of that
// clock, not a wait: the Mint call returns wait after it was asked, by the run's clock,
// with a token that has left to live by it. By the machine's clock the token is then
// wait+left, 15 seconds or more, from its expiry, so the check that a minted token has
// not expired (HostAPIGrant.credential, which reads the machine's clock) cannot be the
// one that refuses it, however slow the machine: until 2026-12-02 the token had 100 ms
// by one clock for both, and a machine that stalled that long made this test pass with
// take's check removed.
func TestBrokerRefusesALateTokenAboutToExpire(t *testing.T) {
	t.Parallel()
	const first, late = "first-token-0123456789", "late-token-0123456789"
	const wait = 14 * time.Second
	for _, c := range []struct {
		name  string
		left  time.Duration // of a life of wait+left, whose last-use margin is a twelfth
		taken bool
	}{
		{"in its last moments", time.Second, false},    // the margin is 1.25 s
		{"with life to spare", 10 * time.Second, true}, // the margin is 2 s
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
				if n == 1 {
					return hourToken(first), nil
				}
				<-release // a minter that does not watch its context
				return MintedToken{Value: late, ExpiresAt: time.Now().Add(wait + c.left)}, nil
			}}
			tr := &scriptTransport{}
			core := scriptSession(t, m, tr, nil)
			var once sync.Once
			free := func() { once.Do(func() { close(release) }) }
			t.Cleanup(free)
			var ahead atomic.Int64 // how far the run's clock is ahead of the machine's
			setClock(core, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
			setRenewBound(core, 50*time.Millisecond)
			dueIn(core, 25*time.Second)
			if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
				t.Fatalf("the call that started the renewal got %d %q, want the held token used", r.Status, r.Body)
			}
			ahead.Store(int64(wait))
			free()
			deadline := time.Now().Add(10 * time.Second)
			for mintOutstanding(core) {
				if time.Now().After(deadline) {
					t.Fatal("the released mint never finished")
				}
				time.Sleep(time.Millisecond)
			}
			core.cred.mu.Lock()
			held, renewals := core.cred.token, core.cred.renewals
			core.cred.mu.Unlock()
			looked := containsCopy(core.cred.scrubCopies(), []byte(late))
			if c.taken {
				if held != late || renewals != 1 || !looked {
					t.Fatalf("the run holds the late token: %v, after %d renewals, and looks for it in answers: %v; want it taken", held == late, renewals, looked)
				}
				return
			}
			if held != first || renewals != 0 {
				t.Fatalf("the run holds the late token: %v, after %d renewals; want the token it had kept and no renewal counted", held == late, renewals)
			}
			if looked {
				t.Fatal("the late token is looked for in answers: it was taken")
			}
			for _, s := range tr.sent() {
				if s == late {
					t.Fatal("the late token was sent")
				}
			}
		})
	}
}

// stuckMinter is a minter for many runs whose renewals never return: each renewal's
// Mint call ignores its context and waits for release. It counts, per caller, the Mint
// calls made and the most that were outstanding at once.
type stuckMinter struct {
	release chan struct{}

	mu          sync.Mutex
	renewals    map[string]int // Mint calls after the first, per caller
	outstanding map[string]int // of those, the ones that have not returned
	most        int            // the most outstanding at once for any one caller
}

func (m *stuckMinter) Mint(_ context.Context, s MintScope) (MintedToken, error) {
	m.mu.Lock()
	if _, seen := m.renewals[s.Subject]; !seen {
		m.renewals[s.Subject] = 0
		m.mu.Unlock()
		return hourToken("first-token-of-" + s.Subject), nil
	}
	m.renewals[s.Subject]++
	m.outstanding[s.Subject]++
	m.most = max(m.most, m.outstanding[s.Subject])
	m.mu.Unlock()
	stuckMint(m.release)
	m.mu.Lock()
	m.outstanding[s.Subject]--
	m.mu.Unlock()
	return MintedToken{}, errors.New("released")
}

// stuckMint is where a stuck Mint call waits; the test finds its goroutines by this
// function's name.
//
//go:noinline
func stuckMint(release <-chan struct{}) { <-release }

// goroutinesIn counts the goroutines that have fn somewhere on their stack.
func goroutinesIn(fn string) int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, fn) {
			count++
		}
	}
	return count
}

// TestMinterThatNeverReturnsCostsOneGoroutineARun: the worst minter there is, across
// many runs at once. Each run's renewal makes one Mint call that never returns and does
// not watch its context. What that costs is one goroutine and one outstanding Mint call
// for each run, however many calls the run makes, and no more: no call of any run waits
// past the renewal's bound (each goes on with the token its run holds), no second Mint
// call is started beside the stuck one, and nothing of the broker's but those Mint
// calls is left running. This test is not parallel: it counts goroutines.
func TestMinterThatNeverReturnsCostsOneGoroutineARun(t *testing.T) {
	const runs, callsEach = 40, 6
	const bound = 100 * time.Millisecond
	// A call waits for the renewal at most the bound, once; the rest is the machine's.
	// 3 seconds is what the tests beside this one allow a call that must not be held.
	const longest = bound + 3*time.Second
	m := &stuckMinter{release: make(chan struct{}), renewals: map[string]int{}, outstanding: map[string]int{}}
	var once sync.Once
	free := func() { once.Do(func() { close(m.release) }) }
	t.Cleanup(free)
	before, credBefore := goroutinesIn("sandbox.stuckMint"), goroutinesIn("sandbox.(*runCredential)")

	tr := &scriptTransport{}
	cores := make([]*brokerSession, runs)
	for i := range cores {
		core, err := brokerSessionForGrant(WithSubject(context.Background(), fmt.Sprintf("user:stuck-%02d", i)),
			credentialGrant(m, CredentialPlacement{}), time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		core.transport = tr
		t.Cleanup(core.Close)
		setRenewBound(core, bound)
		now := time.Now() // each run's token has aged to 20 s of life left: due, and still good to send
		core.cred.renewable(fmt.Sprintf("user:stuck-%02d", i), time.Time{}, now.Add(-time.Hour), now.Add(20*time.Second))
		cores[i] = core
	}
	var slowest atomic.Int64
	var refused atomic.Int64
	var wg sync.WaitGroup
	for _, core := range cores {
		for range callsEach {
			wg.Add(1)
			go func() {
				defer wg.Done()
				started := time.Now()
				r := core.Call(context.Background(), things)
				took := int64(time.Since(started))
				for {
					was := slowest.Load()
					if took <= was || slowest.CompareAndSwap(was, took) {
						break
					}
				}
				if r.Status != http.StatusOK {
					refused.Add(1)
				}
			}()
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("calls are still held 30 s after they were made, with %d Mint calls stuck", goroutinesIn("sandbox.stuckMint")-before)
	}
	if got := time.Duration(slowest.Load()); got > longest {
		t.Fatalf("the slowest call took %v, want every call back within %v of a renewal bound of %v", got, longest, bound)
	}
	if n := refused.Load(); n != 0 {
		t.Fatalf("%d of %d calls were refused; want each sent with the token its run holds", n, runs*callsEach)
	}
	if sent := len(tr.sent()); sent != runs*callsEach {
		t.Fatalf("%d requests reached the API, want %d", sent, runs*callsEach)
	}
	m.mu.Lock()
	most, stuck := m.most, 0
	for subject, n := range m.renewals {
		if n != 1 {
			t.Errorf("%s: %d renewal Mint calls, want 1 however many calls the run made", subject, n)
		}
		stuck += m.outstanding[subject]
	}
	m.mu.Unlock()
	if most != 1 || stuck != runs {
		t.Fatalf("%d Mint calls outstanding over %d runs, at most %d at once for one run; want one for each run", stuck, runs, most)
	}
	if got := goroutinesIn("sandbox.stuckMint") - before; got != runs {
		t.Fatalf("%d goroutines wait in a Mint call, want %d: one for each run", got, runs)
	}
	// Every goroutine of a run's credential is one of those Mint calls: none waits for
	// a renewal, and none is left from the calls that did.
	deadline := time.Now().Add(5 * time.Second)
	for goroutinesIn("sandbox.(*runCredential)")-credBefore != runs {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines are in the run credential's code, want %d: the stuck Mint calls and nothing else",
				goroutinesIn("sandbox.(*runCredential)")-credBefore, runs)
		}
		time.Sleep(10 * time.Millisecond)
	}

	free()
	deadline = time.Now().Add(10 * time.Second)
	for goroutinesIn("sandbox.stuckMint") != before {
		if time.Now().After(deadline) {
			t.Fatal("the released Mint calls did not all return")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFirstMintFailureSaysNothingTheMinterSaid: a minter's error is the operator's, and
// a minter of an embedder's own can put anything in it, the answer of its token service
// and a secret it sent there included. When the run's first Mint call fails, the error
// the run gets says where the credential would have gone and that it could not be
// minted, in the broker's words: nothing the minter said is in its text or in any error
// it wraps, as seen by the broker's own caller and by a Go program that runs a snippet,
// and the sandbox logs nothing of it. A renewal's failure was already told this way.
// This test is not parallel: it reads the default logger.
func TestFirstMintFailureSaysNothingTheMinterSaid(t *testing.T) {
	const secret = "SECRET-client-key-0123456789"
	var logged lockedBuffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	m := &scriptMinter{step: func(context.Context, int) (MintedToken, error) {
		return MintedToken{}, fmt.Errorf("the token service says: 401 for client secret %s", secret)
	}}
	ctx := WithSubject(context.Background(), "user:renew")
	for _, placement := range []CredentialPlacement{{}, {Kind: CredentialHeader, Header: "X-Api-Key"}} {
		core, direct := brokerSessionForGrant(ctx, credentialGrant(m, placement), time.Minute, nil)
		if core != nil {
			core.Close()
		}
		_, ran := DefaultWasm().RunJavaScript(ctx, Request{Code: "1", Grant: credentialGrant(m, placement)})
		for name, err := range map[string]error{"the broker's caller": direct, "a Go program running a snippet": ran} {
			if reason, marked := NotDispatchedReason(err); !marked || reason != RefusalPermission {
				t.Fatalf("%s, %s: got %v (marked %v, reason %v); want a refusal before dispatch, reason permission", placement.where(), name, err, marked, reason)
			}
			for _, want := range []string{placement.where(), "could not be minted"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("%s, %s: the error does not hold %q: %v", placement.where(), name, want, err)
				}
			}
			for e := err; e != nil; e = errors.Unwrap(e) {
				for _, never := range []string{secret, "token service", "401"} {
					if strings.Contains(e.Error(), never) || strings.Contains(fmt.Sprintf("%+v", e), never) {
						t.Fatalf("%s, %s: the error holds %q, which the minter said: %v", placement.where(), name, never, e)
					}
				}
			}
		}
	}
	if m.mints() != 4 {
		t.Fatalf("%d Mint calls, want 4: one for each run", m.mints())
	}
	if text := logged.String(); strings.Contains(text, secret) || strings.Contains(text, "token service") {
		t.Fatalf("the log holds what the minter said:\n%s", text)
	}
}

// TestRenewalRefusalIsLoggedOnceWithoutTheToken: a renewal whose token the broker
// refuses is otherwise silent (the calls go on with the token held), so the daemon's
// log gets a line saying where the credential goes and which rule it broke. One line a
// run, however many renewals fail, and it holds neither the refused token nor anything
// the minter said. This test is not parallel: it reads the default logger.
func TestRenewalRefusalIsLoggedOnceWithoutTheToken(t *testing.T) {
	const short, said = "Zq7#kP2", "the token service says: LEAKED-WORDS"
	var logged lockedBuffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	m := &scriptMinter{step: func(_ context.Context, n int) (MintedToken, error) {
		switch n {
		case 1:
			return hourToken("first-token-0123456789"), nil
		case 3:
			return MintedToken{}, errors.New(said)
		}
		return hourToken(short), nil
	}}
	grant := credentialGrant(m, CredentialPlacement{Kind: CredentialHeader, Header: "X-Api-Key"})
	core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:renew"), grant, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	core.transport = &scriptTransport{}
	t.Cleanup(core.Close)
	dueIn(core, 20*time.Second)
	for i := range 4 {
		if r := core.Call(context.Background(), things); r.Status != http.StatusOK {
			t.Fatalf("call %d got %d %q, want the held token used", i+1, r.Status, r.Body)
		}
	}
	if m.mints() != 5 {
		t.Fatalf("%d Mint calls, want 5: the first and a failed renewal for each call", m.mints())
	}
	text := logged.String()
	if n := strings.Count(text, "a renewed credential was refused"); n != 1 {
		t.Fatalf("%d log lines for the refused renewals, want 1:\n%s", n, text)
	}
	for _, want := range []string{"header placement (X-Api-Key)", "shorter than 8 bytes"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the log line does not hold %q:\n%s", want, text)
		}
	}
	for _, never := range []string{short, "LEAKED-WORDS", "token service"} {
		if strings.Contains(text, never) {
			t.Fatalf("the log holds %q:\n%s", never, text)
		}
	}
}

// lockedBuffer is a log's destination that more than one goroutine writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
