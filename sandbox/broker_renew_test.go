package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// shortLivedMinter issues tokens that expire life after they are minted, each one
// different, and remembers when each expires and the scope it was asked for. After the
// first token, failAfterFirst makes every mint fail; delay makes a mint slow, so calls
// that race at the renewal margin overlap inside it.
type shortLivedMinter struct {
	life           time.Duration
	delay          time.Duration
	failAfterFirst bool

	mu      sync.Mutex
	scopes  []MintScope
	expires map[string]time.Time
}

func (m *shortLivedMinter) Mint(_ context.Context, s MintScope) (MintedToken, error) {
	// fixed-wait: a slow mint is the thing under test, so racing calls overlap inside it
	time.Sleep(m.delay)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAfterFirst && len(m.scopes) > 0 {
		return MintedToken{}, errors.New("the minter is down")
	}
	m.scopes = append(m.scopes, s)
	if m.expires == nil {
		m.expires = map[string]time.Time{}
	}
	v := fmt.Sprintf("short-lived-token-%02d", len(m.scopes))
	exp := time.Now().Add(m.life)
	m.expires[v] = exp
	return MintedToken{Value: v, ExpiresAt: exp}, nil
}

func (m *shortLivedMinter) mints() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.scopes)
}

// renewUpstream records the credential on every request and when it arrived. GET
// /v1/first answers with the first credential it ever saw, as an API that reflects an
// earlier request would. GET /v1/stream sends one event, waits for a credential on
// later, and sends it in a second event, as an API that streams its own request log
// would.
type renewUpstream struct {
	mu    sync.Mutex
	seen  []seenCredential
	later chan string
}

type seenCredential struct {
	token string
	at    time.Time
}

func newRenewUpstream(t *testing.T) (*renewUpstream, string) {
	t.Helper()
	u := &renewUpstream{later: make(chan string, 1)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		u.mu.Lock()
		u.seen = append(u.seen, seenCredential{token: tok, at: time.Now()})
		first := u.seen[0].token
		u.mu.Unlock()
		switch r.URL.Path {
		case "/v1/first":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"earlier":"`+first+`"}`)
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: start\n\n")
			w.(http.Flusher).Flush()
			select {
			case later := <-u.later:
				_, _ = io.WriteString(w, "data: "+later+"\n\n")
			// fixed-wait: a limit, so a stream the test never releases still ends
			case <-time.After(5 * time.Second):
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	t.Cleanup(srv.Close)
	return u, srv.URL
}

func (u *renewUpstream) snapshot() []seenCredential {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seenCredential(nil), u.seen...)
}

// renewSession is a run's broker on url whose credential comes from m, for one caller.
func renewSession(t *testing.T, url string, m *shortLivedMinter, budget time.Duration) *brokerSession {
	t.Helper()
	grant := &HostAPIGrant{BaseURL: url, Minter: m, Allow: []HostRoute{{Method: "GET", Path: "/v1/things"}, {Method: "GET", Path: "/v1/first"}, {Method: "GET", Path: "/v1/stream"}}}
	core, err := brokerSessionForGrant(WithSubject(context.Background(), "user:renew"), grant, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	return core
}

// checkNoneExpired fails when the upstream received a credential at or after the moment
// it expired.
func checkNoneExpired(t *testing.T, m *shortLivedMinter, seen []seenCredential) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, s := range seen {
		exp, ok := m.expires[s.token]
		if !ok {
			t.Fatalf("request %d carried a credential the minter never issued", i)
		}
		if !s.at.Before(exp) {
			t.Fatalf("request %d carried %s, which expired %v before it arrived", i, s.token, s.at.Sub(exp))
		}
	}
}

// TestBrokerMintsAgainBeforeTheCredentialExpires: a run that outlives its credential
// keeps calling with a valid one. The broker mints again once the token it holds is
// within the renewal margin of its expiry (half its life when the life is short), for
// the same caller, with the run's remaining budget as the wished-for life; the API never
// receives an expired token. Before the fix the token was minted once per run, so every
// call after its expiry carried a dead one.
func TestBrokerMintsAgainBeforeTheCredentialExpires(t *testing.T) {
	t.Parallel()
	u, url := newRenewUpstream(t)
	m := &shortLivedMinter{life: time.Second}
	const budget = time.Minute
	core := renewSession(t, url, m, budget)
	call := func() {
		t.Helper()
		if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
			t.Fatalf("call got %d %q", r.Status, r.Body)
		}
	}
	call()
	// fixed-wait: the token's age is the thing under test
	time.Sleep(600 * time.Millisecond) // 400 ms left: inside half the life
	call()
	// fixed-wait: the token's age is the thing under test
	time.Sleep(1100 * time.Millisecond) // past the second token's expiry
	call()
	seen := u.snapshot()
	if len(seen) != 3 {
		t.Fatalf("the upstream got %d requests, want 3", len(seen))
	}
	if seen[0].token == seen[1].token || seen[1].token == seen[2].token {
		t.Fatalf("tokens sent: %s, %s, %s; want a new one on the second and third call", seen[0].token, seen[1].token, seen[2].token)
	}
	checkNoneExpired(t, m, seen)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, s := range m.scopes {
		if s.Subject != "user:renew" {
			t.Errorf("mint %d was for %q, want the run's caller", i, s.Subject)
		}
		if s.TTL <= 0 || s.TTL > budget {
			t.Errorf("mint %d asked for a life of %v, want the run's remaining budget (at most %v)", i, s.TTL, budget)
		}
		if i > 0 && s.TTL >= m.scopes[i-1].TTL {
			t.Errorf("mint %d asked for %v, not less than mint %d's %v: the budget did not shrink", i, s.TTL, i-1, m.scopes[i-1].TTL)
		}
	}
}

// TestBrokerRenewsOnceWhenCallsRace: calls that arrive together inside the renewal
// margin share one new token. The mint is slow, so they overlap inside it; one mints
// and the others wait for its token rather than minting their own or going on with the
// old one.
func TestBrokerRenewsOnceWhenCallsRace(t *testing.T) {
	t.Parallel()
	u, url := newRenewUpstream(t)
	m := &shortLivedMinter{life: 1500 * time.Millisecond, delay: 50 * time.Millisecond}
	core := renewSession(t, url, m, time.Minute)
	if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
		t.Fatalf("first call got %d", r.Status)
	}
	// fixed-wait: the token's age is the thing under test
	time.Sleep(900 * time.Millisecond) // about 600 ms left of 1500: inside the margin
	const racers = maxHostConcurrent   // the broker's concurrency cap, so none is shed
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make(chan int, racers)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses <- core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}).Status
		}()
	}
	close(start)
	wg.Wait()
	close(statuses)
	for s := range statuses {
		if s != http.StatusOK {
			t.Fatalf("a racing call got %d", s)
		}
	}
	if n := m.mints(); n != 2 {
		t.Fatalf("the minter was called %d times, want 2: the run's first token and one renewal", n)
	}
	seen := u.snapshot()
	for i, s := range seen[1:] {
		if s.token != "short-lived-token-02" {
			t.Fatalf("racing call %d carried %s, want the one new token", i, s.token)
		}
	}
	checkNoneExpired(t, m, seen)
}

// TestBrokerWithholdsAnEarlierCredentialAfterRenewal: an answer that reflects a token
// the run used before the renewal is withheld and ends the grant, as one that reflects
// the current token is. The earlier token may still be valid for the margin, and is the
// credential all the same.
func TestBrokerWithholdsAnEarlierCredentialAfterRenewal(t *testing.T) {
	t.Parallel()
	_, url := newRenewUpstream(t)
	m := &shortLivedMinter{life: time.Second}
	core := renewSession(t, url, m, time.Minute)
	if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
		t.Fatalf("first call got %d", r.Status)
	}
	// fixed-wait: the token's age is the thing under test
	time.Sleep(600 * time.Millisecond)
	r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/first"})
	if n := m.mints(); n != 2 {
		t.Fatalf("the minter was called %d times, want 2: no renewal happened", n)
	}
	if r.Status != http.StatusBadGateway || !strings.Contains(string(r.Body), errCredentialMatched) || strings.Contains(string(r.Body), "short-lived-token-01") {
		t.Fatalf("the reflected earlier token: got %d %q, want the broker's fixed error", r.Status, r.Body)
	}
	if next := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); next.Status != http.StatusServiceUnavailable {
		t.Fatalf("the next call got %d, want 503: the grant has ended", next.Status)
	}
}

// TestBrokerRefusesACallWhenRenewalFailsAfterExpiry: when the token has expired and a
// new one cannot be minted, the call is refused by the broker and never reaches the API
// with the dead token. The refusal says nothing of the minter's error. Before its
// expiry, a token whose renewal failed is still used.
func TestBrokerRefusesACallWhenRenewalFailsAfterExpiry(t *testing.T) {
	t.Parallel()
	u, url := newRenewUpstream(t)
	m := &shortLivedMinter{life: time.Second, failAfterFirst: true}
	core := renewSession(t, url, m, time.Minute)
	if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
		t.Fatalf("first call got %d", r.Status)
	}
	// fixed-wait: the token's age is the thing under test
	time.Sleep(600 * time.Millisecond) // inside the margin, not expired: the failed renewal keeps the token
	if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
		t.Fatalf("a call before expiry got %d %q, want the held token used", r.Status, r.Body)
	}
	// fixed-wait: the token's age is the thing under test
	time.Sleep(600 * time.Millisecond) // past its expiry
	r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"})
	if r.Status != http.StatusServiceUnavailable || !r.FromBroker || strings.Contains(string(r.Body), "minter is down") {
		t.Fatalf("got %d %q (from broker %v), want the broker's own 503", r.Status, r.Body, r.FromBroker)
	}
	seen := u.snapshot()
	if len(seen) != 2 {
		t.Fatalf("the upstream got %d requests, want the two before expiry: an expired token was sent", len(seen))
	}
	checkNoneExpired(t, m, seen)
}

// renewSink collects a streamed answer.
type renewSink struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *renewSink) Begin(int, string, int64) io.Writer { return s }
func (s *renewSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// TestBrokerStreamWithholdsATokenMintedWhileItStreams: an answer that streams while
// another call renews the run's token, and then reflects the new token, is cut before
// the new token reaches the guest, and the grant ends. The new token did not exist when
// the stream began, so the stream's scan takes up each new value as it is minted.
func TestBrokerStreamWithholdsATokenMintedWhileItStreams(t *testing.T) {
	t.Parallel()
	u, url := newRenewUpstream(t)
	m := &shortLivedMinter{life: time.Second}
	core := renewSession(t, url, m, time.Minute)
	sink := &renewSink{}
	done := make(chan brokerResponse, 1)
	go func() {
		done <- core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/stream", Stream: sink})
	}()
	// The renewal must find the stream already begun with the first token alone, or the
	// test would pass without the scan ever taking up a new value: the guest's side holds
	// the first event only once the broker has scanned it and written it.
	for deadline := time.Now().Add(10 * time.Second); ; {
		sink.mu.Lock()
		begun := sink.buf.Len() > 0
		sink.mu.Unlock()
		if begun {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stream never began")
		}
		time.Sleep(time.Millisecond)
	}
	// fixed-wait: the token's age is the thing under test
	time.Sleep(600 * time.Millisecond) // the stream holds the first token; this call renews it
	if r := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); r.Status != http.StatusOK {
		t.Fatalf("the renewing call got %d", r.Status)
	}
	if n := m.mints(); n != 2 {
		t.Fatalf("the minter was called %d times, want 2: no renewal happened", n)
	}
	seen := u.snapshot()
	u.later <- seen[len(seen)-1].token // the stream now reflects the renewing call's token
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream did not end")
	}
	sink.mu.Lock()
	got := sink.buf.String()
	sink.mu.Unlock()
	if strings.Contains(got, "short-lived-token-02") {
		t.Fatalf("the guest read the token minted while the answer streamed: %q", got)
	}
	trace := core.traceSnapshot()
	if trace == nil || len(trace.Calls) != 2 || !trace.Calls[0].CredentialMatched && !trace.Calls[1].CredentialMatched {
		t.Fatalf("trace = %+v, want the stream's row marked CredentialMatched", trace)
	}
	if next := core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/things"}); next.Status != http.StatusServiceUnavailable {
		t.Fatalf("the next call got %d, want 503: the grant has ended", next.Status)
	}
}
