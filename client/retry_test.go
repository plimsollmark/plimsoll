package client

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// requestIDs records the request ID of every request a handler is sent.
type requestIDs struct {
	mu  sync.Mutex
	ids []string
}

func (r *requestIDs) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.ids = append(r.ids, req.Header.Get(protocol.RequestIDHeader))
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	})
}

func (r *requestIDs) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids...)
}

// rateLimitedDaemon is a real plimsolld handler (wasm) whose caller may start runs at
// rate, burst 1, with every request's ID recorded.
func rateLimitedDaemon(t *testing.T, perMin int) (string, *rpc.CodeLimiter, *requestIDs) {
	t.Helper()
	svc := rpc.NewSandboxService(sandboxtest.Wasm())
	l := rpc.NewCodeLimiter(4, 4, rpc.Rate{PerMin: perMin, Burst: 1}, rpc.Rate{})
	svc.Limiter = l
	ids := &requestIDs{}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, ids.wrap(h))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, l, ids
}

func distinct(ids []string) bool {
	seen := map[string]bool{}
	for _, id := range ids {
		if id == "" || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// A run refused by the daemon's rate, which states the wait until the caller's next
// token (1 s at 60 a minute), is waited out and sent again by default: the caller sees
// its result, the daemon shed one attempt, and each of the three requests carried an ID of
// its own (queue item 26: both stopped runs of the D1 review died on this refusal).
func TestARateRefusalIsWaitedOutAndSentAgain(t *testing.T) {
	url, l, ids := rateLimitedDaemon(t, 60)
	r := newRemote(t, url)
	if _, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "console.log(2)"})
	if err != nil {
		t.Fatalf("the run past the rate was not waited out: %v", err)
	}
	if string(res.Stdout) != "2\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("sent again after %v; the daemon stated about 1 s", elapsed)
	}
	if st := l.Stats(); st.RateLimited != 1 {
		t.Fatalf("the daemon shed %d runs; want the one attempt", st.RateLimited)
	}
	if got := ids.all(); len(got) != 3 || !distinct(got) {
		t.Fatalf("request IDs %q; want three, each fresh", got)
	}
}

// With retries off, the refusal comes back at once, marked capacity, limit rate, with the
// wait it states readable by sandbox.RetryAfterOf.
func TestWithRetriesOffTheRefusalStatesItsWait(t *testing.T) {
	url, _, ids := rateLimitedDaemon(t, 60)
	r := newRemote(t, url, WithRateLimitRetries(0, 0))
	if _, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	_, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if !errors.Is(err, sandbox.ErrAtCapacity) || sandbox.CapacityLimitOf(err) != sandbox.CapacityRate {
		t.Fatalf("err = %v; want a rate refusal", err)
	}
	wait, ok := sandbox.RetryAfterOf(err)
	if !ok || wait <= 0 || wait > time.Second {
		t.Fatalf("RetryAfterOf = %v, %v; want a wait up to 1 s", wait, ok)
	}
	if n := len(ids.all()); n != 2 {
		t.Fatalf("%d requests; want two, nothing sent again", n)
	}
}

// A stated wait past what is left of the client's budget is not waited: one run a minute
// states about a minute, past the default 30 s, so the refusal comes back at once with it.
func TestAWaitPastTheBudgetIsNotWaited(t *testing.T) {
	url, _, ids := rateLimitedDaemon(t, 1)
	r := newRemote(t, url)
	if _, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("waited %v for a wait past the budget", elapsed)
	}
	if wait, ok := sandbox.RetryAfterOf(err); !ok || wait < 50*time.Second {
		t.Fatalf("RetryAfterOf = %v, %v; want about a minute", wait, ok)
	}
	if n := len(ids.all()); n != 2 {
		t.Fatalf("%d requests; want two", n)
	}
}

// retryInfoAny is google.rpc.RetryInfo{retry_delay: d} as a detail, encoded apart from
// the daemon's encoder.
func retryInfoAny(t *testing.T, d time.Duration) *anypb.Any {
	t.Helper()
	b, err := proto.Marshal(durationpb.New(d))
	if err != nil {
		t.Fatal(err)
	}
	v := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), b)
	return &anypb.Any{TypeUrl: "type.googleapis.com/google.rpc.RetryInfo", Value: v}
}

// scriptedRefuser answers every Run with the error refuse builds and counts the runs.
type scriptedRefuser struct {
	plimsollv1connect.UnimplementedSandboxServiceHandler
	mu     sync.Mutex
	runs   int
	refuse func() *connect.Error
}

func (s *scriptedRefuser) Run(context.Context, *connect.Request[plimsollv1.RunRequest]) (*connect.Response[plimsollv1.RunResponse], error) {
	s.mu.Lock()
	s.runs++
	s.mu.Unlock()
	return nil, s.refuse()
}

func (s *scriptedRefuser) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs
}

// withSleep replaces the rate retries' wait, recording each one.
func withSleep(waits *[]time.Duration) Option {
	return func(cfg *config) {
		cfg.sleep = func(_ context.Context, d time.Duration) bool {
			*waits = append(*waits, d)
			return true
		}
	}
}

// Only a refusal marked not dispatched, reason capacity, is sent again on its stated wait.
// The same wait on an unmarked error (which may have run), on a refusal for the request
// itself, or a malformed or non-positive wait, is sent once; a marked capacity refusal is
// sent at most 1 + retries times, each wait at least the one stated and at most a fifth
// more.
func TestOnlyAMarkedCapacityRefusalIsSentAgain(t *testing.T) {
	marked := func(reason plimsollv1.NotDispatchedReason, details ...*anypb.Any) func() *connect.Error {
		return func() *connect.Error {
			ce := connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit"))
			if reason != 0 {
				nd, _ := connect.NewErrorDetail(&plimsollv1.NotDispatched{Reason: reason, Limit: plimsollv1.CapacityLimit_CAPACITY_LIMIT_RATE})
				ce.AddDetail(nd)
			}
			for _, a := range details {
				d, _ := connect.NewErrorDetail(a)
				ce.AddDetail(d)
			}
			return ce
		}
	}
	capacity := plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_CAPACITY
	badWait := &anypb.Any{TypeUrl: "type.googleapis.com/google.rpc.RetryInfo", Value: []byte{0x0a, 0x05, 0x08}}
	for _, c := range []struct {
		name   string
		refuse func() *connect.Error
		sent   int
	}{
		{"marked capacity, with a wait", marked(capacity, retryInfoAny(t, 200*time.Millisecond)), 3},
		{"a wait on an unmarked error", marked(0, retryInfoAny(t, 200*time.Millisecond)), 1},
		{"a wait on a refusal for the request", marked(plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_REQUEST, retryInfoAny(t, 200*time.Millisecond)), 1},
		{"marked capacity, no wait", marked(capacity), 1},
		{"marked capacity, a wait that does not decode", marked(capacity, badWait), 1},
		{"marked capacity, a negative wait", marked(capacity, retryInfoAny(t, -time.Second)), 1},
	} {
		backend := &scriptedRefuser{refuse: c.refuse}
		mux := http.NewServeMux()
		mux.Handle(rpc.NewHandler(backend))
		srv := httptest.NewServer(mux)
		var waits []time.Duration
		_, err := newRemote(t, srv.URL, withSleep(&waits)).RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		srv.Close()
		if err == nil {
			t.Fatalf("%s: no error", c.name)
		}
		if got := backend.count(); got != c.sent {
			t.Errorf("%s: sent %d times; want %d", c.name, got, c.sent)
		}
		if len(waits) != c.sent-1 {
			t.Errorf("%s: waited %d times; want %d", c.name, len(waits), c.sent-1)
		}
		for _, w := range waits {
			if w < 200*time.Millisecond || w > 240*time.Millisecond {
				t.Errorf("%s: waited %v; want 200 ms to 240 ms", c.name, w)
			}
		}
	}
}

// A stated wait longer than the time left to the call's deadline is not waited, and a
// cap on the total wait stops a run of waits that would pass it.
func TestDeadlineAndBudgetBoundTheWaits(t *testing.T) {
	refuse := func() *connect.Error {
		ce := connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit"))
		nd, _ := connect.NewErrorDetail(&plimsollv1.NotDispatched{Reason: plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_CAPACITY, Limit: plimsollv1.CapacityLimit_CAPACITY_LIMIT_RATE})
		ce.AddDetail(nd)
		d, _ := connect.NewErrorDetail(retryInfoAny(t, time.Second))
		ce.AddDetail(d)
		return ce
	}
	backend := &scriptedRefuser{refuse: refuse}
	mux := http.NewServeMux()
	mux.Handle(rpc.NewHandler(backend))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var waits []time.Duration
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := newRemote(t, srv.URL, withSleep(&waits)).RunJavaScript(ctx, sandbox.Request{Code: "1"})
	if err == nil || backend.count() != 1 || len(waits) != 0 {
		t.Fatalf("a wait past the deadline: err %v, sent %d, waited %v; want sent once, no wait", err, backend.count(), waits)
	}

	waits = nil
	// Room for one wait of 1 s to 1.2 s under a budget of 2 s, not two.
	_, err = newRemote(t, srv.URL, withSleep(&waits), WithRateLimitRetries(5, 2*time.Second)).RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if err == nil || backend.count() != 3 || len(waits) != 1 {
		t.Fatalf("a budget of 2 s: err %v, sent %d in all, waited %v; want one more send after one wait", err, backend.count(), waits)
	}
	if wait, ok := sandbox.RetryAfterOf(err); !ok || wait != time.Second {
		t.Fatalf("the refusal given up on states %v, %v; want 1 s", wait, ok)
	}
}

// A stated wait too long to hold once its random extra is added (a Duration holds about
// 292 years; protobuf lets a daemon state up to 10,000) is refused like any wait past the
// budget: the request is sent once and nothing is waited. The sum used to wrap to a
// negative wait, which passed the budget check and sent the request again at once. With
// the largest budget a caller can set, a wait that still fits is waited in full and one
// that does not is given up on; no wait is ever shorter than the one stated, and the waits
// of one call never sum past the budget. 7,686,143,363 s is a stated wait that
// fits that budget whatever its random extra: two of them in turn sum past what a Duration
// holds, so a check that adds them wraps and waits both.
func TestAWaitTooLongToHoldIsNotWaited(t *testing.T) {
	const fits = 7_686_143_363
	for _, seconds := range []int64{fits, 9_000_000_000, 300_000_000_000} {
		stated := &durationpb.Duration{Seconds: seconds}
		refuse := func() *connect.Error {
			ce := connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit"))
			nd, _ := connect.NewErrorDetail(&plimsollv1.NotDispatched{Reason: plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_CAPACITY, Limit: plimsollv1.CapacityLimit_CAPACITY_LIMIT_RATE})
			ce.AddDetail(nd)
			b, err := proto.Marshal(stated)
			if err != nil {
				t.Fatal(err)
			}
			v := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), b)
			d, _ := connect.NewErrorDetail(&anypb.Any{TypeUrl: "type.googleapis.com/google.rpc.RetryInfo", Value: v})
			ce.AddDetail(d)
			return ce
		}
		backend := &scriptedRefuser{refuse: refuse}
		mux := http.NewServeMux()
		mux.Handle(rpc.NewHandler(backend))
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		var waits []time.Duration
		_, err := newRemote(t, srv.URL, withSleep(&waits)).RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		if !errors.Is(err, sandbox.ErrAtCapacity) || backend.count() != 1 || len(waits) != 0 {
			t.Fatalf("a stated wait of %d s: err %v, sent %d, waited %v; want the refusal, sent once, no wait", seconds, err, backend.count(), waits)
		}

		waits = nil
		_, err = newRemote(t, srv.URL, withSleep(&waits), WithRateLimitRetries(2, math.MaxInt64)).RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		if !errors.Is(err, sandbox.ErrAtCapacity) {
			t.Fatalf("a stated wait of %d s under the largest budget: err %v; want the refusal", seconds, err)
		}
		if seconds == fits && len(waits) != 1 {
			t.Errorf("a stated wait of %d s under the largest budget: waited %v; want one wait, since two pass the budget", seconds, waits)
		}
		left := time.Duration(math.MaxInt64)
		for _, w := range waits {
			if w < stated.AsDuration() {
				t.Fatalf("a stated wait of %d s under the largest budget: waited %v, less than the wait stated", seconds, w)
			}
			if w > left {
				t.Fatalf("a stated wait of %d s under the largest budget: waited %v, which sum past the budget", seconds, waits)
			}
			left -= w
		}
	}
}

// The case the D1 review's two stopped runs met: a closed loop of session calls past the
// rate of session calls. Each refused call is waited out and sent again with the session's
// head unchanged (nothing of it ran), so every call is answered and the chain counts each
// once.
func TestASessionCallPastTheRateIsWaitedOutWithTheChainIntact(t *testing.T) {
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute}
	l := rpc.NewCodeLimiter(4, 4, rpc.Rate{}, rpc.Rate{PerMin: 60, Burst: 1})
	svc.Limiter = l
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s, err := newRemote(t, srv.URL).OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		res, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "console.log(1)"})
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if res.Record == nil || res.Record.Sequence != uint64(i) {
			t.Fatalf("call %d: record %+v", i, res.Record)
		}
	}
	if st := l.Stats(); st.SessionCallsLimited < 2 {
		t.Fatalf("the daemon shed %d session calls; the test wants the calls past the burst refused", st.SessionCallsLimited)
	}
}

// The Retry-After header reaches the wire on the daemon's own answer, in whole seconds,
// rounded up, beside the detail.
func TestARateRefusalCarriesRetryAfterOnTheWire(t *testing.T) {
	svc := rpc.NewSandboxService(sandboxtest.Wasm())
	svc.Limiter = rpc.NewCodeLimiter(4, 4, rpc.Rate{PerMin: 60, Burst: 1}, rpc.Rate{})
	var mu sync.Mutex
	var headers []string
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h.ServeHTTP(w, req)
		mu.Lock()
		headers = append(headers, w.Header().Get("Retry-After"))
		mu.Unlock()
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r := newRemote(t, srv.URL, WithRateLimitRetries(0, 0))
	if _, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); !errors.Is(err, sandbox.ErrAtCapacity) {
		t.Fatalf("err = %v; want the rate refusal", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(headers) != 2 || headers[0] != "" || headers[1] != "1" {
		t.Fatalf("Retry-After per answer %q; want none on the run and 1 on the refusal", headers)
	}
}
