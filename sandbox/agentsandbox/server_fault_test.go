package agentsandbox

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/silentline"
)

// serveThrough answers the provider's API calls with edit in front of the fake API server;
// edit returns true when it has answered the call itself.
func serveThrough(t *testing.T, p *Provider, api *fakeAPI, edit func(http.ResponseWriter, *http.Request) bool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !edit(w, r) {
			api.serve(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	p.kube.base, p.kube.hc = srv.URL, srv.Client()
}

func unavailable(w http.ResponseWriter) {
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `{"reason":"ServiceUnavailable","message":"one lost answer"}`)
}

// The API server loses one answer of a run's check and is well again: that run is refused
// with nothing claimed, and the next caller that states a minimum isolation is let in at
// once, with the tier as it was, though a check that passed just before still stood in both
// caches. While the server stays gone, callers are refused for the isolation reason and
// share one check.
func TestTheNextCallerAsksAfterALostAnswer(t *testing.T) {
	for _, path := range []string{"/sandboxwarmpools/", "/sandboxtemplates/", "/runtimeclasses/"} {
		p, api, _ := testProvider(t)
		p.pf.TTL = preflightTTL
		runtimeDefault(api)
		var down atomic.Bool
		var asked atomic.Int64
		serveThrough(t, p, api, func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/sandboxwarmpools/") {
				asked.Add(1)
			}
			if !down.Load() || !strings.Contains(r.URL.Path, path) {
				return false
			}
			unavailable(w)
			return true
		})
		svc := rpc.NewSandboxService(p)
		svc.Floor = sandbox.IsolationKernel
		if err := svc.Ready(context.Background()); err != nil {
			t.Fatal(err)
		}
		claims := func() int {
			api.mu.Lock()
			defer api.mu.Unlock()
			return len(api.created)
		}
		for i, r := range serviceRuns {
			down.Store(true)
			if _, err := serviceRun(svc, r.payload); wireRefusal(err) != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ENVIRONMENT || p.IsolationClass() != sandbox.IsolationUnknown {
				t.Errorf("%s: %s whose check was lost: %v, tier %v", path, r.name, err, p.IsolationClass())
			}
			if claims() != i {
				t.Errorf("%s: a claim was made without a passed check", path)
			}
			down.Store(false)
			if _, err := serviceRun(svc, r.payload); err != nil || p.IsolationClass() != sandbox.IsolationKernel {
				t.Errorf("%s: the next %s: %v, tier %v", path, r.name, err, p.IsolationClass())
			}
		}
		down.Store(true)
		if _, err := serviceRun(svc, serviceRuns[0].payload); err == nil {
			t.Fatalf("%s: a run whose check was lost was served", path)
		}
		before, made := asked.Load(), claims()
		for range 5 {
			if _, err := serviceRun(svc, serviceRuns[0].payload); wireRefusal(err) != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ISOLATION {
				t.Errorf("%s: a caller that meets the unknown tier: %v", path, err)
			}
		}
		if n := asked.Load() - before; n != 1 || claims() != made {
			t.Errorf("%s: five callers made %d checks and %d claims, want 1 and none", path, n, claims()-made)
		}
		drained(t, p)
	}
}

type callerKey struct{}

// judge stands between the provider and the fake API server: it counts each caller's passed
// checks (its warm pool, template and runtime class all answered, in one look) and holds
// every claim to one of the same caller's own. A check nobody's request made (the daemon's
// shared one) is caller 0's.
type judge struct {
	next  http.RoundTripper
	fault func() int // the status a check's question is answered with; 0 asks the fake

	mu       sync.Mutex
	got      map[int]map[string]bool // what the caller's look in progress has been answered
	passed   map[int]int
	claims   int
	early    int // callers' checks before the shared one had passed
	breaches []string
}

func (j *judge) RoundTrip(r *http.Request) (*http.Response, error) {
	id, _ := r.Context().Value(callerKey{}).(int)
	if r.Method == http.MethodPost {
		j.mu.Lock()
		j.claims++
		if j.passed[id] == 0 {
			j.breaches = append(j.breaches, fmt.Sprintf("a claim for caller %d with no passed check of its own", id))
		}
		j.mu.Unlock()
		return j.next.RoundTrip(r)
	}
	for _, part := range []string{"/sandboxwarmpools/", "/sandboxtemplates/", "/runtimeclasses/"} {
		if !strings.Contains(r.URL.Path, part) {
			continue
		}
		code := j.fault()
		j.mu.Lock()
		if id != 0 && j.passed[0] == 0 {
			j.early++
		}
		if part == "/sandboxwarmpools/" || j.got[id] == nil || code != 0 {
			j.got[id] = map[string]bool{}
		}
		if code == 0 {
			if j.got[id][part] = true; len(j.got[id]) == 3 {
				j.passed[id]++
			}
		}
		j.mu.Unlock()
		if code != 0 {
			return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"reason":"x"}`)), Request: r}, nil
		}
	}
	return j.next.RoundTrip(r)
}

func judged(p *Provider, fault func() int) *judge {
	j := &judge{next: p.kube.hc.Transport, fault: fault, got: map[int]map[string]bool{}, passed: map[int]int{}}
	p.kube.hc.Transport = j
	return j
}

// Sixteen callers at once, as many as may wait, meet an unknown tier as the API server comes
// back: one check lets them all in, and each run still claims behind a passed check of its own.
func TestManyCallersShareTheDoorAndNotTheCheck(t *testing.T) {
	p, api, _ := testProvider(t)
	p.pf.TTL = preflightTTL
	runtimeDefault(api)
	j := judged(p, func() int {
		// fixed-wait: the fake server's own answer time, so every caller arrives during the shared check
		time.Sleep(50 * time.Millisecond)
		return 0
	})
	svc := rpc.NewSandboxService(p)
	svc.Floor = sandbox.IsolationKernel
	var wg sync.WaitGroup
	for id := range 16 {
		wg.Go(func() {
			req := &plimsollv1.RunRequest{Protocol: protocol.Number}
			serviceRuns[0].payload(req)
			if _, err := svc.Run(context.WithValue(context.Background(), callerKey{}, id+1), connect.NewRequest(req)); err != nil {
				t.Errorf("caller %d: %v", id+1, err)
			}
		})
	}
	wg.Wait()
	if j.passed[0] != 1 || j.early != 0 || j.claims < 16 || len(j.breaches) > 0 {
		t.Errorf("%d shared checks, %d callers' questions before one passed, %d claims; breaches %v", j.passed[0], j.early, j.claims, j.breaches)
	}
	drained(t, p)
}

// Runs and polls at once, some hanging up early, against a server that loses 3 answers in 20
// and refuses 1 in 20: nothing is claimed without a passed check of the caller's own, and
// every answer states the checked tier.
func TestNoClaimWithoutItsOwnCheck(t *testing.T) {
	p, api, _ := testProvider(t)
	runtimeDefault(api)
	j := judged(p, func() int {
		// fixed-wait: a server's uneven answer time, so checks overlap
		time.Sleep(time.Duration(rand.IntN(3)) * time.Millisecond)
		switch n := rand.IntN(20); {
		case n < 3:
			return http.StatusServiceUnavailable
		case n < 4:
			return http.StatusForbidden
		}
		return 0
	})
	var served atomic.Int64
	id := 0
	// A check reads three objects, so it passes about half the time and a round's runs often share one:
	// five rounds in a row serve nothing about once in 35 tests. More rounds follow until one serves.
	for round := 0; round < 5 || (served.Load() == 0 && round < 50); round++ {
		var wg sync.WaitGroup
		for i := range 30 {
			id++
			ctx := context.WithValue(context.Background(), callerKey{}, id)
			wg.Go(func() {
				if i%7 == 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, time.Duration(rand.IntN(5))*time.Millisecond)
					defer cancel()
				}
				if i%10 == 9 {
					_ = p.Preflight(ctx)
					return
				}
				if r, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1", MinimumIsolation: sandbox.IsolationKernel}); err == nil {
					served.Add(1)
					if r.Isolation != sandbox.IsolationKernel {
						t.Errorf("a run served at %v", r.Isolation)
					}
				}
			})
		}
		wg.Wait()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.breaches) > 0 || served.Load() == 0 || j.claims == 0 {
		t.Errorf("%d served, %d claims; breaches %v", served.Load(), j.claims, j.breaches)
	}
	drained(t, p)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Against a silent API server a run holds its place for one check's budget, whether or not
// its caller is still there.
func TestASilentAPIServerHoldsARunForOneCheck(t *testing.T) {
	p, _, _ := testProvider(t)
	p.kube.hc.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	synctest.Test(t, func(t *testing.T) {
		for _, leaves := range []time.Duration{100 * time.Millisecond, time.Hour} {
			ctx, cancel := context.WithTimeout(context.Background(), leaves)
			start := time.Now()
			_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"})
			cancel()
			if refusal(err) == 0 || time.Since(start) != checkBudget {
				t.Errorf("a caller that leaves after %v: %v after %v; want a marked refusal after %v", leaves, err, time.Since(start), checkBudget)
			}
		}
	})
}

// A check that began first and gets no answer ends after a newer one has passed: it fails,
// and the newer one's tier stands.
func TestAnOlderFailedCheckLeavesANewerPass(t *testing.T) {
	p, api, _ := testProvider(t)
	runtimeDefault(api)
	arrived, release := make(chan struct{}), make(chan struct{})
	serveThrough(t, p, api, func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/sandboxwarmpools/") {
			return false
		}
		select {
		case arrived <- struct{}{}:
			<-release
			unavailable(w)
			return true
		default:
			return false
		}
	})
	older := make(chan error, 1)
	go func() { _, err := p.check(context.Background()); older <- err }()
	<-arrived
	if tier, err := p.check(context.Background()); err != nil || tier != sandbox.IsolationKernel {
		t.Fatalf("the newer check: %v, %v", tier, err)
	}
	close(release)
	if err := <-older; err == nil {
		t.Fatal("the older check passed on lost answers")
	}
	if got := p.IsolationClass(); got != sandbox.IsolationKernel {
		t.Errorf("the older check's failure left the tier %v; want the newer check's", got)
	}
}

// The connection to the API server goes silent: the client's health check drops it and the
// next call goes out on a new one.
func TestASilentLineToTheAPIServerIsReplaced(t *testing.T) {
	p, api, _ := testProvider(t)
	synctest.Test(t, func(t *testing.T) {
		srv, line := silentline.Serve(t, http.HandlerFunc(api.serve)) // its certificate is api.srv's: httptest has one
		p.kube.base = srv.URL
		p.kube.hc.Transport.(*http.Transport).DialContext = line.Dial
		defer p.kube.hc.CloseIdleConnections()
		line.Replaced(t, func() error {
			_, err := p.check(context.Background())
			return err
		})
	})
}
