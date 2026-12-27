package rpc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// lostTier is a provider whose tier is unknown until a check passes. A check takes takes;
// while down it fails.
type lostTier struct {
	sandboxtest.Sessions
	mu     sync.Mutex
	takes  time.Duration
	down   bool
	tier   sandbox.IsolationClass
	checks []time.Time
}

func (p *lostTier) IsolationClass() sandbox.IsolationClass {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tier
}

func (p *lostTier) Preflight(context.Context) error {
	p.mu.Lock()
	p.checks = append(p.checks, time.Now())
	takes := p.takes
	p.mu.Unlock()
	time.Sleep(takes) // fixed-wait: synctest's clock; the fake's own answer time
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		p.tier = sandbox.IsolationUnknown
		return errors.New("no answer")
	}
	p.tier = sandbox.IsolationContainer
	return nil
}

func (p *lostTier) RunJavaScript(context.Context, sandbox.Request) (sandbox.Result, error) {
	return sandbox.Result{Isolation: sandbox.IsolationContainer}, nil
}

func (p *lostTier) set(tier sandbox.IsolationClass, down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tier, p.down = tier, down
}

func (p *lostTier) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.checks)
}

// tierAsks are the two requests that state a floor against the provider's tier.
var tierAsks = map[string]func(*SandboxService, context.Context) error{
	"run": func(svc *SandboxService, ctx context.Context) error {
		_, err := svc.Run(ctx, connect.NewRequest(&plimsollv1.RunRequest{Protocol: protocol.Number, MinimumIsolation: "container",
			Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}}}))
		return err
	},
	"open": func(svc *SandboxService, ctx context.Context) error {
		r := openReq()
		r.Msg.MinimumIsolation = "container"
		opened, err := svc.OpenSession(ctx, r)
		if err != nil {
			return err
		}
		_, err = svc.CloseSession(ctx, closeReq(opened.Msg.GetSessionId()))
		return err
	},
}

// askTest runs f for a run and for a session open, on synctest's clock.
func askTest(t *testing.T, f func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error)) {
	for name, ask := range tierAsks {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &lostTier{}
				svc := NewSandboxService(p)
				svc.Sessions = SessionConfig{MaxSessions: 200, MaxPerCaller: 200, Lifetime: time.Minute, DiskBytes: 1 << 20}
				f(t, svc, p, func(ctx context.Context) error { return ask(svc, ctx) })
			})
		})
	}
}

func wantIsolationRefusal(t *testing.T, err error) {
	t.Helper()
	if d, ok := notDispatchedOf(err); !ok || d != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ISOLATION || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("%v; want a refusal marked isolation", err)
	}
}

// A hundred requests at once meet an unknown tier whose provider is well again: one check,
// shared. Sixteen wait for it and are let in; the rest are refused at once, so that no crowd
// of waiting requests can fill the memory, and are let in when they ask again. The places to
// wait are given back.
func TestOneCheckAndSixteenWaitForAnUnknownTier(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		p.takes = time.Second
		for round := 1; round <= 2; round++ {
			p.set(sandbox.IsolationUnknown, false)
			var wg sync.WaitGroup
			var in, refused atomic.Int64
			for range 100 {
				wg.Go(func() {
					start := time.Now()
					err := ask(context.Background())
					if err == nil {
						in.Add(1)
						return
					}
					refused.Add(1)
					wantIsolationRefusal(t, err)
					if took := time.Since(start); took != 0 {
						t.Errorf("refused after %v, want at once", took)
					}
				})
			}
			wg.Wait()
			if in.Load() != 16 || refused.Load() != 84 || p.asked() != round {
				t.Errorf("round %d: %d let in, %d refused, %d checks; want 16, 84 and %d", round, in.Load(), refused.Load(), p.asked(), round)
			}
			if err := ask(context.Background()); err != nil {
				t.Errorf("a refused request that asks again: %v", err)
			}
		}
	})
}

// A caller with too little time left to wait and still read the answer is refused at once,
// marked as not run. It starts the check, so callers who all have little time get in too.
func TestACallerInAHurryIsAnsweredAtOnce(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		p.takes = time.Second
		hurried := func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 2900*time.Millisecond)
			defer cancel()
			return ask(ctx)
		}
		start := time.Now()
		wantIsolationRefusal(t, hurried())
		if took := time.Since(start); took != 0 {
			t.Errorf("refused after %v, want at once", took)
		}
		time.Sleep(time.Second + time.Millisecond) // fixed-wait: synctest's clock
		if err := hurried(); err != nil {
			t.Errorf("a second later, once the check it started has passed: %v", err)
		}
		if n := p.asked(); n != 1 {
			t.Errorf("%d checks, want 1", n)
		}
	})
}

// The provider is gone for two seconds. A request during that time is refused and its failed
// check stands for readyWindow; the first request after that is let in. A pass from before
// the loss does not stand in the way.
func TestAShortOutageEndsWithTheNextCheckDue(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		if err := ask(context.Background()); err != nil { // a pass, now standing
			t.Fatal(err)
		}
		p.set(sandbox.IsolationUnknown, true)
		wantIsolationRefusal(t, ask(context.Background()))
		time.Sleep(2 * time.Second) // fixed-wait: synctest's clock
		p.set(sandbox.IsolationUnknown, false)
		wantIsolationRefusal(t, ask(context.Background()))
		time.Sleep(3 * time.Second) // fixed-wait: synctest's clock
		if err := ask(context.Background()); err != nil {
			t.Errorf("five seconds after the failed check, with the provider well: %v", err)
		}
		if n := p.asked(); n != 3 {
			t.Errorf("%d checks, want 3: the first pass, the failure, the pass that ended the outage", n)
		}

		// Nobody asked while it was gone: the next request is let in at once.
		p.set(sandbox.IsolationUnknown, false)
		if err := ask(context.Background()); err != nil {
			t.Errorf("the first request after an outage nobody met: %v", err)
		}
	})
}

// A provider that stays down: requests arrive for a minute, each is refused, and the
// provider is asked no more than once every five seconds.
func TestAProviderThatStaysDownIsAskedOnceAWindow(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		p.set(sandbox.IsolationUnknown, true)
		for range 120 {
			for range 5 {
				start := time.Now()
				wantIsolationRefusal(t, ask(context.Background()))
				if took := time.Since(start); took > 2*time.Second {
					t.Fatalf("refused after %v", took)
				}
			}
			time.Sleep(500 * time.Millisecond) // fixed-wait: synctest's clock
		}
		if n := p.asked(); n != 12 {
			t.Errorf("%d checks in a minute, want 12", n)
		}
		for i := 1; i < len(p.checks); i++ {
			if gap := p.checks[i].Sub(p.checks[i-1]); gap < 5*time.Second {
				t.Errorf("checks %d and %d are %v apart", i-1, i, gap)
			}
		}
	})
}

// A provider that takes the question and answers nothing for a while: a request waits two
// seconds and no longer, one that leaves is not waited for, the check goes on, and its
// answer lets the next request in. synctest fails the test if anything outlives it.
func TestARequestWaitsBrieflyAndTheCheckGoesOn(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		p.takes = 9 * time.Second
		for _, leaves := range []time.Duration{100 * time.Millisecond, time.Hour} {
			ctx, cancel := context.WithCancel(context.Background())
			hangUp := time.AfterFunc(leaves, cancel)
			start := time.Now()
			wantIsolationRefusal(t, ask(ctx))
			hangUp.Stop()
			cancel()
			if took, want := time.Since(start), min(leaves, 2*time.Second); took != want {
				t.Errorf("a request that leaves after %v was answered after %v, want %v", leaves, took, want)
			}
		}
		time.Sleep(9 * time.Second) // fixed-wait: synctest's clock
		if err := ask(context.Background()); err != nil {
			t.Errorf("after the slow check passed: %v", err)
		}
		if n := p.asked(); n != 1 {
			t.Errorf("%d checks, want 1", n)
		}
	})
}

// A request that waits for the check holds no place: with one place, another caller's run is
// served meanwhile.
func TestAWaitingRequestHoldsNoPlace(t *testing.T) {
	askTest(t, func(t *testing.T, svc *SandboxService, p *lostTier, ask func(context.Context) error) {
		p.takes = time.Second
		svc.Limiter = NewCodeLimiter(1, 0, Rate{}, Rate{})
		done := make(chan error, 1)
		go func() { done <- ask(context.Background()) }()
		synctest.Wait()
		if _, err := svc.Run(context.Background(), connect.NewRequest(&plimsollv1.RunRequest{Protocol: protocol.Number,
			Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}}})); err != nil || p.asked() != 1 {
			t.Errorf("a run beside a waiting request: %v, with %d checks in flight", err, p.asked())
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

// Nobody asks who has no use for the answer: a malformed request, one with no floor, and
// one whose floor the known tier does not meet.
func TestOnlyAnUnknownTierIsAskedAbout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &lostTier{}
		svc := NewSandboxService(p)
		run := func(code, floor string) error {
			_, err := svc.Run(context.Background(), connect.NewRequest(&plimsollv1.RunRequest{Protocol: protocol.Number, MinimumIsolation: floor,
				Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: code}}}))
			return err
		}
		if err := run("", "container"); err == nil {
			t.Error("an empty snippet ran")
		}
		if err := run("1", ""); err != nil {
			t.Error(err)
		}
		p.set(sandbox.IsolationContainer, false)
		wantIsolationRefusal(t, run("1", "vm"))
		if n := p.asked(); n != 0 {
			t.Errorf("%d checks, want none", n)
		}
	})
}

// An answer stands for readyWindow and no longer: a failure is not served as ready inside
// it even once the provider is well, and a provider that fails after a ready answer reads
// not ready at the first question after it.
func TestReadyAnswersStandForOneWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &lostTier{}
		svc := NewSandboxService(p)
		want := func(ready bool, checks int, when string) {
			t.Helper()
			if err := svc.Ready(context.Background()); (err == nil) != ready || p.asked() != checks {
				t.Errorf("%s: %v after %d checks; want ready %v after %d", when, err, p.asked(), ready, checks)
			}
		}
		p.set(sandbox.IsolationUnknown, true)
		want(false, 1, "a provider that is down")
		p.set(sandbox.IsolationUnknown, false)
		time.Sleep(readyWindow - time.Millisecond) // fixed-wait: synctest's clock
		want(false, 1, "well again, inside the window")
		time.Sleep(time.Millisecond) // fixed-wait: synctest's clock
		want(true, 2, "after the window")
		p.set(sandbox.IsolationContainer, true)
		want(true, 2, "down again, inside the window")
		time.Sleep(readyWindow) // fixed-wait: synctest's clock
		want(false, 3, "after the next window")
	})
}

// The check's budget sits above the bound every provider holds its own check under
// (sandbox.PreflightBound), so a slow check is the provider's to report, and a check is
// given it. The budget is computed from the bound; this fails when a number typed in its
// place parts from it (hunt-quality-58). A provider that panics in its check is not ready,
// and the daemon goes on.
func TestAReadinessCheckHasItsBudgetAndMayPanic(t *testing.T) {
	if readyMargin <= 0 || readyBudget != sandbox.PreflightBound+readyMargin {
		t.Errorf("the readiness budget is %s; want the providers' bound %s plus the margin %s", readyBudget, sandbox.PreflightBound, readyMargin)
	}
	synctest.Test(t, func(t *testing.T) {
		var given time.Duration
		svc := NewSandboxService(panickingPreflight{given: &given})
		if err := svc.Ready(context.Background()); err == nil {
			t.Error("a panicking Preflight read as ready")
		}
		if given != readyBudget {
			t.Errorf("a check was given %s, want %s", given, readyBudget)
		}
	})
}

type panickingPreflight struct {
	sandbox.Disabled
	given *time.Duration
}

func (p panickingPreflight) Preflight(ctx context.Context) error {
	end, _ := ctx.Deadline()
	*p.given = time.Until(end)
	panic("provider bug")
}
