package rpc

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// readyCache is the daemon's one bound on what asking the provider for its readiness
// costs, in front of every provider's Preflight. /readyz needs no credential, and a
// provider's Preflight can be a process launch (wslc starts wslc.exe over WSL interop on
// every call) or a remote call, so without it anyone who can reach the listener decides how
// often the daemon pays for one: one HTTP/2 connection carried 250 checks at once
// (hunt-security-2, 2026-11-20). Three things ask through it: /readyz, the maintenance
// loop, and a request that states a minimum isolation and meets an unknown tier (tierFor).
//
// At most one Preflight is in flight. Its answer, failure as well as success, is reused
// for readyWindow after the check ended, except that a pass does not stand once the tier it
// left the provider with is lost: a run's own check found out since, and the next question
// starts a check at once. (A pass that a newer, failed check had already overtaken left no
// tier to lose, so it stands, beside an unknown tier.) Each such check follows one a run made, so a flood of questions
// still cannot decide how often the provider is asked. A request that arrives while a check
// runs waits for that check's answer, up to its own end, and never starts another. The check
// runs detached from every request, under readyBudget: a poller that hangs up can neither
// cancel it nor leave its own cancellation as the answer.
//
// It differs from providerkit.Check (openshell's and agentsandbox's cache) in one
// respect: a request that arrives during a check waits for it instead of being given the
// previous answer at once, so an answer older than the window is never served. The zero
// value is ready to use.
type readyCache struct {
	mu     sync.Mutex
	have   bool      // a check has ended
	at     time.Time // when the last check ended
	err    error     // its answer
	known  bool      // the provider's tier was known when it ended
	flight chan struct{}

	waiting atomic.Int64 // the requests tierFor holds
}

const (
	// readyWindow is how long one Preflight answer stands. Kubernetes polls a readiness
	// endpoint every 10 s unless told otherwise (periodSeconds' default), so at half that
	// every poll at the default period still gets a check of its own, and pollers that
	// ask faster share one; a flood gets one check per 5 s, and one more each time a run's own
	// check loses the tier. It is also the window the
	// providers' own caches already use (docker, openshell, agentsandbox: 5 s), so it adds
	// no staleness they did not already have. Readiness changes when a daemon, gateway or
	// runtime goes away, which nothing reports sooner than the next check anyway.
	readyWindow = 5 * time.Second
	// readyBudget bounds one detached check. It sits above every provider's own bound, so a
	// slow check is the provider's to report: that bound is sandbox.PreflightBound, which
	// every in-tree provider's check is held under where its number is declared, and this
	// budget is computed from it. The margin is a judgment.
	readyBudget = sandbox.PreflightBound + readyMargin
	readyMargin = 10 * time.Second
	// tierWait is how long a request waits for the check that may let it in: ample for a
	// check that gets an answer (one to three small reads), and short for a caller that
	// could take a refusal to another daemon instead.
	tierWait = 2 * time.Second
	// tierWaiters is how many requests may wait at once. A waiting request keeps all it
	// carries in memory, up to 4 MiB of project, and there is no other limit on it yet: 600
	// of them held 2.4 GB, and with 16 the same 600 held 0.2 GB (client and server in one
	// process, 2026-12-25). The rest are refused at once and can be sent again.
	tierWaiters = 16
	// tierSpare is what a caller must have left after a full wait to still read the answer:
	// one whose own time ends first reads a timeout instead of a refusal that says nothing
	// ran. A judgment.
	tierSpare = time.Second
)

// Ready returns the provider's readiness: the standing answer, or the answer of the check
// in flight (starting one if none is), or an error if ctx ends first. A provider with
// nothing to check is ready.
func (s *SandboxService) Ready(ctx context.Context) error {
	done, err := s.askReady()
	if done == nil {
		return err
	}
	select {
	case <-done:
		c := &s.ready
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.err
	case <-ctx.Done():
		return fmt.Errorf("the request ended before the readiness check did: %w", ctx.Err())
	}
}

// askReady returns the standing answer, or the end of the check in flight, starting one if
// none is. It never waits.
func (s *SandboxService) askReady() (<-chan struct{}, error) {
	pf, ok := s.Sandbox.(sandbox.Preflighter)
	if !ok {
		return nil, nil
	}
	c := &s.ready
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have && time.Since(c.at) < readyWindow && (!c.known || s.Sandbox.IsolationClass() != sandbox.IsolationUnknown) {
		return nil, c.err
	}
	if c.flight == nil {
		c.flight = make(chan struct{})
		go c.run(pf, s.Sandbox.IsolationClass, c.flight)
	}
	return c.flight, nil
}

func (c *readyCache) run(pf sandbox.Preflighter, tier func() sandbox.IsolationClass, done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), readyBudget)
	defer cancel()
	var err error
	func() {
		// This goroutine is the daemon's, not a request's: a provider that panics in
		// Preflight is not ready, and must not take the daemon down.
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("the provider's readiness check panicked: %v", r)
			}
		}()
		err = pf.Preflight(ctx)
	}()
	c.mu.Lock()
	c.have, c.at, c.err, c.known, c.flight = true, time.Now(), err, tier() != sandbox.IsolationUnknown, nil
	c.mu.Unlock()
	close(done)
}

// tierFor is the provider's tier for a request whose floor is minimum. When the floor
// meets an unknown tier, the request first waits for the daemon's one shared check, at most
// tierWait, holding no place; the tier read after it decides. Past tierWaiters waiting
// requests, a request is answered with the tier as it is; so is one with too little of its
// own time left, which starts the check if none stands, for whoever asks next. That is known
// only of a request that states its limit (Connect-Timeout-Ms), as the Go client's do and the
// Python and TypeScript clients' do not: one of theirs with little time waits. This only
// opens the door: the provider makes a check of its own right before every run and every
// session open.
func (s *SandboxService) tierFor(ctx context.Context, minimum sandbox.IsolationClass) sandbox.IsolationClass {
	tier := s.Sandbox.IsolationClass()
	if tier != sandbox.IsolationUnknown || minimum == sandbox.IsolationUnknown {
		return tier
	}
	if end, ok := ctx.Deadline(); ok && time.Until(end) < tierWait+tierSpare {
		_, _ = s.askReady()
		return s.Sandbox.IsolationClass()
	}
	defer s.ready.waiting.Add(-1)
	if s.ready.waiting.Add(1) > tierWaiters {
		return s.Sandbox.IsolationClass()
	}
	ctx, cancel := context.WithTimeout(ctx, tierWait)
	defer cancel()
	_ = s.Ready(ctx) // why it failed is the log's and /readyz's; the caller reads the tier
	return s.Sandbox.IsolationClass()
}
