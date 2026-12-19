package rpc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// bucket is a per-principal token bucket: tokens refill continuously at
// refillPerSec up to a capacity (burst), so the enforced start-rate is smooth with
// an explicit, tunable burst — unlike a fixed window, which lets a caller fire a
// full window's worth at the end of one window and again right after it resets
// (~2× the intended rate in a sub-second span).
type bucket struct {
	tokens float64
	last   time.Time
}

// Bucket names which of a caller's two rates a token is charged to.
type Bucket int

const (
	// Runs is SANDBOX_RATE_PER_MIN: a fresh run, a session's open and an attach, each of
	// which starts or takes over a sandbox.
	Runs Bucket = iota
	// SessionCalls is SANDBOX_SESSION_CALLS_PER_MIN: a call into an open session (a cell,
	// a file call, a snippet or a project), which reuses a sandbox already made, so it
	// costs the host a few times less than a run and a closed loop through a session
	// makes hundreds a minute (docs/sessions.md, "The rate of session calls").
	SessionCalls
)

// Rate is one per-caller token bucket's setting: PerMin tokens a minute sustained (<=0
// disables it) and a capacity of Burst (<=0 means PerMin, one minute's allowance).
type Rate struct {
	PerMin int
	Burst  int
}

// rate is one token bucket per principal, refilled continuously.
type rate struct {
	perMin   int     // sustained tokens/min per principal (<=0 = no limit)
	burst    float64 // token-bucket capacity
	refill   float64 // tokens per second (perMin/60)
	what     string  // what a token pays for, in the refusal's text
	buckets  map[string]*bucket
	lastTrim time.Time
}

// EffectiveBurst is the bucket's capacity as the limiter holds it: Burst, or PerMin when
// Burst is not positive. A startup line that shows a burst shows this one.
func (r Rate) EffectiveBurst() int {
	if r.Burst <= 0 {
		return r.PerMin
	}
	return r.Burst
}

func newRate(r Rate, what string) rate {
	return rate{perMin: r.PerMin, burst: float64(r.EffectiveBurst()), refill: float64(r.PerMin) / 60.0, what: what, buckets: make(map[string]*bucket)}
}

// CodeLimiter is admission control for sandbox runs. It sheds load (never queues)
// so a flood cannot pile up goroutines or containers, and enforces four
// independent limits so no single principal can monopolize the shared pool:
//
//   - a GLOBAL concurrency cap (total in-flight runs);
//   - a PER-PRINCIPAL concurrency cap (in-flight runs for one key), so one caller
//     holding long-lived runs cannot starve everyone else out of the global pool;
//   - a PER-PRINCIPAL rate of starts (token bucket: runs, session opens, attaches);
//   - a PER-PRINCIPAL rate of session calls (a token bucket of its own), so a closed
//     loop through one kept sandbox is not held to the rate of starting sandboxes, and
//     its calls do not spend the caller's starts.
type CodeLimiter struct {
	sem    chan struct{} // global concurrency
	perKey int           // max in-flight per principal (<=0 = only the global cap)

	mu       sync.Mutex
	inflight map[string]int   // in-flight runs per key
	runs     rate             // Runs
	calls    rate             // SessionCalls
	now      func() time.Time // the buckets' clock: time.Now, a test's own

	// observability counters (design-review #9): why load was shed.
	atCapacity   atomic.Int64 // global pool full
	perKeyFull   atomic.Int64 // per-principal concurrency cap hit
	rateLimited  atomic.Int64 // per-principal rate of starts exceeded
	callsLimited atomic.Int64 // per-principal rate of session calls exceeded
}

// NewCodeLimiter builds a limiter.
//
//	maxConcurrent: global in-flight cap (clamped to >=1).
//	perKeyConcurrent: max in-flight per principal (<=0 disables the per-key cap).
//	runs: the per-principal rate of starts (Runs).
//	calls: the per-principal rate of session calls (SessionCalls).
func NewCodeLimiter(maxConcurrent, perKeyConcurrent int, runs, calls Rate) *CodeLimiter {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &CodeLimiter{
		sem:      make(chan struct{}, maxConcurrent),
		perKey:   perKeyConcurrent,
		inflight: make(map[string]int),
		runs:     newRate(runs, "runs"),
		calls:    newRate(calls, "session calls"),
		now:      time.Now,
	}
}

// Acquire reserves a slot for key and charges one run to its rate of starts. The
// returned release func must be called when the run finishes. On any limit it returns
// a connect ResourceExhausted error and reserves nothing (all partial reservations
// are rolled back).
func (l *CodeLimiter) Acquire(_ context.Context, key string) (func(), error) {
	return l.acquire(key, true)
}

// Hold reserves a slot for key without charging a rate: a session holds one
// while its sandbox is running, between calls as well as during them, and each
// call is charged separately (Charge).
func (l *CodeLimiter) Hold(key string) (func(), error) {
	return l.acquire(key, false)
}

// Charge charges one token of key's rate b, without a slot: a session's open that
// takes over a slot (Runs), an attach (Runs), a call in a session whose slot is
// already held (SessionCalls), or the ship scan before it reads a call (the call's
// own bucket).
func (l *CodeLimiter) Charge(key string, b Bucket) error {
	r, shed := &l.runs, &l.rateLimited
	if b == SessionCalls {
		r, shed = &l.calls, &l.callsLimited
	}
	if r.perMin <= 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if wait, ok := r.takeTokenLocked(key, l.now()); !ok {
		shed.Add(1)
		return r.refusal(wait)
	}
	return nil
}

// refusal is a spent rate's answer: capacity, limit rate, whichever bucket is spent, so
// a client handles both alike; the text names the bucket, and the answer states wait,
// the time until the caller's next token (refuseRate).
func (r *rate) refusal(wait time.Duration) error {
	return refuseRate(wait, fmt.Errorf("rate limit: %d %s/min per caller", r.perMin, r.what))
}

func (l *CodeLimiter) acquire(key string, charge bool) (func(), error) {
	// 1) Global concurrency: shed immediately if the pool is full.
	select {
	case l.sem <- struct{}{}:
	default:
		l.atCapacity.Add(1)
		return nil, refuseCapacity(sandbox.CapacityRuns, errors.New("sandbox is at capacity, retry shortly"))
	}

	// 2+3) Per-principal concurrency and rate, under one lock so the decision is
	// consistent. On failure, give the global slot back before returning.
	l.mu.Lock()
	if l.perKey > 0 && l.inflight[key] >= l.perKey {
		l.mu.Unlock()
		<-l.sem
		l.perKeyFull.Add(1)
		return nil, refuseCapacity(sandbox.CapacityCallerRuns, fmt.Errorf("per-caller concurrency limit reached (%d in flight)", l.perKey))
	}
	if charge && l.runs.perMin > 0 {
		if wait, ok := l.runs.takeTokenLocked(key, l.now()); !ok {
			l.mu.Unlock()
			<-l.sem
			l.rateLimited.Add(1)
			return nil, l.runs.refusal(wait)
		}
	}
	l.inflight[key]++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if l.inflight[key] > 1 {
				l.inflight[key]--
			} else {
				delete(l.inflight, key) // don't leak a key once it has no runs
			}
			l.mu.Unlock()
			<-l.sem
		})
	}, nil
}

// takeTokenLocked refills key's bucket for the elapsed time and consumes one token,
// reporting whether a token was available; when none was, wait is the time until one
// is, rounded up to the millisecond (waitForToken). Caller holds the limiter's mu.
func (r *rate) takeTokenLocked(key string, now time.Time) (wait time.Duration, ok bool) {
	if now.Sub(r.lastTrim) > time.Minute { // occasionally evict full, idle buckets
		for k, b := range r.buckets {
			// Recreating a bucket starts it at a full burst. Only evict when the
			// existing bucket would also be full now; otherwise eviction would grant
			// a partially-refilled caller extra tokens merely for being idle.
			refilled := b.tokens + now.Sub(b.last).Seconds()*r.refill
			if now.Sub(b.last) > 2*time.Minute && refilled >= r.burst {
				delete(r.buckets, k)
			}
		}
		r.lastTrim = now
	}

	b := r.buckets[key]
	if b == nil {
		b = &bucket{tokens: r.burst, last: now}
		r.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * r.refill
	if b.tokens > r.burst {
		b.tokens = r.burst
	}
	b.last = now
	if b.tokens < 1 {
		return waitForToken(1-b.tokens, r.refill), false
	}
	b.tokens--
	return 0, true
}

// waitForToken is how long a bucket refilling at refill tokens a second takes to gain
// short tokens, rounded up to the millisecond and at least one, so a caller that waits
// exactly this long finds its token (never a millisecond short, which would cost it
// another refusal). The tolerance of a nanosecond keeps a float's last bit from turning
// an exact 100 ms into 101.
func waitForToken(short, refill float64) time.Duration {
	ms := math.Ceil(short/refill*1000 - 1e-6)
	if ms < 1 {
		ms = 1
	}
	return time.Duration(ms) * time.Millisecond
}

// Stats is a snapshot of shed-load counters for metrics/observability.
type Stats struct {
	AtCapacity  int64 // runs shed because the global pool was full
	PerKeyFull  int64 // runs shed because a caller hit its concurrency cap
	RateLimited int64 // starts shed because a caller exceeded its rate of starts
	// SessionCallsLimited: session calls shed because a caller exceeded its rate of them.
	SessionCallsLimited int64
	InFlight            int64 // runs currently holding a global slot
}

// Stats returns the current shed-load counters and in-flight count.
func (l *CodeLimiter) Stats() Stats {
	return Stats{
		AtCapacity:          l.atCapacity.Load(),
		PerKeyFull:          l.perKeyFull.Load(),
		RateLimited:         l.rateLimited.Load(),
		SessionCallsLimited: l.callsLimited.Load(),
		InFlight:            int64(len(l.sem)),
	}
}
