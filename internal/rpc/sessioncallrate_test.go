package rpc

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/withheld"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// The daemon's defaults (cmd/plimsolld pins them: TestLoadLimiterConfigDefaults): 30
// starts a minute with a burst of 30, and 600 session calls a minute with a burst of 60.
var (
	defaultRuns  = Rate{PerMin: 30, Burst: 30}
	defaultCalls = Rate{PerMin: 600, Burst: 60}
)

// testClock is a clock a test moves by hand, for the limiter's buckets.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// runsAndSessions is the session fake that also answers a fresh snippet, so one service
// takes runs and session calls.
type runsAndSessions struct{ *sandboxtest.Sessions }

func (r runsAndSessions) RunJavaScript(context.Context, sandbox.Request) (sandbox.Result, error) {
	return sandbox.Result{Sandbox: r.Name(), Isolation: r.IsolationClass()}, nil
}

// rateService is sessionService over runsAndSessions.
func rateService() *SandboxService {
	svc, p := sessionService()
	svc.Sandbox = runsAndSessions{p}
	return svc
}

// limiterAt is a limiter with the given rates on a clock the test moves.
func limiterAt(runs, calls Rate) (*CodeLimiter, *testClock) {
	l := NewCodeLimiter(10, 10, runs, calls)
	c := &testClock{t: time.Unix(1_000_000, 0)}
	l.now = c.now
	return l, c
}

// requireRateRefusal fails unless err is a rate refusal, marked not dispatched with
// reason capacity and limit rate, whose text names what it limits and whose detail states
// a wait.
func requireRateRefusal(t *testing.T, err error, names string) {
	t.Helper()
	if err == nil {
		t.Fatalf("admitted; want a rate refusal naming %q", names)
	}
	if reason, marked := notDispatchedOf(err); !marked || reason != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_CAPACITY {
		t.Fatalf("%v: want it marked not dispatched, reason capacity", err)
	}
	if got := wireLimit(err); got != plimsollv1.CapacityLimit_CAPACITY_LIMIT_RATE {
		t.Fatalf("%v: states limit %v, want rate", err, got)
	}
	if !strings.Contains(err.Error(), names) {
		t.Fatalf("%v: does not name %q", err, names)
	}
	// Every rate refusal states when the caller's next token comes (queue item 26).
	if wait, ok := retryAfterOf(t, err); !ok || wait <= 0 {
		t.Fatalf("%v: states no wait until the next token (%v, %v)", err, wait, ok)
	}
}

// A closed loop through one session, at the competition kit's pace (about 400 calls a
// minute) and just under the limit (590), for two minutes each under the daemon's
// defaults: every call is admitted, though the rate of starts is 30 a minute. Under a
// single bucket the loop stopped at its 30th call (queue item 21, 2026-12-10).
func TestASessionLoopPastTheRunRateIsAdmitted(t *testing.T) {
	for _, perMin := range []int{400, 590} {
		svc, _ := sessionService()
		l, clock := limiterAt(defaultRuns, defaultCalls)
		svc.Limiter = l
		ctx := authenticatedContext("alice")
		open, err := svc.OpenSession(ctx, openReq())
		if err != nil {
			t.Fatal(err)
		}
		id := open.Msg.GetSessionId()
		step := time.Minute / time.Duration(perMin)
		for i := range 2 * perMin {
			clock.advance(step)
			if _, err := headRun(svc, ctx, callReq(id, "1")); err != nil {
				t.Fatalf("%d a minute: call %d refused: %v", perMin, i+1, err)
			}
		}
		if st := l.Stats(); st.RateLimited != 0 || st.SessionCallsLimited != 0 {
			t.Fatalf("%d a minute: shed %+v", perMin, st)
		}
	}
}

// More session calls at once than the burst: the first 60 are admitted, the 61st is
// refused as a rate refusal naming session calls, and not chained; another caller's
// calls are its own.
func TestSessionCallsPastTheBurstAreRefused(t *testing.T) {
	svc, _ := sessionService()
	l, _ := limiterAt(defaultRuns, defaultCalls)
	svc.Limiter = l
	ctx := authenticatedContext("alice")
	open, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	id := open.Msg.GetSessionId()
	for i := range 60 {
		if _, err := headRun(svc, ctx, callReq(id, "1")); err != nil {
			t.Fatalf("call %d within the burst refused: %v", i+1, err)
		}
	}
	_, err = headRun(svc, ctx, callReq(id, "1"))
	requireRateRefusal(t, err, "600 session calls/min per caller")
	if got := headOf(svc, id).GetCalls(); got != 60 {
		t.Fatalf("the session's chain counts %d calls, want the 60 admitted", got)
	}
	bob := authenticatedContext("bob")
	other, err := svc.OpenSession(bob, openReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := headRun(svc, bob, callReq(other.Msg.GetSessionId(), "1")); err != nil {
		t.Fatalf("another caller's session call was refused: %v", err)
	}
}

// Fresh runs keep their own limit: the session's open takes one start, 29 runs take the
// rest, the 30th run is refused as a rate refusal naming runs, a second open is refused
// too, and the session's calls are still admitted, having spent none of the starts.
func TestFreshRunsKeepTheirOwnLimit(t *testing.T) {
	svc := rateService()
	l, _ := limiterAt(defaultRuns, defaultCalls)
	svc.Limiter = l
	ctx := authenticatedContext("alice")
	open, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 29 {
		if _, err := snippet(svc, ctx, "1"); err != nil {
			t.Fatalf("run %d refused: %v", i+1, err)
		}
	}
	_, err = snippet(svc, ctx, "1")
	requireRateRefusal(t, err, "30 runs/min per caller")
	_, err = svc.OpenSession(ctx, openReq())
	requireRateRefusal(t, err, "30 runs/min per caller")
	for i := range 60 {
		if _, err := headRun(svc, ctx, callReq(open.Msg.GetSessionId(), "1")); err != nil {
			t.Fatalf("session call %d refused after the starts were spent: %v", i+1, err)
		}
	}
}

// A call naming a session the caller does not hold is refused before admission and
// spends no token: on a rate of one session call a minute, a hundred calls to unknown
// IDs leave the one token for the real call.
func TestAnUnknownSessionSpendsNoToken(t *testing.T) {
	svc, _ := sessionService()
	l, _ := limiterAt(Rate{PerMin: 1, Burst: 1}, Rate{PerMin: 1, Burst: 1})
	svc.Limiter = l
	ctx := authenticatedContext("alice")
	open, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		req := callReq("no-such-session", "1")
		req.Msg.Head = &plimsollv1.SessionCheckpoint{Generation: 1}
		if _, err := svc.SessionRun(ctx, req); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("a call to an unknown session: %v; want NotFound", err)
		}
	}
	if _, err := headRun(svc, ctx, callReq(open.Msg.GetSessionId(), "1")); err != nil {
		t.Fatalf("the real call after the unknown ones was refused: %v", err)
	}
}

// The ship scan takes its token from the bucket of the call's kind, once: a scanned
// session call spends a session-call token and no start, and a scanned run a start and
// no session call. With one start and one session call a minute, the open, one scanned
// call and one scanned run are all admitted (each from its own bucket); a second scanned
// call is then refused naming session calls, before it is scanned.
func TestShipScanChargesTheBucketOfTheCallsKind(t *testing.T) {
	set := withheldSetOf(t, withheld.ModeRefuse, nil,
		withheldValue(heldOutSeed, "seeds.txt:3", ""),
		withheldValue(hiddenAnswer, "answers.txt:1", withheld.ModeAudit))
	svc := rateService()
	svc.Withheld = set
	l, _ := limiterAt(Rate{PerMin: 2, Burst: 2}, Rate{PerMin: 1, Burst: 1})
	svc.Limiter = l
	ctx := authenticatedContext("agent-harness")
	open, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	id := open.Msg.GetSessionId()
	if _, err := headRun(svc, ctx, callReq(id, "console.log(1)")); err != nil {
		t.Fatalf("a scanned session call on its one token: %v", err)
	}
	if _, err := snippet(svc, ctx, "console.log(1)"); err != nil {
		t.Fatalf("a scanned run on the second start (the session call spent none): %v", err)
	}
	_, err = headRun(svc, ctx, callReq(id, "print("+hiddenAnswer+")"))
	requireRateRefusal(t, err, "1 session calls/min per caller")
	_, err = snippet(svc, ctx, "console.log(1)")
	requireRateRefusal(t, err, "2 runs/min per caller")
	if st := l.Stats(); st.SessionCallsLimited != 1 || st.RateLimited != 1 {
		t.Fatalf("shed %+v; want one session call and one start", st)
	}
}
