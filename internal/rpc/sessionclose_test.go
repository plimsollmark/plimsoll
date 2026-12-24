package rpc

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// suspendBudgetAtStart is the daemon's suspend budget as the package sets it, read before
// any test puts a short one in its place.
var suspendBudgetAtStart = sessionSuspendBudget

// The daemon's budget for an idle suspend sits above the bound every provider holds its
// own stop or pause under (sandbox.SuspendBound), by the stated margin, so a slow stop is
// the provider's to report and never the daemon's failed suspend, which closes the
// session. The budget is computed from the bound; this fails when a number typed in its
// place parts from it (hunt-quality-58).
func TestTheSuspendBudgetSitsAboveTheProvidersBound(t *testing.T) {
	if sessionSuspendMargin <= 0 || suspendBudgetAtStart != sandbox.SuspendBound+sessionSuspendMargin {
		t.Fatalf("the suspend budget is %s; want the providers' bound %s plus the margin %s", suspendBudgetAtStart, sandbox.SuspendBound, sessionSuspendMargin)
	}
}

// waitLog waits for want in log.
func waitLog(t *testing.T, log *lockedLog, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(log.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the log:\n%s", want, log.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// hangPauseSessions is the metered fake whose sessions' pauses hang for the whole budget
// they are given, as a provider's stop that is never answered does, and whose closes count
// themselves and how many got a context already spent.
type hangPauseSessions struct{ meteredSessions }

func (p *hangPauseSessions) OpenSession(ctx context.Context, o sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.meteredSessions.OpenSession(ctx, o)
	if err != nil {
		return nil, err
	}
	return &hangPauseSession{Session: s}, nil
}

type hangPauseSession struct {
	sandbox.Session
	mu            sync.Mutex
	closes, spent int
}

func (s *hangPauseSession) Suspend(ctx context.Context) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

func (s *hangPauseSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closes++
	if ctx.Err() != nil {
		s.spent++
	}
	return s.Session.Close(ctx)
}

func (s *hangPauseSession) counts() (closes, spent int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closes, s.spent
}

// The reviewer's case for hunt-quality-1: a paid session's idle pause hangs for its whole
// budget, and the caller's allowance cannot cover another idle period. The close gets a
// budget of its own, never the pause's spent one; the session ends, its calls are refused
// with nothing run, and the meter settles to what ran.
func TestAPauseThatHangsThenCannotPayIsClosedOnItsOwnBudget(t *testing.T) {
	oldPause := sessionSuspendBudget
	sessionSuspendBudget = 50 * time.Millisecond
	t.Cleanup(func() { sessionSuspendBudget = oldPause })
	svc, inner, ctx := meteredSessionService(190)
	svc.Sandbox = &hangPauseSessions{meteredSessions{inner}}
	var log lockedLog
	svc.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	clock := fixedSpendTestTime()
	svc.Spend.now = func() time.Time { return clock }
	open, err := svc.OpenSession(ctx, openReq()) // reserves 2 min + 1 min + 10 s = 190 s
	if err != nil {
		t.Fatal(err)
	}
	id := open.Msg.GetSessionId()
	claimSession(t, svc, ctx, id)
	e, _ := svc.sessions.get(id, "alice")
	clock = clock.Add(150 * time.Second) // 150 s ran: another 70 s does not fit in 190
	fireIdle(t, svc, e)
	waitGone(t, e, "the session that could neither pause nor pay")
	if closes, spent := e.sess.(*hangPauseSession).counts(); closes != 1 || spent != 0 {
		t.Fatalf("%d closes, %d of them with a spent context; want one, on a live context", closes, spent)
	}
	waitLog(t, &log, "session closed: it could not be suspended")
	if after, _ := svc.Spend.spent("alice"); e.paid.running() || after > 151 {
		t.Fatalf("after the end: meter running %v, %.0f s spent; want it stopped, charged the 150 s that ran", e.paid.running(), after)
	}
	_, err = headRun(svc, ctx, callReq(id, "1"))
	if _, marked := notDispatchedOf(err); !marked || inner.Opened()[0].Calls() != 0 {
		t.Fatalf("a call after the close: %v, %d ran; want refused, not dispatched, nothing run", err, inner.Opened()[0].Calls())
	}
}

// sessionSandbox is a provider that has sessions, as the tests below wrap one.
type sessionSandbox interface {
	sandbox.Sandbox
	sandbox.SessionProvider
}

// erringCloses wraps a provider's sessions so every Close reports an error. With ends
// set the session has ended all the same, as sandbox.Session requires; without it the
// provider breaks that rule and the session stays open.
type erringCloses struct {
	sessionSandbox
	ends  bool
	tries atomic.Int32
}

func (p *erringCloses) OpenSession(ctx context.Context, o sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.sessionSandbox.OpenSession(ctx, o)
	if err != nil {
		return nil, err
	}
	return &erringClose{Session: s, p: p}, nil
}

type erringClose struct {
	sandbox.Session
	p *erringCloses
}

func (s *erringClose) Close(ctx context.Context) error {
	s.p.tries.Add(1)
	if s.p.ends {
		_ = s.Session.Close(ctx)
	}
	return errors.New("the delete was not answered")
}

// erringPool is a provider with a pool whose members' closes are p's.
type erringPool struct {
	*sandboxtest.Pooled
	p *erringCloses
}

func (e *erringPool) OpenSession(ctx context.Context, o sandbox.SessionOptions) (sandbox.Session, error) {
	return e.p.OpenSession(ctx, o)
}

// kernelOver states the kernel tier for a provider whose sessions measure container.
type kernelOver struct{ sessionSandbox }

func (kernelOver) IsolationClass() sandbox.IsolationClass { return sandbox.IsolationKernel }

// The rule for a close, whoever asks for it (the caller, or the daemon by itself): the
// provider is asked once, the session is over, and an error the provider reports is
// logged with the reason for the close, never tried again.
func TestACloseIsTriedOnceAndEndsTheSession(t *testing.T) {
	const line = "a session's close reported an error; it is not tried again"
	open := func(t *testing.T, svc *SandboxService, ctx context.Context, req *connect.Request[plimsollv1.OpenSessionRequest]) *sessionEntry {
		t.Helper()
		o, err := svc.OpenSession(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := svc.sessions.get(o.Msg.GetSessionId(), "alice")
		return e
	}
	for _, tc := range []struct {
		why  string
		does func(t *testing.T, svc *SandboxService, ctx context.Context)
	}{
		{"caller", func(t *testing.T, svc *SandboxService, ctx context.Context) {
			e := open(t, svc, ctx, openReq())
			if _, err := svc.CloseSession(ctx, closeReq(e.id)); err != nil {
				t.Fatalf("a caller's close: %v; want the session closed", err)
			}
		}},
		{"unclaimed", func(t *testing.T, svc *SandboxService, ctx context.Context) {
			e := open(t, svc, ctx, openReq())
			fireIdle(t, svc, e)
			waitGone(t, e, "the unclaimed session")
		}},
		{"replaced", func(t *testing.T, svc *SandboxService, ctx context.Context) {
			svc.Sessions.MaxPerOwner = 1
			first := open(t, svc, ctx, ownerOpen("u1"))
			open(t, svc, ctx, ownerOpen("u1"))
			_, err := headRun(svc, ctx, callReq(first.id, "1"))
			if end, ok := endedAs(err); !ok || end != plimsollv1.SessionEnd_SESSION_END_REPLACED {
				t.Fatalf("a call on the replaced session: %v; want the end replaced", err)
			}
		}},
		{"below_floor", func(t *testing.T, svc *SandboxService, ctx context.Context) {
			req := openReq()
			req.Msg.MinimumIsolation = "kernel"
			svc.Sandbox = kernelOver{svc.Sandbox.(sessionSandbox)}
			if _, err := svc.OpenSession(ctx, req); err == nil {
				t.Fatal("an open below its floor answered")
			}
		}},
		{"pool_member", func(t *testing.T, svc *SandboxService, ctx context.Context) {
			pooled := sandboxtest.NewPooled(1)
			p := svc.Sandbox.(*erringCloses)
			p.sessionSandbox = pooled
			svc.Sandbox = &erringPool{Pooled: pooled, p: p}
			svc.Sessions.Pool = 1
			if !runCell(t, svc, ctx, cellRequest("1", true)).GetWarm() {
				t.Fatal("the cell ran fresh; want the pool's member")
			}
			waitClosed(t, pooled)
		}},
	} {
		t.Run(tc.why, func(t *testing.T) {
			svc, inner := sessionService()
			p := &erringCloses{sessionSandbox: inner, ends: true}
			svc.Sandbox = p
			var log lockedLog
			svc.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
			tc.does(t, svc, authenticatedContext("alice"))
			// The line is written after the provider's Close has returned, and a pool
			// member's close runs off the answer's path: wait for the line before reading.
			waitLog(t, &log, line)
			if n := p.tries.Load(); n != 1 {
				t.Fatalf("%d closes; want one", n)
			}
			if out := log.String(); strings.Count(out, line) != 1 || !strings.Contains(out, `"why":"`+tc.why+`"`) || !strings.Contains(out, "the delete was not answered") {
				t.Fatalf("want one line with the error, the reason %s:\n%s", tc.why, out)
			}
		})
	}
	// A provider that breaks the rule and leaves the session open is not asked again
	// either: the line says the session did not end.
	t.Run("a provider that leaves it open", func(t *testing.T) {
		svc, inner := sessionService()
		p := &erringCloses{sessionSandbox: inner}
		svc.Sandbox = p
		var log lockedLog
		svc.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
		e := open(t, svc, authenticatedContext("alice"), openReq())
		fireIdle(t, svc, e)
		if n := p.tries.Load(); n != 1 || !strings.Contains(log.String(), line) || !strings.Contains(log.String(), `"ended":false`) {
			t.Fatalf("%d closes; want one, and a line saying the session did not end:\n%s", n, log.String())
		}
	})
}

// panickingRuns is a provider whose every snippet panics, with a value made from what a
// run returned, as a provider's bug could.
type panickingRuns struct{ fakeSandbox }

func (*panickingRuns) RunJavaScript(context.Context, sandbox.Request) (sandbox.Result, error) {
	panic("output was guest-secret-7f3a")
}

// The reviewer's case for hunt-quality-3: a provider that panics in a single run. The run
// gets its failed audit line, marked as a panic with the panic's type and stack and
// never its value, runs_failed counts it, the caller gets an unmarked internal error with
// an ID, and the run's slot comes back.
func TestAProviderPanicInARunIsAuditedAndCounted(t *testing.T) {
	svc := NewSandboxService(&panickingRuns{})
	svc.Limiter = NewCodeLimiter(1, 1, Rate{}, Rate{})
	var log lockedLog
	svc.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx := authenticatedContext("alice")
	for i := 0; i < 2; i++ { // the second finds the one slot free again
		_, err := svc.Run(ctx, jsReq("1"))
		if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "internal error ") {
			t.Fatalf("run %d: %v; want internal error <id>", i, err)
		}
		if _, marked := notDispatchedOf(err); marked {
			t.Fatalf("run %d: marked not dispatched; the code may have run", i)
		}
	}
	if total, failed := svc.RunCounts(); total != 2 || failed != 2 {
		t.Fatalf("runs %d, failed %d; want both counted as failed", total, failed)
	}
	lines := log.String()
	if strings.Count(lines, `"msg":"code run failed"`) != 2 || !strings.Contains(lines, `"provider_panicked":true`) ||
		!strings.Contains(lines, `"panic_type":"string"`) || !strings.Contains(lines, "panickingRuns") {
		t.Fatalf("want two failed audit lines marked as panics, with the type and the stack:\n%s", lines)
	}
	if strings.Contains(lines, "guest-secret") {
		t.Fatalf("the panic's value reached the log:\n%s", lines)
	}
}

// kernelStated is a session provider that states the kernel tier while its sessions
// measure container.
type kernelStated struct{ meteredSessions }

func (kernelStated) IsolationClass() sandbox.IsolationClass { return sandbox.IsolationKernel }

// The reviewer's case for hunt-quality-4: an open whose session comes back below the
// request's floor is refused with the isolation refusal, not dispatched (an open carries
// no code), and the session is closed, its place, its slot and its paid time given back.
// The floor is the request's, or the daemon's own (SandboxService.Floor) for a request
// that names none.
func TestAnOpenBelowTheFloorIsRefusedAndClosed(t *testing.T) {
	t.Run("request", func(t *testing.T) { testAnOpenBelowTheFloor(t, false) })
	t.Run("daemon", func(t *testing.T) { testAnOpenBelowTheFloor(t, true) })
}

func testAnOpenBelowTheFloor(t *testing.T, daemonFloor bool) {
	svc, inner, ctx := meteredSessionService(1000)
	svc.Sandbox = kernelStated{meteredSessions{inner}}
	svc.Sessions.MaxSessions = 1
	svc.Limiter = NewCodeLimiter(1, 1, Rate{}, Rate{})
	clock := fixedSpendTestTime()
	svc.Spend.now = func() time.Time { return clock }
	req := openReq()
	if daemonFloor {
		svc.Floor = sandbox.IsolationKernel
	} else {
		req.Msg.MinimumIsolation = "kernel"
	}
	_, err := svc.OpenSession(ctx, req)
	if reason, marked := notDispatchedOf(err); connect.CodeOf(err) != connect.CodeFailedPrecondition || !marked ||
		reason != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ISOLATION {
		t.Fatalf("an open whose session measures container under a kernel floor: %v; want failed precondition, not dispatched, isolation", err)
	}
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("%v; want ErrInsufficientIsolation", err)
	}
	fake := inner.Opened()[0]
	select {
	case <-fake.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the session below the floor was not closed")
	}
	// The meter settles once the sandbox is gone, on the goroutine that waits for it.
	deadline := time.Now().Add(5 * time.Second)
	for spent, _ := svc.Spend.spent("alice"); spent > 1; spent, _ = svc.Spend.spent("alice") {
		if time.Now().After(deadline) {
			t.Fatalf("%.0f s spent; want the open's reservation given back", spent)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The place and the slot came back: the only place, and the only slot, take a new open
	// (one the floor lets through).
	svc.Floor = sandbox.IsolationUnknown
	for {
		if _, err = svc.OpenSession(ctx, openReq()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("an open after the refused one: %v; want its place and slot free", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// givenUpSessions opens sessions its caller has given up on by the time they open, and
// whose closes honor their context (hangPauseSession's Close).
type givenUpSessions struct {
	meteredSessions
	cancelCaller context.CancelFunc
}

func (p *givenUpSessions) OpenSession(ctx context.Context, o sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.meteredSessions.OpenSession(ctx, o)
	if err != nil {
		return nil, err
	}
	p.cancelCaller()
	return &hangPauseSession{Session: s}, nil
}

// An open whose caller gave up while its sandbox opened closes the session on a context
// of its own, not the caller's canceled one, so a provider whose close honors its
// context closes it at the first try.
func TestAnOpenItsCallerGaveUpOnIsClosedOnALiveContext(t *testing.T) {
	svc, inner, base := meteredSessionService(1000)
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	svc.Sandbox = &givenUpSessions{meteredSessions: meteredSessions{inner}, cancelCaller: cancel}
	if _, err := svc.OpenSession(ctx, openReq()); err == nil {
		t.Fatal("an open its caller gave up on answered")
	}
	fake := inner.Opened()[0]
	if fake.Err() == nil {
		t.Fatal("the session its caller gave up on is still open after the open returned")
	}
}
