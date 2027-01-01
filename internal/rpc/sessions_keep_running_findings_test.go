package rpc

import (
	"context"
	"testing"
	"time"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// leftBehind opens one session for owner "u" at MaxPerOwner 1, has its call's caller leave,
// and gives the service back with that call still in the state the switch leaves it.
func leftBehind(t *testing.T, keep bool) (*SandboxService, *slowSessions, chan error, string) {
	t.Helper()
	p := &slowSessions{Sessions: &sandboxtest.Sessions{}, started: make(chan struct{}, 4), finish: make(chan struct{})}
	svc := NewSandboxService(p)
	svc.Sessions = SessionConfig{MaxSessions: 4, MaxPerOwner: 1, Lifetime: time.Minute, IdleTimeout: time.Minute, DiskBytes: 1 << 20, KeepRunning: keep}
	ctx := authenticatedContext("alice")
	r := openReq()
	r.Msg.Owner = "u"
	o, err := svc.OpenSession(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	call := callReq(o.Msg.GetSessionId(), "1")
	call.Msg.Head = &plimsollv1.SessionCheckpoint{Generation: 1}
	callerCtx, leave := context.WithCancel(ctx)
	told := make(chan error, 1)
	go func() { _, err := svc.SessionRun(callerCtx, call); told <- err }()
	p.begun(t, told)
	leave()
	return svc, p, told, o.Msg.GetSessionId()
}

// At an owner's cap, a call its caller left used to end at once, so the owner's next open
// replaced the session. With the switch on the owner is refused until the kept call ends.
func TestKeptCallLocksItsOwnerOut(t *testing.T) {
	for _, keep := range []bool{false, true} {
		svc, p, told, _ := leftBehind(t, keep)
		if !keep {
			ends(t, told)
		}
		r := openReq()
		r.Msg.Owner = "u"
		_, err := svc.OpenSession(authenticatedContext("alice"), r)
		t.Logf("switch %t: the owner's next open: %v", keep, err)
		if refusedCapacity(err) != keep {
			t.Errorf("switch %t: %v", keep, err)
		}
		close(p.finish)
		if keep {
			ends(t, told)
		}
	}
}

// A close whose caller gives up behind a kept call still closes the session when that call
// ends, and a close sent again collects its count. The daemon's end gives the wait up.
func TestCloseGivenUpBehindAKeptCallStillCloses(t *testing.T) {
	for _, stop := range []bool{false, true} {
		svc, p, told, id := leftBehind(t, true)
		calls, end := context.WithCancel(context.Background())
		defer end()
		svc.Calls = calls
		ctx, giveUp := context.WithCancel(authenticatedContext("alice"))
		closed := make(chan error, 1)
		go func() { _, err := svc.CloseSession(ctx, closeReq(id)); closed <- err }()
		e, _ := svc.sessions.get(id, "alice")
		for deadline := time.Now().Add(5 * time.Second); len(e.waiting) == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the close never waited for the kept call")
			}
		}
		giveUp()
		if stop {
			end()
			if err := ends(t, closed); err == nil {
				t.Error("a close still waiting at the daemon's stop answered")
			}
			close(p.finish)
			ends(t, told)
			continue
		}
		select {
		case err := <-closed:
			t.Fatalf("the close ended with its caller: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		close(p.finish)
		ends(t, told)
		ends(t, closed)
		if e.sess.Err() == nil {
			t.Fatal("the session is still open after the kept call ended")
		}
		r, err := svc.CloseSession(authenticatedContext("alice"), closeReq(id))
		if err != nil || r.Msg.GetCalls() != 1 {
			t.Fatalf("a close sent again: %v, %v; want the count of one call", r, err)
		}
	}
}

// On a provider billed by the second, a kept call holds exactly what it would with its
// caller waiting, and gives it back at the end.
func TestKeptCallHoldsItsPaidTime(t *testing.T) {
	p := &slowSessions{Sessions: &sandboxtest.Sessions{}, started: make(chan struct{}, 4), finish: make(chan struct{})}
	svc, _, ctx := meteredSessionService(1000)
	svc.Sandbox = struct {
		*slowSessions
		meteredTeardownOnly
	}{p, meteredTeardownOnly{}}
	svc.Sessions.KeepRunning = true
	o, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	callerCtx, leave := context.WithCancel(ctx)
	call := timedCall(o.Msg.GetSessionId(), 200000)
	call.Msg.Head = &plimsollv1.SessionCheckpoint{Generation: 1}
	told := make(chan error, 1)
	go func() { _, err := svc.SessionRun(callerCtx, call); told <- err }()
	p.begun(t, told)
	leave()
	// fixed-wait: a look for something that must not happen, the hold shrinking as the caller leaves
	time.Sleep(50 * time.Millisecond)
	if a, _ := svc.Spend.spent("alice"); a < 270 || a > 271 {
		t.Errorf("held while kept: %v, want 270 (200 s, the idle minute, 10 s)", a)
	}
	close(p.finish)
	ends(t, told)
	e, _ := svc.sessions.get(o.Msg.GetSessionId(), "alice")
	fireIdle(t, svc, e)
	if a, _ := svc.Spend.spent("alice"); a > 1 || e.paid.running() {
		t.Errorf("after the suspend: %v, running %v", a, e.paid.running())
	}
}

type meteredTeardownOnly struct{}

func (meteredTeardownOnly) BillingTeardown() time.Duration { return 10 * time.Second }
