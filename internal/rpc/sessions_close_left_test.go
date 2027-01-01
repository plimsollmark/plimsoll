package rpc

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// leftClose has a close given up behind a kept call, still waiting for its turn.
func leftClose(t *testing.T) (svc *SandboxService, p *slowSessions, told, closed chan error, e *sessionEntry) {
	t.Helper()
	svc, p, told, id := leftBehind(t, true)
	ctx, giveUp := context.WithCancel(authenticatedContext("alice"))
	closed = make(chan error, 1)
	go func() { _, err := svc.CloseSession(ctx, closeReq(id)); closed <- err }()
	e, _ = svc.sessions.get(id, "alice")
	for deadline := time.Now().Add(5 * time.Second); len(e.waiting) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the close never waited")
		}
	}
	giveUp()
	return svc, p, told, closed, e
}

// The daemon's log says a session was closed, with its count, though the close's caller had
// gone. The provider's delete takes time, as every real one's does.
func TestAGivenUpCloseIsLogged(t *testing.T) {
	p := &slowSessions{Sessions: &sandboxtest.Sessions{HoldDeletes: true}, started: make(chan struct{}, 1), finish: make(chan struct{})}
	logs := &syncBuffer{}
	svc := NewSandboxService(p)
	svc.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	svc.Sessions = SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute, DiskBytes: 1 << 20, KeepRunning: true}
	ctx, leave := context.WithCancel(authenticatedContext("alice"))
	o, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	told, closed := make(chan error, 1), make(chan error, 1)
	call := callReq(o.Msg.GetSessionId(), "1")
	go func() { _, err := headRun(svc, ctx, call); told <- err }()
	p.begun(t, told)
	go func() { _, err := svc.CloseSession(ctx, closeReq(o.Msg.GetSessionId())); closed <- err }()
	e, _ := svc.sessions.get(o.Msg.GetSessionId(), "alice")
	for deadline := time.Now().Add(5 * time.Second); len(e.waiting) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the close never waited")
		}
	}
	leave()
	close(p.finish)
	ends(t, told)
	time.AfterFunc(100*time.Millisecond, p.Opened()[0].FinishDelete)
	ends(t, closed)
	<-e.gone
	if e.sess.Err() == nil {
		t.Fatal("the session is open")
	}
	if !strings.Contains(logs.String(), `"session closed"`) {
		t.Errorf("no \"session closed\" line for a close whose caller left; the log: %s", logs.String())
	}
}

// Ownership that moved while an abandoned close waited: the old owner's close is refused
// under the turn and the session stays open. A takeover cannot wait beside the close, so
// the generation is moved by hand.
func TestAGivenUpCloseSparesTheNewOwner(t *testing.T) {
	_, p, told, closed, e := leftClose(t)
	e.mu.Lock()
	e.generation++
	e.mu.Unlock()
	close(p.finish)
	ends(t, told)
	err := ends(t, closed)
	if _, marked := notDispatchedOf(err); connect.CodeOf(err) != connect.CodeFailedPrecondition || !marked || e.sess.Err() != nil {
		t.Fatalf("the old owner's close: %v; the session's end: %v", err, e.sess.Err())
	}
}

// While it waits, a second close, a takeover and a call are refused, not dispatched, and
// the abandoned close still happens.
func TestWhatAGivenUpCloseRefuses(t *testing.T) {
	svc, p, told, closed, e := leftClose(t)
	ctx := authenticatedContext("alice")
	_, err1 := svc.CloseSession(ctx, closeReq(e.id))
	_, err2 := svc.AttachSession(ctx, attachReq(e.fingerprint, 1, 0, ""))
	_, err3 := headRun(svc, ctx, callReq(e.id, "1"))
	for i, err := range []error{err1, err2, err3} {
		requireAttachRefusal(t, err, connect.CodeResourceExhausted, sandbox.RefusalCapacity)
		t.Logf("%d: %v", i, err)
	}
	if n := svc.sessions.openLocked("alice"); n != 1 {
		t.Errorf("%d open while the close waits, want 1", n)
	}
	close(p.finish)
	ends(t, told)
	ends(t, closed)
	<-e.gone
	if n := svc.sessions.openLocked("alice"); n != 0 {
		t.Errorf("%d open after the close, want 0: an entry kept for its count must take no place", n)
	}
}
