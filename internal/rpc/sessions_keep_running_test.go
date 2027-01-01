package rpc

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/grants"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// slowSessions hands out sessions whose snippets say that they started, then run until
// finish closes or their context ends, as a provider's do.
type slowSessions struct {
	*sandboxtest.Sessions
	started chan struct{}
	finish  chan struct{}
}

func (p *slowSessions) OpenSession(ctx context.Context, opts sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.Sessions.OpenSession(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &slowSession{Session: s, p: p}, nil
}

type slowSession struct {
	sandbox.Session
	p *slowSessions
}

// begun waits for a call to reach the provider: 5 s at most, the limit ends uses. A call
// that ended first (one refused before it ran) fails the test with what it was told, where a
// wait without a limit hung the package.
func (p *slowSessions) begun(t *testing.T, told <-chan error) {
	t.Helper()
	select {
	case <-p.started:
	case err := <-told:
		t.Fatalf("the call ended before it reached the provider: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not reach the provider within 5 s")
	}
}

func (s *slowSession) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	s.p.started <- struct{}{}
	select {
	case <-s.p.finish:
		return s.Session.RunJavaScript(ctx, req)
	case <-ctx.Done():
		return sandbox.Result{}, ctx.Err()
	}
}

// keepRunningCall opens a session on a daemon with the switch as given, sends one slow
// snippet, and has its caller leave once the code runs. It returns what the leaving caller
// was told, on a channel, and an attach that names the call.
func keepRunningCall(t *testing.T, keep bool, setup func(*SandboxService), profile string) (*slowSessions, chan error, func() (*connect.Response[plimsollv1.AttachSessionResponse], error)) {
	t.Helper()
	p := &slowSessions{Sessions: &sandboxtest.Sessions{}, started: make(chan struct{}, 4), finish: make(chan struct{})}
	svc := NewSandboxService(p)
	svc.Sessions = SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute, DiskBytes: 1 << 20,
		KeptAnswerBytes: 1 << 20, KeptAnswersTotalBytes: 1 << 20, KeepRunning: keep}
	if setup != nil {
		setup(svc)
	}
	ctx := authenticatedContext("alice")
	o, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	call := callReq(o.Msg.GetSessionId(), "1")
	call.Msg.GetJavascript().GrantProfile = profile
	call.Msg.Head = &plimsollv1.SessionCheckpoint{Generation: 1}
	callerCtx, leave := context.WithCancel(ctx)
	defer leave()
	told := make(chan error, 1)
	go func() { _, err := svc.SessionRun(callerCtx, call); told <- err }()
	p.begun(t, told)
	leave()
	return p, told, func() (*connect.Response[plimsollv1.AttachSessionResponse], error) {
		return svc.AttachSession(ctx, lostAttachReq(o.Msg.GetSession(), 1, 0, "", record.SessionRunRequestDigest(call.Msg)))
	}
}

func ends(t *testing.T, told chan error) error {
	t.Helper()
	select {
	case err := <-told:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the call never ended")
		return nil
	}
}

// stillRuns fails the test when the call ends within a moment of its caller leaving.
func stillRuns(t *testing.T, told chan error) {
	t.Helper()
	select {
	case err := <-told:
		t.Fatalf("the call ended with its caller: %v", err)
	case <-time.After(100 * time.Millisecond): // fixed-wait: a look for something that must not happen
	}
}

// With the switch on, a call whose caller left runs to its end, and a takeover that names it
// waits for that end and gets the record and the answer.
func TestKeepRunningCallOutlivesItsCaller(t *testing.T) {
	p, told, attach := keepRunningCall(t, true, nil, "")
	stillRuns(t, told)
	type taken struct {
		resp *connect.Response[plimsollv1.AttachSessionResponse]
		err  error
	}
	got := make(chan taken, 1)
	go func() { r, err := attach(); got <- taken{r, err} }()
	close(p.finish)
	if err := ends(t, told); err != nil {
		t.Fatalf("the kept call: %v", err)
	}
	a := <-got
	if a.err != nil {
		t.Fatal(a.err)
	}
	if out := string(a.resp.Msg.GetLostAnswer().GetJavascript().GetStdout()); out != "x" || a.resp.Msg.GetLostRecord().GetResultSha256() == "" {
		t.Fatalf("the takeover got the answer %q and the record %v", out, a.resp.Msg.GetLostRecord())
	}
}

// Off, which is the default, a caller that leaves stops its call.
func TestWithoutKeepRunningACallEndsWithItsCaller(t *testing.T) {
	_, told, attach := keepRunningCall(t, false, nil, "")
	if err := ends(t, told); connect.CodeOf(err) != connect.CodeCanceled {
		t.Fatalf("told %v, want canceled", err)
	}
	a, err := attach()
	if err != nil || a.Msg.GetLostRecord().GetUnanswered() != "canceled" {
		t.Fatalf("the takeover: %v, %v; want a record that says canceled", a, err)
	}
}

// A call that selects a grant profile ends with its caller, switch or no switch: it could
// go on spending at an outside service with nobody waiting.
func TestKeepRunningNeverKeepsAGrantedCall(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-xyz-1")
	path := filepath.Join(t.TempDir(), "grants.json")
	if err := os.WriteFile(path, []byte(`{"profiles":{"shared":{"base_url":"https://hue.internal","allow":["GET /v1/lights"],"allowed_callers":["alice"],"token":{"type":"static","env":"HUE_TOKEN"},"allow_in_sessions":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := grants.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	_, told, _ := keepRunningCall(t, true, func(s *SandboxService) { s.Grants = reg }, "shared")
	if err := ends(t, told); connect.CodeOf(err) != connect.CodeCanceled {
		t.Fatalf("told %v, want canceled", err)
	}
}

// The daemon's own stop ends a kept call: it cancels the context every call comes from.
func TestKeepRunningCallEndsWithTheDaemon(t *testing.T) {
	calls, stop := context.WithCancel(context.Background())
	defer stop()
	_, told, _ := keepRunningCall(t, true, func(s *SandboxService) { s.Calls = calls }, "")
	stillRuns(t, told)
	stop()
	if err := ends(t, told); connect.CodeOf(err) != connect.CodeCanceled {
		t.Fatalf("told %v, want canceled", err)
	}
}

// A caller that leaves while its call waits for the session's turn runs nothing.
func TestKeepRunningNeedsTheTurn(t *testing.T) {
	svc, p := sessionService()
	svc.Sessions.KeepRunning = true
	ctx := authenticatedContext("alice")
	o, err := svc.OpenSession(ctx, openReq())
	if err != nil {
		t.Fatal(err)
	}
	e, _ := svc.sessions.get(o.Msg.GetSessionId(), auditCaller(ctx))
	e.turn <- struct{}{} // a long call holds the turn
	callerCtx, leave := context.WithCancel(ctx)
	told := make(chan error, 1)
	go func() { _, err := headRun(svc, callerCtx, callReq(o.Msg.GetSessionId(), "1")); told <- err }()
	for deadline := time.Now().Add(3 * time.Second); len(e.waiting) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the call never queued")
		}
	}
	leave()
	wantNotDispatched(t, "a caller gone before its turn", ends(t, told), plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_CAPACITY)
	<-e.turn
	if n := p.Opened()[0].Calls(); n != 0 {
		t.Fatalf("%d calls ran", n)
	}
}
