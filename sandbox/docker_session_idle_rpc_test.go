package sandbox_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The tests here are the daemon's own idle handling on real docker: the RPC handler over the
// docker provider, driven over HTTP, with the shortest idle timeout the daemon takes (one
// second). Nothing in them calls the provider's Suspend: the daemon's registry does, when a
// session's idle timeout passes, and the tests watch docker and the daemon's log for it.
// Times are the daemon's own, from its log: a call's audit line is written as the call
// ends, just before the daemon sets the session's next idle deadline, and a suspend's line
// once the pause is done. So a suspend line less than an idle timeout after the session's
// last call line is a suspend that came early, with no allowance for a test's own clock.

// dockerIdleTimeout is the idle timeout of the daemons below: the shortest a caller may ask.
const dockerIdleTimeout = time.Second

// idleLog is the daemon's log as these tests read it: each line's message, the session it
// names, and when it was written.
type idleLog struct {
	mu    sync.Mutex
	lines []idleLine
}

type idleLine struct {
	at      time.Time
	message string
	session string // the session's fingerprint
	holds   bool   // "session suspended": the suspended sandbox still holds its memory
}

func (l *idleLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *idleLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *idleLog) WithGroup(string) slog.Handler            { return l }

func (l *idleLog) Handle(_ context.Context, r slog.Record) error {
	line := idleLine{at: r.Time, message: r.Message} // the moment the daemon logged it
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "session":
			line.session = a.Value.String()
		case "holds_memory":
			line.holds, _ = a.Value.Any().(bool)
		}
		return true
	})
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	return nil
}

// said returns the lines with message that name session, oldest first.
func (l *idleLog) said(message, session string) []idleLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []idleLine
	for _, line := range l.lines {
		if line.message == message && line.session == session {
			out = append(out, line)
		}
	}
	return out
}

// lastCall is when the daemon wrote the audit line of the session's latest call.
func (l *idleLog) lastCall(t *testing.T, session string) time.Time {
	t.Helper()
	lines := l.said("code run", session)
	if len(lines) == 0 {
		t.Fatal("the daemon's log holds no call of the session")
	}
	return lines[len(lines)-1].at
}

// count is how many lines carry message, whatever session they name.
func (l *idleLog) count(message string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if line.message == message {
			n++
		}
	}
	return n
}

// idleDaemon serves d's sessions as plimsolld does, with dockerIdleTimeout as the idle
// timeout, and returns a client of it and its log.
func idleDaemon(t *testing.T, d *sandbox.DockerSandbox, sessions int) (plimsollv1connect.SandboxServiceClient, *idleLog) {
	t.Helper()
	log := &idleLog{}
	svc := rpc.NewSandboxService(d)
	svc.Logger = slog.New(log)
	svc.Sessions = rpc.SessionConfig{MaxSessions: sessions, Lifetime: 5 * time.Minute, IdleTimeout: dockerIdleTimeout, DiskBytes: 64 << 20}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return plimsollv1connect.NewSandboxServiceClient(srv.Client(), srv.URL), log
}

// idleSession is one session of an idleDaemon as its one caller holds it: the open's answer
// and the chain so far.
type idleSession struct {
	c     plimsollv1connect.SandboxServiceClient
	open  *plimsollv1.OpenSessionResponse
	calls uint64
	last  string
}

// openIdleSession opens a session and makes one call in it at once: a request naming the
// session is what tells the daemon its caller holds it, and a session nobody named is
// closed, not suspended, at its first idle timeout.
func openIdleSession(ctx context.Context, c plimsollv1connect.SandboxServiceClient) (*idleSession, error) {
	o, err := c.OpenSession(ctx, connect.NewRequest(&plimsollv1.OpenSessionRequest{Protocol: protocol.Number}))
	if err != nil {
		return nil, err
	}
	s := &idleSession{c: c, open: o.Msg}
	if out, err := s.js(ctx, `console.log("claimed")`, 0); err != nil || out != "claimed" {
		s.close()
		return nil, fmt.Errorf("the session's first call: %q, %w", out, err)
	}
	return s, nil
}

// call makes the session's next call and checks its record against the chain so far.
func (s *idleSession) call(ctx context.Context, req *plimsollv1.SessionRunRequest) (*plimsollv1.RunResponse, error) {
	req.Protocol, req.SessionId = protocol.Number, s.open.GetSessionId()
	req.Head = &plimsollv1.SessionCheckpoint{Generation: s.open.GetGeneration(), Calls: s.calls, LastRecordSha256: s.last}
	resp, err := s.c.SessionRun(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, fmt.Errorf("call %d: %w", s.calls+1, err)
	}
	if _, err := record.CheckSessionCall(req, resp.Msg.GetRun(), s.open.GetSession(), s.calls, s.last); err != nil {
		return nil, fmt.Errorf("call %d's record: %w", s.calls+1, err)
	}
	s.calls, s.last = s.calls+1, resp.Msg.GetRun().GetRecord().GetRecordSha256()
	return resp.Msg.GetRun(), nil
}

// js runs a snippet in the session, within timeout (0: the provider's default), and
// returns what it printed, trimmed.
func (s *idleSession) js(ctx context.Context, code string, timeout time.Duration) (string, error) {
	run, err := s.call(ctx, &plimsollv1.SessionRunRequest{TimeoutMs: int32(timeout.Milliseconds()),
		Payload: &plimsollv1.SessionRunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: code}}})
	if err != nil {
		return "", err
	}
	if run.GetJavascript().GetExitCode() != 0 {
		return "", fmt.Errorf("the snippet exited %d: %s", run.GetJavascript().GetExitCode(), run.GetJavascript().GetStderr())
	}
	return strings.TrimSpace(string(run.GetJavascript().GetStdout())), nil
}

// cell runs a JavaScript cell in the session's kept interpreter and returns what it printed.
func (s *idleSession) cell(ctx context.Context, code string) (string, error) {
	run, err := s.call(ctx, &plimsollv1.SessionRunRequest{Payload: &plimsollv1.SessionRunRequest_Cell{Cell: &plimsollv1.CellRun{Language: "javascript", Code: code}}})
	if err != nil {
		return "", err
	}
	if run.GetCell().GetExitCode() != 0 {
		return "", fmt.Errorf("the cell exited %d: %s", run.GetCell().GetExitCode(), run.GetCell().GetStderr())
	}
	return strings.TrimSpace(string(run.GetCell().GetStdout())), nil
}

func (s *idleSession) close() {
	_, _ = s.c.CloseSession(context.Background(), connect.NewRequest(&plimsollv1.CloseSessionRequest{Protocol: protocol.Number,
		SessionId: s.open.GetSessionId(), Generation: s.open.GetGeneration()}))
}

// pausedContainers names d's session containers docker reports paused now.
func pausedContainers(t *testing.T, d *sandbox.DockerSandbox) []string {
	t.Helper()
	out, err := exec.Command("docker", "ps", "--filter", "status=paused", "--filter", "label=io.plimsoll.session",
		"--filter", "label=io.plimsoll.instance="+sandbox.DockerInstance(d), "--format", "{{.Names}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))
}

// waitSuspended waits until the daemon's log holds want "session suspended" lines naming
// the session written after since, and returns the last of them.
func waitSuspended(t *testing.T, log *idleLog, session string, since time.Time, limit time.Duration, what string) idleLine {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		lines := log.said("session suspended", session)
		if n := len(lines); n > 0 && lines[n-1].at.After(since) {
			return lines[n-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the daemon suspended nothing within %v of the idle timeout (%d suspend failures in its log)", what, limit, log.count("session suspend failed"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestDockerIdleSessionIsPausedByTheDaemonAndResumedByItsNextCall is the registry's idle
// suspend against a real pause. A session left alone for the idle timeout is paused by the
// daemon (docker reports its container paused, and the daemon's log says the suspended
// sandbox holds its memory); its next call resumes it and finds the interpreter of the call
// before the pause, with the chain unbroken; and left alone again it is paused again, so
// the call set a new deadline.
func TestDockerIdleSessionIsPausedByTheDaemonAndResumedByItsNextCall(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	c, log := idleDaemon(t, d, 2)
	before := sessionContainers(t, d)
	s, err := openIdleSession(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	added := newContainers(t, d, before)
	if len(added) != 1 {
		t.Fatalf("the open added the containers %v; want one", added)
	}
	name := added[0]
	if _, err := s.cell(ctx, "globalThis.kept = 41"); err != nil {
		t.Fatal(err)
	}
	used := log.lastCall(t, s.open.GetSession())

	// No call from here: the daemon's idle timeout is the only thing that can pause it.
	first := waitSuspended(t, log, s.open.GetSession(), used, 30*time.Second, "after the first call")
	if !first.holds {
		t.Fatal("the daemon's log says the suspended docker session holds no memory; a paused container holds all of it")
	}
	if early := used.Add(dockerIdleTimeout).Sub(first.at); early > 0 {
		t.Fatalf("the daemon suspended the session %v before its idle timeout had passed", early)
	}
	if paused := pausedContainers(t, d); !slices.Contains(paused, name) {
		t.Fatalf("after the daemon's idle suspend docker reports %v paused; want %s among them", paused, name)
	}

	out, err := s.cell(ctx, "console.log(kept + 1)")
	if err != nil || out != "42" {
		t.Fatalf("the call after the pause printed %q, %v; want 42 from the interpreter the pause kept", out, err)
	}
	resumed := log.lastCall(t, s.open.GetSession())
	second := waitSuspended(t, log, s.open.GetSession(), resumed, 30*time.Second, "after the call that resumed it")
	if early := resumed.Add(dockerIdleTimeout).Sub(second.at); early > 0 {
		t.Fatalf("the daemon suspended the session again %v before a full idle timeout had passed since its call", early)
	}
	if paused := pausedContainers(t, d); !slices.Contains(paused, name) {
		t.Fatalf("after the second idle suspend docker reports %v paused; want %s among them", paused, name)
	}
	if n := log.count("session suspend failed"); n != 0 {
		t.Fatalf("the daemon's log holds %d suspend failures", n)
	}
	t.Logf("idle timeout %v: paused %v after the first call, and %v after the call that resumed it", dockerIdleTimeout, first.at.Sub(used).Round(time.Millisecond), second.at.Sub(resumed).Round(time.Millisecond))
}

// dockerDueAtOnce is how many sessions the test below has fall due together, and
// dockerDueAtOnceBound how long after its own deadline a session's pause may be done.
// Measured on 2026-12-02 (docker 29.1.3, gVisor release-20261116.0, 24 hardware threads,
// under the race detector, by the daemon's log): with 12 sessions the last pause was done
// 56 to 109 ms after its deadline over 47 runs under runc and 56 to 75 ms over 7 under
// gVisor; with 25, 246 ms and 73 ms; with 50 under runc, 219 ms. One session alone was
// paused 38 to 114 ms after its deadline, so docker takes a dozen pauses at once at about
// the cost of one. The bound is a judgment for a loaded machine, twenty times the slowest
// seen at any of those counts; pauses taken one after another on a slow host, or a daemon
// that looks at its sessions every few seconds, fail it.
const (
	dockerDueAtOnce      = 12
	dockerDueAtOnceBound = 5 * time.Second
)

// TestDockerSessionsDueAtOnceAreAllPausedByTheDaemon is many sessions falling due at one
// moment on real docker, as sessions opened together and left alone do. Each session's last
// call ends at the same wall-clock moment (the snippet waits for it inside the sandbox), so
// their idle deadlines are that moment plus the idle timeout, and the daemon then has
// dockerDueAtOnce containers to pause at once. Every one is paused, none fails, each within
// dockerDueAtOnceBound of its own deadline, and each then answers a call.
func TestDockerSessionsDueAtOnceAreAllPausedByTheDaemon(t *testing.T) {
	t.Parallel()
	sandbox.HeavyDockerPlace(t) // a dozen containers at once
	d := sessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	c, log := idleDaemon(t, d, dockerDueAtOnce)
	sessions := make([]*idleSession, dockerDueAtOnce)
	each := func(limit int, do func(i int) error) {
		t.Helper()
		errs := make([]error, dockerDueAtOnce)
		slots := make(chan struct{}, limit)
		var wg sync.WaitGroup
		for i := range dockerDueAtOnce {
			wg.Add(1)
			go func() {
				defer wg.Done()
				slots <- struct{}{}
				defer func() { <-slots }()
				errs[i] = do(i)
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("session %d of %d: %v", i, dockerDueAtOnce, err)
			}
		}
	}
	t.Cleanup(func() {
		for _, s := range sessions {
			if s != nil {
				s.close()
			}
		}
	})
	each(4, func(i int) (err error) { // four opens at a time, as the suite's own parallelism
		sessions[i], err = openIdleSession(ctx, c)
		return err
	})

	// Every session's call ends at one moment: its snippet waits for it inside the sandbox.
	// A session the daemon paused while the others opened is resumed by this call first,
	// which is why the moment is seconds away; on a machine too slow for that (a snippet
	// that starts after the moment, or calls that end far apart), the sessions did not fall
	// due together, and the round is made once more with the moment much further off.
	ended := make([]time.Time, dockerDueAtOnce) // each session's call, by the daemon's clock
	var spread time.Duration
	leads := []time.Duration{4 * time.Second, 20 * time.Second}
	for round, lead := range leads {
		moment := time.Now().Add(lead)
		wait := fmt.Sprintf(`const left = %d - Date.now(); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, left)); console.log(left > 0 ? "together" : "late")`, moment.UnixMilli())
		late := make([]bool, dockerDueAtOnce)
		each(dockerDueAtOnce, func(i int) error {
			out, err := sessions[i].js(ctx, wait, 30*time.Second) // the longest a docker call may take, above both leads
			if err == nil && out != "together" && out != "late" {
				err = fmt.Errorf("the waiting snippet printed %q", out)
			}
			late[i] = out == "late"
			return err
		})
		for i, s := range sessions {
			ended[i] = log.lastCall(t, s.open.GetSession())
		}
		spread = slices.MaxFunc(ended, time.Time.Compare).Sub(slices.MinFunc(ended, time.Time.Compare))
		if !slices.Contains(late, true) && spread <= dockerIdleTimeout/2 {
			break
		}
		if round == len(leads)-1 {
			t.Fatalf("the %d sessions did not fall due together even with the moment %v away (a snippet started after it: %v; the calls ended %v apart); this run measured nothing",
				dockerDueAtOnce, lead, slices.Contains(late, true), spread)
		}
		t.Logf("with the moment %v away the sessions did not fall due together (a snippet started after it: %v; the calls ended %v apart); once more", lead, slices.Contains(late, true), spread)
	}

	// No call from here until every session has been suspended.
	late := make([]time.Duration, dockerDueAtOnce)
	for i, s := range sessions {
		line := waitSuspended(t, log, s.open.GetSession(), ended[i], time.Minute, fmt.Sprintf("session %d of %d due together", i, dockerDueAtOnce))
		late[i] = line.at.Sub(ended[i].Add(dockerIdleTimeout))
		if late[i] < 0 {
			t.Errorf("session %d was suspended %v before its idle timeout had passed", i, -late[i])
		}
	}
	if paused := pausedContainers(t, d); len(paused) != dockerDueAtOnce {
		t.Fatalf("docker reports %d of this daemon's session containers paused (%v); want all %d", len(paused), paused, dockerDueAtOnce)
	}
	if n := log.count("session suspend failed"); n != 0 {
		t.Fatalf("the daemon's log holds %d suspend failures for %d sessions due together", n, dockerDueAtOnce)
	}
	slices.Sort(late)
	t.Logf("%d sessions due within %v of each other, idle timeout %v: each pause was done %v (soonest), %v (median), %v (latest) after its session's deadline",
		dockerDueAtOnce, spread.Round(time.Millisecond), dockerIdleTimeout, late[0].Round(time.Millisecond), late[len(late)/2].Round(time.Millisecond), late[len(late)-1].Round(time.Millisecond))
	if worst := late[len(late)-1]; worst > dockerDueAtOnceBound {
		t.Errorf("the last of %d sessions due together was paused %v after its deadline; want within %v", dockerDueAtOnce, worst, dockerDueAtOnceBound)
	}

	// Paused together, each still answers: a resume of every one at once.
	each(dockerDueAtOnce, func(i int) error {
		out, err := sessions[i].js(ctx, `console.log("back")`, 0)
		if err == nil && out != "back" {
			err = fmt.Errorf("the call after the pause printed %q", out)
		}
		return err
	})
}
