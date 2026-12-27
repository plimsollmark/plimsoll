package openshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runnerwire"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// Sessions keep one sandbox alive across calls (sandbox.SessionProvider). The
// boundary between calls is the shared sweep (sandbox/internal/sessionkit, which
// says what makes its verdict trustworthy). What is particular to OpenShell:
//
//   - The sweep's verdict stands only where code in the sandbox cannot attach to it, so
//     every open and start tries the attach, as a call's code would, against a program of
//     plimsoll's started as the sweep is, and refuses the session unless every route is
//     refused (proveNoAttach). It once read Yama's ptrace_scope instead, which Kata's guest
//     kernels lack.
//   - When the sweep does not prove the boundary, a stop and start (the platform
//     killing every process) is the recovery, and when that fails the session ends.
//   - The main process is sleep, not the gateway's default login shell: a spared shell
//     reading a stream is a place leftover code could inject commands, and sleep
//     leaves on SIGTERM, so a stop takes a fraction of a second instead of the stop
//     timeout the shell waits out.
//   - Anyone who can call the gateway can change a sandbox between calls, so the
//     sandbox and its effective configuration are read back before every call.

var (
	// sessionCommand is a session sandbox's main process: 2^31-1 seconds, which every
	// sleep accepts, and far beyond any lifetime.
	sessionCommand = []string{"sleep", "2147483647"}
	// sessionDirs are what a session's files may occupy: /tmp is the sandbox's only
	// writable directory.
	sessionDirs = []string{"/tmp"}
	// sessionSnippetCommand runs a session's snippet from stdin in the work directory.
	sessionSnippetCommand = []string{"sh", "-c", `mkdir -p "$PLIMSOLL_WORK" && cd "$PLIMSOLL_WORK" && exec ` + sessionkit.GuestNode + ` -`}
)

const (
	// sessionLabel marks a session's sandbox (informational; the reaper treats it as
	// any plimsoll sandbox, by its declared lifetime).
	sessionLabel = "plimsoll.session"
	// stopBudget bounds a stop and its wait for the stopped phase.
	stopBudget = 60 * time.Second
	// startBudget bounds a start, its wait for the ready phase and the process list
	// after it: the same as a stop, since both wait on the gateway's driver.
	startBudget = 60 * time.Second
)

// A stop's budget is held under sandbox.SuspendBound, which a session layer's suspend
// budget is derived from: a larger number here does not compile.
const _ = uint64(sandbox.SuspendBound - stopBudget)

// SupportsSessions is true: sessions need nothing beyond what runs need.
func (*Provider) SupportsSessions() bool { return true }

// SessionEnvironments is the runs' environments, with file calls in the sandbox scope alone:
// one image runs every payload kind, and the work scope is refused where the work folder is
// not a mount of its own, as a session's is not (session_files.go says why).
func (p *Provider) SessionEnvironments() sandbox.Environments {
	env := p.Environments()
	env.JavaScript.FileScopes, env.Project.FileScopes = sandbox.FilesScopesSandboxOnly(), sandbox.FilesScopesSandboxOnly()
	return env
}

// session is one open session.
type session struct {
	p      *Provider
	routes *sandbox.RouteBudget // route caps span the session's granted calls
	b      box
	labels map[string]string
	tier   sandbox.IsolationClass
	// life is the lifecycle every provider's sessions share: the turn, the lifetime,
	// suspend and the sweep after every call (sessionkit.Life), with the session's
	// interpreters, which a stop kills.
	life *sessionkit.Life
}

// errDraining is a sandbox creation (a run's, an open's, the smoke test's) refused
// because Drain has begun.
var errDraining = fmt.Errorf("%w: the openshell provider is shutting down", sandbox.ErrAtCapacity)

var _ sandbox.Session = (*session)(nil)

// OpenSession creates a session's sandbox (the run policy, sleep as the main process,
// the session's lifetime declared on it), verifies it as a run's sandbox is verified,
// proves that code of a call cannot attach to the sweep (proveNoAttach), and records the
// sandbox's own processes, which every sweep spares. With a session pool
// (StartSessionPool) it hands over a waiting member made the same way instead,
// whenever one may be handed over.
func (p *Provider) OpenSession(ctx context.Context, opts sandbox.SessionOptions) (sandbox.Session, error) {
	if opts.Lifetime <= 0 {
		return nil, sandbox.NotDispatched(sandbox.RefusalRequest, fmt.Errorf("%w: a session needs a positive lifetime", sandbox.ErrInvalidRequest))
	}
	// The floor first: an open refused here counts for nothing in the pool's demand,
	// so a caller whose opens are refused cannot move the pool toward its languages.
	tier, version, err := p.ready(ctx, nil, opts.MinimumIsolation)
	if err != nil {
		return nil, err
	}
	stated := p.SessionEnvironments().Project.Languages
	want, err := sandbox.SessionLanguages(opts.Languages, stated)
	if err != nil {
		return nil, err
	}
	if len(want) == 0 {
		want = stated
	}
	// The lifetime runs from the open's start, as on docker: the sandbox declares it
	// from its create, so the reaper never finds a live session past its declaration.
	expires := time.Now().Add(opts.Lifetime)
	// A pool member was made and read back as the sandbox below is, and is read back
	// before every call, its first included.
	s := p.claimPoolMember(tier, version, expires, want, opts.WarmOnly)
	if s == nil {
		// Nothing is made for a warm-only open: no pool, or no member that may be
		// handed over.
		if opts.WarmOnly {
			return nil, sandbox.RefuseNoWarmSandbox()
		}
		if s, err = p.newSession(ctx, tier, version, opts.Lifetime); err != nil {
			return nil, err
		}
	}
	// Once Drain has begun the session is refused and its sandbox deleted, which Drain
	// waits for (the sandbox stays tracked until then).
	if !s.life.Activate(&p.sessions, expires, opts.DiskBytes) {
		s.life.Abandon()
		p.deleteLater(ctx, s.b)
		return nil, sandbox.AtCapacity(sandbox.CapacityProvider, errDraining)
	}
	return s, nil
}

// newSession creates a session's sandbox declaring lifetime, and records its own
// processes, which every sweep spares; no caller holds it until Activate. On failure
// the sandbox is deleted under ctx.
func (p *Provider) newSession(ctx context.Context, tier sandbox.IsolationClass, version string, lifetime time.Duration) (*session, error) {
	// No sized /tmp, whatever DiskMB says: docker discards a tmpfs when its container
	// stops, and a session is stopped to suspend it and to recover from a failed sweep,
	// so its files would vanish (measured on v0.1.2, 2026-09-29). Its disk budget is
	// measured after each call instead.
	b, labels, err := p.createBox(ctx, version, lifetime, sessionCommand, map[string]string{sessionLabel: "1"}, nil)
	if err != nil {
		return nil, providerkit.DeadlineAware(ctx, err)
	}
	s := &session{p: p, b: b, labels: labels, tier: tier, routes: sandbox.NewRouteBudget()}
	s.life = sessionkit.NewLife(b.name, s.hooks())
	if err := s.recordBaseline(ctx); err != nil {
		s.life.Abandon()
		p.deleteLater(ctx, b)
		return nil, providerkit.DeadlineAware(ctx, err)
	}
	return s, nil
}

// hooks are what the session's lifecycle does to its sandbox.
func (s *session) hooks() sessionkit.Hooks {
	h := sessionkit.Hooks{
		Provider: Name, Unit: "sandbox",
		Refuse: sessionkit.Refusals{Ended: sandbox.RefuseEndedSession, GaveUp: sandbox.RefuseGaveUp, Unreadable: sandbox.RefuseUnreadable},
		// A stopped container holds no memory or CPU and keeps its files; the next call
		// starts it again.
		Suspend: func(ctx context.Context) error {
			if err := s.stop(ctx); err != nil {
				return fmt.Errorf("the sandbox could not be stopped: %w", err)
			}
			return nil
		},
		Resume: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, startBudget)
			defer cancel()
			if err := s.start(ctx); err != nil {
				return fmt.Errorf("the sandbox could not be started again: %w", err)
			}
			return nil
		},
		ReadBack: s.readBack,
		Sweep: func(ctx context.Context, argv []string) (sessionkit.ExecResult, error) {
			return s.control(ctx, nil, argv, nil, 4096, 4096)
		},
		Measure:  sessionkit.MeasureWalk,
		Dirs:     sessionDirs,
		Unproven: s.recover,
		Teardown: func() { s.p.destroyAndWait(s.b) },
	}
	if s.p.cfg.RuntimeClass != "" {
		// On the kubernetes driver a stop deletes the pod and a start creates it again: only
		// the gateway's workspace volume (/sandbox) survives, and /tmp, where a session's
		// files are, is gone (measured 2026-12-11, OpenShell v0.1.12 under Kata: a file
		// written before a suspend read back empty after it). A suspend therefore leaves the
		// sandbox running and says so: it holds its memory, as a paused container does, and
		// keeps its files and live interpreters.
		h.Suspend = func(context.Context) error { return nil }
		h.Resume = func(context.Context) error { return nil }
		h.SuspendHoldsMemory = true
	}
	return h
}

func (s *session) Isolation() sandbox.IsolationClass { return s.tier }

// Environments is the provider's sessions': an OpenShell sandbox runs the configured
// image, which states no software identity.
func (s *session) Environments() sandbox.Environments { return s.p.SessionEnvironments() }
func (s *session) ExpiresAt() time.Time               { return s.life.ExpiresAt() }
func (s *session) Done() <-chan struct{}              { return s.life.Done() }
func (s *session) Err() error                         { return s.life.Err() }

// Close ends the session and deletes its sandbox. It does not wait for a call in
// flight: the call is stopped.
func (s *session) Close(context.Context) error {
	s.life.Close()
	return nil
}

// Suspend stops the sandbox: a stopped container holds no memory or CPU and keeps its
// files; the next call starts it again. On the kubernetes driver it leaves the sandbox
// running, holding its memory, since a stop there discards the files (hooks).
func (s *session) Suspend(ctx context.Context) (bool, error) { return s.life.Suspend(ctx) }

func (s *session) stop(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopBudget)
	defer cancel()
	if _, err := s.p.client.StopSandbox(ctx, connect.NewRequest(&openshellv1.StopSandboxRequest{WorkspaceScope: ws(), Name: s.b.name})); err != nil {
		return fmt.Errorf("openshell stop sandbox: %w", err)
	}
	for {
		resp, err := s.p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: s.b.name}))
		if connect.CodeOf(err) == connect.CodeNotFound {
			return fmt.Errorf("openshell get sandbox: %w", err)
		}
		// A read that fails, or a phase the gateway does not know, is looked at again until
		// stopBudget ends: giving up on the stop ends the session, files too.
		ph := openshellv1.SandboxPhase_SANDBOX_PHASE_UNKNOWN
		if err == nil {
			ph = resp.Msg.GetSandbox().GetStatus().GetPhase()
		}
		switch ph {
		case openshellv1.SandboxPhase_SANDBOX_PHASE_STOPPED:
			s.life.Interps.Clear()
			return nil
		case openshellv1.SandboxPhase_SANDBOX_PHASE_STOPPING, openshellv1.SandboxPhase_SANDBOX_PHASE_READY,
			openshellv1.SandboxPhase_SANDBOX_PHASE_UNKNOWN, openshellv1.SandboxPhase_SANDBOX_PHASE_UNSPECIFIED:
		default:
			return fmt.Errorf("openshell stop sandbox: phase %v while stopping", ph)
		}
		if err := providerkit.Sleep(ctx, readyPoll); err != nil {
			return err
		}
	}
}

// start starts a stopped sandbox, waits until it is ready and records its processes again:
// the main process is a new one after a start. Only the docker driver's sessions stop and
// start; at the vm tier a session's sandbox runs from its open to its end (hooks, recover).
func (s *session) start(ctx context.Context) error {
	if _, err := s.p.client.StartSandbox(ctx, connect.NewRequest(&openshellv1.StartSandboxRequest{WorkspaceScope: ws(), Name: s.b.name})); err != nil {
		return fmt.Errorf("openshell start sandbox: %w", err)
	}
	for ready := false; !ready; {
		resp, err := s.p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: s.b.name}))
		if err != nil {
			return fmt.Errorf("openshell get sandbox: %w", err)
		}
		switch ph := resp.Msg.GetSandbox().GetStatus().GetPhase(); ph {
		case openshellv1.SandboxPhase_SANDBOX_PHASE_READY:
			ready = true
			continue
		case openshellv1.SandboxPhase_SANDBOX_PHASE_STOPPED, openshellv1.SandboxPhase_SANDBOX_PHASE_STOPPING,
			openshellv1.SandboxPhase_SANDBOX_PHASE_STARTING, openshellv1.SandboxPhase_SANDBOX_PHASE_PROVISIONING,
			openshellv1.SandboxPhase_SANDBOX_PHASE_UNKNOWN, openshellv1.SandboxPhase_SANDBOX_PHASE_UNSPECIFIED:
		default:
			return fmt.Errorf("openshell start sandbox: phase %v instead of ready: %s", ph, conditionSummary(resp.Msg.GetSandbox()))
		}
		if err := providerkit.Sleep(ctx, readyPoll); err != nil {
			return err
		}
	}
	return s.recordBaseline(ctx)
}

// recordBaseline lists the processes of a sandbox no call has touched (just created,
// or just started) and keeps them as the sandbox's own. It refuses anything but PID 1
// and one main process running the session command, and a sandbox in which the attach
// test reaches one of plimsoll's own programs (proveNoAttach).
func (s *session) recordBaseline(ctx context.Context) error {
	out, err := s.control(ctx, nil, sessionkit.ListArgv(), nil, 1<<20, maxOutputBytes)
	if err != nil {
		return fmt.Errorf("openshell session: list processes: %w", err)
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("openshell session: the process list exited %d: %q", out.ExitCode, out.Stderr)
	}
	// The kernel's Yama setting is evidence only: the attach test below proves the guarantee
	// it stands for, on kernels without Yama too (Kata's guests).
	keep, err := sessionkit.Baseline([]byte(out.Stdout), sessionCommand, false)
	if err != nil {
		return fmt.Errorf("openshell session: %w", err)
	}
	report, err := s.proveNoAttach(ctx)
	if err != nil {
		return fmt.Errorf("openshell session: %w", err)
	}
	ptrace := ""
	if l, err := sessionkit.ParseListing([]byte(out.Stdout)); err == nil {
		ptrace = l.Ptrace
	}
	slog.Debug("openshell session: attach test refused every route", "sandbox", s.b.name, "report", report.String(), "ptrace_scope", ptrace)
	s.life.SetBaseline(keep)
	return nil
}

// attachTargetScript is the attach test's target: one of plimsoll's own node programs, started
// as the sweep is (sessionkit.ControlArgv), idle until its exec stream is cancelled.
const attachTargetScript = "setInterval(() => {}, 1000)"

// proveNoAttach proves that code of a call cannot attach to the sweep and forge its exit
// status, by trying: it starts a target the way the sweep is started, then runs the native
// helper's attach test the way a call's code is started (the gateway's environment, the
// sandbox user), and requires every route to be refused (nativehelper.AttachReport.Refused).
// It stands in for reading the kernel's Yama ptrace_scope, which Kata's and Firecracker's
// guest kernels lack: OpenShell v0.1.12 refuses ptrace, process_vm_writev and pidfd_getfd by
// their native numbers in its own seccomp filter for every sandboxed process, and Landlock
// refuses the memory file's write (source read; the outcome is measured here, at every open
// and start). On x86-64 the test tries the three calls by their x32 numbers too, which a
// filter comparing native numbers alone lets through on a kernel built with x32: v0.1.12's
// workload filter compares native numbers alone, and its filter for the sandbox's children
// kills every x32 call (both read at the tag; the kill measured live on 2026-12-14, a runc pod
// on a kernel with x32 and a Kata guest). The helper runs each attempt in a child of its own
// and reads that kill as `killed`, a refusal (hunt-security-61: before, the kill ended the
// helper itself and no session opened). A session opens only where the kernel or a filter
// refuses every route. The target is killed when its stream is cancelled, before this
// returns waiting for the stream to end; the first sweep kills anything of it left.
func (s *session) proveNoAttach(ctx context.Context) (nativehelper.AttachReport, error) {
	marker := "plimsoll-attach-" + providerkit.RandHex(6)
	target, err := sessionkit.ControlArgv(nil, sessionkit.NodeArgv("-e", attachTargetScript, marker)...)
	if err != nil {
		return nativehelper.AttachReport{}, err
	}
	attack, err := nativehelper.AttachTestArgv(marker)
	if err != nil {
		return nativehelper.AttachReport{}, err
	}
	tctx, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = s.p.exec(tctx, s.b, target, nil, nil, 4096, 4096)
	}()
	defer func() {
		stop()
		<-ended
	}()
	for deadline := time.Now().Add(s.p.attachWait); ; {
		out, err := s.p.exec(ctx, s.b, attack, nil, nil, 4096, 4096)
		if err != nil {
			return nativehelper.AttachReport{}, fmt.Errorf("attach test: %w", err)
		}
		report, perr := nativehelper.ParseAttachReport(out.stdout)
		switch {
		case errors.Is(perr, nativehelper.ErrNoTarget) && out.exitCode == 3:
		case perr != nil:
			return nativehelper.AttachReport{}, fmt.Errorf("%w (it exited %d)", perr, out.exitCode)
		case out.exitCode != 0:
			return nativehelper.AttachReport{}, fmt.Errorf("attach test exited %d with %s", out.exitCode, report)
		default:
			return report, report.Refused()
		}
		select {
		case <-ended:
			return nativehelper.AttachReport{}, errors.New("attach test: its target ended before it was found")
		default:
		}
		if time.Now().After(deadline) {
			return nativehelper.AttachReport{}, fmt.Errorf("attach test: its target did not appear within %v", s.p.attachWait)
		}
		if err := providerkit.Sleep(ctx, 100*time.Millisecond); err != nil {
			return nativehelper.AttachReport{}, err
		}
	}
}

// admit is the checks a call shares before it takes its turn: no grant, the call's
// floor against the evidence measured at open, and the driver check a run makes.
func (s *session) admit(ctx context.Context, grant *sandbox.HostAPIGrant, floor sandbox.IsolationClass) error {
	if err := sandbox.CheckMinimumIsolation(s.tier, floor); err != nil {
		return err
	}
	if _, _, err := s.p.ready(ctx, grant, floor); err != nil {
		return err
	}
	return sandbox.CheckSessionGrant(grant)
}

// readBack reads the sandbox and its configuration back before a call and says how
// the session ends on any difference. A read the gateway does not answer refuses the
// call and keeps the session, as on docker (review F4).
func (s *session) readBack(ctx context.Context) error {
	resp, err := s.p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: s.b.name}))
	if connect.CodeOf(err) == connect.CodeNotFound {
		return &sandbox.SessionEndedError{Reason: sandbox.SessionSandboxChanged, Detail: "the sandbox no longer exists", Public: true}
	}
	if err != nil {
		return fmt.Errorf("openshell get sandbox: %w", err)
	}
	sb := resp.Msg.GetSandbox()
	switch ph := sb.GetStatus().GetPhase(); ph {
	case openshellv1.SandboxPhase_SANDBOX_PHASE_READY:
	case openshellv1.SandboxPhase_SANDBOX_PHASE_ERROR, openshellv1.SandboxPhase_SANDBOX_PHASE_COMPLETED:
		return &sandbox.SessionEndedError{Reason: sandbox.SessionMainProcessEnded, Detail: conditionSummary(sb)}
	case openshellv1.SandboxPhase_SANDBOX_PHASE_UNKNOWN, openshellv1.SandboxPhase_SANDBOX_PHASE_UNSPECIFIED,
		openshellv1.SandboxPhase_SANDBOX_PHASE_PROVISIONING, openshellv1.SandboxPhase_SANDBOX_PHASE_STARTING:
		// What waitReady waits out: the gateway does not know yet, which shows no change.
		return fmt.Errorf("openshell get sandbox: the gateway reports phase %v, not ready", ph)
	default:
		return &sandbox.SessionEndedError{Reason: sandbox.SessionSandboxChanged, Detail: fmt.Sprintf("the sandbox is in phase %v, not ready", ph)}
	}
	if got := sb.GetMetadata().GetId(); got != s.b.id {
		// Every gateway call is by name, so a sandbox recreated under the session's name
		// with the same labels, image, limits, policy and command passed every other
		// comparison (review, 2026-10-26).
		return &sandbox.SessionEndedError{Reason: sandbox.SessionSandboxChanged, Detail: "a different sandbox answers to the session's name", Public: true}
	}
	if err := s.p.verifySandbox(sb, s.labels, sessionCommand, nil); err != nil {
		return &sandbox.SessionEndedError{Reason: sandbox.SessionSandboxChanged, Detail: err.Error()}
	}
	cfg, err := s.p.readConfig(ctx, s.b.name)
	if err != nil {
		return err
	}
	if err := s.p.checkConfig(cfg, func() (string, error) { return s.p.releaseForPolicy(ctx, "") }); err != nil {
		var unknown *versionUnknownError
		if errors.As(err, &unknown) {
			return err // the gateway did not say its version; nothing shows the sandbox changed
		}
		return &sandbox.SessionEndedError{Reason: sandbox.SessionSandboxChanged, Detail: err.Error()}
	}
	return nil
}

// recover runs after a sweep that did not prove the call boundary: when the sandbox's
// main process ended (code in the sandbox can kill it), which a restart would hide
// rather than repair, the session ends; otherwise a stop and start (the platform
// killing every process) gives the next call a clean sandbox, and when that fails the
// session ends.
func (s *session) recover(ctx context.Context, sweep string) *sandbox.SessionEndedError {
	if s.p.cfg.RuntimeClass != "" {
		// A stop and start would hand the next call an empty /tmp under the session's name
		// (on the kubernetes driver the pod is created again; hooks), so the session ends.
		return &sandbox.SessionEndedError{Reason: sandbox.SessionBoundaryFailed, Detail: sweep + "; on the kubernetes driver a restart would discard the session's files, so the session ends"}
	}
	ctx, cancel := context.WithTimeout(ctx, stopBudget+projectMax)
	defer cancel()
	resp, err := s.p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: s.b.name}))
	if err == nil {
		switch resp.Msg.GetSandbox().GetStatus().GetPhase() {
		case openshellv1.SandboxPhase_SANDBOX_PHASE_ERROR, openshellv1.SandboxPhase_SANDBOX_PHASE_COMPLETED:
			return &sandbox.SessionEndedError{Reason: sandbox.SessionMainProcessEnded, Detail: conditionSummary(resp.Msg.GetSandbox())}
		}
	}
	slog.Warn("openshell: session sweep did not prove the call boundary; restarting the sandbox", "sandbox", s.b.name, "detail", sweep)
	if err := s.stop(ctx); err != nil {
		return &sandbox.SessionEndedError{Reason: sandbox.SessionBoundaryFailed, Detail: sweep + "; the recovery stop failed: " + err.Error()}
	}
	if err := s.start(ctx); err != nil {
		return &sandbox.SessionEndedError{Reason: sandbox.SessionBoundaryFailed, Detail: sweep + "; the recovery start failed: " + err.Error()}
	}
	return nil
}

// RunJavaScript runs req.Code with `node -` in the session's sandbox.
func (s *session) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	fail := sandbox.Result{Sandbox: Name, Isolation: s.tier}
	if err := sandbox.ValidateRequest(req); err != nil {
		return fail, err
	}
	if err := req.Software.Check(""); err != nil {
		return fail, err
	}
	timeout := providerkit.ClampTimeout(req.Timeout, snippetDefault, snippetMax)
	if err := s.admit(ctx, req.Grant, req.MinimumIsolation); err != nil {
		return fail, err
	}
	runCtx, done, err := s.life.Call(ctx, timeout)
	if err != nil {
		return fail, err
	}
	defer done()
	code, env := req.Code, map[string]string(nil)
	var g *grantRun
	if req.Grant != nil {
		// A call's grant lives for the call: its relay is one of the call's processes,
		// and the sweep after the call ends it like any other.
		var err error
		if g, err = s.p.startGrant(runCtx, s.b, req.Grant, timeout, s.routes); err != nil {
			return fail, s.grantError(runCtx, err)
		}
		defer g.Close()
		code, env = sandbox.HostClientSnippet(req.Code, req.Grant), g.env()
	}
	// A session's snippet runs in the work directory its projects write, so the
	// next call finds a project's files where the project left them.
	if env == nil {
		env = map[string]string{}
	}
	env["PLIMSOLL_WORK"] = workDir
	start := time.Now()
	out, err := s.p.exec(runCtx, s.b, sessionSnippetCommand, env, []byte(code), maxOutputBytes, maxOutputBytes)
	res := sandbox.Result{
		Stdout:              string(out.stdout),
		Stderr:              string(out.stderr),
		StdoutTruncated:     out.stdoutTruncated,
		StderrTruncated:     out.stderrTruncated,
		ExitCode:            out.exitCode,
		Duration:            time.Since(start),
		Sandbox:             Name,
		Isolation:           s.tier,
		EnvironmentIdentity: s.p.imageIdentity(),
	}
	if g != nil {
		g.broker.End()
		res.CallTrace = g.broker.Trace()
	}
	if out.exited {
		return res, nil
	}
	if deadline.Expired(runCtx) == context.DeadlineExceeded && s.Err() == nil {
		// The call's own deadline: its process group is killed, and the sweep that
		// follows kills anything that detached.
		res.TimedOut, res.ExitCode = true, 124
		return res, nil
	}
	// The brokered calls happened whatever became of the exec stream.
	fail.CallTrace = res.CallTrace
	return fail, s.life.CallError(runCtx, err)
}

// RunProject writes the files and runs the steps through the project runner in the session's
// sandbox. The work directory is under /tmp, so files persist to the next call.
func (s *session) RunProject(ctx context.Context, req sandbox.ProjectRequest) (sandbox.ProjectResult, error) {
	fail := sandbox.ProjectResult{Sandbox: Name, Isolation: s.tier}
	if err := sandbox.ValidateProjectRequest(req); err != nil {
		return fail, err
	}
	if err := req.Software.Check(""); err != nil {
		return fail, err
	}
	timeout := providerkit.ClampTimeout(req.Timeout, projectDefault, projectMax)
	key, err := runnerwire.NewKey()
	if err != nil {
		return fail, err
	}
	plan := runnerwire.Plan{Steps: req.Steps, Budget: timeout, Artifacts: req.Artifacts, HostSDK: sandbox.HostClientModule(req.Grant), ReportKey: key}
	for _, f := range req.Files {
		plan.Files = append(plan.Files, runnerwire.File(f))
	}
	planJSON, err := plan.Encode()
	if err != nil {
		return fail, err
	}
	if err := s.admit(ctx, req.Grant, req.MinimumIsolation); err != nil {
		return fail, err
	}
	runCtx, done, err := s.life.Call(ctx, timeout+runnerGrace)
	if err != nil {
		return fail, err
	}
	defer done()
	var g *grantRun
	if req.Grant != nil {
		if g, err = s.p.startGrant(runCtx, s.b, req.Grant, timeout+runnerGrace, s.routes); err != nil {
			return fail, s.grantError(runCtx, err)
		}
		defer g.Close()
	}
	res, err := s.p.runPlan(runCtx, s.b, s.tier, planJSON, key, g)
	if g != nil {
		g.broker.End()
		res.CallTrace = g.broker.Trace()
	}
	// The brokered calls happened whatever became of the run.
	fail.CallTrace = res.CallTrace
	if err != nil {
		return fail, s.life.CallError(runCtx, err)
	}
	if res.Outcome == sandbox.ProjectOutcomeTimedOut && s.Err() != nil {
		// The session ended under the call, not the call's own budget.
		return fail, s.Err()
	}
	return res, nil
}

// grantError is what a call returns when its grant could not be set up. A refusal
// marked not dispatched (the credential could not be minted, before anything of the
// call ran) stays as it is, as on docker, whatever became of the session meanwhile;
// anything else, a relay that did not start, is a call error.
func (s *session) grantError(runCtx context.Context, err error) error {
	if _, marked := sandbox.NotDispatchedReason(err); marked {
		return err
	}
	return s.life.CallError(runCtx, err)
}

// control runs argv, one of plimsoll's own programs (the process lister, the sweep),
// under sessionkit.ControlArgv, with env as its only variables besides PATH: nothing
// the gateway's exec hands a command reaches it. A v0.1.2 gateway hands every exec a
// fixed set, never the image's environment (measured 2026-10-03); this keeps a
// variable that loads code (NODE_OPTIONS) out of plimsoll's programs on a gateway
// that starts passing the image's.
func (s *session) control(ctx context.Context, env map[string]string, argv []string, stdin []byte, outCap, errCap int) (sessionkit.ExecResult, error) {
	argv, err := sessionkit.ControlArgv(env, argv...)
	if err != nil {
		return sessionkit.ExecResult{}, err
	}
	return s.execFunc(ctx, argv, nil, stdin, outCap, errCap)
}

// execFunc is exec in the form the shared interpreter driver calls. What it runs is
// the interpreter launcher, a shell whose child is the guest's interpreter, so it
// starts with the gateway's environment, which the interpreter inherits; no
// non-interactive shell loads code from a variable but bash's BASH_ENV, and the
// gateway's own shell is busybox.
func (s *session) execFunc(ctx context.Context, argv []string, env map[string]string, stdin []byte, outCap, errCap int) (sessionkit.ExecResult, error) {
	out, err := s.p.exec(ctx, s.b, argv, env, stdin, outCap, errCap)
	return sessionkit.ExecResult{
		Stdout: string(out.stdout), Stderr: string(out.stderr),
		StdoutTruncated: out.stdoutTruncated, StderrTruncated: out.stderrTruncated,
		ExitCode: out.exitCode, Exited: out.exited,
	}, err
}

// RunCell runs code in the session's interpreter for req.Language, starting one
// when none is alive (sandbox/internal/sessionkit), through a relay the session keeps
// attached by one exec stream held open, so a warm cell starts no process. A suspend
// stops the sandbox and with it every interpreter and relay, so the cell after a
// suspend starts a fresh one. A cell's budget is a project's.
func (s *session) RunCell(ctx context.Context, req sandbox.CellRequest) (sandbox.CellResult, error) {
	fail := sandbox.CellResult{Sandbox: Name, Isolation: s.tier}
	if err := sandbox.ValidateCellRequest(req); err != nil {
		return fail, err
	}
	if err := req.Software.Check(""); err != nil {
		return fail, err
	}
	timeout := providerkit.ClampTimeout(req.Timeout, projectDefault, projectMax)
	if err := s.admit(ctx, nil, req.MinimumIsolation); err != nil {
		return fail, err
	}
	runCtx, done, err := s.life.Call(ctx, timeout)
	if err != nil {
		return fail, err
	}
	defer done()
	start := time.Now()
	out, err := s.life.Interps.RunRelayed(runCtx, s.execFunc, s.attach, sandbox.SessionCell(req, s.Environments().Project, workDir, maxOutputBytes))
	return sandbox.SessionCellResult(runCtx, fail, out, err, time.Since(start), "", "", s.Err,
		func() error { return nil }, func(err error) error { return s.life.CallError(runCtx, err) })
}

// streamAttached is an exec stream held open for the session: an interpreter's relay.
// Its stdin goes out as stdin frames; its stdout arrives through a pipe a goroutine
// fills from the stream's events.
type streamAttached struct {
	cancel context.CancelFunc
	stream *connect.BidiStreamForClient[openshellv1.ExecSandboxInput, openshellv1.ExecSandboxEvent]
	mu     sync.Mutex // Send is not safe for concurrent use
	out    *io.PipeReader
}

func (a *streamAttached) Stdin() io.Writer  { return a }
func (a *streamAttached) Stdout() io.Reader { return a.out }

func (a *streamAttached) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for off := 0; off < len(p); off += stdinFrame {
		frame := p[off:min(off+stdinFrame, len(p))]
		if err := a.stream.Send(&openshellv1.ExecSandboxInput{Payload: &openshellv1.ExecSandboxInput_Stdin{Stdin: frame}}); err != nil {
			return off, err
		}
	}
	return len(p), nil
}

// Close cancels the stream, which ends the relay's process group.
func (a *streamAttached) Close() {
	a.cancel()
	_ = a.out.Close()
}

// attach starts argv in the sandbox on a stream that lives as long as the session or
// until Close. Unlike docker's, the relay is not made non-dumpable: OpenShell's
// supervisor then refuses its connection to the interpreter's socket with EACCES
// (measured on v0.1.2, 2026-10-01), presumably because it can no longer identify
// the process. What keeps the session's code from opening the relay's pipes is the
// gateway walling each exec's processes off from the others' (measured on v0.1.2,
// 2026-10-01), which sandbox.SessionSmokeTest checks at startup, refusing sessions on
// a gateway where a call can open a running relay's pipes; the sweep's verdict stays
// protected by the attach test each open makes (proveNoAttach).
//
// A relay is one of plimsoll's own programs: its frames carry every cell's result. It
// starts under sessionkit.ControlArgv, with env as its only variables (control).
func (s *session) attach(argv []string, env map[string]string) (sessionkit.Attached, error) {
	argv, err := sessionkit.ControlArgv(env, argv...)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(s.life.Context())
	stream := s.p.client.ExecSandboxInteractive(ctx)
	start := &openshellv1.ExecSandboxRequest{
		WorkspaceScope: ws(),
		Sandbox:        s.b.name,
		Command:        argv,
		NoLoginShell:   true,
	}
	if err := stream.Send(&openshellv1.ExecSandboxInput{Payload: &openshellv1.ExecSandboxInput_Start{Start: start}}); err != nil {
		cancel()
		return nil, fmt.Errorf("openshell attach: %w", err)
	}
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = stream.CloseResponse() }()
		for {
			ev, err := stream.Receive()
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			switch pl := ev.GetPayload().(type) {
			case *openshellv1.ExecSandboxEvent_Stdout:
				if _, err := pw.Write(pl.Stdout.GetData()); err != nil {
					cancel()
					return
				}
			case *openshellv1.ExecSandboxEvent_Exit:
				_ = pw.CloseWithError(io.EOF)
				cancel()
				return
			}
		}
	}()
	return &streamAttached{cancel: cancel, stream: stream, out: pr}, nil
}
