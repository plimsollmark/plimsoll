package sandbox

import (
	"context"
	"errors"
	"fmt"
	pathpkg "path"
	"slices"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// start is a run's start, on its own clock (StartAllowance) before the run's timeout
// begins: the guard's credential (a granted run), the create with its read-back
// (verifySandbox), and the network made and proven what the run is entitled to
// (sealNetwork). Staging the run's files is not start: that is sending its code. The
// credential and the sandbox's cloud TTL are given the allowance and the timeout (the TTL
// dcTTLSlack more), so a slow start never leaves the run's code to be cut off by either; a
// caller's earlier deadline shortens both (remainingBudget). On success the caller owns
// both: it closes the guard and destroys the sandbox. A failure is reported by
// refuseStart: past the allowance it is a not-dispatched refusal.
func (d *DockerCloud) start(ctx context.Context, grant *HostAPIGrant, timeout time.Duration) (guard *dcGuard, closeGuard func(), vm dcVM, err error) {
	allowance := startAllowanceOr(d.startAllowance)
	startCtx, cancel := context.WithTimeout(ctx, allowance)
	defer cancel()
	fail := func(err error) (*dcGuard, func(), dcVM, error) {
		return nil, func() {}, dcVM{}, refuseStart(ctx, startCtx, d.Name(), allowance, err)
	}
	lifetime := remainingBudget(ctx, allowance+timeout)
	guard, closeGuard, err = d.openGuard(startCtx, grant, lifetime)
	if err != nil {
		return fail(err)
	}
	if vm, err = d.create(startCtx, lifetime); err != nil {
		closeGuard()
		return fail(err)
	}
	if err := d.sealNetwork(startCtx, vm, guard); err != nil {
		d.destroy(ctx, vm)
		closeGuard()
		return fail(err)
	}
	return guard, closeGuard, vm, nil
}

// RunJavaScript runs one snippet with node from a staged CommonJS file.
func (d *DockerCloud) RunJavaScript(ctx context.Context, req Request) (res Result, err error) {
	fail := Result{Sandbox: d.Name(), Isolation: IsolationVM}
	if err := ValidateRequest(req); err != nil {
		return fail, err
	}
	if err := d.refuseGrant(req.Grant); err != nil {
		return fail, err
	}
	if err := d.admit(req.MinimumIsolation, req.Software); err != nil {
		return fail, err
	}
	timeout := clampRunTimeout(req.Timeout, d.DefaultTimeout, d.MaxTimeout)
	guard, closeGuard, vm, err := d.start(ctx, req.Grant, timeout)
	if err != nil {
		return fail, err
	}
	defer closeGuard()
	defer d.destroy(ctx, vm) // every exit path, including cancellation and panics
	// Runs before the destroy: the grant ends with the run's code, not with a
	// teardown during which a process the guest detached could keep calling the API,
	// unseen by the trace already returned.
	// Every return carries the run's trace, an error's included: the calls the grant
	// served before a failure happened, and the daemon counts them (review F11).
	defer func() {
		if trace := endDCGuard(guard); res.CallTrace == nil {
			res.CallTrace = trace
		}
	}()
	// The run's timeout starts now, with its sandbox ready and its network proven (start).
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	code := req.Code
	if guard != nil {
		code = withGuardHostSDK(code, req.Grant, guard.endpoint.URL, guard.token)
	}

	// Staged as a file, not a `node -e` argument: one argv element is limited to
	// about 128 KiB and an accepted snippet may be larger.
	const snippetPath = "/tmp/plimsoll-snippet.cjs"
	if err := d.wire().upload(runCtx, vm, []File{{Path: snippetPath, Content: code}}); err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			return Result{Sandbox: d.Name(), Isolation: IsolationVM, ExitCode: 124, TimedOut: true}, nil
		}
		return fail, fmt.Errorf("dockercloud write snippet: %w", err)
	}
	start := time.Now()
	out, err := d.execGuarded(runCtx, vm, sessionkit.GuestNodeArgv(snippetPath), "")
	res = Result{
		Stdout:          out.stdout,
		Stderr:          out.stderr,
		StdoutTruncated: out.stdoutTruncated,
		StderrTruncated: out.stderrTruncated,
		ExitCode:        out.exitCode,
		TimedOut:        out.timedOut,
		Duration:        time.Since(start),
		Sandbox:         d.Name(),
		Isolation:       IsolationVM,
	}
	res.CallTrace = endDCGuard(guard)
	if err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			res.TimedOut, res.ExitCode = true, 124
			return res, nil
		}
		return fail, err
	}
	return res, nil
}

// RunModule is unsupported: the module worker image is a docker recipe.
func (d *DockerCloud) RunModule(_ context.Context, req ModuleRequest) (ModuleResult, error) {
	fail := ModuleResult{Sandbox: d.Name(), Isolation: IsolationVM}
	if err := ValidateModuleRequest(req); err != nil {
		return fail, err
	}
	if err := CheckMinimumIsolation(IsolationVM, req.MinimumIsolation); err != nil {
		return fail, err
	}
	return fail, refused(ErrUnsupported)
}

// RunProject writes the files, then runs each step in order, stopping on the first
// failure, and finally captures the requested artifacts that exist.
func (d *DockerCloud) RunProject(ctx context.Context, req ProjectRequest) (res ProjectResult, err error) {
	fail := ProjectResult{Sandbox: d.Name(), Isolation: IsolationVM}
	if err := ValidateProjectRequest(req); err != nil {
		return fail, err
	}
	if err := d.refuseGrant(req.Grant); err != nil {
		return fail, err
	}
	if err := d.admit(req.MinimumIsolation, req.Software); err != nil {
		return fail, err
	}
	// The files and steps are staged before the start, so a path that would escape
	// the project dir is refused without a sandbox being made.
	dir := d.projectDir()
	staged := make([]File, 0, len(req.Files)+len(req.Steps))
	dirs := map[string]struct{}{dir: {}}
	for _, f := range req.Files {
		// Defense in depth: validation already refuses escaping paths, but never
		// write outside the project dir even inside the disposable microVM.
		dest := pathpkg.Join(dir, f.Path)
		if dest == dir || !strings.HasPrefix(dest, dir+"/") {
			return ProjectResult{Sandbox: d.Name(), Isolation: IsolationVM, Outcome: ProjectOutcomeSetupFailed, Detail: "illegal file path: " + f.Path}, nil
		}
		staged = append(staged, File{Path: dest, Content: f.Content})
		dirs[pathpkg.Dir(dest)] = struct{}{}
	}
	// Every step script is staged in the same upload, one file per step, so a run
	// costs one upload however many steps it has.
	stepPaths := make([]string, len(req.Steps))
	for i, step := range req.Steps {
		stepPaths[i] = fmt.Sprintf("/tmp/plimsoll-step-%d.sh", i)
		staged = append(staged, File{Path: stepPaths[i], Content: step})
	}

	timeout := clampRunTimeout(req.Timeout, d.DefaultTimeout, d.MaxTimeout)
	guard, closeGuard, vm, err := d.start(ctx, req.Grant, timeout)
	if err != nil {
		return fail, err
	}
	defer closeGuard()
	defer d.destroy(ctx, vm)
	// Runs before the destroy: the grant ends with the run's code, not with a
	// teardown during which a process the guest detached could keep calling the API,
	// unseen by the trace already returned.
	// Every return carries the run's trace, an error's included: the calls the grant
	// served before a failure happened, and the daemon counts them (review F11).
	defer func() {
		if trace := endDCGuard(guard); res.CallTrace == nil {
			res.CallTrace = trace
		}
	}()
	// The run's timeout starts now, with its sandbox ready and its network proven (start).
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// A grant preloads the guard client into every Node step, as on E2B: the same
	// host.* global for snippets and projects.
	var stepPrefix []string
	if guard != nil {
		staged = append(staged, File{Path: dcHostModulePath, Content: hostGuardSDKModule(req.Grant, guard.endpoint.URL, guard.token)})
		stepPrefix = []string{"env", "NODE_OPTIONS=--import " + dcHostModulePath}
	}

	timedOut := func() ProjectResult {
		return ProjectResult{Sandbox: d.Name(), Isolation: IsolationVM, Outcome: ProjectOutcomeTimedOut, Detail: "run exceeded the time budget before its steps ran"}
	}
	if err := d.mkdirs(runCtx, vm, dirs); err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			return timedOut(), nil
		}
		return fail, fmt.Errorf("could not create project directories: %w", err)
	}
	if err := d.wire().upload(runCtx, vm, staged); err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			return timedOut(), nil
		}
		return fail, fmt.Errorf("could not write project files: %w", err)
	}

	res = ProjectResult{Sandbox: d.Name(), Isolation: IsolationVM}
	// The steps and the artifacts follow the exec-based providers' one contract
	// (exec_steps.go).
	steps, outcome, detail, err := runExecSteps(runCtx, req.Steps, func(ctx context.Context, i int, _ string) (stepOutput, error) {
		out, err := d.execGuardedCap(ctx, vm, append(append([]string(nil), stepPrefix...), stepArgv(stepPaths[i])...), dir, ProjectStepOutputCap)
		// With the error, whatever the exec had (the in-guest limit ends a step with its
		// output and no error; the host deadline is the exec's error).
		return stepOutput{stdout: out.stdout, stderr: out.stderr, stdoutTruncated: out.stdoutTruncated,
			stderrTruncated: out.stderrTruncated, exitCode: out.exitCode, timedOut: out.timedOut}, err
	})
	if err != nil {
		return fail, err
	}
	res.Steps, res.Outcome, res.Detail = steps, outcome, detail
	// The steps are done: the grant ends before its trace is read.
	res.CallTrace = endDCGuard(guard)

	// The artifacts, after a failed or timed-out step too, within a short grace past
	// the run's deadline (projectArtifactGrace).
	runDeadline, _ := runCtx.Deadline()
	actx, cancelArtifacts := context.WithDeadline(ctx, artifactDeadline(runDeadline))
	defer cancelArtifacts()
	arts, truncated, err := d.collectArtifacts(actx, vm, dir, req.Artifacts)
	setArtifacts(&res, arts, truncated, err)
	return res, nil
}

// collectArtifacts returns the requested artifacts artifactScript lists, read in one
// download, which stops at maxArtifactBytesTotal and reports the rest cut.
func (d *DockerCloud) collectArtifacts(ctx context.Context, vm dcVM, dir string, paths []string) ([]Artifact, bool, error) {
	if len(paths) == 0 {
		return nil, false, nil
	}
	secs := int(time.Until(deadlineOr(ctx, time.Now().Add(projectArtifactGrace))) / time.Second)
	listed, err := d.execLimited(ctx, vm, append([]string{"sh", "-c", artifactScript, "plimsoll-artifacts", dir}, paths...), dir, max(secs, 1), 1<<20)
	if err != nil {
		return nil, false, err
	}
	files, err := selectorAnswer(listed.stdout, listed.exitCode, listed.stdoutTruncated || listed.timedOut, paths)
	if err != nil {
		return nil, false, err
	}
	// One download stream for every real path, each once; the files are then taken in
	// the order requested, two paths naming one file each given its content.
	var reals []string
	for _, f := range files {
		if !slices.Contains(reals, f.real) {
			reals = append(reals, f.real)
		}
	}
	if len(reals) == 0 {
		return nil, false, nil
	}
	got, cut, err := d.wire().download(ctx, vm, reals)
	if err != nil {
		return nil, false, err
	}
	byReal := make(map[string][]byte, len(got))
	last := -1 // the last real path the download returned, by its place in reals
	for _, a := range got {
		byReal[a.Path] = a.Content
		last = max(last, slices.Index(reals, a.Path))
	}
	arts, truncated, err := collectArtifacts(ctx, files, func(_ context.Context, real string, _ int64) ([]byte, bool, error) {
		data, ok := byReal[real]
		if !ok && cut && slices.Index(reals, real) > last {
			// The download stopped at the total before this file: it does not fit. One
			// absent before the last file returned was gone, not cut.
			return nil, false, errArtifactBudget
		}
		return data, ok, nil
	})
	if errors.Is(err, errArtifactBudget) {
		return arts, true, nil
	}
	return arts, truncated, err
}

// deadlineOr is ctx's deadline, or fallback when it has none.
func deadlineOr(ctx context.Context, fallback time.Time) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return fallback
}

// runCeiling is the longest one E2B or Docker Cloud run may take: the configured
// maximum, or 120 seconds when none is set.
func runCeiling(max time.Duration) time.Duration {
	if max <= 0 {
		return 120 * time.Second
	}
	return max
}

// clampRunTimeout applies an E2B or Docker Cloud provider's default (30 seconds when none
// is set) and ceiling (runCeiling) to a requested budget.
func clampRunTimeout(req, def, max time.Duration) time.Duration {
	if def <= 0 {
		def = 30 * time.Second
	}
	return providerkit.ClampTimeout(req, def, runCeiling(max))
}
