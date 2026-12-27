package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/internal/boundary"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// requestedSize is the CPU count and memory a create asks for: the operator's
// envelope, or the Micro size where it is unset.
func (d *DockerCloud) requestedSize() (uint32, int) {
	cpus, memMiB := uint32(d.MaxVCPU), d.MaxMemoryMB
	if cpus == 0 {
		cpus = dcDefaultCPUs
	}
	if memMiB == 0 {
		memMiB = dcDefaultMemoryMiB
	}
	return cpus, memMiB
}

// ---- lifecycle ----

// dcVM is a live sandbox handle. name is ours and known before create; id and
// endpoint come from the service.
type dcVM struct {
	name     string
	id       string
	endpoint string
	// billEnd is when its cloud TTL ends it, taken from the create's answer: the latest a
	// sandbox whose delete gives up bills until (TeardownGaveUpUntil); zero before then.
	billEnd time.Time
}

func (d *DockerCloud) instance() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.instanceID == "" {
		d.instanceID = providerkit.RandHex(8)
	}
	return d.instanceID
}

func (d *DockerCloud) namePrefix() string { return dcNamePrefix + d.instance() + "-" }

// create starts a sandbox, waits for it to run, and verifies it. Deny-all egress
// comes from the account's cloud network policy, not from the request (see
// dcConnect.createSandbox); every run reads the effective policy back before any
// guest code runs (verifyEgressDenied). On any failure after the request is sent it deletes
// the sandbox by name, since the service may have created it even when the answer
// never arrived.
//
// While the create's outcome is unknown (its answer is not a refusal, or its
// operation is still running when the run gives up), a delete that finds no sandbox
// proves nothing: the create can still finish after it, and that sandbox bills until
// the next reconciliation or its TTL. So unless the delete removed the sandbox, the
// run is charged as one whose delete gave up (TeardownGaveUp).
func (d *DockerCloud) create(ctx context.Context, budget time.Duration) (dcVM, error) {
	return d.createLabeled(ctx, budget, nil)
}

// createLabeled is create with labels recorded on the sandbox (REST only).
func (d *DockerCloud) createLabeled(ctx context.Context, budget time.Duration, labels map[string]string) (dcVM, error) {
	vm := dcVM{name: d.namePrefix() + providerkit.RandHex(8)}
	d.leases.Track(vm.name) // before the request, so the reconciler never races this create
	// The cloud TTL: for a run, its start allowance and its own budget (start), and
	// dcTTLSlack more.
	ttl := budget + dcTTLSlack
	ok, unknown, unsent := false, false, false
	defer func() {
		switch {
		case ok:
		case unsent:
			d.leases.Untrack(vm.name) // nothing was sent, so nothing can exist
		case !d.destroy(ctx, vm) && unknown:
			slog.Error("dockercloud: a create whose outcome is unknown left no sandbox to delete; it may still appear, and orphan reconciliation or its cloud TTL will reap it",
				"sandbox", vm.name)
			// The TTL runs from when the service made the sandbox, no later than now, so
			// it ends no later than this.
			TeardownGaveUpUntil(ctx, time.Now().Add(ttl))
		}
	}()

	cpus, memMiB := d.requestedSize()
	spec := dcCreateSpec{
		name:      vm.name,
		image:     strings.TrimSpace(d.Image),
		startCmd:  dcStartCmd,
		ttl:       ttl,
		cpus:      cpus,
		memoryMiB: memMiB,
		labels:    labels,
	}
	if s := strings.TrimSpace(d.StoreImage); s != "" {
		id, _, err := parseStoreImage(s)
		if err == nil && d.rest() {
			// validateConfig refuses this pairing: REST reports no booted digest.
			err = errors.New("dockercloud: a store image needs the Connect API")
		}
		if err != nil {
			unsent = true
			return dcVM{}, err
		}
		spec.image, spec.storeImage = "", id
	}
	reported, err := d.wire().createSandbox(ctx, spec)
	if err != nil {
		unsent, unknown = dcCreateOutcome(err)
		var ce *dcCreateError
		if errors.As(err, &ce) {
			vm.id = ce.id // the cleanup deletes by ID when the service named one under this create's name
			unknown = unknown || ce.foreign
			if ce.stage == dcCreateSend && dcRefused(ce.err) {
				// The service refused the create by a code that says it did nothing, so no
				// code ran: marked, not left to read as "may have run". The cleanup still
				// sends one delete by this create's own name (TestDockerCloudDeletesOnEveryExitPath):
				// a refusal is believed for the mark, not for the bill, and the delete of a
				// name that exists nowhere is one quick answer unless the service is also
				// refusing deletes (a quota storm, where it can hold an admission slot for
				// the three tries; kept as the cheaper risk, review 2026-10-26). Its quota answer
				// ("Maximum running sandboxes quota reached (10)", resource_exhausted over
				// HTTP 429, 2026-10-05) is a capacity refusal a caller may retry later;
				// any other refusal is about this configuration or account.
				if dcCodeIs(ce.err, "resource_exhausted") {
					// Shed like the daemon's own admission: ErrAtCapacity, so the caller
					// gets ResourceExhausted in plimsoll's words and the daemon does not count
					// a fault; the service's own text stays in this log line.
					slog.Warn("dockercloud: create refused for capacity", "sandbox", vm.name, "error", err.Error())
					return dcVM{}, AtCapacity(CapacityProvider, dcQuotaFull{})
				}
				return dcVM{}, NotDispatched(RefusalEnvironment, err)
			}
		}
		return dcVM{}, err
	}
	// The TTL runs from when the service made the sandbox, no later than its answer, so
	// it ends no later than this: from here a delete that gives up charges until then
	// (destroy).
	vm.billEnd = time.Now().Add(ttl)
	sb := reported.view()
	// The reported ID is used, for the run and for its delete, only once the same answer
	// names the sandbox this create requested: an ID under another name could be
	// another run's sandbox (round-3 review). On a mismatch vm.id stays empty, so the
	// cleanup deletes by this create's own name, which only its own sandbox carries.
	if sb.name != vm.name {
		unknown = true // what this create made cannot be accounted for: charged as given up
		return dcVM{}, fmt.Errorf("dockercloud create sandbox: service reports name %q, requested %q", truncateForError(sb.name), vm.name)
	}
	vm.id = sb.id
	if vm.id == "" {
		return dcVM{}, errors.New("dockercloud create sandbox: running sandbox has no id")
	}
	if err := d.verifySandbox(reported); err != nil {
		return dcVM{}, err
	}
	vm.endpoint = strings.TrimRight(strings.TrimSpace(sb.endpoint), "/") // as verifySandbox parsed it
	ok = true
	return vm, nil
}

// dcQuotaFull is a create Docker Cloud refused for capacity: it is ErrAtCapacity to the
// daemon (ResourceExhausted, not a fault) and says so in plimsoll's words.
type dcQuotaFull struct{}

func (dcQuotaFull) Error() string {
	return "dockercloud: Docker Cloud refused the sandbox because the account's quota of running sandboxes is full; retry shortly"
}
func (dcQuotaFull) Is(target error) bool { return target == ErrAtCapacity }

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// verifySandbox checks what the service reports about a new sandbox before any
// guest code runs: an endpoint the token may be sent to, resources within the
// configured maximum, and (when the image is pinned) the digest it booted.
func (d *DockerCloud) verifySandbox(reported dcReported) error {
	sb := reported.view()
	if sb.endpoint == "" {
		return errors.New("dockercloud create sandbox: no sandbox endpoint reported")
	}
	if sb.endpointRefused != nil {
		return sb.endpointRefused
	}
	if _, err := parseDockerCloudURL(sb.endpoint, "sandbox endpoint"); err != nil {
		return fmt.Errorf("dockercloud create sandbox: %w", err)
	}
	// Checked against what was requested, including the Micro default when the
	// operator set no envelope: a sandbox that reports no size, or a larger one than
	// requested, is refused (it could bill, or hold, more than asked for).
	wantCPU, wantMiB := d.requestedSize()
	if sb.cpus == nil || sb.memoryMiB == nil {
		return errors.New("dockercloud verify resources: sandbox reports no CPU or memory size")
	}
	if *sb.cpus == 0 || uint64(*sb.cpus) > uint64(wantCPU) {
		return fmt.Errorf("dockercloud sandbox exceeds CPU cap: reported %v, requested %d", derefUint(sb.cpus), wantCPU)
	}
	if *sb.memoryMiB == 0 || uint64(*sb.memoryMiB) > uint64(wantMiB) {
		return fmt.Errorf("dockercloud sandbox exceeds memory cap: reported %v MiB, requested %d", derefUint(sb.memoryMiB), wantMiB)
	}
	if want, pinned := d.pinnedDigest(); pinned {
		image := d.imageName()
		if !sb.reportsBootedDigest {
			// The REST API reports no booted digest (probe 2026-10-04), so the most it
			// can show is that the service recorded the pinned reference it was sent.
			// That is the request, not evidence of what booted: hardened mode needs the
			// Connect transport, which reports the booted digest.
			if !strings.HasSuffix(strings.ToLower(sb.recordedImage), "@"+strings.ToLower(want)) {
				return fmt.Errorf("dockercloud sandbox recorded image %q, configured %s", truncateForError(sb.recordedImage), image)
			}
			return nil
		}
		// A pinned image is a claim about what boots, so it needs evidence: a
		// sandbox that reports no booted digest is refused, not waved through.
		if sb.imageDigest == "" {
			return errors.New("dockercloud sandbox reported no booted image digest; cannot prove the pinned image is the one running")
		}
		if !strings.EqualFold(sb.imageDigest, want) {
			// The cloud reports the platform manifest it booted, not a multi-platform
			// index (verified 2026-09-24: an index pin booted its linux/amd64 entry).
			return fmt.Errorf("dockercloud sandbox booted image digest %s, configured %s; pin the image's linux/amd64 manifest digest, not a multi-platform index", truncateForError(sb.imageDigest), want)
		}
	}
	return nil
}

func derefUint(p *protoUint) string {
	if p == nil {
		return "nothing"
	}
	return strconv.FormatUint(uint64(*p), 10)
}

// destroy deletes the sandbox, retrying, on its own context so it still runs after
// the run's context is cancelled or expired. A NOT_FOUND is success. The name is
// untracked whatever happens: once the run is over, anything still alive under
// this instance's name prefix is an orphan, and ReconcileOrphans (or the cloud TTL)
// reaps it. removed reports that a delete operation completed for a sandbox that
// existed; a NOT_FOUND and a delete that gave up both leave it false.
func (d *DockerCloud) destroy(ctx context.Context, vm dcVM) (removed bool) {
	defer d.leases.Untrack(vm.name)
	const attempts = meteredDeleteAttempts
	for i := 0; i < attempts; i++ {
		attempt, cancel := context.WithTimeout(context.Background(), meteredDeleteBudget)
		existed, err := d.wire().deleteSandbox(attempt, vm, "delete-"+vm.name)
		cancel()
		if err == nil {
			return existed
		}
		if i == attempts-1 {
			slog.Error("dockercloud: failed to delete sandbox; orphan reconciliation or its cloud TTL will reap it",
				"sandbox", vm.name, "id", vm.id, "attempts", attempts, "error", err)
			// It bills until its TTL ends: for a run, at least the run's deadline plus 30 s.
			if vm.billEnd.IsZero() {
				TeardownGaveUp(ctx)
			} else {
				TeardownGaveUpUntil(ctx, vm.billEnd)
			}
			return false
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	return false
}

// Drain waits, within ctx, for the sandboxes of the runs still in flight to be deleted. Its
// error names what it leaves; a delete that gave up logged its name.
func (d *DockerCloud) Drain(ctx context.Context) error {
	if err := d.leases.Wait(ctx); err != nil {
		return fmt.Errorf("dockercloud: sandboxes %w", err)
	}
	return nil
}

const (
	// The labels every session sandbox carries: that it is one, and its expiry in Unix
	// seconds.
	dcSessionLabel = "plimsoll-session"
	dcExpiresLabel = "plimsoll-expires"
	// dcSessionReap is how far past its declared expiry a session sandbox is deleted by
	// any instance.
	dcSessionReap = 5 * time.Minute
)

// sessionPastExpiry reports whether a listed sandbox is a session's whose declared expiry
// passed more than dcSessionReap ago: any instance reaps it, since a stopped sandbox has
// no deadline of its own.
func sessionPastExpiry(labels map[string]string, now time.Time) bool {
	if labels[dcSessionLabel] != "1" {
		return false
	}
	secs, err := strconv.ParseInt(labels[dcExpiresLabel], 10, 64)
	return err == nil && now.After(time.Unix(secs, 0).Add(dcSessionReap))
}

// ReconcileOrphans deletes every sandbox named with this instance's prefix that no
// run is tracking: a create whose answer never arrived and whose delete-by-name
// also failed, or a teardown whose retries all failed. Names are tracked before a
// create is sent, so an in-flight run is never touched, and sandboxes of other
// instances (even under the same token) never match the prefix. It also deletes,
// whichever instance made it, a session sandbox more than dcSessionReap past the expiry
// its labels declare: a stopped sandbox has no deadline of its own, so one a crashed
// daemon left would otherwise stay.
//
// One pass reads at most dcMaxListPages pages, from where the last pass stopped, and the
// next pass goes on from where this one stops, back to the first page after the last:
// starting every pass at page one would never reach a sandbox past the bound while the
// first pages stay full (found in review, 2026-10-27). A pass whose context ends reads
// its unfinished page again next time. A saved token the service refuses (the API states
// no lifetime for one; an assumption that it outlives the minute between passes) starts
// the pass over at page one; any other list error sends the next pass to page one.
func (d *DockerCloud) ReconcileOrphans(ctx context.Context) (int, error) {
	if strings.TrimSpace(d.Token) == "" {
		return 0, errors.New("DOCKER_SBX_TOKEN is not set")
	}
	prefix := d.namePrefix()
	deleted := 0
	d.mu.Lock()
	token := d.reapFrom
	d.mu.Unlock()
	resume := func(from string) {
		d.mu.Lock()
		d.reapFrom = from
		d.mu.Unlock()
	}
	for page := 0; page < dcMaxListPages; page++ {
		sandboxes, next, err := d.wire().listSandboxes(ctx, token)
		if err != nil && page == 0 && token != "" && ctx.Err() == nil {
			token = ""
			sandboxes, next, err = d.wire().listSandboxes(ctx, token)
		}
		if err != nil {
			if ctx.Err() == nil {
				token = ""
			}
			resume(token)
			return deleted, fmt.Errorf("dockercloud list sandboxes: %w", err)
		}
		for _, sb := range sandboxes {
			name := sb.name
			mine := strings.HasPrefix(name, prefix)
			if d.leases.Tracked(name) || (!mine && (!strings.HasPrefix(name, dcNamePrefix) || !sessionPastExpiry(sb.labels, time.Now()))) {
				continue
			}
			if _, err := d.wire().deleteSandbox(ctx, dcVM{name: name, id: sb.id}, "reap-"+name); err != nil {
				slog.Error("dockercloud: failed to delete orphaned sandbox", "sandbox", name, "error", err)
				continue
			}
			slog.Warn("dockercloud: deleted orphaned sandbox", "sandbox", name, "created_at", sb.createdAt)
			deleted++
		}
		if err := ctx.Err(); err != nil {
			resume(token)
			return deleted, fmt.Errorf("dockercloud reconcile: %w", err)
		}
		token = next
		resume(token)
		if next == "" {
			return deleted, nil
		}
	}
	slog.Debug("dockercloud: orphan reconciliation read its pages for this pass; the next pass goes on from here", "pages", dcMaxListPages)
	return deleted, nil
}

// ---- startup smoke test ----

// dcSmokeHangPath is the staged step the smoke's time-limit probe hangs in.
const dcSmokeHangPath = "/tmp/plimsoll-smoke-hang.sh"

// SmokeTest proves the configured account, image and endpoint serve this provider's
// contract by exercising one throwaway sandbox end to end: capabilities, create
// with the deny-all policy, the effective policy read back, directory creation and
// upload into the project dir, and a probe run through the exact project-step path
// (the exec wrapper around `sh <script>`), which reports the node runtime, the
// working directory and, from inside the guest, whether egress is really denied;
// then a hung command and a flood prove the in-guest time limit and output cap.
// It creates one billable sandbox, so the daemon runs it once at startup and never
// on a poll path. Each claim is recorded as its check passes, and the record must
// match dockerCloudClaims (dockercloud_claims.go).
func (d *DockerCloud) SmokeTest(ctx context.Context) error {
	proof := dockerCloudClaims.Start()
	if err := d.Preflight(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, dcSmokeTimeout)
	defer cancel()
	if err := d.wire().checkCapabilities(ctx); err != nil {
		return fmt.Errorf("dockercloud smoke: %w", err)
	}
	vm, err := d.create(ctx, remainingBudget(ctx, dcSmokeTimeout))
	if err != nil {
		return fmt.Errorf("dockercloud smoke: %w", err)
	}
	defer d.destroy(ctx, vm)
	// create refuses a sandbox whose reported size exceeds the request (verifySandbox).
	proof.Proved(boundary.MemoryLimit, "SmokeTest")
	proof.Proved(boundary.CPULimit, "SmokeTest")
	if err := d.verifyEgressDenied(ctx, vm); err != nil {
		return fmt.Errorf("dockercloud smoke: %w", err)
	}
	// The capabilities, the new sandbox's endpoint and booted image, its policy read back.
	proof.Proved(boundary.SetupReadBack, "SmokeTest")
	dir := d.projectDir()
	const stepPath = "/tmp/plimsoll-smoke-step.sh"
	if err := d.mkdirs(ctx, vm, map[string]struct{}{dir: {}}); err != nil {
		return fmt.Errorf("dockercloud smoke: create project dir: %w", err)
	}
	files := []File{
		{Path: pathpkg.Join(dir, "plimsoll-smoke.cjs"), Content: vmSmokeProbe},
		{Path: stepPath, Content: sessionkit.GuestNode + " plimsoll-smoke.cjs\n"},
		{Path: dcSmokeHangPath, Content: "sleep 30\n"},
	}
	if err := d.wire().upload(ctx, vm, files); err != nil {
		return fmt.Errorf("dockercloud smoke: stage probe: %w", err)
	}
	out, err := d.execGuarded(ctx, vm, []string{"sh", stepPath}, dir)
	if err != nil {
		return fmt.Errorf("dockercloud smoke: run probe: %w", err)
	}
	if out.exitCode != 0 {
		// 127 is the missing-tool signature: sh could not find node or timeout.
		return fmt.Errorf("dockercloud smoke: probe exited %d on image %q (an image missing node, timeout or head cannot serve runs): %s",
			out.exitCode, d.imageName(), strings.TrimSpace(out.stderr))
	}
	var report struct {
		Node string `json:"node"`
		Cwd  string `json:"cwd"`
	}
	if err := json.Unmarshal([]byte(out.stdout), &report); err != nil {
		return fmt.Errorf("dockercloud smoke: unparseable probe report %q: %w", out.stdout, err)
	}
	if report.Node == "" {
		return errors.New("dockercloud smoke: probe reported no node version")
	}
	if report.Cwd != dir {
		return fmt.Errorf("dockercloud smoke: probe ran in %q, not the project dir %q; the step working directory is not honored", report.Cwd, dir)
	}
	proof.Proved(boundary.RunPath, "SmokeTest")
	if err := egressShownClosed("dockercloud", out.stdout); err != nil {
		return fmt.Errorf("dockercloud smoke: %w", err)
	}
	proof.Proved(boundary.NoEgress, "SmokeTest")

	// The bounds the API does not give must actually hold in this guest. busybox
	// `timeout` fails open when kill(2) is refused (its watcher reads the error as
	// "the process is gone"), so a hung command must really be killed at the limit,
	// and a flood must really be capped. The hung command takes a step's shape
	// (stepArgv: an outer shell, then the script's), since a timeout that ends only its
	// direct child leaves the step running with its output open, which the bare sleep
	// this probe used to be never showed (review, 2026-10-26).
	hang, err := d.execLimited(ctx, vm, stepArgv(dcSmokeHangPath), "", 1, d.maxOutput())
	if err != nil {
		return fmt.Errorf("dockercloud smoke: time-limit probe (a timeout that ends only a step's outer shell leaves the step running): %w", err)
	}
	if !hang.timedOut {
		return fmt.Errorf("dockercloud smoke: the in-guest time limit is not in force (a hung step exited %d instead of being ended at 1 s; the image's timeout must end the step's whole process group)", hang.exitCode)
	}
	proof.Proved(boundary.DeadlineKill, "SmokeTest")
	flood, err := d.execLimited(ctx, vm, []string{"yes"}, "", 10, d.maxOutput())
	if err != nil {
		return fmt.Errorf("dockercloud smoke: output-cap probe: %w", err)
	}
	if !flood.stdoutTruncated || flood.exitCode == 0 || len(flood.stdout) != d.maxOutput() {
		return fmt.Errorf("dockercloud smoke: the in-guest output cap is not in force (exit %d, %d bytes, truncated=%v)",
			flood.exitCode, len(flood.stdout), flood.stdoutTruncated)
	}
	proof.Proved(boundary.OutputCap, "SmokeTest")
	// The languages a project step or a session's cell can use: JavaScript, proved above,
	// and each other language whose check answers (LanguageSpecs).
	langs := []Language{LanguageJavaScript}
	if probed, err := d.execLimited(ctx, vm, []string{"sh", "-c", LanguageProbe()}, "", 30, 4096); err == nil && probed.exitCode == 0 {
		for _, l := range ProbedLanguages(probed.stdout) {
			if !slices.Contains(langs, l) {
				langs = append(langs, l)
			}
		}
	}
	proof.Proved(boundary.Languages, "SmokeTest")
	if err := proof.Done(); err != nil {
		return err
	}
	d.mu.Lock()
	d.langs = langs
	d.mu.Unlock()
	return nil
}

// languages are the languages the smoke test proved, none before it has run.
func (d *DockerCloud) languages() []Language {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.langs)
}
