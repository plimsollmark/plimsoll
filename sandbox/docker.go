package sandbox

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/lease"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// DockerSandbox executes JavaScript in a throwaway, locked-down container. The
// code is piped to `node -` on stdin (no escaping games). Its only host mounts are
// a fixed read-only resolv.conf and the broker socket of a granted run or a
// session. The container has no network, a read-only root, dropped capabilities,
// a non-root user, and memory/PID/CPU caps, so hostile code is contained and
// cannot reach the host, the bridge, or the network.
//
// For a real host/VM boundary against hostile code, set Runtime to "runsc"
// (gVisor): docker then runs the container under a user-space kernel instead of
// sharing the host kernel via runc. runc alone is NOT a hostile-code boundary;
// gVisor (or the E2B microVM provider) is. See docs/gvisor.md to install runsc.
type DockerSandbox struct {
	Image        string // snippet image (plain node), for RunJavaScript
	ProjectImage string // toolchain image (node + tsc/tsx/eslint), for RunProject
	// ModuleImage is the simulation worker image for RunModule
	// (docker/sim.Dockerfile): the supervised worker plus the AOT-compiled simulators
	// it may load, under /models. "" = module runs unsupported.
	ModuleImage string
	Runtime     string // OCI runtime, e.g. "runsc" (gVisor). "" = docker default (runc)
	Memory      string // e.g. "256m"
	PidsLimit   string // e.g. "128"
	CPUs        string // e.g. "1"
	WorkDiskMB  int    // size of the writable /work tmpfs for project runs (MiB); 0 = derived from DiskBudgetMB, else 128
	TmpDiskMB   int    // size of the writable /tmp tmpfs (MiB); 0 = 16
	ShmDiskMB   int    // size of the writable /dev/shm tmpfs (MiB); 0 = 16

	// DiskBudgetMB is the AGGREGATE writable-storage budget for one run (MiB).
	// A container's writable surfaces are separate mounts (/tmp, /dev/shm, and
	// /work for projects) — capping each one is not the same as capping their sum,
	// and it is the sum that hostile code fills. When set, Preflight fails unless
	// tmp+shm+work fits inside it; an unset WorkDiskMB is derived as the budget's
	// remainder so the mounts sum to exactly the budget. 0 = no aggregate check
	// (per-mount defaults still apply). All of these are tmpfs, so pages are also
	// charged to the container's memory cgroup — the budget bounds host RAM/disk,
	// not a lazily-provisioned overlay.
	DiskBudgetMB int

	// GuestUID is the uid (and gid) every sandbox process runs as; its identity check
	// runs as GuestUID + 1. 0 = defaultGuestUID. Preflight refuses one this host's
	// /etc/passwd or /etc/group names.
	GuestUID int

	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	ProjectTimeout time.Duration
	MaxProjectTime time.Duration
	MaxOutputBytes int

	// Seccomp is the syscall-filter policy applied to the container. Kernel attack
	// surface is the primary escape vector for a shared-kernel runtime, so this is
	// applied EXPLICITLY rather than trusting docker's implicit default (which some
	// daemon configs disable outright when an alternate --runtime is set). Values:
	//   ""            -> docker's built-in default profile
	//   "<path.json>" -> a custom profile file (verified to exist at Preflight)
	//   "unconfined"  -> disable seccomp (NOT for hostile code; opt-out escape hatch)
	// Ignored for Runtime=="runsc" (gVisor), which does its own syscall interception.
	Seccomp string
	// SeccompSDK is the profile a run gets in place of Seccomp when its grant asks for
	// the local address a standard client library reaches the broker through (the
	// profile set sdk_env), which needs the IPv4 TCP sockets the shipped default denies:
	// SeccompSDKDerived ("derived": made from Seccomp at Preflight, deriveSDKSeccomp) or
	// an operator's own file. It needs Seccomp to be a profile file (verifySeccomp) and
	// is selected per dispatch from the grant
	// (dockerSeccomp.seccompFor); every other run keeps Seccomp. "" means no variant:
	// such a run is refused before dispatch when Seccomp is a file.
	SeccompSDK string

	// RequirePinnedImages fails Preflight unless Image and ProjectImage are pinned to
	// an immutable @sha256: digest. The sandbox image is the TCB confining hostile
	// code; a mutable tag can be repushed under you. Off by default (dev ergonomics);
	// turn on for a hardened deployment.
	RequirePinnedImages bool

	// SEAM(supply-chain-provenance): today image provenance is "pin by @sha256:
	// digest, then launch the Preflight-verified content ID" (see verifyImageForRun
	// and verifiedImageIDs). That is immutability by pinning. An alternative
	// provenance model (buildpack-built, auto-patched base images carrying signed
	// attestations, the posture some platforms bundle) would attach at the Preflight
	// image-verification step, as an additional or alternative check selected by
	// config. Whatever the provenance story, a run must still launch a
	// content-addressed ID this provider inspected, never a mutable tag. See
	// docs/seams.md#supply-chain-provenance (buildpacks explained there).

	// Preflight pins the daemon endpoint used by every later CLI call. Without
	// this, a change to DOCKER_CONTEXT or ~/.docker/config.json after startup could
	// redirect a run to a remote daemon and invalidate the local broker/teardown
	// assumptions. These fields are internal runtime evidence, not configuration.
	preflightMu     sync.Mutex
	stateMu         sync.RWMutex
	daemonHost      string
	ready           bool
	runtimeVerified bool
	verifiedRuntime string
	// verifiedGuestUID is the guest uid the last Preflight checked; a different one
	// is not ready until Preflight runs again.
	verifiedGuestUID int
	// runtimeBannerLine is what the smoke container's `dmesg` printed first, read
	// only under runsc. It is identity information for an operator's log and
	// nothing else: gVisor's own documentation says the banner is trivially forged,
	// so IsolationClass never reads these fields. See RuntimeBanner.
	runtimeBannerLine string
	runtimeBannerRead bool
	// wall is the known-hole check of the first Preflight that passed (WallCheck).
	wall WallCheck
	// verifiedImageIDs maps the configured image references to the content-addressed
	// IDs whose configs were actually inspected (no VOLUMEs). Runs launch these IDs,
	// not the mutable tags, so a tag re-pointed after Preflight cannot substitute an
	// unverified image (and with it, auto-created unbounded writable volumes).
	verifiedImageIDs map[string]string
	// verifiedImageEnvs are those images' environments, as their configs declare them
	// for the platform a run selects: what guest processes start with (guestArgv).
	verifiedImageEnvs map[string][]string
	// verifiedManifestIDs are the platform manifests selected from each verified
	// outer image index. An empty value means this Docker store did not expose a
	// verifiable manifest descriptor.
	verifiedManifestIDs map[string]string
	// verifiedSeccomp is the pinned seccomp profiles the last Preflight verified
	// (docker_seccomp.go): what runs apply and what their records name.
	verifiedSeccomp dockerSeccomp
	// verifiedSeccompSettings are the two settings verifiedSeccomp was made from; a
	// changed setting is not ready until Preflight runs again, as a changed runtime is.
	verifiedSeccompSettings [2]string
	// verifiedGuard is the guest guard file the last Preflight wrote or checked
	// (writeGuestGuard): every container mounts it and starts its commands behind it.
	verifiedGuard    string
	verifiedPlatform string
	lastVerified     time.Time
	// loopbackListen, when a test sets it, replaces hostAPIListen as the address the
	// forwarder of a run with sdk_env listens on, so a listener that cannot bind can be
	// exercised (hostAPIListenAddr).
	loopbackListen string
	// projectRunner, when a test sets it, is the command started as the project runner in
	// place of dockerProjectRunner, in a run, a granted run and a session call alike
	// (runnerCommand): the runner equivalence suite (docker_runner_equivalence_test.go)
	// starts the runner under a wrapper through it. Nothing a daemon reads sets it.
	projectRunner []string
	// provenImageIDs are the image IDs the last successful SmokeTest probed, by
	// reference; nil until one has run. Runs launch only these once it has: a tag
	// re-pointed after startup names content whose lockdown, runner guard and
	// languages nobody proved (review F1).
	provenImageIDs map[string]string
	// provenGuard is the guest guard's policy word (guestGuardPolicy) the last successful
	// SmokeTest proved in force from a guest-started program in every image (smokeGuestGuard);
	// "" until one has, and again while one runs. GuestGuard states it.
	provenGuard string
	// leases holds the name of every container this process started (a run's, a smoke check's,
	// a session's, a pool member's) from before its docker run starts until its cleanup is
	// over, so ReconcileOrphans spares it and Drain waits for it.
	leases lease.Set
	// quarantine holds the containers whose removal could not be confirmed, each with
	// the capacity of the call that made it, until ReconcileOrphans confirms it gone.
	quarantine providerkit.Quarantine
	// reapSkipped is whether the last orphan pass was skipped for want of a pinned daemon
	// (noteReapSkipped logs each change).
	reapSkipped   atomic.Bool
	preflightNow  func() time.Time // test clock; nil uses time.Now
	preflightWait time.Duration    // bounded wait on preflight contention; 0 uses the default

	// projectLanguages are the interpreters the project image ran in SmokeTest.
	projectLanguages []Language
	// workScope is whether the last SmokeTest saw the helper's work scope answer under the
	// configured runtime (smokeRunner): false until one has, and where the kernel lacks what
	// the scope needs (statx's mount id, openat2: before Linux 5.8), so sessions then state
	// the sandbox scope alone (sessionFileScopes).
	workScope bool
	// sessions are the open sessions, the opens in flight and the container removals
	// still running (docker_session.go).
	sessions sessionkit.Registry
	// pool is the session pool, when StartSessionPool started one (docker_pool.go).
	pool atomic.Pointer[dockerPool]
	// instanceID names this value on every container it starts (dockerInstanceLabel),
	// made on first use.
	instanceOnce sync.Once
	instanceID   string
}

const (
	dockerDefaultTimeout     = 5 * time.Second
	dockerMaxTimeout         = 30 * time.Second
	dockerProjectTimeout     = 30 * time.Second
	dockerMaxProjectTime     = 120 * time.Second
	dockerDefaultOutputBytes = 64 << 10
	dockerPreflightTimeout   = 10 * time.Second
	dockerPreflightCacheTTL  = 5 * time.Second

	// dockerPreflightWaitDefault bounds how long a caller that loses the preflight
	// race waits for the in-flight probe to publish its result. A probe is a few
	// docker CLI calls, so this covers the normal case comfortably while keeping
	// the worst case bounded for latency-sensitive callers like readiness polls.
	dockerPreflightWaitDefault = 2 * time.Second
	dockerPreflightPoll        = 20 * time.Millisecond
)

// A preflight's budget is held under PreflightBound, which the daemon's readiness budget
// is derived from: a larger number here does not compile.
const _ = uint64(PreflightBound - dockerPreflightTimeout)

// snippetCeiling and projectCeiling are the longest a snippet or project run may
// take; the timeout functions cut a request to them and Environments states them.
func (d *DockerSandbox) snippetCeiling() time.Duration {
	if d.MaxTimeout > 0 {
		return d.MaxTimeout
	}
	return dockerMaxTimeout
}

func (d *DockerSandbox) projectCeiling() time.Duration {
	if d.MaxProjectTime > 0 {
		return d.MaxProjectTime
	}
	return dockerMaxProjectTime
}

func (d *DockerSandbox) snippetTimeout(requested time.Duration) time.Duration {
	def := d.DefaultTimeout
	if def <= 0 {
		def = dockerDefaultTimeout
	}
	return providerkit.ClampTimeout(requested, def, d.snippetCeiling())
}

func (d *DockerSandbox) projectTimeout(requested time.Duration) time.Duration {
	def := d.ProjectTimeout
	if def <= 0 {
		def = dockerProjectTimeout
	}
	return providerkit.ClampTimeout(requested, def, d.projectCeiling())
}

func (d *DockerSandbox) maxOutput() int {
	if d.MaxOutputBytes > 0 {
		return d.MaxOutputBytes
	}
	return dockerDefaultOutputBytes
}

// DefaultDocker returns a DockerSandbox with conservative limits.
func DefaultDocker(image string) *DockerSandbox {
	if image == "" {
		image = "node:22-alpine"
	}
	return &DockerSandbox{
		Image:          image,
		ProjectImage:   "plimsoll/sandbox:latest",
		Memory:         "256m",
		PidsLimit:      "256",
		CPUs:           "1",
		DefaultTimeout: dockerDefaultTimeout,
		MaxTimeout:     dockerMaxTimeout,
		ProjectTimeout: dockerProjectTimeout,
		MaxProjectTime: dockerMaxProjectTime,
		MaxOutputBytes: dockerDefaultOutputBytes,
	}
}

func validateDockerImage(image string) error {
	if strings.TrimSpace(image) == "" {
		return errors.New("docker image is required")
	}
	if image != strings.TrimSpace(image) {
		return fmt.Errorf("docker image %q has surrounding whitespace", image)
	}
	if strings.HasPrefix(image, "-") {
		return fmt.Errorf("docker image %q starts with '-' and would be parsed as a docker run option", image)
	}
	return nil
}

// tmpDiskMB / shmDiskMB / workDiskMB are the effective per-mount tmpfs sizes.
func (d *DockerSandbox) tmpDiskMB() int {
	if d.TmpDiskMB > 0 {
		return d.TmpDiskMB
	}
	return 16
}

func (d *DockerSandbox) shmDiskMB() int {
	if d.ShmDiskMB > 0 {
		return d.ShmDiskMB
	}
	return 16
}

func (d *DockerSandbox) workDiskMB() int {
	if d.WorkDiskMB > 0 {
		return d.WorkDiskMB
	}
	// With an aggregate budget, an unset /work takes the remainder so the
	// writable mounts sum to exactly the budget.
	if d.DiskBudgetMB > 0 {
		return d.DiskBudgetMB - d.tmpDiskMB() - d.shmDiskMB()
	}
	return 128
}

// validateWritableBudget fails closed on a writable-storage configuration whose
// mounts cannot fit the aggregate budget. Checked at Preflight so readiness —
// not a hostile run — is what surfaces a misconfigured envelope.
func (d *DockerSandbox) validateWritableBudget() error {
	if d.TmpDiskMB < 0 || d.ShmDiskMB < 0 || d.WorkDiskMB < 0 || d.DiskBudgetMB < 0 {
		return errors.New("docker writable-storage sizes cannot be negative")
	}
	if d.DiskBudgetMB == 0 {
		return nil
	}
	tmp, shm, work := d.tmpDiskMB(), d.shmDiskMB(), d.workDiskMB()
	if work < 1 {
		return fmt.Errorf("docker disk budget %d MiB leaves no room for /work after /tmp (%d) + /dev/shm (%d); raise SANDBOX_DISK_MB or shrink the fixed mounts", d.DiskBudgetMB, tmp, shm)
	}
	if sum := tmp + shm + work; sum > d.DiskBudgetMB {
		return fmt.Errorf("docker writable mounts total %d MiB (/tmp %d + /dev/shm %d + /work %d), exceeding the %d MiB disk budget", sum, tmp, shm, work, d.DiskBudgetMB)
	}
	return nil
}

// lockdownArgs returns the common `docker run` isolation flags for a named,
// throwaway container. workTmpfs adds a writable work dir for project runs. seccomp is
// the profile this container applies (the run's selection, dockerSeccomp.seccompFor):
// a pinned profile path, "unconfined", or "" for docker's built-in profile.
func (d *DockerSandbox) lockdownArgs(name string, expires time.Time, workTmpfs bool, runtime, seccomp string) []string {
	args := []string{
		"run", "--rm", "-i",
		"--name", name,
		// Attached stdout/stderr still stream back to this process, but the daemon
		// must not duplicate hostile output into an unbounded json-file on the host.
		"--log-driver", "none",
	}
	// The container's lifetime, so ReconcileOrphans reaps it if it outlives its CLI
	// and every removal attempt (review F2).
	args = append(args, d.labelArgs(expires)...)
	return append(args, d.lockdownFlags(workTmpfs, runtime, seccomp)...)
}

// launch is the tail of a docker run that starts argv in imageID, whatever the
// image's ENTRYPOINT and CMD say: every process plimsoll starts is one it chose, and
// it starts behind the guest guard (guardFirst), the file guard Preflight wrote,
// mounted read-only at guestGuardTarget (docker_guestguard.go).
func launch(guard, imageID string, argv []string) ([]string, error) {
	if guard == "" {
		return nil, errors.New("docker: no guest guard file was verified at Preflight; nothing starts without it")
	}
	cmd, err := guardFirst(argv)
	if err != nil {
		return nil, err
	}
	return append([]string{"--mount", guestGuardMount(guard), "--entrypoint", cmd[0], imageID}, cmd[1:]...), nil
}

// launchPID1 is launch for a session's container: the guard in its process-1 mode
// (guestGuardPID1), which stays as process 1 behind its own filter, starts argv as its child and
// collects every process that ends in the container, in place of docker's --init (finding
// guest-guard-10).
func launchPID1(guard, imageID string, argv []string) ([]string, error) {
	tail, err := launch(guard, imageID, argv)
	if err != nil {
		return nil, err
	}
	// tail: --mount VALUE --entrypoint GUARD IMAGE -- ARGV...; the mode word goes before "--".
	return slices.Insert(tail, 5, guestGuardPID1), nil
}

// containerExpiry is when a container started under ctx may be reaped
// (dockerExpiresLabel): ctx's deadline, which ends what runs in it. Every caller's
// context has one; without one, the longest a project run may take from now.
func (d *DockerSandbox) containerExpiry(ctx context.Context) time.Time {
	if t, ok := ctx.Deadline(); ok {
		return t
	}
	return time.Now().Add(d.projectCeiling())
}

// lockdownFlags are the flags that confine a container, shared by a run's container
// and a session's.
func (d *DockerSandbox) lockdownFlags(workTmpfs bool, runtime, seccomp string) []string {
	var args []string
	// gVisor (or any alternate OCI runtime) when configured — a real kernel
	// boundary around hostile code, not just runc namespaces.
	if runtime != "" {
		args = append(args, "--runtime", runtime)
	}
	args = append(args,
		"--memory", d.Memory,
		"--memory-swap", d.Memory, // == memory disables swap
		"--pids-limit", d.PidsLimit,
		"--cpus", d.CPUs,
		"--read-only", // immutable root fs
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,size=%dm", d.tmpDiskMB()),
		// Explicitly bound /dev/shm: without this mount the daemon default is a
		// WRITABLE 64 MiB tmpfs that no other cap accounts for.
		"--tmpfs", fmt.Sprintf("/dev/shm:rw,noexec,nosuid,size=%dm", d.shmDiskMB()),
		"--user", d.guestUser(),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		// Limits the run states rather than inherits from the docker daemon: no core
		// files (a crashing guest would otherwise run the host's core_pattern
		// handler), 4096 descriptors (well above what a build or test step holds open
		// at once, against the daemon's default that is often 1048576), and an IPC
		// namespace of its own, said explicitly.
		"--ulimit", "core=0",
		"--ulimit", "nofile=4096:4096",
		"--ipc", "private",
		// WARNING: an image's HEALTHCHECK makes dockerd run the image's command inside
		// this container on an interval, as the sandbox user, with the image's
		// environment: a process plimsoll did not start, beside guest code (measured
		// 2026-10-02: a 1-second check ran in a lockdown container until this flag).
		"--no-healthcheck",
		// No docker init as process 1, said explicitly: a daemon whose own setting is init
		// (daemon.json "init": true, dockerd --init) starts docker's init in front of every
		// run that leaves it unsaid, outside the guest guard (finding guest-guard-39). Process
		// 1 is the guard itself (launch, launchPID1), and the refusing point requires this
		// word in every run (checkGuardedRun).
		dockerNoInit,
	)
	// Pin an EXPLICIT seccomp policy when one is configured, so kernel attack surface
	// is reduced by an audited profile rather than whatever the daemon defaults to
	// (some configs disable the default profile outright when an alternate runtime is
	// set). "" leaves docker's built-in default in force (there is no keyword to name
	// it explicitly — only a path or "unconfined"). gVisor (runsc) answers syscalls in its
	// own user-space kernel, and plimsoll applies no profile there. That is said by name:
	// since release-20261130.0 runsc applies the profile docker hands it to the guest
	// (-oci-seccomp, off by default before), and docker hands it the built-in one when
	// nothing is said, so silence would put a profile in force that the run's record
	// (seccompPolicySkippedRunsc) says was not. The guest guard's filter and the filter
	// around gVisor's own process are not docker's and stay. The profile is the caller's per-run selection
	// (a pinned copy, docker_seccomp.go), never read from the provider's settings here,
	// so two runs at once can apply different profiles with nothing shared.
	if runtime == "runsc" {
		seccomp = "unconfined"
	}
	if seccomp != "" {
		args = append(args, "--security-opt", "seccomp="+seccomp)
	}
	// Always fully network-isolated. When a host-API capability is granted, the
	// container still has NO network — it reaches the host API only through a
	// bind-mounted unix socket (see brokerForRun), so egress is restricted to
	// exactly the broker, nothing else.
	args = append(args, "--network", "none")
	// And no resolver setting of the host: docker would write the host's search
	// domains and nameservers into /etc/resolv.conf even under --network none
	// (guestResolvConf says what reached a guest). A fixed file of plimsoll's is
	// mounted over it, read-only; a bind mount, unlike -v, refuses a missing source.
	// The file is made with the private directory dockerCommand needs, so no container
	// starts without it.
	files, _ := dockerProcessFiles()
	args = append(args, "--mount", bindMountSpec(files.resolvConf, "/etc/resolv.conf"))
	if dockerNativeHelperFile != "" {
		args = append(args, "--mount", bindMountSpec(dockerNativeHelperFile, nativehelper.InContainer))
	}
	if workTmpfs {
		workFlag := fmt.Sprintf("/work:rw,noexec,nosuid,size=%dm,mode=1777", d.workDiskMB())
		args = append(args, "--tmpfs", workFlag, "--workdir", "/work")
	}
	return args
}

// bindMountSpec is docker's --mount value for a read-only bind of the host file
// source at target. Docker reads the value as one CSV record, so each field is
// written by encoding/csv: a comma or quote in a temp directory's path stays inside
// its field.
func bindMountSpec(source, target string) string { return bindMount(source, target, true) }

// bindMount is a `--mount` bind of source at target, CSV-quoted so a source path with a
// comma or a quote is one field; the broker socket mounts use it too, since `-v` splits
// on a colon and a temp directory with one in its path failed every session open with
// docker's own option error (review, 2026-10-26).
func bindMount(source, target string, readonly bool) string {
	fields := []string{"type=bind", "source=" + source, "target=" + target}
	if readonly {
		fields = append(fields, "readonly")
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(fields)
	w.Flush()
	return strings.TrimSuffix(b.String(), "\n")
}

func (d *DockerSandbox) Name() string { return "docker" }

// SupportsProjects is true: the project image bakes the TS toolchain.
func (d *DockerSandbox) SupportsProjects() bool { return true }

func (d *DockerSandbox) SupportsJavaScriptGrants() bool { return true }

// SupportsProjectGrants is true: a project run mounts the same per-run broker socket
// and preloads the host.* client into every step process (node --import), so project
// files reach the host API over the exact shared brokerSession the snippet path uses.
func (d *DockerSandbox) SupportsProjectGrants() bool { return true }

// IsolationClass depends on the OCI runtime: gVisor/runsc puts a user-space kernel
// between guest and host (a real hostile-code boundary → Kernel), while the default
// runc shares the host kernel (namespaces only → Container, NOT a hostile-code
// boundary on its own). This is exactly the distinction the "docker" name hides.
func (d *DockerSandbox) IsolationClass() IsolationClass {
	d.stateMu.RLock()
	verified := d.ready && d.runtimeVerified && d.verifiedRuntime == d.Runtime
	d.stateMu.RUnlock()
	if d.Runtime == "runsc" && verified {
		return IsolationKernel
	}
	return IsolationContainer
}

// guestUID is the uid every sandbox process runs as.
func (d *DockerSandbox) guestUID() int {
	if d.GuestUID == 0 {
		return defaultGuestUID
	}
	return d.GuestUID
}

// guestUser is guestUID as docker's --user value, the group the same number.
func (d *DockerSandbox) guestUser() string {
	u := strconv.Itoa(d.guestUID())
	return u + ":" + u
}

// checkerUser is the user a session's identity check runs as: not the guest's, so no
// process of the session can open the check's stdout or signal it, and with no
// capabilities it can read every process's stat and command line and nothing more
// (measured under runc and gVisor, 2026-10-01).
func (d *DockerSandbox) checkerUser() string {
	u := strconv.Itoa(d.guestUID() + 1)
	return u + ":" + u
}

// validateGuestUID refuses a guest uid outside 1 to maxGuestUID (never root; the guest
// and its identity check below nobody and inside a default user-namespace mapping), and
// one whose uid or uid + 1 is in a band systemd allocates through its own account
// lookup, never in /etc/passwd, so checkGuestUIDUnused could not see a holder: homed
// users (60001 to 60513), greeter users (60578 to 60705) and dynamic service users
// (61184 to 65519; systemd.io/UIDS-GIDS).
func validateGuestUID(uid int) error {
	if uid < 1 || uid > maxGuestUID {
		return fmt.Errorf("SANDBOX_GUEST_UID %d is outside 1 to %d: never root, and it and the identity check's uid (one more) must stay below nobody (65534) and inside a user-namespace mapping of 65,536 uids", uid, maxGuestUID)
	}
	for _, band := range [][2]int{{60001, 60513}, {60578, 60705}, {61184, 65519}} {
		for _, id := range []int{uid, uid + 1} {
			if id >= band[0] && id <= band[1] {
				return fmt.Errorf("SANDBOX_GUEST_UID %d: %d is in %d to %d, a band systemd gives to accounts it never writes to /etc/passwd, so a holder could not be ruled out", uid, id, band[0], band[1])
			}
		}
	}
	return nil
}

func dockerArgs(host string, args ...string) ([]string, error) {
	if host == "" {
		return nil, errors.New("docker daemon endpoint is not verified")
	}
	return append([]string{"--host", host}, args...), nil
}

// SupportsModules reports whether a module image is configured; RunModule
// returns ErrUnsupported otherwise.
func (d *DockerSandbox) SupportsModules() bool { return d.ModuleImage != "" }
