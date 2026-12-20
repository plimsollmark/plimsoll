package openshell

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/internal/boundary"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/egress"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runnerwire"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runtimeclass"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

const (
	// smokeTimeout bounds the whole smoke test; the first create on a gateway may pull
	// the image (within the start allowance at the vm tier, createBox).
	smokeTimeout = 120 * time.Second
	// minSwept is the fewest paths the write sweep must have tried. A probe that
	// swept nothing would report an empty writable set and prove nothing.
	minSwept = 100
)

// smokeEvidence is what the last passing SmokeTest measured.
type smokeEvidence struct {
	GatewayVersion string
	Sandbox        string
	PolicyHash     string
	Node           string
	// Languages are the interpreters the image answered with (javascript always,
	// python when python3 runs), which Environments states.
	Languages []sandbox.Language
	// Swept paths had a write attempted; Writable are the directories that accepted
	// one (all at or beneath /tmp), WritableFiles the regular files outside the
	// sandbox's own /tmp that opened for append (none).
	Swept         int
	Writable      []string
	WritableFiles []string
	// Egress is each connection attempt's outcome (an error code; never "open").
	Egress map[string]string
	// DNS is what example.com resolved to inside: a synthetic mapping address, not a
	// real resolution. Interfaces are the network interfaces the guest sees.
	DNS        string
	Interfaces []string
	// The sandbox's own cgroup limits, read inside it. pids.max is the gateway-wide
	// process limit.
	MemoryMax, CPUMax, PidsMax string
	// Kernel is the first line of the kernel log as the guest read it, and Uptime how
	// long the guest's kernel had been up when the probe read it, in seconds, recorded on
	// every tier; at the vm tier proveInside held the same reads to a VM of its own.
	Kernel string
	Uptime string
	// BootIDs are the boot IDs of the smoke test's two sandboxes at the vm tier, which must
	// differ, and InsideTook how long each one's check from inside took (proveInside).
	BootIDs    []string
	InsideTook []time.Duration
	// TmpMount is /tmp's line in /proc/mounts (the last, if it is mounted over).
	TmpMount string
	// The runner round trip with a project at the size ceiling.
	PlanBytes int
	RoundTrip time.Duration
	// The kill proof: the hung command's processes alive before its exec stream was
	// cancelled, and how long after the cancellation none were left.
	HungProcesses int
	KillConfirmed time.Duration
}

// lastSmoke returns the last passing SmokeTest's measurements, or nil.
func (p *Provider) lastSmoke() *smokeEvidence {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.smoke
}

// SmokeTest proves on one throwaway sandbox what every run relies on, using the run
// paths themselves:
//   - the gateway runs the docker driver (the tier);
//   - a sandbox is created with the run policy and limits and reads both back exactly;
//   - from inside, a write attempted at every candidate path succeeds only under /tmp
//     (Landlock enforces the policy; this is proven, not assumed), no connection leaves
//     the sandbox, and the sandbox's own cgroup carries the requested memory and CPU
//     limits;
//   - the runner round-trips a project at the 4 MiB ceiling through the project exec
//     path, stdin plan and sentinel report included, and the step cannot open the
//     runner's plan descriptor, report descriptor or memory;
//   - a hung command and the process it started are killed when their exec stream is
//     cancelled, confirmed gone by a second exec: the mechanism behind every timeout.
//
// It creates one sandbox and deletes it afterwards, so the daemon runs it once at
// startup, never on a poll path. Each claim is recorded as its check passes, and the
// record must match claims (claims.go) before the evidence is kept.
func (p *Provider) SmokeTest(ctx context.Context) error {
	if err := p.cfg.validate(); err != nil {
		return err
	}
	proof := claims.Start()
	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	tier, err := p.checkDriver(ctx)
	if err != nil {
		return fmt.Errorf("openshell smoke: %w", err)
	}
	// At the vm tier create checks the sandbox from inside (proveInside), as it checks every
	// run's and session's.
	b, err := p.create(ctx)
	if err != nil {
		return fmt.Errorf("openshell smoke: %w", err)
	}
	defer p.deleteLater(ctx, b)
	// The driver's report and the sandbox's policy and limits, read back by create.
	proof.Proved(boundary.SetupReadBack, "SmokeTest")
	ev := smokeEvidence{GatewayVersion: p.gatewayVersion(), Sandbox: b.name, PolicyHash: p.policyHash}
	if err := p.smokeTwoKernels(ctx, tier, b, &ev, proof); err != nil {
		return err
	}

	if err := p.smokeProbe(ctx, b, &ev, proof); err != nil {
		return fmt.Errorf("openshell smoke: %w", err)
	}
	if err := p.smokeRunner(ctx, b, tier, &ev, proof); err != nil {
		return fmt.Errorf("openshell smoke: runner round trip: %w", err)
	}
	if err := p.smokeKill(ctx, b, &ev, proof); err != nil {
		return fmt.Errorf("openshell smoke: %w", err)
	}
	if err := p.smokeLanguages(ctx, b, &ev, proof); err != nil {
		return fmt.Errorf("openshell smoke: %w", err)
	}
	if err := proof.Done(); err != nil {
		return err
	}

	p.mu.Lock()
	p.smoke = &ev
	p.mu.Unlock()
	slog.Info("openshell smoke passed",
		"gateway_version", ev.GatewayVersion, "tier", tier.String(), "policy_hash", ev.PolicyHash,
		"swept", ev.Swept, "writable", ev.Writable, "egress", ev.Egress, "dns", ev.DNS, "interfaces", ev.Interfaces,
		"memory_max", ev.MemoryMax, "cpu_max", ev.CPUMax, "pids_max", ev.PidsMax, "tmp_mount", ev.TmpMount,
		"kernel", ev.Kernel, "uptime", ev.Uptime, "boot_ids", ev.BootIDs, "inside_check_took", ev.InsideTook,
		"plan_bytes", ev.PlanBytes, "round_trip", ev.RoundTrip,
		"hung_processes", ev.HungProcesses, "kill_confirmed_after", ev.KillConfirmed, "languages", ev.Languages)
	return nil
}

// smokeLanguages runs each interpreter once (sandbox.LanguageProbe); node must answer,
// since the runner is node, and the others may.
func (p *Provider) smokeLanguages(ctx context.Context, b box, ev *smokeEvidence, proof *boundary.Proof) error {
	argv := []string{"sh", "-c", sandbox.LanguageProbe()}
	out, err := p.exec(ctx, b, argv, nil, nil, 4096, 4096)
	if err != nil {
		return fmt.Errorf("language probe: %w", err)
	}
	if out.exitCode != 0 {
		return fmt.Errorf("language probe exited %d", out.exitCode)
	}
	ev.Languages = sandbox.ProbedLanguages(string(out.stdout))
	if !slices.Contains(ev.Languages, sandbox.LanguageJavaScript) {
		return errors.New("language probe: node did not answer")
	}
	proof.Proved(boundary.Languages, "smokeLanguages")
	return nil
}

// smokeProbeScript runs with `node -`. The write sweep attempts a write at every
// candidate: each mount point, the standard top-level directories, OpenShell's own,
// HOME and the working directory, and every directory beneath a candidate that can be
// listed (the kernel's /proc and /sys trees only at their mount points). A directory
// gets a file created and removed; a regular file an append-open that writes nothing.
// Device nodes are skipped: a write to one (/dev/null) discards, it does not store.
// Then it tries to leave the sandbox, and reads its own cgroup limits.
const smokeProbeScript = `const fs = require("fs"), net = require("net"), dns = require("dns"), cr = require("crypto");
const report = { node: process.version, helper: ` + nativehelper.CheckExpr + ` };
const mounts = fs.readFileSync("/proc/mounts", "utf8").trim().split("\n").map(l => l.split(" ")[1].replace(/\\040/g, " "));
const mountSet = new Set(mounts);
const kernel = p => p === "/proc" || p.startsWith("/proc/") || p === "/sys" || p.startsWith("/sys/");
const queue = ["/", "/bin", "/boot", "/dev", "/dev/shm", "/dev/mqueue", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt",
  "/opt", "/root", "/run", "/sbin", "/srv", "/tmp", "/usr", "/usr/local", "/var", "/var/tmp", "/var/log", "/sandbox",
  "/.openshell", "/work", process.env.HOME || "/", process.cwd(), ...mounts];
const seen = new Set(), writable = [], writableFiles = [];
const probeName = "/.plimsoll-write-probe-" + process.pid;
let swept = 0;
while (queue.length && swept < 50000) {
  const p = queue.shift();
  if (seen.has(p)) continue;
  seen.add(p);
  if (kernel(p) && !mountSet.has(p)) continue;
  let st;
  try { st = fs.lstatSync(p); } catch { continue; }
  swept++;
  if (st.isDirectory()) {
    const f = (p === "/" ? "" : p) + probeName;
    try { fs.writeFileSync(f, "x"); fs.unlinkSync(f); writable.push(p); } catch {}
    if (kernel(p)) continue;
    let ents = [];
    try { ents = fs.readdirSync(p, { withFileTypes: true }); } catch {}
    for (const d of ents) if (d.isDirectory() || d.isFile()) queue.push((p === "/" ? "" : p) + "/" + d.name);
  } else if (st.isFile()) {
    try { fs.closeSync(fs.openSync(p, "a")); writableFiles.push(p); } catch {}
  }
}
Object.assign(report, { swept, writable, writableFiles });
const tcp = (host, port) => new Promise(done => {
  const s = net.connect({ host, port });
  const t = setTimeout(() => { s.destroy(); done("timeout"); }, 3000);
  s.on("connect", () => { clearTimeout(t); s.destroy(); done("open"); });
  s.on("error", e => { clearTimeout(t); done(e.code || String(e)); });
});
const read = f => { try { return fs.readFileSync(f, "utf8").trim(); } catch (e) { return "unreadable: " + e.code; } };
(async () => {
  const egress = {};
  egress["tcp 1.1.1.1:443"] = await tcp("1.1.1.1", 443);
  egress["tcp 8.8.8.8:53"] = await tcp("8.8.8.8", 53);
  egress["tcp [2606:4700:4700::1111]:443"] = await tcp("2606:4700:4700::1111", 443);
  egress["tcp [2001:4860:4860::8888]:53"] = await tcp("2001:4860:4860::8888", 53);
  try { await fetch("https://example.com", { redirect: "manual", signal: AbortSignal.timeout(4000) }); egress["https://example.com"] = "open"; }
  catch (e) { egress["https://example.com"] = (e.cause && e.cause.code) || (e.name === "TimeoutError" ? "timeout" : e.name) || String(e); }
  report.egress = egress;
  report.dns = await new Promise(done => dns.lookup("example.com", { all: true }, (e, a) => done(e ? e.code : a.map(x => x.address).join(","))));
  report.memoryMax = read("/sys/fs/cgroup/memory.max");
  report.cpuMax = read("/sys/fs/cgroup/cpu.max");
  report.pidsMax = read("/sys/fs/cgroup/pids.max");
  report.tmpMount = read("/proc/mounts").split("\n").filter(l => l.split(" ")[1] === "/tmp").pop() || "";
  report.interfaces = read("/proc/net/dev").split("\n").slice(2).map(l => l.split(":")[0].trim()).filter(Boolean);
  report.uptime = read("/proc/uptime").split(" ")[0];
  try { report.kernel = require("child_process").execFileSync("dmesg", { encoding: "utf8", timeout: 3000, maxBuffer: 1 << 20 }).split("\n")[0]; }
  catch (e) { report.kernel = "error: " + (e.code || e.status); }
  process.stdout.write(JSON.stringify(report));
})();
`

// smokeReport is what smokeProbeScript prints.
type smokeReport struct {
	Node          string                  `json:"node"`
	Helper        nativehelper.FileReport `json:"helper"` // the project runner's file, as the probe reads it
	Swept         int                     `json:"swept"`
	Writable      []string                `json:"writable"`
	WritableFiles []string                `json:"writableFiles"`
	Egress        map[string]string       `json:"egress"`
	DNS           string                  `json:"dns"`
	MemoryMax     string                  `json:"memoryMax"`
	CPUMax        string                  `json:"cpuMax"`
	TmpMount      string                  `json:"tmpMount"`
	PidsMax       string                  `json:"pidsMax"`
	Interfaces    []string                `json:"interfaces"`
	Kernel        string                  `json:"kernel"`
	Uptime        string                  `json:"uptime"`
}

// smokeTwoKernels holds the vm tier to two sandboxes: create checked the first from inside
// (proveInside), and a second must pass the same check with another boot ID, or proveInside
// refuses it: two sandboxes on one kernel are not each in a VM of its own. The first sandbox
// of a node is the one the boot ID cannot judge (private review of 2026-12-10, question 3).
func (p *Provider) smokeTwoKernels(ctx context.Context, tier sandbox.IsolationClass, b box, ev *smokeEvidence, proof *boundary.Proof) error {
	if tier != sandbox.IsolationVM {
		proof.Skipped(boundary.TierInside)
		return nil
	}
	second, err := p.create(ctx)
	if err != nil {
		return fmt.Errorf("openshell smoke: a second sandbox, whose kernel must not be the first's: %w", err)
	}
	p.deleteLater(ctx, second)
	ev.BootIDs = []string{b.inside.Boot, second.inside.Boot}
	ev.InsideTook = []time.Duration{b.inside.Took, second.inside.Took}
	proof.Proved(boundary.TierInside, "smokeTwoKernels")
	return nil
}

// smokeProbe runs the probe and checks the writable set, egress and limits.
func (p *Provider) smokeProbe(ctx context.Context, b box, ev *smokeEvidence, proof *boundary.Proof) error {
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := p.exec(pctx, b, sessionkit.StartupNodeArgv("-"), nil, []byte(smokeProbeScript), 1<<20, maxOutputBytes)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	if out.exitCode != 0 {
		return fmt.Errorf("probe exited %d on image %q (an image without node cannot serve runs): %s", out.exitCode, p.cfg.Image, strings.TrimSpace(string(out.stderr)))
	}
	var report smokeReport
	if err := json.Unmarshal(out.stdout, &report); err != nil {
		return fmt.Errorf("unparseable probe report %q: %w", truncate(out.stdout, 200), err)
	}
	// The relays and the session programs start with sessionkit.NodeSignalFlag.
	if err := sessionkit.CheckNodeVersion(report.Node); err != nil {
		return fmt.Errorf("image %q: %w", p.cfg.Image, err)
	}
	// The project runner is the native helper this plimsolld carries, or the image is
	// refused here, before any project runs through it. The sandbox runs on the gateway's
	// machine, not plimsolld's, so the check is against the one helper built (x86-64).
	if err := report.Helper.CheckBuilt(); err != nil {
		return fmt.Errorf("image %q: %w; plimsoll starts that file as the project runner of every project, so the image must carry the native helper of this plimsolld's release (docs/openshell.md says how)", p.cfg.Image, err)
	}
	ev.Node, ev.Swept, ev.Writable, ev.WritableFiles = report.Node, report.Swept, report.Writable, report.WritableFiles
	ev.Egress, ev.DNS, ev.Interfaces = report.Egress, report.DNS, report.Interfaces
	ev.MemoryMax, ev.CPUMax, ev.PidsMax, ev.TmpMount = report.MemoryMax, report.CPUMax, report.PidsMax, report.TmpMount
	if err := proof.Check(boundary.WritablePlaces, "smokeProbe", checkWritable(report.Swept, report.Writable, report.WritableFiles)); err != nil {
		return err
	}
	if err := proof.Check(boundary.NoEgress, "smokeProbe", checkEgress(report.Egress)); err != nil {
		return err
	}
	// A sandbox of the kubernetes driver is a pod with an interface of its own, held shut
	// by the driver's network policy, which the egress attempts above test.
	if p.cfg.RuntimeClass == "" {
		if err := proof.Check(boundary.LoopbackOnly, "smokeProbe", checkInterfaces(report.Interfaces)); err != nil {
			return err
		}
	} else {
		proof.Skipped(boundary.LoopbackOnly)
	}
	// Recorded on every tier; at the vm tier proveInside has judged the same reads.
	ev.Kernel, ev.Uptime = report.Kernel, report.Uptime
	if p.cfg.DiskMB > 0 {
		if err := proof.Check(boundary.WritableBounds, "smokeProbe", checkTmpMount(report.TmpMount, p.cfg.DiskMB)); err != nil {
			return err
		}
	} else {
		proof.Skipped(boundary.WritableBounds)
	}
	if err := checkLimits(report.MemoryMax, report.CPUMax, p.cfg.memoryMB(), p.cfg.cpus()); err != nil {
		return err
	}
	proof.Proved(boundary.MemoryLimit, "smokeProbe")
	proof.Proved(boundary.CPULimit, "smokeProbe")
	return nil
}

// checkTmpMount proves the disk cap from inside the sandbox: with DiskMB set, /tmp
// must be a tmpfs of exactly that size (the kernel prints it in KiB) mounted noexec,
// nosuid and nodev. The per-run read-back only proves the gateway kept the driver
// config; this proves the driver turned it into the mount.
func checkTmpMount(line string, diskMB int) error {
	if diskMB <= 0 {
		return nil
	}
	f := strings.Fields(line)
	if len(f) < 4 || f[1] != "/tmp" || f[2] != "tmpfs" {
		return fmt.Errorf("SANDBOX_DISK_MB is set but /tmp is not a tmpfs inside the sandbox (mount line %q); the disk cap is not in force", truncate([]byte(line), 200))
	}
	opts := strings.Split(f[3], ",")
	for _, want := range []string{"noexec", "nosuid", "nodev", "size=" + strconv.Itoa(diskMB*1024) + "k"} {
		if !slices.Contains(opts, want) {
			return fmt.Errorf("/tmp is mounted %q, without %s; the disk cap is not in force as configured", f[3], want)
		}
	}
	return nil
}

// underTmp reports whether path is /tmp or beneath it: the only writable directory
// the policy grants.
func underTmp(path string) bool { return path == "/tmp" || strings.HasPrefix(path, "/tmp/") }

func checkWritable(swept int, dirs, files []string) error {
	if swept < minSwept {
		return fmt.Errorf("the write sweep tried only %d paths, too few to prove the writable set", swept)
	}
	sawTmp := false
	var outside []string
	for _, d := range dirs {
		if d == "/tmp" {
			sawTmp = true
		}
		if !underTmp(d) {
			outside = append(outside, d)
		}
	}
	for _, f := range files {
		if !underTmp(f) {
			outside = append(outside, f)
		}
	}
	if len(outside) > 0 {
		return fmt.Errorf("paths outside /tmp accept writes: %v; the filesystem policy is not in force", outside)
	}
	if !sawTmp {
		return errors.New("/tmp does not accept writes, so projects cannot run")
	}
	return nil
}

// checkEgress requires every attempt to have gone unanswered or been refused inside the
// sandbox (egress.Closed): a refusal or a TLS failure is an answer from outside, which
// this check once passed as closed.
func checkEgress(outcomes map[string]string) error {
	if len(outcomes) == 0 {
		return errors.New("the probe reported no egress attempts")
	}
	if left := egress.Left(outcomes); len(left) > 0 {
		return fmt.Errorf("egress is OPEN: %v; the deny-all network policy is not in force", left)
	}
	return nil
}

// bootSlack is how much longer than the host's own measurement a freshly booted guest's
// uptime may read: a guest clock that runs fast (this project's WSL host ran about 5%
// fast, 2026-11-05) or a coarse first tick must not refuse a kernel that did boot after
// the sandbox was asked for. A node's kernel has been up for as long as the node, hours at
// the least on any cluster that has run a pod before, so the slack lets no runc pod pass.
const (
	bootSlackRatio = 1.10
	bootSlack      = 2 * time.Second
)

// checkOwnBoot holds the vm tier to a kernel that booted after its sandbox was asked
// for: the guest's uptime (from /proc/uptime) may not exceed the time since plimsoll sent
// the create, with bootSlack. A pod under runc shares its node's kernel, up since the node
// booted; a Kata pod's VM boots its own kernel for the pod. It stands in for the
// agent-sandbox provider's comparison of the guest's boot ID with its node's, because
// OpenShell tells a client nothing of the node a sandbox runs on. A node whose kernel
// booted after the create (a node that came up for this very pod) would pass: this
// catches a class that maps a Kata name to another runtime, not a hostile node.
func checkOwnBoot(uptime string, sinceAsked time.Duration) error {
	secs, err := strconv.ParseFloat(uptime, 64)
	if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
		return fmt.Errorf("the guest's uptime reads %q, not a number of seconds, so its kernel cannot be told from its node's", runtimeclass.Truncate(uptime, 40))
	}
	up := time.Duration(secs * float64(time.Second))
	if limit := time.Duration(float64(sinceAsked)*bootSlackRatio) + bootSlack; up > limit {
		return fmt.Errorf("the runtime class is Kata's but the guest's kernel has been up %v, longer than the %v since its sandbox was asked for: the sandbox runs on a kernel that was already running, not a VM of its own", up.Round(time.Second), sinceAsked.Round(time.Millisecond))
	}
	return nil
}

// checkInterfaces holds the sandbox to loopback alone, as measured on a v0.1.2
// gateway's docker driver (2026-09-28). The egress attempts above prove only that
// nothing answered at that moment; an interface other than loopback means the
// sandbox has a network path that a policy, not its structure, is holding shut.
func checkInterfaces(ifaces []string) error {
	if len(ifaces) == 1 && ifaces[0] == "lo" {
		return nil
	}
	return fmt.Errorf("the sandbox's network interfaces are %q, not loopback alone", ifaces)
}

// checkLimits compares the sandbox's own cgroup files with the requested limits:
// memory.max in bytes, and cpu.max as "quota period" whose ratio is the CPU count.
func checkLimits(memoryMax, cpuMax string, memoryMB int, cpus float64) error {
	if want := strconv.Itoa(memoryMB << 20); memoryMax != want {
		return fmt.Errorf("the sandbox's memory.max is %q, want %s (%d MiB)", memoryMax, want, memoryMB)
	}
	quota, period, ok := strings.Cut(cpuMax, " ")
	q, qerr := strconv.ParseFloat(quota, 64)
	per, perr := strconv.ParseFloat(period, 64)
	if !ok || qerr != nil || perr != nil || per <= 0 || math.Abs(q/per-cpus) > 0.001 {
		return fmt.Errorf("the sandbox's cpu.max is %q, want a quota of %v CPU", cpuMax, cpus)
	}
	return nil
}

// smokeProject is a project at the size ceiling: a 4 MiB file whose JSON plan is
// about 6 MiB, since encoding/json escapes each '<' as six bytes. Its step writes the
// file's length and SHA-256, which the host compares with its own.
func smokeProject() (sandbox.ProjectRequest, string) {
	const mainJS = `const fs=require("fs"),c=require("crypto");
const pid=process.env.PLIMSOLL_RUNNER_PID;
if(!/^[0-9]+$/.test(pid||"")) throw new Error("runner pid missing");
for(const [path,flags] of [["/fd/0",fs.constants.O_RDONLY],
 ["/fd/1",fs.constants.O_RDONLY],["/fd/1",fs.constants.O_WRONLY],
 ["/mem",fs.constants.O_RDONLY]]){
  try{const fd=fs.openSync("/proc/"+pid+path,flags);fs.closeSync(fd);throw new Error("runner descriptor opened");}
  catch(e){if(e.code!=="EACCES" && e.code!=="EPERM") throw e;}
}
const b=fs.readFileSync("data/blob.txt");` +
		`fs.writeFileSync("out.txt",b.length+" "+c.createHash("sha256").update(b).digest("hex"));`
	const line = "abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefghi<abcdefgh\n"
	size := sandbox.MaxProjectBytes - len(mainJS) - 1024
	blob := strings.Repeat(line, size/len(line)+1)[:size]
	return sandbox.ProjectRequest{
		Files:     []sandbox.File{{Path: "main.js", Content: mainJS}, {Path: "data/blob.txt", Content: blob}},
		Steps:     []string{sessionkit.GuestNode + " main.js"},
		Artifacts: []string{"out.txt"},
	}, fmt.Sprintf("%d %x", len(blob), sha256.Sum256([]byte(blob)))
}

func (p *Provider) smokeRunner(ctx context.Context, b box, tier sandbox.IsolationClass, ev *smokeEvidence, proof *boundary.Proof) error {
	req, want := smokeProject()
	if err := sandbox.ValidateProjectRequest(req); err != nil {
		return err
	}
	const budget = 60 * time.Second
	key, err := runnerwire.NewKey()
	if err != nil {
		return err
	}
	plan := runnerwire.Plan{Steps: req.Steps, Budget: budget, Artifacts: req.Artifacts, ReportKey: key}
	for _, f := range req.Files {
		plan.Files = append(plan.Files, runnerwire.File(f))
	}
	planJSON, err := plan.Encode()
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, budget+runnerGrace)
	defer cancel()
	start := time.Now()
	res, err := p.runPlan(rctx, b, tier, planJSON, key, nil)
	ev.PlanBytes, ev.RoundTrip = len(planJSON), time.Since(start)
	if err != nil {
		return err
	}
	if res.Outcome != sandbox.ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
		detail := res.Detail
		if len(res.Steps) > 0 {
			detail += " " + truncate([]byte(res.Steps[0].Stderr), 300)
		}
		return fmt.Errorf("outcome %v with %d steps: %s", res.Outcome, len(res.Steps), strings.TrimSpace(detail))
	}
	if len(res.Artifacts) != 1 || string(res.Artifacts[0].Content) != want {
		return fmt.Errorf("the step's artifact does not match the %d-byte plan's content", len(planJSON))
	}
	// The step completed, so each of its opens of the runner's descriptors and memory
	// was refused (it throws on any that opens).
	proof.Proved(boundary.RunPath, "smokeRunner")
	proof.Proved(boundary.ControlChannel, "smokeRunner")
	return nil
}

// smokeKill starts a command that never ends and forks a second that never ends,
// waits until both run, cancels the exec stream, and requires a second exec to find
// neither left.
func (p *Provider) smokeKill(ctx context.Context, b box, ev *smokeEvidence, proof *boundary.Proof) error {
	marker := "plimsoll-hang-" + providerkit.RandHex(6)
	// The two hanging processes stand in for a guest's, so they are the guest's node.
	hang := []string{"sh", "-c", sessionkit.GuestNode + " -e 'setInterval(() => {}, 1000)' " + marker + " & exec " + sessionkit.GuestNode + " -e 'setInterval(() => {}, 1000)' " + marker}
	// The counting script reaches the sandbox on stdin, so its own command line does
	// not carry the marker it counts.
	countScript := []byte(`const fs = require("fs"); let n = 0;
for (const d of fs.readdirSync("/proc")) {
  if (!/^[0-9]+$/.test(d)) continue;
  try { if (fs.readFileSync("/proc/" + d + "/cmdline", "latin1").includes("` + marker + `")) n++; } catch {}
}
process.stdout.write(String(n));`)
	count := func() (int, error) {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		out, err := p.exec(cctx, b, sessionkit.StartupNodeArgv("-"), nil, countScript, 64, maxOutputBytes)
		if err != nil {
			return 0, fmt.Errorf("process count: %w", err)
		}
		if out.exitCode != 0 {
			return 0, fmt.Errorf("process count exited %d: %s", out.exitCode, truncate(out.stderr, 200))
		}
		return strconv.Atoi(string(out.stdout))
	}

	hangCtx, stopHang := context.WithCancel(ctx)
	defer stopHang()
	type result struct {
		out execOutput
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := p.exec(hangCtx, b, hang, nil, nil, maxOutputBytes, maxOutputBytes)
		done <- result{out, err}
	}()
	stop := func() result {
		stopHang()
		return <-done
	}
	for deadline := time.Now().Add(15 * time.Second); ; {
		n, err := count()
		if err != nil {
			stop()
			return err
		}
		if n >= 2 {
			ev.HungProcesses = n
			break
		}
		select {
		case r := <-done:
			return fmt.Errorf("the hung command ended before it was cancelled (exited=%v, exit %d): %v", r.out.exited, r.out.exitCode, r.err)
		default:
		}
		if time.Now().After(deadline) {
			stop()
			return fmt.Errorf("the hung command never started (%d of its processes seen)", n)
		}
		if err := providerkit.Sleep(ctx, 100*time.Millisecond); err != nil {
			stop()
			return err
		}
	}
	cancelled := time.Now()
	if r := stop(); r.out.exited {
		return fmt.Errorf("the hung command exited on its own (exit %d)", r.out.exitCode)
	}
	for deadline := time.Now().Add(p.killWait); ; {
		n, err := count()
		if err != nil {
			return err
		}
		if n == 0 {
			ev.KillConfirmed = time.Since(cancelled)
			proof.Proved(boundary.DeadlineKill, "smokeKill")
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cancelling the exec stream left %d of its processes running after %v; the run deadline would not stop hostile code", n, time.Since(cancelled).Round(time.Millisecond))
		}
		if err := providerkit.Sleep(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
