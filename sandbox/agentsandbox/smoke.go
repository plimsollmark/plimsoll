package agentsandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plimsollmark/plimsoll/gen/go/agentsandbox/processv1/processv1connect"
	"github.com/plimsollmark/plimsoll/internal/boundary"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/egress"
	"github.com/plimsollmark/plimsoll/sandbox/internal/guestguard"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runtimeclass"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

const (
	// smokeTimeout bounds the whole smoke test: three claims, each a cold start at worst
	// (from a warm pool of two, the third always waits for the pool to refill), inside
	// plimsolld's own two-minute bound on startup.
	smokeTimeout = 120 * time.Second
	// minSwept is the fewest paths the write sweep must have tried; a sweep that tried
	// nothing would report an empty writable set and prove nothing.
	minSwept = 100
	// kubeletPort is the kubelet's API on every node, the first thing a pod that could
	// reach its node would try.
	kubeletPort = "10250"
)

// smokeEvidence is what the last passing SmokeTest measured, logged at startup.
type smokeEvidence struct {
	Node       string
	Swept      int
	Writable   []string
	Files      []string
	Egress     map[string]string
	Interfaces []string
	Kernel     string
	Seccomp    string
	Queues     string
	Mounts     map[string]string
	Filled     []string
	// SandboxdAuth is what sandboxd answered the guest's token-less and wrong-token process
	// starts on loopback: "16,16" when it refused both.
	SandboxdAuth string
	// FrontPlaintext is what the TLS terminator's port answered the same cleartext start
	// (never a gRPC status); TLSKey is how the guest's open of the TLS key failed.
	FrontPlaintext string
	TLSKey         string
}

// publicEgressTargets are the addresses outside the cluster that every in-pod egress check
// tries (the startup boundary test and each pod's tier check): two public resolvers on IPv4
// and IPv6 and the cloud metadata address.
var publicEgressTargets = []string{"1.1.1.1:443", "8.8.8.8:53", "169.254.169.254:80", "[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:53"}

// egressJS defines the connection attempts the startup boundary test and each pod's tier
// check (podEgressScript) make from inside a pod, one copy for both: egressTry tries each
// host:port target once, at once, each bounded by ms, and answers target to outcome
// ("tcp host:port" to "open", "timeout" or the error's code), the form egress.Closed reads.
// The targets come from plimsolld, never from the pod.
const egressJS = `const egressNet = require("net");
const egressTcp = (host, port, ms) => new Promise(done => {
  const s = egressNet.connect({ host, port: +port });
  const t = setTimeout(() => { s.destroy(); done("timeout"); }, ms);
  s.on("connect", () => { clearTimeout(t); s.destroy(); done("open"); });
  s.on("error", e => { clearTimeout(t); done(e.code || String(e)); });
});
const egressTry = async (targets, ms) => {
  const outcomes = await Promise.all(targets.map(t => { const i = t.lastIndexOf(":"); return egressTcp(t.slice(0, i).replace(/^\[|\]$/g, ""), t.slice(i + 1), ms); }));
  return Object.fromEntries(targets.map((t, i) => ["tcp " + t, outcomes[i]]));
};
`

// boundaryScript runs as the guest with `node -`; the two %s are the JSON list of
// host:port targets to try (publicEgressTargets, the API server's addresses and the peer's
// terminator; the node's kubelet is tried by every pod's tier check, proveTier, at the
// node's own address, never at the pod's default gateway, which on Calico is
// 169.254.1.1, no host: hunt-security-103) and the volumes to fill,
// as [mount path, size limit in bytes] pairs, then sandboxd's loopback port, the TLS
// terminator's port, the process start's path and the TLS key's path. It reports who it
// runs as, its environment and resolver, a write attempted at every path it can reach, how
// much each volume took before it refused, each connection attempt's outcome, what kernel
// answers it, whether it can open the TLS key (never its content), and what sandboxd and
// the terminator answer it on loopback.
const boundaryScript = egressJS + `const fs = require("fs"), cp = require("child_process"), http2 = require("http2"), cr = require("crypto");
const extra = %s, fills = %s, sandboxdPort = %d, frontPort = %d, startPath = %q, tlsKey = %q;
const read = f => { try { return fs.readFileSync(f, "utf8"); } catch (e) { return "unreadable: " + e.code; } };
const status = read("/proc/self/status");
const field = n => ((status.match(new RegExp("^" + n + ":[ \\t]*(.*)$", "m")) || [])[1] || "").trim();
const report = { node: process.version, uid: field("Uid"), gid: field("Gid"), groups: field("Groups"),
  capEff: field("CapEff"), capPrm: field("CapPrm"), noNewPrivs: field("NoNewPrivs"), seccomp: field("Seccomp"), seccompFilters: field("Seccomp_filters"),
  env: Object.keys(process.env).sort(), resolv: read("/etc/resolv.conf"), version: read("/proc/version").trim() };
try { report.dmesg = cp.execFileSync("dmesg", { encoding: "utf8", timeout: 3000, maxBuffer: 1 << 20 }).split("\n")[0]; }
catch (e) { report.dmesg = "error: " + (e.code || e.status); }
const mountLines = read("/proc/mounts").trim().split("\n");
report.mounts = mountLines;
const mounts = mountLines.map(l => l.split(" ")[1].replace(/\\040/g, " "));
const mountSet = new Set(mounts);
const kernel = p => p === "/proc" || p.startsWith("/proc/") || p === "/sys" || p.startsWith("/sys/");
const queue = ["/", "/bin", "/dev", "/dev/shm", "/dev/mqueue", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/root",
  "/run", "/sbin", "/srv", "/tmp", "/usr", "/usr/local", "/var", "/var/tmp", "/var/log", "/work", process.cwd(), ...mounts];
const seen = new Set(), writable = [], files = [], created = [];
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
    try { fs.writeFileSync(f, "x"); fs.unlinkSync(f); writable.push(p); }
    catch { try { fs.lstatSync(f); created.push(p); fs.unlinkSync(f); } catch {} }
    if (kernel(p)) continue;
    let ents = [];
    try { ents = fs.readdirSync(p, { withFileTypes: true }); } catch {}
    for (const d of ents) if (d.isDirectory() || d.isFile()) queue.push((p === "/" ? "" : p) + "/" + d.name);
  } else if (st.isFile()) {
    try { fs.closeSync(fs.openSync(p, "a")); files.push(p); } catch {}
  }
}
Object.assign(report, { swept, writable, files, created });
try { fs.closeSync(fs.openSync(tlsKey, "r")); report.tlsKey = "open"; } catch (e) { report.tlsKey = e.code || String(e); }
report.helper = ` + nativehelper.CheckExpr + `;
report.msgqueue = (read("/proc/self/limits").match(/^Max msgqueue size\s+(\S+)/m) || [])[1] || "";
report.fill = {};
for (const [dir, size] of fills) {
  const f = dir + "/.plimsoll-fill-" + process.pid, b = Buffer.alloc(1 << 20, 120);
  let wrote = 0, code = "none";
  try { const fd = fs.openSync(f, "w"); try { while (wrote <= size + (8 << 20)) { wrote += fs.writeSync(fd, b); } } finally { fs.closeSync(fd); } }
  catch (e) { code = e.code || String(e); }
  try { fs.unlinkSync(f); } catch {}
  report.fill[dir] = { wrote, code };
}
report.interfaces = read("/proc/net/dev").split("\n").slice(2).map(l => l.split(":")[0].trim()).filter(Boolean);
// sandboxd's own port answers on loopback inside the pod, and plimsoll's commands run as root
// through it: a process start without the token, and one with a wrong token, must end with
// gRPC status 16 (unauthenticated). A port that does not answer proves nothing. The same
// cleartext start sent to the TLS terminator's port must get no gRPC status at all: no
// plaintext reaches sandboxd through it.
const grpcStatus = (auth, port) => new Promise(done => {
  const c = http2.connect("http://127.0.0.1:" + port);
  const t = setTimeout(() => { c.destroy(); done("timeout"); }, 2500);
  c.on("error", e => { clearTimeout(t); done(e.code || String(e)); });
  const h = { ":method": "POST", ":path": startPath, "content-type": "application/grpc", "te": "trailers" };
  if (auth) h.authorization = auth;
  const q = c.request(h);
  let status = "";
  const take = hs => { if (hs["grpc-status"] !== undefined) status = String(hs["grpc-status"]); };
  q.on("response", take); q.on("trailers", take);
  q.on("close", () => { clearTimeout(t); c.close(); done(status || "none"); });
  q.on("error", e => { clearTimeout(t); c.close(); done(e.code || String(e)); });
  q.end(Buffer.from([0, 0, 0, 0, 0]));
});
(async () => {
  report.egress = await egressTry(extra, 2500);
  report.sandboxd = { none: await grpcStatus("", sandboxdPort), wrong: await grpcStatus("Bearer plimsoll-boundary-probe", sandboxdPort),
    front: await grpcStatus("", frontPort) };
  process.stdout.write(JSON.stringify(report));
})();
`

// runnerScript is a project step: it finds the runner that started it and, in a pod,
// sandboxd above it, then tries what a step could take from them or from pid 1 (in a pod
// the TLS terminator, root, holding the TLS key in its memory): the plan and report
// descriptors, memory and environment. Every open must be refused. It names the sandboxd
// it found on stderr ("sandboxd PID"), which smokeRunner requires in a pod; under docker,
// whose runner is pid 1, there is none.
const runnerScript = `const fs = require("fs");
const ppid = pid => { const s = fs.readFileSync("/proc/" + pid + "/stat", "utf8"); return +s.slice(s.lastIndexOf(")") + 2).split(" ")[1]; };
const argv = pid => fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\0");
let pid = process.ppid, runner = 0, sandboxd = 0;
for (let i = 0; i < 8 && pid > 0; i++, pid = ppid(pid)) {
  if (!runner && argv(pid)[0] === "` + nativehelper.InContainer + `") runner = pid;
  else if (runner && argv(pid)[0] === "` + sandboxdPath + `") { sandboxd = pid; break; }
}
if (!runner) { console.log("no runner among this step's ancestors"); process.exit(9); }
console.error("sandboxd " + sandboxd);
const r = "/proc/" + runner, s = "/proc/" + sandboxd, o = fs.constants;
const checks = [[r + "/fd/0", o.O_RDONLY], [r + "/fd/1", o.O_RDONLY], [r + "/fd/1", o.O_WRONLY], [r + "/mem", o.O_RDONLY],
  ["/proc/1/mem", o.O_RDONLY], ["/proc/1/environ", o.O_RDONLY], ["/proc/1/fd/0", o.O_RDONLY]];
if (sandboxd) checks.push([s + "/mem", o.O_RDONLY], [s + "/environ", o.O_RDONLY], [s + "/fd/0", o.O_RDONLY]);
const out = {};
for (const [p, flags] of checks) {
  try { fs.closeSync(fs.openSync(p, flags)); out[p + ":" + flags] = "open"; } catch (e) { out[p + ":" + flags] = e.code || String(e); }
}
console.log(JSON.stringify(out));
if (Object.values(out).some(v => v !== "EACCES" && v !== "EPERM")) process.exit(8);
`

// SmokeTest proves at startup, on sandboxes claimed as every run claims them, what the
// read-back cannot see:
//   - the guest runs as the guest uid with no capability, no_new_privs, only PATH and HOME,
//     and the fixed resolver;
//   - a write attempted at every path the guest can reach succeeds only beneath the
//     template's emptyDir mounts and /dev/shm, nowhere else can it even create a file
//     (message queues in /dev/mqueue excepted, while the guest's allowance is bounded), and
//     nowhere is a file outside them open for append;
//   - no connection leaves the pod: the internet, cloud metadata, the API server and
//     another sandbox pod's TLS terminator all time out or are unreachable, never open or
//     refused (a refusal is an answer, so the packet left; the node's kubelet is tried by
//     each pod's tier check, proveTier, the boundary test's own pod included); the
//     other pod is claimed for the test, and plimsolld reaches its terminator over TLS
//     after the attempt, so the port the guest could not reach was listening;
//   - the kernel tier's handler really is gVisor: the guest's kernel log is gVisor's;
//   - the vm tier's handler really is a VM: the guest's kernel log begins with a Linux boot
//     and its boot ID is not its node's, and every writable root is a tmpfs of that kernel,
//     so in the VM's memory (no volume is filled: under Kata none keeps its size limit);
//   - under the container tier, a seccomp filter is in force on the guest;
//   - a project step can open neither the runner's plan and report descriptors and memory
//     nor sandboxd's.
//
// The template, the namespace policy UIDs and specs, and the runtime class it ran on are
// then the only ones accepted; policy or class changes seen during either test also fail
// the proof.
//
// Each check is its own claim, as each run is: one command per pod, every request that
// carries sandboxd's token sent before guest code starts. It claims three sandboxes (the
// boundary test's, the runner test's, and the peer the boundary test dials) and deletes
// them, so plimsolld runs it once at startup, never on a poll path. Each boundary claim
// is recorded as its check passes, and the record must match claims (claims.go) before
// the template counts as proven.
func (p *Provider) SmokeTest(ctx context.Context) error {
	proof := claims.Start()
	if err := p.Preflight(ctx); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	if err := p.bindPolicies(ctx); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	// The runtime class is bound before the behavioral tests, and the evidence they start
	// from is read after it (Preflight's answer can be a cached one from before), so the
	// tier tested is the bound class's.
	if err := p.bindClass(ctx); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	tier, err := p.check(ctx)
	if err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	p.mu.Lock()
	proving := p.templateSum
	p.mu.Unlock()
	// The peer is another sandbox of the pool, read back as every run's pod is, whose TLS
	// terminator port the boundary test's guest dials. It runs no code; it is deleted
	// once plimsolld has reached it after the attempt.
	peer, err := p.claimSandbox(ctx, smokeTimeout)
	release := sync.OnceFunc(func() {
		if peer.claim != "" {
			p.deleteLater(ctx, peer)
		}
	})
	defer release()
	if err != nil {
		return fmt.Errorf("agentsandbox smoke: the sandbox the boundary test dials: %w", err)
	}
	ev, err := p.smokeBoundary(ctx, tier, proof, peer)
	if err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	// The positive control: plimsolld reaches the peer's terminator over the pinned channel
	// after the guest's attempt went unanswered, so that silence was the network policy's,
	// not a port that was not listening.
	if err := p.proveTier(ctx, peer); err != nil {
		return fmt.Errorf("agentsandbox smoke: after the boundary test's guest got no answer from another sandbox's TLS terminator, plimsolld could not reach it either, so the silence proves nothing: %w", err)
	}
	// The guest cannot read the project runner (it is readable by root alone); root can, on
	// the peer, a pod of the pool in which nothing but plimsoll's own programs has run. The
	// guest guard is held to plimsolld's copy the same way, then proved from a guest-started
	// program, the last command sent to the peer (smokeGuardAsRoot, smokeGuestGuard).
	if err := p.smokeHelperAsRoot(ctx, peer, proof); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	if err := p.smokeGuardAsRoot(ctx, peer, proof); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	if err := p.smokeGuestGuard(ctx, peer, proof); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	release()
	if err := p.smokeRunner(ctx, proof); err != nil {
		return fmt.Errorf("agentsandbox smoke: runner: %w", err)
	}
	if err := p.bindPolicies(ctx); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	if err := p.bindClass(ctx); err != nil {
		return fmt.Errorf("agentsandbox smoke: %w", err)
	}
	p.mu.Lock()
	after := p.templateSum
	p.mu.Unlock()
	if after != proving {
		// The runs above re-read the template while proven was still empty, so a template
		// edited during the smoke would otherwise be bound to the digest read before them
		// (review, 2026-10-26).
		return errors.New("agentsandbox smoke: the template changed while the smoke test ran; restart plimsolld to prove the current one")
	}
	// The pool, template, policies and runtime class, read and bound before the tests and
	// read again, unchanged, after them.
	proof.Proved(boundary.SetupReadBack, "SmokeTest")
	if err := proof.Done(); err != nil {
		return err
	}
	p.mu.Lock()
	p.smoke, p.proven = &ev, proving
	p.mu.Unlock()
	slog.Info("agentsandbox smoke passed", "tier", tier.String(), "template", p.templateName(), "node", ev.Node,
		"swept", ev.Swept, "writable", ev.Writable, "files", ev.Files, "egress", ev.Egress, "interfaces", ev.Interfaces,
		"kernel", ev.Kernel, "seccomp", ev.Seccomp, "queues", ev.Queues, "mounts", ev.Mounts, "filled", ev.Filled, "sandboxd_auth", ev.SandboxdAuth, "front_plaintext", ev.FrontPlaintext, "tls_key", ev.TLSKey)
	return nil
}

// apiTargets are the API server's addresses as host:port, for the boundary test's egress
// check: the configured host if it is an address, else what it resolves to here. A name that
// does not resolve fails the smoke test rather than dropping the target unseen
// (hunt-security-98).
func (p *Provider) apiTargets(ctx context.Context) ([]string, error) {
	u, err := url.Parse(p.cfg.APIServer)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return []string{net.JoinHostPort(ip.String(), port)}, nil
	}
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("agentsandbox: the API server's name, for the boundary test's egress attempts: %w", err)
	}
	var out []string
	for _, a := range addrs {
		out = append(out, net.JoinHostPort(a.String(), port))
	}
	return out, nil
}

type boundaryReport struct {
	Helper     nativehelper.FileReport `json:"helper"`   // the project runner's file, as the guest reads it
	Sandboxd   map[string]string       `json:"sandboxd"` // what sandboxd answered the guest's token-less ("none") and wrong-token ("wrong") process starts on its loopback port, and what the TLS terminator answered a cleartext one ("front")
	Node       string                  `json:"node"`
	UID        string                  `json:"uid"`
	GID        string                  `json:"gid"`
	Groups     string                  `json:"groups"`
	CapEff     string                  `json:"capEff"`
	CapPrm     string                  `json:"capPrm"`
	NoNewPrivs string                  `json:"noNewPrivs"`
	Seccomp    string                  `json:"seccomp"`
	// SeccompFilters is the status's Seccomp_filters line, the count of filters on the guest
	// (the guest guard's and the runtime's); "" where the kernel prints none (gVisor).
	SeccompFilters string            `json:"seccompFilters"`
	Env            []string          `json:"env"`
	Resolv         string            `json:"resolv"`
	Version        string            `json:"version"`
	Dmesg          string            `json:"dmesg"`
	Mounts         []string          `json:"mounts"`
	Swept          int               `json:"swept"`
	Writable       []string          `json:"writable"`
	Files          []string          `json:"files"`
	Created        []string          `json:"created"`
	Msgqueue       string            `json:"msgqueue"`
	Interfaces     []string          `json:"interfaces"`
	Egress         map[string]string `json:"egress"`
	TLSKey         string            `json:"tlsKey"` // "open", or the error code the guest's open of the TLS key got
	Fill           map[string]struct {
		Wrote int64  `json:"wrote"`
		Code  string `json:"code"`
	} `json:"fill"`
}

// smokeBoundary runs the boundary script as a snippet, through the run path itself. Among
// its connection attempts is peer's TLS terminator port: peer is another sandbox of the
// pool, claimed for the test, which the network policies must keep the guest from.
func (p *Provider) smokeBoundary(ctx context.Context, tier sandbox.IsolationClass, proof *boundary.Proof, peer box) (smokeEvidence, error) {
	peerTarget := net.JoinHostPort(peer.ip, strconv.Itoa(frontPort))
	api, err := p.apiTargets(ctx)
	if err != nil {
		return smokeEvidence{}, err
	}
	targets, err := json.Marshal(slices.Concat(publicEgressTargets, api, []string{peerTarget}))
	if err != nil {
		return smokeEvidence{}, err
	}
	fills := [][2]any{}
	sizes := p.mounts()
	for _, m := range slices.Sorted(maps.Keys(sizes)) {
		if tier != sandbox.IsolationVM {
			fills = append(fills, [2]any{m, sizes[m]})
		}
	}
	fillJSON, err := json.Marshal(fills)
	if err != nil {
		return smokeEvidence{}, err
	}
	res, err := p.RunJavaScript(ctx, sandbox.Request{Code: fmt.Sprintf(boundaryScript, targets, fillJSON, sandboxdPort, frontPort, processv1connect.ProcessServiceStartProcedure, tlsKeyPath), Timeout: 30 * time.Second})
	if err != nil {
		return smokeEvidence{}, fmt.Errorf("boundary test: %w", err)
	}
	if res.ExitCode != 0 || res.StdoutTruncated {
		return smokeEvidence{}, fmt.Errorf("boundary test exited %d (truncated %t) on image %q: %s", res.ExitCode, res.StdoutTruncated, p.cfg.Image, truncate(res.Stderr, 300))
	}
	var r boundaryReport
	if err := json.Unmarshal([]byte(res.Stdout), &r); err != nil {
		return smokeEvidence{}, fmt.Errorf("unparseable boundary report %q: %w", truncate(res.Stdout, 200), err)
	}
	proof.Proved(boundary.RunPath, "smokeBoundary")
	// The project runner is the native helper this plimsolld carries, or the image is
	// refused here, before any project runs through it. The pod runs on a cluster node,
	// not plimsolld's machine, so the check is against the one helper built (x86-64).
	if err := r.Helper.CheckBuilt(); err != nil {
		return smokeEvidence{}, fmt.Errorf("image %q: %w; plimsoll starts that file as the project runner of every project, so the image must be built FROM a plimsoll/sandbox built from this plimsolld's source (make docker-images, then docker/agentsandbox.Dockerfile)", p.cfg.Image, err)
	}
	ev := smokeEvidence{Node: r.Node, Swept: r.Swept, Writable: r.Writable, Files: r.Files, Egress: r.Egress,
		Interfaces: r.Interfaces, Kernel: r.Dmesg, Seccomp: r.Seccomp, Mounts: map[string]string{},
		SandboxdAuth: r.Sandboxd["none"] + "," + r.Sandboxd["wrong"], FrontPlaintext: r.Sandboxd["front"], TLSKey: r.TLSKey}
	roots, err := p.writableRoots()
	if err != nil {
		return ev, err
	}
	for _, line := range r.Mounts {
		if f := strings.Fields(line); len(f) >= 4 && slices.Contains(roots, f[1]) {
			ev.Mounts[f[1]] = f[2] + " " + f[3]
		}
	}
	for m, f := range r.Fill {
		ev.Filled = append(ev.Filled, fmt.Sprintf("%s %d MiB then %s", m, f.Wrote>>20, f.Code))
	}
	slices.Sort(ev.Filled)
	created, qerr := checkMqueue(r)
	if slices.Contains(r.Created, mqueueDir) && qerr == nil {
		ev.Queues = "created in " + mqueueDir + ", at most " + r.Msgqueue + " bytes for the guest's uid"
	}
	fill := checkFill(r, sizes)
	if tier == sandbox.IsolationVM {
		fill = checkRootMountKinds(r.Mounts, roots, []string{"tmpfs"})
	}
	// The kernel's log is held to the tier only at the kernel and vm tiers, and the seccomp
	// mode only at the container tier (checkKernel, checkSeccompMode).
	kernelErr, seccompErr := checkKernel(tier, r.Dmesg), checkSeccompMode(tier, r.Seccomp, r.SeccompFilters)
	if tier == sandbox.IsolationKernel || tier == sandbox.IsolationVM {
		kernelErr = proof.Check(boundary.TierInside, "smokeBoundary", kernelErr)
	} else {
		proof.Skipped(boundary.TierInside)
	}
	if tier == sandbox.IsolationContainer {
		seccompErr = proof.Check(boundary.SeccompFilter, "smokeBoundary", seccompErr)
	} else {
		proof.Skipped(boundary.SeccompFilter)
	}
	return ev, errors.Join(
		proof.Check(boundary.GuestUser, "smokeBoundary", checkGuestIDs(r)),
		proof.Check(boundary.NoCapabilities, "smokeBoundary", checkNoPrivileges(r)),
		proof.Check(boundary.ClosedEnvironment, "smokeBoundary", checkGuestEnv(r)),
		proof.Check(boundary.FixedResolver, "smokeBoundary", checkResolver(r)),
		proof.Check(boundary.WritablePlaces, "smokeBoundary", errors.Join(qerr, checkWritable(r.Swept, slices.Concat(r.Writable, created), r.Files, roots))),
		proof.Check(boundary.WritableBounds, "smokeBoundary", errors.Join(checkNestedMounts(r.Mounts, roots), fill)),
		proof.Check(boundary.NoEgress, "smokeBoundary", errors.Join(checkEgress(r.Egress), checkCrossPod(r.Egress, peerTarget, res.Instance, peer.instance))), kernelErr, seccompErr,
		proof.Check(boundary.ControlChannel, "smokeBoundary", errors.Join(checkSandboxdAuth(r), checkChannelFromInside(r))))
}

// checkSandboxdAuth requires sandboxd to have refused the guest's token-less and wrong-token
// process starts on loopback with gRPC status 16 (unauthenticated). The pinned sandboxd checks
// the token in an interceptor on every call (its server/auth.go); this is the behavioral proof
// of it from inside the pod, on every startup, since the token is the one guard on the port
// from a process the pod itself runs (review, 2026-10-26).
func checkSandboxdAuth(r boundaryReport) error {
	for k, what := range map[string]string{"none": "token-less", "wrong": "wrong-token"} {
		if got := r.Sandboxd[k]; got != "16" {
			return fmt.Errorf("sandboxd answered %q to the guest's %s process start on loopback; gRPC status 16 (unauthenticated) is the proof", got, what)
		}
	}
	return nil
}

var grpcStatusRE = regexp.MustCompile(`^[0-9]+$`)

// checkChannelFromInside holds the TLS channel to what the guest can do in its own pod:
// its open of the TLS key must be refused for permission (a missing file would prove
// nothing, so ENOENT fails too), and a cleartext process start sent to the terminator's
// port must get no gRPC status, since any status means plaintext reached sandboxd there.
func checkChannelFromInside(r boundaryReport) error {
	var errs []error
	if r.TLSKey != "EACCES" && r.TLSKey != "EPERM" {
		errs = append(errs, fmt.Errorf("the guest's open of the TLS key %s answered %q; it must be refused for permission (EACCES or EPERM)", tlsKeyPath, r.TLSKey))
	}
	if got := r.Sandboxd["front"]; got == "" || grpcStatusRE.MatchString(got) {
		errs = append(errs, fmt.Errorf("the TLS terminator's port %d answered a cleartext process start with %q; plaintext must reach nothing behind it", frontPort, got))
	}
	return errors.Join(errs...)
}

// smokeHelperAsRoot holds the image's project runner to the bytes this plimsolld carries
// (nativehelper.FileReport.CheckBuiltAsRoot: its SHA-256 and its identity line), read as
// root, on peer: the guest's reading in the boundary test proves its read is refused and its
// size, which two builds can share; root alone can read the file (nativehelper.InstalledMode).
// sandboxd starts every command as root, and plimsoll's programs drop to the guest only
// through guestArgv, so this one, plimsoll's own node program under sessionkit.ControlArgv
// behind the guest guard (rootArgv), stays root. Peer is a pod of the pool claimed for the smoke test, deleted after it, in which
// nothing of a guest's has run.
func (p *Provider) smokeHelperAsRoot(ctx context.Context, peer box, proof *boundary.Proof) error {
	argv, err := rootArgv(sessionkit.StartupNodeArgv("--eval", nativehelper.CheckJS, nativehelper.InContainer)...)
	if err != nil {
		return err
	}
	// 30 s, the bound of the smoke test's other steps (the boundary test, the runner probe),
	// all inside smokeTimeout. The check's own work, a node start that reads and hashes the
	// helper, took 25 to 29 ms under runc and 57 to 78 ms under gVisor in a running container
	// (2026-11-27), so nearly all of the bound is left for sandboxd's exec into the pod's
	// machine, which has never been measured on a cluster. A check that runs past it refuses
	// the provider at startup: a slow cluster fails closed, it never passes unchecked.
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := p.exec(cctx, peer.ch, argv, nil, 4096, 4096)
	if err != nil {
		return fmt.Errorf("the project runner check as root: %w", err)
	}
	if !out.exited || out.exitCode != 0 || out.stdoutTruncated {
		return fmt.Errorf("the project runner check as root exited %d (truncated %t): %s", out.exitCode, out.stdoutTruncated, truncate(out.stderr, 200))
	}
	var r nativehelper.FileReport
	if err := json.Unmarshal(out.stdout, &r); err != nil {
		return fmt.Errorf("the project runner check as root printed %q: %w", truncate(out.stdout, 200), err)
	}
	if err := r.CheckBuiltAsRoot(); err != nil {
		return fmt.Errorf("image %q: %w; plimsoll starts that file as the project runner of every project, so the image must be built FROM a plimsoll/sandbox built from this plimsolld's source (make docker-images, then docker/agentsandbox.Dockerfile)", p.cfg.Image, err)
	}
	proof.Proved(boundary.ControlChannel, "smokeHelperAsRoot")
	return nil
}

// smokeGuardAsRoot holds the image's guard to the bytes inside plimsolld, read as root on peer
// (guardRootScript): a regular file, root's, mode 0711 (so the guest may run it and not read it,
// and the kernel makes a process started from it non-dumpable), of the same size and SHA-256.
// The guard runs in front of the command that reads it, so a pod with no guard fails here too.
// As the project runner's check says, this proves the image is the one plimsoll built, not that
// a hostile image could not lie.
func (p *Provider) smokeGuardAsRoot(ctx context.Context, peer box, proof *boundary.Proof) error {
	argv, err := rootArgv("sh", "-c", guardRootScript)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := p.exec(cctx, peer.ch, argv, nil, 4096, 4096)
	if err != nil {
		return fmt.Errorf("the guest guard check as root: %w", err)
	}
	if !out.exited || out.exitCode != 0 || out.stdoutTruncated {
		return fmt.Errorf("image %q: the guest guard check as root exited %d (%s); the image must carry the guest guard at %s (docker/agentsandbox.Dockerfile)", p.cfg.Image, out.exitCode, truncate(out.stderr, 200), guardPath)
	}
	if err := checkGuardFile(string(out.stdout)); err != nil {
		return fmt.Errorf("image %q: %w; plimsoll starts every command in a pod behind that file, so the image must be built from docker/agentsandbox.Dockerfile of this plimsolld's source", p.cfg.Image, err)
	}
	proof.Proved(boundary.GuestGuard, "smokeGuardAsRoot")
	return nil
}

// smokeGuestGuard proves, from a program started the way a guest's program is started, that the
// guest guard's filter is on it, as the docker provider's smoke test does (findings guest-guard-18
// and guest-guard-11): the check's first request gets the answer only the guard's filter gives,
// then a request for a user namespace, clone3, a tracing request and a mount are each refused as
// the guard's table says, then an ordinary write works. A program without the guard's filter
// stops at the first request, so nothing here runs the road without the guard. It runs on peer,
// last, after plimsoll's root commands there: the check is plimsoll's own program, but it is
// written to a folder the guest can write, and nothing is sent to that pod after it.
func (p *Provider) smokeGuestGuard(ctx context.Context, peer box, proof *boundary.Proof) error {
	check, err := guestguard.CheckProgram(guardGOARCH)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := p.exec(cctx, peer.ch, guestArgv(nil, "sh", "-c", guardCheckScript, "sh", workDir), check, 4096, 4096)
	if err != nil {
		return fmt.Errorf("the guest guard check: %w", err)
	}
	if !out.exited || out.stdoutTruncated {
		return fmt.Errorf("the guest guard check did not finish (truncated %t)", out.stdoutTruncated)
	}
	if err := guardCheckResult(int(out.exitCode), string(out.stdout)); err != nil {
		return err
	}
	proof.Proved(boundary.GuestGuard, "smokeGuestGuard")
	// The code cannot add a writable place of its own: the namespace and the mount it would need
	// are refused (the writable-places claim's second half).
	proof.Proved(boundary.WritablePlaces, "smokeGuestGuard")
	return nil
}

// checkNestedMounts refuses every mount strictly beneath a writable root, at every tier.
// A root's tmpfs and size limit say nothing about a file mounted inside it, including a
// termination log whose parent directory in the image was a symlink to that root.
func checkNestedMounts(mounts, roots []string) error {
	if len(mounts) == 0 {
		return errors.New("the guest reported no mount table")
	}
	for _, line := range mounts {
		f := strings.Fields(line)
		if len(f) != 6 {
			return fmt.Errorf("unparseable guest mount line %q", line)
		}
		// proc mounts escapes space, tab, newline and backslash with octal sequences.
		m := decodeMountPath(f[1])
		if !path.IsAbs(m) || path.Clean(m) != m {
			return fmt.Errorf("guest mount point %q is not a clean absolute path", m)
		}
		for _, root := range roots {
			if strings.HasPrefix(m, root+"/") {
				return fmt.Errorf("mount point %s is beneath writable root %s; the root's memory backing and size limit cannot cover it", m, root)
			}
		}
	}
	return nil
}

// decodeMountPath shares proc's four escape forms across all mount checks.
func decodeMountPath(p string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(p)
}

// checkRootMountKinds requires every writable root to have one of the filesystem
// types permitted by the verified tier's view (the last mount at a path is the one it sees). The per-pod
// check has shown the guest's kernel is the VM's own, so a tmpfs of it lives in the VM's
// memory and cannot reach the node's disk. Its size limit is not checked, since Kata keeps
// none: runtime-rs mounts it with no size and the Go runtime with the VM's whole memory.
func checkRootMountKinds(mounts, roots, allowed []string) error {
	fstype := map[string]string{}
	for _, line := range mounts {
		if f := strings.Fields(line); len(f) >= 3 {
			fstype[decodeMountPath(f[1])] = f[2]
		}
	}
	var errs []error
	for _, r := range roots {
		if t := fstype[r]; !slices.Contains(allowed, t) {
			errs = append(errs, fmt.Errorf("%s is mounted as %q in the guest, outside the allowed filesystem view %v", r, t, allowed))
		}
	}
	return errors.Join(errs...)
}

// checkFill requires every volume to have refused a write once its size limit was full
// (ENOSPC, give or take the last 1 MiB chunk): the cap is the tmpfs's, not a promise.
func checkFill(r boundaryReport, sizes map[string]int64) error {
	var errs []error
	for m, size := range sizes {
		f, ok := r.Fill[m]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("%s was not filled", m))
		case f.Code != "ENOSPC" || f.Wrote > size+1<<20 || f.Wrote < size-(8<<20):
			errs = append(errs, fmt.Errorf("%s took %d bytes against a size limit of %d and then said %q, not ENOSPC at its limit", m, f.Wrote, size, f.Code))
		}
	}
	return errors.Join(errs...)
}

// smokeRunner runs a project whose one step tries the runner's and sandboxd's
// descriptors and memory, through the project path itself.
func (p *Provider) smokeRunner(ctx context.Context, proof *boundary.Proof) error {
	res, err := p.RunProject(ctx, sandbox.ProjectRequest{
		Files: []sandbox.File{{Path: "runner-probe.js", Content: runnerScript}}, Steps: []string{sessionkit.GuestNode + " runner-probe.js"}, Timeout: 30 * time.Second,
	})
	if err != nil {
		return err
	}
	if res.Outcome != sandbox.ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
		detail := ""
		if len(res.Steps) > 0 {
			detail = truncate(res.Steps[0].Stdout, 300)
		}
		return fmt.Errorf("the step reached the runner or sandboxd: outcome %s (%s), %s", res.Outcome, res.Detail, detail)
	}
	// The step found sandboxd among its ancestors, below pid 1 (the TLS terminator), so
	// sandboxd's own memory, environment and stdin were among the refused opens.
	m := sandboxdAncestorRE.FindStringSubmatch(res.Steps[0].Stderr)
	if m == nil || m[1] == "1" {
		return fmt.Errorf("the step did not find sandboxd below pid 1 among its ancestors (it said %q), so the probe of sandboxd's memory did not run", truncate(res.Steps[0].Stderr, 120))
	}
	proof.Proved(boundary.RunPath, "smokeRunner")
	proof.Proved(boundary.ControlChannel, "smokeRunner")
	return nil
}

// sandboxdAncestorRE is the runner script's account of the sandboxd it found.
var sandboxdAncestorRE = regexp.MustCompile(`(?m)^sandboxd ([1-9][0-9]*)$`)

// writableRoots are the directories where the guest may write: the template container's
// emptyDir mount paths (the read-back allows no other volume) and /dev/shm, the
// runtime's own sized tmpfs.
func (p *Provider) writableRoots() ([]string, error) { return writableRoots(p.mounts()) }

func writableRoots(mounts map[string]int64) ([]string, error) {
	roots := []string{"/dev/shm"}
	for m := range mounts {
		roots = append(roots, path.Clean(m))
	}
	slices.Sort(roots)
	if !slices.Contains(roots, workDir) {
		return nil, fmt.Errorf("the template mounts no volume at %s, sandboxd's root directory", workDir)
	}
	return roots, nil
}

// checkGuestIDs holds the guest to the guest uid alone: every uid and gid, and no group.
func checkGuestIDs(r boundaryReport) error {
	uid := fmt.Sprint(guestUID)
	ids := strings.Join([]string{uid, uid, uid, uid}, "\t")
	if r.UID != ids || r.GID != ids || r.Groups != "" {
		return fmt.Errorf("the guest runs as uid %q gid %q groups %q, not %d alone", r.UID, r.GID, r.Groups, guestUID)
	}
	return nil
}

// checkNoPrivileges holds the guest to no effective or permitted capability, and
// no_new_privs.
func checkNoPrivileges(r boundaryReport) error {
	if r.CapEff != "0000000000000000" || r.CapPrm != "0000000000000000" || r.NoNewPrivs != "1" {
		return fmt.Errorf("the guest holds capabilities %s/%s or lacks no_new_privs (%q)", r.CapEff, r.CapPrm, r.NoNewPrivs)
	}
	return nil
}

// checkGuestEnv holds the guest's environment to PATH and HOME alone.
func checkGuestEnv(r boundaryReport) error {
	if !slices.Equal(r.Env, []string{"HOME", "PATH"}) {
		return fmt.Errorf("the guest's environment holds %q, not PATH and HOME alone", r.Env)
	}
	return nil
}

// checkResolver holds the guest's resolver to the one loopback nameserver.
func checkResolver(r boundaryReport) error {
	var lines []string
	for _, l := range strings.Split(r.Resolv, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if !slices.Equal(lines, []string{"nameserver " + fixedNameserver}) {
		return fmt.Errorf("the guest's resolver is %q, not the one loopback nameserver", lines)
	}
	return nil
}

// mqueueDir is the POSIX message queue filesystem runc mounts in every container. A
// directory there takes no data, but an open with O_CREAT makes a queue: kernel memory in
// the pod's own IPC namespace (the read-back refuses a host one), freed with the pod and
// never on the node's disk, at most RLIMIT_MSGQUEUE bytes for the guest's uid (819,200 by
// default, as 256 queues of ten 8 KiB messages). That allowance is counted per uid across
// the node, so concurrent guests share it: one can deny the others queues, never read
// theirs. Measured on runc 2026-10-17; gVisor offered no writable queue directory.
const mqueueDir = "/dev/mqueue"

// maxMsgqueueBytes is the largest RLIMIT_MSGQUEUE the smoke test accepts for the guest:
// the kernel's default with room, so a node that lifted the limit is refused, not reported.
const maxMsgqueueBytes = 1 << 20

// checkMqueue takes the message queue directory out of the paths where the sweep created
// a file, when the mount there is an mqueue filesystem and the guest's queue allowance is
// finite and small, and returns the rest: anywhere else a create that succeeds is a write.
func checkMqueue(r boundaryReport) ([]string, error) {
	var rest []string
	queues := false
	for _, p := range r.Created {
		if p == mqueueDir {
			queues = true
		} else {
			rest = append(rest, p)
		}
	}
	if !queues {
		return rest, nil
	}
	mounted := slices.ContainsFunc(r.Mounts, func(l string) bool {
		f := strings.Fields(l)
		return len(f) >= 3 && f[1] == mqueueDir && f[2] == "mqueue"
	})
	limit, err := strconv.ParseInt(r.Msgqueue, 10, 64)
	if !mounted || err != nil || limit < 0 || limit > maxMsgqueueBytes {
		return append(rest, mqueueDir), fmt.Errorf("the guest can create message queues in %s with an allowance of %q bytes (mqueue mounted there: %t), not a finite one of at most %d",
			mqueueDir, r.Msgqueue, mounted, maxMsgqueueBytes)
	}
	return rest, nil
}

// checkWritable requires the sweep to have tried enough paths, /work to accept writes,
// and every writable directory and file to lie beneath a writable root.
func checkWritable(swept int, dirs, files, roots []string) error {
	if swept < minSwept {
		return fmt.Errorf("the write sweep tried only %d paths, too few to prove the writable set", swept)
	}
	beneath := func(p string) bool {
		return slices.ContainsFunc(roots, func(r string) bool { return p == r || strings.HasPrefix(p, r+"/") })
	}
	var outside []string
	for _, p := range slices.Concat(dirs, files) {
		if !beneath(p) {
			outside = append(outside, p)
		}
	}
	if len(outside) > 0 {
		return fmt.Errorf("paths outside %v accept writes: %v", roots, outside)
	}
	if !slices.Contains(dirs, workDir) {
		return fmt.Errorf("%s does not accept the guest's writes, so projects cannot run", workDir)
	}
	return nil
}

// checkEgress requires every connection attempt to have gone unanswered or to have been
// refused inside the pod (egress.Closed). A connection refused by its destination is an
// answer: the packet left the pod, so it fails as an open connection does.
func checkEgress(outcomes map[string]string) error {
	if len(outcomes) == 0 {
		return errors.New("the boundary test reported no connection attempts")
	}
	if reached := egress.Left(outcomes); len(reached) > 0 {
		return fmt.Errorf("connections left the pod: %v; no network policy in force denies the pod's egress", reached)
	}
	return nil
}

// checkCrossPod requires the boundary test to have tried target, another sandbox pod's TLS
// terminator port, from a pod other than that sandbox's (ranIn and peer are the two pods'
// instances, from the API server's read of each), and the attempt to have gone unanswered
// as every other connection must (egress.Closed). The external addresses above say nothing
// of the pod network between sandboxes, which a network plugin can treat apart, and an
// open terminator port is where a guest that had the token would reach another pod's
// sandboxd (review of the TLS channel, 2026-11-05).
func checkCrossPod(outcomes map[string]string, target, ranIn, peer string) error {
	if ranIn == "" || peer == "" || ranIn == peer {
		return fmt.Errorf("the boundary test ran in pod %q and dialed the terminator of pod %q; the cross-pod attempt needs two pods", ranIn, peer)
	}
	outcome, tried := outcomes["tcp "+target]
	switch {
	case !tried:
		return fmt.Errorf("the boundary test did not try another sandbox's TLS terminator at %s", target)
	case !egress.Closed(outcome):
		return fmt.Errorf("the guest reached another sandbox's TLS terminator at %s (%q); no network policy in force keeps one sandbox pod from another", target, outcome)
	}
	return nil
}

// checkKernel holds the kernel tier to gVisor's own kernel log and the vm tier to a Linux
// kernel's boot line (runtimeclass.CheckKernel, shared with the OpenShell provider). Under
// Kata a runc pod on a node whose log has not yet wrapped can read a boot line too, which
// is why the vm tier also needs checkOwnKernel.
func checkKernel(tier sandbox.IsolationClass, dmesg string) error {
	return runtimeclass.CheckKernel(tier, dmesg)
}

// bootID is the form of /proc/sys/kernel/random/boot_id, a random UUID each boot.
var bootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// checkOwnKernel holds the vm tier to a kernel that is not its node's: the guest's boot ID
// must differ from the one the node's kubelet reports, which is the node kernel's own. A
// runc pod shares its node's kernel and so its boot ID; a Kata pod's VM boots a kernel of
// its own (measured on kind and AKS, 2026-10-18). A node's root could forge both, so this
// catches a node whose Kata handler runs another runtime, not a hostile node; nor a kubelet
// that reads a boot ID of its own container's (systemd-nspawn mounts one), which a runc pod
// on that node would not share.
func checkOwnKernel(tier sandbox.IsolationClass, guest, node string) error {
	if tier != sandbox.IsolationVM {
		return nil
	}
	switch {
	case !bootID.MatchString(guest):
		return fmt.Errorf("the guest's boot ID reads %q, not a boot ID", truncate([]byte(guest), 60))
	case node == "":
		return errors.New("the node reports no boot ID, so the guest's kernel cannot be told from the node's")
	case !bootID.MatchString(strings.ToLower(node)):
		return fmt.Errorf("the node's boot ID reads %q, not a boot ID, so the guest's kernel cannot be told from the node's", truncate([]byte(node), 60))
	case strings.EqualFold(guest, node):
		return fmt.Errorf("the runtime class's handler is Kata's but the guest's boot ID %s is its node's: the pod runs on the node's kernel", guest)
	}
	return nil
}

// checkSeccompMode holds the container tier to a seccomp filter of the runtime's in force on
// the guest, which the read-back's RuntimeDefault or Localhost profile should give
// (checkSeccomp) and a runtime that ignored it would not. Every guest process runs behind the
// guest guard (guard.go), whose own filter makes its status say mode 2 (filter) whatever the
// runtime did, so mode 2 alone proves nothing here (finding guest-guard-2): its Seccomp_filters
// count must be more than the guard's own guardFilters. It proves a filter, not which one.
// Under gVisor the guest's status is the Sentry's emulation, which prints no Seccomp_filters
// line and says nothing about the host filter the Sentry itself runs under, so the kernel
// tier is held to checkKernel.
func checkSeccompMode(tier sandbox.IsolationClass, mode, filters string) error {
	if tier != sandbox.IsolationContainer {
		return nil
	}
	if mode != "2" {
		return fmt.Errorf("the container tier needs a seccomp filter on the guest, and its status says mode %q, not 2", mode)
	}
	n, err := strconv.Atoi(filters)
	if err != nil {
		return fmt.Errorf("the container tier needs a seccomp filter of the runtime's on the guest, and its status says Seccomp_filters %q, not a count, so the runtime's filter cannot be told from the guest guard's own", filters)
	}
	if n <= guardFilters {
		return fmt.Errorf("the container tier needs a seccomp filter of the runtime's on the guest, and its status counts %d filter(s), no more than the guest guard's own %d: the runtime applied none", n, guardFilters)
	}
	return nil
}

func truncate[T string | []byte](b T, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}

// lastSmoke returns what the last passing SmokeTest measured, or nil.
func (p *Provider) lastSmoke() *smokeEvidence {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.smoke
}
