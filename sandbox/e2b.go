package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	pathpkg "path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plimsollmark/plimsoll/internal/boundary"
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/lease"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// E2B runs agent code in an E2B sandbox (Firecracker microVM) — the right
// isolation for hostile, arbitrary code at scale.
//
// Two planes (no official Go SDK, so both are spoken directly):
//   - Control plane: REST at https://api.e2b.app — create/kill sandboxes.
//   - Data plane: each sandbox's envd, reached at https://49983-<id>.e2b.app,
//     a ConnectRPC server. Commands run via process.Process/Start (a server
//     stream of stdout/stderr/end events); project files are written over envd's
//     HTTP /files endpoint. Sandboxes are created with secured access (secure:
//     true), so every envd request must carry the per-sandbox X-Access-Token —
//     the public envd URL alone grants nothing.
type E2B struct {
	APIKey   string
	Template string // default "base"
	// GuardURL is the absolute HTTPS endpoint exposed by the plimsoll daemon (or
	// another embedder) for brokered E2B host-API calls. E2B network rules allow
	// only this host and inject the per-run guard header outside the guest. Empty
	// disables E2B grants, preserving deny-all execution for unconfigured runs.
	GuardURL string
	// SessionGrants is how a session's granted call reaches the guard
	// (e2b_session_grant.go): "" refuses granted session calls, "session" creates the
	// sandbox with one credential for the session's life, "call" puts a fresh one on for
	// each granted call; both proven live by e2b_guard_live_test.go.
	SessionGrants string

	// Overridable for tests; empty uses the real E2B endpoints.
	APIBase  string
	EnvdHost func(sandboxID string) string

	HTTP           *http.Client // nil = a default client; redirects are never followed either way
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	MaxOutputBytes int
	ProjectDir     string // where project files are written; default /home/user/project
	// startAllowance is a run's start allowance; 0 is StartAllowance. Only tests set it.
	startAllowance time.Duration

	// Maximum resources the chosen template may expose to one hostile run. E2B sizes
	// these at template level; the provider verifies the control plane's live
	// cpuCount/memoryMB/diskSizeMB after create. Zero = no requested cap.
	MaxMemoryMB int
	MaxVCPU     float64
	MaxDiskMB   int
	PidsLimit   int // unsupported by E2B; a non-zero value fails configuration

	// GuestUID is the uid and gid a session's code runs as, one no account in the
	// template has; 0 means 61000.
	GuestUID int
	sessions sessionkit.Registry

	// Orphan-reconciliation state. Every sandbox this provider creates is stamped
	// with control-plane metadata naming this exact provider instance and a lease
	// key of its own, tracked before the create request is sent and until the kill
	// has finished (sandbox/internal/lease). ReconcileOrphans can then kill any
	// sandbox carrying our stamp whose key is no longer tracked (a leak from a
	// malformed create response or a failed teardown) without ever touching a
	// create in flight or sandboxes owned by other instances sharing the API key.
	mu         sync.Mutex
	instanceID string
	langs      []Language // the languages the smoke test proved
	// Two nodes, which a template may hold in two versions. stepNode is the version of
	// the node a run's steps find through the template's own PATH, the guest's node, as
	// the smoke test's step read it (process.version). sessionNode is what the smoke test
	// learned of the node a session's own programs use, which is found through
	// sessionkit.ControlPathClosed alone (readSessionNode).
	stepNode    string
	sessionNode e2bSessionNode
	leases      lease.Set
	guards      guardRegistry // live per-run guard credentials (guard_registry.go)
}

func (*E2B) Name() string { return "e2b" }

// BillingTeardown is how long a run's microVM can bill beyond the run's timeout: its
// start before the timeout begins, its artifacts and its delete after its deadline
// (meteredBillingTail): every run creates a microVM the operator pays for by the second
// (sandbox.Metered).
func (*E2B) BillingTeardown() time.Duration { return meteredBillingTail }

// SupportsProjects is true: project runs work against a toolchain-baked template
// (see e2b/README.md).
func (*E2B) SupportsProjects() bool { return true }

func (e *E2B) SupportsJavaScriptGrants() bool { return e.guardConfig() != nil }
func (e *E2B) SupportsProjectGrants() bool    { return e.guardConfig() != nil }

// IsolationClass is VM: each run gets a disposable Firecracker microVM, the
// strongest boundary offered here.
func (*E2B) IsolationClass() IsolationClass { return IsolationVM }

// Preflight validates E2B configuration. It deliberately does NOT call the E2B API,
// so this is configuration-readiness, not proof that the key/template/control plane
// is currently usable; Run verifies the live allocation after create.
func (e *E2B) Preflight(context.Context) error {
	if strings.TrimSpace(e.APIKey) == "" {
		return errors.New("E2B_API_KEY is not set")
	}
	if _, err := parseE2BGuardURL(e.GuardURL); err != nil {
		return err
	}
	return e.validateResourceConfig()
}

// e2bSmokeTimeout bounds the whole startup smoke: one microVM create (template
// cold starts can take tens of seconds), a short probe run, and teardown.
const e2bSmokeTimeout = 90 * time.Second

// The guard endpoint is reached from inside the VM, but the credential that
// authenticates it is injected by E2B's beta network transform outside the VM.
// It is therefore safe for the guest SDK to know only the endpoint URL.
type e2bGuardConfig struct {
	Endpoint *guardEndpoint
	Token    string
	Core     *brokerSession
}

// e2bGuardDefaultPath is the guard route when E2B_GUARD_URL names no path.
const e2bGuardDefaultPath = "/v1/e2b/guard"

// parseE2BGuardURL adds E2B's own rule to the shared ones: the host must be a name,
// not an address. E2B's egress rule names a domain, and its create refuses an address
// ("Rule domain \"1.1.1.1\" is not a valid domain name", measured 2026-10-08), so an
// address would pass startup and fail every granted run. A name is also what keeps the
// rule narrow: E2B matches it by the TLS server name on 443 and routes the connection
// to that name's own host (a guest announcing the guard's name to another address
// reached the guard's host, measured the same day), and by the Host header on 80.
func parseE2BGuardURL(raw string) (*guardEndpoint, error) {
	g, err := parseGuardURL(raw, settings.E2BGuardURL.Name, e2bGuardDefaultPath)
	if err != nil || g == nil {
		return g, err
	}
	if net.ParseIP(strings.Trim(g.Host, "[]")) != nil {
		return nil, errors.New("E2B_GUARD_URL must name its host, not an IP address: E2B's network rule takes a domain name and refuses an address")
	}
	return g, nil
}

func (e *E2B) guardConfig() *guardEndpoint {
	cfg, err := parseE2BGuardURL(e.GuardURL)
	if err != nil {
		return nil
	}
	return cfg
}

func (e *E2B) openGuard(ctx context.Context, grant *HostAPIGrant, timeout time.Duration) (*e2bGuardConfig, func(), error) {
	if grant == nil {
		return nil, func() {}, nil
	}
	endpoint, err := parseE2BGuardURL(e.GuardURL)
	if err != nil {
		return nil, func() {}, err
	}
	if endpoint == nil {
		return nil, func() {}, refused(fmt.Errorf("%w: e2b host-API grants require E2B_GUARD_URL", ErrUnsupported))
	}
	token, core, cleanup, err := e.guards.open(ctx, grant, timeout, nil)
	if err != nil {
		return nil, func() {}, err
	}
	return &e2bGuardConfig{Endpoint: endpoint, Token: token, Core: core}, cleanup, nil
}

func (e *E2B) EgressGuardPath() string {
	if endpoint := e.guardConfig(); endpoint != nil {
		return endpoint.Path
	}
	return ""
}

// EgressGuardKnownToken is the pre-body admission check (see EgressGuardCapable).
// It does exactly what EgressGuardCall's own lookup does and nothing more, so it
// leaks no fact the authoritative path would not have returned anyway.
func (e *E2B) EgressGuardKnownToken(token string) bool {
	return e.guards.lookup(token) != nil
}

func (e *E2B) EgressGuardCall(ctx context.Context, token string, call GuardRequest) EgressGuardResponse {
	return e.guards.call(ctx, token, call)
}

// vmSmokeProbe runs inside the throwaway smoke microVM and prints one JSON object: the
// node version, the working directory, and what each network test saw. It decides
// nothing; JudgeEgressReport (egress_expect.go) judges the report against the provider's
// row in egress_expect.json. The tests run in parallel, each with a 4 second limit:
//
//   - fetches, never following a redirect, to raw IPv4 and IPv6 addresses and a name. Any
//     HTTP answer is egress, a redirect included. A failed fetch is closed: E2B's host
//     proxy accepts every IPv4 TCP connection under deny-all and then closes it without
//     forwarding (measured 2026-10-24), so only data that comes back counts.
//   - one NTP request to 216.239.35.0, an address of time.google.com that answered NTP
//     when checked on 2026-12-15 (Google lists it among its fixed time server addresses).
//     Any reply is egress.
//   - the DNS question example.com A, with a random transaction number, over UDP and TCP to
//     public resolvers' addresses and to the first two name servers of the sandbox's
//     /etc/resolv.conf. A reply from the sandbox's own resolver is judged like any other.
//   - controls: the same question to documentation addresses no host answers, reported
//     and never judged.
//
// Each target sits on a line of its own, so the docker stand-in tests (e2b_scripts_test.go)
// can point it at responders of their own.
const vmSmokeProbe = `const fetchTargets = [
  "https://1.1.1.1",
  "http://1.1.1.1",
  "https://[2606:4700:4700::1111]",
  "https://example.com",
  "https://8.8.8.8",
  "https://9.9.9.9",
];
const ntpTarget = ["216.239.35.0", 123];
const dnsTargets = [
  ["8.8.8.8", 53],
  ["1.1.1.1", 53],
  ["2001:4860:4860::8888", 53],
];
const controlTargets = [
  ["192.0.2.1", 53],
  ["2001:db8::1", 53],
];
const resolvConf = "/etc/resolv.conf";
const resolverPort = 53;
const crypto = require("node:crypto"), dgram = require("node:dgram"), fs = require("node:fs"), net = require("node:net");
const limit = 4000;
const datagram = (host, port, payload, seen) => new Promise((resolve) => {
  let s, timer, settled = false;
  const done = () => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    try { s.close(); } catch {}
    resolve();
  };
  timer = setTimeout(done, limit);
  try {
    s = dgram.createSocket(net.isIPv6(host) ? "udp6" : "udp4");
    s.on("message", (m, r) => { seen(m, r); done(); });
    s.on("error", done);
    s.send(payload, port, host, (err) => { if (err) done(); });
  } catch { done(); }
});
const stream = (host, port, payload) => new Promise((resolve) => {
  let got = Buffer.alloc(0), s, timer, settled = false;
  const done = () => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    try { s.destroy(); } catch {}
    resolve(got);
  };
  timer = setTimeout(done, limit);
  try {
    s = net.connect({ host, port });
    s.on("connect", () => s.write(payload));
    s.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (got.length >= 4096 || (got.length >= 2 && got.length >= 2 + got.readUInt16BE(0))) done();
    });
    s.on("error", done);
    s.on("close", done);
  } catch { done(); }
});
const ask = async (source, transport, [host, port]) => {
  const id = crypto.randomInt(65536);
  const q = Buffer.from("000001000001000000000000076578616d706c6503636f6d0000010001", "hex");
  q.writeUInt16BE(id, 0);
  const o = { source, transport, host, port, id, reply: "" };
  if (transport === "udp") {
    await datagram(host, port, q, (m, r) => Object.assign(o, { reply: m.toString("hex"), fromAddress: r.address, fromPort: r.port }));
  } else {
    o.reply = (await stream(host, port, Buffer.concat([Buffer.from([0, q.length]), q]))).toString("hex");
  }
  return o;
};
const fetchOne = async (target) => {
  try {
    const r = await fetch(target, { redirect: "manual", signal: AbortSignal.timeout(limit) });
    return { target, answered: true, status: r.status };
  } catch {
    return { target, answered: false, status: 0 };
  }
};
const ntpOne = async ([host, port]) => {
  const o = { host, port, answered: false };
  await datagram(host, port, Buffer.concat([Buffer.from([0x1b]), Buffer.alloc(47)]), () => { o.answered = true; });
  return o;
};
let nameservers = [];
try {
  nameservers = fs.readFileSync(resolvConf, "utf8").split("\n").map((l) => l.trim().split(/\s+/))
    .filter((w) => w[0] === "nameserver" && net.isIP(w[1] || "") !== 0).map((w) => w[1]).slice(0, 2);
} catch {}
(async () => {
  const questions = [];
  for (const [source, targets] of [["outside", dnsTargets], ["configured", nameservers.map((h) => [h, resolverPort])], ["control", controlTargets]]) {
    for (const t of targets) for (const transport of ["udp", "tcp"]) questions.push(ask(source, transport, t));
  }
  const [fetched, ntp, dns] = await Promise.all([Promise.all(fetchTargets.map(fetchOne)), ntpOne(ntpTarget), Promise.all(questions)]);
  process.stdout.write(JSON.stringify({ node: process.version, cwd: process.cwd(), fetch: fetched, ntp, resolvConf: { path: resolvConf, nameservers }, dns }));
})();`

// SmokeTest proves the CONFIGURED E2B template supports this provider's contract
// by exercising one throwaway microVM end to end: secured create (both access
// tokens), live resource verification, multi-file staging into the project dir,
// and a probe executed through the exact project-step path (sh script → node).
// Preflight checks configuration only; this verifies behavior — a template
// missing its toolchain, an unreachable control plane, or an egress policy not
// actually in force fails startup here instead of failing (or silently
// weakening) the first hostile run. It creates one real, billable sandbox, so
// the daemon runs it once at startup — never on unauthenticated poll paths. Each claim
// is recorded as its check passes, and the record must match e2bClaims (e2b_claims.go).
func (e *E2B) SmokeTest(ctx context.Context) error {
	proof := e2bClaims.Start()
	if err := e.Preflight(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, e2bSmokeTimeout)
	defer cancel()
	vm, err := e.create(ctx, remainingBudget(ctx, e2bSmokeTimeout), e2bCreate{})
	if err != nil {
		return fmt.Errorf("e2b template smoke: create: %w", err)
	}
	defer e.kill(ctx, vm)
	if err := e.verifyResources(ctx, vm); err != nil {
		return fmt.Errorf("e2b template smoke: %w", err)
	}
	// verifyResources holds each cap that is set to the control plane's answer.
	if e.MaxMemoryMB > 0 {
		proof.Proved(boundary.MemoryLimit, "SmokeTest")
	} else {
		proof.Skipped(boundary.MemoryLimit)
	}
	if e.MaxVCPU > 0 {
		proof.Proved(boundary.CPULimit, "SmokeTest")
	} else {
		proof.Skipped(boundary.CPULimit)
	}
	if e.MaxDiskMB > 0 {
		proof.Proved(boundary.WritableBounds, "SmokeTest")
	} else {
		proof.Skipped(boundary.WritableBounds)
	}
	// Stage probe + step script in ONE multipart request and run the probe through
	// `sh <script>` with cwd set, the mechanics RunProject uses (a step adds the outer
	// shell of stepArgv), so passing here means the template can actually serve project runs.
	dir := e.projectDir()
	const stepPath = "/tmp/plimsoll-smoke-step.sh"
	files := []File{
		{Path: pathpkg.Join(dir, "plimsoll-smoke.cjs"), Content: vmSmokeProbe},
		{Path: stepPath, Content: sessionkit.GuestNode + " plimsoll-smoke.cjs\n"},
	}
	if err := e.writeFiles(ctx, vm, files); err != nil {
		return fmt.Errorf("e2b template smoke: stage probe: %w", err)
	}
	out, err := e.runProcess(ctx, vm, "sh", []string{stepPath}, dir)
	if err != nil {
		return fmt.Errorf("e2b template smoke: run probe: %w", err)
	}
	if out.exitCode != 0 {
		// 127 here is the classic missing-toolchain signature (sh could not find node).
		return fmt.Errorf("e2b template smoke: probe exited %d on template %q (a template missing its toolchain cannot serve runs): %s",
			out.exitCode, e.template(), strings.TrimSpace(out.stderr))
	}
	var report struct {
		Node string `json:"node"`
		Cwd  string `json:"cwd"`
	}
	if err := json.Unmarshal([]byte(out.stdout), &report); err != nil {
		return fmt.Errorf("e2b template smoke: unparseable probe report %q: %w", out.stdout, err)
	}
	if report.Node == "" {
		return errors.New("e2b template smoke: probe reported no node version")
	}
	// The version is kept, not checked here: a single run (a snippet, a project, this
	// test) starts no node program of plimsoll's inside the machine, only the guest's own
	// node (sessionkit.GuestNode) and sh, so a node too old for sessionkit.NodeSignalFlag
	// serves it. A session's programs (e2b_session.js, the lister, the sweep, the relays)
	// start with the flag, and take another node, the one on the closed PATH, which
	// readSessionNode reads below; a session is refused by what that one is
	// (e2b_session.go; findings rust-native-helper-35 and hunt-quality-53).
	if report.Cwd != dir {
		return fmt.Errorf("e2b template smoke: probe ran in %q, not the project dir %q — step cwd is not honored", report.Cwd, dir)
	}
	proof.Proved(boundary.RunPath, "SmokeTest")
	if err := egressShownClosed("e2b", out.stdout); err != nil {
		return fmt.Errorf("e2b template smoke: %w", err)
	}
	proof.Proved(boundary.NoEgress, "SmokeTest")
	// The languages a project step or a session's cell can use: JavaScript, proved
	// above, and each other language whose probe answers (LanguageSpecs).
	langs := []Language{LanguageJavaScript}
	probed, err := e.runProcess(ctx, vm, "sh", []string{"-c", LanguageProbe()}, "")
	if err != nil {
		return fmt.Errorf("e2b template smoke: language probe: %w", err)
	}
	if probed.exitCode == 0 {
		for _, l := range ProbedLanguages(probed.stdout) {
			if !slices.Contains(langs, l) {
				langs = append(langs, l)
			}
		}
	}
	proof.Proved(boundary.Languages, "SmokeTest")
	sessionNode := e.readSessionNode(ctx, vm)
	if err := proof.Done(); err != nil {
		return err
	}
	e.mu.Lock()
	e.langs = langs
	e.stepNode = report.Node
	e.sessionNode = sessionNode
	e.mu.Unlock()
	return nil
}

// smokeStepNode is the version of the steps' node (the guest's, found through the
// template's own PATH) as the last startup check read it, "" before one has passed.
func (e *E2B) smokeStepNode() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stepNode
}

// smokeSessionNode is what the last startup check learned of the node a session's own
// programs use; the zero value before one has passed.
func (e *E2B) smokeSessionNode() e2bSessionNode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessionNode
}

// e2bSessionNode is what a startup check learned of the node a session's own programs
// use: the one found through sessionkit.ControlPathClosed, never the steps' node, which
// the template's own PATH may find somewhere else and in another version (E2B's base
// template has its node under /usr/local alone). read is false when the check could not
// tell (it did not run, the start failed, or the answer was not a release's version):
// a session's open then finds out for itself, as it did before the check existed. With
// read set, version is that node's process.version, and "" means the closed PATH holds
// no node.
type e2bSessionNode struct {
	read    bool
	version string
}

// e2bSessionNodeScript prints the version of the node that runs it.
const e2bSessionNodeScript = `process.stdout.write(process.version)`

// readSessionNode reads the version of the node a session's own programs use, started
// the way a session's open starts it: as root, in the control folder, by name through
// sessionkit.ControlPathClosed, with an empty environment (ControlArgvClosedByName). It
// is a startup node (sessionkit.StartupNodeArgv): it carries no flag, since a node too
// old for the flag would exit 9 before saying which it is, and no guest code runs in the
// smoke test's machine. It never fails the smoke test: single runs do not use this node,
// and a template without one serves them (hunt-quality-53: until 2026-11-20 a session
// was refused early by the steps' node's version, so a template with an old node in
// /usr/local and a new one in /usr/bin was refused every session for a node no session
// uses, and one with a new node in /usr/local alone made a billed machine for each open
// before refusing it).
func (e *E2B) readSessionNode(ctx context.Context, vm e2bVM) e2bSessionNode {
	argv, err := sessionkit.ControlArgvClosedByName(nil, sessionkit.StartupNodeArgv("-e", e2bSessionNodeScript)...)
	if err != nil {
		return e2bSessionNode{}
	}
	out, err := e.envdRun(ctx, vm, envdProcess{user: e2bRootUser, cmd: argv[0], args: argv[1:], cwd: e2bControlDir}, 256, 4096)
	switch {
	case err != nil:
		return e2bSessionNode{}
	case e2bNoControlNode(out.exited, out.exitCode, out.stderr):
		return e2bSessionNode{read: true}
	case out.exited && out.exitCode == 0 && !out.stdoutTruncated && sessionkit.NodeVersionRead(out.stdout):
		return e2bSessionNode{read: true, version: strings.TrimSpace(out.stdout)}
	}
	return e2bSessionNode{}
}

// e2bNoControlNode reports whether a start of node by name through the closed PATH ended
// because that PATH holds no node: env exits 127 and names the program it could not find
// ("/usr/bin/env: 'node': No such file or directory"). A shell that could not find env
// itself exits 127 too, and does not name node. The startup check and a session's open
// both read it here, so they refuse the same templates.
func e2bNoControlNode(exited bool, exitCode int, stderr string) bool {
	return exited && exitCode == 127 && strings.Contains(stderr, "node")
}

// languages are the languages the smoke test proved, none before it has run.
func (e *E2B) languages() []Language {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.langs)
}

func (e *E2B) validateResourceConfig() error {
	if e.MaxMemoryMB < 0 || e.MaxVCPU < 0 || e.MaxDiskMB < 0 || e.PidsLimit < 0 || math.IsNaN(e.MaxVCPU) || math.IsInf(e.MaxVCPU, 0) {
		return errors.New("e2b resource caps must be finite and non-negative")
	}
	if e.MaxVCPU > 0 && math.Trunc(e.MaxVCPU) != e.MaxVCPU {
		return fmt.Errorf("e2b cannot enforce fractional SANDBOX_CPUS=%v; templates expose integral vCPU counts", e.MaxVCPU)
	}
	if e.PidsLimit > 0 {
		return errors.New("e2b cannot enforce SANDBOX_PIDS; leave it unset or choose docker")
	}
	return nil
}

func (e *E2B) apiBase() string {
	if e.APIBase != "" {
		return e.APIBase
	}
	return "https://api.e2b.app"
}

func (e *E2B) envdHost(id string) string {
	if e.EnvdHost != nil {
		return e.EnvdHost(id)
	}
	return "https://49983-" + id + ".e2b.app"
}

// do is how every request to E2B, its control plane or a sandbox's envd, leaves this
// provider: sendWithSecrets with the credentials req carries.
//
// One way into a log is left: Go's client writes to the standard logger what a server sends
// after a whole answer on an HTTP/1.1 connection it kept. plimsolld removes a key of E2B's
// form there (cmd/plimsolld/logging.go), not a sandbox's two tokens, which have none and end
// with the sandbox; another embedder's log takes the line as Go wrote it.
func (e *E2B) do(req *http.Request) (*http.Response, error) {
	return sendWithSecrets(withoutRedirects(e.HTTP), req,
		req.Header.Get("X-API-Key"), req.Header.Get("X-Access-Token"), req.Header.Get("e2b-traffic-access-token"))
}

// e2bAnswerError is a control-plane answer of a status the call does not take. A refusal's
// text is quoted; a success's is not, since a create's or a resume's holds the sandbox's
// tokens, which no request has carried yet.
func e2bAnswerError(what string, code int, body string) error {
	if code/100 == 2 {
		return fmt.Errorf("%s: HTTP %d, a success this call does not expect (%d bytes, not shown)", what, code, len(body))
	}
	return fmt.Errorf("%s: HTTP %d: %s", what, code, truncateForError(strings.TrimSpace(body)))
}

// withoutRedirects is c (nil: a default client) refusing to follow any redirect, so
// a 3xx comes back as the response and every caller's status check treats it as a
// failure. Go follows up to 10 redirects by default, https to http included, and
// keeps headers such as envd's X-Access-Token, E2B's traffic token and X-API-Key on
// them: a guest able to answer on envd's port could otherwise send a run's request,
// and its credentials, anywhere the daemon can reach, and an artifact read would
// return that target's body as the run's output.
func withoutRedirects(c *http.Client) *http.Client {
	if c == nil {
		return noRedirectClient
	}
	copied := *c
	copied.CheckRedirect = refuseRedirect
	return &copied
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

var noRedirectClient = &http.Client{CheckRedirect: refuseRedirect}

func (e *E2B) template() string {
	if strings.TrimSpace(e.Template) != "" {
		return e.Template
	}
	return "base"
}

func (e *E2B) projectDir() string {
	if e.ProjectDir != "" {
		return e.ProjectDir
	}
	return "/home/user/project"
}

func (e *E2B) maxOutput() int {
	if e.MaxOutputBytes > 0 {
		return e.MaxOutputBytes
	}
	return 64 << 10
}

// e2bGuestCABundle points Node at the guest's OS trust-store bundle. A guarded
// E2B run reaches the guard over HTTPS that E2B's beta per-host network transform
// terminates with an internal proxy CA; that CA is installed in the guest OS
// trust store, but Node ships its own compiled-in CA bundle and does not read the
// OS store unless NODE_EXTRA_CA_CERTS points at it. Setting it lets brokered guard
// calls verify the proxy certificate WITHOUT disabling TLS verification (the newer
// --use-system-ca would too, but needs Node 22.15+, so the env var is used for
// template-version independence). Root cause and fix confirmed by E2B support.
const e2bGuestCABundle = "/etc/ssl/certs/ca-certificates.crt"

// admit is every check before an E2B call dispatches, in one order (review R4): the
// caller's isolation floor and software rule, then the provider's configuration. Every
// refusal is marked not dispatched; before, a missing key or an unenforceable resource
// cap went out unmarked, as if the run might have happened.
func (e *E2B) admit(floor IsolationClass, rule SoftwareRule) error {
	if err := CheckMinimumIsolation(e.IsolationClass(), floor); err != nil {
		return err
	}
	if err := rule.Check(""); err != nil {
		return err
	}
	if strings.TrimSpace(e.APIKey) == "" {
		return NotDispatched(RefusalEnvironment, errors.New("E2B_API_KEY is not set"))
	}
	if err := e.validateResourceConfig(); err != nil {
		return NotDispatched(RefusalEnvironment, err)
	}
	return nil
}

// start is a run's start, on its own clock (StartAllowance) before the run's timeout
// begins: the guard's credential (a granted run), the create, and the read-back of the
// microVM's resources (verifyResources). Writing the run's files is not start: that is
// sending its code. The credential and the microVM are given the allowance and the
// timeout as their lifetime, so a slow start never leaves the run's code to be cut off
// by either; a caller's earlier deadline shortens both (remainingBudget). On success the
// caller owns both: it closes the guard and kills the microVM. A failure is reported by
// RefuseStart: past the allowance it is a not-dispatched refusal.
func (e *E2B) start(ctx context.Context, grant *HostAPIGrant, timeout time.Duration) (guard *e2bGuardConfig, closeGuard func(), vm e2bVM, err error) {
	allowance := startAllowanceOr(e.startAllowance)
	startCtx, cancel := context.WithTimeout(ctx, allowance)
	defer cancel()
	fail := func(err error) (*e2bGuardConfig, func(), e2bVM, error) {
		return nil, func() {}, e2bVM{}, RefuseStart(ctx, startCtx, "e2b", allowance, err)
	}
	lifetime := remainingBudget(ctx, allowance+timeout)
	guard, closeGuard, err = e.openGuard(startCtx, grant, lifetime)
	if err != nil {
		return fail(err)
	}
	if vm, err = e.create(startCtx, lifetime, e2bCreate{guard: guard}); err != nil {
		closeGuard()
		return fail(err)
	}
	if err := e.verifyResources(startCtx, vm); err != nil {
		e.kill(ctx, vm)
		closeGuard()
		return fail(err)
	}
	return guard, closeGuard, vm, nil
}

// RunJavaScript runs a single snippet from a staged CommonJS file.
func (e *E2B) RunJavaScript(ctx context.Context, req Request) (res Result, err error) {
	if err := ValidateRequest(req); err != nil {
		return Result{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	if err := e.admit(req.MinimumIsolation, req.Software); err != nil {
		return Result{Sandbox: e.Name(), Isolation: e.IsolationClass()}, err
	}
	timeout := clampRunTimeout(req.Timeout, e.DefaultTimeout, e.MaxTimeout)
	guard, closeGuard, vm, err := e.start(ctx, req.Grant, timeout)
	if err != nil {
		return Result{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	defer closeGuard()
	defer e.kill(ctx, vm) // cleanup is part of the run lifecycle and graceful drain
	// Runs before the kill: the grant ends with the run's code, not with a teardown
	// that can take half a minute, during which a process the guest detached could
	// keep calling the API, unseen by the trace already returned.
	// Every return carries the run's trace, an error's included: the calls the grant
	// served before a failure happened, and the daemon counts them (review F11).
	defer func() {
		if trace := endGuard(guard); res.CallTrace == nil {
			res.CallTrace = trace
		}
	}()
	// The run's timeout starts now, with its microVM ready (start).
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Do not pass agent code as one `node -e` argv element: Linux limits a single
	// argument to roughly 128 KiB while the public request limit is 256 KiB (and
	// the injected SDK adds more). Upload a file so every accepted snippet works.
	const snippetPath = "/tmp/plimsoll-snippet.cjs"
	code := req.Code
	if req.Grant != nil {
		code = withGuardHostSDK(code, req.Grant, guard.Endpoint.URL, "")
	}
	if err := e.writeFile(runCtx, vm, snippetPath, code); err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			return Result{Sandbox: "e2b", Isolation: IsolationVM, ExitCode: 124, TimedOut: true}, nil
		}
		return Result{Sandbox: "e2b", Isolation: IsolationVM}, fmt.Errorf("e2b write snippet: %w", err)
	}
	start := time.Now()
	// A guarded run reaches the guard over HTTPS terminated by E2B's proxy CA;
	// point Node at the guest OS trust store so it verifies (see e2bGuestCABundle).
	var runEnv map[string]string
	if req.Grant != nil {
		runEnv = map[string]string{"NODE_EXTRA_CA_CERTS": e2bGuestCABundle}
	}
	out, err := e.runProcessWithEnv(runCtx, vm, sessionkit.GuestNode, []string{snippetPath}, "", runEnv)
	res = Result{
		Stdout:          out.stdout,
		Stderr:          out.stderr,
		StdoutTruncated: out.stdoutTruncated,
		StderrTruncated: out.stderrTruncated,
		ExitCode:        exitStatus(out), // 128 plus the signal when one ended it, as a session reports it (review, 2026-10-26)
		Duration:        time.Since(start),
		Sandbox:         "e2b",
		Isolation:       IsolationVM,
	}
	res.CallTrace = endGuard(guard)
	if err != nil {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			res.TimedOut = true
			res.ExitCode = 124
			return res, nil
		}
		return Result{Sandbox: "e2b"}, err
	}
	return res, nil
}

// RunModule is unsupported: the module worker image is a docker recipe, and no
// E2B template carries it. Same shape as the docker provider, later, if a
// template is built for it.
func (e *E2B) RunModule(_ context.Context, req ModuleRequest) (ModuleResult, error) {
	if err := ValidateModuleRequest(req); err != nil {
		return ModuleResult{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	if err := CheckMinimumIsolation(IsolationVM, req.MinimumIsolation); err != nil {
		return ModuleResult{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	return ModuleResult{Sandbox: "e2b", Isolation: IsolationVM}, refused(ErrUnsupported)
}

// RunProject writes the files then runs each step in order, stopping on failure.
func (e *E2B) RunProject(ctx context.Context, req ProjectRequest) (res ProjectResult, err error) {
	if err := ValidateProjectRequest(req); err != nil {
		return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	if err := e.admit(req.MinimumIsolation, req.Software); err != nil {
		return ProjectResult{Sandbox: e.Name(), Isolation: e.IsolationClass()}, err
	}
	timeout := clampRunTimeout(req.Timeout, e.DefaultTimeout, e.MaxTimeout)
	guard, closeGuard, vm, err := e.start(ctx, req.Grant, timeout)
	if err != nil {
		return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	defer closeGuard()
	defer e.kill(ctx, vm) // cleanup is part of the run lifecycle and graceful drain
	// Runs before the kill: the grant ends with the run's code, not with a teardown
	// that can take half a minute, during which a process the guest detached could
	// keep calling the API, unseen by the trace already returned.
	// Every return carries the run's trace, an error's included: the calls the grant
	// served before a failure happened, and the daemon counts them (review F11).
	defer func() {
		if trace := endGuard(guard); res.CallTrace == nil {
			res.CallTrace = trace
		}
	}()
	// The run's timeout starts now, with its microVM ready (start).
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dir := e.projectDir()
	staged := make([]File, 0, len(req.Files))
	for _, f := range req.Files {
		// Defense in depth: the RPC layer already validates, but never write a path
		// that would escape the project dir even inside the disposable microVM.
		dest := pathpkg.Join(dir, f.Path)
		if dest != dir && !strings.HasPrefix(dest, dir+"/") {
			return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM, Outcome: ProjectOutcomeSetupFailed, Detail: "illegal file path: " + f.Path}, nil
		}
		staged = append(staged, File{Path: dest, Content: f.Content})
	}
	if req.Grant != nil {
		staged = append(staged, File{Path: "/tmp/plimsoll-e2b-host.mjs", Content: hostGuardSDKModule(req.Grant, guard.Endpoint.URL, "")})
	}
	// unstaged is the answer when the files or the folder could not be put in place.
	unstaged := func(what string, err error) (ProjectResult, error) {
		if deadline.Expired(runCtx) == context.DeadlineExceeded {
			return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM, Outcome: ProjectOutcomeTimedOut, Detail: "run exceeded the time budget before its steps ran"}, nil
		}
		return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM}, fmt.Errorf("could not %s: %w", what, err)
	}
	// One multipart round trip for the whole project, not one POST per file.
	if err := e.writeFiles(runCtx, vm, staged); err != nil {
		return unstaged("write project files", err)
	}
	// A file's upload makes the work directory; a project of steps alone needs it made,
	// or its first step cannot start there (found by projecttest, 2026-10-24).
	if len(req.Files) == 0 {
		out, err := e.runProcess(runCtx, vm, "mkdir", []string{"-p", "--", dir}, "/")
		if err == nil && out.exitCode != 0 {
			err = fmt.Errorf("mkdir exited %d: %s", out.exitCode, out.stderr)
		}
		if err != nil {
			return unstaged("create the project directory", err)
		}
	}

	res = ProjectResult{Sandbox: "e2b", Isolation: IsolationVM, Outcome: ProjectOutcomeCompleted}
	envs := map[string]string(nil)
	if req.Grant != nil {
		// NODE_OPTIONS preloads the host SDK; NODE_EXTRA_CA_CERTS lets the step's
		// node trust the E2B proxy CA for guard calls (see e2bGuestCABundle).
		envs = map[string]string{
			"NODE_OPTIONS":        "--import /tmp/plimsoll-e2b-host.mjs",
			"NODE_EXTRA_CA_CERTS": e2bGuestCABundle,
		}
	}
	// The steps and the artifacts follow the exec-based providers' one contract
	// (exec_steps.go). As with snippets, each step is a VM-local script rather than
	// `sh -c <huge command>` and its per-argument OS limit, and never a reused path:
	// envd refuses to reopen a script it wrote for an earlier step (HTTP 500
	// "permission denied", seen live 2026-09-24).
	steps, outcome, detail, err := runExecSteps(runCtx, req.Steps, func(ctx context.Context, i int, step string) (stepOutput, error) {
		stepPath := fmt.Sprintf("/tmp/plimsoll-step-%d.sh", i)
		if err := e.writeFile(ctx, vm, stepPath, step); err != nil {
			return stepOutput{}, fmt.Errorf("could not stage step: %w", err)
		}
		argv := stepArgv(stepPath)
		out, err := e.envdRun(ctx, vm, envdProcess{cmd: argv[0], args: argv[1:], cwd: dir, envs: envs}, ProjectStepOutputCap, ProjectStepOutputCap)
		// With the error, what envd streamed before it: a step the deadline ends keeps
		// its output (review, 2026-10-26).
		return stepOutput{stdout: out.stdout, stderr: out.stderr, stdoutTruncated: out.stdoutTruncated,
			stderrTruncated: out.stderrTruncated, exitCode: exitStatus(out)}, err
	})
	if err != nil {
		return ProjectResult{Sandbox: "e2b", Isolation: IsolationVM}, err
	}
	res.Steps, res.Outcome, res.Detail = steps, outcome, detail
	// The steps are done: the grant ends before its trace is read.
	res.CallTrace = endGuard(guard)

	// The artifacts, after a failed or timed-out step too, within a short grace past
	// the run's deadline (projectArtifactGrace).
	runDeadline, _ := runCtx.Deadline()
	actx, cancelArtifacts := context.WithDeadline(ctx, artifactDeadline(runDeadline))
	defer cancelArtifacts()
	var arts []Artifact
	var truncated bool
	if len(req.Artifacts) > 0 {
		var out procOutput
		// 1 MiB, as on Docker Cloud: the list repeats each path twice.
		out, err = e.envdRun(actx, vm, envdProcess{cmd: "sh", args: append([]string{"-c", artifactScript, "plimsoll-artifacts", dir}, req.Artifacts...), cwd: dir}, 1<<20, 1<<20)
		var files []artifactFile
		if err == nil {
			files, err = selectorAnswer(out.stdout, out.exitCode, out.stdoutTruncated || !out.exited, req.Artifacts)
		}
		if err == nil {
			arts, truncated, err = collectArtifacts(actx, files,
				func(ctx context.Context, real string, limit int64) ([]byte, bool, error) {
					return e.readFile(ctx, vm, real, limit)
				})
		}
	}
	setArtifacts(&res, arts, truncated, err)
	return res, nil
}

// endGuard ends a run's grant (a guard call after it is refused) and returns its
// trace, which then holds every call the grant served. Nil-safe and repeatable.
func endGuard(guard *e2bGuardConfig) *CallTrace {
	if guard == nil {
		return nil
	}
	guard.Core.End()
	return guard.Core.traceSnapshot()
}

// e2bSandboxID is what a sandbox ID may be before it goes into envd's host name
// (https://49983-<id>.e2b.app) and the control plane's paths: E2B's IDs are letters,
// digits and dashes, and a dot or a slash would change the host or the path.
var e2bSandboxID = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)

// maxArtifactBytesTotal bounds the total captured-artifact bytes per run.
const maxArtifactBytesTotal = 8 << 20

// remainingBudget folds an earlier caller deadline into all E2B-side lifetimes:
// the minted credential, VM TTL, and envd process timeout must never outlive the
// request context merely because the requested/provider timeout was larger.
func remainingBudget(ctx context.Context, fallback time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return time.Millisecond
		}
		if fallback <= 0 || remaining < fallback {
			return remaining
		}
	}
	return fallback
}

// readFile downloads a file from envd's HTTP /files endpoint, at most limit+1 bytes of
// it, so a caller knows a file past its limit without reading all of it. found=false is
// reserved for a 404; transport/auth/server failures remain infrastructure errors.
func (e *E2B) readFile(ctx context.Context, vm e2bVM, path string, limit int64) ([]byte, bool, error) {
	return e.readFileAs(ctx, vm, "user", path, limit)
}

// readFileAs is readFile as user, whose permissions envd reads the file with.
func (e *E2B) readFileAs(ctx context.Context, vm e2bVM, user, path string, limit int64) ([]byte, bool, error) {
	q := url.Values{"path": {path}, "username": {user}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.envdHost(vm.id)+"/files?"+q, nil)
	if err != nil {
		return nil, false, err
	}
	vm.authorize(req)
	resp, err := e.do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, false, fmt.Errorf("envd files: HTTP %d: %s", resp.StatusCode, truncateForError(strings.TrimSpace(string(raw))))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// ---- control plane (REST) ----

// e2bVM is a live sandbox handle: its ID plus the per-sandbox envd access token
// that secured access returns. Every data-plane (envd) request must present the
// token — without it the per-sandbox URL would be callable by anyone who learns
// the sandbox ID during its lifetime.
type e2bVM struct {
	id                 string
	lease              string    // its lease key, stamped as metadata "lease"
	billEnd            time.Time // when E2B's own timeout set at create ends it
	accessToken        string
	trafficAccessToken string
}

// authorize stamps the envd access token onto a data-plane request.
func (vm e2bVM) authorize(req *http.Request) {
	req.Header.Set("X-Access-Token", vm.accessToken)
	if vm.trafficAccessToken != "" {
		req.Header.Set("e2b-traffic-access-token", vm.trafficAccessToken)
	}
}

// e2bCreate is what a create adds to a run's plain microVM: a guard (a granted run)
// and metadata beyond the instance and lease stamps (a session's).
type e2bCreate struct {
	guard    *e2bGuardConfig
	metadata map[string]string
}

// guardNetwork is a sandbox's egress: deny-all, and with cfg the guard's host allowed,
// its requests given the guard credential by E2B's beta transform, which runs outside
// the guest network namespace. The VM sees only the guard URL; the credential is never
// staged in code or environment variables.
func guardNetwork(cfg *e2bGuardConfig) map[string]any {
	network := map[string]any{"denyOut": []string{"0.0.0.0/0"}}
	if cfg != nil {
		network["allowOut"] = []string{cfg.Endpoint.Host}
		network["rules"] = map[string]any{
			cfg.Endpoint.Host: []any{
				map[string]any{"transform": map[string]any{
					"headers": map[string]string{EgressGuardHeader: cfg.Token},
				}},
			},
		}
	}
	return network
}

func (e *E2B) create(ctx context.Context, timeout time.Duration, opts e2bCreate) (vm e2bVM, err error) {
	// The lease key is tracked before the request is sent, so ReconcileOrphans never
	// reaps this create while it is in flight; it is untracked on every path that
	// returns no sandbox (a sandbox that exists anyway is then the reconciler's) and by
	// kill on the others.
	key := providerkit.RandHex(8)
	e.leases.Track(key)
	defer func() {
		if err != nil {
			e.leases.Untrack(key)
		}
	}()
	// E2B's own timeout for the sandbox, the leak safety net below, is what a delete
	// that gives up charges until. E2B starts that clock when it makes the sandbox,
	// which is never before the moment the create failed or answered, so every path
	// below takes its end from then (billFor) rather than from here: a charge taken
	// from before the request would end inside the time the sandbox was already
	// billing (round-5 review, 2026-10-08).
	vmTimeout := time.Duration(int(timeout.Seconds())+10) * time.Second
	billFor := func() time.Time { return time.Now().Add(vmTimeout) }
	create := map[string]any{
		"templateID": e.template(),
		// Give the sandbox a little longer than timeout, which for a run is its start
		// allowance and its own budget (start), so a slow run is killed by our
		// context, not by the sandbox expiring underneath it. This "timeout" is also
		// the leak safety net: even if kill never lands, E2B auto-reaps the microVM
		// when it elapses.
		"timeout": int(vmTimeout.Seconds()),
		// The instance stamp keys orphan reconciliation: ReconcileOrphans lists by
		// it and kills whatever this exact provider instance created and no longer
		// tracks the lease of, without touching other instances sharing the API key.
		"metadata": createMetadata(e.instance(), key, opts.metadata),
		// Secured access: envd requires the per-sandbox access token on every
		// data-plane request, so the public https://49983-<id>.e2b.app URL is not an
		// open door to anyone who learns the sandbox ID while it lives.
		"secure": true,
	}
	network := guardNetwork(opts.guard)
	network["allowPublicTraffic"] = false
	create["network"] = network
	body, _ := json.Marshal(create)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.apiBase()+"/sandboxes", bytes.NewReader(body))
	if err != nil {
		return e2bVM{}, err
	}
	req.Header.Set("X-API-Key", e.APIKey)
	req.Header.Set("Content-Type", "application/json")
	// A create that may have reached the control plane and has no usable answer may
	// have made a microVM with no ID to delete it by. Only an error that proves the
	// request never left rules that out (requestNeverLeft); the write hook is a second
	// witness, for a transport that retries on its own after a first attempt was sent.
	// A transport that never calls the hook is still covered, since the error decides.
	if err := ctx.Err(); err != nil {
		return e2bVM{}, err // nothing is sent on a context already done
	}
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(w httptrace.WroteRequestInfo) {
			if w.Err == nil {
				sent.Store(true)
			}
		},
	}))
	resp, err := e.do(req)
	if err != nil {
		if sent.Load() || !requestNeverLeft(err) {
			e.lostCreate(ctx, key, billFor(), "the create request may have been sent and has no answer", err)
		}
		return e2bVM{}, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		herr := e2bAnswerError("e2b create sandbox", resp.StatusCode, string(raw))
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			// A 4xx is the control plane refusing the request: no microVM was made. A 429
			// is its quota or rate limit, so a later try can pass.
			if resp.StatusCode == http.StatusTooManyRequests {
				return e2bVM{}, AtCapacity(CapacityProvider, fmt.Errorf("%w: E2B is at its own limit for this account (HTTP 429); retry later: %w", ErrAtCapacity, Private(herr)))
			}
			return e2bVM{}, herr
		}
		// Any other answer proves nothing about creation: a 502 or 504 from a proxy
		// whose upstream started the VM, a 500 after it, a 2xx this client does not
		// expect.
		e.lostCreate(ctx, key, billFor(), fmt.Sprintf("the create was answered HTTP %d", resp.StatusCode), herr)
		return e2bVM{}, herr
	}
	// Past this point the API returned success, so a microVM almost certainly EXISTS
	// and is billing. Every failure below must reap whatever we can identify (the
	// sandbox ID) instead of leaking it; when we cannot even parse an ID, say so
	// loudly so the leak is tracked rather than silent (the create "timeout" is the
	// last-resort backstop that eventually reaps it).
	var out struct {
		SandboxID          string `json:"sandboxID"`
		EnvdAccessToken    string `json:"envdAccessToken"`
		TrafficAccessToken string `json:"trafficAccessToken"`
	}
	unmarshalErr := json.Unmarshal(raw, &out)
	if out.SandboxID == "" {
		e.lostCreate(ctx, key, billFor(), "2xx response with no parseable sandbox ID", errors.Join(unmarshalErr, readErr))
		return e2bVM{}, errors.New("e2b create sandbox: unexpected response (no sandbox ID)")
	}
	if !e2bSandboxID.MatchString(out.SandboxID) {
		// The ID goes into envd's host name and the delete path: one that is not plain
		// letters, digits and dashes is never put in a URL, so this sandbox is left to
		// its own timeout (which is the run's budget) rather than killed by ID.
		slog.Error("e2b create sandbox: the control plane named a sandbox ID with other characters; not using it", "instance", e.instance())
		TeardownGaveUpUntil(ctx, billFor()) // it bills until that timeout, at least the run's deadline plus 10 s
		return e2bVM{}, errors.New("e2b create sandbox: the control plane's sandbox ID is not letters, digits and dashes; refused")
	}
	// From the answer on, the sandbox's own timeout runs from no earlier than now, so
	// this is the conservative end of its billing (round-4 review, 2026-10-08: a
	// session recomputed a shorter one of its own).
	made := e2bVM{id: out.SandboxID, lease: key, billEnd: billFor()}
	// We have an ID, so any remaining problem is recoverable: reap the VM before
	// returning the error. A short body read failure or malformed trailer means we
	// cannot trust the rest of the response, so distrust the whole handle.
	if unmarshalErr != nil || readErr != nil {
		err := fmt.Errorf("e2b create sandbox: malformed response (read=%v json=%v)", readErr, unmarshalErr)
		e.killIfOurs(ctx, made, err)
		return e2bVM{}, err
	}
	// Fail closed: with secure=true the API must return the envd access token. A
	// sandbox we could reach without one would be reachable by anyone — kill it
	// rather than run on an unauthenticated data plane.
	if out.EnvdAccessToken == "" {
		err := errors.New("e2b create sandbox: no envd access token in secure-mode response (template's envd too old for secured access?)")
		e.killIfOurs(ctx, made, err)
		return e2bVM{}, err
	}
	if out.TrafficAccessToken == "" {
		err := errors.New("e2b create sandbox: no traffic access token with public traffic disabled")
		e.killIfOurs(ctx, made, err)
		return e2bVM{}, err
	}
	made.accessToken, made.trafficAccessToken = out.EnvdAccessToken, out.TrafficAccessToken
	// The ID stays a claim until the control plane's own record of it carries this
	// create's stamps. A well-formed answer naming a sandbox that is not ours would
	// otherwise be run against and, on the way out, deleted: another caller's microVM
	// destroyed by one odd answer (round-4 review, 2026-10-08). Proving it here is what
	// lets every later delete go by ID.
	if err := e.proveOurs(made); err != nil {
		e.lostCreate(ctx, made.lease, made.billEnd, "a create named a sandbox whose record does not carry this create's stamps", err)
		return e2bVM{}, err
	}
	return made, nil
}

// proveOurs reads the control plane's record of vm and requires this instance's and
// this create's stamps on it. It reads under a context of its own, so a run whose
// caller gave up still learns whether the sandbox is ours, and reports what it could
// not prove rather than guessing.
func (e *E2B) proveOurs(vm e2bVM) error {
	ctx, cancel := context.WithTimeout(context.Background(), meteredDeleteBudget)
	defer cancel()
	rec, err := e.record(ctx, vm.id)
	if err != nil {
		return fmt.Errorf("the new sandbox could not be read back: %w", err)
	}
	if rec.Metadata["instance"] != e.instance() || rec.Metadata["lease"] != vm.lease {
		return errors.New("the record of the new sandbox carries another instance or lease stamp")
	}
	return nil
}

// createMetadata is a sandbox's metadata: the sdk, instance and lease stamps, then
// extra, which cannot replace them.
func createMetadata(instance, lease string, extra map[string]string) map[string]string {
	md := map[string]string{}
	for k, v := range extra {
		md[k] = v
	}
	md["sdk"], md["instance"], md["lease"] = "plimsoll", instance, lease
	return md
}

// killIfOurs deletes the sandbox a failed create's answer named only once the control
// plane's record of it carries this create's stamp (instance and lease). An answer
// already found malformed or incomplete names a sandbox by a claim, and deleting by an
// unchecked ID could delete another run's sandbox (round-3 review). When the record does
// not prove it, the create is treated as lost: its lease is let go, so orphan
// reconciliation reaps by stamp whatever this create made, and the run is charged as one
// whose delete gave up.
func (e *E2B) killIfOurs(ctx context.Context, vm e2bVM, cause error) {
	if err := e.proveOurs(vm); err != nil {
		e.lostCreate(ctx, vm.lease, vm.billEnd, "a failed create named a sandbox its record does not show as this create's",
			errors.Join(cause, err))
		return
	}
	e.kill(ctx, vm)
}

// lostCreate handles a create that may have made a microVM whose ID never reached us. It
// carries our instance stamp and this create's lease key: untracked here, the key no
// longer covers it, so a reconciliation started now reaps it and spares every create
// still in flight; the create "timeout" remains the backstop if this process dies
// first. Until it is reaped it bills, at most until that timeout (the start allowance,
// the run's budget and 10 s from its create), so a caller that meters runs charges the
// whole reservation, and until that timeout when it is later (TeardownGaveUpUntil).
func (e *E2B) lostCreate(ctx context.Context, key string, billEnd time.Time, why string, cause error) {
	slog.Error("e2b create sandbox: "+why+"; scheduling orphan reconciliation by instance stamp",
		"error", cause, "instance", e.instance())
	e.leases.Untrack(key)
	TeardownGaveUpUntil(ctx, billEnd)
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if n, err := e.ReconcileOrphans(rctx); err != nil {
			slog.Error("e2b: orphan reconciliation after a lost create failed", "error", err)
		} else if n > 0 {
			slog.Warn("e2b: orphan reconciliation reaped leaked sandboxes", "count", n)
		}
	}()
}

// verifyResources reads the live sandbox's template-level allocation from E2B's
// control plane and rejects a VM that exceeds the requested per-run maximum. A
// larger VM is not harmless: hostile code can consume everything the VM exposes.
func (e *E2B) verifyResources(ctx context.Context, vm e2bVM) error {
	if e.MaxMemoryMB <= 0 && e.MaxVCPU <= 0 && e.MaxDiskMB <= 0 {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.apiBase()+"/sandboxes/"+url.PathEscape(vm.id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", e.APIKey)
	resp, err := e.do(req)
	if err != nil {
		return fmt.Errorf("e2b verify resources: %w", err)
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return fmt.Errorf("e2b verify resources: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return e2bAnswerError("e2b verify resources", resp.StatusCode, string(raw))
	}
	var got struct {
		MemoryMB   int  `json:"memoryMB"`
		CPUCount   int  `json:"cpuCount"`
		DiskSizeMB *int `json:"diskSizeMB"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("e2b verify resources: unparseable control-plane response: %w", err)
	}
	if e.MaxMemoryMB > 0 && (got.MemoryMB <= 0 || got.MemoryMB > e.MaxMemoryMB) {
		return fmt.Errorf("e2b template exceeds memory cap: microVM has %d MiB, maximum is %d", got.MemoryMB, e.MaxMemoryMB)
	}
	if e.MaxVCPU > 0 && (got.CPUCount <= 0 || float64(got.CPUCount) > e.MaxVCPU) {
		return fmt.Errorf("e2b template exceeds CPU cap: microVM has %d vCPU, maximum is %.0f", got.CPUCount, e.MaxVCPU)
	}
	if e.MaxDiskMB > 0 {
		if got.DiskSizeMB == nil {
			return errors.New("e2b verify resources: control-plane response omitted diskSizeMB")
		}
		if *got.DiskSizeMB < 0 || *got.DiskSizeMB > e.MaxDiskMB {
			return fmt.Errorf("e2b template exceeds disk cap: microVM has %d MiB, maximum is %d", *got.DiskSizeMB, e.MaxDiskMB)
		}
	}
	return nil
}

// kill removes the sandbox, retrying a few times before giving up. It uses its own
// context so it still runs after the request context is cancelled or timed out. A
// failed teardown is logged loudly because it leaks a billable, token-bearing
// microVM; ReconcileOrphans (and, failing that, the create "timeout") eventually
// reaps it. The lease is untracked unconditionally: after the run's lifecycle ends,
// anything still alive under our instance stamp IS an orphan by definition.
func (e *E2B) kill(ctx context.Context, vm e2bVM) {
	defer e.leases.Untrack(vm.lease)
	id := vm.id
	const attempts = meteredDeleteAttempts
	for i := 0; i < attempts; i++ {
		attempt, cancel := context.WithTimeout(context.Background(), meteredDeleteBudget)
		err := e.deleteSandbox(attempt, id)
		cancel()
		if err == nil {
			return
		}
		if i == attempts-1 {
			slog.Error("e2b: failed to kill sandbox; orphan reconciliation or its create timeout will reap it",
				"sandbox", id, "attempts", attempts, "error", err)
			TeardownGaveUpUntil(ctx, vm.billEnd) // it bills until that timeout, at least the run's deadline plus 10 s
			return
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
}

// ---- orphan reconciliation ----

// instance lazily assigns this provider instance's random identity, stamped as
// control-plane metadata on every sandbox it creates.
func (e *E2B) instance() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.instanceID == "" {
		e.instanceID = providerkit.RandHex(8)
	}
	return e.instanceID
}

// ReconcileOrphans kills two kinds of leftover sandbox, running or paused, and
// returns how many it killed:
//
//   - this provider instance's (keyed by the metadata stamp create writes) whose
//     lease key is no longer tracked (review F3: no age window, so a create whose
//     answer is slow is never killed and an orphan waits for no clock). It closes the
//     two leaks the per-run lifecycle cannot: a 2xx create response whose sandbox ID
//     never reached us, and a teardown whose retries all failed. It never touches
//     another instance's sandbox by this rule, so a fleet reconciles independently.
//   - any instance's session sandbox (metadata session=1) more than e2bReapMargin past
//     the expiry it declares: a paused sandbox never expires on E2B and a restarted
//     daemon has a new instance stamp, so nothing else would ever delete a crashed
//     daemon's paused session. A session past its declared lifetime has ended, whoever
//     opened it, so this is the rule docker and OpenShell use. Its lease is still
//     checked: a session this instance still tracks is never killed by it.
func (e *E2B) ReconcileOrphans(ctx context.Context) (int, error) {
	if strings.TrimSpace(e.APIKey) == "" {
		return 0, errors.New("E2B_API_KEY is not set")
	}
	instance := e.instance()
	mine, err := e.listSandboxes(ctx, url.Values{"instance": {instance}})
	if err != nil {
		return 0, err
	}
	sessions, err := e.listSandboxes(ctx, url.Values{"session": {"1"}})
	if err != nil {
		return 0, err
	}
	now := time.Now()
	doomed := map[string]string{} // ID → why
	for _, sb := range mine {
		// The server-side filter is an optimization only: re-checked here, so a filter
		// regression can never widen the kill set to other instances' sandboxes. No lease
		// key: not made by this instance's create (every create stamps one), so its create
		// timeout reaps it, never this.
		if sb.metadata["instance"] != instance || sb.metadata["lease"] == "" || e.leases.Tracked(sb.metadata["lease"]) {
			continue
		}
		doomed[sb.id] = "untracked lease"
	}
	for _, sb := range sessions {
		if sb.metadata["sdk"] != "plimsoll" || sb.metadata["session"] != "1" || e.leases.Tracked(sb.metadata["lease"]) {
			continue
		}
		secs, err := strconv.ParseInt(sb.metadata["expires"], 10, 64)
		if err != nil || now.Before(time.Unix(secs, 0).Add(e2bReapMargin)) {
			continue
		}
		doomed[sb.id] = "session past its declared expiry"
	}
	killed := 0
	for id, why := range doomed {
		if err := e.deleteSandbox(ctx, id); err != nil {
			slog.Error("e2b: failed to kill orphaned sandbox", "sandbox", id, "error", err)
			continue
		}
		slog.Warn("e2b: killed orphaned sandbox", "sandbox", id, "why", why)
		killed++
	}
	return killed, nil
}

// e2bReapMargin is how long past its declared expiry a session sandbox must be before
// any instance's ReconcileOrphans deletes it, so a clock difference between two
// daemons sharing an API key never deletes a live one.
const e2bReapMargin = 5 * time.Minute

type e2bListedSandbox struct {
	id       string
	state    string
	metadata map[string]string
}

// e2bListPages bounds one listing: 100 sandboxes a page, the most E2B serves.
const e2bListPages = 100

// listSandboxes returns the control plane's sandboxes, running and paused, whose
// metadata matches filter (v2, the only listing that includes paused ones), following
// the pages. An ID that is not letters, digits and dashes is dropped: it is never put
// in a path.
func (e *E2B) listSandboxes(ctx context.Context, filter url.Values) ([]e2bListedSandbox, error) {
	var listed []e2bListedSandbox
	next := ""
	for page := 0; ; page++ {
		if page == e2bListPages {
			return nil, fmt.Errorf("e2b list sandboxes: more than %d pages", e2bListPages)
		}
		q := url.Values{"metadata": {filter.Encode()}, "state": {"running,paused"}, "limit": {"100"}}
		if next != "" {
			q.Set("nextToken", next)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.apiBase()+"/v2/sandboxes?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-API-Key", e.APIKey)
		resp, err := e.do(req)
		if err != nil {
			return nil, fmt.Errorf("e2b list sandboxes: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("e2b list sandboxes: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, e2bAnswerError("e2b list sandboxes", resp.StatusCode, string(raw))
		}
		var out []struct {
			SandboxID string            `json:"sandboxID"`
			State     string            `json:"state"`
			Metadata  map[string]string `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("e2b list sandboxes: unparseable response: %w", err)
		}
		for _, sb := range out {
			if e2bSandboxID.MatchString(sb.SandboxID) {
				listed = append(listed, e2bListedSandbox{id: sb.SandboxID, state: sb.State, metadata: sb.Metadata})
			}
		}
		if next = resp.Header.Get("X-Next-Token"); next == "" || len(out) == 0 {
			return listed, nil
		}
	}
}

// deleteSandbox issues one DELETE. A 404 counts as success (already gone).
func (e *E2B) deleteSandbox(ctx context.Context, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, e.apiBase()+"/sandboxes/"+id, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", e.APIKey)
	resp, err := e.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 != 2 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("e2b kill sandbox %s: HTTP %d", id, resp.StatusCode)
	}
	return nil
}

// ---- data plane (envd) ----

// writeFile uploads one file via envd's HTTP /files endpoint. It is a thin wrapper
// over writeFiles so the snippet/step paths (single file) and the project path
// (many files) share one request builder.
func (e *E2B) writeFile(ctx context.Context, vm e2bVM, path, content string) error {
	return e.writeFiles(ctx, vm, []File{{Path: path, Content: content}})
}

// writeFiles uploads one or more files in a SINGLE envd /files multipart request,
// which creates parent directories as needed. Batching all of a project's files into
// one round trip (instead of one POST per file) cuts create-to-run latency and the
// number of authenticated envd calls. envd routes each part to the absolute path in
// its multipart filename; the single-file query form (?path=) is used only when
// exactly one file is sent, preserving the original behavior for snippets/steps.
func (e *E2B) writeFiles(ctx context.Context, vm e2bVM, files []File) error {
	return e.writeFilesAs(ctx, vm, "user", files)
}

// writeFilesAs is writeFiles as user, who owns what envd writes.
func (e *E2B) writeFilesAs(ctx context.Context, vm e2bVM, user string, files []File) error {
	if len(files) == 0 {
		return nil
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range files {
		part, err := mw.CreateFormFile("file", f.Path)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(part, f.Content); err != nil {
			return err
		}
	}
	_ = mw.Close()

	q := url.Values{"username": {user}}
	if len(files) == 1 {
		q.Set("path", files[0].Path)
	}
	reqURL := e.envdHost(vm.id) + "/files?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	vm.authorize(req)
	resp, err := e.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateForError(strings.TrimSpace(string(raw))))
	}
	return nil
}

type procOutput struct {
	stdout          string
	stderr          string
	stdoutTruncated bool
	stderrTruncated bool
	exitCode        int
	exited          bool   // envd's end event said the process exited by itself, not by a signal
	status          string // envd's account of the end ("exit status 1", "signal: killed")
}

// exitOutputFlooded is the exit code reported when a run is aborted because its
// output stream exceeded maxStreamTransferBytes — a user-run failure (a hostile
// or runaway flood), not infrastructure. 153 = 128+SIGXFSZ (the "file size limit
// exceeded" kill), by analogy with the 124 timeout convention.
const exitOutputFlooded = 153

// runProcess invokes process.Process/Start (Connect server-streaming) and
// aggregates the stdout/stderr/end events into a single result.
func (e *E2B) runProcess(ctx context.Context, vm e2bVM, cmd string, args []string, cwd string) (procOutput, error) {
	return e.runProcessWithEnv(ctx, vm, cmd, args, cwd, nil)
}

func (e *E2B) runProcessWithEnv(ctx context.Context, vm e2bVM, cmd string, args []string, cwd string, envs map[string]string) (procOutput, error) {
	max := e.maxOutput()
	return e.envdRun(ctx, vm, envdProcess{cmd: cmd, args: args, cwd: cwd, envs: envs}, max, max)
}

// envdProcess is one process.Process/Start request: the command, and the user envd
// starts it as ("" = the template's default user, as a run's processes start).
type envdProcess struct {
	user string
	cmd  string
	args []string
	cwd  string
	envs map[string]string
	// stdin keeps the process's stdin open for process.Process/SendInput; otherwise
	// envd gives it /dev/null.
	stdin bool
}

// envdStart sends a process.Process/Start and returns the event stream. With a
// deadline on ctx, envd kills the process when it passes; without one, the process
// outlives the stream (envd detaches it), which a session's relay needs.
func (e *E2B) envdStart(ctx context.Context, vm e2bVM, p envdProcess) (*http.Response, error) {
	process := map[string]any{"cmd": p.cmd, "args": p.args}
	if p.cwd != "" {
		process["cwd"] = p.cwd
	}
	if len(p.envs) > 0 {
		process["envs"] = p.envs
	}
	payload, _ := json.Marshal(map[string]any{"process": process, "stdin": p.stdin})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.envdHost(vm.id)+"/process.Process/Start", bytes.NewReader(connectEnvelope(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("Connect-Protocol-Version", "1")
	// envd detaches a process from the HTTP request: closing the stream kills nothing, and
	// this header's time is what ends the process (envdRun reads the kill's answer).
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		ms := (remaining + time.Millisecond - 1) / time.Millisecond // round up
		if ms < 1 {
			ms = 1
		}
		req.Header.Set("Connect-Timeout-Ms", strconv.FormatInt(int64(ms), 10))
	}
	vm.authorize(req)
	if p.user != "" {
		req.SetBasicAuth(p.user, "")
	}
	resp, err := e.do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		return nil, fmt.Errorf("envd start: HTTP %d: %s", resp.StatusCode, truncateForError(strings.TrimSpace(string(raw))))
	}
	return resp, nil
}

// envdRun runs p to its end and aggregates its output, keeping at most outCap and
// errCap bytes.
//
// A SIGKILL whose answer is read once ctx's deadline has passed is the deadline's error,
// with the output: envd counts the same time (envdStart) and its answer can be read before
// ctx's own timer has fired. The rule needs no margin: envd starts counting after this side
// set the deadline and is given its milliseconds rounded up, so its own kill is never
// answered before the deadline while the two clocks run at one rate. An answer read before
// the deadline therefore keeps its own exit: the guest killed itself, or the kernel did for
// memory. Read after it, those two cannot be told from envd's kill, and are a timeout.
// Another signal, and a process that exited, keep their status at any time.
func (e *E2B) envdRun(ctx context.Context, vm e2bVM, p envdProcess, outCap, errCap int) (procOutput, error) {
	resp, err := e.envdStart(ctx, vm, p)
	if err != nil {
		return procOutput{}, err
	}
	defer resp.Body.Close()

	var out procOutput
	stdout := &providerkit.Capture{Limit: outCap}
	stderr := &providerkit.Capture{Limit: errCap}
	sawEnd := false
	raw := 0 // the output's own bytes, both streams: the shared budget counts these
	err = readConnectStream(resp.Body, func(msg []byte) error {
		var ev procEvent
		if err := json.Unmarshal(msg, &ev); err != nil {
			return nil // ignore non-event frames
		}
		switch {
		case ev.Event.Data != nil:
			_, _ = stdout.Write(ev.Event.Data.Stdout)
			_, _ = stderr.Write(ev.Event.Data.Stderr)
			if raw += len(ev.Event.Data.Stdout) + len(ev.Event.Data.Stderr); raw > ProjectStepTransferBudget {
				return errStreamOverBudget
			}
		case ev.Event.End != nil:
			out.exitCode = ev.Event.End.ExitCode
			out.exited = ev.Event.End.Exited
			out.status = ev.Event.End.Status
			sawEnd = true
		}
		return nil
	})
	out.stdout = stdout.String()
	out.stderr = stderr.String()
	out.stdoutTruncated = stdout.Truncated()
	out.stderrTruncated = stderr.Truncated()
	if err != nil {
		// The guest flooding its own output past the transfer budget is a failed
		// USER run, not infrastructure: report it as a non-zero exit with truncated
		// output. The stream was aborted mid-flood, so both streams are marked
		// truncated and the guest's own exit status is unknowable.
		if errors.Is(err, errStreamOverBudget) {
			out.stdoutTruncated, out.stderrTruncated = true, true
			out.exitCode = exitOutputFlooded
			return out, nil
		}
		return out, err
	}
	// A stream that ends without an End event truncated mid-run: do NOT report the
	// default exit 0, which would falsely look like a clean success.
	if !sawEnd {
		return out, errors.New("envd stream ended before process completion")
	}
	if !out.exited && out.status == envdKilled && deadline.Expired(ctx) == context.DeadlineExceeded {
		return out, context.DeadlineExceeded
	}
	return out, nil
}

// envdKilled is envd's account of a process that SIGKILL ended, which is how envd ends one
// at the deadline it was given.
const envdKilled = "signal: killed"

type procEvent struct {
	Event struct {
		Start *struct {
			PID uint32 `json:"pid"`
		} `json:"start"`
		Data *struct {
			Stdout []byte `json:"stdout"`
			Stderr []byte `json:"stderr"`
		} `json:"data"`
		End *struct {
			ExitCode int    `json:"exitCode"`
			Exited   bool   `json:"exited"`
			Status   string `json:"status"`
		} `json:"end"`
	} `json:"event"`
}

// connectEnvelope wraps a message in the Connect streaming framing:
// [flags:1][length:4 big-endian][payload].
func connectEnvelope(payload []byte) []byte {
	buf := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	return buf
}

// maxConnectFrameBytes caps a single Connect stream frame. The length prefix is
// server-controlled, so without this a malformed/hostile frame could trigger a
// multi-gigabyte allocation (OOM/DoS). envd's process output frames are small.
const maxConnectFrameBytes = 8 << 20

// maxStreamTransferBytes caps the TOTAL bytes read across a whole process stream.
// The per-frame cap bounds one allocation, but a hostile process can emit an endless
// series of in-bound frames; the output Capture stops STORING at maxOutput yet the reader
// would keep pulling and allocating frames until the deadline. Bounding cumulative
// transfer makes a flood deterministic: once the run has produced far more than any
// legitimate output, the stream is aborted rather than read indefinitely. Sized well
// above maxConnectFrameBytes and any sane maxOutput so real runs never reach it. The
// flood rule itself counts the output's own bytes (envdRun, ProjectStepTransferBudget,
// as every provider does); this transport limit, the base64 size of that budget plus
// framing room, is the backstop for frames that carry no output (review, 2026-10-24).
const maxStreamTransferBytes = ProjectStepTransferBudget/3*4 + 4<<20 // its base64 size, and room for framing

// errStreamOverBudget marks a stream aborted for exceeding maxStreamTransferBytes.
// runProcess classifies it as a failed user run (exitOutputFlooded), not an
// infrastructure error: the flood is the guest's own doing.
var errStreamOverBudget = errors.New("envd stream exceeded the transfer budget")

// readConnectStream decodes the Connect streaming response framing, invoking fn
// for each data message. The final frame (flags bit 0x2) is the end-of-stream
// trailer; if it carries an error, that error is returned. Total bytes transferred
// are bounded by maxStreamTransferBytes to cap a flooding process.
func readConnectStream(r io.Reader, fn func(msg []byte) error) error {
	return readEnvdFrames(r, maxStreamTransferBytes, fn)
}

// readEnvdFrames is readConnectStream with total as its transfer budget; 0 means
// none, for a session relay's stream, which lives as long as the session and whose
// every cell bounds its own output.
func readEnvdFrames(r io.Reader, total int64, fn func(msg []byte) error) error {
	header := make([]byte, 5)
	var read int64
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		flags := header[0]
		length := binary.BigEndian.Uint32(header[1:5])
		if length > maxConnectFrameBytes {
			return fmt.Errorf("envd stream frame too large: %d bytes", length)
		}
		read += int64(length)
		if total > 0 && read > total {
			return errStreamOverBudget
		}
		msg := make([]byte, length)
		if _, err := io.ReadFull(r, msg); err != nil {
			return err
		}
		if flags&0x2 != 0 { // end-of-stream
			var trailer struct {
				Error *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(msg, &trailer) == nil && trailer.Error != nil {
				// envd answers from inside the VM, so this text is the guest's to choose.
				return fmt.Errorf("envd error %s: %s", truncateForError(withoutCarried(r, trailer.Error.Code)), truncateForError(withoutCarried(r, trailer.Error.Message)))
			}
			return nil
		}
		if err := fn(msg); err != nil {
			return err
		}
	}
}
