// Package openshell runs plimsoll snippets and projects in NVIDIA OpenShell
// sandboxes, through an OpenShell gateway's gRPC API (openshell.v1, vendored at
// v0.1.10 under third_party/openshell and generated into gen/go/openshell).
//
// Every run gets its own sandbox. The provider creates it with plimsoll's policy
// (runPolicy: no network rules, so the gateway's deny-all egress default holds; a
// filesystem allowlist in which /tmp is the only writable directory), reads the policy
// back and refuses the run on any difference, execs the payload over
// ExecSandboxInteractive, returns the result, and deletes the sandbox off the result
// path. The run's deadline is enforced by cancelling the exec stream, which kills the
// command and its process group on the docker driver (a descendant that detached with
// setsid survives until the delete); the request's execution_timeout does not (the
// gateway stops waiting and invents exit 124 while the process keeps running).
//
// The tier is evidence, not configuration: GetGatewayInfo must name the docker compute
// driver, reported as container, and any other driver is refused until plimsoll has
// tested it. Host-API grants reach the shared broker through a relay in the sandbox
// that plimsoll dials into with ForwardTcp (grant.go), so a granted run keeps the
// no-grant policy; module runs are unsupported.
//
// Every sandbox carries its creator's instance label and a declared lifetime (the
// run's deadline), because OpenShell sandboxes never expire: ReconcileOrphans reaps
// its own instance's untracked sandboxes at once and any other plimsoll sandbox that
// has outlived its declaration, so a crashed daemon's leftovers do not live forever.
//
// This is its own package, not part of package sandbox, because the generated code
// registers openshell.v1 protobuf names that OpenShell's own Go SDK registers too, and
// protobuf-go refuses to start a program that links both. Only a program that imports
// this package links the registrations and connect-go.
package openshell

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1/openshellv1connect"
	"github.com/plimsollmark/plimsoll/gen/go/openshell/sandboxv1"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/lease"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runnerwire"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runtimeclass"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// Name is the provider id.
const Name = "openshell"

const (
	// The docker provider's timeout defaults and ceilings. A run's budget starts when its
	// sandbox is ready: creating it (about 0.55 s on the docker driver with a local image,
	// 5 to 6 s under Kata on kind) has its own clock, providerkit.StartAllowance.
	snippetDefault = 5 * time.Second
	snippetMax     = 30 * time.Second
	projectDefault = 30 * time.Second
	projectMax     = 120 * time.Second
	// runnerGrace is added to a project's budget for the outer deadline, as in the
	// docker provider: the runner enforces each step's budget itself and reports a
	// hung step, and the deadline is the backstop.
	runnerGrace = 5 * time.Second
	// maxOutputBytes caps a snippet's stdout and stderr, and a project runner's stderr,
	// per stream: the docker provider's default.
	maxOutputBytes = 64 << 10
	// maxMessageBytes bounds one gRPC message read from the gateway. Exec output
	// arrives in small events (about 4 KiB each, measured) and a sandbox record is a
	// few KiB, so this only stops a pathological message from being buffered whole.
	maxMessageBytes = 4 << 20

	// preflightTTL is how long a Preflight answer is reused: the docker provider's
	// cache window. The daemon serves /readyz without authentication, and here every
	// check is a gateway call, so without it anyone who can reach /readyz could make
	// the daemon call the gateway as fast as they can send requests.
	preflightTTL = 5 * time.Second

	defaultMemoryMB = 256
	defaultCPUs     = 1.0
	// minMemoryMB is docker's minimum container memory limit.
	minMemoryMB = 6
	// minCPUs is docker's smallest CPU limit.
	minCPUs = 0.01
	// maxDiskMB bounds DiskMB so the size in bytes stays exact in the float64 a
	// protobuf Struct holds (2^53), with room to spare: 1 TiB.
	maxDiskMB = 1 << 20
)

// Config is the provider's configuration. New reads nothing from the environment.
type Config struct {
	// GatewayURL is the gateway's endpoint: an absolute https URL with a host, an
	// optional port and no path, for example https://127.0.0.1:17670.
	GatewayURL string
	// CAFile is the PEM certificate authority the gateway's server certificate must
	// chain to. CertFile and KeyFile are the PEM client certificate and key the
	// gateway's mutual TLS verifies.
	CAFile   string
	CertFile string
	KeyFile  string
	// GatewayStateDir, when set, is the directory the gateway keeps its state under, as the
	// gateway sees it ($XDG_STATE_HOME, or ~/.local/state). From v0.1.11 its docker driver
	// listens on a Unix socket beneath it, and validate refuses a directory too long for one
	// (checkDriverSocketRoom). Plimsoll reaches the gateway over the network and cannot read
	// the path, so it checks only what the operator states.
	GatewayStateDir string
	// Image is the OCI image every sandbox boots. It must carry node, sh, /usr/bin/env and
	// the project runner, plimsoll's native helper, at /usr/local/libexec/plimsoll-helper
	// (root's, the bytes this plimsolld carries: the smoke test refuses any other), as
	// plimsoll/sandbox does; docs/openshell.md lists them.
	Image string
	// RequirePinnedImage refuses an Image that is not pinned by an @sha256: digest.
	RequirePinnedImage bool
	// RuntimeClass, when set, is the Kubernetes runtime class every sandbox is created
	// with, on a gateway that runs OpenShell's kubernetes driver; it must be one the
	// shared table (sandbox/internal/runtimeclass) maps to the vm tier, a Kata class. The
	// gateway must then report the kubernetes driver, every sandbox must read the class
	// back, and the smoke test must find from inside a Linux kernel that booted after its
	// sandbox was asked for. Unset, the gateway must run the docker driver (the container
	// tier) and every sandbox must read back no class.
	RuntimeClass string
	// MemoryMB and CPUs are each sandbox's limits. They are requested at create and
	// read back after it; 0 takes 256 MiB and 1 CPU. OpenShell's own default is no
	// limit at all, so a limit is always requested.
	MemoryMB int
	CPUs     float64
	// PidsLimit must be 0: OpenShell sets the process limit for every sandbox of a
	// gateway (the docker driver's sandbox_pids_limit).
	PidsLimit int
	// DiskMB, when positive, mounts each run's /tmp (the only directory the run policy
	// lets code write) as a noexec tmpfs of that size through the docker driver's
	// driver_config, so a run cannot write more. The gateway must set
	// allow_driver_config = true. Session sandboxes never get it: docker discards a
	// tmpfs when its container stops, and a session is stopped to suspend it, so its
	// disk budget (SessionOptions.DiskBytes) is measured after each call instead. 0
	// sends no driver config and leaves /tmp on the container's writable layer, bounded
	// only by the host's disk.
	DiskMB int
}

func (c Config) memoryMB() int {
	if c.MemoryMB > 0 {
		return c.MemoryMB
	}
	return defaultMemoryMB
}

func (c Config) cpus() float64 {
	if c.CPUs > 0 {
		return c.CPUs
	}
	return defaultCPUs
}

// bestTier is the strongest tier this configuration can report, which a floor is checked
// against before any gateway call: vm with a runtime class (validate admits only a vm-tier
// class), container on the docker driver.
func (c Config) bestTier() sandbox.IsolationClass {
	if c.RuntimeClass != "" {
		return sandbox.IsolationVM
	}
	return sandbox.IsolationContainer
}

// validate is the structural check New runs. It reads no file and calls nothing.
func (c Config) validate() error {
	if _, err := parseGatewayURL(c.GatewayURL); err != nil {
		return err
	}
	if err := checkDriverSocketRoom(c.GatewayStateDir); err != nil {
		return err
	}
	if c.CAFile == "" || c.CertFile == "" || c.KeyFile == "" {
		return errors.New("openshell: the gateway CA, client certificate and client key files are all required (the gateway uses mutual TLS)")
	}
	image := c.Image
	if image == "" {
		return errors.New("openshell: an image is required (it must carry node, sh and the project runner at " + nativehelper.InContainer + ")")
	}
	if strings.IndexFunc(image, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fmt.Errorf("openshell: image %q contains whitespace or control characters", image)
	}
	if _, pinned := providerkit.PinnedDigest(image); c.RequirePinnedImage && !pinned {
		return fmt.Errorf("openshell: image %q is not pinned to an immutable digest, %s, and a pinned image is required", image, providerkit.PinForm)
	}
	if c.RuntimeClass != "" {
		if tier, ok := runtimeclass.Tier(c.RuntimeClass); !ok || tier != sandbox.IsolationVM {
			return fmt.Errorf("openshell: runtime class %q is not one plimsoll has run at the vm tier (kata, kata-clh, kata-clh-runtime-rs); the openshell provider takes a runtime class only for a Kata VM per sandbox", runtimeclass.Truncate(c.RuntimeClass, 64))
		}
		if c.DiskMB != 0 {
			return errors.New("openshell: SANDBOX_DISK_MB sizes /tmp through the docker driver's mount, and a runtime class needs the kubernetes driver; leave it unset with SANDBOX_OPENSHELL_RUNTIME_CLASS")
		}
	}
	if c.MemoryMB < 0 || (c.MemoryMB > 0 && c.MemoryMB < minMemoryMB) {
		return fmt.Errorf("openshell: memory limit %d MiB must be 0 (the 256 MiB default) or at least %d MiB", c.MemoryMB, minMemoryMB)
	}
	if math.IsNaN(c.CPUs) || math.IsInf(c.CPUs, 0) || c.CPUs < 0 || (c.CPUs > 0 && c.CPUs < minCPUs) {
		return fmt.Errorf("openshell: CPU limit %v must be 0 (the 1 CPU default) or a finite number of at least %v", c.CPUs, minCPUs)
	}
	if c.PidsLimit != 0 {
		return errors.New("openshell cannot enforce a per-sandbox process limit (SANDBOX_PIDS): the gateway sets one for all of its sandboxes; leave it unset")
	}
	if c.DiskMB < 0 || c.DiskMB > maxDiskMB {
		return fmt.Errorf("openshell: disk limit %d MiB must be 0 (no limit) or at most %d MiB", c.DiskMB, maxDiskMB)
	}
	return nil
}

// maxSocketPath is the longest Unix socket path Linux takes (sun_path holds 108 bytes, one of them the NUL).
const maxSocketPath = 107

// driverSocketMid and driverSocketName are what v0.1.11's gateway puts around the id between its state
// directory and the driver's socket: <state>/openshell/run/docker/<id>/driver.sock. driverSocketIDLen is the
// id's length: six letters and digits (for example "Xkhl5K"), a fresh one at each gateway start, measured on a
// live v0.1.11 gateway in 9 starts on 2026-12-08, every one six bytes.
const (
	driverSocketMid   = "/openshell/run/docker/"
	driverSocketName  = "/driver.sock"
	driverSocketIDLen = 6
)

// checkDriverSocketRoom refuses a gateway state directory whose driver socket path cannot fit, counting
// the id at its measured length, so it refuses every directory the gateway would refuse with "path must be
// shorter than SUN_LEN" and none it would not (on the v0.1.11 release measured; a release with longer ids
// would need the figure changed).
func checkDriverSocketRoom(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	path := len(stateDir) + len(driverSocketMid) + driverSocketIDLen + len(driverSocketName)
	if path > maxSocketPath {
		return fmt.Errorf("openshell: the gateway state directory is %d bytes, so the docker driver's socket path (%s<id>%s, the id %d bytes) takes %d, past the %d a Unix socket path holds on Linux, and the gateway would stop with \"path must be shorter than SUN_LEN\"; point the gateway's XDG_STATE_HOME at a shorter directory (SANDBOX_OPENSHELL_GATEWAY_STATE_DIR)",
			len(stateDir), driverSocketMid, driverSocketName, driverSocketIDLen, path, maxSocketPath)
	}
	return nil
}

func parseGatewayURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("openshell: gateway URL %q must be an absolute https URL with a host and no path, credentials, query or fragment", raw)
	}
	return u, nil
}

// httpClient builds the mutual-TLS HTTP/2 client. It never uses an environment
// proxy (the client certificate authenticates to the gateway only) and never
// follows a redirect.
func (c Config) httpClient() (*http.Client, error) {
	caPEM, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("openshell: read gateway CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("openshell: no PEM certificate in gateway CA file %s", c.CAFile)
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("openshell: load client certificate: %w", err)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      pool,
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Provider runs plimsoll payloads in OpenShell sandboxes. It implements
// sandbox.Sandbox and the optional Preflighter, SmokeTester, OrphanReconciler,
// ProjectCapable, ModuleCapable, GrantCapable, Describer, Drainer, SessionProvider
// and SessionPool interfaces.
type Provider struct {
	cfg        Config
	client     openshellv1connect.OpenShellClient
	policy     *sandboxv1.SandboxPolicy
	policyHash string
	resources  *structpb.Struct
	// runDisk is each run's driver config (the sized /tmp); nil when DiskMB is 0.
	runDisk *structpb.Struct
	// instance labels every sandbox this provider creates, so ReconcileOrphans finds
	// its own and never another instance's.
	instance string
	// killWait is how long SmokeTest waits for a cancelled command's processes to go.
	killWait time.Duration
	// attachWait bounds how long a session's attach test waits for its target to appear
	// (proveNoAttach): 15 s, a field so a test can wait less.
	attachWait time.Duration
	// startAllowance is providerkit.StartAllowance, a field so a test can wait less: a run's
	// start and, at the vm tier, every sandbox's create (createBox).
	startAllowance time.Duration
	// staleAfter is staleMargin, a field so the live suite can wait seconds, not minutes.
	staleAfter time.Duration
	// skew is the gateway's clock minus this process's, measured at each create
	// (clockSkew). orphaned reads another instance's sandbox age on the gateway's
	// clock with it, and reaps no other instance's sandbox before a measurement.
	skewMu     sync.Mutex
	skew       time.Duration
	skewKnown  bool
	skewWarned bool

	// pf caches Preflight for preflightTTL (a field so tests can turn it off).
	pf providerkit.Check

	mu       sync.Mutex
	tier     sandbox.IsolationClass // evidence from the last driver check
	tierLost bool                   // a check failed after one had passed, and none has passed since
	version  string                 // the gateway version the last driver check reported
	leases   lease.Set              // created and not yet deleted
	// quarantine holds each sandbox being deleted, with the capacity of the call that
	// made it, until the gateway confirms it gone (providerkit.Quarantine).
	quarantine providerkit.Quarantine
	smoke      *smokeEvidence // the last passing SmokeTest's measurements
	// boots are the guest boot IDs every sandbox checked from inside has reported at the vm
	// tier (proveInside), so a kernel seen before is refused.
	boots    runtimeclass.BootIDs
	sessions sessionkit.Registry // open sessions and the sandbox creations in flight, which Drain ends and waits for
	// sessionPool is the session pool, when StartSessionPool started one (pool.go).
	sessionPool atomic.Pointer[openshellPool]
}

var (
	_ sandbox.Sandbox          = (*Provider)(nil)
	_ sandbox.Preflighter      = (*Provider)(nil)
	_ sandbox.SmokeTester      = (*Provider)(nil)
	_ sandbox.OrphanReconciler = (*Provider)(nil)
	_ sandbox.ProjectCapable   = (*Provider)(nil)
	_ sandbox.ModuleCapable    = (*Provider)(nil)
	_ sandbox.GrantCapable     = (*Provider)(nil)
	_ sandbox.Describer        = (*Provider)(nil)
	_ sandbox.Drainer          = (*Provider)(nil)
	_ sandbox.SessionProvider  = (*Provider)(nil)
)

// New validates cfg, loads the TLS material and returns a provider. It does not
// contact the gateway; Preflight and SmokeTest do.
func New(cfg Config) (*Provider, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	hc, err := cfg.httpClient()
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(cfg.GatewayURL, "/")
	return newProvider(cfg, openshellv1connect.NewOpenShellClient(hc, base,
		connect.WithGRPC(), connect.WithReadMaxBytes(maxMessageBytes)))
}

func newProvider(cfg Config, client openshellv1connect.OpenShellClient) (*Provider, error) {
	policy := runPolicy()
	hash, err := policyHash(policy)
	if err != nil {
		return nil, err
	}
	resources, err := resourceLimits(cfg.memoryMB(), cfg.cpus())
	if err != nil {
		return nil, err
	}
	runDisk, err := tmpDriverConfig(int64(cfg.DiskMB) << 20)
	if err != nil {
		return nil, err
	}
	return &Provider{
		cfg:        cfg,
		client:     client,
		policy:     policy,
		policyHash: hash,
		resources:  resources,
		runDisk:    runDisk,
		instance:   providerkit.RandHex(8),
		killWait:   15 * time.Second,
		attachWait: 15 * time.Second,
		staleAfter: staleMargin,
		pf:         providerkit.Check{TTL: preflightTTL, Err: errors.New("openshell: no gateway check has completed yet")},

		startAllowance: providerkit.StartAllowance,
	}, nil
}

// Name is "openshell".
func (*Provider) Name() string { return Name }

// IsolationClass is the tier the last driver check established: container while the
// gateway reports the docker driver, unknown before the first check and after a
// failed one. It is configuration and gateway evidence plus the startup smoke test,
// never runtime attestation, and on the docker driver it cannot tell runc from another
// OCI runtime: OpenShell never selects or reports one.
func (p *Provider) IsolationClass() sandbox.IsolationClass {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tier
}

// SupportsProjects is true: projects run through the image's project runner (the native helper).
func (*Provider) SupportsProjects() bool { return true }

// SupportsModules is false: the module worker image is a docker provider recipe.
func (*Provider) SupportsModules() bool { return false }

// Host-API grants reach the shared broker through ForwardTcp and an in-sandbox relay
// (grant.go), for snippets and projects alike.
func (*Provider) SupportsJavaScriptGrants() bool { return true }
func (*Provider) SupportsProjectGrants() bool    { return true }

// imageIdentity is the environment identity Environments advertises and every result
// states: the pinned image's digest, or "" for an image a tag names (a tag is not an
// identity). Results used to leave it empty, so the signed record's environment was
// empty on this provider (review, 2026-10-26).
func (p *Provider) imageIdentity() string {
	digest, pinned := providerkit.PinnedDigest(p.cfg.Image)
	if !pinned {
		return ""
	}
	return "openshell-image:" + digest
}

// Environments states the image digest when the image is pinned by one (a digest
// reference names its content); a tag is not an identity. The policy is named by
// the hash the gateway itself reports for it, which every run's read-back
// compares.
func (p *Provider) Environments() sandbox.Environments {
	identity := p.imageIdentity()
	var langs []sandbox.Language
	p.mu.Lock()
	if p.smoke != nil {
		langs = slices.Clone(p.smoke.Languages)
	}
	p.mu.Unlock()
	return sandbox.Environments{
		JavaScript: sandbox.PayloadEnvironment{Identity: identity, MaxTimeout: snippetMax, Languages: langs},
		Project:    sandbox.PayloadEnvironment{Identity: identity, MaxTimeout: projectMax, Languages: slices.Clone(langs)},
		Policy:     "openshell-policy:sha256:" + p.policyHash,
	}
}

// Preflight validates the configuration and asks the gateway which compute driver it
// runs (a cheap read that creates nothing), refusing anything but docker. It proves
// the gateway is reachable with this identity; SmokeTest proves behavior.
//
// An answer is reused for preflightTTL, and a call made while a check is in flight
// gets the last answer at once (not ready, before any check has finished), so an
// unauthenticated /readyz flood costs the gateway one call per window. The check
// runs detached from the caller's cancellation, under its own 10 s bound, so a probe
// that hangs up cannot leave "context canceled" as the cached answer.
func (p *Provider) Preflight(ctx context.Context) error {
	if err := p.cfg.validate(); err != nil {
		return err
	}
	return p.pf.Run(ctx, driverCheckBudget, func(ctx context.Context) error {
		_, err := p.checkDriver(ctx)
		return err
	})
}

// driverCheckBudget bounds one driver check, which runs detached from whoever asked for
// it: the evidence it sets is every caller's, so a poll or a request that hangs up must
// not be able to turn it to unknown.
const driverCheckBudget = 10 * time.Second

// Held under sandbox.PreflightBound, which the daemon's readiness budget is derived from: a
// larger number here does not compile.
const _ = uint64(sandbox.PreflightBound - driverCheckBudget)

// ready runs the checks every dispatch shares after request validation: the grant's
// own validity, the request's floor against the best tier this provider can report
// (so an impossible floor costs no gateway call), the driver check, and the floor
// against that evidence. The driver check runs detached from ctx (driverCheckBudget): a
// caller whose request ended during it (a 1 ms timeout) would otherwise set the tier to
// unknown, and the daemon would refuse every other caller that states a floor. A failed
// check is a refusal, not dispatched: reason capacity when the caller's own context has
// ended, environment when the gateway failed it.
func (p *Provider) ready(ctx context.Context, grant *sandbox.HostAPIGrant, floor sandbox.IsolationClass) (sandbox.IsolationClass, error) {
	if grant != nil {
		if err := grant.Validate(); err != nil {
			return sandbox.IsolationUnknown, sandbox.NotDispatched(sandbox.RefusalRequest, fmt.Errorf("%w: %v", sandbox.ErrInvalidRequest, err))
		}
	}
	if err := sandbox.CheckMinimumIsolation(p.cfg.bestTier(), floor); err != nil {
		return sandbox.IsolationUnknown, err
	}
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), driverCheckBudget)
	tier, err := p.checkDriver(check)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return tier, sandbox.RefuseDeadline(ctx, err)
		}
		return tier, sandbox.NotDispatched(sandbox.RefusalEnvironment, providerkit.DeadlineAware(ctx, err))
	}
	return tier, sandbox.CheckMinimumIsolation(tier, floor)
}

// start is a run's start, on its own clock (providerkit.StartAllowance) before the run's
// budget begins: the dispatch checks (ready), then the sandbox's create, read-back and, at the
// vm tier, the check from inside. The sandbox declares the allowance and the budget as its
// lifetime. On success the caller owns the sandbox and must deleteLater it.
func (p *Provider) start(ctx context.Context, grant *sandbox.HostAPIGrant, floor sandbox.IsolationClass, budget time.Duration) (box, sandbox.IsolationClass, error) {
	startCtx, cancel := context.WithTimeout(ctx, p.startAllowance)
	defer cancel()
	tier, err := p.ready(startCtx, grant, floor)
	if err != nil {
		return box{}, tier, err
	}
	b, err := p.createFor(startCtx, p.startAllowance+budget)
	if err != nil {
		return box{}, tier, sandbox.RefuseStart(ctx, startCtx, Name, p.startAllowance, err)
	}
	return b, tier, nil
}

// RunJavaScript runs req.Code with `node -`, the code on stdin, in a fresh sandbox. Its
// timeout starts when the sandbox is ready (start).
func (p *Provider) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	fail := sandbox.Result{Sandbox: Name, Isolation: p.IsolationClass()}
	if err := sandbox.ValidateRequest(req); err != nil {
		return fail, err
	}
	if err := req.Software.Check(""); err != nil {
		return fail, err
	}
	timeout := providerkit.ClampTimeout(req.Timeout, snippetDefault, snippetMax)
	b, tier, err := p.start(ctx, req.Grant, req.MinimumIsolation, timeout)
	fail.Isolation = tier
	if err != nil {
		return fail, err
	}
	defer p.deleteLater(ctx, b)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	code, env := req.Code, map[string]string(nil)
	var g *grantRun
	if req.Grant != nil {
		if g, err = p.startGrant(runCtx, b, req.Grant, timeout, nil); err != nil {
			// The fresh sandbox ran only plimsoll's relay, never the guest's code: marked
			// (a session's grant failure stays unmarked, its earlier calls having run;
			// review, 2026-10-26).
			return fail, sandbox.NotDispatched(sandbox.RefusalEnvironment, providerkit.DeadlineAware(runCtx, err))
		}
		defer g.Close()
		code, env = sandbox.HostClientSnippet(req.Code, req.Grant), g.env()
	}

	start := time.Now()
	out, err := p.exec(runCtx, b, sessionkit.GuestNodeArgv("-"), env, []byte(code), maxOutputBytes, maxOutputBytes)
	res := sandbox.Result{
		Stdout:              string(out.stdout),
		Stderr:              string(out.stderr),
		StdoutTruncated:     out.stdoutTruncated,
		StderrTruncated:     out.stderrTruncated,
		ExitCode:            out.exitCode,
		Duration:            time.Since(start),
		Sandbox:             Name,
		Isolation:           tier,
		EnvironmentIdentity: p.imageIdentity(),
	}
	if g != nil {
		g.broker.End()
		res.CallTrace = g.broker.Trace()
	}
	if out.exited {
		return res, nil // the exit status is authoritative, whatever the send side saw
	}
	if deadline.Expired(runCtx) == context.DeadlineExceeded {
		// Cancelling the stream at the deadline killed the command's process group; the
		// delete that follows the run ends anything that detached.
		res.TimedOut, res.ExitCode = true, 124
		return res, nil
	}
	// The brokered calls happened whatever became of the exec stream.
	fail.CallTrace = res.CallTrace
	if ctxErr := deadline.Expired(runCtx); ctxErr != nil {
		return fail, ctxErr
	}
	return fail, err
}

// runnerCommand creates the work directory, then starts the project runner, the native
// helper, which makes itself non-dumpable before it reads its plan (no guard library: it is
// a static program). The runner writes files under the work directory but only creates the
// directories files need, and a project with no files would otherwise start its steps in a
// directory that does not exist. The gateway runs the command through a shell with each
// argument quoted.
var runnerCommand = []string{"sh", "-c", `mkdir -p "$PLIMSOLL_WORK" && exec ` + nativehelper.RunProjectShell}

// RunProject writes the files and runs the steps through the project runner in a fresh
// sandbox, with the plan on stdin as the docker provider sends it.
func (p *Provider) RunProject(ctx context.Context, req sandbox.ProjectRequest) (sandbox.ProjectResult, error) {
	fail := sandbox.ProjectResult{Sandbox: Name, Isolation: p.IsolationClass()}
	if err := sandbox.ValidateProjectRequest(req); err != nil {
		return fail, err
	}
	if err := req.Software.Check(""); err != nil {
		return fail, err
	}
	timeout := providerkit.ClampTimeout(req.Timeout, projectDefault, projectMax)
	// Every process in the sandbox can write the runner's stdout, so the report is
	// authenticated with a per-run key that travels only in the plan (runnerwire).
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
	b, tier, err := p.start(ctx, req.Grant, req.MinimumIsolation, timeout+runnerGrace)
	fail.Isolation = tier
	if err != nil {
		return fail, err
	}
	defer p.deleteLater(ctx, b)
	runCtx, cancel := context.WithTimeout(ctx, timeout+runnerGrace)
	defer cancel()
	var g *grantRun
	if req.Grant != nil {
		if g, err = p.startGrant(runCtx, b, req.Grant, timeout+runnerGrace, nil); err != nil {
			return fail, sandbox.NotDispatched(sandbox.RefusalEnvironment, providerkit.DeadlineAware(runCtx, err)) // as for a snippet above
		}
		defer g.Close()
	}
	res, err := p.runPlan(runCtx, b, tier, planJSON, key, g)
	if g != nil {
		g.broker.End()
		res.CallTrace = g.broker.Trace()
	}
	return res, err
}

// runPlan execs the runner in an existing sandbox with planJSON on stdin and
// classifies what came back, as the docker provider's runPlan does. key is the
// report key planJSON carries; g, when not nil, is the run's grant, whose socket the
// steps reach through the environment.
func (p *Provider) runPlan(ctx context.Context, b box, tier sandbox.IsolationClass, planJSON, key []byte, g *grantRun) (sandbox.ProjectResult, error) {
	res := sandbox.ProjectResult{Sandbox: Name, Isolation: tier, EnvironmentIdentity: p.imageIdentity()}
	env := map[string]string{"PLIMSOLL_WORK": workDir}
	if g != nil {
		for k, v := range g.env() {
			env[k] = v
		}
	}
	out, err := p.exec(ctx, b, runnerCommand, env, planJSON, runnerwire.StdoutCap, maxOutputBytes)
	if !out.exited {
		if deadline.Expired(ctx) == context.DeadlineExceeded {
			res.Outcome, res.Detail = sandbox.ProjectOutcomeTimedOut, "run exceeded the time budget"
			return res, nil
		}
		if ctxErr := deadline.Expired(ctx); ctxErr != nil {
			return res, ctxErr
		}
		return res, err
	}
	parsed, reported := sandbox.RunnerReport(res, string(out.stdout), key)
	if !reported {
		// The sandbox started the command but the runner never reported: it may have
		// been killed inside the sandbox (an OOM kill), or the image cannot run it.
		// Execution state is unknown, so this is a protocol error. The detail is
		// plimsoll's own words, never the runner's stderr: it reaches the audit line,
		// and every process in the sandbox can write that stream.
		res.Outcome, res.Detail = sandbox.ProjectOutcomeProtocolError, fmt.Sprintf("the runner did not report (it exited %d)", out.exitCode)
		return res, nil
	}
	return parsed, nil
}

// RunModule is unsupported: the module worker image is a docker provider recipe.
func (p *Provider) RunModule(_ context.Context, req sandbox.ModuleRequest) (sandbox.ModuleResult, error) {
	fail := sandbox.ModuleResult{Sandbox: Name, Isolation: p.IsolationClass()}
	if err := sandbox.ValidateModuleRequest(req); err != nil {
		return fail, err
	}
	if err := sandbox.CheckMinimumIsolation(p.cfg.bestTier(), req.MinimumIsolation); err != nil {
		return fail, err
	}
	return fail, sandbox.NotDispatched(sandbox.RefusalUnsupported,
		fmt.Errorf("%w: openshell does not run modules", sandbox.ErrUnsupported))
}
