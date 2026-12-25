// Command plimsolld serves the plimsoll SandboxService over Connect (h2c), the protocol
// plimsoll's own clients speak. gRPC and gRPC-Web clients are answered too, without the
// mark on a refusal made before the handler (docs/run-results.md). The provider is chosen
// by SANDBOX_PROVIDER (default: disabled; code execution is opt-in).
//
// Authenticated callers need the code:run scope. A real provider refuses to start
// without PLIMSOLL_TOKEN or PLIMSOLL_CLIENTS_FILE unless the operator explicitly
// acknowledges open development mode with PLIMSOLL_INSECURE=1, and open mode serves
// loopback only: it refuses to start unless the RPC listener bound a loopback address.
//
// The daemon takes no arguments; every setting is an environment variable.
// `plimsolld -h` prints the full reference, rendered (helpText, providers.go) from the
// table every reader reads through (internal/settings), so the binary's own help cannot
// fall behind the code.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/internal/clientconfig"
	"github.com/plimsollmark/plimsoll/internal/grants"
	"github.com/plimsollmark/plimsoll/internal/printable"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/internal/settings/configfile"
	"github.com/plimsollmark/plimsoll/internal/unreadbody"
	"github.com/plimsollmark/plimsoll/internal/withheld"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// notKnownSafe is what both words about a setting's file, the warning and hardened mode's
// refusal, say of it; the tests that neither is said read it from here.
const notKnownSafe = "not known to be safe from other users of this machine"

// parseArgs accepts only a help request. Any other argument is refused rather
// than ignored: a daemon that silently starts despite a misspelt flag leaves its
// operator believing a setting is in force when it is not.
func parseArgs(args []string) (help bool, err error) {
	switch {
	case len(args) == 0:
		return false, nil
	case len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help"):
		return true, nil
	default:
		return false, fmt.Errorf("unexpected argument %q: plimsolld takes no arguments; configuration is by environment variable", args[0])
	}
}

func main() { os.Exit(run()) }

// run is the daemon, start to stop, and returns its exit code. It returns rather than exits,
// so what it deferred runs however it ends.
func run() int {
	if help, err := parseArgs(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "plimsolld: %s\n\n%s", printable.Text(err.Error()), helpText())
		return 2
	} else if help {
		fmt.Print(helpText())
		return 0
	}
	configureLogging(os.Getenv)
	for _, name := range unknownVariables(os.Environ()) {
		// A misspelling, or a setting a newer plimsolld has: either way this daemon runs
		// without it, which an operator relying on it (a per-owner session cap, say)
		// would otherwise learn only from its effects.
		slog.Warn("unknown variable ignored: this plimsolld has no such setting", "name", name)
	}

	addr := settings.Addr.Get(os.Getenv)

	provider, err := buildProvider(os.Getenv)
	if err != nil {
		slog.Error("invalid sandbox configuration", "error", err)
		return 1
	}
	sb, res := provider.Sandbox, provider.Resources

	// The egress guard's listener is settled before anything below can spend: a
	// missing address fails here, not after the smoke test has created a billed
	// microVM.
	guard, guardPath := egressGuardOf(sb)
	guardAddr, err := guardAddrWith(os.Getenv, guardPath != "")
	if err != nil {
		slog.Error("invalid egress guard listener", "error", err)
		return 1
	}

	// A provider billed by the second: what is wrong with its allowances is refused
	// before the smoke test below creates a billed microVM.
	teardown := sandbox.MeteredTeardown(sb)
	metered := teardown > 0
	paidPerDay, err := loadPaidConfig(os.Getenv, teardown)
	if err != nil {
		slog.Error("invalid paid-provider configuration", "error", err)
		return 1
	}

	// Everything local is settled before anything below can spend: the smoke test
	// creates a billed microVM on a paid provider, so a daemon restarting over a bad
	// setting would otherwise pay for one on every restart. Settings, the caller
	// registry, TLS, an early pass of the hardened policy and every listener's bind
	// come first; the checks that need the smoke test's evidence come after it.
	//
	// Fail closed if the operator required a minimum isolation tier the selected
	// provider cannot meet (e.g. SANDBOX_MIN_ISOLATION=vm but SANDBOX_PROVIDER=wasm):
	// the whole point of the service is bounding hostile code, so a silent downgrade
	// to a weaker boundary must be a startup error, not a surprise at runtime.
	want, requireMinimum, err := minimumIsolationWith(os.Getenv)
	if err != nil {
		slog.Error("SANDBOX_MIN_ISOLATION is not a valid tier", "error", err, "want", "vm|kernel|container|process")
		return 1
	}
	// A tier the configuration fixes is held to the floor now, before anything starts
	// work: the wslc per-run mode's smoke test builds a template disk and boots two Hyper-V
	// VMs, which a floor above its tier would otherwise refuse only after they ran (finding
	// wslc-29). The providers whose startup checks establish the tier (tierFromChecks:
	// docker under runsc, agentsandbox, openshell) are held to it after those checks, below.
	if tierKnownBeforeChecks(sb) {
		if belowFloor(sb, want, requireMinimum) {
			return 1
		}
	}
	// Every answer and its record state the provider's qualification beside the tier, so
	// a sentence no record can carry ends startup here, before any work.
	if err := qualificationError(sb); err != nil {
		slog.Error("provider's isolation qualification cannot be recorded", "provider", sb.Name(), "error", err)
		return 1
	}

	// Resolve the effective limiter envelope (env parsing + aggregate-memory clamp +
	// validation) in one typed, unit-tested function so main() only wires the result.
	var poolSize int
	sc, err := loadSessionConfig(os.Getenv)
	if err == nil {
		poolSize, err = loadSessionPool(os.Getenv, sc)
		sc.Pool = poolSize
	}
	if err != nil {
		slog.Error("invalid session configuration", "error", err)
		return 1
	}
	// The session pool is charged against the memory budget, so it is read first.
	lc, err := loadLimiterConfig(os.Getenv, sb.Name(), res.MemoryMB, poolSize)
	if err != nil {
		slog.Error("invalid limiter configuration", "error", err)
		return 1
	}
	maxConcurrent, perKey, ratePerMin, burst := lc.MaxConcurrent, lc.PerKey, lc.RatePerMin, lc.Burst
	// Session settings the provider cannot honor fail here too; the pool's start and
	// the session smoke test, which create sandboxes, come after the run smoke test.
	if sc.MaxSessions > 0 {
		sp, ok := sb.(sandbox.SessionProvider)
		if !ok || !sp.SupportsSessions() {
			slog.Error("SANDBOX_MAX_SESSIONS is set but the provider keeps no sessions", "provider", sb.Name())
			return 1
		}
		// A session's sandbox bills for every second it is not suspended, which the paid
		// allowances charge (internal/rpc/spend.go); one that never suspended would bill
		// for its whole lifetime.
		if metered && sc.IdleTimeout == 0 {
			slog.Error("SANDBOX_SESSION_IDLE=0 (never suspend) with a provider billed by the second: an idle session would bill until its lifetime ends; set an idle timeout", "provider", sb.Name())
			return 1
		}
		// The admission wrapper always has the method; a provider without a pool
		// answers ErrUnsupported through it.
		if _, ok := sb.(sandbox.SessionPool); poolSize > 0 && !ok {
			slog.Error("SANDBOX_SESSION_POOL is set but the provider keeps no session pool", "provider", sb.Name())
			return 1
		}
	}

	// Hardened mode is read before the files the settings name, because it decides what a
	// file another user could change does to startup (fileModes).
	hardened, err := settings.Hardened.Get(os.Getenv)
	if err != nil {
		slog.Error("invalid PLIMSOLL_HARDENED", "error", err)
		return 1
	}
	// looseFiles collects, per setting, what lets a user other than the daemon's own or
	// root change the file it names: hardened mode refuses each in its early pass below,
	// before anything spends; any other mode logs one warning line per file here.
	var looseFiles []string
	fileModes := func(setting string, found *configfile.Finding) {
		if found == nil {
			return
		}
		looseFiles = append(looseFiles, setting+": "+found.String())
		if !hardened {
			slog.Warn("a file a setting names is "+notKnownSafe+"; hardened mode refuses to start on it",
				"setting", setting, "problems", found.String())
		}
	}

	gr, err := grants.LoadFromEnv()
	if err != nil {
		slog.Error("failed to load host-API grant profiles", "error", err)
		return 1
	}
	fileModes(settings.NameOf(settings.GrantsFile), gr.FileModes())
	if gr.Len() > 0 {
		gc, ok := sb.(sandbox.GrantCapable)
		if !ok || (!gc.SupportsJavaScriptGrants() && !gc.SupportsProjectGrants()) {
			slog.Error("grant profiles are configured but the selected provider supports no credential-safe grant path",
				"provider", sb.Name(), "profiles", gr.Len())
			return 1
		}
		slog.Info("host-API grant profiles loaded", "count", gr.Len())
		for _, name := range gr.OpenToEveryCaller() {
			slog.Warn("grant profile is open to every authenticated caller (allowed_callers is \"*\")", "profile", name)
		}
	}

	var verifier rpc.TokenVerifier
	multiClientAuth := false
	// openMode: a real provider served with no credential (PLIMSOLL_INSECURE=1). Its
	// one boundary is the loopback bind, checked on the bound listener below.
	openMode := false
	var uncapped []string // callers without a daily allowance on a metered provider
	switch {
	case settings.ClientsFile.Get(os.Getenv) != "":
		// Multi-client: each caller authenticates as its own principal, so the
		// per-session token's `sub` is actually per client.
		fv, err := rpc.LoadClientsFromEnv()
		if err != nil {
			slog.Error("failed to load PLIMSOLL_CLIENTS_FILE", "error", err)
			return 1
		}
		if fv == nil {
			slog.Error("PLIMSOLL_CLIENTS_FILE was set but no verifier was loaded")
			return 1
		}
		fileModes(settings.NameOf(settings.ClientsFile), fv.FileModes())
		verifier = fv
		multiClientAuth = true
		uncapped = fv.Uncapped()
		if small := fv.AllowanceAtMost(int64(teardown.Seconds())); len(small) > 0 { // none when not metered
			slog.Error("these callers' paid_seconds_per_day would refuse every run: each run reserves its timeout plus this provider's teardown",
				"callers", strings.Join(small, ", "), "teardown_seconds", int64(teardown.Seconds()))
			return 1
		}
		slog.Info("multi-client auth enabled", "clients", fv.Len())
	case settings.Token.Get(os.Getenv) != "":
		if err := clientconfig.CheckToken(settings.Token.Get(os.Getenv)); err != nil {
			slog.Error("PLIMSOLL_TOKEN is too short; refusing to serve", "error", err)
			return 1
		}
		verifier = staticVerifier{token: settings.Token.Get(os.Getenv), scopes: []string{rpc.ScopeCodeRun}}
	default:
		// Open dev mode. Harmless when the provider is Disabled (no code runs), but
		// serving a REAL provider with no auth means any unauthenticated caller can
		// run hostile code — the worst fail-open for this service. Refuse to start in
		// that combination unless the operator explicitly opts in, so a lost/forgotten
		// token can't silently become an open code-execution endpoint.
		insecure, err := settings.Insecure.Get(os.Getenv)
		if err != nil {
			slog.Error("invalid PLIMSOLL_INSECURE", "error", err)
			return 1
		}
		if sb.Name() != "disabled" && !insecure {
			slog.Error("refusing to start: a real sandbox provider is enabled but PLIMSOLL_TOKEN is unset (auth DISABLED). Set PLIMSOLL_TOKEN (or PLIMSOLL_CLIENTS_FILE) to require auth, or, for development on this host only, set PLIMSOLL_INSECURE=1 and keep PLIMSOLL_ADDR on loopback (unset, it is 127.0.0.1:8746): open mode serves loopback only and refuses to start on an address other hosts can reach",
				"provider", sb.Name())
			return 1
		}
		// The disabled provider runs no code whatever the caller sends, so open mode
		// over it keeps any address the operator sets. A real provider is held to a
		// loopback bind below, which the unset address (127.0.0.1:8746) already is.
		openMode = sb.Name() != "disabled"
		slog.Warn("PLIMSOLL_TOKEN unset: auth DISABLED (open dev mode); every caller on this host may run code", "provider", sb.Name())
	}

	// TLS is resolved before the hardened policy so the policy can check the
	// transport that will actually serve, and a bad keypair fails at startup
	// rather than on the first handshake.
	tlsConf, err := tlsConfigFromEnv(os.Getenv)
	if err != nil {
		slog.Error("invalid TLS configuration", "error", err)
		return 1
	}
	metricsAddr, err := metricsAddrWith(os.Getenv)
	if err != nil {
		slog.Error("invalid metrics listener", "error", err)
		return 1
	}

	// Hardened mode: the deploy-time policy for serving hostile code in
	// production. Everything it checks is resolved evidence (the loaded verifier,
	// the effective limiter, the actual transport, the addresses the listeners bound,
	// and, after the smoke test, the provider's proven isolation), so a pass means the
	// properties are in force, not merely configured. It runs twice: every rule but
	// isolation once the listeners are bound, before anything spends, and all of them
	// once the smoke test has proven the tier. (hardened itself was read before the
	// files the settings name.)
	//
	// The withheld set is read here, before anything spends, so a set that does not
	// load, or one another user could change, ends startup before the smoke test; its
	// image scan needs the provider ready and waits for it below.
	var withheldSet *withheld.Set
	if path := settings.WithheldFile.Get(os.Getenv); path != "" {
		withheldSet, err = withheld.Load(path)
		if err != nil {
			slog.Error("failed to load the withheld set", "error", err)
			return 1
		}
		fileModes(settings.NameOf(settings.WithheldFile), withheldSet.FileModes())
	}
	// The files read by others (the TLS setup, a provider, the image scan) are judged here
	// by the same rule, from their metadata alone (a key handed over through a pipe can be
	// read once). One that passes is no other user's to change afterwards either, so it need
	// not be the same look; one that cannot be looked up is not known to pass.
	for _, f := range settings.Files(os.Getenv) {
		found, err := configfile.Check(f.Path)
		if err != nil {
			found = &configfile.Finding{Problems: []string{"the file cannot be checked: " + err.Error()}}
		}
		fileModes(f.Setting, found)
	}
	facts := hardenedFacts{
		Provider:        sb.Name(),
		Isolation:       sb.IsolationClass(),
		MultiClientAuth: multiClientAuth,
		TLS:             tlsConf != nil,
		Addr:            addr,
		MetricsAddr:     metricsAddr,
		GuardAddr:       guardAddr,
		MaxConcurrent:   maxConcurrent,
		RatePerMin:      ratePerMin,
		Burst:           burst,
		CallsPerMin:     lc.CallsPerMin,
		CallBurst:       lc.CallBurst,
		PerCaller:       perKey,
		Sessions:        sc,
		Metered:         metered,
		Uncapped:        uncapped,
		LooseFiles:      looseFiles,
	}
	// Bind every listener now: an address that cannot be bound (taken, out of range,
	// the same as another listener's) fails before anything spends, and the log can
	// name the bound address (":0", an ephemeral port, is how the tests run the
	// daemon). Nothing is served until startup has finished; a connection made in
	// the meantime waits in the accept queue.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("cannot listen", "addr", addr, "error", err)
		return 1
	}
	// Open mode serves loopback only, judged from what the kernel bound: nothing has
	// been served yet, and nothing is until startup has finished.
	if openMode {
		if err := openModeBindError(ln.Addr()); err != nil {
			slog.Error("refusing to start: open mode is not bound to loopback", "provider", sb.Name(), "addr", addr, "bound", ln.Addr().String(), "error", err)
			return 1
		}
	}
	rpcConns, guardConns := connectionCaps(guardAddr != "")
	ln = limitConnections(ln, rpcConns)
	var guardLn net.Listener
	boundGuard := "none"
	if guardAddr != "" {
		guardLn, err = net.Listen("tcp", guardAddr)
		if err != nil {
			slog.Error("cannot listen for the egress guard; set PLIMSOLL_GUARD_ADDR to a free address", "addr", guardAddr, "error", err)
			return 1
		}
		guardLn = limitConnections(guardLn, guardConns)
		boundGuard = guardLn.Addr().String()
	}
	var metricsLn net.Listener
	boundMetrics := "off"
	if metricsAddr != "" {
		metricsLn, err = net.Listen("tcp", metricsAddr)
		if err != nil {
			slog.Error("cannot listen for metrics; set PLIMSOLL_METRICS_ADDR to a free address, or off", "addr", metricsAddr, "error", err)
			return 1
		}
		metricsLn = limitConnections(metricsLn, metricsMaxConnections)
		boundMetrics = metricsLn.Addr().String()
		if !loopbackAddr(boundMetrics) {
			slog.Warn("the metrics listener is reachable from other hosts and has no authentication; its labels name grant profiles and route templates, so admit only the scraper",
				"metrics_addr", boundMetrics)
		}
	}

	// The hardened transport rules judge the addresses the listeners bound, never the
	// configured names, so a name that resolves off this host is not taken for loopback.
	facts.Addr = ln.Addr().String()
	if guardLn != nil {
		facts.GuardAddr = boundGuard
	}
	if metricsLn != nil {
		facts.MetricsAddr = boundMetrics
	}
	// The isolation rule waits for the smoke test's evidence; every other rule is
	// checked now, before anything spends.
	facts.IsolationPending = true
	if hardened {
		if err := enforceHardenedPolicy(os.Getenv, facts); err != nil {
			slog.Error("hardened-mode policy violation; refusing to serve before the smoke test", "error", err)
			return 1
		}
	}

	// Verify dependencies (Preflight) and prove the exact configured execution
	// stack enforces its promised bounds (SmokeTest, throwaway sandboxes) before
	// serving. The Docker provider reports the kernel tier only after Preflight has
	// verified that the pinned local daemon actually registers runsc under a runsc
	// executable path. Startup-only: smoke starts real sandboxes, so it must never
	// sit on the unauthenticated /readyz poll path.
	//
	// Those are the first sandboxes, so from here every way out ends in the one drain below:
	// a start refused, a stop signal while starting, and the normal stop. The first stop
	// signal ends the startup step it finds, or the serving; a second one, at any point
	// after it, ends the process at once, a hung drain included.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	defer drain(sb)
	// refused logs which step ended startup and why, and returns the exit code: 0 when a
	// stop signal has arrived, since it, not the step, may be what ended it.
	refused := func(why string, err error) int {
		slog.Error(why, "provider", sb.Name(), "error", err)
		if ctx.Err() != nil {
			slog.Info("shutdown signal received during startup")
			return 0
		}
		return 1
	}

	readyCtx, cancelReady := context.WithTimeout(ctx, 2*time.Minute)
	err = provider.EnsureReady(readyCtx)
	cancelReady()
	if err != nil {
		return refused("sandbox provider is not ready; refusing to serve", err)
	}
	slog.Info("sandbox provider ready", "provider", sb.Name())
	// The tier startup proved: the background loop below re-checks whenever the
	// current evidence falls below it.
	proven := sb.IsolationClass()

	// SANDBOX_MIN_ISOLATION against what the checks proved: the only check for a provider
	// whose checks establish its tier, and for every other one a second look at a tier
	// already held to the floor before anything started.
	if belowFloor(sb, want, requireMinimum) {
		return 1
	}

	// The single most security-relevant fact is the boundary strength; make a weak
	// default loud. docker under runc is namespaces only, NOT a hostile-code boundary.
	if sb.Name() == "docker" && sb.IsolationClass() == sandbox.IsolationContainer {
		slog.Warn("docker provider is running under runc (shared host kernel) — this is NOT a hostile-code boundary; set SANDBOX_DOCKER_RUNTIME=runsc (gVisor) for a real boundary")
	}

	svc := rpc.NewSandboxService(sb)
	svc.Resources = res
	// A cloud provider configured for runs longer than the daemon's own edge ceiling
	// raises it to meet them; buildProvider refused the setting for any other provider,
	// so unset it reads as the 120 s default, under the edge, which changes nothing.
	if svc.RunCeiling, err = sandbox.CloudRunCeiling(os.Getenv); err != nil {
		slog.Error("invalid sandbox configuration", "error", err)
		return 1
	}
	// Hardened mode's isolation rule, held on every run as well as at startup: a
	// provider can find a weaker boundary on a later dispatch than the one startup
	// proved (agentsandbox reads its runtime class again on each), so the daemon's
	// floor joins every request's minimum and the provider refuses such a sandbox
	// before code runs. None outside hardened mode.
	svc.Floor = isolationFloor(hardened, want)
	runRate, callRate := lc.rates()
	svc.Limiter = rpc.NewCodeLimiter(maxConcurrent, perKey, runRate, callRate)
	// A provider billed by the second draws each run on the caller's daily allowance
	// (paid_seconds_per_day in PLIMSOLL_CLIENTS_FILE) and on the daemon's.
	svc.Spend = rpc.NewSpendCap(paidPerDay)
	switch {
	case metered && paidPerDay == 0:
		slog.Warn("paid provider with no daemon-wide allowance (SANDBOX_PAID_SECONDS_PER_DAY): only the callers' own paid_seconds_per_day bound what runs cost")
	case metered:
		slog.Info("paid provider: runs draw on daily allowances in seconds, per daemon, UTC days, kept in memory (a restart forgets the day's spend)",
			"daemon_seconds_per_day", paidPerDay)
	}

	if sc.MaxSessions > 0 {
		sp := sb.(sandbox.SessionProvider) // checked before the smoke test
		// The pool starts first, so the session the smoke test opens is a claimed
		// member: the warm path is the one startup proves.
		if poolSize > 0 {
			poolCtx, cancelPool := context.WithTimeout(ctx, 3*time.Minute)
			err := sb.(sandbox.SessionPool).StartSessionPool(poolCtx, poolSize, sc.Lifetime)
			cancelPool()
			if err != nil {
				return refused("the session pool could not start; refusing to serve", err)
			}
		}
		// What only a session does (the sweep between calls, a suspend and its resume,
		// an interpreter kept across calls, a close) is proven here, by one real
		// session, as EnsureReady proved the provider's runs. Startup-only, like it.
		smokeCtx, cancelSmoke := context.WithTimeout(ctx, 2*time.Minute)
		err := sandbox.SessionSmokeTest(smokeCtx, sp, sandbox.SessionOptions{Lifetime: min(sc.Lifetime, 5*time.Minute), DiskBytes: sc.DiskBytes})
		cancelSmoke()
		if err != nil {
			return refused("sessions are not ready; refusing to serve", err)
		}
		slog.Info("sessions enabled", "max_sessions", sc.MaxSessions, "max_sessions_per_caller", sc.MaxPerCaller, "max_sessions_per_owner", sc.MaxPerOwner, "pool", poolSize,
			"lifetime", sc.Lifetime.String(), "idle", sc.IdleTimeout.String(), "disk_mb", sc.DiskBytes>>20)
		if sb.Name() == "docker" && sc.MaxSessions >= maxConcurrent {
			slog.Warn("SANDBOX_MAX_SESSIONS is at least SANDBOX_MAX_CONCURRENT: a paused docker session keeps its slot, so open sessions can leave no slot for single runs",
				"max_sessions", sc.MaxSessions, "max_concurrent", maxConcurrent)
		}
	}
	svc.Sessions = sc
	svc.Grants = gr
	if set := withheldSet; set != nil { // loaded before the smoke test
		svc.Withheld = set
		slog.Info("withheld set loaded: every call's payload is scanned for it", "set", set.Digest(), "entries", set.Len(),
			"exempt_callers", set.ExemptCount())
		if w := set.DigestWarning(); w != "" {
			slog.Warn(w)
		}
		// The images too: what is baked into one reaches every sandbox without passing
		// through a call (scanImages).
		if d, ok := sb.(imageArchives); ok {
			scanCtx, cancelScan := context.WithTimeout(ctx, 10*time.Minute)
			err := scanImages(scanCtx, d, set)
			cancelScan()
			if err != nil {
				return refused("the withheld image scan failed; refusing to serve", err)
			}
		}
	}

	if hardened {
		facts.Isolation, facts.IsolationPending = sb.IsolationClass(), false
		if g, ok := sb.(sandbox.GuestGuarded); ok {
			facts.GuestGuard, facts.GuestGuardProven = g.GuestGuard()
		}
		if err := enforceHardenedPolicy(os.Getenv, facts); err != nil {
			return refused("hardened-mode policy violation; refusing to serve", err)
		}
		slog.Info("hardened mode: production policy verified and enforced", "isolation_floor", svc.Floor.String(), "guest_guard", facts.GuestGuard)
	}

	srv := newRPCServer(addr, rpcMux(svc, verifier, maxConcurrent, sb), tlsConf, svc.EdgeCeiling())
	var guardSrv *http.Server
	if guardLn != nil {
		guardSrv = newGuardServer(guardAddr, guardHandler(guard, guardPath, maxConcurrent), tlsConf)
	}
	var metricsSrv *http.Server
	if metricsLn != nil {
		metricsSrv = newMetricsServer(metricsAddr, metricsHandler(svc, boundMetrics), tlsConf)
	}

	// Once a minute, in the background:
	//   - Reap execution resources that leaked past the per-run lifecycle (e.g. E2B
	//     microVMs whose create response was malformed or whose teardown retries all
	//     failed). The provider holds what its own runs in flight use by name, never by
	//     the clock, so the loop is safe alongside them; another daemon's resources are
	//     reaped by the lifetime each declares.
	//   - Re-check isolation evidence that has lapsed below what startup proved. A
	//     provider whose tier fell (openshell to unknown after a failed gateway check,
	//     docker from kernel to container after a failed refresh) has every request
	//     whose floor is above the current tier refused before the provider is asked,
	//     so without this only a /readyz poll or a run with no floor would ever check
	//     again.
	rec, reconciles := sb.(sandbox.OrphanReconciler)
	pf, preflights := sb.(sandbox.Preflighter)
	// The loop ends with the process, which exits as soon as the drain returns: the drain
	// may be waiting on a removal that failed and that only this loop retries.
	if reconciles || preflights {
		go func() {
			for range time.Tick(maintenanceEvery) {
				if c := sb.IsolationClass(); preflights && (c == sandbox.IsolationUnknown || c < proven) {
					pctx, cancel := context.WithTimeout(context.Background(), readyBudget)
					if err := pf.Preflight(pctx); err != nil {
						slog.Warn("isolation evidence is below what startup proved; requests whose minimum isolation is above it are refused",
							"provider", sb.Name(), "isolation", sb.IsolationClass().String(), "proven", proven.String(), "error", err)
					}
					cancel()
				}
				if !reconciles {
					continue
				}
				rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				n, err := rec.ReconcileOrphans(rctx)
				cancel()
				switch {
				case err != nil:
					slog.Warn("orphan reconciliation failed", "provider", sb.Name(), "error", err)
				case n > 0:
					slog.Warn("orphan reconciliation reaped leaked sandboxes", "provider", sb.Name(), "count", n)
				}
			}
		}()
	}

	{
		// Echo the EFFECTIVE (post-clamp) limiter and resource envelope so a
		// fat-fingered env var is visible in the logs rather than silently
		// defaulting. The resource envelope only applies to providers that enforce it
		// (docker/wasm); E2B sizes CPU/RAM/disk at the template level, so advertise
		// that instead of caps that are not in force.
		args := []any{
			"addr", ln.Addr().String(),
			"provider", sb.Name(),
			"isolation", sb.IsolationClass().String(),
			"auth", verifier != nil,
			"max_concurrent", maxConcurrent,
			"per_key_concurrent", perKey,
			"rate_per_min", runRate.PerMin,
			"rate_burst", runRate.EffectiveBurst(),
			"session_calls_per_min", callRate.PerMin,
			"session_call_burst", callRate.EffectiveBurst(),
		}
		if log := providers[sb.Name()].resourceLog; log != nil {
			args = append(args, log(sb, res)...)
		} else {
			args = append(args, "mem_mb", res.MemoryMB, "cpus", res.CPUs, "pids", res.PidsLimit, "disk_mb", res.DiskMB)
		}
		args = append(args, "tls", tlsConf != nil, "metrics_addr", boundMetrics, "guard_addr", boundGuard, "max_connections", rpcConns)
		slog.Info("plimsolld listening", args...)
	}
	listeners := []served{{"rpc", srv, ln}}
	if guardSrv != nil {
		listeners = append(listeners, served{"egress guard", guardSrv, guardLn})
	}
	if metricsSrv != nil {
		listeners = append(listeners, served{"metrics", metricsSrv, metricsLn})
	}
	// A listener that fails ends the daemon through the same drain as a signal, so the
	// runs in flight finish and their sandboxes are deleted; exiting on the spot would
	// leave billed microVMs running until their own expiry.
	serveErr := serveUntil(ctx, listeners)
	if serveErr != nil {
		slog.Error("a listener failed; draining in-flight runs before exiting", "error", serveErr)
	} else {
		slog.Info("shutdown signal received; draining in-flight runs")
	}
	// Drain rather than kill: in-flight runs finish on their own goroutines, so
	// their deferred cleanup (containers, e2b microVMs, temp dirs) actually runs
	// instead of leaking on an abrupt exit.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownBound(svc.EdgeCeiling()))
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown timed out; forcing close", "error", err)
		_ = srv.Close()
	}
	// No more credentials are judged: log the refused ones still only counted.
	svc.CloseRefusedCredentials()
	// The guard and the metrics listeners are left to end with the process: a run still in
	// flight makes its host calls through the guard, a scraper can watch the in-flight gauge
	// fall, and the drain deferred above is still to come.
	if serveErr != nil {
		return 1
	}
	return 0
}

// Variables so a test can shorten them.
var (
	// maintenanceEvery is the pause between the background loop's passes.
	maintenanceEvery = time.Minute
	// shutdownBound is how long a stop waits for the requests in flight.
	shutdownBound = rpcWriteBound
	// drainBound is how long the drain may take, on its own clock, so requests that used up
	// shutdownBound leave it all of its own. The providers start their removals side by
	// side and give one at most a minute (docker and e2b 33 s; wslc then ends it by force,
	// which can take longer). A removal that failed all its tries is tried again by the
	// background loop's next pass, when plimsolld was serving; after a refused start nothing
	// tries it again. The drain does not wait for that pass for every sandbox: on docker,
	// only for an open session's container, so any other is left to a later plimsolld.
	drainBound = 3 * time.Minute
)

// drain ends run, however it ends: it waits for the provider to remove the sandboxes it
// still has (the startup checks', the session pool's, the open sessions', a finished run's
// deleted off the result path), within drainBound.
func drain(sb sandbox.Sandbox) {
	if d, ok := sb.(sandbox.Drainer); ok {
		slog.Info("cleaning up: waiting for the provider to remove its sandboxes", "provider", sb.Name(), "at_most", drainBound.String())
		ctx, cancel := context.WithTimeout(context.Background(), drainBound)
		defer cancel()
		if err := d.Drain(ctx); err != nil {
			slog.Error("provider cleanup did not finish before shutdown; a later reconciliation reaps what is left", "provider", sb.Name(), "error", err)
		}
	}
	slog.Info("plimsolld stopped")
}

// served is one listener and the server that serves it.
type served struct {
	name string
	srv  *http.Server
	ln   net.Listener
}

// serveUntil serves every listener until ctx ends or one of them fails, and returns
// that failure, or nil when ctx ended first. Either way the caller drains.
func serveUntil(ctx context.Context, listeners []served) error {
	failed := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() {
			if err := serve(l.srv, l.ln); err != nil {
				failed <- fmt.Errorf("%s listener: %w", l.name, err)
			}
		}()
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

// serve runs srv on ln until the server is shut down, over TLS when it has a
// config. The keypair is already loaded into TLSConfig, so the paths are empty.
func serve(srv *http.Server, ln net.Listener) error {
	var err error
	if srv.TLSConfig != nil {
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// metricsHandler serves /metrics and nothing else. It is mounted on its own
// listener (PLIMSOLL_METRICS_ADDR), never on the RPC one: the endpoint has no
// authentication, and its labels name grant profiles and route templates, which a
// caller who can reach the RPC port has no business reading. On a loopback address
// (bound, as the listener bound it) it answers only a request addressed to one, so a web
// page in a browser on this host cannot read it (rpc.LoopbackHost). Over TLS the browser
// has already refused such a page, whose name the certificate does not carry. There, and on
// any other address, the scraper names the host as it likes.
func metricsHandler(svc *rpc.SandboxService, bound string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && loopbackAddr(bound) && !rpc.LoopbackHost(r.Host) {
			http.Error(w, "this listener answers only requests addressed to localhost or a loopback address: send Host: localhost, or set PLIMSOLL_METRICS_ADDR", http.StatusForbidden)
			return
		}
		writeMetrics(w, svc)
	})
	return mux
}

// newMetricsServer is newHTTPServer with a scrape's time limits. A scrape renders
// counters already in memory and needs none of the RPC listener's six-minute
// write window; 10 s is Prometheus's default scrape timeout, after which the
// scraper has given up anyway.
func newMetricsServer(addr string, handler http.Handler, tlsConf *tls.Config) *http.Server {
	srv := newHTTPServer(addr, handler, tlsConf, http2WriteByteTimeout)
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	return srv
}

// belowFloor says, and logs, that the provider's tier is below SANDBOX_MIN_ISOLATION.
func belowFloor(sb sandbox.Sandbox, want sandbox.IsolationClass, required bool) bool {
	err := operatorMinimumError(sb, want, required)
	if err != nil {
		slog.Error("provider does not meet the required isolation tier",
			"provider", sb.Name(), "provider_isolation", sb.IsolationClass().String(), "required", want.String(), "error", err)
	}
	return err != nil
}

// readyzHandler re-runs the provider's bounded Preflight through the daemon's readiness
// cache (readiness.go: one check in flight, its answer reused for readyWindow), and with a
// daemon floor (hardened mode) also says not ready while the provider's tier is below it,
// since every run would then be refused. Anyone can poll it, so it answers with a fixed body: a
// Preflight error can name DOCKER_HOST, image references or a gateway's own error text.
// The detail goes to the log, at most once per readyzLogEvery, so a poller cannot flood
// the log either.
func readyzHandler(sb sandbox.Sandbox, floor sandbox.IsolationClass) http.HandlerFunc {
	var mu sync.Mutex
	var logged time.Time
	notReady := func(w http.ResponseWriter, err error) {
		mu.Lock()
		if time.Since(logged) >= readyzLogEvery {
			logged = time.Now()
			slog.Warn("readiness check failed", "provider", sb.Name(), "error", err)
		}
		mu.Unlock()
		http.Error(w, "not ready", http.StatusServiceUnavailable)
	}
	var cache *readyCache
	if pf, ok := sb.(sandbox.Preflighter); ok {
		cache = newReadyCache(pf)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if cache != nil {
			if err := cache.check(r.Context()); err != nil {
				notReady(w, err)
				return
			}
		}
		if err := sandbox.CheckMinimumIsolation(sb.IsolationClass(), floor); err != nil {
			notReady(w, fmt.Errorf("below the daemon's isolation floor: %w", err))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	}
}

const readyzLogEvery = 30 * time.Second

// rpcWriteBound is how long the RPC listener gives one answer, and the drain at
// shutdown gives the runs in flight: the edge ceiling on a run, the start allowance a
// provider that creates its sandbox for the run gives before the run's timeout begins
// (sandbox.StartAllowance), and a minute for the sandbox's teardown and the answer's
// write. At the 5 minute edge it is 6m30s; a provider configured for longer runs raises
// it with them.
func rpcWriteBound(edge time.Duration) time.Duration {
	return edge + sandbox.StartAllowance + time.Minute
}

// http2WriteByteTimeout closes an HTTP/2 connection to the egress guard that the guest has
// stopped reading. A write deadline cannot: on HTTP/2 it resets one stream, and that reset has
// to be written to the same connection. It is the 60 s the guard gives a guest to take the next
// piece of an answer (sandbox's hostStreamIdleTimeout). The clock starts when bytes are handed to
// the connection and starts again when the kernel took some of them, so on a cleartext
// connection a guest is cut only when nothing moved for this long, which a write that stalls
// partway reaches within twice this. Over TLS a write that timed out cannot be taken up again,
// so there the clock covers one whole frame, at most 16 KiB unless the client asked for larger
// ones, and closing adds the 5 s crypto/tls gives its own farewell. What a connection needs to
// move again after a pause counts too, so a pause somewhat shorter than this can end it.
//
// The RPC listener gets rpcWriteBound instead: a caller that pauses while the answer of its
// finished run arrives would lose that answer, and holds no slot meanwhile. Over HTTP/2 a
// caller that stands still for longer than the server's IdleTimeout can still lose it.
const http2WriteByteTimeout = time.Minute

// newRPCServer is the callers' listener: an answer has rpcWriteBound to be written, on a
// stream and on its connection.
func newRPCServer(addr string, handler http.Handler, tlsConf *tls.Config, edge time.Duration) *http.Server {
	srv := newHTTPServer(addr, handler, tlsConf, rpcWriteBound(edge))
	srv.WriteTimeout = rpcWriteBound(edge)
	return srv
}

// newGuardServer is the egress guard's listener, where a guest that stops reading is cut
// after http2WriteByteTimeout.
func newGuardServer(addr string, handler http.Handler, tlsConf *tls.Config) *http.Server {
	return newHTTPServer(addr, handler, tlsConf, http2WriteByteTimeout)
}

// newHTTPServer configures the daemon's HTTP server. With a TLS config it serves
// HTTPS with HTTP/1.1 + HTTP/2 negotiated via ALPN; without one it enables Go's
// native cleartext HTTP/2 alongside HTTP/1.1. Do not replace the cleartext path
// with x/net/http2/h2c.NewHandler: that upgrade wrapper reads the first h2c
// request body entirely into memory before the handler runs, bypassing
// AuthenticateHTTP and Connect's request-size limit. Native protocol selection
// handles HTTP/2 prior knowledge without a pre-handler body read.
// Every handler is wrapped by unreadbody: an HTTP/1.x answer that does not read its
// request body (a refusal, a 404, a health check sent a body) closes the connection
// instead of first waiting for that body, which a slow client could hold back until
// the read timeout.
// writeByteTimeout is how long an HTTP/2 connection may take none of the bytes written to it.
func newHTTPServer(addr string, handler http.Handler, tlsConf *tls.Config, writeByteTimeout time.Duration) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	if tlsConf != nil {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
	}
	return &http.Server{
		Addr:    addr,
		Handler: unreadbody.Handler(handler),
		// Without this, Go answers "OPTIONS *" itself, before the handler: it reads
		// the request's body first (up to 4 KiB, waiting for it) and replies 200, so
		// the guard's path check, the auth middleware and unreadbody never see it.
		DisableGeneralOptionsHandler: true,
		Protocols:                    protocols,
		HTTP2:                        &http.HTTP2Config{WriteByteTimeout: writeByteTimeout},
		TLSConfig:                    tlsConf,
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  30 * time.Second, // includes bounded request body; stops slow uploads
		WriteTimeout:                 6 * time.Minute,  // above the RPC hard ceiling + response write
		IdleTimeout:                  2 * time.Minute,
		MaxHeaderBytes:               32 << 10,
	}
}

// rpcMux is what the RPC listener serves: the SandboxService behind its pre-body
// checks, and the operational endpoints, every answer bound to its request
// (rpc.BindAnswers): the pre-body checks' refusals and a 404 included.
func rpcMux(svc *rpc.SandboxService, verifier rpc.TokenVerifier, maxConcurrent int, sb sandbox.Sandbox) http.Handler {
	mux := http.NewServeMux()
	path, handler := rpc.NewHandler(svc,
		// ReleaseDecodeSlot first: it gives back the decode slot guardRPC took, once
		// Connect has decoded the request and before anything runs.
		connect.WithInterceptors(rpc.ReleaseDecodeSlot(), rpc.AuthInterceptor(verifier)),
		// Bound the message BEFORE it is decompressed/unmarshalled. Without this,
		// Connect's default ReadMaxBytes is 0 (unlimited), so the per-field size and
		// count checks in the service run only after a hostile multi-GB, millions-of-
		// items or compression-bombed message is already in memory. Every caller is
		// untrusted; this is the real DoS backstop. Headroom over the 4 MiB project
		// limit for proto framing and step/artifact metadata.
		rpc.LimitMessages(maxRequestBytes),
	)
	// Reject bad credentials before Connect reads/decompresses the body, then cap
	// authenticated requests during decode before the run limiter is reachable.
	// LimitBody independently caps raw HTTP bytes; Connect's limit is per
	// decompressed message, so neither one substitutes for the other.
	mux.Handle(path, guardRPC(verifier, svc, maxConcurrent, handler))
	// The egress guard is not here: it has a listener of its own (guardHandler).
	// Operational endpoints, registered OUTSIDE the auth interceptor so probes need
	// no token. Liveness is unconditional; readiness re-runs the provider's bounded
	// Preflight, at most one at a time and at most once per readyWindow (readiness.go).
	// Docker checks its pinned daemon/runtime; E2B's current Preflight
	// validates configuration only and does not prove API reachability. /metrics is
	// not here: it has a listener of its own (metricsHandler).
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", readyzHandler(sb, svc.Floor))
	return rpc.BindAnswers(mux)
}

// egressGuardOf returns the provider's egress guard and the path it serves, or nil
// and "" when the provider serves none (one without a guard, E2B without a guard
// URL, or Docker Cloud, which refuses grants).
func egressGuardOf(sb sandbox.Sandbox) (sandbox.EgressGuardCapable, string) {
	guard, ok := sb.(sandbox.EgressGuardCapable)
	if !ok {
		return nil, ""
	}
	path := guard.EgressGuardPath()
	if path == "" {
		return nil, ""
	}
	return guard, path
}

// guardHandler is everything the guard listener serves: the guard's one path, which
// answers 404 to any other path or method. A guest's one permitted destination is
// the guard, so the guard has a listener of its own: on the RPC listener a guest
// could also reach the RPC procedures, /healthz and /readyz. The guard URL is public
// by construction, so the handler authenticates on the per-run guard credential and
// bounds concurrent decode work before reading a body; its admission lives inside
// it, and the bound tracks live granted runs, since a guest awaits each host.* call
// rather than pipelining.
func guardHandler(guard sandbox.EgressGuardCapable, path string, maxConcurrent int) http.Handler {
	return sandbox.EgressGuardHTTPHandler(guard, path, maxConcurrent*2, 2)
}

// guardRPC wraps the Connect handler in the checks that run before Connect reads the
// body: credentials first, then the declared body size against the cap on raw request
// bytes, then a decode slot for the authenticated caller.
func guardRPC(verifier rpc.TokenVerifier, refusals rpc.RefusalNoter, maxConcurrent int, handler http.Handler) http.Handler {
	return rpc.AuthenticateHTTP(verifier, rpc.LimitBody(maxRequestBytes, rpc.LimitHTTPConcurrency(maxConcurrent*2, handler)), refusals)
}

// writeMetrics renders a minimal Prometheus text exposition. It covers the biggest
// production blind spots: run throughput/errors, live saturation, and — the piece
// invisible in the logs — how often load was shed and why. No client_golang
// dependency; the surface is small and stable.
func writeMetrics(w http.ResponseWriter, svc *rpc.SandboxService) {
	total, failed := svc.RunCounts()
	var st rpc.Stats
	if svc.Limiter != nil {
		st = svc.Limiter.Stats()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP plimsoll_runs_total Runs dispatched to the provider.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_runs_total counter\n")
	fmt.Fprintf(w, "plimsoll_runs_total %d\n", total)
	fmt.Fprintf(w, "# HELP plimsoll_runs_failed_total Runs that failed with an infrastructure error.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_runs_failed_total counter\n")
	fmt.Fprintf(w, "plimsoll_runs_failed_total %d\n", failed)
	fmt.Fprintf(w, "# HELP plimsoll_inflight Runs currently holding a concurrency slot.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_inflight gauge\n")
	fmt.Fprintf(w, "plimsoll_inflight %d\n", st.InFlight)
	fmt.Fprintf(w, "# HELP plimsoll_shed_total Runs rejected by the limiter, by reason.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_shed_total counter\n")
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"at_capacity\"} %d\n", st.AtCapacity)
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"per_key\"} %d\n", st.PerKeyFull)
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"rate\"} %d\n", st.RateLimited)
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"session_call_rate\"} %d\n", st.SessionCallsLimited)
	paidCaller, paidDaemon := svc.Spend.Refused()
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"paid_caller\"} %d\n", paidCaller)
	fmt.Fprintf(w, "plimsoll_shed_total{reason=\"paid_daemon\"} %d\n", paidDaemon)
	writeFileCallMetrics(w, svc)
	repeatKinds, repeatCounts := svc.RepeatHintCounts()
	writeRepeatHintMetrics(w, repeatKinds, repeatCounts)
	writeHostCallMetrics(w, svc.HostCallStats())
	writeAdviceMetrics(w, svc.AdviceStats())
}

// writeFileCallMetrics renders the file calls of sessions, one series per operation, outcome
// and error. Every label is a word of a closed set (rpc.FileCallSeries), never a path.
func writeFileCallMetrics(w io.Writer, svc *rpc.SandboxService) {
	series, counts := svc.FileCallCounts()
	if len(series) == 0 {
		return
	}
	fmt.Fprintf(w, "# HELP plimsoll_file_calls_total File calls of sessions, by operation, outcome (completed, timed_out, protocol_error, runner_failed, refused before dispatch, unanswered) and error.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_file_calls_total counter\n")
	for i, s := range series {
		fmt.Fprintf(w, "plimsoll_file_calls_total{op=\"%s\",outcome=\"%s\",error=\"%s\"} %d\n",
			escapeLabelValue(s.Op), escapeLabelValue(s.Outcome), escapeLabelValue(s.Error), counts[i])
	}
}

// writeRepeatHintMetrics renders the answers that carried the repeat hint, one series per call kind (a word
// of a closed set). Counts only: never a digest, a session or a caller.
func writeRepeatHintMetrics(w io.Writer, kinds []string, counts []int64) {
	if len(kinds) == 0 {
		return
	}
	fmt.Fprintf(w, "# HELP plimsoll_session_repeat_hints_total Answers of sessions that carried the repeat hint, by the call's kind.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_session_repeat_hints_total counter\n")
	for i, k := range kinds {
		fmt.Fprintf(w, "plimsoll_session_repeat_hints_total{kind=\"%s\"} %d\n", escapeLabelValue(k), counts[i])
	}
}

// writeAdviceMetrics renders the Prospector Phase 4 advice counters, one series per
// (profile, pattern, severity, remedy, agent_fixable). Every label is operator-
// bounded metadata (a grant profile plus the fixed detector vocabulary and the
// router's agent-fixable split), so nothing here can leak a request value or inflate
// cardinality. The added-latency counter is the modelled latency beyond one call
// that the dashboard's bottleneck-attribution panel weighs against raw upstream
// latency; it is a model of the pattern's shape, not measured wall time lost.
func writeAdviceMetrics(w io.Writer, series []rpc.AdviceSeriesSnapshot) {
	if len(series) == 0 {
		return
	}
	fmt.Fprintf(w, "# HELP plimsoll_advice_findings_total Efficiency findings, by grant profile, pattern, severity, remedy, and whether the agent can fix it now.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_advice_findings_total counter\n")
	for _, s := range series {
		fmt.Fprintf(w, "plimsoll_advice_findings_total{%s} %d\n", adviceLabels(s), s.Count)
	}
	fmt.Fprintf(w, "# HELP plimsoll_advice_extra_calls_total Calls beyond the ideal shape attributed to flagged patterns.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_advice_extra_calls_total counter\n")
	for _, s := range series {
		fmt.Fprintf(w, "plimsoll_advice_extra_calls_total{%s} %d\n", adviceLabels(s), s.ExtraCalls)
	}
	fmt.Fprintf(w, "# HELP plimsoll_advice_added_latency_seconds_total Modelled upstream latency beyond one call, summed over the calls a pattern flagged (a model of the pattern's shape, not measured wall time lost).\n")
	fmt.Fprintf(w, "# TYPE plimsoll_advice_added_latency_seconds_total counter\n")
	for _, s := range series {
		fmt.Fprintf(w, "plimsoll_advice_added_latency_seconds_total{%s} %g\n", adviceLabels(s), s.AddedLatencySec)
	}
	fmt.Fprintf(w, "# HELP plimsoll_advice_bytes_moved_total Request+response bytes across the calls flagged by a pattern.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_advice_bytes_moved_total counter\n")
	for _, s := range series {
		fmt.Fprintf(w, "plimsoll_advice_bytes_moved_total{%s} %d\n", adviceLabels(s), s.BytesMoved)
	}
}

// adviceLabels builds the label set for an advice series. Values are escaped per the
// Prometheus text format; agent_fixable is rendered as the string "true"/"false".
func adviceLabels(s rpc.AdviceSeriesSnapshot) string {
	return fmt.Sprintf(`profile="%s",pattern="%s",severity="%s",remedy="%s",agent_fixable="%t"`,
		escapeLabelValue(s.Profile), escapeLabelValue(s.Pattern),
		escapeLabelValue(s.Severity), escapeLabelValue(s.Remedy), s.AgentFixable)
}

// writeHostCallMetrics renders the Prospector host-API call counter and upstream-
// latency histogram, one series per (profile, method, route template). Labels are
// operator-bounded and metadata only: route is always a grant template, never a raw
// path, so nothing here can leak a request value or inflate cardinality.
func writeHostCallMetrics(w io.Writer, series []rpc.HostCallSeriesSnapshot) {
	if len(series) == 0 {
		return
	}
	fmt.Fprintf(w, "# HELP plimsoll_host_calls_total Brokered host-API calls, by grant profile, method, and route template.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_host_calls_total counter\n")
	for _, s := range series {
		fmt.Fprintf(w, "plimsoll_host_calls_total{%s} %d\n", hostCallLabels(s, ""), s.Count)
	}
	fmt.Fprintf(w, "# HELP plimsoll_host_call_latency_seconds Upstream latency of brokered host-API calls.\n")
	fmt.Fprintf(w, "# TYPE plimsoll_host_call_latency_seconds histogram\n")
	bounds := rpc.HostCallLatencyBounds()
	for _, s := range series {
		for i, ub := range bounds {
			fmt.Fprintf(w, "plimsoll_host_call_latency_seconds_bucket{%s} %d\n",
				hostCallLabels(s, fmt.Sprintf("le=\"%g\"", ub)), s.CumulativeBuckets[i])
		}
		fmt.Fprintf(w, "plimsoll_host_call_latency_seconds_bucket{%s} %d\n",
			hostCallLabels(s, "le=\"+Inf\""), s.Count)
		fmt.Fprintf(w, "plimsoll_host_call_latency_seconds_sum{%s} %g\n", hostCallLabels(s, ""), s.SumSec)
		fmt.Fprintf(w, "plimsoll_host_call_latency_seconds_count{%s} %d\n", hostCallLabels(s, ""), s.Count)
	}
}

// hostCallLabels builds the label set for a host-call series, appending an optional
// extra label (le="..."). Values are escaped per the Prometheus text format.
func hostCallLabels(s rpc.HostCallSeriesSnapshot, extra string) string {
	labels := fmt.Sprintf(`profile="%s",method="%s",route="%s"`,
		escapeLabelValue(s.Profile), escapeLabelValue(s.Method), escapeLabelValue(s.Route))
	if extra != "" {
		labels += "," + extra
	}
	return labels
}

// escapeLabelValue escapes a Prometheus label value: backslash, double quote, and
// newline. The result is placed inside %q, which adds the surrounding quotes;
// pre-escaping keeps a template's own characters from breaking the exposition.
func escapeLabelValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

// maxRequestBytes caps an incoming RPC message at the transport layer. It sits
// above the 4 MiB project payload with headroom for proto
// framing and step/artifact metadata.
const maxRequestBytes = 8 << 20 // 8 MiB

// staticVerifier accepts a single shared bearer token (PLIMSOLL_TOKEN) and
// grants it a fixed scope set. It is the zero-infra auth option; swap in a
// DB/JWT-backed TokenVerifier for multi-tenant deployments.
type staticVerifier struct {
	token  string
	scopes []string
}

func (v staticVerifier) VerifyToken(_ context.Context, token string) (rpc.Principal, bool, error) {
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(v.token)) != 1 {
		return rpc.Principal{}, false, nil
	}
	return rpc.Principal{UserID: "static", Scopes: v.scopes}, true, nil
}

func validateLimiterConfig(maxConcurrent, perKey, ratePerMin, burst int) error {
	if maxConcurrent < 1 || maxConcurrent > 1024 {
		return fmt.Errorf("max_concurrent=%d is outside [1,1024]", maxConcurrent)
	}
	if perKey < 0 || perKey > maxConcurrent {
		return fmt.Errorf("per_key_concurrent=%d must be between 0 and max_concurrent=%d", perKey, maxConcurrent)
	}
	if ratePerMin < 0 || burst < 0 {
		return fmt.Errorf("rate_per_min and rate_burst must be non-negative")
	}
	return nil
}

// unknownVariables lists the variables in environ with one of plimsolld's prefixes that
// no setting of this build declares (internal/settings, and a daemon-built provider's
// section only when the build has that provider): a misspelling, or a setting a newer
// plimsolld has. The AWS names lambdamicrovm reads keep AWS's spelling and are outside
// these prefixes.
func unknownVariables(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.ContainsFunc(settingPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		if provider, ok := settings.Lookup(name); !ok || (provider != "" && !hasProvider(provider)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// settingPrefixes are the prefixes unknownVariables reads as plimsolld's. E2B_ and
// DOCKER_SBX_ were added on 2026-11-18: a misspelled E2B_TEMPLATE was silent, and the
// daemon ran E2B's default template outside hardened mode.
var settingPrefixes = []string{"PLIMSOLL_", "SANDBOX_", "E2B_", "DOCKER_SBX_"}
