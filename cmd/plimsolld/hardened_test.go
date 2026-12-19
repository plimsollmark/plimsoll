package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/rpc"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// hardenedEnv is a compliant docker deployment; tests break one property at a
// time and assert that exact violation (and only that one) is reported.
func hardenedEnv() map[string]string {
	return map[string]string{
		"SANDBOX_REQUIRE_PINNED_IMAGES": "1",
		"SANDBOX_MEMORY_MB":             "256",
		"SANDBOX_CPUS":                  "1",
		"SANDBOX_PIDS":                  "128",
		"SANDBOX_DISK_MB":               "160",
		"SANDBOX_TOTAL_MEMORY_MB":       "2048",
	}
}

func hardenedDockerFacts() hardenedFacts {
	return hardenedFacts{
		Provider:        "docker",
		Isolation:       sandbox.IsolationKernel,
		MultiClientAuth: true,
		TLS:             true,
		Addr:            ":8746",
		MetricsAddr:     defaultMetricsAddr,
		MaxConcurrent:   8,
		RatePerMin:      30,
		Burst:           30,
		CallsPerMin:     600,
		CallBurst:       60,
		PerCaller:       4,
		// The smoke test proved the guest guard in force (sandbox.GuestGuarded).
		GuestGuard:       "guest-guard:sha256:" + strings.Repeat("ab", 32),
		GuestGuardProven: true,
	}
}

// TestHardenedTierMessageNamesNoRefusedProvider: the refusal of a provider by its tier tells
// the operator which providers meet hardened mode at vm and at verified kernel; it names no
// provider that hardenedRefusedAt then refuses at that tier, and every provider it names exists.
// openshell on a Kata class was named at vm while hardenedRefusedAt refuses it there.
func TestHardenedTierMessageNamesNoRefusedProvider(t *testing.T) {
	f := hardenedDockerFacts()
	f.Provider, f.Isolation = "wasm", sandbox.IsolationProcess
	err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f)
	if err == nil {
		t.Fatal("hardened mode accepted the process tier")
	}
	msg := err.Error()
	groups := map[sandbox.IsolationClass]string{}
	for tier, open := range map[sandbox.IsolationClass]string{sandbox.IsolationVM: "requires vm (", sandbox.IsolationKernel: "or verified kernel ("} {
		i := strings.Index(msg, open)
		if i < 0 {
			t.Fatalf("the message has no %q group: %s", open, msg)
		}
		rest := msg[i+len(open):]
		groups[tier] = rest[:strings.Index(rest, ")")]
	}
	word := func(text, name string) bool {
		for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == ',' || r == '=' }) {
			if w == name {
				return true
			}
		}
		return false
	}
	named := 0
	for name, desc := range providers {
		for tier, group := range groups {
			if !word(group, name) {
				continue
			}
			named++
			if desc.hardenedRefusedAt != nil && desc.hardenedRefusedAt(tier) != "" {
				t.Errorf("the message names %s at %s (%q), and hardenedRefusedAt refuses it there", name, tier, group)
			}
		}
	}
	if named == 0 {
		t.Fatalf("the message names no provider: %s", msg)
	}
}

// TestHardenedPolicyRequiresTheGuestGuardProven: on docker, whose commands start behind the
// guest guard, hardened mode refuses to serve once the smoke test has run unless the provider
// states the guard proven, and says why; the early pass (before the smoke test) does not ask, and
// a provider the guard does not cover yet (e2b) is not asked. The deletion check for the refusal.
func TestHardenedPolicyRequiresTheGuestGuardProven(t *testing.T) {
	f := hardenedDockerFacts()
	f.GuestGuard, f.GuestGuardProven = "", false
	err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f)
	if err == nil || !strings.Contains(err.Error(), "guest guard proven in force") || !strings.Contains(err.Error(), "refuses the code namespaces, mounts, clone3 and tracing") {
		t.Fatalf("docker without the guest guard proven: %v; want the guard's refusal with its reason", err)
	}
	f.IsolationPending = true
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f); err != nil {
		t.Fatalf("the pass before the smoke test asked for the guard: %v", err)
	}
	e2bEnv := map[string]string{"E2B_TEMPLATE": "plimsoll-toolchain", "SANDBOX_MEMORY_MB": "1024", "SANDBOX_CPUS": "2", "SANDBOX_DISK_MB": "2048"}
	e := hardenedDockerFacts()
	e.Provider, e.Isolation, e.GuestGuard, e.GuestGuardProven = "e2b", sandbox.IsolationVM, "", false
	if err := enforceHardenedPolicy(getenvFrom(e2bEnv), e); err != nil {
		t.Fatalf("e2b, which the guard does not cover, was asked for it: %v", err)
	}
	if !providers["docker"].guestGuard {
		t.Fatal("the docker provider does not require the guest guard in hardened mode")
	}
}

func getenvFrom(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func TestHardenedPolicyAcceptsCompliantDeployments(t *testing.T) {
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), hardenedDockerFacts()); err != nil {
		t.Fatalf("compliant docker deployment rejected: %v", err)
	}
	// E2B: vm isolation, explicit template, no pids/total-memory requirement
	// (runners live off-host and e2b rejects a pids cap).
	e2bEnv := map[string]string{
		"E2B_TEMPLATE":      "plimsoll-toolchain",
		"SANDBOX_MEMORY_MB": "1024",
		"SANDBOX_CPUS":      "2",
		"SANDBOX_DISK_MB":   "2048",
	}
	f := hardenedDockerFacts()
	f.Provider, f.Isolation = "e2b", sandbox.IsolationVM
	if err := enforceHardenedPolicy(getenvFrom(e2bEnv), f); err != nil {
		t.Fatalf("compliant e2b deployment rejected: %v", err)
	}
	// Cleartext is acceptable only on an exact-loopback listener.
	f2 := hardenedDockerFacts()
	f2.TLS, f2.Addr = false, "127.0.0.1:8746"
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f2); err != nil {
		t.Fatalf("loopback cleartext deployment rejected: %v", err)
	}
	// Metrics off needs no listener policy at all, and a metrics listener other
	// hosts can reach is acceptable when it serves TLS.
	f3 := f2
	f3.MetricsAddr = ""
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f3); err != nil {
		t.Fatalf("loopback deployment with metrics off rejected: %v", err)
	}
	f4 := hardenedDockerFacts()
	f4.MetricsAddr = ":9464"
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f4); err != nil {
		t.Fatalf("TLS deployment with metrics on every interface rejected: %v", err)
	}
}

func TestHardenedPolicyFailsClosedPerViolation(t *testing.T) {
	cases := []struct {
		name    string
		env     func(map[string]string)
		facts   func(*hardenedFacts)
		wantErr string
	}{
		{"runc container tier", nil, func(f *hardenedFacts) { f.Isolation = sandbox.IsolationContainer }, "requires vm"},
		{"process tier", nil, func(f *hardenedFacts) { f.Provider, f.Isolation = "wasm", sandbox.IsolationProcess }, "requires vm"},
		{"disabled provider", nil, func(f *hardenedFacts) { f.Provider, f.Isolation = "disabled", sandbox.IsolationNone }, "requires vm"},
		{"a metered provider with a caller without a daily allowance", nil, func(f *hardenedFacts) {
			f.Metered, f.Uncapped = true, []string{"mcp-b"}
		}, "daily allowance on every caller"},
		{"shared-token auth", nil, func(f *hardenedFacts) { f.MultiClientAuth = false }, "multi-client auth"},
		{"insecure override", func(e map[string]string) { e["PLIMSOLL_INSECURE"] = "1" }, nil, "PLIMSOLL_INSECURE"},
		{"cleartext off loopback", nil, func(f *hardenedFacts) { f.TLS = false }, "requires TLS"},
		{"cleartext on all interfaces", nil, func(f *hardenedFacts) { f.TLS, f.Addr = false, ":8746" }, "requires TLS"},
		{"cleartext metrics off loopback", nil, func(f *hardenedFacts) { f.TLS, f.Addr, f.MetricsAddr = false, "127.0.0.1:8746", ":9464" }, "metrics listener"},
		{"cleartext guard off loopback", nil, func(f *hardenedFacts) { f.TLS, f.Addr, f.GuardAddr = false, "127.0.0.1:8746", ":8443" }, "egress guard listener"},
		{"unpinned images", func(e map[string]string) { e["SANDBOX_REQUIRE_PINNED_IMAGES"] = "" }, nil, "SANDBOX_REQUIRE_PINNED_IMAGES"},
		{"malformed pin flag", func(e map[string]string) { e["SANDBOX_REQUIRE_PINNED_IMAGES"] = "yes" }, nil, "SANDBOX_REQUIRE_PINNED_IMAGES"},
		{"seccomp unconfined", func(e map[string]string) { e["SANDBOX_DOCKER_SECCOMP"] = "unconfined" }, nil, "unconfined"},
		{"sdk seccomp unconfined", func(e map[string]string) { e["SANDBOX_DOCKER_SECCOMP_SDK"] = "unconfined" }, nil, "SANDBOX_DOCKER_SECCOMP_SDK=unconfined"},
		{"missing memory budget", func(e map[string]string) { delete(e, "SANDBOX_MEMORY_MB") }, nil, "SANDBOX_MEMORY_MB"},
		{"zero memory budget", func(e map[string]string) { e["SANDBOX_MEMORY_MB"] = "0" }, nil, "SANDBOX_MEMORY_MB must be greater than zero"},
		{"zero cpus", func(e map[string]string) { e["SANDBOX_CPUS"] = "0" }, nil, "SANDBOX_CPUS must be greater than zero"},
		{"non-numeric cpus", func(e map[string]string) { e["SANDBOX_CPUS"] = "lots" }, nil, "SANDBOX_CPUS must be greater than zero"},
		{"missing pids budget", func(e map[string]string) { delete(e, "SANDBOX_PIDS") }, nil, "SANDBOX_PIDS"},
		{"missing aggregate budget", func(e map[string]string) { delete(e, "SANDBOX_TOTAL_MEMORY_MB") }, nil, "SANDBOX_TOTAL_MEMORY_MB"},
		{"rate limiting disabled", nil, func(f *hardenedFacts) { f.RatePerMin = 0 }, "SANDBOX_RATE_PER_MIN"},
		// A cap one caller can fill, or a burst past a minute's allowance, is no limit
		// (v0.15.0 review, L11).
		{"per-caller cap equal to the global one", nil, func(f *hardenedFacts) { f.PerCaller = f.MaxConcurrent }, "below SANDBOX_MAX_CONCURRENT"},
		{"burst past the rate", nil, func(f *hardenedFacts) { f.Burst = f.RatePerMin + 1 }, "SANDBOX_RATE_BURST"},
		// Session calls have a bucket of their own, so the rate of starts does not bound
		// them: hardened mode requires it on too, with a burst within a minute's allowance.
		{"session-call rate off", nil, func(f *hardenedFacts) { f.CallsPerMin = 0 }, "SANDBOX_SESSION_CALLS_PER_MIN must be positive"},
		{"session-call burst zero", nil, func(f *hardenedFacts) { f.CallBurst = 0 }, "SANDBOX_SESSION_CALL_BURST must be greater than zero"},
		{"session-call burst past the rate", nil, func(f *hardenedFacts) { f.CallBurst = f.CallsPerMin + 1 }, "SANDBOX_SESSION_CALL_BURST (601) to be at most SANDBOX_SESSION_CALLS_PER_MIN (600)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := hardenedEnv()
			if tc.env != nil {
				tc.env(env)
			}
			facts := hardenedDockerFacts()
			if tc.facts != nil {
				tc.facts(&facts)
			}
			err := enforceHardenedPolicy(getenvFrom(env), facts)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want a violation mentioning %q", err, tc.wantErr)
			}
		})
	}
}

func TestHardenedPolicyRequiresExplicitE2BTemplate(t *testing.T) {
	f := hardenedDockerFacts()
	f.Provider, f.Isolation = "e2b", sandbox.IsolationVM
	env := map[string]string{"SANDBOX_MEMORY_MB": "1024", "SANDBOX_CPUS": "2", "SANDBOX_DISK_MB": "2048"}
	err := enforceHardenedPolicy(getenvFrom(env), f)
	if err == nil || !strings.Contains(err.Error(), "E2B_TEMPLATE") {
		t.Fatalf("err = %v, want an explicit-template violation", err)
	}
}

// TestHardenedPolicyDockerCloud: a pinned image is required, and the envelope is
// memory and CPU only, because Build rejects SANDBOX_DISK_MB for dockercloud and a
// policy demanding it could never be satisfied.
func TestHardenedPolicyDockerCloud(t *testing.T) {
	f := hardenedDockerFacts()
	f.Provider, f.Isolation = "dockercloud", sandbox.IsolationVM
	env := map[string]string{"SANDBOX_MEMORY_MB": "1024", "SANDBOX_CPUS": "2", "SANDBOX_REQUIRE_PINNED_IMAGES": "1", "SANDBOX_DOCKERCLOUD_API": "connect"}
	if err := enforceHardenedPolicy(getenvFrom(env), f); err != nil {
		t.Fatalf("compliant dockercloud deployment rejected: %v", err)
	}
	// The REST API reports no booted digest, so a pin there is not evidence. Connect
	// is the default, but hardened mode wants it named, so no change of default can
	// move a hardened deployment.
	for _, api := range []string{"rest", ""} {
		env["SANDBOX_DOCKERCLOUD_API"] = api
		if err := enforceHardenedPolicy(getenvFrom(env), f); err == nil || !strings.Contains(err.Error(), "SANDBOX_DOCKERCLOUD_API=connect") {
			t.Fatalf("API %q: err = %v, want a REST API violation", api, err)
		}
	}
	env["SANDBOX_DOCKERCLOUD_API"] = "connect"
	delete(env, "SANDBOX_REQUIRE_PINNED_IMAGES")
	err := enforceHardenedPolicy(getenvFrom(env), f)
	if err == nil || !strings.Contains(err.Error(), "SANDBOX_REQUIRE_PINNED_IMAGES") {
		t.Fatalf("err = %v, want a pinned-image violation", err)
	}
}

// TestHardenedPolicyReportsAllViolationsAtOnce verifies the operator gets the
// whole fix list in one startup failure, not one violation per restart.
func TestHardenedPolicyReportsAllViolationsAtOnce(t *testing.T) {
	f := hardenedFacts{Provider: "docker", Isolation: sandbox.IsolationContainer, Addr: ":8746"}
	err := enforceHardenedPolicy(getenvFrom(map[string]string{}), f)
	if err == nil {
		t.Fatal("fully non-compliant deployment passed")
	}
	for _, want := range []string{"requires vm", "multi-client auth", "requires TLS", "SANDBOX_REQUIRE_PINNED_IMAGES", "SANDBOX_MEMORY_MB", "SANDBOX_RATE_PER_MIN", "SANDBOX_SESSION_CALLS_PER_MIN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("joined violations missing %q: %v", want, err)
		}
	}
}

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8746": true,
		"[::1]:8746":     true,
		// The IPv4-mapped spelling of a loopback address is loopback, and of any other
		// address is not (sandbox-runtime issue 494 is a loopback rule that missed it).
		"[::ffff:127.0.0.1]:8746": true,
		"[::ffff:10.0.0.5]:8746":  false,
		// Callers pass bound addresses, which never name a host: a name is never
		// loopback, since it can resolve to an address other hosts reach.
		"localhost:8746": false,
		"[::]:8746":      false, // what ":8746" reads back as once bound
		":8746":          false,
		"0.0.0.0:8746":   false,
		"10.0.0.5:8746":  false,
		"example.com:1":  false,
		"127.0.0.1":      false, // no port = not a valid listen addr; fail closed
	} {
		if got := loopbackAddr(addr); got != want {
			t.Errorf("loopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

// TestMetricsAddrWith: unset means this host only, off means no listener, and an
// address without a port fails naming the variable.
func TestMetricsAddrWith(t *testing.T) {
	for raw, want := range map[string]string{
		"":               "127.0.0.1:9464",
		"  ":             "127.0.0.1:9464",
		"off":            "",
		" OFF ":          "",
		":9464":          ":9464",
		"10.0.0.5:9100":  "10.0.0.5:9100",
		"[::1]:9464":     "[::1]:9464",
		"localhost:9464": "localhost:9464",
	} {
		got, err := metricsAddrWith(getenvFrom(map[string]string{"PLIMSOLL_METRICS_ADDR": raw}))
		if err != nil || got != want {
			t.Errorf("metricsAddrWith(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if !loopbackAddr(defaultMetricsAddr) {
		t.Errorf("default metrics address %q is reachable from other hosts", defaultMetricsAddr)
	}
	for _, raw := range []string{"9464", "127.0.0.1", "no", "disabled"} {
		if _, err := metricsAddrWith(getenvFrom(map[string]string{"PLIMSOLL_METRICS_ADDR": raw})); err == nil || !strings.Contains(err.Error(), "PLIMSOLL_METRICS_ADDR") {
			t.Errorf("metricsAddrWith(%q) err = %v, want one naming PLIMSOLL_METRICS_ADDR", raw, err)
		}
	}
}

func TestTLSConfigFromEnv(t *testing.T) {
	if conf, err := tlsConfigFromEnv(getenvFrom(nil)); err != nil || conf != nil {
		t.Fatalf("unset pair: conf=%v err=%v, want nil/nil (cleartext)", conf, err)
	}
	if _, err := tlsConfigFromEnv(getenvFrom(map[string]string{"PLIMSOLL_TLS_CERT": "/x.pem"})); err == nil {
		t.Fatal("half-configured pair must be a startup error")
	}
	if _, err := tlsConfigFromEnv(getenvFrom(map[string]string{
		"PLIMSOLL_TLS_CERT": "/nonexistent.pem", "PLIMSOLL_TLS_KEY": "/nonexistent.key",
	})); err == nil {
		t.Fatal("unloadable keypair must be a startup error")
	}
	certPath, keyPath := writeSelfSignedPair(t)
	conf, err := tlsConfigFromEnv(getenvFrom(map[string]string{
		"PLIMSOLL_TLS_CERT": certPath, "PLIMSOLL_TLS_KEY": keyPath,
	}))
	if err != nil || conf == nil || len(conf.Certificates) != 1 {
		t.Fatalf("valid pair: conf=%v err=%v", conf, err)
	}
	if conf.MinVersion < 0x0303 { // tls.VersionTLS12
		t.Fatalf("MinVersion = %x, want >= TLS 1.2", conf.MinVersion)
	}
}

// writeSelfSignedPair generates a throwaway self-signed certificate for TLS
// wiring tests.
func writeSelfSignedPair(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "plimsolld-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestHardenedPolicyRequiresAPerCallerConcurrencyCap: a rate limit cannot bound a
// slot that is held rather than started, so hardened mode refuses to serve with the
// per-caller concurrency cap off (external review of v0.10.0, finding 3, 2026-09-28).
func TestHardenedPolicyRequiresAPerCallerConcurrencyCap(t *testing.T) {
	f := hardenedDockerFacts()
	f.PerCaller = 0
	err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f)
	if err == nil || !strings.Contains(err.Error(), "SANDBOX_PER_KEY_CONCURRENT") {
		t.Fatalf("hardened policy with no per-caller concurrency cap: %v", err)
	}
}

// A suspended session holds no concurrency slot, so with sessions on, hardened mode
// also needs a cap on the sessions one caller keeps.
func TestHardenedPolicyRequiresAPerCallerSessionCap(t *testing.T) {
	f := hardenedDockerFacts()
	f.Sessions = rpc.SessionConfig{MaxSessions: 4, Lifetime: time.Minute}
	err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f)
	if err == nil || !strings.Contains(err.Error(), "SANDBOX_MAX_SESSIONS_PER_CALLER") {
		t.Fatalf("hardened policy with sessions and no per-caller session cap: %v", err)
	}
	f.Sessions.MaxPerCaller = 2
	if err := enforceHardenedPolicy(getenvFrom(hardenedEnv()), f); err != nil {
		t.Fatalf("hardened policy with a per-caller session cap: %v", err)
	}
}

// The paid-provider settings that need no sandbox are checked before the smoke test:
// an allowance on a provider that does not bill is refused, as are sessions on one that
// does with no idle timeout; a negative allowance is refused. Sessions on a metered
// provider are allowed: they draw on the allowance (review, 2026-10-23).
func TestLoadPaidConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		env      map[string]string
		teardown time.Duration // 0: not metered
		want     int64
		bad      bool
	}{
		"unset, metered":            {nil, 68 * time.Second, 0, false},
		"set, metered":              {map[string]string{"SANDBOX_PAID_SECONDS_PER_DAY": "3600"}, 68 * time.Second, 3600, false},
		"set, not metered":          {map[string]string{"SANDBOX_PAID_SECONDS_PER_DAY": "3600"}, 0, 0, true},
		"negative":                  {map[string]string{"SANDBOX_PAID_SECONDS_PER_DAY": "-1"}, 68 * time.Second, 0, true},
		"sessions on a metered one": {map[string]string{"SANDBOX_MAX_SESSIONS": "2", "SANDBOX_PAID_SECONDS_PER_DAY": "600"}, 68 * time.Second, 600, false},
		"sessions that never idle on a metered one": {map[string]string{"SANDBOX_MAX_SESSIONS": "2", "SANDBOX_SESSION_IDLE": "0"}, 68 * time.Second, 0, true},
		"sessions, not metered":                     {map[string]string{"SANDBOX_MAX_SESSIONS": "2"}, 0, 0, false},
		// Every run reserves its timeout plus the teardown, so an allowance no larger
		// than the teardown would refuse every run (hunt-quality-153).
		"no larger than the teardown":  {map[string]string{"SANDBOX_PAID_SECONDS_PER_DAY": "68"}, 68 * time.Second, 0, true},
		"one second over the teardown": {map[string]string{"SANDBOX_PAID_SECONDS_PER_DAY": "69"}, 68 * time.Second, 69, false},
	} {
		got, err := loadPaidConfig(getenvFrom(tc.env), tc.teardown)
		if (err != nil) != tc.bad || got != tc.want {
			t.Errorf("%s: %d, %v", name, got, err)
		}
	}
}

// Each pod serves a certificate of its own, naming its UID, and the channel checks it
// against the pod read, so hardened mode needs no statement about the pod network; it
// requires the trust domain of those identities, which the provider requires in every mode
// (security scan, 2026-11-07, finding F1, closed by per-pod keys).
func TestHardenedPolicyAgentSandboxNeedsTheTrustDomain(t *testing.T) {
	f := hardenedDockerFacts()
	f.Provider, f.Isolation = "agentsandbox", sandbox.IsolationKernel
	env := map[string]string{"SANDBOX_MEMORY_MB": "256", "SANDBOX_CPUS": "1", "SANDBOX_DISK_MB": "64", "SANDBOX_REQUIRE_PINNED_IMAGES": "1",
		"SANDBOX_AGENTSANDBOX_SANDBOXD_TRUST_DOMAIN": "plimsoll.test"}
	if err := enforceHardenedPolicy(getenvFrom(env), f); err != nil {
		t.Fatalf("compliant agentsandbox deployment rejected: %v", err)
	}
	// A declared gVisor handler is held to gVisor by the smoke test and in every pod, and
	// the daemon's floor holds every run to the kernel tier, so hardened mode accepts it.
	env["SANDBOX_AGENTSANDBOX_RUNSC_HANDLERS"] = "runsc-receipt"
	if err := enforceHardenedPolicy(getenvFrom(env), f); err != nil {
		t.Fatalf("a declared gVisor handler rejected: %v", err)
	}
	delete(env, "SANDBOX_AGENTSANDBOX_SANDBOXD_TRUST_DOMAIN")
	if err := enforceHardenedPolicy(getenvFrom(env), f); err == nil || !strings.Contains(err.Error(), "SANDBOX_AGENTSANDBOX_SANDBOXD_TRUST_DOMAIN") {
		t.Fatalf("no trust domain: err = %v, want it required", err)
	}
	// The operator's statement of earlier releases is no setting any more: it names nothing
	// hardened mode reads, and plimsolld -h does not list it.
	env["SANDBOX_AGENTSANDBOX_SANDBOXD_TRUST_DOMAIN"] = "plimsoll.test"
	env["SANDBOX_AGENTSANDBOX_ENCRYPTED_POD_NETWORK"] = "0"
	if err := enforceHardenedPolicy(getenvFrom(env), f); err != nil {
		t.Fatalf("the removed statement still read: %v", err)
	}
}
