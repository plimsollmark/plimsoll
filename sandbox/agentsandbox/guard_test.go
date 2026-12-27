package agentsandbox

import (
	"context"
	"go/version"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/guestguard"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// TestEveryCommandStartsBehindTheGuard holds the commands the provider builds to the guard's
// two shapes: a guest command is setpriv's prefix, the guard, "--", then env -i; plimsoll's
// root command is the guard, "--", then env -i.
func TestEveryCommandStartsBehindTheGuard(t *testing.T) {
	root, err := rootArgv(sessionkit.StartupNodeArgv("--eval", nativehelper.CheckJS, nativehelper.InContainer)...)
	if err != nil {
		t.Fatal(err)
	}
	pre := setprivPrefix()
	for name, argv := range map[string][]string{
		"a snippet":       guestArgv(nil, sessionkit.GuestNodeArgv("-")...),
		"a project":       guestArgv([]string{"PLIMSOLL_WORK=" + workDir + "/project"}, runnerCommand...),
		"the tier check":  tierCheck([]string{"192.0.2.1:6443"}),
		"the guard check": guestArgv(nil, "sh", "-c", guardCheckScript, "sh", workDir),
	} {
		if !slices.Equal(argv[:len(pre)], pre) || argv[len(pre)] != guardPath || argv[len(pre)+1] != "--" || argv[len(pre)+2] != "/usr/bin/env" || argv[len(pre)+3] != "-i" {
			t.Errorf("%s: %q does not start setpriv, the guard, --, env -i", name, argv)
		}
		if err := guarded(argv); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if root[0] != guardPath || root[1] != "--" || root[2] != "/usr/bin/env" || root[3] != "-i" {
		t.Errorf("a root command %q does not start the guard, --, env -i", root)
	}
	if err := guarded(root); err != nil {
		t.Error(err)
	}
}

// TestGuardedRefusesEveryOtherShape: exec's refusing point refuses a command without the guard,
// one with it later or twice, and a setpriv command of another shape.
func TestGuardedRefusesEveryOtherShape(t *testing.T) {
	pre := setprivPrefix()
	env := []string{"/usr/bin/env", "-i", "PATH=" + guestPath}
	for name, argv := range map[string][]string{
		"empty":                     nil,
		"env alone":                 env,
		"setpriv without the guard": slices.Concat(pre, env),
		"the guard with no --":      append([]string{guardPath}, env...),
		"the guard and -- alone":    {guardPath, "--"},
		"the guard twice":           slices.Concat([]string{guardPath, "--"}, env, []string{guardPath}),
		"setpriv, guard twice":      slices.Concat(pre, []string{guardPath, "--", guardPath, "--"}, env),
		"setpriv of another shape":  slices.Concat([]string{setprivPath, "--reuid=0", "--"}, []string{guardPath, "--"}, env),
		"another guard path":        slices.Concat(pre, []string{"/work/plimsoll-guard", "--"}, env),
		"sandboxd's own":            {sandboxdPath, "--root-dir=/work"},
	} {
		if err := guarded(argv); err == nil {
			t.Errorf("%s: %q passed", name, argv)
		}
	}
}

// TestExecRefusesAnUnguardedCommand: the refusing point stands in exec itself, before the
// command reaches sandboxd, and the refusal is marked not dispatched.
func TestExecRefusesAnUnguardedCommand(t *testing.T) {
	pki := newTestPKI(t)
	sd, reached := tlsSandboxd(t, pki.podCert(t, "sandboxd.example.test", fakeIdentity))
	p := pinnedProvider(t, pki, "sandboxd.example.test", sd.addr(fakePodIP))
	_, err := p.exec(context.Background(), fakeChannel(p), []string{"/usr/bin/env", "-i", "sh", "-c", "true"}, nil, 64, 64)
	if refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "guest guard") {
		t.Fatalf("an unguarded command: %v", err)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d requests reached sandboxd", n)
	}
}

// TestCheckGuardFile holds the root check's two lines to the guard inside plimsolld.
func TestCheckGuardFile(t *testing.T) {
	good := goodGuardFile()
	if err := checkGuardFile(good); err != nil {
		t.Fatalf("the guard as the image installs it: %v", err)
	}
	lines := strings.SplitN(good, "\n", 2)
	other := strings.Repeat("0", 64)
	for name, c := range map[string]struct{ out, want string }{
		"readable by all":   {strings.Replace(lines[0], "711", "755", 1) + "\n" + lines[1], "mode 711"},
		"not root's":        {strings.Replace(lines[0], "711 0 0", "711 61000 0", 1) + "\n" + lines[1], "root's"},
		"a symbolic link":   {strings.Replace(lines[0], "regular file", "symbolic link", 1) + "\n" + lines[1], "regular file"},
		"another size":      {regexp.MustCompile(`^711 0 0 [0-9]+`).ReplaceAllString(lines[0], "711 0 0 7") + "\n" + lines[1], "bytes"},
		"another digest":    {lines[0] + "\n" + other + "  " + guardPath + "\n", "SHA-256"},
		"another path read": {lines[0] + "\n" + strings.Replace(lines[1], guardPath, "/tmp/g", 1), "SHA-256"},
		"one line":          {lines[0] + "\n", "two lines"},
	} {
		if err := checkGuardFile(c.out); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// TestGuardCheckResult words each end of the guard check by what it says.
func TestGuardCheckResult(t *testing.T) {
	if err := guardCheckResult(0, guestguard.CheckOK); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		code int
		out  string
		want string
	}{
		"no filter":         {guestguard.CheckExitSelfCheck, "", "not behind the guest guard's filter"},
		"namespace allowed": {guestguard.CheckExitRefused, "", "does not answer as its table says"},
		"mount allowed":     {guestguard.CheckExitMount, "", "mount"},
		"ordinary refused":  {guestguard.CheckExitOrdinary, "", "refuses more"},
		"exit 0, no line":   {0, "", "not its line"},
		"guard readable":    {guardCheckReadable, "the guard is readable\n", "readable by root alone"},
		"check not written": {guardCheckUnwritten, "", "could not be written"},
		"folder marked":     {guardCheckNoExec, "", "exit 126"},
		"killed by SIGSYS":  {159, "", "never uses"},
	} {
		if err := guardCheckResult(c.code, c.out); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// TestSmokeHoldsTheGuard: the smoke test sends the guard's root check and its guest check to the
// peer, after the project runner's, and refuses the provider on a wrong guard file or a failed
// check.
func TestSmokeHoldsTheGuard(t *testing.T) {
	p, _, sd := testProvider(t)
	fakeSmoke(t, p, sd, nil)
	if err := p.SmokeTest(context.Background()); err != nil {
		t.Fatalf("a good guard: %v", err)
	}
	sd.mu.Lock()
	checks := sd.guardChecks
	sd.mu.Unlock()
	if checks != 2 {
		t.Fatalf("%d guard checks sent, not 2", checks)
	}
	for name, c := range map[string]struct {
		root, check func() (string, int32)
		want        string
	}{
		"a guard of other bytes": {root: func() (string, int32) { return "711 0 0 1 regular file\nx  " + guardPath + "\n", 0 }, want: "bytes"},
		"no guard in the image":  {root: func() (string, int32) { return "", 127 }, want: "must carry the guest guard"},
		"no filter on the guest": {check: func() (string, int32) { return "", guestguard.CheckExitSelfCheck }, want: "not behind the guest guard's filter"},
		"a readable guard":       {check: func() (string, int32) { return "the guard is readable\n", guardCheckReadable }, want: "readable by root alone"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, sd := testProvider(t)
			fakeSmoke(t, p, sd, nil)
			sd.mu.Lock()
			sd.guardRoot, sd.guardCheck = c.root, c.check
			sd.mu.Unlock()
			if err := p.SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
}

// TestTierCheckReadsTheFilterCount parses the tier check's Seccomp_filters line where the kernel
// prints one (Linux) and its absence (gVisor), and a runc pod behind the guard alone is refused.
func TestTierCheckReadsTheFilterCount(t *testing.T) {
	for name, c := range map[string]struct {
		out     string
		mode    string
		filters string
	}{
		"Linux":  {"kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\n" + closedEgress + "mounts\nnone / overlay ro 0 0\n", "2", "2"},
		"gVisor": {"kernel [   0.000000] Starting gVisor...\nboot " + fakeBoot + "\nSeccomp:\t2\n" + closedEgress + "mounts\nnone / overlay ro 0 0\n", "2", ""},
	} {
		tc, ok := parseTierCheck([]byte(c.out))
		if !ok || tc.seccomp != c.mode || tc.seccompFilters != c.filters || len(tc.mounts) != 1 || len(tc.egress) != len(podEgressTargets(fakeNodeIP)) {
			t.Errorf("%s: %+v %t", name, tc, ok)
		}
	}
	for _, bad := range []string{
		"kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\n" + closedEgress + "mounts\n",
		"kernel \nboot " + fakeBoot + "\nSeccomp_filters:\t2\n" + closedEgress + "mounts\nnone / overlay ro 0 0\n",
		"kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\n" + closedEgress + "none / overlay ro 0 0\n",
		// No egress line (node never printed one), or one that is not JSON.
		"kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\nmounts\nnone / overlay ro 0 0\n",
		"kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\negress {\nmounts\nnone / overlay ro 0 0\n",
	} {
		if _, ok := parseTierCheck([]byte(bad)); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// TestImageCarriesTheGuard holds docker/agentsandbox.Dockerfile to the guard's install: from the
// named build context guestguard, checked against its pin, mode 0711, at guardPath.
func TestImageCarriesTheGuard(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docker", "agentsandbox.Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(b)
	for _, want := range []string{
		"COPY --from=guestguard guard_${TARGETARCH} guard.sha256 /g/",
		"sha256sum -c -",
		"install -m 0711 guard_${TARGETARCH} /plimsoll-guard",
		"COPY --from=guard /plimsoll-guard " + guardPath + "\n",
		"--build-context guestguard=sandbox/internal/guestguard/program",
	} {
		if !strings.Contains(df, want) {
			t.Errorf("docker/agentsandbox.Dockerfile has no %q", want)
		}
	}
}

// TestImageGoIsNotOlderThanTheModules ties the Go the image's own programs are built with, and
// the golang.org/x/net sandboxd is built with, to go.mod's. A digest says no version, so the Dockerfile states it (GO_VERSION) and its first
// stage fails the build when the base's Go is another; this holds the stated one to go.mod's,
// and every stage that compiles to that first stage.
func TestImageGoIsNotOlderThanTheModules(t *testing.T) {
	root := filepath.Join("..", "..")
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	df, err := os.ReadFile(filepath.Join(root, "docker", "agentsandbox.Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	want := regexp.MustCompile(`(?m)^go (\S+)$`).FindSubmatch(mod)
	got := regexp.MustCompile(`(?m)^ARG GO_VERSION=(\S+)$`).FindSubmatch(df)
	if want == nil || got == nil {
		t.Fatalf("go.mod states Go %q, docker/agentsandbox.Dockerfile states %q", want, got)
	}
	if w, g := "go"+string(want[1]), "go"+string(got[1]); !version.IsValid(g) || version.Compare(g, w) < 0 {
		t.Errorf("docker/agentsandbox.Dockerfile builds with %s, go.mod asks for %s: move BASE_GO's digest and GO_VERSION together", g, w)
	}
	want = regexp.MustCompile(`(?m)^\s*golang.org/x/net (\S+)`).FindSubmatch(mod)
	got = regexp.MustCompile(`(?m)^ARG NET_VERSION=(\S+)$`).FindSubmatch(df)
	if want == nil || got == nil || string(want[1]) != string(got[1]) || !strings.Contains(string(df), `go get "golang.org/x/net@$NET_VERSION"`) {
		t.Errorf("docker/agentsandbox.Dockerfile builds sandboxd with golang.org/x/net %q, go.mod asks for %q", got, want)
	}
	stages := regexp.MustCompile(`(?m)^FROM `).Split(string(df), -1)[1:]
	if first := stages[0]; !strings.HasPrefix(first, "${BASE_GO} AS go\n") || !strings.Contains(first, `"$(go env GOVERSION)" = "go$GO_VERSION"`) {
		t.Errorf("the first stage does not hold the base's Go to GO_VERSION:\n%s", first)
	}
	compiles := 0
	for _, stage := range stages {
		if strings.Contains(stage, "go build ") {
			compiles++
			if !strings.HasPrefix(stage, "go AS ") {
				t.Errorf("a stage compiles with a Go nothing checked:\n%s", stage)
			}
		}
	}
	if compiles != 2 {
		t.Errorf("%d stages compile a program, want 2: sandboxd and its TLS terminator", compiles)
	}
}
