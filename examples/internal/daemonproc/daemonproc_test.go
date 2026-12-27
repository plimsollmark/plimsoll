package daemonproc

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A daemon that exits before it is ready is reported at once, with the exit, not after
// the whole wait: copied starters in four examples never noticed, so a daemon that died
// at startup cost minutes (review B9, 2026-10-23).
func TestADaemonThatExitsAtStartupIsReportedAtOnce(t *testing.T) {
	sh, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1) on this machine")
	}
	start := time.Now()
	_, err = Start(context.Background(), sh, Options{Ready: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "exited before it was ready") {
		t.Fatalf("Start: %v; want the daemon's early exit", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("reported after %v of a 1 minute wait", took)
	}
}

// A docker runtime asked for in the shell never reaches the daemon, so no example starts one
// that would run under another: only the adapter example refused, and the oracle ran under
// runc for a shell that said runsc.
func TestARuntimeSetInTheShellIsRefused(t *testing.T) {
	t.Setenv("SANDBOX_DOCKER_RUNTIME", "runsc")
	for _, c := range []struct {
		env     []string
		refused bool
	}{
		{[]string{"SANDBOX_PROVIDER=docker"}, true},
		{[]string{"SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_RUNTIME="}, true},
		{[]string{"SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_RUNTIME=runc"}, true},
		{[]string{"SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_RUNTIME=runsc"}, false},
		{[]string{"SANDBOX_PROVIDER=wasm"}, false},
	} {
		// The binary does not exist, so a start that is not refused fails at running it.
		_, err := Start(context.Background(), "/nowhere/plimsolld", Options{Env: c.env, Ready: time.Minute})
		if err == nil || strings.Contains(err.Error(), "SANDBOX_DOCKER_RUNTIME=runsc does not reach the daemon") != c.refused {
			t.Errorf("%q: %v, want it refused: %v", c.env, err, c.refused)
		} else if c.refused && !strings.Contains(err.Error(), "unset the variable, and choose the runtime with -runtime if") {
			t.Errorf("%q: %v; -runtime alone does not get past this, so the message says to unset the variable", c.env, err)
		}
	}
}

// fakeDaemonReport is where the stand-in daemon writes what it saw: its environment,
// its process group and each signal, one per line.
const fakeDaemonReport = "DAEMONPROC_FAKE_REPORT"

// strangerReport makes the stand-in daemon lose its port: another process takes
// PLIMSOLL_ADDR and answers 200 on it, its process ID is written to the file named here,
// and the daemon then fails to listen and exits. strangerAddr is that other process's.
const (
	strangerReport = "DAEMONPROC_STRANGER_REPORT"
	strangerAddr   = "DAEMONPROC_STRANGER_ADDR"
)

// TestMain runs this test binary as a stand-in plimsolld when the starter under test
// starts it: it serves on PLIMSOLL_ADDR, logs the address it bound and, on SIGINT or
// SIGTERM, records the signal and exits 0 after a short drain, as plimsolld does on the
// first signal.
func TestMain(m *testing.M) {
	if addr := os.Getenv(strangerAddr); addr != "" {
		_ = http.ListenAndServe(addr, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		os.Exit(5)
	}
	if report := os.Getenv(strangerReport); report != "" {
		losesItsPort(report)
	}
	if report := os.Getenv(fakeDaemonReport); report != "" {
		fakeDaemon(report)
		return
	}
	os.Exit(m.Run())
}

func losesItsPort(report string) {
	addr := os.Getenv("PLIMSOLL_ADDR")
	stranger := exec.Command(os.Args[0])
	stranger.Env = []string{strangerAddr + "=" + addr}
	if err := stranger.Start(); err != nil {
		os.Exit(3)
	}
	if err := os.WriteFile(report, []byte(strconv.Itoa(stranger.Process.Pid)), 0o600); err != nil {
		os.Exit(3)
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(10 * time.Millisecond) {
		if resp, err := http.Get("http://" + addr); err == nil {
			resp.Body.Close()
			break
		} else if strings.HasSuffix(addr, ":0") {
			break // the stranger holds some port, which this daemon was never going to use
		}
	}
	// fixed-wait: the stand-in daemon's startup time, during which only the stranger answers; the stand-in's own behavior, not a wait for anything
	time.Sleep(500 * time.Millisecond)
	fmt.Fprintf(os.Stderr, "cannot listen: %s is taken\n", addr)
	os.Exit(1)
}

// Another process that holds the daemon's port and answers there is never taken for the
// daemon: its answers would be signed as the daemon's.
func TestAnotherProcessOnThePortIsNotTakenForTheDaemon(t *testing.T) {
	report := filepath.Join(t.TempDir(), "stranger")
	t.Cleanup(func() {
		raw, err := os.ReadFile(report)
		if err != nil {
			t.Fatalf("the stand-in daemon started no other process: %v", err)
		}
		if pid, err := strconv.Atoi(string(raw)); err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	d, err := Start(context.Background(), os.Args[0], Options{Env: []string{strangerReport + "=" + report}, Ready: 30 * time.Second})
	if err == nil {
		t.Fatalf("Start took the process answering on %s for its daemon", d.BaseURL)
	}
	if !strings.Contains(err.Error(), "exited before it was ready") {
		t.Fatalf("Start: %v; want the daemon's exit", err)
	}
}

// The real daemon binds a port of its own and says which: it answers there, its metrics
// answer on theirs, and once it has gone Running says so.
func TestTheRealDaemonIsReachedWhereItSaysItListens(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(filepath.Join("..", "..", ".."))
	binary, err := Build(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Start(context.Background(), binary, Options{Env: []string{"SANDBOX_PROVIDER=wasm", "PLIMSOLL_TOKEN=0123456789abcdef0123456789abcdef"}, Ready: time.Minute, Metrics: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Stop(time.Minute) })
	for _, url := range []string{d.BaseURL + "/readyz", d.MetricsURL} {
		resp, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s answered %s", url, resp.Status)
		}
	}
	if err := d.Running(); err != nil {
		t.Errorf("Running: %v", err)
	}
	if err := d.Stop(time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := d.Running(); err == nil {
		t.Error("Running is nil after the daemon exited")
	}
}

// fakeStopsAt is which stop signal the stand-in daemon stops on: the first when unset.
const fakeStopsAt = "DAEMONPROC_FAKE_STOPS_AT"

func stopsAt() int {
	n, err := strconv.Atoi(os.Getenv(fakeStopsAt))
	if err != nil {
		return 1
	}
	return n
}

// A daemon that has used up its time gets a second SIGTERM, on which plimsolld ends the
// runs in flight and removes their sandboxes; it is killed only when it outlasts that too,
// and the error then says what is left. It was killed after the one signal, which left the
// containers of every run in flight.
func TestADaemonOutOfTimeIsHurriedBeforeItIsKilled(t *testing.T) {
	for _, c := range []struct {
		stopsAt int
		drained bool
		says    string
	}{
		{2, true, "needed a second one"},
		{3, false, "was killed; its sandboxes may still run"},
	} {
		report := filepath.Join(t.TempDir(), "report")
		d, err := Start(context.Background(), os.Args[0], Options{Env: []string{fakeDaemonReport + "=" + report, fakeStopsAt + "=" + strconv.Itoa(c.stopsAt)}, Ready: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if !c.drained {
			d.hurry = 300 * time.Millisecond
		}
		err = d.Stop(200 * time.Millisecond)
		raw, readErr := os.ReadFile(report)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if err == nil || !strings.Contains(err.Error(), c.says) || strings.Contains(string(raw), "drained") != c.drained || strings.Count(string(raw), "signal ") != 2 {
			t.Errorf("stops at signal %d: Stop says %v; want %q, drained %t. The daemon saw:\n%s", c.stopsAt, err, c.says, c.drained, raw)
		}
	}
}

// brokenLog is a log whose reader has gone.
type brokenLog struct{}

func (brokenLog) Write([]byte) (int, error) { return 0, syscall.EPIPE }

// A log that can no longer be written costs its lines, never the daemon: an error returned
// to exec's copier closes the daemon's own output, and its next line then meets a closed pipe.
func TestADaemonOutlivesTheLogOfTheProgramThatStartedIt(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report")
	d, err := Start(context.Background(), os.Args[0], Options{Env: []string{fakeDaemonReport + "=" + report}, Ready: 10 * time.Second, Log: brokenLog{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Stop(30 * time.Second); err != nil {
		t.Error(err)
	}
}

func fakeDaemon(report string) {
	f, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(3)
	}
	for _, kv := range os.Environ() {
		fmt.Fprintf(f, "env %s\n", kv)
	}
	fmt.Fprintf(f, "pgrp %d\n", syscall.Getpgrp())
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	l, err := net.Listen("tcp", os.Getenv("PLIMSOLL_ADDR"))
	if err != nil {
		os.Exit(4)
	}
	go func() { _ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})) }()
	fmt.Fprintf(os.Stderr, "starting\n{\"msg\":\"plimsolld listening\",\"addr\":%q,\"metrics_addr\":\"off\"}\n", l.Addr())
	for range stopsAt() - 1 {
		fmt.Fprintf(f, "signal %v\n", <-signals)
	}
	fmt.Fprintf(f, "signal %v\n", <-signals)
	// fixed-wait: the fake daemon's drain time, which the test's second signal must land inside; the fake's own behavior, not a wait for anything
	time.Sleep(200 * time.Millisecond) // the drain, during which a second signal would hurry plimsolld
	select {
	case s := <-signals:
		fmt.Fprintf(f, "signal %v\n", s)
	default:
	}
	fmt.Fprintln(f, "drained")
	f.Close()
	os.Exit(0)
}

// TestADaemonIsStoppedOnceWithSIGTERMAndGetsOnlyItsOwnSettings: an example's context
// ending (its signal.NotifyContext on Ctrl-C) stops the daemon with one SIGTERM, so it
// drains and deletes its sandboxes; exec's default had been SIGKILL. The daemon is in a
// process group of its own, so a terminal's Ctrl-C does not reach it as a second signal,
// and it gets Options.Env and passedEnv, never a setting of this shell's (release
// release review, 2026-10-29, findings 1 and 3).
func TestADaemonIsStoppedOnceWithSIGTERMAndGetsOnlyItsOwnSettings(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report")
	t.Setenv("SANDBOX_DOCKER_SECCOMP", "/nowhere")
	t.Setenv("PLIMSOLL_HARDENED", "1")
	ctx, cancel := context.WithCancel(context.Background())
	d, err := Start(ctx, os.Args[0], Options{Env: []string{fakeDaemonReport + "=" + report, "SANDBOX_PROVIDER=docker"}, Ready: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := d.Stop(30 * time.Second); err != nil {
		t.Fatalf("Stop after the context ended: %v", err)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var signals []string
	env := map[string]bool{}
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "signal "):
			signals = append(signals, strings.TrimPrefix(l, "signal "))
		case strings.HasPrefix(l, "env "):
			env[strings.SplitN(strings.TrimPrefix(l, "env "), "=", 2)[0]] = true
		case strings.HasPrefix(l, "pgrp "):
			if l == fmt.Sprintf("pgrp %d", syscall.Getpgrp()) {
				t.Error("the daemon is in this process's group, where a terminal's Ctrl-C reaches it too")
			}
		}
	}
	if len(signals) != 1 || signals[0] != syscall.SIGTERM.String() || lines[len(lines)-1] != "drained" {
		t.Errorf("signals %v, last line %q; want one SIGTERM and a drain", signals, lines[len(lines)-1])
	}
	for _, name := range []string{"SANDBOX_DOCKER_SECCOMP", "PLIMSOLL_HARDENED"} {
		if env[name] {
			t.Errorf("the daemon got %s from this process's environment", name)
		}
	}
	for _, name := range []string{"SANDBOX_PROVIDER", "PLIMSOLL_ADDR", "PATH"} {
		if !env[name] {
			t.Errorf("the daemon did not get %s", name)
		}
	}
	for name := range env {
		if !slices.Contains(passedEnv, name) && !slices.Contains([]string{fakeDaemonReport, "SANDBOX_PROVIDER", "PLIMSOLL_ADDR", "PLIMSOLL_METRICS_ADDR"}, name) {
			t.Errorf("the daemon got %s, which neither Options.Env nor passedEnv names", name)
		}
	}
}

// The daemon Build makes states daemon_version "(devel)": its build information names plimsoll's module at
// version (devel) with no version control stamp, which is what the daemon reads (internal/rpc's moduleVersion).
func TestBuildLeavesOutTheVersionControlStamp(t *testing.T) {
	t.Chdir(filepath.Join("..", "..", ".."))
	binary, err := Build(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bi, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if bi.Main.Path != "github.com/plimsollmark/plimsoll" || bi.Main.Version != "(devel)" {
		t.Fatalf("the daemon's build names %s %s, want github.com/plimsollmark/plimsoll (devel)", bi.Main.Path, bi.Main.Version)
	}
	for _, s := range bi.Settings {
		if strings.HasPrefix(s.Key, "vcs") {
			t.Errorf("the build information keeps the version control setting %s=%s", s.Key, s.Value)
		}
	}
}

// No example or measurement builds plimsolld with the version control stamp: each go build of ./cmd/plimsolld in
// their Go and shell sources passes -buildvcs=false, or goes through BuildArgs. A new build site without it fails here.
func TestEveryExampleBuildOfPlimsolldLeavesOutTheStamp(t *testing.T) {
	goBuild := regexp.MustCompile(`"build".*"\./cmd/plimsolld"|go( -C \S+)? build .*\./cmd/plimsolld`)
	n := 0
	for _, root := range []string{filepath.Join("..", ".."), filepath.Join("..", "..", "..", "measurements")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".sh")) || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				code := strings.TrimSpace(line)
				if strings.HasPrefix(code, "//") || strings.HasPrefix(code, "#") || !goBuild.MatchString(code) {
					continue
				}
				n++
				// The pull-request recipe alone asks buildvcs.sh: at a clean release tag the stamp is the true release, so a
				// user's receipt names it; everywhere else that script answers false (its own test holds it to that).
				if strings.HasSuffix(filepath.ToSlash(path), "pr-receipt/receipt.sh") && code == recipeBuild {
					if err := recipeSetsBuildvcsOnce(string(b)); err != nil {
						t.Errorf("%s: %v", path, err)
					}
					continue
				}
				if !strings.Contains(code, "-buildvcs=false") {
					t.Errorf("%s:%d builds plimsolld with the version control stamp: %s", path, i+1, code)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 2 {
		t.Fatalf("found %d builds of plimsolld; the scan no longer sees the example and measurement build sites", n)
	}
}

// The pull-request recipe's one build of plimsolld that may keep the stamp, and the one line that sets what it passes.
const (
	recipeAssign = `buildvcs="$(env "${no_git_env[@]}" bash "$script_dir/buildvcs.sh" "$source_dir")"`
	recipeBuild  = `env "${no_git_env[@]}" go -C "$source_dir" build -buildvcs="$buildvcs" -o "$work_dir/plimsolld" ./cmd/plimsolld`
)

// recipeSetsBuildvcsOnce: in receipt.sh the variable buildvcs is set only by the line that asks buildvcs.sh and read
// only by the build above. Any other mention outside a comment (a second assignment, a read, a declare, an export, a
// -buildvcs=true) could change what that build stamps, so it fails.
func recipeSetsBuildvcsOnce(src string) error {
	assigned, built := 0, 0
	for i, line := range strings.Split(src, "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") {
			continue
		}
		switch code {
		case recipeAssign:
			assigned++
			code = strings.TrimPrefix(code, "buildvcs=")
		case recipeBuild:
			built++
			code = strings.Replace(code, `-buildvcs="$buildvcs"`, "", 1)
		}
		code = strings.NewReplacer("buildvcs.sh", "", "-buildvcs=false", "").Replace(code)
		if strings.Contains(code, "buildvcs") {
			return fmt.Errorf("line %d mentions buildvcs outside the one assignment and the one build: %s", i+1, strings.TrimSpace(line))
		}
	}
	if assigned != 1 || built != 1 {
		return fmt.Errorf("%d lines assign buildvcs as %s and %d build with it; want one of each", assigned, recipeAssign, built)
	}
	return nil
}

// The recipe's exemption refuses anything else that sets the variable its build passes.
func TestTheRecipeSetsBuildvcsOnlyFromTheScript(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "pr-receipt", "receipt.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if err := recipeSetsBuildvcsOnce(src); err != nil {
		t.Fatalf("receipt.sh as committed: %v", err)
	}
	at := strings.Index(src, recipeBuild)
	if at < 0 {
		t.Fatal("receipt.sh has no line building plimsolld as the recipe's exemption names it")
	}
	for _, added := range []string{"buildvcs=true", "export buildvcs=true", "read -r buildvcs < /dev/null", `: "${buildvcs:=true}"`,
		"declare buildvcs=true", "GOFLAGS=-buildvcs=true go version", recipeAssign} {
		if err := recipeSetsBuildvcsOnce(src[:at] + added + "\n" + src[at:]); err == nil {
			t.Errorf("a line %q before the build passes", added)
		}
	}
}

// No example decides its daemon's system-call list by whether the shell sets one: the
// daemon never gets the shell's (passedEnv), so three examples that left the shipped list
// out when it was set ran with neither.
func TestNoExampleDropsTheShippedProfileForTheShells(t *testing.T) {
	read := 0
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		read++
		if regexp.MustCompile(`(Getenv|LookupEnv)\("SANDBOX_DOCKER_SECCOMP`).Match(src) {
			t.Errorf("%s reads SANDBOX_DOCKER_SECCOMP from the shell, which its daemon never gets", path)
		}
		return nil
	})
	if err != nil || read < 20 {
		t.Fatalf("read %d example files: %v", read, err)
	}
}
