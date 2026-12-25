package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// stopTestProvider is a provider with every startup step the daemon has (its own checks, a
// session pool, a session, the image scan) and a drain, each written to
// PLIMSOLLD_STARTUP_RECORD as it begins. PLIMSOLLD_STOP_TEST_AT is "<step> <how>": there the
// step fails at once ("fails"), waits for its context to end and then fails ("waits"), or
// never returns ("hangs"). Without it every step passes but "open", which has no session to
// give. Its tier, container, is what its checks establish.
const stopTestProvider = "stop-test"

type stopRecorder struct {
	startupRecorder
	draining atomic.Bool
	removed  chan struct{} // made by Drain, closed by the ReconcileOrphans pass that removes
}

func (r *stopRecorder) step(ctx context.Context, name string) error {
	if err := r.note(name); err != nil {
		return err
	}
	at, how, _ := strings.Cut(os.Getenv("PLIMSOLLD_STOP_TEST_AT"), " ")
	if at != name {
		return nil
	}
	switch how {
	case "waits":
		<-ctx.Done()
	case "hangs":
		select {}
	}
	return errors.New("the " + name + " step's own reason")
}

func (r *stopRecorder) SmokeTest(ctx context.Context) error         { return r.step(ctx, "smoke") }
func (*stopRecorder) SupportsSessions() bool                        { return true }
func (*stopRecorder) SessionEnvironments() (e sandbox.Environments) { return e }
func (*stopRecorder) EgressGuardPath() string                       { return os.Getenv("PLIMSOLLD_STOP_TEST_GUARD") }
func (*stopRecorder) EgressGuardKnownToken(string) bool             { return false }
func (*stopRecorder) EgressGuardCall(context.Context, string, sandbox.GuardRequest) (a sandbox.EgressGuardResponse) {
	return a
}

func (r *stopRecorder) StartSessionPool(ctx context.Context, _ int, _ time.Duration) error {
	return r.step(ctx, "pool")
}

func (r *stopRecorder) OpenSession(ctx context.Context, _ sandbox.SessionOptions) (sandbox.Session, error) {
	return nil, errors.Join(r.step(ctx, "open"), errors.New("no session here"))
}

func (r *stopRecorder) ImageArchives(ctx context.Context, _ func(ref, id string, archive io.Reader) error) error {
	return r.step(ctx, "scan")
}

// RunJavaScript never returns, whatever its caller does.
func (r *stopRecorder) RunJavaScript(ctx context.Context, _ sandbox.Request) (sandbox.Result, error) {
	_ = r.note("run")
	select {}
}

// Drain is a provider's: it fails at once on a context already over, and while the daemon's
// own background loop runs it removes nothing itself, as a sandbox whose removal failed
// waits for that loop.
func (r *stopRecorder) Drain(ctx context.Context) error {
	slog.Info("stop-test drain called")
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.step(ctx, "drain"); err != nil {
		return err
	}
	if os.Getenv("PLIMSOLLD_STOP_TEST_LOOP_REMOVES") == "1" {
		r.removed = make(chan struct{})
		r.draining.Store(true)
		select {
		case <-r.removed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return r.note("drained")
}

// ReconcileOrphans removes what Drain waits for once the test allows it.
func (r *stopRecorder) ReconcileOrphans(context.Context) (int, error) {
	if _, err := os.Stat(r.record + ".release"); err == nil && r.draining.CompareAndSwap(true, false) {
		close(r.removed)
	}
	return 0, nil
}

// shortenStopTimes, in a child daemon, makes the background loop's pause and the wait for
// requests in flight short enough for a test to see both.
func shortenStopTimes() {
	if os.Getenv("PLIMSOLLD_STOP_TEST_SHORT") == "1" {
		maintenanceEvery = 20 * time.Millisecond
		shutdownBound = func(time.Duration) time.Duration { return 200 * time.Millisecond }
	}
}

const (
	stopTestToken = "stop-0123456789abcdef0123456789abcdef"
	// A withheld set whose one value nothing holds: it makes the daemon scan its images.
	stopTestWithheldSet = `{"version":2,"mode":"refuse","entries":[{"kind":"value","sha256":"abababababababababababababababababababababababababababababababab","length":9,"label":"x"}]}`
)

func stopTestEnv(record string, more ...string) []string {
	return append([]string{"PLIMSOLLD_FLOOR_TEST_PROVIDER=1", "PLIMSOLLD_STARTUP_RECORD=" + record, "SANDBOX_PROVIDER=" + stopTestProvider,
		"SANDBOX_MEMORY_MB=256", "PLIMSOLL_TOKEN=" + stopTestToken, "PLIMSOLL_ADDR=127.0.0.1:0", "PLIMSOLL_METRICS_ADDR=off"}, more...)
}

// until polls done for at most 20 s; what names the thing waited for.
func until(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the daemon never reached %q", what)
		}
	}
}

// recorded waits until the daemon's record holds step.
func recorded(t *testing.T, record, step string) {
	t.Helper()
	until(t, step, func() bool { b, _ := os.ReadFile(record); return slices.Contains(strings.Fields(string(b)), step) })
}

// startChild runs the real main() in a child process without waiting for it to listen: log
// is what it has logged so far, and wait returns how it ended, killing it after limit.
func startChild(t *testing.T, env []string, limit time.Duration) (p *os.Process, log func() string, wait func() *os.ProcessState) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append([]string{"PLIMSOLLD_RUN_MAIN=1"}, env...)
	path := filepath.Join(t.TempDir(), "log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd.Stderr = f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(limit, func() { _ = cmd.Process.Kill() })
	t.Cleanup(func() { kill.Stop(); _ = cmd.Process.Kill() })
	return cmd.Process, func() string { b, _ := os.ReadFile(path); return string(b) }, func() *os.ProcessState {
		_ = cmd.Wait() // its state says how it ended
		return cmd.ProcessState
	}
}

func term(t *testing.T, p *os.Process) {
	t.Helper()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
}

// The real main(): whichever startup step refuses, the provider's own checks included, the
// provider is drained before the daemon exits, once, and a stop signal that arrives during
// the step ends it the same way with exit 0. The log says which step ended the start and
// why, in both cases, and says that the cleanup has begun before it begins. Before, a
// refusal of the provider's checks left the sandboxes they had made, and a stop signal
// during them ended the process on the spot (openshell's never expire).
func TestEveryStartThatEndsDrains(t *testing.T) {
	set := filepath.Join(t.TempDir(), "withheld.json")
	if err := os.WriteFile(set, []byte(stopTestWithheldSet), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions := []string{"SANDBOX_MAX_SESSIONS=1", "SANDBOX_SESSION_POOL=1"}
	for _, c := range []struct {
		step, says string
		env        []string
		want       string // the steps before the drain
	}{
		{"smoke", "sandbox provider is not ready; refusing to serve", nil, "preflight smoke"},
		{"pool", "the session pool could not start; refusing to serve", sessions, "preflight smoke pool"},
		{"open", "sessions are not ready; refusing to serve", sessions, "preflight smoke pool open"},
		{"scan", "the withheld image scan failed; refusing to serve", []string{"PLIMSOLL_WITHHELD_FILE=" + set}, "preflight smoke scan"},
	} {
		for _, how := range []string{"fails", "waits"} {
			t.Run(c.step+" "+how, func(t *testing.T) {
				t.Parallel()
				record := filepath.Join(t.TempDir(), "record")
				p, logged, wait := startChild(t, stopTestEnv(record, append(c.env, "PLIMSOLLD_STOP_TEST_AT="+c.step+" "+how)...), 30*time.Second)
				code := 1
				if how == "waits" {
					recorded(t, record, c.step)
					term(t, p)
					code = 0
				}
				state, log := wait(), logged()
				steps, _ := os.ReadFile(record)
				if got, want := strings.Join(strings.Fields(string(steps)), " "), c.want+" drain drained"; state.ExitCode() != code || got != want {
					t.Errorf("%v, steps %q; want exit %d and %q", state, got, code, want)
				}
				if !strings.Contains(log, c.says) || !strings.Contains(log, "the "+c.step+" step's own reason") {
					t.Errorf("the log does not say %q and why", c.says)
				}
				if began, drains := strings.Index(log, "cleaning up"), strings.Index(log, "stop-test drain called"); began < 0 || drains < began {
					t.Error("the log does not say that the cleanup has begun before it begins")
				}
				if t.Failed() {
					t.Logf("log:\n%s", log)
				}
			})
		}
	}
	t.Run("below the operator's floor after the checks", func(t *testing.T) {
		t.Parallel()
		record := filepath.Join(t.TempDir(), "record")
		_, log, wait := startChild(t, stopTestEnv(record, "SANDBOX_MIN_ISOLATION=vm"), 30*time.Second)
		state := wait()
		if steps, _ := os.ReadFile(record); state.ExitCode() != 1 || string(steps) != "preflight\nsmoke\ndrain\ndrained\n" {
			t.Errorf("%v, steps %q; want exit 1 after a drain; log:\n%s", state, steps, log())
		}
	})
}

// The real main(): the first stop signal never cuts a cleanup short, and a second one ends
// the process at once, by the signal, while the cleanup hangs: after a refused start, during
// a startup step that ignores its context, and at a normal stop.
func TestASecondStopSignalEndsAHungCleanup(t *testing.T) {
	for _, c := range []struct{ name, at, reached string }{
		{"refused", "drain hangs", "drain"},
		{"starting", "smoke hangs", "smoke"},
		{"serving", "drain hangs", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			record := filepath.Join(t.TempDir(), "record")
			env := stopTestEnv(record, "PLIMSOLLD_STOP_TEST_AT="+c.at)
			if c.name == "refused" {
				env = append(env, "SANDBOX_MIN_ISOLATION=vm")
			}
			p, log, wait := startChild(t, env, 30*time.Second)
			if c.name == "serving" {
				until(t, "listening", func() bool { return strings.Contains(log(), "plimsolld listening") })
			} else {
				recorded(t, record, c.reached)
			}
			term(t, p)
			if c.name == "serving" {
				recorded(t, record, "drain")
			}
			ended := make(chan *os.ProcessState, 1)
			go func() { ended <- wait() }()
			// fixed-wait: a look for something that must not happen, the first signal ending it
			select {
			case state := <-ended:
				t.Fatalf("the first stop signal ended it: %v", state)
			case <-time.After(300 * time.Millisecond):
			}
			term(t, p)
			state := <-ended
			if ws, ok := state.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
				t.Fatalf("%v; want an end by the second stop signal; log:\n%s", state, log())
			}
		})
	}
}

// The real main(), at a normal stop with a run that never ends (hunt-quality-159): the wait
// for requests in flight runs out, and the drain still has a time limit of its own, so the
// provider's removals finish. While it drains, the egress guard and the metrics still
// answer, for a run still in flight and a scraper watching it, and the background loop still
// runs, since a removal that failed is only tried again there. Before, the drain began with
// the shutdown's used-up limit and removed nothing.
func TestAStopWithARunThatNeverEndsStillDrains(t *testing.T) {
	record := filepath.Join(t.TempDir(), "record")
	d := startDaemon(t, stopTestEnv(record, "PLIMSOLLD_STOP_TEST_SHORT=1", "PLIMSOLLD_STOP_TEST_LOOP_REMOVES=1",
		"PLIMSOLL_METRICS_ADDR=127.0.0.1:0", "PLIMSOLLD_STOP_TEST_GUARD=/guard", "PLIMSOLL_GUARD_ADDR=127.0.0.1:0"), 30*time.Second)
	go func() {
		req := connect.NewRequest(&plimsollv1.RunRequest{Protocol: protocol.Number,
			Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}}})
		req.Header().Set("Authorization", "Bearer "+stopTestToken)
		_, _ = plimsollv1connect.NewSandboxServiceClient(http.DefaultClient, "http://"+d.addr).Run(t.Context(), req)
	}()
	recorded(t, record, "run")
	term(t, d.cmd.Process)
	recorded(t, record, "drain")
	_, guard, _ := strings.Cut(d.logText(), `"guard_addr":"`)
	guard, _, _ = strings.Cut(guard, `"`)
	for name, addr := range map[string]string{"metrics": d.metricsAddr, "egress guard": guard} {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Errorf("the %s listener is closed during the drain: %v", name, err)
			continue
		}
		_ = c.Close()
	}
	if err := os.WriteFile(record+".release", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.done:
	case <-time.After(20 * time.Second):
		t.Fatalf("the drain never ended:\n%s", d.logText())
	}
	err := d.cmd.Wait()
	if steps, _ := os.ReadFile(record); err != nil || !strings.HasSuffix(string(steps), "drain\ndrained\n") {
		t.Fatalf("%v, steps %q; want a clean exit after a finished drain; log:\n%s", err, steps, d.logText())
	}
	if log := d.logText(); !strings.Contains(log, "graceful shutdown timed out") {
		t.Fatalf("the run did not use up the shutdown's limit, so this proved nothing; log:\n%s", log)
	}
}
