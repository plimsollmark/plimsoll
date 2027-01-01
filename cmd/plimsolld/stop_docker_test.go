package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The real main() on real docker with a session pool: a start that the image scan refuses
// leaves no container of its own (hunt-quality-630: each left its pool running for an hour),
// and neither does a stop signal that finds it in the provider's checks or starting the pool
// (hunt-quality-648).
func TestDockerStartThatEndsLeavesNoContainer(t *testing.T) {
	needStopTestImage(t)
	set := filepath.Join(t.TempDir(), "withheld.json")
	if err := os.WriteFile(set, []byte(stopTestWithheldSet), 0o600); err != nil {
		t.Fatal(err)
	}
	const checked = `"msg":"sandbox provider ready"`
	for _, c := range []struct {
		name   string
		stopAt func(log string, containers int) bool // nil: never
		code   int
		says   string
	}{
		{"refused by the image scan", nil, 1, "the withheld image scan failed; refusing to serve"},
		{"stopped during the provider's checks", func(_ string, n int) bool { return n > 0 }, 0, "sandbox provider is not ready"},
		{"stopped while the pool starts", func(log string, n int) bool { return strings.Contains(log, checked) && n > 0 }, 0, "refusing to serve"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env, nanoCPUs := dockerStopEnv(t)
			p, log, wait := startChild(t, append(env, "SANDBOX_SESSION_POOL=2", "PLIMSOLL_WITHHELD_FILE="+set), 3*time.Minute)
			most, stopped := 0, false
			ended := make(chan struct{})
			var code int
			go func() { code = wait().ExitCode(); close(ended) }()
			for running := true; running; {
				n := len(containersWithCPUs(t, nanoCPUs))
				most = max(most, n)
				if c.stopAt != nil && !stopped && c.stopAt(log(), n) {
					term(t, p)
					stopped = true
				}
				select {
				case <-ended:
					running = false
				case <-time.After(20 * time.Millisecond):
				}
			}
			leftNone(t, nanoCPUs)
			if code != c.code || !strings.Contains(log(), c.says) || most == 0 || stopped != (c.stopAt != nil) {
				t.Errorf("exit %d, at most %d containers seen, stopped %t; want exit %d, some, %t and a log that says %q", code, most, stopped, c.code, c.stopAt != nil, c.says)
			}
			if t.Failed() {
				t.Logf("log:\n%s", log())
			}
		})
	}
}

// The real main() on real docker, with a one-shot run and a session's cell in flight when the
// stop signals come. A terminal sends its Ctrl-C to the whole process group: the docker
// commands that carry those calls are in groups of their own, so both calls finish (the cell's
// was cut, and its caller was told its interpreter had exited with code 1, as a finished
// result). A second one ends both calls, which their callers see as errors, and removes their
// containers (it ended the daemon on the spot, and left them).
func TestDockerStopWithCallsInFlightLeavesNoContainer(t *testing.T) {
	needStopTestImage(t)
	for _, c := range []struct {
		name    string
		signals int
	}{{"Ctrl-C once", 1}, {"Ctrl-C twice", 2}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env, nanoCPUs := dockerStopEnv(t)
			p, log, wait := startChild(t, env, 3*time.Minute)
			until := func(what string, done func() bool) {
				t.Helper()
				for deadline := time.Now().Add(90 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("never: %s; log:\n%s", what, log())
					}
				}
			}
			addr := ""
			until("the daemon listens", func() bool {
				_, after, ok := strings.Cut(log(), `"msg":"plimsolld listening","addr":"`)
				addr, _, _ = strings.Cut(after, `"`)
				return ok
			})
			remote, err := client.New("http://"+addr, client.WithToken(stopTestToken))
			if err != nil {
				t.Fatal(err)
			}
			s, err := remote.OpenSession(t.Context(), client.SessionOptions{})
			if err != nil {
				t.Fatal(err)
			}
			// Long enough to be in flight at both signals, and never left to its own end after a second.
			sleep := "5000"
			if c.signals == 2 {
				sleep = "60000"
			}
			type answer struct{ what, said string }
			answers := make(chan answer, 2)
			go func() {
				res, err := remote.RunJavaScript(t.Context(), sandbox.Request{Code: "setTimeout(() => console.log('finished'), " + sleep + ")", Timeout: 2 * time.Minute})
				answers <- answer{"the snippet", strings.TrimSpace(res.Stdout) + fmt.Sprint(" ", res.ExitCode, " ", err)}
			}()
			go func() {
				res, err := s.RunCell(t.Context(), sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "await new Promise(r => setTimeout(r, " + sleep + ")); console.log('finished')", Timeout: 2 * time.Minute})
				answers <- answer{"the cell", strings.TrimSpace(res.Stdout) + fmt.Sprint(" ", res.ExitCode, " ", err)}
			}()
			until("both calls have a container", func() bool { return len(containersWithCPUs(t, nanoCPUs)) == 2 })
			// fixed-wait: time for the snippet's node and the cell's relay to start in containers that are up; a stop before that only makes the test easier to pass
			time.Sleep(2 * time.Second)
			for i := range c.signals {
				if i > 0 {
					until("the first signal is seen", func() bool { return strings.Contains(log(), "shutdown signal received") })
				}
				if err := syscall.Kill(-p.Pid, syscall.SIGINT); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			state := wait()
			if state.ExitCode() != 0 || c.signals == 2 && time.Since(start) > hurryBound+5*time.Second {
				t.Errorf("%v after %v, want exit 0, and within %v of a second signal", state, time.Since(start), hurryBound)
			}
			leftNone(t, nanoCPUs)
			for range 2 {
				a := <-answers
				if finished := a.said == "finished 0 <nil>"; finished != (c.signals == 1) || strings.HasSuffix(a.said, "<nil>") != finished {
					t.Errorf("%s's caller was told %q", a.what, a.said)
				}
			}
			if t.Failed() {
				t.Logf("log:\n%s", log())
			}
		})
	}
}

// The real main() with SANDBOX_SESSION_KEEP_RUNNING=1 on real docker: a cell whose caller
// left runs to its end and a second client takes its output; one still running at a second
// stop signal is ended like any other call, and its container goes.
func TestDockerKeptCellOutlivesItsCallerAndEndsWithTheDaemon(t *testing.T) {
	needStopTestImage(t)
	t.Parallel()
	env, nanoCPUs := dockerStopEnv(t)
	p, log, wait := startChild(t, append(env, "SANDBOX_SESSION_KEEP_RUNNING=1"), 3*time.Minute)
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("never: %s; log:\n%s", what, log())
			}
		}
	}
	addr := ""
	until("the daemon listens", func() bool {
		_, after, ok := strings.Cut(log(), `"msg":"plimsolld listening","addr":"`)
		addr, _, _ = strings.Cut(after, `"`)
		return ok
	})
	worker := func() *client.Remote {
		r, err := client.New("http://"+addr, client.WithToken(stopTestToken), client.WithDaemonName("kept"))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	s, err := worker().OpenSession(t.Context(), client.SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	leaveAfter := func(s *client.Session, runs string) {
		t.Helper()
		ctx, leave := context.WithTimeout(t.Context(), 2*time.Second)
		defer leave()
		if _, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "await new Promise(r => setTimeout(r, " + runs + ")); console.log('finished')", Timeout: 2 * time.Minute}); err == nil {
			t.Fatal("the caller had its answer before it left")
		}
	}
	cp, err := s.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	leaveAfter(s, "5000")
	second, err := worker().AttachSession(t.Context(), cp, client.AttachOptions{LostRequestSHA256: s.LostRequestSHA256()})
	if err != nil {
		t.Fatalf("the takeover: %v; log:\n%s", err, log())
	}
	lost := second.LostCall()
	if lost == nil || lost.Answer == nil || strings.TrimSpace(string(lost.Answer.GetCell().GetStdout())) != "finished" {
		t.Fatalf("the takeover got %+v; log:\n%s", lost, log())
	}
	second.ResolveLostCall()
	leaveAfter(second, "100000")
	if err := syscall.Kill(-p.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	until("the first signal is seen", func() bool { return strings.Contains(log(), "shutdown signal received") })
	start := time.Now()
	_ = syscall.Kill(-p.Pid, syscall.SIGINT) // it may have ended already: nothing says it waits for a caller that left
	if state := wait(); state.ExitCode() != 0 || time.Since(start) > hurryBound+5*time.Second {
		t.Errorf("%v after %v, want exit 0, and within %v of a second signal; log:\n%s", state, time.Since(start), hurryBound, log())
	}
	leftNone(t, nanoCPUs)
}

const stopTestImage = "plimsoll/sandbox:latest"

func needStopTestImage(t *testing.T) {
	t.Helper()
	skip := t.Skipf
	if os.Getenv("SANDBOX_TEST_REQUIRE_DOCKER") == "1" {
		skip = t.Fatalf // the docker suite's: a missing daemon or image fails
	}
	if testing.Short() {
		skip("skipping docker test in -short mode")
	}
	if err := exec.Command("docker", "image", "inspect", stopTestImage).Run(); err != nil {
		skip("docker or %s is not here (make docker-images): %v", stopTestImage, err)
	}
}

// dockerStopEnv is a docker daemon's settings, and the CPU limit that tells its containers
// from every other on the machine, a number drawn for each start.
func dockerStopEnv(t *testing.T) (env []string, nanoCPUs int64) {
	nanoCPUs = 900_000_000 + rand.Int64N(100_000)*1000
	env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_IMAGE=" + stopTestImage, "SANDBOX_DOCKER_PROJECT_IMAGE=" + stopTestImage,
		"SANDBOX_MEMORY_MB=256", "SANDBOX_CPUS=" + strconv.FormatFloat(float64(nanoCPUs)/1e9, 'f', -1, 64), "SANDBOX_MAX_SESSIONS=2",
		"PLIMSOLL_TOKEN=" + stopTestToken, "PLIMSOLL_ADDR=127.0.0.1:0", "PLIMSOLL_METRICS_ADDR=off"}
	for _, name := range []string{settings.DockerRuntime.Name, settings.DockerSeccomp.Name, "DOCKER_HOST"} {
		if v := os.Getenv(name); v != "" {
			env = append(env, name+"="+v)
		}
	}
	return env, nanoCPUs
}

// leftNone fails the test for each container an ended daemon left, and removes them.
func leftNone(t *testing.T, nanoCPUs int64) {
	t.Helper()
	if left := containersWithCPUs(t, nanoCPUs); len(left) != 0 {
		t.Errorf("it left %d containers: %v", len(left), left)
		_ = exec.Command("docker", append([]string{"rm", "-f"}, left...)...).Run()
	}
}

// containersWithCPUs is the names of plimsoll's containers whose CPU limit is nanoCPUs.
func containersWithCPUs(t *testing.T, nanoCPUs int64) (names []string) {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-aq", "--no-trunc", "--filter", "label=io.plimsoll.expires").Output()
	if err != nil {
		t.Errorf("docker ps: %v", err)
		return nil
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	// It fails when another test's container went meanwhile, and prints the others all the same.
	out, _ = exec.Command("docker", append([]string{"inspect", "--type", "container", "--format", "{{.HostConfig.NanoCpus}} {{.Name}}"}, ids...)...).Output()
	for line := range strings.Lines(string(out)) {
		var n int64
		var name string
		if _, err := fmt.Sscan(line, &n, &name); err == nil && n == nanoCPUs {
			names = append(names, strings.TrimPrefix(name, "/"))
		}
	}
	return names
}
