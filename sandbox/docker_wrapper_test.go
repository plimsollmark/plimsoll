package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// dockerWrapper puts a script named docker first on PATH which runs body, the way a company
// wraps the CLI: what body starts is a child of the script, not in its place.
func dockerWrapper(t *testing.T, body string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// TestDockerCommandEndsThoughAWrappersChildHoldsItsOutput (hunt-quality-585): a docker command
// killed at its deadline comes back within dockerWaitDelay although docker on PATH is a script
// whose child lives on with the command's output. The child here would hold it for a minute.
func TestDockerCommandEndsThoughAWrappersChildHoldsItsOutput(t *testing.T) {
	setForTest(t, &dockerWaitDelay, 300*time.Millisecond)
	dir := dockerWrapper(t, `sleep 60 & echo $! >> "$(dirname "$0")/pids"; wait`)
	t.Cleanup(func() {
		pids, _ := os.ReadFile(filepath.Join(dir, "pids"))
		for _, p := range strings.Fields(string(pids)) {
			if pid, err := strconv.Atoi(p); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	for name, call := range map[string]func(context.Context) ([]byte, error){
		"dockerCommand":        func(ctx context.Context) ([]byte, error) { return dockerOutput(ctx, "ps") },
		"dockerResolveCommand": func(ctx context.Context) ([]byte, error) { return dockerResolveOutput(ctx, "context", "inspect") },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		done := make(chan error, 1)
		started := time.Now()
		go func() {
			_, err := call(ctx)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Errorf("%s: %v after %v, want the command killed at its deadline", name, err, time.Since(started))
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: still waiting 10 s after a deadline of 300 ms", name)
		}
		cancel()
	}
}

// TestDockerErrorNamesAWrapperThatLeavesAChild (hunt-quality-646): when the docker on PATH ends
// well and something it started still holds its output, the command's error names that cause;
// a child with its own output changes nothing.
func TestDockerErrorNamesAWrapperThatLeavesAChild(t *testing.T) {
	setForTest(t, &dockerWaitDelay, 300*time.Millisecond)
	dockerWrapper(t, "echo answer; sleep 2 & exit 0")
	if out, err := dockerOutput(context.Background(), "ps"); !errors.Is(err, exec.ErrWaitDelay) || !strings.Contains(err.Error(), "left a process running") {
		t.Errorf("a child holds the output: %q, %v; want an error that names the wrapper", out, err)
	}
	dockerWrapper(t, "echo answer; sleep 2 >/dev/null 2>&1 & exit 0")
	if out, err := dockerOutput(context.Background(), "ps"); err != nil || string(out) != "answer\n" {
		t.Errorf("a child with its own output: %q, %v; want the answer", out, err)
	}
}

// TestDockerRunErrorNamesAWrapperThatLeavesAChild (hunt-quality-646): the same, for a snippet
// that ended well in a real container.
func TestDockerRunErrorNamesAWrapperThatLeavesAChild(t *testing.T) {
	d := testDocker()
	requireSnippetImage(t, d)
	cli, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("docker is not installed")
	}
	dockerWrapper(t, `'`+cli+`' "$@"; rc=$?; case " $* " in *" run "*) sleep 8 & ;; esac; exit $rc`)
	res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("answer")`, Timeout: 20 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "left a process running") {
		t.Errorf("got %+v, %v; want an error that names the wrapper", res, err)
	}
}

// TestDockerWrappedCLIRunEndsAtItsLimit (hunt-quality-585): with a real container and a docker
// on PATH that starts the real CLI as a child, a snippet that never ends is answered as timed
// out soon after its limit, and its container is gone.
func TestDockerWrappedCLIRunEndsAtItsLimit(t *testing.T) {
	d := testDocker()
	requireSnippetImage(t, d)
	cli, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("docker is not installed")
	}
	setForTest(t, &dockerWaitDelay, time.Second)
	dockerWrapper(t, `'`+cli+`' "$@"`)
	type answer struct {
		res Result
		err error
	}
	done := make(chan answer, 1)
	started := time.Now()
	go func() {
		res, err := d.RunJavaScript(context.Background(), Request{Code: `while (true) {}`, Timeout: 5 * time.Second})
		done <- answer{res, err}
	}()
	select {
	case a := <-done:
		t.Logf("answered after %v: timed out %v, exit %d, %v", time.Since(started).Round(100*time.Millisecond), a.res.TimedOut, a.res.ExitCode, a.err)
		if a.err != nil || !a.res.TimedOut {
			t.Errorf("got %+v, %v; want a timed-out run", a.res, a.err)
		}
	case <-time.After(60 * time.Second):
		t.Error("no answer 60 s after the start of a run with a limit of 5 s")
	}
	ps, err := exec.Command(cli, "ps", "-aq", "--filter", "label=io.plimsoll.instance="+d.instance()).Output()
	if err != nil {
		t.Fatal(err)
	}
	if ids := strings.Fields(string(ps)); len(ids) != 0 {
		t.Errorf("containers left: %v", ids)
		_ = exec.Command(cli, append([]string{"rm", "-f"}, ids...)...).Run()
	}
}
