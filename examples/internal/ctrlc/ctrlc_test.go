package ctrlc

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain runs this test binary as an example program when CTRLC_EXAMPLE is set: it says
// it is ready, works until its context ends, then cleans up, writing to its output while it
// does, and leaves the file CTRLC_EXAMPLE names when it has. With CTRLC_HANGS its cleanup
// never ends.
func TestMain(m *testing.M) {
	path := os.Getenv("CTRLC_EXAMPLE")
	if path == "" {
		os.Exit(m.Run())
	}
	ctx, done := Context()
	defer done()
	fmt.Println("ready")
	<-ctx.Done()
	fmt.Println("cleaning up")
	if os.Getenv("CTRLC_HANGS") != "" {
		select {}
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		os.Exit(3)
	}
}

func example(t *testing.T, env ...string) (cmd *exec.Cmd, out io.ReadCloser, cleaned string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no way to send one process an interrupt")
	}
	cleaned = filepath.Join(t.TempDir(), "cleaned")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0])
	cmd.Env = append(append(os.Environ(), "CTRLC_EXAMPLE="+cleaned), env...)
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	kill := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	t.Cleanup(func() { kill.Stop(); _ = cmd.Process.Kill(); _ = r.Close() })
	if line, err := bufio.NewReaderSize(r, 16).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("the example said %q, %v", line, err)
	}
	return cmd, r, cleaned
}

// Each stop signal lets the program clean up, even with its output's reader gone, as the tee
// of `example | tee log` is after the same Ctrl-C.
func TestAStopSignalLetsTheProgramCleanUp(t *testing.T) {
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if s == syscall.SIGHUP && signal.Ignored(s) {
			t.Log("hangup is ignored here, as under nohup, and the example keeps it so")
			continue
		}
		cmd, out, cleaned := example(t)
		_ = out.Close()
		if err := cmd.Process.Signal(s); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		if _, missing := os.Stat(cleaned); err != nil || missing != nil {
			t.Errorf("%v: it ended with %v, cleaned up: %v", s, err, missing == nil)
		}
	}
}

// A second one ends the program although its cleanup hangs.
func TestASecondSignalEndsTheProgram(t *testing.T) {
	cmd, out, _ := example(t, "CTRLC_HANGS=1")
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	for lines := bufio.NewScanner(out); lines.Scan() && !strings.Contains(lines.Text(), "again to leave now"); {
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGINT {
		t.Errorf("%v; want an end by the second interrupt", cmd.ProcessState)
	}
}

// Every example that starts something which outlives it (a daemon, a provider's sandbox, the
// calls of a fan-out) gets its context here, and none has a copy: five had none and left
// their daemon and its sandboxes running, and seven had one each (hunt-security-178).
func TestEveryExampleMeetsCtrlCHere(t *testing.T) {
	inProcessOnly := map[string]bool{"minimal": true, "grant": true, "memory-grant": true} // the WebAssembly engine, which ends with them
	starts := regexp.MustCompile(`daemonproc\.Start\(|sandbox\.Build\(|fanjob\.RunAndPublish\(`)
	needs, has := map[string]bool{}, map[string]bool{}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() && rel == "internal" {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(src), "signal.Notify") {
			t.Errorf("%s catches signals itself; use ctrlc.Context", rel)
		}
		dir := filepath.Dir(rel)
		needs[dir] = needs[dir] || starts.Match(src)
		has[dir] = has[dir] || strings.Contains(string(src), "ctrlc.")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for dir, starts := range needs {
		if !starts || inProcessOnly[dir] {
			continue
		}
		n++
		if !has[dir] {
			t.Errorf("examples/%s starts a daemon or a sandbox and never calls ctrlc.Context", dir)
		}
	}
	if n < 15 {
		t.Errorf("found %d examples that start something; the scan no longer sees them", n)
	}
}
