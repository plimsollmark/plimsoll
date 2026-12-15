//go:build unix

package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A hook stopped part way (Ctrl-C at the terminal sends SIGINT to git, the hook and the
// scan) removes its temporary folder, which holds a copy of every file version the push
// would send. Under dash, the /bin/sh of Debian and Ubuntu, a trap on EXIT alone does not
// run on a signal: the hook as printed before 2026-12-15 left the folder on SIGINT, SIGTERM
// and SIGHUP alike (measured 2026-12-15).
func TestPrePushHookRemovesItsCopiesWhenStopped(t *testing.T) {
	h := newHookRepo(t)
	h.commit("first", map[string]string{"app.py": "print('hello')\n"})
	sha := strings.TrimSpace(h.git("rev-parse", "HEAD"))
	stub := filepath.Join(h.dir, "stub")
	write(t, filepath.Join(stub, "plimsoll-withheld"), "#!/bin/sh\necho scanning\nexec sleep 30\n")
	if err := os.Chmod(filepath.Join(stub, "plimsoll-withheld"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", h.hook, "pre-push", "origin", "origin")
	cmd.Dir = h.repo
	cmd.Env = append(os.Environ(), "TMPDIR="+h.tmpdir, "PATH="+stub+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd.Stdin = strings.NewReader("refs/heads/main " + sha + " refs/heads/main 0000000000000000000000000000000000000000\n")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "scanning\n" {
		_ = cmd.Process.Kill()
		t.Fatalf("the hook did not reach the scan: %q", line)
	}
	if left, _ := os.ReadDir(h.tmpdir); len(left) != 1 {
		t.Fatalf("the hook's folder while it scans: %v", left)
	}
	// The whole process group, as a terminal's Ctrl-C signals it.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if left, err := os.ReadDir(h.tmpdir); err != nil || len(left) != 0 {
		t.Fatalf("a hook stopped by SIGINT left %v behind (%v)", left, err)
	}
}
