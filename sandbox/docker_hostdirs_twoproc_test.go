package sandbox

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// hostDirsOwnerEnv makes the test binary, started again by
// TestReapLeavesALiveSecondDaemonsDirsAndTakesAKilledOnes, a second daemon: it makes the
// three kinds of host directory a docker provider makes (a session's broker, the smoke
// test's socket, the process's private directory), prints each path on a line, and
// waits to be killed.
const hostDirsOwnerEnv = "PLIMSOLL_TEST_HOSTDIRS_OWNER"

// TestHostDirsOwnerProcess is the second daemon's body; run alone it does nothing.
func TestHostDirsOwnerProcess(t *testing.T) {
	if os.Getenv(hostDirsOwnerEnv) != "1" {
		return
	}
	b, err := startDockerSessionBroker()
	if err != nil {
		t.Fatal(err)
	}
	smoke, _, err := startSmokeSocket()
	if err != nil {
		t.Fatal(err)
	}
	files, err := dockerProcessFiles()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString(b.dir + "\n" + filepath.Dir(smoke) + "\n" + files.dir + "\n")
	select {}
}

// TestReapLeavesALiveSecondDaemonsDirsAndTakesAKilledOnes: two daemons on one host share
// its temporary folder, and each one's reaping (ReconcileOrphans, every minute) must
// leave the other's directories while it lives, also while it is stopped (SIGSTOP: a
// stopped process accepts no connection, but the kernel still completes one to its
// listening socket), and remove them once it is killed without a chance to clean up
// (SIGKILL). TestReapDeadHostDirs makes the same judgments on sockets of one process;
// this is the two-process form (sandbox-runtime issue kind: one sandbox's cleanup removing
// another's). The directories are aged past hostDirMinAge by hand.
func TestReapLeavesALiveSecondDaemonsDirsAndTakesAKilledOnes(t *testing.T) {
	// Both processes work in root and name it ".", so every socket path stays short whatever
	// root's length: the reaper's own dial of a socket path past the kernel's limit fails with
	// EINVAL, not a refusal, and would leave every directory (live or dead) alone.
	root := t.TempDir()
	t.Chdir(root)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHostDirsOwnerProcess$", "-test.count=1")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), hostDirsOwnerEnv+"=1", "TMPDIR=.")
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	var dirs []string
	deadline := time.After(30 * time.Second)
	for len(dirs) < 3 {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("the second daemon ended after %d directories", len(dirs))
			}
			if l = filepath.Clean(l); hasAnyPrefix(filepath.Base(l), hostSocketDirPrefixes()) { // not the test framework's own lines
				dirs = append(dirs, l)
			}
		case <-deadline:
			t.Fatalf("the second daemon named %d directories in 30 s", len(dirs))
		}
	}
	old := time.Now().Add(-2 * hostDirMinAge)
	for _, d := range dirs {
		if err := os.Chtimes(d, old, old); err != nil {
			t.Fatal(err)
		}
	}
	present := func(when string, want bool) {
		t.Helper()
		for _, d := range dirs {
			_, err := os.Stat(d)
			if got := err == nil; got != want {
				t.Fatalf("%s: %s present %v, want %v (%v)", when, filepath.Base(d), got, want, err)
			}
		}
	}

	if n := reapDeadHostDirs(".", time.Now()); n != 0 {
		t.Fatalf("a live second daemon's directories: reaped %d, want 0", n)
	}
	present("live", true)

	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	n := reapDeadHostDirs(".", time.Now())
	if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a stopped second daemon's directories: reaped %d, want 0", n)
	}
	present("stopped", true)

	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	killed = true
	if n := reapDeadHostDirs(".", time.Now()); n != 3 {
		t.Fatalf("a killed second daemon's directories: reaped %d, want 3", n)
	}
	present("killed", false)
}

// hostSocketDirPrefixes is the name prefix of every host socket directory kind
// (hostSocketDirs, docker_hostsock.go), the list reapDeadHostDirs matches.
func hostSocketDirPrefixes() []string {
	out := make([]string, 0, len(hostSocketDirs))
	for _, k := range hostSocketDirs {
		out = append(out, k.prefix)
	}
	return out
}
