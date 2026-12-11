package python

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// TestPythonLostCallDocker runs tests/docker_lost_call_check.py, a lost call end to end on a real docker
// session (option 3 of the lost-call design: a second client takes over and names the lost call), against
// a daemon served here on the docker provider with sessions on, kept answers on, and the dropped-answer proxy
// in front of it (clientsuite.ServeDropped): a call runs to its end on the daemon and its connection is cut
// before the answer. The check holds the sync and the async client to the same account: a second client takes
// the session over from the checkpoint store, is recovering and refuses every call before sending it (the
// audit log shows no such call), holds the kept answer with its record's digest, hands the recovering state
// on through a checkpoint saved while recovering, and after resolving carries the chain on with the lost
// command run once. Skips in -short mode and without docker or its images; fails instead under
// SANDBOX_TEST_REQUIRE_DOCKER=1, which `make docker-suite` sets.
func TestPythonLostCallDocker(t *testing.T) {
	t.Parallel()
	skip := func(format string, args ...any) {
		t.Helper()
		if os.Getenv("SANDBOX_TEST_REQUIRE_DOCKER") == "1" {
			t.Fatalf("docker coverage was required (SANDBOX_TEST_REQUIRE_DOCKER=1) but its infrastructure is missing: "+format, args...)
		}
		t.Skipf(format, args...)
	}
	if testing.Short() {
		skip("skipping the docker lost call check in -short mode")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		skip("docker not available")
	}
	// The client's own environment, with h11: the check makes real calls.
	python, _, problem := lockedPython(t)
	if problem != "" {
		skip("%s", problem)
	}
	if out, err := exec.Command(python, "-c", "import sys; sys.exit(sys.version_info < (3, 10))").CombinedOutput(); err != nil {
		skip("the client's environment is older than Python 3.10: %v %s", err, out)
	}
	d := sandbox.DefaultDocker("")
	d.ProjectImage = "plimsoll/sandbox-python:latest" // the cells are Python
	d.Runtime = os.Getenv("SANDBOX_DOCKER_RUNTIME")
	d.Seccomp = os.Getenv("SANDBOX_DOCKER_SECCOMP")
	for _, img := range []string{d.Image, d.ProjectImage} {
		if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
			skip("image %s is not present (run `make docker-images`)", img)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := (sandbox.Provider{Sandbox: d}).EnsureReady(ctx); err != nil {
		t.Fatalf("docker provider not ready: %v", err)
	}
	// Registered before the daemons are served, so it runs after they close: whatever
	// session a case left open, pass or fail, is closed and its container removed. A
	// session left open goes idle, the daemon pauses its container, and a paused container
	// outlived this test with the docker exec attached to it until 2026-11-20 (the check's
	// first case never closed its session); the docker suites now fail on such a container
	// (suiterun leftovers).
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Minute)
		defer dcancel()
		if err := d.Drain(dctx); err != nil {
			t.Errorf("draining the docker sandbox: %v", err)
		}
	})
	dir := t.TempDir()

	const token = "docker-lost-call-check-token"
	auditPath := filepath.Join(dir, "audit.jsonl")
	audit, err := os.Create(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	svc := rpc.NewSandboxService(d)
	svc.Logger = slog.New(slog.NewJSONHandler(audit, nil))
	svc.Sessions = clientsuite.KeptAnswers(rpc.SessionConfig{MaxSessions: 8, Lifetime: 10 * time.Minute, IdleTimeout: 2 * time.Minute})
	url := clientsuite.ServeDropped(t, svc, frameworkDockerToken(token))

	cmd := exec.Command(python, "-B", "-m", "unittest", "tests.docker_lost_call_check", "-v")
	cmd.Env = append(os.Environ(),
		"PLIMSOLL_DOCKER_LOSTCALL_URL="+url,
		"PLIMSOLL_DOCKER_LOSTCALL_TOKEN="+token,
		"PLIMSOLL_DOCKER_AUDIT_LOG="+auditPath,
		"PLIMSOLL_DOCKER_REQUIRED=1",
		"PYTHONPATH=src",
		"PYTHONDONTWRITEBYTECODE=1",
	)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("python3 -m unittest tests.docker_lost_call_check: %v", err)
	}
	if pythonSkip.Match(out) {
		t.Fatal("the docker lost call check skipped a case; under this test every case must run")
	}
}
