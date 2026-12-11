package typescript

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

// TestTypeScriptLostCallDocker runs test/docker/lost-call.docker.ts, a lost call end to end on a real
// docker session (option 3 of the lost-call design: a second client takes over and names the lost call),
// through the TypeScript client, against a daemon served here on the docker provider with sessions on, kept
// answers on, and the dropped-answer proxy in front of it (clientsuite.ServeDropped), as the Go and Python
// clients' checks are (docker/lost_call_docker_test.go, clients/python/lost_call_docker_test.go). The
// script runs under node's own TypeScript support, so it needs node and the docker images, nothing else.
// Skips in -short mode and without node, docker or its images; fails instead under
// SANDBOX_TEST_REQUIRE_DOCKER=1, which `make docker-suite` sets.
func TestTypeScriptLostCallDocker(t *testing.T) {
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
	node, err := exec.LookPath("node")
	if err != nil {
		skip("node is not installed")
	}
	if out, err := exec.Command(node, "-e", "process.exit(process.features.typescript ? 0 : 1)").CombinedOutput(); err != nil {
		skip("this node cannot run TypeScript directly (needs >= 22.18): %v %s", err, out)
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
	// Registered before the daemon is served, so it runs after it closes: a session a failed check left
	// open is removed with its container (a paused container outlived such a test until 2026-11-20).
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Minute)
		defer dcancel()
		if err := d.Drain(dctx); err != nil {
			t.Errorf("draining the docker sandbox: %v", err)
		}
	})

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := os.Create(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	svc := rpc.NewSandboxService(d)
	svc.Logger = slog.New(slog.NewJSONHandler(audit, nil))
	svc.Sessions = clientsuite.KeptAnswers(rpc.SessionConfig{MaxSessions: 4, Lifetime: 10 * time.Minute, IdleTimeout: 2 * time.Minute})
	url := clientsuite.ServeDropped(t, svc, clientsuite.ReattachVerifier())

	cmd := exec.Command(node, "--test", "--test-reporter=spec", "test/docker/lost-call.docker.ts")
	cmd.Env = append(os.Environ(),
		"PLIMSOLL_DOCKER_LOSTCALL_URL="+url,
		"PLIMSOLL_DOCKER_LOSTCALL_TOKEN="+clientsuite.ReattachToken,
		"PLIMSOLL_DOCKER_AUDIT_LOG="+auditPath,
	)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("node --test test/docker/lost-call.docker.ts: %v", err)
	}
}
