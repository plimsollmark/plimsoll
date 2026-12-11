package docker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// lostCallDocker is the daemon of the lost call checks: a real docker session provider behind
// clientsuite.ServeDropped, and a client of it. It skips as the docker suite does.
func lostCallDocker(t *testing.T) (context.Context, *client.Remote) {
	t.Helper()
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
	t.Cleanup(cancel)
	if err := (sandbox.Provider{Sandbox: d}).EnsureReady(ctx); err != nil {
		t.Fatalf("docker provider not ready: %v", err)
	}
	// Registered before the daemon is served, so it runs after it closes: a session a failed check left
	// open is removed with its container.
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Minute)
		defer dcancel()
		if err := d.Drain(dctx); err != nil {
			t.Errorf("draining the docker sandbox: %v", err)
		}
	})
	svc := clientsuite.Quiet(rpc.NewSandboxService(d))
	svc.Sessions = clientsuite.KeptAnswers(rpc.SessionConfig{MaxSessions: 4, Lifetime: 10 * time.Minute, IdleTimeout: 2 * time.Minute})
	url := clientsuite.ServeDropped(t, svc, clientsuite.ReattachVerifier())
	remote, err := client.New(url, client.WithToken(clientsuite.ReattachToken), client.WithDaemonName("docker-lost-call"))
	if err != nil {
		t.Fatal(err)
	}
	return ctx, remote
}

func lostCallCell(code string) sandbox.CellRequest {
	return sandbox.CellRequest{Language: sandbox.LanguagePython, Code: code}
}

// TestGoLostCallDocker is a lost call end to end on a real docker session, through the Go client: a call
// the daemon has dispatched and finished, whose answer never reaches the client because a proxy in front of
// the daemon cuts the connection (clientsuite.ServeDropped). A second client attaches from the checkpoint
// saved before the call, naming the lost call's request digest, and the test holds it to what option 3 of
// the lost-call design says:
//
//   - the session is recovering, and every call is refused before it is sent (the same not-dispatched
//     refusal for the lost call's repeat and for another call), which the sandbox's own file shows: the
//     lost command ran once;
//   - the kept answer came back and its digest is the lost record's (checked here again, apart from the
//     client's own check, and against the output the command printed);
//   - saving a checkpoint does not resolve it, and a checkpoint saved while recovering makes a third
//     client recovering too, with the request digest alone;
//   - after ResolveLostCall calls go on, the chain continues from the lost record, the file still holds one
//     line (the lost call was never run twice), and the daemon's count at close matches.
//
// Skips in -short mode and without docker or its images; fails instead under SANDBOX_TEST_REQUIRE_DOCKER=1,
// which `make docker-suite` sets.
func TestGoLostCallDocker(t *testing.T) {
	ctx, remote := lostCallDocker(t)
	cell := lostCallCell

	a, err := remote.OpenSession(ctx, client.SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunCell(ctx, cell("x = 1")); err != nil {
		t.Fatal(err)
	}
	cp, err := a.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	// The call that is lost: the daemon runs it to its end, the client never hears.
	lostCode := "open('/work/lost.log', 'a').write('ran\\n')\nprint('lost-output-7431')"
	if _, err := a.RunCell(client.NewTraceContext(ctx, clientsuite.DropAnswerTrace), cell(lostCode)); err == nil {
		t.Fatal("a dropped answer arrived")
	}
	lost := a.LostRequestSHA256()
	if lost == "" {
		t.Fatal("the stopped session names no lost call")
	}
	// The worker is gone; the next one has only the checkpoint from before the call.
	b, err := remote.AttachSession(ctx, cp, client.AttachOptions{LostRequestSHA256: lost})
	if err != nil {
		t.Fatalf("the takeover across the lost call: %v", err)
	}
	// Whatever happens, the session is closed (a no-op once closed) so no container is left.
	t.Cleanup(func() { _, _ = b.Close(context.Background()) })

	lc := b.LostCall()
	if lc == nil || lc.Record == nil || lc.RequestSHA256 != lost || lc.Record.RequestSHA256 != lost {
		t.Fatalf("the session is not recovering from the lost call: %+v", lc)
	}
	if lc.Record.Sequence != cp.Calls+1 || lc.Record.PreviousSHA256 != cp.LastRecordSHA256 {
		t.Fatalf("the lost record does not follow the checkpoint: %+v", lc.Record)
	}
	// The kept answer: present, the lost call's own, its digest the record's, and the real output.
	if lc.Answer == nil {
		t.Fatal("the daemon kept no answer for the lost call")
	}
	if lc.Answer.GetRecord().GetRecordSha256() != lc.Record.SHA256 {
		t.Fatalf("the kept answer carries another record than the lost call's")
	}
	// The result digest, recomputed from the answer's own bytes (the client did so at the attach).
	if err := record.CheckLostAnswer(lc.Answer, lc.Answer.GetRecord()); err != nil {
		t.Fatalf("the kept answer does not match its record: %v", err)
	}
	if got := string(lc.Answer.GetCell().GetStdout()); !strings.Contains(got, "lost-output-7431") {
		t.Fatalf("the kept answer is not the lost call's output: %q", got)
	}

	// Recovering: every call is refused before it is sent, the repeat included.
	for _, code := range []string{lostCode, "w = 0"} {
		_, err := b.RunCell(ctx, cell(code))
		if reason, marked := sandbox.NotDispatchedReason(err); !errors.Is(err, client.ErrRecovering) || !marked || reason != sandbox.RefusalRequest {
			t.Fatalf("a call while recovering: %v (marked %v, %v)", err, marked, reason)
		}
	}
	if _, err := b.Checkpoint(); err != nil || b.LostCall() == nil {
		t.Fatalf("saving a checkpoint: %v; still recovering: %v", err, b.LostCall() != nil)
	}

	b.ResolveLostCall()
	if b.LostCall() != nil {
		t.Fatal("still recovering after ResolveLostCall")
	}
	res, err := b.RunCell(ctx, cell("print(open('/work/lost.log').read().count('ran'))"))
	if err != nil {
		t.Fatalf("a call after the session was resolved: %v", err)
	}
	if strings.TrimSpace(res.Stdout) != "1" {
		t.Fatalf("the lost command ran %q times in the sandbox, want once", strings.TrimSpace(res.Stdout))
	}
	if res.Record.Sequence != lc.Record.Sequence+1 || res.Record.PreviousSHA256 != lc.Record.SHA256 {
		t.Fatalf("the chain does not continue from the lost record: %+v", res.Record)
	}
	sum, err := b.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Calls != res.Record.Sequence || sum.LastRecordSHA256 != res.Record.SHA256 {
		t.Fatalf("the daemon's count at close: %+v, the last record %+v", sum, res.Record)
	}
}

// TestGoCutRequestDocker is the opposite case, on a real docker session: the proxy cuts the connection
// while the call is being sent (clientsuite.CutRequestTrace), so the daemon never dispatches it. The client
// cannot tell this from a lost answer, so it names the call at the takeover as it would for the other
// case; the daemon's head still equals the checkpoint, so (docs/sessions.md, "A call whose answer was
// lost") the attach is an ordinary one: the session is not recovering, no lost call is returned, the
// sandbox's file shows the call never ran, the repeat is safe and runs once, and the chain continues from
// the checkpoint's last record.
func TestGoCutRequestDocker(t *testing.T) {
	ctx, remote := lostCallDocker(t)
	cell := lostCallCell

	a, err := remote.OpenSession(ctx, client.SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunCell(ctx, cell("x = 1")); err != nil {
		t.Fatal(err)
	}
	cp, err := a.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	code := "open('/work/cut.log', 'a').write('ran\\n')\nprint('cut-output-5528')"
	if _, err := a.RunCell(client.NewTraceContext(ctx, clientsuite.CutRequestTrace), cell(code)); err == nil {
		t.Fatal("a cut request was answered")
	}
	lost := a.LostRequestSHA256()
	if lost == "" {
		t.Fatal("the stopped session names no lost call")
	}
	b, err := remote.AttachSession(ctx, cp, client.AttachOptions{LostRequestSHA256: lost})
	if err != nil {
		t.Fatalf("the takeover after a call that never arrived: %v", err)
	}
	t.Cleanup(func() { _, _ = b.Close(context.Background()) })
	if lc := b.LostCall(); lc != nil {
		t.Fatalf("recovering from a call the daemon never received: %+v", lc)
	}
	// The repeat: safe, and the first run of that command.
	res, err := b.RunCell(ctx, cell(code))
	if err != nil {
		t.Fatalf("the repeat of a call that never ran: %v", err)
	}
	if !strings.Contains(res.Stdout, "cut-output-5528") {
		t.Fatalf("the repeat's output: %q", res.Stdout)
	}
	if res.Record.Sequence != cp.Calls+1 || res.Record.PreviousSHA256 != cp.LastRecordSHA256 {
		t.Fatalf("the chain does not continue from the checkpoint: %+v", res.Record)
	}
	n, err := b.RunCell(ctx, cell("print(open('/work/cut.log').read().count('ran'))"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(n.Stdout) != "1" {
		t.Fatalf("the command ran %q times in the sandbox, want once (the repeat only)", strings.TrimSpace(n.Stdout))
	}
	sum, err := b.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Calls != n.Record.Sequence || sum.LastRecordSHA256 != n.Record.SHA256 {
		t.Fatalf("the daemon's count at close: %+v, the last record %+v", sum, n.Record)
	}
}
