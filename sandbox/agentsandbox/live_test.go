package agentsandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// liveProvider is the provider for a real cluster, built by FromEnv from the variables
// plimsolld reads (SANDBOX_AGENTSANDBOX_* and the shared ones); the test skips unless
// AGENTSANDBOX_LIVE=1. Free, but it needs a cluster with agent-sandbox, a warm pool and a
// template that passes the read-back (docs/agentsandbox.md), and a route to the pods'
// addresses. AGENTSANDBOX_TIER is the tier the operator expects (vm, kernel or container),
// stated outside the provider so the test does not take the provider's own reading as
// its answer.
func liveProvider(t *testing.T) *Provider {
	t.Helper()
	if os.Getenv("AGENTSANDBOX_LIVE") != "1" {
		t.Skip("set AGENTSANDBOX_LIVE=1, AGENTSANDBOX_TIER and the SANDBOX_AGENTSANDBOX_* settings to run against a cluster")
	}
	built, err := FromEnv(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	p := built.Sandbox.(*Provider)
	if err := p.Preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := sandbox.ParseIsolationClass(os.Getenv("AGENTSANDBOX_TIER"))
	if want != sandbox.IsolationVM && want != sandbox.IsolationKernel && want != sandbox.IsolationContainer {
		t.Fatalf("AGENTSANDBOX_TIER is %q; set vm, kernel or container", os.Getenv("AGENTSANDBOX_TIER"))
	}
	if p.IsolationClass() != want {
		t.Fatalf("the provider reads tier %s, and the cluster was set up for %s", p.IsolationClass(), want)
	}
	return p
}

func TestRunsLive(t *testing.T) {
	p := liveProvider(t)
	ctx := context.Background()
	tier := p.IsolationClass()

	start := time.Now()
	res, err := p.RunJavaScript(ctx, sandbox.Request{Code: `
const fs = require("fs");
console.log(JSON.stringify({
  sum: 1 + 1, uid: process.getuid(), gid: process.getgid(),
  env: Object.keys(process.env).sort(),
  status: fs.readFileSync("/proc/self/status", "utf8").split("\n").filter(l => /^(CapEff|NoNewPrivs|Groups)/.test(l)),
  resolv: fs.readFileSync("/etc/resolv.conf", "utf8"),
  token: fs.existsSync("/var/run/secrets/kubernetes.io/serviceaccount/token"),
}));`, MinimumIsolation: tier, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("snippet in %s: exit %d, tier %s, stdout %s stderr %q", time.Since(start).Round(time.Millisecond), res.ExitCode, res.Isolation, res.Stdout, res.Stderr)
	var got struct {
		Sum, UID, GID int
		Env           []string
		Status        []string
		Resolv        string
		Token         bool
	}
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("stdout %q: %v", res.Stdout, err)
	}
	if got.Sum != 2 || got.UID != guestUID || got.GID != guestUID || got.Token || res.Isolation != tier {
		t.Fatalf("snippet %+v", got)
	}
	for _, l := range got.Status {
		if strings.HasPrefix(l, "CapEff") && !strings.HasSuffix(l, "0000000000000000") || strings.HasPrefix(l, "NoNewPrivs") && !strings.HasSuffix(l, "1") {
			t.Fatalf("guest status %v", got.Status)
		}
	}

	egress, err := p.RunJavaScript(ctx, sandbox.Request{Code: `
const net = require("net");
const s = net.connect({host: "1.1.1.1", port: 443, timeout: 3000});
s.on("connect", () => { console.log("connected"); process.exit(0); });
s.on("timeout", () => { console.log("timeout"); process.exit(0); });
s.on("error", e => { console.log("error " + e.code); process.exit(0); });`, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("egress: %q", egress.Stdout)
	if strings.Contains(egress.Stdout, "connected") {
		t.Fatal("the guest reached 1.1.1.1")
	}

	start = time.Now()
	pr, err := p.RunProject(ctx, sandbox.ProjectRequest{
		Files: []sandbox.File{{Path: "main.js", Content: `require("fs").writeFileSync("out.txt", "made by " + process.getuid()); console.log("ran")`}},
		Steps: []string{"node main.js"}, Artifacts: []string{"out.txt"}, Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("project in %s: %s %q steps %+v", time.Since(start).Round(time.Millisecond), pr.Outcome, pr.Detail, pr.Steps)
	if pr.Outcome != sandbox.ProjectOutcomeCompleted || len(pr.Steps) != 1 || pr.Steps[0].ExitCode != 0 ||
		len(pr.Artifacts) != 1 || string(pr.Artifacts[0].Content) != "made by "+strconv.Itoa(guestUID) {
		t.Fatalf("project %+v", pr)
	}

	if above, ok := map[sandbox.IsolationClass]sandbox.IsolationClass{sandbox.IsolationContainer: sandbox.IsolationKernel, sandbox.IsolationKernel: sandbox.IsolationVM}[tier]; ok {
		// A caller's floor above the cluster's tier is refused before any pod is claimed.
		_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1", MinimumIsolation: above, Timeout: 5 * time.Second})
		if reason, ok := sandbox.NotDispatchedReason(err); !errors.Is(err, sandbox.ErrInsufficientIsolation) || !ok || reason != sandbox.RefusalIsolation {
			t.Fatalf("a %s floor on the %s tier: %v", above, tier, err)
		}
	}

	hung, err := p.RunJavaScript(ctx, sandbox.Request{Code: `setInterval(() => {}, 1000)`, Timeout: 8 * time.Second})
	if err != nil || !hung.TimedOut {
		t.Fatalf("a hung snippet: timed out %v, %v", hung.TimedOut, err)
	}

	dctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := p.Drain(dctx); err != nil {
		t.Fatal(err)
	}
	if n, err := p.ReconcileOrphans(ctx); err != nil || n != 0 {
		t.Fatalf("reconcile: %d, %v", n, err)
	}
}

// TestSmokeLive runs the startup smoke test against the cluster and logs what it
// measured; on a failure it logs the boundary report it judged.
func TestSmokeLive(t *testing.T) {
	p := liveProvider(t)
	defer drained(t, p)
	if err := p.SmokeTest(context.Background()); err != nil {
		peer, perr := p.claimSandbox(context.Background(), smokeTimeout)
		if peer.claim != "" {
			defer p.deleteLater(context.Background(), peer)
		}
		if perr != nil {
			t.Fatalf("%v\nthe peer for the boundary report: %v", err, perr)
		}
		ev, berr := p.smokeBoundary(context.Background(), p.IsolationClass(), claims.Start(), peer)
		b, _ := json.MarshalIndent(ev, "", "  ")
		t.Fatalf("%v\nboundary report (%v):\n%s", err, berr, b)
	}
	b, err := json.MarshalIndent(p.lastSmoke(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("smoke evidence:\n%s", b)
	// The smoke test pinned the template it proved; past the check's cache, a fresh read of
	// the same template must still match it, or every later run would be refused.
	// fixed-wait: the wait is the thing under test: past the check's cache, so the next Preflight reads the template again
	time.Sleep(preflightTTL + time.Second)
	if err := p.Preflight(context.Background()); err != nil {
		t.Fatalf("the proven template, read again: %v", err)
	}
}

// TestRedirectRefusedLive makes, on a real cluster, the redirect each pod's own key is
// there to stop: plimsolld's connection for a freshly claimed pod B goes to another
// claimed pod A's terminator instead (here by the dialer, standing in for a rewritten
// route), which answers with A's own valid certificate from the cluster's issuer. The run
// must be refused before anything is sent, marked not dispatched, naming B's identity;
// A, dialed as itself afterwards, must still answer, so the refusal was the identity's.
func TestRedirectRefusedLive(t *testing.T) {
	p := liveProvider(t)
	defer drained(t, p)
	ctx := context.Background()
	a, err := p.claimSandbox(ctx, time.Minute)
	if a.claim != "" {
		defer p.deleteLater(ctx, a)
	}
	if err != nil {
		t.Fatal(err)
	}
	p.dialAddr = func(string) string { return net.JoinHostPort(a.ip, strconv.Itoa(frontPort)) }
	_, err = p.RunJavaScript(ctx, sandbox.Request{Code: `console.log("this must never run")`, MinimumIsolation: p.IsolationClass(), Timeout: 20 * time.Second})
	reason, marked := sandbox.NotDispatchedReason(err)
	if !marked || reason != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "another pod's") {
		t.Fatalf("the redirected run: %v (marked %t, %s); want it refused, not dispatched, as another pod's certificate", err, marked, reason)
	}
	t.Logf("refused: %v", err)
	if err := p.proveTier(ctx, a); err != nil {
		t.Fatalf("pod A, dialed as itself after the refusal: %v", err)
	}
}

// TestGuardRefusesAMountOfItsOwnLive runs, as a caller's snippet on a real cluster, the two
// attempts of the no-execute question (a program copied into /work and started from there; a
// user and mount namespace of the code's own, a fresh tmpfs mounted in it, a program copied there
// and started), and requires the second refused at its first step: behind the guest guard no
// namespace is made, under every runtime class, gVisor's included, where nothing else refuses it.
// The first is recorded, not judged: an emptyDir volume carries no no-execute mark, so on this
// provider a caller's program may start from /work.
func TestGuardRefusesAMountOfItsOwnLive(t *testing.T) {
	p := liveProvider(t)
	defer drained(t, p)
	res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: `
const cp = require("child_process");
const run = s => { const r = cp.spawnSync("sh", ["-c", s], { encoding: "utf8", timeout: 10000 }); return { exit: r.status, out: (r.stdout + r.stderr).trim() }; };
console.log(JSON.stringify({
  work: run("cp /bin/busybox /work/echo && /work/echo ran"),
  ownMount: run("unshare -Urm sh -c 'mount -t tmpfs none /mnt && cp /bin/busybox /mnt/echo && /mnt/echo ran'"),
}));`, MinimumIsolation: p.IsolationClass(), Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Work, OwnMount struct {
			Exit int
			Out  string
		}
	}
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("exit %d, unparseable %q (stderr %q): %v", res.ExitCode, res.Stdout, res.Stderr, err)
	}
	t.Logf("tier %s: a program in /work: exit %d %q; a mount of its own: exit %d %q", res.Isolation, got.Work.Exit, got.Work.Out, got.OwnMount.Exit, got.OwnMount.Out)
	if got.OwnMount.Exit == 0 || strings.Contains(got.OwnMount.Out, "ran") || !strings.Contains(got.OwnMount.Out, "unshare") {
		t.Fatalf("the code made a namespace of its own, or failed elsewhere than at unshare: exit %d %q", got.OwnMount.Exit, got.OwnMount.Out)
	}
}

// TestFreshPodEgressLive runs a snippet on a freshly claimed pod. A pod the warm pool has
// just made can connect out before its network policy takes hold (live on kind with kindnet,
// 2026-12-11), and the policy objects read back then as they do once it holds. With
// AGENTSANDBOX_EGRESS_OPEN=1 the operator has stopped the cluster's enforcement of network
// policies and left the objects as they were, which is that state: the run must be refused,
// not dispatched, by the pod's tier check, naming the connections that left the pod. Without
// it the pod's attempts go unanswered and the snippet runs.
func TestFreshPodEgressLive(t *testing.T) {
	p := liveProvider(t)
	defer drained(t, p)
	res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: `console.log("ran")`, MinimumIsolation: p.IsolationClass(), Timeout: 20 * time.Second})
	if os.Getenv("AGENTSANDBOX_EGRESS_OPEN") != "1" {
		if err != nil || strings.TrimSpace(res.Stdout) != "ran" {
			t.Fatalf("a pod whose policy holds: %+v, %v", res, err)
		}
		return
	}
	reason, marked := sandbox.NotDispatchedReason(err)
	if !marked || reason != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "connections left the pod") || res.Stdout != "" {
		t.Fatalf("a pod with egress open: stdout %q, %v (marked %t, %s); want it refused, not dispatched, by its egress attempts", res.Stdout, err, marked, reason)
	}
	t.Logf("refused: %v", err)
}
