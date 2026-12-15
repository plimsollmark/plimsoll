package openshell

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// remapClass is the runtime class TestRemappedClassRefusedLive creates and remaps: a name the
// provider accepts as the vm tier (runtimeclass's table), which no kata-deploy release installs.
const remapClass = "kata"

// TestRemappedClassRefusedLive: openshell-vm-1. A runtime class is only a name each node maps
// to a runtime, so a class that passed the startup smoke test can be remapped afterwards; the
// check from inside before every run's and session's code (proveInside) is what refuses it.
// The test creates the class kata with the configured class's handler, starts a provider on
// it (the smoke test passes, two VMs), records what the check costs per sandbox, then remaps
// kata to runc and requires the next run and session open refused, not dispatched, with no
// code run. It needs kubectl and OPENSHELL_KUBE_CONTEXT, the cluster the gateway's kubernetes
// driver creates pods in; it changes only the class kata, and deletes it at the end.
//
// On the docker driver (no runtime class) it requires instead that the check reads nothing.
func TestRemappedClassRefusedLive(t *testing.T) {
	base := liveProvider(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if base.cfg.RuntimeClass == "" {
		if err := base.Preflight(ctx); err != nil {
			t.Fatal(err)
		}
		b, err := base.create(ctx)
		if err != nil {
			t.Fatal(err)
		}
		base.deleteLater(ctx, b)
		if b.inside != (insideReport{}) {
			t.Fatalf("the docker driver's sandbox was checked from inside: %+v", b.inside)
		}
		t.Log("docker driver: no check from inside, as required (the container tier claims no kernel of its own)")
		return
	}
	kctx := os.Getenv("OPENSHELL_KUBE_CONTEXT")
	if kctx == "" {
		t.Fatal("with SANDBOX_OPENSHELL_RUNTIME_CLASS set the remap test needs OPENSHELL_KUBE_CONTEXT, the kubectl context of the gateway's cluster")
	}
	kubectl := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "kubectl", append([]string{"--context", kctx}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kubectl %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if out := kubectl("", "get", "runtimeclass", remapClass, "--ignore-not-found", "-o", "name"); out != "" {
		t.Fatalf("the cluster already has a runtime class %s; the test creates and deletes its own", remapClass)
	}
	handler := kubectl("", "get", "runtimeclass", base.cfg.RuntimeClass, "-o", "jsonpath={.handler}")
	apply := func(h string) {
		kubectl(`apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: `+remapClass+`
  labels:
    openshell.ai/sandbox-attachable: "true"
    openshell.ai/sandbox-attachable-workspace: default
handler: `+h+"\n", "apply", "-f", "-")
	}
	t.Cleanup(func() {
		out, err := exec.Command("kubectl", "--context", kctx, "delete", "runtimeclass", remapClass, "--ignore-not-found").CombinedOutput()
		if err != nil {
			t.Errorf("deleting the runtime class %s: %v: %s", remapClass, err, out)
		}
	})
	apply(handler)

	p := liveProvider(t, func(c *Config) { c.RuntimeClass = remapClass })
	if err := (sandbox.Provider{Sandbox: p}).EnsureReady(ctx); err != nil {
		t.Fatalf("the smoke test under %s mapped to %s: %v", remapClass, handler, err)
	}
	ev := p.lastSmoke()
	t.Logf("smoke test passed under %s (handler %s): boot IDs %v, check from inside %v", remapClass, handler, ev.BootIDs, ev.InsideTook)
	var took []time.Duration
	for i := 0; i < 3; i++ {
		b, err := p.create(ctx)
		if err != nil {
			t.Fatalf("sandbox %d under %s: %v", i+1, remapClass, err)
		}
		p.deleteLater(ctx, b)
		took = append(took, b.inside.Took)
		t.Logf("sandbox %d: kernel %q, boot %s, uptime %s s, the check took %v", i+1, b.inside.Kernel, b.inside.Boot, b.inside.Uptime, b.inside.Took)
	}
	res, err := p.RunJavaScript(ctx, sandbox.Request{Code: `console.log("ran")`, Timeout: 10 * time.Second})
	if err != nil || strings.TrimSpace(res.Stdout) != "ran" {
		t.Fatalf("a run before the remap: %q, %v", res.Stdout, err)
	}

	// The remap: the class keeps its name and labels, its handler is now runc. A
	// RuntimeClass's handler cannot be changed in place, so it is deleted and created again.
	kubectl("", "delete", "runtimeclass", remapClass)
	apply("runc")
	t.Logf("remapped %s to runc", remapClass)

	res, err = p.RunJavaScript(ctx, sandbox.Request{Code: `console.log("ran")`, Timeout: 10 * time.Second})
	reason, marked := sandbox.NotDispatchedReason(err)
	if err == nil || !marked || reason != sandbox.RefusalEnvironment || strings.Contains(res.Stdout, "ran") {
		t.Fatalf("a run under %s remapped to runc: stdout %q, err %v (marked %v %v); want a refusal before code", remapClass, res.Stdout, err, marked, reason)
	}
	t.Logf("run refused before code: %v", err)
	_, err = p.OpenSession(ctx, sandbox.SessionOptions{Lifetime: time.Minute})
	reason, marked = sandbox.NotDispatchedReason(err)
	if err == nil || !marked || reason != sandbox.RefusalEnvironment {
		t.Fatalf("a session under %s remapped to runc: err %v (marked %v %v); want a refusal before code", remapClass, err, marked, reason)
	}
	t.Logf("session refused before code: %v", err)
	t.Logf("the check from inside took %v per sandbox (three sandboxes under Kata)", took)
}
