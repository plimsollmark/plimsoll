package openshell

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runtimeclass"
)

func kataClass(c *Config) { c.RuntimeClass = "kata-clh-runtime-rs" }

// TestEveryVMSandboxIsCheckedFromInside: at the vm tier every run's sandbox, snippet and
// project, is checked from inside before any of the run's commands is sent, once each; on the
// docker driver nothing is.
func TestEveryVMSandboxIsCheckedFromInside(t *testing.T) {
	t.Parallel()
	f, p := newFakeWith(t, kataClass)
	var mu sync.Mutex
	var order []string
	f.inside = func() string {
		mu.Lock()
		order = append(order, "inside")
		mu.Unlock()
		return kataInside()
	}
	f.run = func(e *fakeExec) error {
		mu.Lock()
		order = append(order, "command")
		mu.Unlock()
		return echoScript(e)
	}
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RunProject(context.Background(), sandbox.ProjectRequest{Steps: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := strings.Join(order, " ")
	mu.Unlock()
	if got != "inside command inside command" {
		t.Fatalf("order of the execs: %s; want each run's check before its command", got)
	}

	f, p = newFake(t)
	f.run = echoScript
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	if f.checksInside() != 0 {
		t.Fatalf("%d checks from inside on the docker driver", f.checksInside())
	}
}

// TestInsideCheckRefusesBeforeCode: each way a sandbox can fail the check is a refusal marked
// not dispatched, and no command of the run reaches the sandbox: the node's kernel (a Kata
// class mapped to runc on a node up for hours, the live values of 2026-12-10), gVisor's
// kernel, a log that is not a boot line, a boot ID seen in an earlier sandbox, a malformed
// answer.
func TestInsideCheckRefusesBeforeCode(t *testing.T) {
	t.Parallel()
	seen := freshBootID()
	for _, tc := range []struct {
		name   string
		answer func() string
		expect string
	}{
		{"a Kata class mapped to runc", func() string {
			return insideAnswer("[    0.000000] Linux version 6.6.87.2-microsoft-standard-WSL2 (x)", freshBootID(), "74669.12")
		}, "already running"},
		{"gVisor under a Kata class", func() string {
			return insideAnswer("[   0.000000] Starting gVisor...", freshBootID(), "0.40")
		}, "not a Linux kernel's boot"},
		{"a node's wrapped log", func() string { return insideAnswer("[178086.727419] eth0: link up", freshBootID(), "0.40") }, "not a Linux kernel's boot"},
		{"no kernel log readable", func() string { return insideAnswer("", freshBootID(), "0.40") }, "not a Linux kernel's boot"},
		{"a boot ID seen before", func() string { return insideAnswer(kataBootLine, seen, "0.40") }, "seen before"},
		{"no boot ID", func() string { return insideAnswer(kataBootLine, "", "0.40") }, "not a boot ID"},
		{"one line", func() string { return "kernel " + kataBootLine + "\n" }, "check from inside exited 0"},
		{"an extra line", func() string { return insideAnswer(kataBootLine, freshBootID(), "0.40") + "more\n" }, "check from inside exited 0"},
	} {
		f, p := newFakeWith(t, kataClass)
		if tc.name == "a boot ID seen before" {
			p.boots.Fresh(seen)
		}
		f.inside = tc.answer
		var ran atomic.Int32
		f.run = func(e *fakeExec) error { ran.Add(1); return echoScript(e) }
		_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		if reason, ok := sandbox.NotDispatchedReason(err); !ok || reason != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), tc.expect) {
			t.Errorf("%s: err = %v (marked %v %v), want a not-dispatched refusal mentioning %q", tc.name, err, reason, ok, tc.expect)
		}
		if n := ran.Load(); n != 0 {
			t.Errorf("%s: %d commands reached a sandbox that failed the check", tc.name, n)
		}
	}
}

// TestCheckInsideRows: the review's table of what can fool the uptime check (private review of
// 2026-12-10, question 3), one row each, against the three reads together.
func TestCheckInsideRows(t *testing.T) {
	t.Parallel()
	const linux = "[    0.000000] Linux version 6.18.35 (x)"
	node := freshBootID()
	for _, tc := range []struct {
		name   string
		reads  []insideReport // one sandbox after another, on one provider
		expect []string       // "" passes
	}{
		{"Kata mapped to runc on a node up for hours", []insideReport{{runtimeclass.Identity{Kernel: linux, Boot: node}, "74669.12", 0}}, []string{"already running"}},
		// A node that booted for the pod passes once; its second sandbox repeats the boot ID.
		{"a node booted after the create", []insideReport{{runtimeclass.Identity{Kernel: linux, Boot: node}, "3.0", 0}, {runtimeclass.Identity{Kernel: linux, Boot: node}, "4.0", 0}}, []string{"", "seen before"}},
		// lxcfs or a time namespace makes /proc/uptime the container's; the node's log is closed.
		{"a per-container uptime", []insideReport{{runtimeclass.Identity{Kernel: "", Boot: node}, "1.0", 0}}, []string{"not a Linux kernel's boot"}},
		{"a per-container uptime with the node's log readable", []insideReport{{runtimeclass.Identity{Kernel: linux, Boot: node}, "1.0", 0}, {runtimeclass.Identity{Kernel: linux, Boot: node}, "1.0", 0}}, []string{"", "seen before"}},
		{"Kata mapped to gVisor", []insideReport{{runtimeclass.Identity{Kernel: "[   0.000000] Starting gVisor...", Boot: freshBootID()}, "0.3", 0}}, []string{"not a Linux kernel's boot"}},
		// Kata VM templating: clones of one booted VM share the boot ID (and its uptime grows).
		{"Kata VM templating", []insideReport{{runtimeclass.Identity{Kernel: linux, Boot: node}, "1.0", 0}, {runtimeclass.Identity{Kernel: linux, Boot: node}, "1.5", 0}}, []string{"", "seen before"}},
		{"a VM per sandbox", []insideReport{{runtimeclass.Identity{Kernel: linux, Boot: freshBootID()}, "3.4", 0}, {runtimeclass.Identity{Kernel: linux, Boot: freshBootID()}, "3.6", 0}}, []string{"", ""}},
	} {
		var boots runtimeclass.BootIDs
		for i, r := range tc.reads {
			err := checkInside(r, 5*time.Second, &boots)
			switch want := tc.expect[i]; {
			case want == "" && err != nil:
				t.Errorf("%s, sandbox %d: %v", tc.name, i+1, err)
			case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
				t.Errorf("%s, sandbox %d: %v, want a refusal mentioning %q", tc.name, i+1, err, want)
			}
		}
	}
}

// TestVMSessionSuspendHoldsAndRecoveryEnds: on the kubernetes driver a stop deletes the pod
// and takes /tmp with it (measured 2026-12-11), so a vm session's sandbox is checked from inside
// once, at open, a suspend leaves it running and says it holds its memory, and a sweep that
// does not prove the call boundary ends the session instead of restarting the sandbox.
func TestVMSessionSuspendHoldsAndRecoveryEnds(t *testing.T) {
	t.Parallel()
	f, p := newFakeWith(t, kataClass)
	sc := &sessionScript{}
	f.run = sc.run
	got, err := p.OpenSession(context.Background(), sandbox.SessionOptions{Lifetime: time.Minute})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	s := got.(*session)
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	if f.checksInside() != 1 {
		t.Fatalf("%d checks from inside at open, want 1", f.checksInside())
	}
	holds, err := s.Suspend(context.Background())
	if err != nil || !holds {
		t.Fatalf("Suspend = %v, %v; want a suspend that holds its memory", holds, err)
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	settled(t, s)
	if f.called("StopSandbox") != 0 || f.called("StartSandbox") != 0 {
		t.Fatalf("a vm session's suspend stopped %d and started %d sandboxes; a stop there discards /tmp", f.called("StopSandbox"), f.called("StartSandbox"))
	}

	// A sweep that does not prove the boundary: the docker driver restarts the sandbox
	// (TestSessionSweepFailureRestartsTheSandbox); here the session ends.
	sc.sweep = func() int32 { return 1 }
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "2"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end after an unproven sweep")
	}
	var ended *sandbox.SessionEndedError
	if !errors.As(s.Err(), &ended) || ended.Reason != sandbox.SessionBoundaryFailed || !strings.Contains(ended.Detail, "discard the session's files") {
		t.Fatalf("the session ended with %v; want a failed boundary naming the files a restart would discard", s.Err())
	}
	if f.called("StopSandbox") != 0 || f.called("StartSandbox") != 0 {
		t.Fatalf("a recovery stopped %d and started %d sandboxes", f.called("StopSandbox"), f.called("StartSandbox"))
	}
}

// TestVMSmokeNeedsTwoKernels: at the vm tier the smoke test makes a second sandbox, whose boot
// ID must differ from the first's; two sandboxes that report one kernel fail it.
func TestVMSmokeNeedsTwoKernels(t *testing.T) {
	t.Parallel()
	for _, same := range []bool{false, true} {
		f, p := newFakeWith(t, kataClass)
		p.killWait = 500 * time.Millisecond
		s := &smokeFake{report: goodProbeReport()}
		s.report["interfaces"] = []string{"lo", "eth0"}
		f.run = s.run(t)
		if same {
			boot := freshBootID()
			f.inside = func() string { return insideAnswer(kataBootLine, boot, "0.80") }
		}
		err := p.SmokeTest(context.Background())
		switch {
		case same && (err == nil || !strings.Contains(err.Error(), "seen before")):
			t.Errorf("two sandboxes on one kernel: SmokeTest = %v, want a refusal mentioning a boot ID seen before", err)
		case !same && err != nil:
			t.Errorf("two VMs: SmokeTest = %v", err)
		case !same:
			ev := p.lastSmoke()
			if len(ev.BootIDs) != 2 || ev.BootIDs[0] == ev.BootIDs[1] || f.checksInside() != 2 {
				t.Errorf("two VMs: boot IDs %v, %d checks from inside", ev.BootIDs, f.checksInside())
			}
		}
	}
}

// TestEveryVMCreateIsHeldToTheStartAllowance: the uptime read tells a VM of its own from a
// node's kernel only while no node can have booted since the create, so at the vm tier every
// create is held to the start allowance, whatever longer deadline its caller has: a run's, a
// session's, a pool member's and the smoke test's. A create that answers past it is refused,
// and so is one that answers at once for a sandbox that stays pending past it, as a pod
// waiting for a new node does. The same create within the allowance is served, and the
// docker driver's sessions, whose tier rests on no uptime, are not held to it.
func TestEveryVMCreateIsHeldToTheStartAllowance(t *testing.T) {
	t.Parallel()
	const late, allowance = 300 * time.Millisecond, 100 * time.Millisecond
	open := func(ctx context.Context, p *Provider) error {
		s, err := p.OpenSession(ctx, sandbox.SessionOptions{Lifetime: time.Minute})
		if err == nil {
			_ = s.Close(ctx)
		}
		return err
	}
	slow := func(f *fakeGateway) { f.createDelay = late }
	pending := func(f *fakeGateway) { f.failPhase = openshellv1.SandboxPhase_SANDBOX_PHASE_PROVISIONING }
	for _, tc := range []struct {
		name      string
		class     func(*Config)
		gateway   func(*fakeGateway)
		allowance time.Duration
		create    func(context.Context, *Provider) error
		refused   bool
	}{
		{"a session", kataClass, slow, allowance, open, true},
		{"a session whose sandbox stays pending", kataClass, pending, allowance, open, true},
		{"a run", kataClass, slow, allowance, func(ctx context.Context, p *Provider) error {
			_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"})
			return err
		}, true},
		{"a pool member", kataClass, slow, allowance, func(ctx context.Context, p *Provider) error {
			s, _, err := p.makePoolMember(ctx, nil, time.Now().Add(time.Minute))
			if err == nil {
				p.discardPoolMember(s, func() {})
			}
			return err
		}, true},
		{"the smoke test", kataClass, slow, allowance, func(ctx context.Context, p *Provider) error { return p.SmokeTest(ctx) }, true},
		{"a session within the allowance", kataClass, slow, time.Minute, open, false},
		{"a session on the docker driver", nil, slow, allowance, open, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, p := newFakeWith(t, tc.class)
			tc.gateway(f)
			f.run = (&sessionScript{}).run
			p.startAllowance = tc.allowance
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := tc.create(ctx, p)
			if ctx.Err() != nil {
				t.Fatalf("the create was held only to its caller's own deadline: %v", err)
			}
			// Nothing ran, and the allowance is plimsoll's, not the caller's deadline: the
			// refusal says both, so a router may try elsewhere.
			if reason, _ := sandbox.NotDispatchedReason(err); tc.refused && (reason != sandbox.RefusalCapacity ||
				sandbox.CapacityLimitOf(err) != sandbox.CapacityProvider || errors.Is(err, context.DeadlineExceeded) ||
				!strings.Contains(err.Error(), "start allowance")) {
				t.Fatalf("err = %v (%v, %v), want a provider capacity refusal at the start allowance", err, reason, sandbox.CapacityLimitOf(err))
			}
			if !tc.refused && err != nil {
				t.Fatalf("err = %v, want it served", err)
			}
		})
	}
}
