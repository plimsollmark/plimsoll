package openshell

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runtimeclass"
)

// insideCheck is the first command plimsoll sends into every sandbox at the vm tier, before
// any code: the identity lines agent-sandbox's per-pod check reads too (the kernel log's first
// line and the boot ID, runtimeclass.IdentityScript), then the guest kernel's uptime. The
// gateway runs it as the sandbox user with its own fixed environment, never the image's.
var insideCheck = []string{"sh", "-c", runtimeclass.IdentityScript + `; printf 'uptime %s\n' "$(cut -d ' ' -f 1 /proc/uptime)"`}

// insideCheckBytes bounds the check's output: three lines, the kernel line the longest (about
// 200 bytes measured under Kata 4.2.0). A larger answer fails closed.
const insideCheckBytes = 4 << 10

// insideReport is what insideCheck read in one sandbox, and how long the command took.
type insideReport struct {
	runtimeclass.Identity
	Uptime string
	Took   time.Duration
}

// parseInside reads insideCheck's three lines.
func parseInside(stdout []byte) (insideReport, bool) {
	id, rest, ok := runtimeclass.ParseIdentity(strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n"))
	if !ok || len(rest) != 1 || !strings.HasPrefix(rest[0], "uptime ") {
		return insideReport{}, false
	}
	return insideReport{Identity: id, Uptime: strings.TrimPrefix(rest[0], "uptime ")}, true
}

// proveInside holds one sandbox to the vm tier from inside, before any code runs in it, with
// three reads that cover each other's holes (private review of 2026-12-10, question 3): the
// kernel log begins with a Linux kernel's boot (not gVisor's, and not a node's log that has
// run for a while), the kernel's uptime is no longer than the time since asked, when plimsoll
// asked for the sandbox (or for its start), and its boot ID was never seen by this provider
// (a pod that shares its node's kernel repeats the node's boot ID from the second sandbox on
// that node). The runtime class is only a name each node maps to a runtime, and a smoke test
// at startup samples one node at one moment: the agent-sandbox provider found on kind
// (2026-10-18) that a class remapped after startup let a daemon sign a run at a tier the run
// did not have, and checks every pod for it (sandbox/agentsandbox/lifecycle.go proveTier).
// Without a runtime class (the docker driver, the container tier) it reads nothing.
//
// What it cannot see: a node whose root forges all three, which is not a misconfiguration but
// a hostile node, outside what a stated tier claims. A failure is a refusal, not dispatched:
// nothing of a caller's has run in the sandbox.
func (p *Provider) proveInside(ctx context.Context, b box, asked time.Time) (insideReport, error) {
	if p.cfg.RuntimeClass == "" {
		return insideReport{}, nil
	}
	start := time.Now()
	out, err := p.exec(ctx, b, insideCheck, nil, nil, insideCheckBytes, insideCheckBytes)
	took := time.Since(start)
	if err != nil {
		return insideReport{}, sandbox.NotDispatched(sandbox.RefusalEnvironment, fmt.Errorf("openshell: sandbox %s: the check from inside: %w", b.name, err))
	}
	r, ok := parseInside(out.stdout)
	if !out.exited || out.exitCode != 0 || out.stdoutTruncated || !ok {
		return insideReport{}, sandbox.NotDispatched(sandbox.RefusalEnvironment,
			fmt.Errorf("openshell: sandbox %s: the check from inside exited %d with %q", b.name, out.exitCode, truncate(out.stdout, 120)))
	}
	r.Took = took
	if err := checkInside(r, time.Since(asked), &p.boots); err != nil {
		return r, sandbox.NotDispatched(sandbox.RefusalEnvironment, fmt.Errorf("openshell: sandbox %s, runtime class %q: %w", b.name, p.cfg.RuntimeClass, err))
	}
	slog.Debug("openshell: sandbox checked from inside", "sandbox", b.name, "boot_id", r.Boot, "uptime", r.Uptime, "took", took)
	return r, nil
}

// checkInside is proveInside's judgment of one report: the kernel line, the uptime against
// sinceAsked, and the boot ID's form and freshness. A boot ID in the kernel's form is
// recorded whatever the other checks say: a kernel seen once is seen.
func checkInside(r insideReport, sinceAsked time.Duration, boots *runtimeclass.BootIDs) error {
	errs := []error{runtimeclass.CheckKernel(sandbox.IsolationVM, r.Kernel), checkOwnBoot(r.Uptime, sinceAsked)}
	if err := runtimeclass.CheckBootID(r.Boot); err != nil {
		errs = append(errs, err)
	} else if !boots.Fresh(r.Boot) {
		errs = append(errs, fmt.Errorf("the guest's boot ID %s was seen before in another sandbox: two sandboxes on one kernel, not a VM of their own", r.Boot))
	}
	return errors.Join(errs...)
}
