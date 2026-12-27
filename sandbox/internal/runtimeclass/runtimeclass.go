// Package runtimeclass is what plimsoll knows of Kubernetes runtime classes, shared by the
// providers that run code in a pod: agent-sandbox (sandbox/agentsandbox), which reads a
// class's handler from the API server, and OpenShell's kubernetes driver
// (sandbox/openshell), which can only name a class and read the name back. It holds the
// tier each runtime plimsoll has run claims, and the check from inside a guest that the
// kernel it sees is the one that runtime brings: a class is only a name in a node's
// configuration, which can map any name to any runtime.
package runtimeclass

import (
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// handlerTiers are the runtimes plimsoll has run, and the tier each one claims: runsc
// (gVisor) the kernel tier, runc the container tier, and Kata Containers' Cloud Hypervisor
// shims, as kata-deploy 4.2.0 names them for the Go runtime and for runtime-rs, the vm tier
// (each pod its own VM and kernel; run on kind, 2026-10-18), and kata, the handler of AKS
// Pod Sandboxing's kata-vm-isolation class (Kata on Cloud Hypervisor over Hyper-V; run on
// AKS, 2026-10-18). kata is a generic name another cluster may map to another Kata shim;
// the check from inside the guest holds that one to the vm tier the same way. Any other
// runtime is refused until plimsoll has tested it: Kata's QEMU shims never started a pod on
// kind (the agent in the VM did not answer within the shim's 10 s). kata-deploy names each
// runtime class after its handler, so the same names serve a provider that sees only a
// class's name.
var handlerTiers = map[string]sandbox.IsolationClass{
	"runsc":               sandbox.IsolationKernel,
	"runc":                sandbox.IsolationContainer,
	"kata":                sandbox.IsolationVM,
	"kata-clh":            sandbox.IsolationVM,
	"kata-clh-runtime-rs": sandbox.IsolationVM,
}

// Tiers returns a copy of the table: each runtime plimsoll has run and the tier it claims.
// A provider may add to its copy (an operator's own gVisor handlers); the table itself is
// never written.
func Tiers() map[string]sandbox.IsolationClass { return maps.Clone(handlerTiers) }

// Tier is the tier name claims in the table, and whether the table has it.
func Tier(name string) (sandbox.IsolationClass, bool) {
	t, ok := handlerTiers[name]
	return t, ok
}

// gvisorBoot is the first line of gVisor's kernel log, as its Sentry writes it at boot.
var gvisorBoot = regexp.MustCompile(`^\[ *0\.000000\] Starting gVisor\.\.\.$`)

// linuxBoot is the first line a Linux kernel writes to its log at boot.
var linuxBoot = regexp.MustCompile(`^\[ *0\.000000\] Linux version \S+ `)

// CheckKernel holds the kernel tier to gVisor's own kernel log, and the vm tier to a Linux
// kernel's boot line, dmesg being the first line of the kernel log as the guest read it.
// Under gVisor an unprivileged guest reads gVisor's log, and under runc the host's is
// refused (kernel.dmesg_restrict). The line must be gVisor's boot line exactly: a host's
// log can name gVisor too (live on kind, a runc pod read the host's "Killed process
// (gvisor_sentry)"). Under Kata the guest reads its VM's log, which begins with that
// kernel's boot; so can a runc pod on a host that lets anyone read its log and whose log
// has not yet wrapped, which is why the vm tier also needs a check that the kernel is not
// the node's (each provider makes its own, from what it can see). Like docker's runtime
// banner this is not attestation, but a class that names one runtime and a guest that sees
// another kernel is refused rather than reported.
func CheckKernel(tier sandbox.IsolationClass, dmesg string) error {
	switch {
	case tier == sandbox.IsolationKernel && !gvisorBoot.MatchString(dmesg):
		return fmt.Errorf("the runtime class claims gVisor (the kernel tier) but the guest's kernel log begins %q, not gVisor's", Truncate(dmesg, 120))
	case tier == sandbox.IsolationVM && !linuxBoot.MatchString(dmesg):
		return fmt.Errorf("the runtime class is Kata's but the guest's kernel log begins %q, not a Linux kernel's boot", Truncate(dmesg, 120))
	}
	return nil
}

// IdentityScript is the start of the first command a provider sends into a fresh sandbox
// before any code, as a POSIX shell script: two lines, "kernel " and the first line of the
// kernel log as the guest reads it (empty when it cannot), then "boot " and the guest
// kernel's boot ID. agent-sandbox (proveTier) and OpenShell (proveInside) both start their
// check with it and read it with ParseIdentity, each appending what its own check needs.
const IdentityScript = `printf 'kernel %s\n' "$(dmesg 2>/dev/null | head -n 1)"; printf 'boot %s\n' "$(cat /proc/sys/kernel/random/boot_id)"`

// Identity is what IdentityScript reads in a guest.
type Identity struct {
	Kernel string // the kernel log's first line, empty when the guest cannot read it
	Boot   string // the guest kernel's boot ID
}

// ParseIdentity reads IdentityScript's two lines from the start of lines and returns them and
// the lines after them; ok is false when either line is missing or out of order.
func ParseIdentity(lines []string) (id Identity, rest []string, ok bool) {
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "kernel ") || !strings.HasPrefix(lines[1], "boot ") {
		return Identity{}, nil, false
	}
	return Identity{Kernel: strings.TrimPrefix(lines[0], "kernel "), Boot: strings.TrimPrefix(lines[1], "boot ")}, lines[2:], true
}

// bootIDForm is the form of /proc/sys/kernel/random/boot_id: a random UUID each boot.
var bootIDForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CheckBootID refuses a boot ID that is not in the kernel's form.
func CheckBootID(boot string) error {
	if !bootIDForm.MatchString(boot) {
		return fmt.Errorf("the guest's boot ID reads %q, not a boot ID", Truncate(boot, 64))
	}
	return nil
}

// seenCap bounds the boot IDs a BootIDs remembers, and so its memory: the oldest is
// forgotten past it, so a node's kernel seen once passes Fresh again 65,536 sandboxes later.
// The other reads of a sandbox's kernel (its boot line, its uptime) do not depend on it.
const seenCap = 1 << 16

// BootIDs is the boot IDs one provider has seen, to refuse a guest kernel seen before: two
// sandboxes that report one boot ID run on one kernel, so a pod that shares its node's kernel
// repeats it from the second sandbox on that node, and a VM per sandbox never does. The form
// wslc's per-run mode holds each run's VM to (sandbox/wslc/perrun.go, "Freshness" in
// docs/wslc.md). The zero value is ready to use.
type BootIDs struct {
	mu    sync.Mutex
	seen  map[string]struct{}
	order []string
}

// Fresh records boot and reports whether it was never seen before.
func (s *BootIDs) Fresh(boot string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[boot]; ok {
		return false
	}
	if s.seen == nil {
		s.seen = map[string]struct{}{}
	}
	s.seen[boot] = struct{}{}
	s.order = append(s.order, boot)
	if len(s.order) > seenCap {
		delete(s.seen, s.order[0])
		s.order = s.order[1:]
	}
	return true
}

// Truncate bounds a guest-supplied string for an error message, quoted by the caller.
func Truncate[T string | []byte](b T, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
