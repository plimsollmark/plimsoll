package main

import (
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/openshell"
)

// The openshell provider is built here rather than in sandbox.Build: its generated
// OpenShell protocol code registers the protobuf names NVIDIA's OpenShell Go SDK also
// registers, so only this binary links it (sandbox/openshell's package comment).
func init() {
	providers[openshell.Name] = providerDescriptor{
		build: openshell.FromEnv,
		// The gateway sets the process limit for all its sandboxes, so the provider
		// refuses SANDBOX_PIDS. On the docker driver SANDBOX_DISK_MB sizes /tmp, so it is
		// required; at the vm tier (a Kata runtime class on the kubernetes driver) the
		// provider refuses it, since the sized /tmp is the docker driver's mount.
		hardenedEnvelope: []settings.Size{settings.MemoryMB, settings.CPUs},
		hardenedEnvelopeAt: func(tier sandbox.IsolationClass) []settings.Size {
			if tier == sandbox.IsolationVM {
				return nil
			}
			return []settings.Size{settings.DiskMB}
		},
		// At the vm tier nothing bounds a run's /tmp but the node's own disk: the guest's root
		// is the node's container snapshot shared into the VM, and an ephemeral-storage limit
		// sent with the template is enforced only by the kubelet evicting the pod, measured to
		// let a 1 GiB limit be passed by 3 to 5 GiB first (openshell-vm-2, 2026-12-11;
		// docs/openshell.md, Disk). Hardened mode bounds every run's disk, so it refuses this.
		hardenedRefusedAt: func(tier sandbox.IsolationClass) string {
			if tier != sandbox.IsolationVM {
				return ""
			}
			return "a run's /tmp is bounded only by the node's disk (the guest's root is the node's container snapshot, and the kubelet's eviction for an ephemeral-storage limit came after 3 to 5 GiB past a 1 GiB limit); SANDBOX_DISK_MB sizes only the docker driver's mount (docs/openshell.md, Disk)"
		},
		pinnedImages: true,
		// The tier is unknown until the first driver check (Provider.IsolationClass).
		tierFromChecks: func(sandbox.Sandbox) bool { return true },
	}
}
