package sandbox

import (
	"context"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
)

func mapEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestResourcesFromEnvStrictParsing(t *testing.T) {
	res, err := ResourcesFromEnv(mapEnv(map[string]string{
		"SANDBOX_MEMORY_MB": "256",
		"SANDBOX_CPUS":      "0.5",
		"SANDBOX_PIDS":      "64",
		"SANDBOX_DISK_MB":   "128",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if res.MemoryMB != 256 || res.CPUs != 0.5 || res.PidsLimit != 64 || res.DiskMB != 128 {
		t.Fatalf("resources = %+v", res)
	}
	for key, value := range map[string]string{
		"SANDBOX_MEMORY_MB": "-1",
		"SANDBOX_CPUS":      "NaN",
		"SANDBOX_PIDS":      "many",
		"SANDBOX_DISK_MB":   "1.5",
	} {
		if _, err := ResourcesFromEnv(mapEnv(map[string]string{key: value})); err == nil {
			t.Errorf("%s=%q silently became a default", key, value)
		}
	}
}

func TestBuildFailsClosedOnInvalidSafetyConfig(t *testing.T) {
	cases := []map[string]string{
		{"SANDBOX_PROVIDER": "wasm", "SANDBOX_CPUS": "not-a-number"}, // malformed envelope
		{"SANDBOX_PROVIDER": "wasm", "SANDBOX_PIDS": "64"},           // dimension wasm cannot enforce
		{"SANDBOX_PROVIDER": "e2b", "SANDBOX_PIDS": "64"},            // dimension e2b cannot enforce
		{"SANDBOX_PROVIDER": "e2b", "SANDBOX_CPUS": "0.5"},           // fractional vCPU
		{"SANDBOX_PROVIDER": "dokcer"},                               // typo must not silently disable execution
		{"SANDBOX_PROVIDER": "docker", "SANDBOX_REQUIRE_PINNED_IMAGES": "yes"},
	}
	for _, env := range cases {
		if _, err := Build(mapEnv(env)); err == nil {
			t.Errorf("Build(%v) succeeded, want a configuration error", env)
		}
	}
}

func TestBuildDefaultsToDisabled(t *testing.T) {
	p, err := Build(mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Sandbox.Name() != "disabled" {
		t.Fatalf("provider = %q, want disabled", p.Sandbox.Name())
	}
	if _, err := p.Sandbox.RunJavaScript(context.Background(), Request{Code: "1"}); err == nil {
		t.Fatal("disabled provider executed code")
	}
	// EnsureReady on a provider without Preflight/SmokeTest is a no-op success.
	if err := p.EnsureReady(context.Background()); err != nil {
		t.Fatalf("EnsureReady on disabled: %v", err)
	}
}

func TestBuildReturnsResourcesMetadata(t *testing.T) {
	p, err := Build(mapEnv(map[string]string{
		"SANDBOX_PROVIDER":  "wasm",
		"SANDBOX_MEMORY_MB": "128",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Resources.MemoryMB != 128 {
		t.Fatalf("resources = %+v, want MemoryMB 128", p.Resources)
	}
	w, ok := p.Sandbox.(*WasmSandbox)
	if !ok || w.MemoryPages != 128*16 {
		t.Fatalf("wasm memory pages = %+v", p.Sandbox)
	}
}

// A memory cap over wasm's 4096 MB ceiling is refused, never pinned to the ceiling
// while Describe states the configured number (hunt-quality-208).
func TestBuildRefusesWasmMemoryOverTheCeiling(t *testing.T) {
	if _, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "wasm", "SANDBOX_MEMORY_MB": "4097"})); err == nil {
		t.Fatal("SANDBOX_MEMORY_MB=4097 on wasm was accepted")
	}
	p, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "wasm", "SANDBOX_MEMORY_MB": "4096"}))
	if err != nil || p.Sandbox.(*WasmSandbox).MemoryPages != wasmMaxPages {
		t.Fatalf("SANDBOX_MEMORY_MB=4096 on wasm: %+v, %v", p.Sandbox, err)
	}
}

// The docker provider reads both seccomp settings: the profile every run gets and
// the one a run whose grant sets sdk_env gets instead. Neither is checked here;
// Preflight does that against the files (verifySeccomp).
func TestBuildReadsBothSeccompSettings(t *testing.T) {
	p, err := Build(mapEnv(map[string]string{
		"SANDBOX_PROVIDER":           "docker",
		"SANDBOX_DOCKER_SECCOMP":     "/etc/plimsoll/seccomp.json",
		"SANDBOX_DOCKER_SECCOMP_SDK": "/etc/plimsoll/seccomp-sdk.json",
	}))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := p.Sandbox.(*DockerSandbox)
	if !ok || d.Seccomp != "/etc/plimsoll/seccomp.json" || d.SeccompSDK != "/etc/plimsoll/seccomp-sdk.json" {
		t.Fatalf("docker provider = %+v", p.Sandbox)
	}
}

func TestProviderEnsureReadySurfacesPreflightFailure(t *testing.T) {
	p, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "e2b"})) // no API key
	if err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureReady(context.Background()); err == nil {
		t.Fatal("EnsureReady succeeded without an E2B API key")
	}
}

// plimsolld states sessions for what Build returns and, at shutdown, drains it only
// if it is a Drainer: an E2B session's delete runs after its close, so an undrained
// exit leaves its microVM billing.
func TestBuildE2BKeepsSessionsAndDrains(t *testing.T) {
	p, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "e2b", "E2B_API_KEY": "k"}))
	if err != nil {
		t.Fatal(err)
	}
	if sp, ok := p.Sandbox.(SessionProvider); !ok || !sp.SupportsSessions() {
		t.Fatal("the e2b provider does not state sessions")
	}
	if _, ok := p.Sandbox.(Drainer); !ok {
		t.Fatal("the e2b provider is not a Drainer, so shutdown would not wait for its session deletes")
	}
}

func TestPinnedImageBooleanIsStrict(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "0": false, "false": false, "1": true, "TRUE": true} {
		got, err := BoolFromEnv(mapEnv(map[string]string{"PIN": raw}), "PIN")
		if err != nil || got != want {
			t.Errorf("PIN=%q => (%v, %v), want %v", raw, got, err, want)
		}
	}
	if _, err := BoolFromEnv(mapEnv(map[string]string{"PIN": "yes"}), "PIN"); err == nil {
		t.Fatal("ambiguous boolean PIN=yes was accepted")
	}
}

func TestBuildConfiguresBothPinnedDockerImages(t *testing.T) {
	t.Parallel()
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	snippet := "registry.example/plimsoll/node@sha256:" + digest
	project := "registry.example/plimsoll/toolchain@sha256:" + digest
	p, err := Build(mapEnv(map[string]string{
		"SANDBOX_PROVIDER":              "docker",
		"SANDBOX_DOCKER_IMAGE":          snippet,
		"SANDBOX_DOCKER_PROJECT_IMAGE":  project,
		"SANDBOX_REQUIRE_PINNED_IMAGES": "1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := p.Sandbox.(*DockerSandbox)
	if !ok {
		t.Fatalf("provider = %T, want *DockerSandbox", p.Sandbox)
	}
	if d.Image != snippet || d.ProjectImage != project || !d.RequirePinnedImages {
		t.Fatalf("docker config = image %q, project %q, require-pinned %v", d.Image, d.ProjectImage, d.RequirePinnedImages)
	}
	if _, ok := providerkit.PinnedDigest(d.Image); !ok {
		t.Fatal("Build produced an image that hardened Preflight would reject")
	}
	if _, ok := providerkit.PinnedDigest(d.ProjectImage); !ok {
		t.Fatal("Build produced an image that hardened Preflight would reject")
	}
}

// E2B_TEMPLATE is trimmed by Build, as hardened mode always read it (internal/settings):
// until 2026-11-18 Build passed " tmpl " to E2B while hardened mode checked "tmpl".
func TestBuildTrimsTheE2BTemplate(t *testing.T) {
	p, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "e2b", "E2B_API_KEY": "k", "E2B_TEMPLATE": " tmpl "}))
	if err != nil {
		t.Fatal(err)
	}
	if e := p.Sandbox.(*E2B); e.Template != "tmpl" {
		t.Fatalf("template %q, want the trimmed %q", e.Template, "tmpl")
	}
}
