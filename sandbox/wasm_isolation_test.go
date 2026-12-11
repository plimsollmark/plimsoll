package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// wasmIsolationProbe is the snippet both TestWasmDefaultCannotReachHostResources and its open-wall twin
// run: it reaches for the file at path, the root directory and the environment through the engine's std
// and os modules, and prints what it found as ISO={...}.
func wasmIsolationProbe(secret string) string {
	return fmt.Sprintf(`
	  (async () => {
	    const out = {};
	    const std = await import("qjs:std");
	    const os  = await import("qjs:os");
	    // positive control: the modules ARE reachable, so a "blocked" read below is
	    // a real boundary, not a module-missing artifact.
	    out.reachable = (typeof std.loadFile === "function" && typeof os.readdir === "function");
	    let lf; try { lf = std.loadFile(%q); } catch (e) { lf = "threw"; }
	    out.loadFile = (lf === null || lf === undefined || lf === "threw") ? "blocked" : "LEAK:" + String(lf);
	    let op; try { const f = std.open(%q, "r"); op = f ? "OPENED" : "null"; if (f && f.close) f.close(); } catch (e) { op = "threw"; }
	    out.open = (op === "OPENED") ? "LEAK" : "blocked";
	    try { const r = os.readdir("/"); out.readdir = (Array.isArray(r) && r[1] === 0) ? ("LEAK:" + r[0].length) : "blocked"; } catch (e) { out.readdir = "blocked"; }
	    let env; try { env = std.getenv("WI_SANDBOX_SECRET"); } catch (e) { env = "threw"; }
	    out.getenv = (env === undefined || env === null || env === "threw") ? "blocked" : "LEAK:" + env;
	    console.log("ISO=" + JSON.stringify(out));
	  })();
	`, secret, secret)
}

// TestWasmDefaultCannotReachHostResources is the authoritative isolation guard for
// the default wasm provider (no HostAPI grant — the configuration an in-process
// embedder gets by default).
//
// IMPORTANT: the real boundary is NOT that the std/os GLOBALS are absent. Even
// without `--std`, a snippet can still reach the full QuickJS file/process API via
// dynamic import("qjs:std") / import("qjs:os"). Isolation holds because the wazero
// runtime preopens NO filesystem directory and passes NO host env, so those calls
// fail at the WASI syscall (loadFile/open -> null, readdir -> errno, getenv ->
// undefined). This test obtains the capability the way an attacker would and
// proves it cannot reach real host resources — so it fails the moment a dir mount
// or env-passing is wired onto this path (the regression the docstrings promise).
//
// SCOPE: this covers ONLY the in-process wasm backend. The docker and e2b
// providers run real Node (process/fetch/require defined, host FS/network
// reachable) and rely on an OS/VM boundary (gVisor/microVM) plus a minimally
// scoped token, NOT on JS-global removal.
//
// Not parallel: the secret must sit in this process's own environment, where a guest
// getenv would read it, so the test sets it (t.Setenv) for its duration.
func TestWasmDefaultCannotReachHostResources(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-CONTENTS"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WI_SANDBOX_SECRET", "leaked-env-value")

	ws := testWasm() // no HostAPI grant -> no FS preopen, no --std, no env
	code := wasmIsolationProbe(secret)

	res, err := ws.RunJavaScript(context.Background(), Request{Code: code})
	if err != nil {
		t.Fatalf("infra error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("probe exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	out := res.Stdout
	if !strings.Contains(out, "ISO=") {
		t.Fatalf("probe produced no result: %q", out)
	}
	if strings.Contains(out, "LEAK") {
		t.Fatalf("a snippet REACHED a host resource — sandbox isolation regressed: %s", out)
	}
	if !strings.Contains(out, `"reachable":true`) {
		t.Errorf("std/os modules were not reachable; the blocked results would be a false negative: %s", out)
	}
	for _, want := range []string{`"loadFile":"blocked"`, `"open":"blocked"`, `"readdir":"blocked"`, `"getenv":"blocked"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in probe output %s", want, out)
		}
	}
}

// TestWasmDefaultExposesNoStdGlobals is a SECONDARY (defense-in-depth) check: with
// no grant, `--std` is not passed, so std/os/require/process are not bound as
// globals. This is NOT the isolation boundary (see the authoritative test above) —
// it just confirms the no-grant path does not enable the libc globals.
func TestWasmDefaultExposesNoStdGlobals(t *testing.T) {
	t.Parallel()
	ws := testWasm()
	res, err := ws.RunJavaScript(context.Background(), Request{Code: `
		const names = ["std","os","require","process","fetch","Deno","Bun"];
		console.log(names.map(n => n + "=" + eval("typeof " + n)).join(","));
	`})
	if err != nil {
		t.Fatalf("probe run failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("probe exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	for _, want := range []string{"std=undefined", "os=undefined", "require=undefined", "process=undefined", "fetch=undefined"} {
		if !strings.Contains(res.Stdout, want) {
			t.Errorf("expected %q (no --std globals), got %q", want, res.Stdout)
		}
	}
}

// runQJSOpen runs the provider's embedded QuickJS (qjsWasm) directly under wazero with the walls the
// provider keeps shut opened as the test says: root, when set, is mounted as the guest's "/", env is
// handed to the guest, and extra goes before -e in the guest's arguments (--std). It is the open-wall
// twin's harness: the same engine and the same probe as the provider's run, without the provider's
// refusals, so a probe that reads "blocked" under the provider and "reached" here shows the provider's
// configuration is what blocks it, not a probe that cannot read.
func runQJSOpen(t *testing.T, code, root string, env map[string]string, extra ...string) string {
	t.Helper()
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(2048))
	defer rt.Close(ctx)
	if _, err := rt.NewHostModuleBuilder("coderunner").NewFunctionBuilder().
		WithFunc(func(context.Context, api.Module, uint32, uint32, uint32, uint32) uint64 { return 0 }).
		Export("host_call").Instantiate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	cfg := wazero.NewModuleConfig().WithStdout(&out).WithStderr(&errOut).
		WithArgs(append(append([]string{"qjs"}, extra...), "-e", code)...)
	if root != "" {
		cfg = cfg.WithFSConfig(wazero.NewFSConfig().WithDirMount(root, "/"))
	}
	for k, v := range env {
		cfg = cfg.WithEnv(k, v)
	}
	if _, err := rt.InstantiateWithConfig(ctx, qjsWasm, cfg); err != nil && !strings.Contains(err.Error(), "exit_code(0)") {
		t.Fatalf("the engine did not run: %v (stderr %q)", err, errOut.String())
	}
	return out.String()
}

// TestWasmOpenWallReachesHostResources is the open-wall twin of TestWasmDefaultCannotReachHostResources:
// the identical probe, run on the same embedded engine with a directory mounted and an environment
// variable handed over, must read the secret file, open it, list the directory and read the variable. If it
// reads "blocked" here the probe cannot read at all, and the default test's "blocked" proves nothing.
// No provider option mounts a directory, so the twin drives wazero itself.
func TestWasmOpenWallReachesHostResources(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("TOP-SECRET-CONTENTS"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The guest sees the root as "/", so its path to the file is "/secret.txt".
	out := runQJSOpen(t, wasmIsolationProbe("/secret.txt"), root, map[string]string{"WI_SANDBOX_SECRET": "leaked-env-value"})
	if !strings.Contains(out, "ISO=") {
		t.Fatalf("the probe produced no result: %q", out)
	}
	for _, want := range []string{`"loadFile":"LEAK:TOP-SECRET-CONTENTS"`, `"open":"LEAK"`, `"readdir":"LEAK:`, `"getenv":"LEAK:leaked-env-value"`} {
		if !strings.Contains(out, want) {
			t.Errorf("with the wall open, the probe should read %s: %s", want, out)
		}
	}
}

// TestWasmStdFlagExposesStdGlobals is the open-wall twin of TestWasmDefaultExposesNoStdGlobals: the same
// probe with the engine's --std flag, which the provider never passes, must find std and os bound as
// globals, so "undefined" in the default test comes from the missing flag.
func TestWasmStdFlagExposesStdGlobals(t *testing.T) {
	out := runQJSOpen(t, `
		const names = ["std","os","require","process","fetch","Deno","Bun"];
		console.log(names.map(n => n + "=" + eval("typeof " + n)).join(","));
	`, "", nil, "--std")
	for _, want := range []string{"std=object", "os=object"} {
		if !strings.Contains(out, want) {
			t.Errorf("with --std the probe should print %q, got %q", want, out)
		}
	}
}
