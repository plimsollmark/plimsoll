package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"

	"github.com/plimsollmark/plimsoll/sandbox/internal/tiercheck"
)

// testWasm is DefaultWasm with a timeout sized for a test machine instead of for a
// caller. DefaultWasm's 5s DefaultTimeout is a deliberate product default; it is not
// a budget for `go test -race` on two shared vCPUs, where the race detector
// instruments wazero's compilation of the embedded QuickJS build and a `console.log`
// could exceed five seconds before running a single line of guest code. (Every run
// compiled QuickJS then; since 2026-10-29 qjsCompiled compiles it once per process,
// outside any run's deadline.)
//
// Leaving the tests on the product default made every functional WASM test fail with
// exit 124 on the first CI run of .github/workflows/audit.yml (2026-09-10): twelve
// failures that said nothing about the code under test. Tests that assert timeout
// behaviour itself set their own timeout and are unaffected, since an explicit
// assignment still wins.
func testWasm() *WasmSandbox {
	w := DefaultWasm()
	w.DefaultTimeout = 60 * time.Second
	return w
}

// A snippet's clock is the machine's, in whole milliseconds, and its random numbers differ
// from run to run. Before, every run read midnight of 2022-01-01, one millisecond later at
// each look, and drew the same Math.random numbers, since the engine seeds them from that
// clock; os.sleep returned at once.
func TestWasmClockAndRandomNumbers(t *testing.T) {
	t.Parallel()
	w := testWasm()
	run := func(code string) (Result, time.Time, time.Time) {
		t.Helper()
		before := time.Now()
		res, err := w.RunJavaScript(context.Background(), Request{Code: code})
		if err != nil {
			t.Fatal(err)
		}
		return res, before, time.Now()
	}
	const code = `import * as os from "qjs:os";
const mono = performance.now();
os.sleep(200);
console.log(JSON.stringify({wall: Date.now(), mono: performance.now() - mono, random: [Math.random(), Math.random()]}));`
	var drawn [2][2]float64
	for i := range drawn {
		res, before, after := run(code)
		var got struct {
			Wall   int64
			Mono   float64
			Random [2]float64
		}
		if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
			t.Fatalf("%q, stderr %q: %v", res.Stdout, res.Stderr, err)
		}
		// A minute either way: the machine's clock can be set while the test runs.
		if wall := time.UnixMilli(got.Wall); wall.Before(before.Add(-time.Minute)) || wall.After(after.Add(time.Minute)) {
			t.Errorf("Date.now() = %v; the run was between %v and %v", wall.UTC(), before.UTC(), after.UTC())
		}
		// Less than 200 by one: each reading drops what is below its millisecond.
		if got.Mono < 199 || got.Mono != math.Trunc(got.Mono) {
			t.Errorf("a 200 ms sleep took %v ms by performance.now; want about 200, whole milliseconds", got.Mono)
		}
		drawn[i] = got.Random
	}
	if drawn[0] == drawn[1] {
		t.Errorf("two runs drew the same random numbers, %v", drawn[0])
	}
	// The host does the sleeping, and a run's deadline ends that too.
	w.DefaultTimeout = time.Second
	if res, before, after := run(`import * as os from "qjs:os"; os.sleep(20000); console.log("woke")`); !res.TimedOut || res.Stdout != "" || after.Sub(before) > 10*time.Second {
		t.Errorf("a 20 s sleep under a 1 s limit: timed out %v, stdout %q, after %v", res.TimedOut, res.Stdout, after.Sub(before))
	}
}

// A snippet is told no part of a millisecond: what is below one is random, not the time.
func TestWasmWalltimeIsCoarse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 1, 2, 3, 456_789_123, time.UTC)
	below := map[int32]bool{}
	for range 100 {
		sec, nsec := wasmWalltime(now)
		if sec != now.Unix() || nsec/1e6 != 456 {
			t.Fatalf("%v came out as %d s and %d ns", now, sec, nsec)
		}
		below[nsec%1e6] = true
	}
	if len(below) < 10 {
		t.Errorf("a hundred readings of one time had %d values below the millisecond; want random ones", len(below))
	}
}

// QuickJS is compiled once per process, not once per run (qjsCompiled), so a run costs
// a small part of a compile. Before, the compilation cache let go of the compiled
// module whenever a run's runtime closed, and every run compiled QuickJS again: about
// 300 ms a run, against 10 ms once the module is held (2.8 s and 66 ms under the race
// detector; 2026-10-29). The margin, a third of a compile, is ten times looser than
// what was measured, so a loaded machine does not fail it.
func TestWasmCompilesQuickJSOncePerProcess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := testWasm()
	run := func() time.Duration {
		t.Helper()
		start := time.Now()
		if res, err := w.RunJavaScript(ctx, Request{Code: `console.log("ran")`}); err != nil || strings.TrimSpace(res.Stdout) != "ran" {
			t.Fatalf("run: %+v, %v", res, err)
		}
		return time.Since(start)
	}
	run() // the process's first run may be the one that compiles
	best := run()
	for range 2 {
		best = min(best, run())
	}
	// The same module compiled into a runtime of its own, which shares no cache.
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(true))
	defer rt.Close(ctx)
	start := time.Now()
	if _, err := rt.CompileModule(ctx, qjsWasm); err != nil {
		t.Fatal(err)
	}
	compile := time.Since(start)
	t.Logf("fastest of three runs %v; a compile %v", best, compile)
	if best > compile/3 {
		t.Fatalf("a run took %v against a compile's %v: each run compiles QuickJS again", best, compile)
	}
}

func TestWasmRunJavaScript(t *testing.T) {
	t.Parallel()
	w := testWasm()
	res, err := w.RunJavaScript(context.Background(), Request{Code: `console.log("wasm", 6 * 7)`})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, want 0 (stderr=%q)", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "wasm 42") {
		t.Fatalf("stdout = %q, want it to contain %q", res.Stdout, "wasm 42")
	}
	if res.Sandbox != "wasm" {
		t.Fatalf("sandbox = %q, want wasm", res.Sandbox)
	}
	tiercheck.Stated(t, "snippet", res.Isolation, w.IsolationClass())
}

func TestWasmEnforcesMinimumIsolationBeforeExecution(t *testing.T) {
	t.Parallel()
	w := testWasm()
	res, err := w.RunJavaScript(context.Background(), Request{
		Code:             `console.log("must not run")`,
		MinimumIsolation: IsolationKernel,
	})
	if !errors.Is(err, ErrInsufficientIsolation) {
		t.Fatalf("RunJavaScript error = %v, want ErrInsufficientIsolation", err)
	}
	if res.Isolation != IsolationProcess || res.Stdout != "" {
		t.Fatalf("rejected result = %+v, want process evidence and no execution output", res)
	}

	project, err := w.RunProject(context.Background(), ProjectRequest{
		Steps:            []string{"true"},
		MinimumIsolation: IsolationVM,
	})
	if !errors.Is(err, ErrInsufficientIsolation) || errors.Is(err, ErrUnsupported) {
		t.Fatalf("RunProject error = %v, want isolation rejection before unsupported operation", err)
	}
	if project.Isolation != IsolationProcess {
		t.Fatalf("project isolation = %s, want process", project.Isolation)
	}
}

func TestWasmNonZeroExitIsResult(t *testing.T) {
	t.Parallel()
	w := testWasm()
	res, err := w.RunJavaScript(context.Background(), Request{Code: `throw new Error("boom")`})
	if err != nil {
		t.Fatalf("a JS error should be a result, got error: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("expected non-zero exit for an uncaught error")
	}
}

func TestWasmHasNoNetworkOrFS(t *testing.T) {
	t.Parallel()
	w := testWasm()
	// No host import is provided for fetch; it should be undefined in QuickJS.
	res, err := w.RunJavaScript(context.Background(), Request{Code: `console.log("hasFetch=" + (typeof fetch))`})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res.Stdout, "hasFetch=undefined") {
		t.Fatalf("expected no fetch in the wasm runtime, got %q", res.Stdout)
	}
}

func TestWasmTimeout(t *testing.T) {
	t.Parallel()
	w := testWasm()
	w.DefaultTimeout = 1 * time.Second
	res, err := w.RunJavaScript(context.Background(), Request{Code: `while (true) {}`})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
}

// A run whose context is canceled mid-way (the caller hung up) is the context's error,
// never a normal result: wazero reports the cancel as exit 0xffffffff, which read as a
// result with exit 4294967295 (review, 2026-10-26).
func TestWasmCanceledRunIsAnError(t *testing.T) {
	t.Parallel()
	w := testWasm()
	w.DefaultTimeout = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	// fixed-wait: 300 ms so the cancel arrives in the endless loop; not shown safe: a cancel that came before the run started returns the same error
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	res, err := w.RunJavaScript(ctx, Request{Code: `while (true) {}`})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, res = %+v; want context.Canceled", err, res)
	}
	if res.TimedOut || res.ExitCode != 0 {
		t.Fatalf("a canceled run must carry no result: %+v", res)
	}
}

// TestWasmZeroValueTimeoutFallbacks guards the fix for a hand-built WasmSandbox whose
// MaxTimeout/DefaultTimeout were left zero: the zero value must still be bounded, not
// treated as "no cap" (which let a caller pin an in-process slot indefinitely) and
// not produce a zero (already-expired) default deadline.
func TestWasmZeroValueTimeoutFallbacks(t *testing.T) {
	t.Parallel()
	var w WasmSandbox // zero value
	if got := w.maxTimeout(); got != wasmMaxTimeout {
		t.Errorf("zero-value maxTimeout() = %v, want fallback %v (must not mean 'no cap')", got, wasmMaxTimeout)
	}
	if got := w.defaultTimeout(); got != wasmDefaultTimeout {
		t.Errorf("zero-value defaultTimeout() = %v, want fallback %v (must not be 0)", got, wasmDefaultTimeout)
	}
	if got := w.maxOutput(); got != wasmDefaultOutput {
		t.Errorf("zero-value maxOutput() = %d, want fallback %d", got, wasmDefaultOutput)
	}
	// An explicit config still wins over the fallback.
	w.MaxTimeout = 3 * time.Second
	if got := w.maxTimeout(); got != 3*time.Second {
		t.Errorf("configured maxTimeout() = %v, want 3s", got)
	}
}

func TestWasmMemoryPagesClamped(t *testing.T) {
	t.Parallel()
	// An oversized resource envelope (8 GiB, 131072 pages) exceeds wazero's 4 GiB
	// ceiling: it is refused, not pinned while Describe states 8 GiB (hunt-quality-208).
	w := testWasm()
	Resources{MemoryMB: 8192}.applyWasm(w)
	if w.Preflight(context.Background()) == nil {
		t.Fatal("an 8 GiB envelope passed Preflight")
	}
	_, err := w.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`})
	if _, marked := NotDispatchedReason(err); !marked {
		t.Fatalf("run with oversized memory envelope: %v, want refused before dispatch", err)
	}
	// Set directly by an embedder, it is pinned to the max rather than panic the
	// runtime on the first run.
	w = testWasm()
	w.MemoryPages = 2 * wasmMaxPages
	if got := w.memoryLimitPages(); got != wasmMaxPages {
		t.Fatalf("pages = %d, want clamped to %d", got, wasmMaxPages)
	}
	if _, err := w.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`}); err != nil {
		t.Fatalf("run with oversized memory pages errored: %v", err)
	}
}

func TestWasmRejectsUnsupportedResourceDimensions(t *testing.T) {
	t.Parallel()
	w := testWasm()
	Resources{CPUs: 1}.applyWasm(w)
	if err := w.Preflight(context.Background()); err == nil {
		t.Fatal("WASM silently ignored a configured CPU cap")
	}
	if _, err := w.RunJavaScript(context.Background(), Request{Code: "1"}); err == nil {
		t.Fatal("direct WASM run silently ignored a configured CPU cap")
	}
}

// TestWasmMemoryLimitEnforced proves the HEADLINE claim of the wasm unification: the
// wazero WithMemoryLimitPages cap is a REAL per-run limit (unlike qjs's no-op
// MemoryLimit). The same allocation succeeds under the default cap and is stopped
// under a small one — so if WithMemoryLimitPages were dropped (regressing to
// wazero's ~4 GiB default), the small-cap run would succeed and this test fails. wasm
// runs IN-PROCESS, so an unenforced cap is a direct host-OOM vector.
func TestWasmMemoryLimitEnforced(t *testing.T) {
	t.Parallel()
	// Allocate ~128 MiB of live Uint8Arrays: trivial under the 256 MiB default cap,
	// impossible under a 32 MiB one.
	const code = `
		var blocks = [];
		try {
			for (var i = 0; i < 128; i++) { blocks.push(new Uint8Array(1024 * 1024)); }
			console.log("ALLOCATED_128MB");
		} catch (e) {
			console.log("OOM");
		}`

	// Baseline: 128 MiB fits under the 256 MiB default, so the workload is a valid
	// discriminator and not failing for some unrelated reason.
	big := testWasm()
	if res, err := big.RunJavaScript(context.Background(), Request{Code: code}); err != nil {
		t.Fatalf("baseline run errored: %v", err)
	} else if !strings.Contains(res.Stdout, "ALLOCATED_128MB") {
		t.Fatalf("128 MiB should fit under the 256 MiB default cap; stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}

	// Under a 32 MiB cap the SAME allocation must be stopped (caught OOM or a guest
	// trap), never completed.
	small := testWasm()
	small.MemoryPages = 512 // 32 MiB
	res, err := small.RunJavaScript(context.Background(), Request{Code: code})
	if err != nil {
		t.Fatalf("cap enforcement should surface as a Result, not an infra error: %v", err)
	}
	if strings.Contains(res.Stdout, "ALLOCATED_128MB") {
		t.Fatalf("guest allocated 128 MiB under a 32 MiB cap — memory limit NOT enforced (stdout=%q)", res.Stdout)
	}
}

// TestWasmTrapClassifierPinsWazeroPrefix pins the unversioned wazero trap-error
// prefix ("wasm error:") that the guest-vs-infra classifier keys off (wasm.go). A
// deep-recursion stack overflow traps as an out-of-bounds access (qjs#47); the
// classifier must recognize it as a GUEST fault (a Result, not a returned infra
// error). If wazero changes the prefix, the trap would instead be returned as an
// infra error and this test fails — exactly the regression to catch.
func TestWasmTrapClassifierPinsWazeroPrefix(t *testing.T) {
	t.Parallel()
	w := testWasm()
	res, err := w.RunJavaScript(context.Background(), Request{
		Code: `function f(n){return n<=0?0:1+f(n-1)} f(200000)`,
	})
	if err != nil {
		t.Fatalf("guest trap must be a Result, not a returned error (wazero prefix changed?): %v", err)
	}
	if res.ExitCode != 134 {
		t.Fatalf("exit = %d, want 134 (abnormal abort via the trap path); stderr=%q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "wasm error:") {
		t.Fatalf("stderr = %q, want it to carry the pinned wazero trap prefix %q", res.Stderr, "wasm error:")
	}
}

func TestWasmProjectUnsupported(t *testing.T) {
	t.Parallel()
	w := testWasm()
	// The wasm provider cannot run projects; it signals this with ErrUnsupported (a
	// returned error mapped to Unimplemented by the RPC layer), not a
	// success-with-Err-string, so every provider reports "unsupported" uniformly.
	_, err := w.RunProject(context.Background(), ProjectRequest{Steps: []string{"node main.js"}})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestWasmConsoleErrorDoesNotCrash(t *testing.T) {
	t.Parallel()
	w := testWasm()
	// qjs only defines console.log; the shim must make error/warn/info/debug
	// callable so this whole script runs instead of aborting on console.error.
	res, err := w.RunJavaScript(context.Background(), Request{
		Code: `console.error("E"); console.warn("W"); console.info("I"); console.debug("D"); console.log("OK")`,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, want 0 (console.* must not throw); stderr=%q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "OK") {
		t.Fatalf("stdout = %q, want it to contain OK (script must run to completion)", res.Stdout)
	}
}

// wasmNumberStopText is the whole error of a number formatted by language or currency on the
// wasm provider, as a user reads it.
const wasmNumberStopText = "Error: plimsoll's wasm provider does not format numbers by language or currency (toLocaleString, Intl.NumberFormat): " +
	"format the number by hand, or use the docker provider, where Node formats it"

// QuickJS has no Intl, and its toLocaleString reads no language and no option. The stand-in
// plimsoll put there from 2026-06-19 on printed wrong figures with exit 0 and is deleted: every
// such call stops with one named error, nothing printed. The rows of a finding are the
// snippets that showed it; node is what Node prints.
func TestWasmNumberFormattingStopsWithANamedError(t *testing.T) {
	t.Parallel()
	const usd = "const usd = new Intl.NumberFormat('en-US', {style: 'currency', currency: 'USD'});\n"
	const parser = "function Number(text) { return parseFloat(String(text).replace(/,/g, '')) }\n"
	// A snippet's own formatters on the number types, as the error advises: a typed array's
	// own method hands their elements no language and no options either.
	const ownNumber = "Number.prototype.toLocaleString = function (l, o) { return l === 'de-DE' ? '1.234,5' : o ? '50%' : '1,234.5' };\n"
	const ownBigInt = "BigInt.prototype.toLocaleString = function (l, o) { return l === 'de-DE' ? '1.234' : o ? '1234' : '1,234' };\n"
	const ownTags = "Number.prototype.toLocaleString = function (l) { return String(l) === 'de-DE' ? '1.234,5' : '1,234.5' };\n"
	for _, row := range []struct{ finding, snippet, node string }{
		{"no language", "console.log((1234.5).toLocaleString())", "1,234.5"},
		{"no language", "console.log((5).toLocaleString())", "5"},
		{"no language", "console.log((1234n).toLocaleString())", "1,234"},
		{"no language", "console.log(new Intl.NumberFormat().format(1234.5))", "1,234.5"},
		{"no language", "console.log(Intl.NumberFormat().format(1234.5))", "1,234.5"},
		{"no language", "console.log([1234.5, 2].toLocaleString())", "1,234.5,2"},
		{"no language", "console.log(new Float64Array([1234.5, 2]).toLocaleString())", "1,234.5,2"},
		{"no language", "console.log(new Uint8Array([1, 2]).toLocaleString())", "1,2"},
		{"no language", "console.log(new BigInt64Array([1234n]).toLocaleString())", "1,234"},
		{"no language", "console.log(new Number(1234.5).toLocaleString())", "1,234.5"},
		{"no language", "console.log(Intl.NumberFormat.supportedLocalesOf(['en-US']).join())", "en-US"},
		// QuickJS's array method hands its elements no language and no options.
		{"an array's language", "console.log([{toLocaleString: (l) => l === 'de-DE' ? '1.234,5' : '1,234.5'}].toLocaleString('de-DE'))", "1.234,5"},
		{"an array's language", "console.log([{toLocaleString: (l, o) => o ? '$5' : '5'}].toLocaleString(undefined, {currency: 'USD'}))", "$5"},

		{"hunt-quality-529", ownNumber + "console.log(new Float64Array([1234.5]).toLocaleString('de-DE'))", "1.234,5"},
		{"hunt-quality-529", ownNumber + "console.log(new Float64Array([0.5]).toLocaleString(undefined, {style: 'percent'}))", "50%"},
		{"hunt-quality-529", ownBigInt + "console.log(new BigInt64Array([1234n]).toLocaleString('de-DE'))", "1.234"},
		{"hunt-quality-529", ownBigInt + "console.log(new BigInt64Array([1234n]).toLocaleString(undefined, {useGrouping: false}))", "1234"},
		{"hunt-quality-529", "console.log(JSON.stringify(new Float64Array([]).toLocaleString('de-DE')))", `""`},
		{"hunt-quality-529", "console.log(JSON.stringify(new Uint8Array(0).toLocaleString(undefined, {style: 'percent'})))", `""`},
		// A language given as a list of tags, as Node also takes it.
		{"hunt-quality-534", ownTags + "console.log([1234.5].toLocaleString(['de-DE']))", "1.234,5"},
		{"hunt-quality-534", ownTags + "console.log(new Float64Array([1234.5]).toLocaleString(['de-DE']))", "1.234,5"},

		{"hunt-quality-428", "console.log((0.256).toLocaleString('en-US', {style: 'percent'}))", "26%"},
		{"hunt-quality-428", "console.log(new Intl.NumberFormat('en-US', {style: 'percent', maximumFractionDigits: 1}).format(0.256))", "25.6%"},
		{"hunt-quality-428", "console.log((1234.5).toLocaleString('de-DE'))", "1.234,5"},
		{"hunt-quality-428", "console.log((1500).toLocaleString('en-US', {style: 'currency', currency: 'JPY'}))", "\u00a51,500"},
		{"hunt-quality-428", "console.log((1.005).toLocaleString('en-US', {style: 'currency', currency: 'USD'}))", "$1.01"},
		{"hunt-quality-428", "console.log((1200000).toLocaleString('en-US', {notation: 'compact'}))", "1.2M"},
		{"hunt-quality-428", "console.log((5).toLocaleString('en-US', {style: 'unit', unit: 'mile'}))", "5 mi"},
		{"hunt-quality-428", "console.log((1234.5).toLocaleString('en-US', {useGrouping: false}))", "1234.5"},
		{"hunt-quality-428", "console.log((1234.5).toLocaleString('en-US', {maximumSignificantDigits: 2}))", "1,200"},
		{"hunt-quality-428", "console.log((1.5).toLocaleString('en-US', {minimumFractionDigits: 4}))", "1.5000"},

		{"hunt-quality-457", "class Cents extends Intl.NumberFormat { format(c) { return super.format(c / 100) } }\n" +
			"console.log(new Cents('en-US', {style: 'currency', currency: 'USD'}).format(123456))", "$1,234.56"},
		{"hunt-quality-457", "function Cents() { Intl.NumberFormat.call(this, 'en-US') }\n" +
			"Cents.prototype = Object.create(Intl.NumberFormat.prototype, {format: {value: () => 'mine'}});\nconsole.log(new Cents().format(5))", "mine"},

		{"hunt-quality-458", usd + "console.log(usd.format({[Symbol.toPrimitive]: () => 1234.56}))", "$1,234.56"},
		{"hunt-quality-458", usd + "console.log(usd.format({valueOf: () => 123456, [Symbol.toPrimitive]: () => 1234.56}))", "$1,234.56"},
		{"hunt-quality-458", "console.log(new Intl.NumberFormat('en-US').format(Object.assign(() => 1, {valueOf: () => 12345678901234567890n})))", "12,345,678,901,234,567,890"},

		{"hunt-quality-469", parser + "console.log((0.256).toLocaleString('en-US', {style: 'percent'}))", "26%"},
		{"hunt-quality-469", parser + "console.log((1234.5).toLocaleString('de-DE'))", "1.234,5"},
		{"hunt-quality-469", parser + "console.log((Number('1,234.50') + Number('200')).toLocaleString('en-US', {style: 'currency', currency: 'USD'}))", "$1,434.50"},
		{"hunt-quality-469", "function Number(v) { return parseFloat(v) * 2 }\nconsole.log(new Intl.NumberFormat('en-US').format(1234.5))", "1,234.5"},
		{"hunt-quality-469", "function String(v) { return 'str:' + v }\nconsole.log((1234.5).toLocaleString())", "1,234.5"},
		{"hunt-quality-469", "const isFinite = (x) => true;\nconsole.log(new Intl.NumberFormat('en-US').format('9'.repeat(400)))", "\u221e"},

		{"hunt-quality-471", "Number.prototype.valueOf = function () { return 42 };\nconsole.log((5).toLocaleString())", "5"},
		{"hunt-quality-471", "BigInt.prototype.valueOf = function () { return 42n };\nconsole.log((5n).toLocaleString())", "5"},
		{"hunt-quality-471", "Object.prototype.maximumFractionDigits = 0;\nconsole.log((1234.5678).toLocaleString())", "1,234.568"},
		{"hunt-quality-471", "Number.prototype[Symbol.toPrimitive] = () => 42;\nconsole.log(new Intl.NumberFormat('en-US').format(new Number(5)))", "42"},
		{"hunt-quality-471", "String.prototype.padEnd = function () { return this + 'X' };\nconsole.log((1234.5).toLocaleString('en-US', {minimumFractionDigits: 3}))", "1,234.500"},
		{"hunt-quality-471", "Object.keys = () => [];\nconsole.log((0.256).toLocaleString('en-US', {style: 'percent'}))", "26%"},
		{"hunt-quality-471", "globalThis.Number = globalThis.Error = globalThis.Array = function () { return {} };\nconsole.log([1234.5].toLocaleString())", "1,234.5"},

		{"hunt-quality-496", usd + "Intl.NumberFormat.call(usd, 'en-US', {style: 'currency', currency: 'EUR'});\nconsole.log(usd.format(5))", "$5.00"},
		{"hunt-quality-496", usd + "Intl.NumberFormat.call(usd);\nconsole.log(usd.format(1234.5))", "$1,234.50"},
		{"hunt-quality-496", "const f = new Intl.NumberFormat('en-US', {maximumFractionDigits: 0});\n" +
			"Intl.NumberFormat.apply(f, ['en-US', {minimumFractionDigits: 2}]);\nconsole.log(f.format(1234.5))", "1,235"},
	} {
		r, err := testWasm().RunJavaScript(context.Background(), Request{Code: row.snippet})
		if err != nil {
			t.Fatal(err)
		}
		if r.ExitCode == 0 || r.Stdout != "" || !strings.Contains(r.Stderr, wasmNumberStopText) {
			t.Errorf("%s, where Node prints %s: %s\n exit %d, stdout %q, stderr %q\nwant nothing printed and %q",
				row.finding, row.node, row.snippet, r.ExitCode, r.Stdout, r.Stderr, wasmNumberStopText)
		}
	}
}

// numberTextKept is what still prints a value on the wasm provider, since QuickJS and Node
// give the same text: a number written by hand, and toLocaleString where no number is
// formatted and no language is handed on.
var numberTextKept = []struct{ js, node string }{
	{"(1234.5).toFixed(2)", "1234.50"},
	{"String(1234.5)", "1234.5"},
	{"(1234567.891).toFixed(2).replace(/\\B(?=(\\d{3})+\\.)/g, ',')", "1,234,567.89"},
	{"(0.256 * 100).toFixed(1) + '%'", "25.6%"},
	{"[1234.5, 2].join()", "1234.5,2"},
	{"['a', null, undefined, ['b', {}], true].toLocaleString()", "a,,,b,[object Object],true"},
	{"[].toLocaleString()", ""},
	{"new Float64Array([]).toLocaleString()", ""},
	{"({}).toLocaleString()", "[object Object]"},
	{"'abc'.toLocaleString()", "abc"},
	{"true.toLocaleString()", "true"},
	{"(() => { const p = BigInt.prototype.toLocaleString; Object.defineProperty(BigInt.prototype, 'toLocaleString', {get: () => () => 'mine'}); try { return (5n).toLocaleString() } finally { Object.defineProperty(BigInt.prototype, 'toLocaleString', {value: p, writable: true}) } })()", "mine"},
	{"(() => { const k = []; for (const n in 5n) k.push(n); for (const n in [7]) k.push(n); for (const n in globalThis) if (n === 'Intl') k.push(n); return k.join() })()", "0"},
}

func testNumberTextKept(t *testing.T, p Sandbox) {
	t.Helper()
	var code strings.Builder
	for _, row := range numberTextKept {
		code.WriteString("console.log(" + row.js + ");\n")
	}
	r, err := p.RunJavaScript(context.Background(), Request{Code: code.String()})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("%v, exit %d, stderr %q", err, r.ExitCode, r.Stderr)
	}
	got := strings.Split(strings.TrimSuffix(r.Stdout, "\n"), "\n")
	if len(got) != len(numberTextKept) {
		t.Fatalf("%d lines for %d rows: %q", len(got), len(numberTextKept), got)
	}
	for i, row := range numberTextKept {
		if got[i] != row.node {
			t.Errorf("%s\n got %q\nwant %q", row.js, got[i], row.node)
		}
	}
}

func TestWasmPrintsWhatNeedsNoNumberFormatting(t *testing.T) {
	t.Parallel()
	testNumberTextKept(t, testWasm())
}

// The rows' text is what the project image's Node prints.
func TestDockerPrintsWhatNeedsNoNumberFormatting(t *testing.T) {
	t.Parallel()
	d := testDocker()
	requireSnippetImage(t, d)
	testNumberTextKept(t, d)
}

// The error advises formatting by hand, and a snippet may put its formatter where its other
// code already calls it: each stopped name takes a snippet's own value, as in Node, whose
// text the rows carry (hunt-quality-530).
func TestWasmStoppedNamesTakeASnippetsOwnFormatter(t *testing.T) {
	t.Parallel()
	for _, row := range []struct{ snippet, node string }{
		{"Number.prototype.toLocaleString = function () { return 'mine' };\n" +
			"console.log((5).toLocaleString(), [5].toLocaleString(), new Float64Array([5]).toLocaleString())", "mine mine mine"},
		{"Array.prototype.toLocaleString = Object.getPrototypeOf(Int8Array.prototype).toLocaleString = BigInt.prototype.toLocaleString = function () { return 'mine' };\n" +
			"console.log([5].toLocaleString(), new Float64Array([5]).toLocaleString(), (5n).toLocaleString())", "mine mine mine"},
		{"Intl.NumberFormat = function () { return {format: (n) => 'mine ' + n} };\nconsole.log(new Intl.NumberFormat().format(5))", "mine 5"},
		{"globalThis.Intl = {NumberFormat: function () { return {format: (n) => 'mine ' + n} }};\nconsole.log(new Intl.NumberFormat().format(5))", "mine 5"},
	} {
		r, err := testWasm().RunJavaScript(context.Background(), Request{Code: row.snippet})
		if err != nil {
			t.Fatal(err)
		}
		if r.ExitCode != 0 || strings.TrimSpace(r.Stdout) != row.node {
			t.Errorf("%s\n exit %d, stdout %q, stderr %q\nwant %q", row.snippet, r.ExitCode, r.Stdout, r.Stderr, row.node)
		}
	}
}

// The stop for a typed array sits on the one method all their kinds share. So every kind the
// engine has is asked: one with a method of its own, or outside that shared prototype's
// reach, would print for a language again.
func TestWasmEveryTypedArrayKindStopsGivenALanguage(t *testing.T) {
	t.Parallel()
	got := wasmOut(t, `
const shared = Object.getPrototypeOf(Int8Array.prototype), kinds = [], printed = [];
for (const name of Object.getOwnPropertyNames(globalThis)) {
  const kind = globalThis[name];
  if (typeof kind !== "function" || !kind.prototype || !(kind.prototype instanceof shared.constructor)) continue;
  kinds.push(name);
  try { printed.push(name + " printed " + JSON.stringify(new kind(0).toLocaleString("de-DE"))) } catch (e) {
    if (e.name + ": " + e.message !== `+"`"+wasmNumberStopText+"`"+`) printed.push(name + " threw " + e)
  }
}
console.log(kinds.includes("Float64Array") && kinds.includes("BigInt64Array") ? "asked" : "not asked: " + kinds, printed.join("; "))`)
	if got != "asked" {
		t.Errorf("typed array kinds given a language: %s", got)
	}
}

// A class a snippet declares at its top under a built-in's name exists, not yet usable, when
// plimsoll's first line runs: the snippet runs, and a number formatted in it stops by name.
func TestWasmSnippetClassesNamedAsBuiltIns(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Array", "BigInt", "Error", "Int8Array", "Number", "Object", "String"} {
		got := wasmOut(t, "class "+name+" { constructor(v) { this.v = v } }\nconsole.error(new "+name+`("crate").v);
try { console.log((1234.5).toLocaleString()) } catch (e) { console.log(e.name + ": " + e.message) }`)
		if got != "crate\n"+wasmNumberStopText {
			t.Errorf("with a class of its own named %s, a snippet prints %q", name, got)
		}
	}
}

// wasmOut runs code on the wasm provider and returns what it printed, trimmed.
func wasmOut(t *testing.T, code string) string {
	t.Helper()
	r, err := testWasm().RunJavaScript(context.Background(), Request{Code: code})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("%v, exit %d, stderr %q\n%s", err, r.ExitCode, r.Stderr, code)
	}
	return strings.TrimSpace(r.Stdout)
}

// snippetFunctions declares, as a snippet would at its top, a function of the snippet's own
// under the name of every global the engine has but those in keep, each of which throws when
// called. eval is left out: a module cannot declare it.
func snippetFunctions(t *testing.T, keep ...string) string {
	t.Helper()
	var names []string
	if err := json.Unmarshal([]byte(wasmOut(t, `console.log(JSON.stringify(Object.getOwnPropertyNames(globalThis)))`)), &names); err != nil {
		t.Fatal(err)
	}
	identifier := regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	var own strings.Builder
	for _, name := range names {
		if name != "eval" && !slices.Contains(keep, name) && identifier.MatchString(name) {
			fmt.Fprintf(&own, "function %s() { throw \"the snippet's %s was called\" }\n", name, name)
		}
	}
	for _, name := range append([]string{"globalThis", "undefined", "Function", "Intl", "console"}, wasmBuiltins...) {
		if !slices.Contains(keep, name) && !strings.Contains(own.String(), "function "+name+"()") {
			t.Fatalf("the engine's globals do not list %s, so no function of the snippet's has its name", name)
		}
	}
	if n := strings.Count(own.String(), "\n"); n < 50 {
		t.Fatalf("%d functions for the engine's globals %q", n, names)
	}
	return own.String()
}

// The engine runs plimsoll's own first line and the snippet as one module, where a function a
// snippet declares at its top exists before that line runs. So a snippet gives a function
// of its own the name of every global the engine has, and the console methods and the
// calls plimsoll stops must answer as they do for a snippet with none: none of those
// functions is called, read or written to. A built-in the first line names without
// taking it first (wasmBuiltins) fails here.
func TestWasmSnippetNamesDoNotReachPlimsollsJavaScript(t *testing.T) {
	t.Parallel()
	// The uses name nothing but the console, Intl and a typed array of the engine's global
	// object. The typed array is empty, so that only its own method can stop it: with a
	// number in it, the number's method would, and a first line that reached the snippet's
	// Int8Array would pass.
	const uses = `
const g = (function () {}).constructor("return this")();
const out = [["a", null].toLocaleString()];
for (const stopped of [() => (5).toLocaleString(), () => (5n).toLocaleString("en-US"), () => ["a"].toLocaleString("en-US"),
  () => new g.Float64Array(0).toLocaleString("en-US"),
  () => new g.Intl.NumberFormat("en-US"), () => g.Intl.NumberFormat.supportedLocalesOf("en-US")]) {
  try { out.push(stopped()) } catch (e) { out.push(e.name + ": " + e.message) }
}
for (const method of ["error", "warn", "info", "debug", "trace"]) g.console[method](out.join(" | "));`
	want := strings.TrimSuffix(strings.Repeat("a,"+strings.Repeat(" | "+wasmNumberStopText, 6)+"\n", 5), "\n")
	if got := wasmOut(t, uses); got != want {
		t.Fatalf("a snippet with no names of its own prints\n%s\nwant\n%s", got, want)
	}
	if got := wasmOut(t, snippetFunctions(t)+uses); got != want {
		t.Errorf("with functions of its own named as the engine's globals, a snippet prints\n%s\nand with none\n%s", got, want)
	}
}

// TestEmbeddedQuickJSProvenance pins the embedded interpreter to the exact
// locally reproducible artifact wasm/README.md documents (quickjs-ng v0.15.1 plus
// plimsoll's minimal host-call shim). The wasm binary IS the process-tier TCB:
// a swapped or tampered artifact must fail the build's tests, not ship.
// When updating the asset, update the README table and this constant together.
func TestEmbeddedQuickJSProvenance(t *testing.T) {
	t.Parallel()
	const pinned = "f9258d318b05404d49f635191d2056c30d24ad75f2cb7f1190fdb98a76cd679e" // quickjs-ng v0.15.1 + plimsoll host-call shim
	sum := sha256.Sum256(qjsWasm)
	if got := hex.EncodeToString(sum[:]); got != pinned {
		t.Fatalf("embedded qjs-wasi.wasm sha256 = %s, want the pinned quickjs-ng v0.15.1 + host-call artifact %s (update wasm/README.md provenance and this pin together)", got, pinned)
	}
}

// TestQuickJSLicenseNoticeProvenance pins the verbatim license notice shipped
// in the QuickJS-ng v0.15.1 source archive. This keeps attribution tied to the
// same upstream input as the embedded interpreter, even though the archive is
// only a regeneration input and is not part of the exported repository.
//
// Read the guarantee narrowly: the archive is not on disk here, so this proves the
// notice has not been altered since it was checked in, NOT that it matches upstream.
// The comparison against the archive's own LICENSE lives in wasm/build.sh, which
// runs at the one moment the upstream copy exists locally.
func TestQuickJSLicenseNoticeProvenance(t *testing.T) {
	t.Parallel()
	const pinned = "bfa580b50618373ca3debde48ea146aa2733e0fe99fd4d05b00d12cb98f9f822"
	license, err := os.ReadFile("wasm/LICENSE.quickjs-ng")
	if err != nil {
		t.Fatalf("read QuickJS-ng license notice: %v", err)
	}
	sum := sha256.Sum256(license)
	if got := hex.EncodeToString(sum[:]); got != pinned {
		t.Fatalf("wasm/LICENSE.quickjs-ng sha256 = %s, want QuickJS-ng v0.15.1 license notice %s", got, pinned)
	}
}

func TestWasmStackOverflowIsResultNotError(t *testing.T) {
	t.Parallel()
	w := testWasm()
	// Deep JS recursion overflows the stack; in this wasm build that traps as an
	// out-of-bounds access (qjs#47). It must be reported as a failed run (non-zero
	// exit), not as an infrastructure error returned to the caller.
	res, err := w.RunJavaScript(context.Background(), Request{
		Code: `function f(n){return n<=0?0:1+f(n-1)} f(200000)`,
	})
	if err != nil {
		t.Fatalf("a guest stack overflow must be a Result, not a returned error: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("expected non-zero exit for a guest fault, got 0 (stderr=%q)", res.Stderr)
	}
}
