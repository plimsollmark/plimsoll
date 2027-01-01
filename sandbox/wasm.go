package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
)

// REFERENCE SANDBOX (2026-06-19): this package is the canonical sandbox, and
// embedders are expected to unify onto it rather than roll their own: wazero
// driven directly with WithMemoryLimitPages (a real per-run memory cap) plus the
// docker provider (a container) and the e2b one (a microVM), never the github.com/fastschema/qjs wrapper (its
// MemoryLimit is a no-op).

// qjsWasm is a WASI build of QuickJS-ng (MIT). See wasm/README.md.
//
//go:embed wasm/qjs-wasi.wasm
var qjsWasm []byte

// compilationCache lets every per-call runtime reuse the compiled QuickJS module,
// so compilation happens once per process instead of once per run (qjsCompiled).
var compilationCache = wazero.NewCompilationCache()

// qjsCompiled compiles QuickJS once per process, into a runtime that is never closed.
// The cache keeps a compiled module only while some runtime holds it: a run's runtime
// compiles the module implicitly (InstantiateWithConfig) and gives it up when it
// closes, so with nothing else holding it every run compiled QuickJS again, about
// 300 ms a run and 2.8 s under the race detector (measured 2026-10-29), against 10 ms
// and 66 ms once it is held. Holding it is this runtime's only use. wazero keys
// compiled code by the module's bytes and the deadline flag (WithCloseOnContextDone),
// not the memory limit, so every run's runtime finds it whatever its MemoryPages. It
// compiles outside any run's deadline, so a short deadline or a caller's cancel is
// never spent on it.
var qjsCompiled = sync.OnceValue(func() error {
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithCompilationCache(compilationCache))
	_, err := rt.CompileModule(ctx, qjsWasm)
	return err
})

// WasmSandbox runs a JavaScript snippet inside QuickJS compiled to WASM, executed
// by wazero IN-PROCESS: no container, no network, no syscalls beyond what WASI
// exposes. It is low latency but only a process-tier boundary: a wazero/QuickJS
// escape lands in the host process. It is JS-only; granted snippets reach the
// provider-neutral broker through a quota-bounded wazero host function while the
// credential remains in Go.
type WasmSandbox struct {
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	MaxOutputBytes int
	MemoryPages    uint32 // hard cap on guest linear memory (1 page = 64 KiB)
	configErr      error  // unsupported resource dimensions from Resources.applyWasm
}

// Fallbacks for a hand-built WasmSandbox that left these zero. wasm runs
// IN-PROCESS, so a run with no upper timeout would pin its full memory limit for
// however long the caller asked — a zero-value sandbox must not become an unbounded
// in-process slot. These mirror DefaultWasm so the zero value is still bounded.
const (
	wasmDefaultTimeout = 5 * time.Second
	wasmMaxTimeout     = 30 * time.Second
	wasmDefaultOutput  = 64 << 10
)

func DefaultWasm() *WasmSandbox {
	return &WasmSandbox{
		DefaultTimeout: wasmDefaultTimeout,
		MaxTimeout:     wasmMaxTimeout,
		MaxOutputBytes: wasmDefaultOutput,
		MemoryPages:    4096, // 256 MiB, matching the Docker provider's memory cap
	}
}

func (w *WasmSandbox) maxOutput() int {
	if w.MaxOutputBytes > 0 {
		return w.MaxOutputBytes
	}
	return wasmDefaultOutput
}

// defaultTimeout is used when the caller requests no timeout; it never returns 0,
// so a zero-value DefaultTimeout cannot produce an already-expired context.
func (w *WasmSandbox) defaultTimeout() time.Duration {
	if w.DefaultTimeout > 0 {
		return w.DefaultTimeout
	}
	return wasmDefaultTimeout
}

// maxTimeout is the hard wall-clock ceiling. Unlike the old `if MaxTimeout > 0`
// guard, a zero MaxTimeout no longer means "no cap" — it falls back to wasmMaxTimeout
// so an unconfigured sandbox still bounds hostile in-process runs.
func (w *WasmSandbox) maxTimeout() time.Duration {
	if w.MaxTimeout > 0 {
		return w.MaxTimeout
	}
	return wasmMaxTimeout
}

// wasmMaxPages is wazero's hard ceiling on the memory limit (the WASM max, 4 GiB at
// 64 KiB/page). WithMemoryLimitPages PANICS above it, so we pin rather than crash.
const wasmMaxPages = 65536

func (w *WasmSandbox) memoryLimitPages() uint32 {
	pages := w.MemoryPages
	if pages == 0 {
		pages = 4096
	}
	// An oversized configured value (e.g. SANDBOX_MEMORY_MB > 4096) would otherwise
	// panic wazero on the first run; pin it to the ceiling instead.
	if pages > wasmMaxPages {
		pages = wasmMaxPages
	}
	return pages
}

func (*WasmSandbox) Name() string { return "wasm" }

// SupportsProjects is false: there is no toolchain inside the QuickJS/WASI guest,
// so RunProject always returns ErrUnsupported.
func (*WasmSandbox) SupportsProjects() bool { return false }

func (*WasmSandbox) SupportsJavaScriptGrants() bool { return true }
func (*WasmSandbox) SupportsProjectGrants() bool    { return false }

// IsolationClass is Process: QuickJS runs in the host's own OS process via wazero.
// Memory is hard-capped and there is no network or syscall surface beyond WASI, but
// it is not a boundary that survives a hostile native escape — use docker (gVisor)
// or e2b for a real host/VM boundary.
func (*WasmSandbox) IsolationClass() IsolationClass { return IsolationProcess }

func (w *WasmSandbox) Preflight(context.Context) error { return w.configErr }

// wasmConsoleShim makes QuickJS's minimal console match Node's surface. qjs only
// defines console.log, so console.error/warn/info/debug/trace would throw
// "not a function" and abort the whole script (silently losing prior stdout). We
// alias the missing methods to log. There is no std module here (no stderr
// handle), so on this provider they route to stdout; use docker/e2b for real
// stderr separation. Kept to one line so it shifts user error line numbers by one.
const wasmConsoleShim = `(function(){var c=globalThis.console||(globalThis.console={});if(typeof c.log!=="function"){c.log=function(){}}["error","warn","info","debug","trace"].forEach(function(m){if(typeof c[m]!=="function"){c[m]=c.log}})})();`

// wasmNumberStop stops each call that formats a number by language or currency, with one
// error that names the provider and says what to do; nothing here formats
// (docs/limitations.md). QuickJS has no Intl, and its toLocaleString reads no language and
// no option: (1234.5).toLocaleString() is 1234.5 there and 1,234.5 in Node, and a percentage
// of 0.256 stays 0.256, with no error. A small whole number stops too, though its text is the
// same, or a snippet would work until its first figure of 1,000. An array or a typed array
// (their one shared method) stops at its first number, and before that when it is given a
// language or options, which QuickJS does not hand to its elements: a formatter of the
// snippet's own on the number type would print the wrong language's figure.
const wasmNumberStop = `function stop(){throw new Error("plimsoll's wasm provider does not format numbers by language or currency ` +
	`(toLocaleString, Intl.NumberFormat): format the number by hand, or use the docker provider, where Node formats it")}` +
	`function put(on,name,value){Object.defineProperty(on,name,{value:value,writable:true,configurable:true})}` +
	`function NumberFormat(){stop()}put(NumberFormat,"supportedLocalesOf",stop);put(globalThis,"Intl",{NumberFormat:NumberFormat});` +
	`put(Number.prototype,"toLocaleString",stop);put(BigInt.prototype,"toLocaleString",stop);` +
	`[Array.prototype,Object.getPrototypeOf(Int8Array.prototype)].forEach(function(on){var list=on.toLocaleString;` +
	`put(on,"toLocaleString",function(l,o){if(l!==undefined||o!==undefined)stop();return list.call(this)})});`

// wasmFirstLine is plimsoll's own JavaScript before a snippet: the console methods and the
// calls it stops, on one line to keep the error-line shift at one.
var wasmFirstLine = wasmOwnJS(wasmConsoleShim + wasmNumberStop)

// wasmBuiltins are the built-ins plimsoll's own JavaScript on this provider calls by name:
// the console methods, the calls it stops and a grant's client.
var wasmBuiltins = []string{
	"Array", "BigInt", "Error", "Int8Array", "JSON", "Number", "Object", "Promise", "String", "decodeURIComponent", "encodeURI",
}

// wasmOwnJS wraps JavaScript of plimsoll's own that runs before a snippet. The engine runs
// both as one module, and a function or class a snippet declares at its top exists before
// the module's first line runs: a snippet's own "function Number(text)" would be the Number
// this code changes, and a percentage came out as the engine's bare 0.256 where an error was
// due. So the wrapper takes the global object without a name a snippet can declare, and
// from it every built-in the code names, into names of its own, before any of it runs. A
// built-in used here and missing from wasmBuiltins fails
// TestWasmSnippetNamesDoNotReachPlimsollsJavaScript when a call of that test runs the code.
func wasmOwnJS(body string) string {
	var b strings.Builder
	b.WriteString(`(function(){var globalThis=(function(){}).constructor("return this")(),undefined`)
	for _, name := range wasmBuiltins {
		b.WriteString("," + name + "=globalThis." + name)
	}
	b.WriteString(";" + body + "})();")
	return b.String()
}

func (w *WasmSandbox) RunJavaScript(ctx context.Context, req Request) (Result, error) {
	if err := ValidateRequest(req); err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	if err := CheckMinimumIsolation(w.IsolationClass(), req.MinimumIsolation); err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	if err := req.Software.Check(""); err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	if w.configErr != nil {
		// A configuration it cannot run with: nothing ran.
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, NotDispatched(RefusalEnvironment, w.configErr)
	}
	timeout := providerkit.ClampTimeout(req.Timeout, w.defaultTimeout(), w.maxTimeout())
	// A module that does not compile here does not compile in the run either, which
	// reports it as it always has; this only keeps the compiled module held.
	_ = qjsCompiled()
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	broker, err := brokerSessionForGrant(runCtx, req.Grant, timeout, nil)
	if err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, fmt.Errorf("start host api broker: %w", err)
	}
	defer broker.Close()

	code := withWasmHostSDK(req.Code, req.Grant)
	args := []string{"qjs"}
	// Alias the console methods qjs lacks (console.error/warn/info/...) so agent
	// code using them does not throw and abort. Prepended last so it runs first,
	// ahead of any control preamble.
	code = wasmFirstLine + "\n" + code
	args = append(args, "-e", code)

	// A fresh runtime per call gives clean isolation between runs; the compilation
	// cache keeps it cheap. WithCloseOnContextDone honors the deadline;
	// WithMemoryLimitPages caps guest RAM (QuickJS declares no max, so without this
	// a hostile snippet could grow to the WASM max ~4 GiB and OOM the host process).
	rt := wazero.NewRuntimeWithConfig(runCtx, wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(w.memoryLimitPages()).
		WithCompilationCache(compilationCache))
	defer rt.Close(context.Background())
	// The module name "coderunner" is the project's former name and is deliberately
	// NOT renamed: it is one half of an ABI. The embedded qjs-wasi.wasm imports
	// "coderunner"/"host_call", matching import_module("coderunner") in
	// wasm/coderunner-hostcall.c. That .wasm is pinned by SHA-256 and guarded by
	// TestEmbeddedQuickJSProvenance, so renaming this string alone breaks
	// instantiation, and renaming both would require rebuilding and re-pinning the
	// artifact while invalidating the provenance record of the inputs that built it.
	if _, err := rt.NewHostModuleBuilder("coderunner").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, mod api.Module, requestPtr, requestLen, responsePtr, responseCap uint32) uint64 {
		return wasmBrokerHostCall(ctx, mod, broker, requestPtr, requestLen, responsePtr, responseCap)
	}).Export("host_call").
		Instantiate(runCtx); err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, fmt.Errorf("instantiate host api bridge: %w", err)
	}
	if _, err := wasi_snapshot_preview1.Instantiate(runCtx, rt); err != nil {
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass()}, fmt.Errorf("instantiate WASI: %w", err)
	}

	var stdout, stderr providerkit.Capture
	stdout.Limit = w.maxOutput()
	stderr.Limit = w.maxOutput()
	// The machine's own clock, which wazero gives a module only when told to: without it
	// every run reads 2022-01-01 and draws the same Math.random numbers. In whole
	// milliseconds, since the engine runs inside plimsolld and a finer clock would help a
	// snippet time the daemon's own memory.
	start := time.Now()
	cfg := wazero.NewModuleConfig().
		WithStdout(&stdout).WithStderr(&stderr).
		WithArgs(args...).
		WithWalltime(func() (int64, int32) { return wasmWalltime(time.Now()) }, sys.ClockResolution(time.Millisecond)).
		WithNanotime(func() int64 { return int64(time.Since(start).Truncate(time.Millisecond)) }, sys.ClockResolution(time.Millisecond)).
		WithNanosleep(func(ns int64) {
			select {
			case <-time.After(time.Duration(ns)):
			case <-runCtx.Done():
				panic(sys.NewExitError(sys.ExitCodeDeadlineExceeded)) // ends the run here, as WASI's proc_exit does
			}
		})

	_, err = rt.InstantiateWithConfig(runCtx, qjsWasm, cfg)
	res := Result{
		Stdout:          stdout.String(),
		Stderr:          stderr.String(),
		StdoutTruncated: stdout.Truncated(),
		StderrTruncated: stderr.Truncated(),
		Duration:        time.Since(start),
		Sandbox:         w.Name(),
		Isolation:       w.IsolationClass(),
		CallTrace:       broker.traceSnapshot(),
	}

	switch ended := deadline.Expired(runCtx); ended {
	case nil:
	case context.DeadlineExceeded:
		res.TimedOut = true
		res.ExitCode = 124
		return res, nil
	default:
		// A cancel (the caller hung up): the context's error, as the docker and E2B
		// providers return it. wazero ends a canceled run with a sys.ExitError whose
		// code is 0xffffffff, which used to fall through below and come back as a
		// normal result with exit 4294967295 (review, 2026-10-26).
		return Result{Sandbox: w.Name(), Isolation: w.IsolationClass(), CallTrace: res.CallTrace}, ended
	}
	if err != nil {
		var exitErr *sys.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = int(exitErr.ExitCode())
			return res, nil
		}
		// A wasm trap (wazero prefixes these "wasm error: …") is the GUEST faulting,
		// not an infrastructure failure: e.g. a JS stack overflow surfaces as an
		// out-of-bounds access rather than a catchable RangeError (upstream qjs#47).
		// Per the Sandbox contract that is a failed run (non-zero exit + a message),
		// not a returned error, matching the docker/e2b providers. Keep res so any
		// partial stdout/stderr captured before the trap survives.
		if strings.Contains(err.Error(), "wasm error:") {
			res.ExitCode = 134 // abnormal abort
			if res.Stderr == "" {
				res.Stderr = "guest aborted: " + err.Error()
			}
			return res, nil
		}
		return Result{Sandbox: w.Name()}, err
	}
	return res, nil
}

// wasmWalltime is t for a snippet: its whole milliseconds, and random microseconds below
// them. A date shows no microseconds; QuickJS seeds Math.random from the clock's, and has no
// other source of chance, so two runs that start in one millisecond almost always draw
// different numbers: there are 1,000 starting points in each.
func wasmWalltime(t time.Time) (sec int64, nsec int32) {
	var b [2]byte
	_, _ = rand.Read(b[:]) // it never returns an error
	below := time.Duration(binary.LittleEndian.Uint16(b[:])%1000) * time.Microsecond
	return t.Unix(), int32(time.Duration(t.Nanosecond()).Truncate(time.Millisecond) + below)
}

// wasmBrokerEnvelope is the entire guest-controlled wire protocol. It contains
// no origin, headers, token, or quotas; those are exclusively brokerSession state.
// Body remains JSON bytes so the core forwards exactly the serialized value.
type wasmBrokerEnvelope struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// The request envelope adds only trusted framing around the core's 1 MiB body
// limit. The response buffer in the QuickJS shim is exactly the core's 4 MiB
// response limit. Both live inside the run's already-capped WASM linear memory.
const maxWasmBrokerEnvelopeBytes = maxHostRequestBytes + 64<<10

func wasmBrokerHostCall(ctx context.Context, mod api.Module, broker *brokerSession, requestPtr, requestLen, responsePtr, responseCap uint32) uint64 {
	if requestLen == 0 || requestLen > maxWasmBrokerEnvelopeBytes {
		return writeWasmBrokerReply(mod, responsePtr, responseCap, brokerError(http.StatusRequestEntityTooLarge, "host api request envelope too large"))
	}
	requestBytes, ok := mod.Memory().Read(requestPtr, requestLen)
	if !ok {
		return writeWasmBrokerReply(mod, responsePtr, responseCap, brokerError(http.StatusBadRequest, "invalid host api request envelope"))
	}
	var envelope wasmBrokerEnvelope
	decoder := json.NewDecoder(bytes.NewReader(requestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return writeWasmBrokerReply(mod, responsePtr, responseCap, brokerError(http.StatusBadRequest, "invalid host api request envelope"))
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return writeWasmBrokerReply(mod, responsePtr, responseCap, brokerError(http.StatusBadRequest, "invalid host api request envelope"))
	}
	var body io.Reader
	if envelope.Body != nil {
		body = bytes.NewReader(envelope.Body)
	}
	response := broker.Call(ctx, brokerCall{Method: envelope.Method, RawTarget: envelope.Path, Body: body, ContentLength: int64(len(envelope.Body))})
	return writeWasmBrokerReply(mod, responsePtr, responseCap, response)
}

// The i64 result packs status in the high word and body length in the low word.
// The response bytes are written to guest-owned memory; the credential never is.
func writeWasmBrokerReply(mod api.Module, responsePtr, responseCap uint32, response brokerResponse) uint64 {
	status := response.Status
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
		response.Body = nil
	}
	if uint64(len(response.Body)) > uint64(responseCap) || !mod.Memory().Write(responsePtr, response.Body) {
		return uint64(http.StatusInternalServerError) << 32
	}
	return uint64(uint32(status))<<32 | uint64(uint32(len(response.Body)))
}

// RunProject is unsupported: the WASM runtime is a single JS engine with no
// toolchain. Use the docker or e2b provider for multi-file/TS project runs. It
// returns ErrUnsupported (a returned error, mapped to Unimplemented by the RPC
// layer) rather than a success-with-Err-string, so every provider signals an
// unsupported operation the same way.

func (w *WasmSandbox) RunProject(_ context.Context, req ProjectRequest) (ProjectResult, error) {
	if err := ValidateProjectRequest(req); err != nil {
		return ProjectResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	if err := CheckMinimumIsolation(w.IsolationClass(), req.MinimumIsolation); err != nil {
		return ProjectResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	return ProjectResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, refused(ErrUnsupported)
}

// RunModule is unsupported for the same reason as RunProject: the in-process
// engine runs one JavaScript snippet and supervises no worker.
func (w *WasmSandbox) RunModule(_ context.Context, req ModuleRequest) (ModuleResult, error) {
	if err := ValidateModuleRequest(req); err != nil {
		return ModuleResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	if err := CheckMinimumIsolation(w.IsolationClass(), req.MinimumIsolation); err != nil {
		return ModuleResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, err
	}
	return ModuleResult{Sandbox: w.Name(), Isolation: w.IsolationClass()}, refused(ErrUnsupported)
}
