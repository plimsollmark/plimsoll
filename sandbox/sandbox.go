// Package sandbox runs untrusted, agent-authored code through an explicitly tiered
// execution provider. It is deliberately transport-agnostic (no Connect/HTTP
// types) so the same providers can back an RPC, a CLI, or a test. Agent code must
// never execute as a native host process. The WASM provider does run its interpreter
// in-process and is therefore only a process-tier boundary; hostile deployments
// should require the verified kernel or VM tiers.
//
// Providers:
//   - WASM     — low-latency in-process QuickJS (process tier).
//   - Docker   — self-hosted locked-down `docker run` (runc or verified runsc).
//   - E2B      — remote Firecracker microVM; see e2b.go.
//   - Docker Cloud — Docker Cloud Sandboxes microVM; see dockercloud.go.
//   - OpenShell and agent-sandbox — their own packages (sandbox/openshell,
//     sandbox/agentsandbox), built by plimsolld outside Build.
//   - Disabled — safe default that refuses to execute (returns ErrDisabled).
package sandbox

import (
	"context"
	"errors"
	"io"
	"time"
)

// ErrDisabled is returned when no execution provider is configured. Callers
// should surface this as a "sandbox not configured" precondition failure, not as
// an internal error.
var ErrDisabled = errors.New("code execution sandbox is not configured")

// ErrUnsupported is returned by a configured provider for an operation it
// structurally cannot perform (e.g. the wasm provider has no toolchain, so it
// cannot run multi-file projects). It is distinct from ErrDisabled (no provider at
// all): callers should surface it as "not implemented by this provider"
// (Unimplemented), not a precondition failure. Providers must return it as a
// returned error, never stuffed into a *Result.Err string, so the signal is
// uniform across providers.
var ErrUnsupported = errors.New("operation not supported by this sandbox provider")

// ErrAtCapacity is returned when a limit sheds a run rather than admitting it (the
// daemon's own limits, a provider's quota, a draining provider). It is a load-shed
// signal (retry later), NOT an infrastructure fault: callers should surface it as a
// "busy/try again" condition.
var ErrAtCapacity = errors.New("sandbox admission: at capacity, retry shortly")

// ErrInsufficientIsolation is returned before dispatch when the selected
// provider's current boundary is weaker than a request's MinimumIsolation. It is
// a deterministic precondition failure: no hostile code ran.
var ErrInsufficientIsolation = errors.New("sandbox isolation requirement not met")

// ErrIsolationEvidenceMismatch is a post-dispatch integrity failure: a remote
// response reported Unknown or weaker isolation than the request required. Unlike
// ErrInsufficientIsolation, execution MAY already have occurred, so callers must
// not automatically retry a non-idempotent run.
var ErrIsolationEvidenceMismatch = errors.New("sandbox result isolation evidence does not meet the request")

// PrivateError marks the part of an error whose text a provider did not compose: docker's
// stderr, a vendor's answer, a socket path, an address. A provider wraps such an error with
// Private (through %w) where it would otherwise reach a caller inside a typed refusal, whose
// text a caller is shown; the RPC layer replaces the marked text with an error ID and logs it
// under that ID. An internal fault, a deadline and a cancellation need no mark: their text
// is never shown.
type PrivateError struct{ Err error }

// Private marks err's text as not for a caller (see PrivateError); nil stays nil.
func Private(err error) error {
	if err == nil {
		return nil
	}
	return &PrivateError{Err: err}
}

func (e *PrivateError) Error() string { return e.Err.Error() }
func (e *PrivateError) Unwrap() error { return e.Err }

// IsolationClass ranks how strong a provider's boundary is around hostile code —
// the single most security-relevant fact about a run, which the provider name
// alone hides ("docker" is a real kernel boundary under gVisor but only
// shared-kernel namespaces under runc). A caller can assert a minimum with Meets
// and refuse a weaker provider; every Result also reports the tier that actually
// ran, so the boundary is never invisible.
type IsolationClass int

const (
	// IsolationUnknown means the tier cannot be determined locally (e.g. a remote
	// plimsolld whose provider is not known here). Meets is always false for it —
	// you cannot statically assert an unknown boundary; read Result.Isolation for
	// the tier a specific run reported.
	IsolationUnknown IsolationClass = iota
	// IsolationNone: no execution boundary — the provider refuses to run (Disabled).
	IsolationNone
	// IsolationProcess: in-process, in the host's own OS process (wasm/WASI). Memory
	// is capped and there are no syscalls beyond WASI, but a runtime escape lands in
	// the host process — not a boundary that survives hostile native code.
	IsolationProcess
	// IsolationContainer: an OS container sharing the host kernel (docker under
	// runc). Namespaces + dropped caps + cgroups, but NOT a hostile-code boundary on
	// its own — a kernel exploit reaches the host.
	IsolationContainer
	// IsolationKernel: a user-space kernel between guest and host (docker under
	// gVisor/runsc). A real boundary against hostile code.
	IsolationKernel
	// IsolationVM: a hardware-virtualized microVM (E2B/Firecracker, Docker Cloud). The strongest
	// boundary offered here.
	IsolationVM
)

// Meets reports whether this tier is at least as strong as min. An unknown tier
// meets nothing (a remote provider cannot promise a boundary statically).
func (c IsolationClass) Meets(min IsolationClass) bool {
	return c >= IsolationNone && c <= IsolationVM &&
		min >= IsolationNone && min <= IsolationVM && c >= min
}

// String is the stable wire/log name of the tier.
func (c IsolationClass) String() string {
	switch c {
	case IsolationNone:
		return "none"
	case IsolationProcess:
		return "process"
	case IsolationContainer:
		return "container"
	case IsolationKernel:
		return "kernel"
	case IsolationVM:
		return "vm"
	default:
		return "unknown"
	}
}

// ParseIsolationClass maps a wire/log name back to a tier ("" or unrecognized →
// IsolationUnknown). It lets a remote client report the tier the server sent.
func ParseIsolationClass(s string) IsolationClass {
	switch s {
	case "none":
		return IsolationNone
	case "process":
		return IsolationProcess
	case "container":
		return IsolationContainer
	case "kernel":
		return IsolationKernel
	case "vm":
		return IsolationVM
	default:
		return IsolationUnknown
	}
}

// Resources is the requested per-run resource envelope. Build applies enforceable
// dimensions and makes unsupported configured dimensions fail closed. A zero field
// takes that provider's built-in default. Providers must document any semantic gap.
//
// The aggregate host budget is roughly the RPC limiter's max-concurrent times this
// envelope (e.g. 8 concurrent × 256 MiB ≈ 2 GiB RAM): size the two together, since
// a count alone is not a resource budget.
type Resources struct {
	MemoryMB  int     // hard RAM cap per run; 0 = provider default
	CPUs      float64 // CPU cores per run; 0 = provider default
	PidsLimit int     // max processes per run; 0 = provider default
	DiskMB    int     // writable disk/tmpfs cap per run; 0 = provider default
}

// The opt-in host-API capability (HostAPIGrant) lives in capability.go.

// Request is a single execution. Timeout of 0 means "use the provider default".
// Grant, when non-nil, gives this run scoped host-API access (see HostAPIGrant);
// nil keeps the run fully isolated. MinimumIsolation is a per-dispatch security
// floor; Unknown means no request-specific floor.
type Request struct {
	Code             string
	Timeout          time.Duration
	Grant            *HostAPIGrant
	MinimumIsolation IsolationClass // Unknown = no request-specific floor
	Software         SoftwareRule
}

// File is one file written into a project's work dir before steps run.
type File struct {
	Path    string
	Content string
}

// ProjectStepOutputCap is the output a project step keeps per stream on every
// provider: the bytes past it are dropped and the stream marked cut. It is the runner's
// MAX_STEP_OUTPUT (sandbox/internal/nativehelper/program/src/runner.rs; a test holds the
// two equal), and the exec-based
// providers keep the same (projecttest).
const ProjectStepOutputCap = 1 << 20

// ProjectStepTransferBudget is how much of a step's output a provider reads before it
// treats the step as a flood: past ProjectStepOutputCap the output is read and dropped,
// so the step runs on and its exit is its own; past this budget the step is ended and
// reported with exit 153 and both streams cut, on every provider.
const ProjectStepTransferBudget = 32 << 20

// ProjectRequest runs a multi-file project: write Files, then run Steps in order
// (stopping on the first failure). Timeout is the total wall-clock budget.
// Artifacts lists relative file paths to capture and return after the run.
// MinimumIsolation has the same semantics as Request.MinimumIsolation.
type ProjectRequest struct {
	Files            []File
	Steps            []string
	Timeout          time.Duration
	Artifacts        []string
	Grant            *HostAPIGrant  // optional per-run scoped host-API access; nil = isolated
	MinimumIsolation IsolationClass // Unknown = no request-specific floor
	Software         SoftwareRule
}

// Artifact is an output file captured after a run (binary-safe).
type Artifact struct {
	Path    string
	Content []byte
}

// StepResult is the outcome of one project step. StdoutTruncated/StderrTruncated
// report that the sandbox's output cap dropped bytes from that stream; the
// retained prefix is returned unmarked, so the flag is the only truncation signal.
type StepResult struct {
	Command         string
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	ExitCode        int
	TimedOut        bool
	Duration        time.Duration
}

// ProjectOutcome classifies the top-level completion of a project run so callers
// can make retry/status decisions without parsing failure strings. It reports how
// the RUN concluded, not whether the user's steps passed: per-step failures live
// in ProjectResult.Steps.
type ProjectOutcome int

const (
	// ProjectOutcomeUnspecified is the zero value. It never accompanies a nil
	// error: a provider that returns a ProjectResult without an error must set a
	// real outcome.
	ProjectOutcomeUnspecified ProjectOutcome = iota
	// ProjectOutcomeCompleted: the runner executed the plan to its normal
	// conclusion (stop on first failing step included). Inspect Steps for the
	// user's build/lint/run results.
	ProjectOutcomeCompleted
	// ProjectOutcomeSetupFailed: the run failed before any step began, for a
	// request-attributable reason the provider or runner reported: an illegal file
	// path, an unwritable file. None of the caller's code ran; the same request fails
	// the same way.
	ProjectOutcomeSetupFailed
	// ProjectOutcomeTimedOut: the outer wall-clock budget expired before the
	// runner reported. Steps may be partial or missing.
	ProjectOutcomeTimedOut
	// ProjectOutcomeProtocolError: the sandbox produced no parseable result, so
	// the execution state is unknown — the boundary launched but the runner never
	// reported (e.g. it was OOM-killed inside the sandbox, or its output was cut).
	// Retry only if the project is idempotent.
	ProjectOutcomeProtocolError
	// ProjectOutcomeRunnerFailed: the runner reported a failure after a step began:
	// an artifact it could not read, a result over the response budget. The caller's
	// code ran; Steps holds the steps the runner could still report. Retry only if
	// the project is idempotent.
	ProjectOutcomeRunnerFailed
)

// String is the stable wire/log name of the outcome.
func (o ProjectOutcome) String() string {
	switch o {
	case ProjectOutcomeCompleted:
		return "completed"
	case ProjectOutcomeSetupFailed:
		return "setup_failed"
	case ProjectOutcomeRunnerFailed:
		return "runner_failed"
	case ProjectOutcomeTimedOut:
		return "timed_out"
	case ProjectOutcomeProtocolError:
		return "protocol_error"
	default:
		return "unspecified"
	}
}

// ProjectResult is the outcome of a project run. Per-step failures live in Steps;
// Outcome types the top-level conclusion (Detail carries human-readable context
// for a non-completed outcome). Pre-dispatch validation/capability/admission
// failures and infrastructure faults are returned as Go errors instead.
// ArtifactsTruncated reports that the aggregate artifact byte budget dropped one
// or more requested artifacts that existed.
type ProjectResult struct {
	Steps               []StepResult
	Sandbox             string
	Isolation           IsolationClass // boundary tier this run executed behind
	SoftwareIdentity    string         // selected image manifest, if the provider established it
	EnvironmentIdentity string         // outer image artifact selected for this run
	// Policy is the sandbox policy this run was dispatched under, when the provider
	// selects one per run (docker: the seccomp profile applied, by digest, or that it
	// was skipped under runsc); "" means the provider's one policy, which Describe
	// states. The run's record names it.
	Policy string
	// Instance is the sandbox instance that ran it, as a typed reference ("k8s-pod-uid:" and
	// the pod's UID), or "" when the provider names none (sandbox.ValidInstance).
	Instance           string
	Outcome            ProjectOutcome
	Detail             string // context for a non-completed Outcome; "" when completed
	Artifacts          []Artifact
	ArtifactsTruncated bool
	// CallTrace is bounded, metadata-only evidence of the host.* calls this project
	// run's broker served (route templates, methods, sizes, timings), mirroring
	// Result.CallTrace. Non-nil only when the run carried a host-API grant that made
	// calls, and purely advisory: it never changes Steps, Outcome, or Isolation.
	CallTrace *CallTrace
	// Advice contains caller-visible findings returned by an RPC service. Direct
	// providers leave it nil; advice never changes execution or authorization.
	Advice []AdviceFinding
	// Record is the daemon's statement of this run (see RunRecord), set by an RPC
	// client that checked it. Direct providers leave it nil.
	Record *RunRecord
}

// AdviceFinding is post-dispatch efficiency evidence supplied by an RPC service.
// Routes are templates. A suggested route is one the operator's profile declares as
// the batch form of the finding's route (batch_of) and grants; plimsoll has not
// checked that it returns the same items. Operator-only findings, declared routes the
// profile does not grant, and routes suggested by their path alone are never included. This
// transport-independent value carries no protobuf or detector types.
//
// The three numbers compare the measured pattern with an assumed ideal of one call;
// the ideal itself is never measured. ExtraCalls is the measured successful call
// count minus one (only calls the broker delivered with a 2xx status are counted),
// as rigorous as the operator's declaration when SuggestedRoute is set. AddedLatency is the summed measured round-trip time minus
// one call's: a model of time spent beyond one call, not wall time lost. BytesMoved
// is the measured gross bytes the counted calls moved, not a saving. Quote
// ExtraCalls; treat the other two as order-of-magnitude context.
type AdviceFinding struct {
	Pattern         string        // detector id: fan_out, repeated_read
	Severity        string        // info, low, medium, high; advisory ranking only
	Remedy          string        // batch, cache
	Method          string        // route method the finding concerns
	Route           string        // matched route template, never a raw path
	Detail          string        // one sentence templated from metadata only
	SuggestedMethod string        // the declared, granted batch route's method, or ""
	SuggestedRoute  string        // the agent-fixable case; both empty never reaches a caller
	ExtraCalls      int           // measured successful calls beyond one
	AddedLatency    time.Duration // modelled: summed round trips minus one call's
	BytesMoved      int64         // measured gross bytes across the flagged calls
}

// Result is the outcome of an execution. A non-zero ExitCode is a normal guest
// result, not a Go error. A returned error means no ordinary guest result is
// available: callers should classify ErrInvalidRequest, ErrUnsupported,
// ErrDisabled, ErrAtCapacity, ErrInsufficientIsolation,
// ErrIsolationEvidenceMismatch, and context
// cancellation/deadline with errors.Is; unmatched errors are infrastructure
// failures. StdoutTruncated/StderrTruncated report that the output cap dropped
// bytes; the retained prefix is returned unmarked.
type Result struct {
	Stdout              string
	Stderr              string
	StdoutTruncated     bool
	StderrTruncated     bool
	ExitCode            int
	TimedOut            bool // docker's limit covers making and removing the container: the output can be whole
	Duration            time.Duration
	Sandbox             string
	Isolation           IsolationClass // boundary tier this run executed behind
	SoftwareIdentity    string         // selected image manifest or interpreter, if established
	EnvironmentIdentity string         // outer image artifact selected for this run
	// Policy is the sandbox policy this run was dispatched under, when the provider
	// selects one per run (see ProjectResult.Policy); "" means the provider's one policy.
	Policy string
	// Instance is the sandbox instance that ran it, as a typed reference ("k8s-pod-uid:" and
	// the pod's UID), or "" when the provider names none (sandbox.ValidInstance).
	Instance string
	// CallTrace is bounded, metadata-only evidence of the host.* calls this run's
	// broker served (route templates, methods, sizes, timings). It is non-nil only
	// when the run carried a host-API grant that made calls, and is purely advisory:
	// it never changes ExitCode, Stdout/Stderr, or Isolation.
	CallTrace *CallTrace
	// Advice mirrors ProjectResult.Advice for an RPC snippet response. Direct
	// providers leave it nil; callers may use it as a hint for a subsequent run.
	Advice []AdviceFinding
	// Record mirrors ProjectResult.Record.
	Record *RunRecord
}

// RunRecord is a daemon's statement of one run: SHA-256 digests of what the
// caller sent and what came back, the evidence the run executed under, and when.
// The daemon computes it and holds no key; a harness outside the daemon
// recomputes both digests from its own copy of the request and result, and signs
// the record (package record). Every digest is lowercase hex over the
// length-prefixed encoding in docs/run-records.md. In a session the last three
// fields chain the calls; for a single run they are empty or zero.
type RunRecord struct {
	Version          int    // encoding version (record.Version)
	RequestSHA256    string // protocol number, floor, timeout, software rule and payload; never the trace id
	ResultSHA256     string // the result as sent, without durations or advice
	Provider         string // the provider that ran it, as the daemon reported
	Isolation        string // the tier as the daemon reported it, verbatim
	Environment      string // the payload kind's content-addressed identity, or ""
	SoftwareIdentity string // selected executable image or interpreter, or ""
	SoftwareRuleID   string // the caller's exact or approved-set rule, or ""
	Policy           string // the verified sandbox policy's digest, or ""
	Started          time.Time
	Ended            time.Time
	Session          string // SHA-256 of the session ID; "" for a single run
	Sequence         uint64 // the call's number in its session, from 1; 0 for a single run
	PreviousSHA256   string // the previous call's SHA256; "" for a single run or a first call
	// Unanswered is the Connect code of the error a session call that may have run
	// ended with; ResultSHA256 is then empty. "" when answered.
	Unanswered string
	// Instance is the sandbox instance that ran the call, as the response states it
	// (sandbox.ValidInstance), or "".
	Instance string
	// IsolationQualification is the sentence the provider states beside the tier
	// (Qualifier), as the response states it, or "" (record version 5).
	IsolationQualification string
	// Warm states that a waiting pool sandbox ran the call (a Run cell with
	// prefer_warm), as the response states it (record version 5).
	Warm bool
	// DaemonVersion is the answering daemon's plimsoll module version from its build
	// information, as the response states it, or "" (record version 5).
	DaemonVersion string
	SHA256        string // over every field above
}

// Sandbox is an isolated code runner.
type Sandbox interface {
	// RunJavaScript executes JavaScript in the provider's engine (Node or QuickJS)
	// and returns its captured output. Implementations must enforce a non-Unknown
	// MinimumIsolation against the boundary actually selected for this dispatch.
	RunJavaScript(ctx context.Context, req Request) (Result, error)
	// RunProject writes a multi-file project and runs build/lint/run steps, with the
	// same per-dispatch MinimumIsolation enforcement as RunJavaScript.
	RunProject(ctx context.Context, req ProjectRequest) (ProjectResult, error)
	// RunModule runs a compiled physical simulator baked into the provider's module
	// image once per parameter row, with the same per-dispatch MinimumIsolation
	// enforcement. Providers without a supervised worker return ErrUnsupported.
	RunModule(ctx context.Context, req ModuleRequest) (ModuleResult, error)
	// Name identifies the provider (e.g. "docker").
	Name() string
	// IsolationClass reports the strength of this provider's boundary around
	// hostile code, so a caller can assert a minimum (see IsolationClass.Meets)
	// instead of trusting the provider name. For docker this depends on the OCI
	// runtime (gVisor vs runc); providers report their own tier.
	IsolationClass() IsolationClass
}

// ProjectCapable is an optional interface a provider implements to declare
// statically whether RunProject works (the wasm provider has no toolchain, so it
// cannot). The RPC server surfaces it via the Describe RPC; a remote caller asks
// the server rather than asserting locally, so treat "not implemented" as false.
type ProjectCapable interface {
	SupportsProjects() bool
}

// ModuleCapable is an optional interface a provider implements to declare whether
// RunModule works there: a module image is configured and its worker can be
// supervised. Static discovery, like ProjectCapable.
type ModuleCapable interface {
	SupportsModules() bool
}

// GrantCapable declares which operations can enforce HostAPIGrant without exposing
// credentials or silently dropping the SDK contract. Capability support is
// operation-specific: Docker brokers both snippets and projects, WASM brokers snippets
// only (it runs no projects),
// and E2B supports both only with its configured host-side egress guard. The RPC
// Describe method reports these facts so callers can fail before dispatch.
type GrantCapable interface {
	SupportsJavaScriptGrants() bool
	SupportsProjectGrants() bool
}

// EgressGuardResponse is the bounded result returned by a provider's remote
// egress guard. It deliberately contains only the upstream status, content type,
// and body; transport headers, redirects, cookies, and credentials never cross
// into the guest. FromBroker marks an answer the guard or the broker made itself (a
// refused credential, a refused route, a spent budget, a shed) rather than the
// upstream's; the HTTP adapter then tells a standard client not to retry it.
// Streamed marks an answer that already went to the request's StreamSink; Body is then
// empty and the adapter writes nothing more. Cut marks one that ended before its end; the
// adapter then breaks the guest's connection off, so that part of an answer does not read
// as all of it.
type EgressGuardResponse struct {
	Status      int
	ContentType string
	Body        []byte
	FromBroker  bool
	Streamed    bool
	Cut         bool
}

// EgressGuardHeader carries the per-run guard credential on every call to a VM
// provider's egress guard. E2B's beta per-host transform injects it outside the
// guest, so E2B guest code never sees it; on dockercloud the guest's host client
// sends it itself (Docker's proxy injects credentials only for its own fixed list
// of services), so there the guest can read its own run's credential. Either way
// the credential is per run, valid only at the guard, only for that run's frozen
// grant, and dead when the run ends.
const EgressGuardHeader = "X-Plimsoll-Guard"

// EgressGuardCapable is the transport-neutral seam used by a daemon or another
// embedder to expose an E2B provider's per-run guard over its chosen HTTP server.
// The adapter owns HTTP framing and limits; the provider owns the guard token,
// broker session, route enforcement, and credential injection.
//
// This interface intentionally carries no net/http types so sandbox remains
// reusable by non-HTTP embedders.
type EgressGuardCapable interface {
	EgressGuardPath() string
	// EgressGuardKnownToken reports whether token currently names a live run, using
	// only a constant-work lookup: no body is read and no upstream call is made. It
	// exists so an adapter can reject an unauthenticated request BEFORE spending
	// memory and parsing work on its body. It is admission, never authority — the
	// run may end between this call and the next, so EgressGuardCall re-checks and
	// remains the only thing that can authorize a call.
	EgressGuardKnownToken(token string) bool
	EgressGuardCall(ctx context.Context, token string, call GuardRequest) EgressGuardResponse
}

// GuardRequest is one brokered call as it arrived at a provider's guard: the method,
// the raw target (never decoded or cleaned by the adapter; the broker core checks it
// byte for byte), the guest's request headers when the framing carries them (the raw
// route does; the JSON envelope sends none, so Headers is nil there), the body as a
// reader with its declared length (0 for none, -1 for undeclared; the core reads the
// body under the route's limit, passing an upload through as it arrives), and the sink
// the upstream's answer goes to (nil: every answer is returned whole). The core forwards
// only the headers the grant's PassHeaders lists.
type GuardRequest struct {
	Method        string
	RawTarget     string
	Headers       map[string][]string
	Body          io.Reader
	ContentLength int64
	Stream        StreamSink
}

// StreamSink receives the upstream's answer: Begin is called once with the status, the
// content type and the body's length, and the returned writer takes the body, whose Write
// returns nil only once the piece is on its way to the guest: that is what the call's row
// calls delivered. A text/event-stream answer, the format the chat APIs stream in, has
// length -1 and its pieces are written as they arrive. Every other answer is buffered and
// capped first, then written with its length. An answer that has no byte to write, a stream
// included, gets one empty Write. The broker's own refusals never go to a sink: the call
// returns them, and the adapter writes them. A nil sink means every answer is returned whole (the WASM host function).
type StreamSink interface {
	Begin(status int, contentType string, length int64) io.Writer
}

// Preflighter is an optional interface a provider implements to report whether its
// external dependencies are ready (an API key present, a daemon/runtime reachable)
// WITHOUT running untrusted code. The server runs it at startup (fail-fast) and
// serves it at /readyz, so a misconfigured provider — an unset E2B key, a missing
// runsc — is caught before traffic rather than failing every request. It must be a
// cheap, internally bounded diagnostic. Providers with no external dependency may
// omit it.
type Preflighter interface {
	Preflight(ctx context.Context) error
}

// PreflightBound is the most one Preflight takes by its own bound. A provider bounds its
// check by this or less: each in-tree provider holds its own number under it where that
// number is declared, so a larger one does not compile. A caller that gives a Preflight a
// budget derives it from this (plimsolld's one shared readiness check adds a
// margin), so a slow check stays the provider's to report, in its own words. Until
// 2026-11-20 the daemon's budget was a number of its own beside a comment naming one
// provider's bound (hunt-quality-58).
const PreflightBound = 30 * time.Second

// OrphanReconciler is an optional interface a provider implements when its
// execution resources live off-process (remote microVMs) and can therefore leak
// past the per-run lifecycle — a create acknowledgement whose ID never arrived,
// or a teardown whose retries all failed. ReconcileOrphans finds resources this
// provider instance created but no longer tracks and destroys them, returning
// how many were destroyed. The daemon runs it periodically in the background;
// it must never destroy a resource another instance may still be using. A
// provider whose resources declare their own lifetime at creation may also
// destroy another instance's resource once it has outlived that declaration, so
// what a crashed process leaves behind does not live forever.
type OrphanReconciler interface {
	ReconcileOrphans(ctx context.Context) (int, error)
}

// Metered is a provider whose runs the operator pays for by the second: each creates a
// billed microVM (E2B, Docker Cloud). A daemon bounds callers' daily use of one
// (internal/rpc SpendCap: a caller's paid_seconds_per_day, SANDBOX_PAID_SECONDS_PER_DAY),
// and hardened mode requires a bound on every caller.
type Metered interface {
	// BillingTeardown is the longest a run's microVM can bill beyond the run's own
	// timeout: its start (StartAllowance) before the timeout begins, then its artifacts
	// and its delete, retried, after its deadline (meteredBillingTail); 0 for a provider
	// that does not bill by the second. A run reserves its timeout plus this.
	BillingTeardown() time.Duration
}

// IsMetered reports whether p bills by the second.
func IsMetered(p any) bool { return MeteredTeardown(p) > 0 }

// MeteredTeardown is p's BillingTeardown, 0 when p is not Metered.
func MeteredTeardown(p any) time.Duration {
	if m, ok := p.(Metered); ok {
		return m.BillingTeardown()
	}
	return 0
}

// meteredDeleteAttempts and meteredDeleteBudget bound how E2B and Docker Cloud delete a
// run's microVM: that many tries of that long each, a pause of one second after the
// first and two after the second. meteredTeardown is the sum; meteredBillingTail below
// adds the start allowance and the artifact grace and is the BillingTeardown both report,
// so the reservation and the loops cannot drift apart.
const (
	meteredDeleteAttempts = 3
	meteredDeleteBudget   = 10 * time.Second
	meteredTeardown       = meteredDeleteAttempts*meteredDeleteBudget + (meteredDeleteAttempts-1)*meteredDeleteAttempts/2*time.Second
	// meteredBillingTail is how long a metered run's microVM can bill beyond the run's
	// timeout: its start, within StartAllowance, before the timeout begins (the run's
	// clock starts when its microVM is ready), then its artifacts read within
	// projectArtifactGrace and its delete after its deadline: 30 + 5 + 33 = 68 s. Both
	// providers' BillingTeardown, so the reservation covers all three. A microVM whose
	// delete gave up bills on until the provider's own lifetime for it ends, which each
	// provider states (TeardownGaveUpUntil).
	meteredBillingTail = StartAllowance + projectArtifactGrace + meteredTeardown
)

// Drainer is an optional interface a provider implements when a run can leave
// work behind after it returns, such as a sandbox deleted off the result path.
// Drain waits until that work is finished or ctx ends. The daemon calls it on
// shutdown, after it has stopped accepting runs, so the process exiting does not
// cut the work off.
type Drainer interface {
	Drain(ctx context.Context) error
}

// SmokeTester is an optional interface a provider implements to prove, by
// actually exercising the exact configured execution stack (image, runtime,
// profile), that its promised run-time bounds are in force — behavior, where
// Preflight checks configuration. It may start real (throwaway) sandboxes, so
// the server runs it once at startup, never on unauthenticated poll paths.
type SmokeTester interface {
	SmokeTest(ctx context.Context) error
}
