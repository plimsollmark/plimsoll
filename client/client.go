// Package client dials a remote plimsolld and adapts it to sandbox.Sandbox, so
// isolated calls can swap providers behind the same interface. RPC capabilities
// use operation-specific named server profiles, not raw grants. Keyless by default;
// set WithToken to authenticate against a fail-closed server (the token needs the
// code:run scope).
package client

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/internal/fileswire"
	"github.com/plimsollmark/plimsoll/internal/softwarewire"
	"github.com/plimsollmark/plimsoll/internal/wireenum"
	"github.com/plimsollmark/plimsoll/internal/wirelists"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// Remote is a sandbox.Sandbox backed by a remote plimsolld over Connect.
type Remote struct {
	client       plimsollv1connect.SandboxServiceClient
	token        string
	jsGrant      string
	projectGrant string
	recorder     Recorder
	daemonName   string
}

// Recorder receives every run exchange whose record checked (record.Check: the
// digests, and evidence meeting the request's isolation floor and software rule):
// the request as sent and the response as received. A harness outside the daemon
// signs and stores them (attest.Harness is one). It is called on the calling
// goroutine before the result returns. An error it returns comes back with the
// result, wrapped in ErrNotRecorded: the run executed behind the evidence the caller
// required, and only keeping its record failed. An exchange that fails the check
// never reaches the Recorder.
type Recorder interface {
	Record(req *plimsollv1.RunRequest, resp *plimsollv1.RunResponse) error
}

// ErrNotRecorded means a run executed and returned its result, whose record and
// evidence checked, but the Recorder failed to keep it.
var ErrNotRecorded = errors.New("client: the run executed but was not recorded")

// ErrRawGrantUnsupported prevents a capability-bearing in-process request from
// being silently downgraded to an isolated remote run. RPC grants are server-held
// named profiles selected with the operation-specific options below.
var ErrRawGrantUnsupported = errors.New("client: a raw HostAPIGrant cannot be sent over RPC; configure an operation-specific named grant profile")

// ErrResultKindMismatch means the daemon answered a request of one kind with a
// result of another (or none). Execution may already have happened, so it is
// reported as DataLoss and is never a safe retry signal.
var ErrResultKindMismatch = errors.New("client: the daemon's result is not of the request's kind")

// ErrProtocolMismatch means the daemon serves a different protocol number than
// this client speaks (Protocol). The daemon refused before reading the payload,
// so nothing ran; the fix is to run matching versions, not to retry.
var ErrProtocolMismatch = errors.New("client: the daemon serves a different protocol number than this client")

// Option configures a Remote.
type Option func(*config)

type config struct {
	httpClient   connect.HTTPClient
	token        string
	jsGrant      string
	projectGrant string
	insecureHTTP bool
	recorder     Recorder
	daemonName   string
	opts         []connect.ClientOption
	rateRetries  int           // WithRateLimitRetries
	rateMaxWait  time.Duration // WithRateLimitRetries
	// sleep is the rate retries' wait; a test replaces it (sleepFor otherwise).
	sleep func(context.Context, time.Duration) bool
}

// MaxResponseBytes is above the largest legitimate project response (bounded
// step output plus the aggregate artifact cap) while preventing a compromised or
// misconfigured server from making an embedding client buffer an unlimited unary
// response. The Python and TypeScript clients cap an answer at the same size
// (internal/wiretables writes it there).
const MaxResponseBytes = 32 << 20

// maxAnswerItems is the most list items and nested messages an answer may hold: an empty one is two bytes on
// the wire and up to 200 in memory, so the cap on bytes alone lets an answer take
// gigabytes. The longest real list is a file listing, whose one page is at most 8 MiB: at the
// 27 bytes an entry of a folder of 199,000 small files took, 310,000 entries.
const maxAnswerItems = 1 << 19

// defaultHTTPTimeout is the timeout of the HTTP client New builds. Seven minutes: the
// daemon's five-minute ceiling on a run, plus 30 s to start a provider's sandbox and 38 s
// to read its artifacts and delete it (6 min 8 s), with margin. The Python (420 s) and
// TypeScript (7 min) clients use the same.
const defaultHTTPTimeout = 7 * time.Minute

// WithHTTPClient overrides the HTTP client (default: a 7-minute timeout client that
// never follows a redirect). An *http.Client is used as a copy that refuses
// redirects whatever its CheckRedirect says, since a followed 307 or 308 re-sends the
// code and the token to wherever it points; any other implementation must not follow
// one either. Nor may it retry a request: a retried call can run twice, and a success
// after a retry looks like one run. A failure is marked not dispatched only when
// httptrace shows that no attempt wrote the request, so a client that makes its
// attempts outside the request's context gets no such mark.
func WithHTTPClient(c connect.HTTPClient) Option { return func(cfg *config) { cfg.httpClient = c } }

// WithToken sends "Authorization: Bearer <token>" on every call. Omit it for a
// keyless (dev/open) server.
func WithToken(token string) Option { return func(cfg *config) { cfg.token = token } }

// WithJavaScriptGrantProfile selects a named server-side capability only for
// RunJavaScript. Grant support differs by operation; applying one profile to every
// call made isolated project runs fail on providers that only broker snippets.
func WithJavaScriptGrantProfile(profile string) Option {
	return func(cfg *config) { cfg.jsGrant = profile }
}

// WithProjectGrantProfile selects a named server-side capability only for
// RunProject. Call Describe first: docker and OpenShell advertise it, E2B and Docker
// Cloud only with their egress guard configured, WASM and agent-sandbox never.
func WithProjectGrantProfile(profile string) Option {
	return func(cfg *config) { cfg.projectGrant = profile }
}

// WithInsecureHTTP explicitly permits cleartext HTTP to a non-loopback host.
// Omit it in production: without this opt-in New fails closed so code:run bearer
// credentials and submitted source cannot silently cross an unencrypted network.
func WithInsecureHTTP() Option {
	return func(cfg *config) { cfg.insecureHTTP = true }
}

// WithRecorder hands every run's checked exchange to r, so a harness can sign
// and keep it.
func WithRecorder(r Recorder) Option {
	return func(cfg *config) { cfg.recorder = r }
}

// WithDaemonName names the daemon this client talks to, in the application's own words
// (DaemonNamePattern: never a URL). A session's Checkpoint states it, and AttachSession
// takes only a checkpoint that names it, so a checkpoint read from a store can only reach a
// daemon the application configured. Without it, sessions cannot be checkpointed or
// attached.
func WithDaemonName(name string) Option {
	return func(cfg *config) { cfg.daemonName = name }
}

// WithConnectOptions passes extra connect client options (e.g. JSON). Nothing is compressed
// unless connect.WithSendGzip is given, which turns compression on both ways: the client
// compresses its requests, and the daemon answers a compressed request in kind. The client
// speaks the Connect protocol only: with connect.WithGRPC or connect.WithGRPCWeb every call
// is refused before it is sent.
func WithConnectOptions(o ...connect.ClientOption) Option {
	return func(cfg *config) { cfg.opts = append(cfg.opts, o...) }
}

type traceKey struct{}

// NewTraceContext returns ctx carrying an opaque correlation id that RunJavaScript
// and RunProject will send with the run. The daemon records it on that run's audit
// line and does nothing else with it, which lets a caller JOIN plimsoll's
// metadata-only record to its own record of the same request — the reason
// plimsoll can decline to keep a second copy of the path and body without
// leaving "which record did the agent read" unanswerable.
//
// It is a context value rather than a client Option because the id is per REQUEST,
// not per connection: one embedded client serves many runs, and a connection-scoped
// id would stamp them all the same. That also matches where such an id already
// lives: an upstream MCP proxy can carry one across its boundary, and its server
// can pass that same value to NewTraceContext.
//
// The id must be opaque: [A-Za-z0-9._:-] up to 64 bytes, or the server drops it.
// Put no meaning in it. The meaning belongs in the caller's log.
func NewTraceContext(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, id)
}

// TraceIDFrom returns the correlation id carried by ctx, or "". A run without one
// is the normal case for a caller that does not correlate its logs.
func TraceIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(traceKey{}).(string)
	return id
}

var (
	// ErrInvalidBaseURL marks malformed, relative, or non-HTTP(S) endpoints.
	ErrInvalidBaseURL = errors.New("client: invalid plimsoll base URL")
	// ErrInsecureHTTP marks a non-loopback cleartext endpoint that was not
	// explicitly authorized with WithInsecureHTTP.
	ErrInsecureHTTP = errors.New("client: cleartext HTTP to a non-loopback plimsoll requires WithInsecureHTTP")
	// ErrInvalidDaemonName marks a WithDaemonName outside DaemonNamePattern.
	ErrInvalidDaemonName = errors.New("client: a daemon name is 1 to 64 of [A-Za-z0-9._-], never a URL")
)

// refuseRedirect keeps the default client from following a redirect. A Connect call
// has none, and following a 307 or 308 sends the request again, the code in it
// included, to wherever the redirect points (Go drops the token only when the host
// changes). The redirect comes back as the answer, which Connect reports as an error.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// New returns a checked Remote dialing an absolute HTTP(S) base URL. Loopback
// HTTP is allowed for local development; cleartext transport to any other host
// requires the explicit WithInsecureHTTP option.
func New(baseURL string, opts ...Option) (*Remote, error) {
	cfg := &config{httpClient: &http.Client{Timeout: defaultHTTPTimeout, CheckRedirect: refuseRedirect},
		rateRetries: DefaultRateLimitRetries, rateMaxWait: DefaultRateLimitMaxWait, sleep: sleepFor}
	for _, o := range opts {
		o(cfg)
	}
	if hc, ok := cfg.httpClient.(*http.Client); ok {
		c := *hc
		c.CheckRedirect = refuseRedirect
		cfg.httpClient = &c
	}
	checkedURL, err := validateBaseURL(baseURL, cfg.insecureHTTP)
	if err != nil {
		return nil, err
	}
	if cfg.daemonName != "" && !daemonNameForm.MatchString(cfg.daemonName) {
		return nil, ErrInvalidDaemonName
	}
	connectOpts := []connect.ClientOption{
		connect.WithReadMaxBytes(MaxResponseBytes),
		connect.WithCodec(wirelists.Proto(maxAnswerItems)),
		connect.WithInterceptors(connectOnly()),
	}
	connectOpts = append(connectOpts, cfg.opts...)
	if cfg.rateRetries > 0 {
		// Outside the binding, so each attempt is a request of its own with a fresh ID, and
		// the retry reads only answers their binding has settled.
		connectOpts = append(connectOpts, connect.WithInterceptors(retryRateLimits(cfg.rateRetries, cfg.rateMaxWait, cfg.sleep)))
	}
	// Last, so innermost: the binding sees each HTTP request and its answer.
	connectOpts = append(connectOpts, connect.WithInterceptors(bindAnswers()))
	return &Remote{
		client:       plimsollv1connect.NewSandboxServiceClient(bindingHTTPClient{cfg.httpClient}, checkedURL, connectOpts...),
		token:        cfg.token,
		jsGrant:      cfg.jsGrant,
		projectGrant: cfg.projectGrant,
		recorder:     cfg.recorder,
		daemonName:   cfg.daemonName,
	}, nil
}

func validateBaseURL(raw string, allowInsecureHTTP bool) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%w: URL must be non-empty and contain no surrounding whitespace", ErrInvalidBaseURL)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: must be an absolute HTTP or HTTPS URL", ErrInvalidBaseURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: scheme must be http or https", ErrInvalidBaseURL)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return "", fmt.Errorf("%w: userinfo, query, and fragment are not permitted", ErrInvalidBaseURL)
	}
	if scheme == "http" && !isLoopbackHost(u.Hostname()) && !allowInsecureHTTP {
		return "", ErrInsecureHTTP
	}
	u.Scheme = scheme
	return u.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// timeoutMs converts a Duration to the proto int32 milliseconds field, clamping
// rather than truncating: a budget beyond int32 (~24.8 days) would otherwise wrap to
// a negative/short value, silently enforcing a far shorter deadline than requested.
func timeoutMs(d time.Duration) int32 {
	ms := d.Milliseconds()
	if d <= 0 {
		return 0
	}
	if ms == 0 {
		return 1
	}
	if ms > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(ms)
}

func minimumIsolationWire(minimum sandbox.IsolationClass) string {
	if minimum == sandbox.IsolationUnknown {
		return ""
	}
	return minimum.String()
}

func (r *Remote) Name() string { return "plimsoll-rpc" }

// IsolationClass is Unknown: a remote server's provider — and thus its boundary
// tier — cannot be asserted locally before a call. Each response reports the tier
// the run actually used (Result.Isolation / ProjectResult.Isolation).
func (r *Remote) IsolationClass() sandbox.IsolationClass { return sandbox.IsolationUnknown }

func (r *Remote) auth(req interface{ Header() http.Header }) {
	if r.token != "" {
		req.Header().Set("Authorization", "Bearer "+r.token)
	}
}

// Info is a remote plimsolld's self-description: which provider is active,
// its isolation tier, and whether RunProject works there.
type Info struct {
	Sandbox                  string
	Isolation                sandbox.IsolationClass
	SupportsProject          bool
	SupportsModule           bool
	SupportsJavaScriptGrants bool
	SupportsProjectGrants    bool
	// Protocol is the number the daemon serves. Compare it with Protocol before
	// relying on the daemon; every Run request is checked against it again.
	Protocol uint32
	// SupportsSessions says OpenSession works here; the lifetime and idle timeout
	// are the daemon's, which a session may ask to shorten.
	SupportsSessions   bool
	SessionLifetime    time.Duration
	SessionIdleTimeout time.Duration
	// SessionsPerCaller and SessionsPerOwner are the daemon's caps on one caller's
	// sessions and on one owner's of them (SessionOptions.Owner), 0 when there is none.
	SessionsPerCaller int
	SessionsPerOwner  int
	// SessionPool is how many sandboxes the daemon keeps ready for sessions, 0 when it
	// keeps none: with one, a cell run with CellOptions.PreferWarm, or a session opened
	// with SessionOptions.WarmOnly, can answer without a sandbox being made for it.
	// Stated with SupportsSessions.
	SessionPool int
	// IsolationQualification is the sentence the provider states beside its tier, "" when
	// it has none (the WSL containers provider's per-run mode states Microsoft's). Show
	// it wherever the tier is shown. Informational, like the tier, and a daemon that
	// states none is a normal answer: do not require it.
	IsolationQualification string
	// SessionEnvironment is where a session's calls run (every kind in one sandbox;
	// on docker the project image), stated with SupportsSessions. Informational, like
	// Environments.
	SessionEnvironment sandbox.PayloadEnvironment
	// Environments and Resources are the daemon's informational statements (see
	// sandbox.PayloadEnvironment): configuration, never attestation, and enforced
	// by nothing. Equal identities mean the same software; an empty one claims nothing.
	Environments sandbox.Environments
	Resources    sandbox.Resources
}

// Protocol is the wire protocol number this client speaks (protocol.Number). It
// is stamped on every request; a daemon on another number refuses the request
// before reading its payload.
const Protocol = protocol.Number

// Describe asks the server for its active provider's measured capabilities, so a
// consumer advertises facts instead of assuming a tier the provider may not honor.
func (r *Remote) Describe(ctx context.Context) (Info, error) {
	req := connect.NewRequest(&plimsollv1.DescribeRequest{})
	r.auth(req)
	resp, err := r.client.Describe(ctx, req)
	if err != nil {
		return Info{}, restoreSandboxError(err)
	}
	return Info{
		Sandbox:                  resp.Msg.GetSandbox(),
		Isolation:                sandbox.ParseIsolationClass(resp.Msg.GetIsolation()),
		SupportsProject:          resp.Msg.GetSupportsProject(),
		SupportsModule:           resp.Msg.GetSupportsModule(),
		SupportsJavaScriptGrants: resp.Msg.GetSupportsJavascriptGrants(),
		SupportsProjectGrants:    resp.Msg.GetSupportsProjectGrants(),
		Protocol:                 resp.Msg.GetProtocol(),
		SupportsSessions:         resp.Msg.GetSupportsSessions(),
		SessionLifetime:          time.Duration(resp.Msg.GetSessionLifetimeMs()) * time.Millisecond,
		SessionIdleTimeout:       time.Duration(resp.Msg.GetSessionIdleTimeoutMs()) * time.Millisecond,
		SessionEnvironment:       payloadEnvironment(resp.Msg.GetSessionEnvironment()),
		SessionsPerCaller:        int(resp.Msg.GetMaxSessionsPerCaller()),
		SessionsPerOwner:         int(resp.Msg.GetMaxSessionsPerOwner()),
		SessionPool:              int(resp.Msg.GetSessionPool()),
		IsolationQualification:   resp.Msg.GetIsolationQualification(),
		Environments: sandbox.Environments{
			JavaScript: payloadEnvironment(resp.Msg.GetJavascriptEnvironment()),
			Project:    payloadEnvironment(resp.Msg.GetProjectEnvironment()),
			Module:     payloadEnvironment(resp.Msg.GetModuleEnvironment()),
			Policy:     resp.Msg.GetPolicy(),
		},
		Resources: sandbox.Resources{
			MemoryMB:  int(resp.Msg.GetResources().GetMemoryMb()),
			CPUs:      resp.Msg.GetResources().GetCpus(),
			PidsLimit: int(resp.Msg.GetResources().GetPids()),
			DiskMB:    int(resp.Msg.GetResources().GetDiskMb()),
		},
	}, nil
}

func payloadEnvironment(e *plimsollv1.PayloadEnvironment) sandbox.PayloadEnvironment {
	var langs []sandbox.Language
	for _, l := range e.GetLanguages() {
		langs = append(langs, sandbox.Language(l))
	}
	return sandbox.PayloadEnvironment{
		Identity:         e.GetIdentity(),
		SoftwareIdentity: e.GetSoftwareIdentity(),
		MaxTimeout:       time.Duration(e.GetMaxTimeoutMs()) * time.Millisecond,
		Languages:        langs,
	}
}

func (r *Remote) RunJavaScript(ctx context.Context, in sandbox.Request) (sandbox.Result, error) {
	if err := sandbox.ValidateRequest(in); err != nil {
		return sandbox.Result{Sandbox: r.Name()}, err
	}
	if in.Grant != nil {
		return sandbox.Result{Sandbox: r.Name()}, ErrRawGrantUnsupported
	}
	req := r.envelope(ctx, in.Timeout, in.MinimumIsolation, in.Software)
	req.Payload = &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{
		Code:         in.Code,
		GrantProfile: r.jsGrant,
	}}
	resp, rec, err := r.run(ctx, req)
	if resp == nil {
		return sandbox.Result{Sandbox: r.Name()}, err
	}
	result, ok := javascriptResult(resp, rec)
	if !ok {
		return sandbox.Result{Sandbox: r.Name()}, connect.NewError(connect.CodeDataLoss, ErrResultKindMismatch)
	}
	return result, err
}

func (r *Remote) RunProject(ctx context.Context, in sandbox.ProjectRequest) (sandbox.ProjectResult, error) {
	if err := sandbox.ValidateProjectRequest(in); err != nil {
		return sandbox.ProjectResult{Sandbox: r.Name()}, err
	}
	if in.Grant != nil {
		return sandbox.ProjectResult{Sandbox: r.Name()}, ErrRawGrantUnsupported
	}
	preq := &plimsollv1.ProjectRun{
		Steps:        in.Steps,
		Artifacts:    in.Artifacts,
		GrantProfile: r.projectGrant,
	}
	for _, f := range in.Files {
		preq.Files = append(preq.Files, &plimsollv1.ProjectFile{Path: f.Path, Content: f.Content})
	}
	req := r.envelope(ctx, in.Timeout, in.MinimumIsolation, in.Software)
	req.Payload = &plimsollv1.RunRequest_Project{Project: preq}
	resp, rec, err := r.run(ctx, req)
	if resp == nil {
		return sandbox.ProjectResult{Sandbox: r.Name()}, err
	}
	out, ok := projectResult(resp, rec)
	if !ok {
		return sandbox.ProjectResult{Sandbox: r.Name()}, connect.NewError(connect.CodeDataLoss, ErrResultKindMismatch)
	}
	return out, err
}

// CellOptions is how Run runs a cell by itself (RunCell).
type CellOptions struct {
	// PreferWarm lets the daemon run the cell in a sandbox it keeps ready for sessions
	// (Info.SessionPool): one that has run only plimsoll's own programs, with the cell's
	// interpreter already running, claimed for this call alone and deleted after it, so
	// the call answers without a sandbox being made for it. When none fits (no pool,
	// none waiting, a session image that does not run the language or meet the
	// software rule) the cell runs in a sandbox made for it, as without the flag: a miss
	// is never a refusal. CellResult.Warm says which ran.
	PreferWarm bool
}

// RunCell runs a cell by itself: code for an interpreter of its language, its files
// written into the work directory first, its final expression's value printed, in a
// sandbox of its own that keeps nothing after the call (the result states
// InterpreterStarted and InterpreterEnded). With no pool member, the daemon runs it as
// a project of one step (the files, the code and a runner that runs it as a session's
// interpreter does); a daemon that runs no projects runs a JavaScript cell without
// files as a snippet. Files under .plimsoll/, where the code and the runner go, are
// refused.
//
// What PreferWarm costs: a pool member runs the cell in the session image (on docker
// the project image, which a fresh cell uses too), in a sandbox that waited up to the
// pool's idle bound with plimsoll's interpreters running in it. The record is a single
// run's on either path; which path ran is the answer's Warm, which the record does not
// cover. A deterministic cell answers the same on both, except that a traceback names
// its file differently and a fresh cell passes on an exit code its code chose (a pool
// member's interpreter reports 1).
func (r *Remote) RunCell(ctx context.Context, in sandbox.CellRequest, opts CellOptions) (sandbox.CellResult, error) {
	if err := sandbox.ValidateCellRequest(in); err != nil {
		return sandbox.CellResult{Sandbox: r.Name()}, err
	}
	c := &plimsollv1.CellRun{Language: string(in.Language), Code: in.Code}
	for _, f := range in.Files {
		c.Files = append(c.Files, &plimsollv1.ProjectFile{Path: f.Path, Content: f.Content})
	}
	req := r.envelope(ctx, in.Timeout, in.MinimumIsolation, in.Software)
	req.PreferWarm = opts.PreferWarm
	req.Payload = &plimsollv1.RunRequest_Cell{Cell: c}
	resp, rec, err := r.run(ctx, req)
	if resp == nil {
		return sandbox.CellResult{Sandbox: r.Name()}, err
	}
	out, ok := cellResult(resp, rec)
	if !ok {
		return sandbox.CellResult{Sandbox: r.Name()}, connect.NewError(connect.CodeDataLoss, ErrResultKindMismatch)
	}
	return out, err
}

// javascriptResult maps a snippet's response; false when it holds another kind.
func javascriptResult(resp *plimsollv1.RunResponse, rec *sandbox.RunRecord) (sandbox.Result, bool) {
	m, ok := resp.GetResult().(*plimsollv1.RunResponse_Javascript)
	if !ok {
		return sandbox.Result{}, false
	}
	return sandbox.Result{
		Stdout:              string(m.Javascript.GetStdout()),
		Stderr:              string(m.Javascript.GetStderr()),
		StdoutTruncated:     m.Javascript.GetStdoutTruncated(),
		StderrTruncated:     m.Javascript.GetStderrTruncated(),
		ExitCode:            int(m.Javascript.GetExitCode()),
		TimedOut:            m.Javascript.GetTimedOut(),
		Duration:            time.Duration(resp.GetDurationMs()) * time.Millisecond,
		Sandbox:             resp.GetSandbox(),
		Isolation:           sandbox.ParseIsolationClass(resp.GetIsolation()),
		SoftwareIdentity:    resp.GetSoftwareIdentity(),
		EnvironmentIdentity: resp.GetEnvironment(),
		Instance:            resp.GetInstance(),
		Advice:              adviceFromWire(m.Javascript.GetAdvice()),
		Record:              rec,
	}, true
}

// cellResult maps a cell's response; false when it holds another kind.
func cellResult(resp *plimsollv1.RunResponse, rec *sandbox.RunRecord) (sandbox.CellResult, bool) {
	m, ok := resp.GetResult().(*plimsollv1.RunResponse_Cell)
	if !ok {
		return sandbox.CellResult{}, false
	}
	return sandbox.CellResult{
		Stdout:              string(m.Cell.GetStdout()),
		Stderr:              string(m.Cell.GetStderr()),
		StdoutTruncated:     m.Cell.GetStdoutTruncated(),
		StderrTruncated:     m.Cell.GetStderrTruncated(),
		ExitCode:            int(m.Cell.GetExitCode()),
		TimedOut:            m.Cell.GetTimedOut(),
		InterpreterStarted:  m.Cell.GetInterpreterStarted(),
		InterpreterEnded:    m.Cell.GetInterpreterEnded(),
		Duration:            time.Duration(resp.GetDurationMs()) * time.Millisecond,
		Sandbox:             resp.GetSandbox(),
		Isolation:           sandbox.ParseIsolationClass(resp.GetIsolation()),
		SoftwareIdentity:    resp.GetSoftwareIdentity(),
		EnvironmentIdentity: resp.GetEnvironment(),
		Instance:            resp.GetInstance(),
		Warm:                resp.GetWarm(),
		Record:              rec,
	}, true
}

// filesResult maps a file call's response; false when it holds another kind.
func filesResult(resp *plimsollv1.RunResponse, rec *sandbox.RunRecord) (sandbox.FilesResult, bool) {
	m, ok := resp.GetResult().(*plimsollv1.RunResponse_Files)
	if !ok {
		return sandbox.FilesResult{}, false
	}
	outcome, answer := fileswire.Answer(m.Files)
	return sandbox.FilesResult{
		Outcome:             outcome,
		FilesAnswer:         answer,
		Duration:            time.Duration(resp.GetDurationMs()) * time.Millisecond,
		Sandbox:             resp.GetSandbox(),
		Isolation:           sandbox.ParseIsolationClass(resp.GetIsolation()),
		SoftwareIdentity:    resp.GetSoftwareIdentity(),
		EnvironmentIdentity: resp.GetEnvironment(),
		Instance:            resp.GetInstance(),
		Record:              rec,
	}, true
}

// projectResult maps a project's response; false when it holds another kind.
func projectResult(resp *plimsollv1.RunResponse, rec *sandbox.RunRecord) (sandbox.ProjectResult, bool) {
	pm, ok := resp.GetResult().(*plimsollv1.RunResponse_Project)
	if !ok {
		return sandbox.ProjectResult{}, false
	}
	m := pm.Project
	out := sandbox.ProjectResult{
		Sandbox:             resp.GetSandbox(),
		Isolation:           sandbox.ParseIsolationClass(resp.GetIsolation()),
		SoftwareIdentity:    resp.GetSoftwareIdentity(),
		EnvironmentIdentity: resp.GetEnvironment(),
		Instance:            resp.GetInstance(),
		Outcome:             wireenum.OutcomeFromWire(m.GetOutcome()),
		Detail:              m.GetOutcomeDetail(),
		ArtifactsTruncated:  m.GetArtifactsTruncated(),
		Advice:              adviceFromWire(m.GetAdvice()),
		Record:              rec,
	}
	for _, s := range m.GetSteps() {
		out.Steps = append(out.Steps, sandbox.StepResult{
			Command:         s.GetCommand(),
			Stdout:          string(s.GetStdout()),
			Stderr:          string(s.GetStderr()),
			StdoutTruncated: s.GetStdoutTruncated(),
			StderrTruncated: s.GetStderrTruncated(),
			ExitCode:        int(s.GetExitCode()),
			TimedOut:        s.GetTimedOut(),
			Duration:        time.Duration(s.GetDurationMs()) * time.Millisecond,
		})
	}
	for _, a := range m.GetArtifacts() {
		out.Artifacts = append(out.Artifacts, sandbox.Artifact{Path: a.GetPath(), Content: a.GetContent()})
	}
	return out, true
}

// RunModule runs a compiled simulator once per row on the remote provider. The
// request is validated here first, so a malformed table never leaves the
// process, and the returned isolation evidence is checked against the floor
// exactly as for the other two operations.
func (r *Remote) RunModule(ctx context.Context, in sandbox.ModuleRequest) (sandbox.ModuleResult, error) {
	if err := sandbox.ValidateModuleRequest(in); err != nil {
		return sandbox.ModuleResult{Sandbox: r.Name()}, err
	}
	mreq := &plimsollv1.ModuleRun{
		Model:   in.Model,
		EndTime: in.EndTime,
		Step:    in.Step,
	}
	for _, row := range in.Rows {
		mreq.Rows = append(mreq.Rows, &plimsollv1.ModuleRow{Values: row})
	}
	req := r.envelope(ctx, in.Timeout, in.MinimumIsolation, in.Software)
	req.Payload = &plimsollv1.RunRequest_Module{Module: mreq}
	resp, rec, err := r.run(ctx, req)
	if resp == nil {
		return sandbox.ModuleResult{Sandbox: r.Name()}, err
	}
	mm, ok := resp.GetResult().(*plimsollv1.RunResponse_Module)
	if !ok {
		return sandbox.ModuleResult{Sandbox: r.Name()}, connect.NewError(connect.CodeDataLoss, ErrResultKindMismatch)
	}
	m := mm.Module
	out := sandbox.ModuleResult{
		Width:               int(m.GetWidth()),
		Sandbox:             resp.GetSandbox(),
		Isolation:           sandbox.ParseIsolationClass(resp.GetIsolation()),
		SoftwareIdentity:    resp.GetSoftwareIdentity(),
		EnvironmentIdentity: resp.GetEnvironment(),
		Instance:            resp.GetInstance(),
		Outcome:             wireenum.OutcomeFromWire(m.GetOutcome()),
		Detail:              m.GetOutcomeDetail(),
		Stdout:              string(m.GetStdout()),
		Stderr:              string(m.GetStderr()),
		Duration:            time.Duration(resp.GetDurationMs()) * time.Millisecond,
		Record:              rec,
	}
	for _, run := range m.GetRuns() {
		out.Runs = append(out.Runs, sandbox.ModuleRun{Status: run.GetStatus(), Outputs: run.GetOutputs()})
	}
	return out, err
}

// envelope builds the shared part of every request: the protocol number this
// client speaks, the caller's floor, the trace id from ctx, and the timeout.
func (r *Remote) envelope(ctx context.Context, timeout time.Duration, minimum sandbox.IsolationClass, software sandbox.SoftwareRule) *plimsollv1.RunRequest {
	return &plimsollv1.RunRequest{
		Protocol:         Protocol,
		MinimumIsolation: minimumIsolationWire(minimum),
		TraceId:          TraceIDFrom(ctx),
		TimeoutMs:        timeoutMs(timeout),
		SoftwareRule:     softwarewire.ToWire(software),
	}
}

// Exchange sends a prepared Run request exactly as given (nothing is stamped on
// it, not even the protocol number) and returns the response with its checked
// run record, after handing both to the Recorder if one is set. It is for a
// harness that stores requests and sends them again; RunJavaScript, RunProject
// and RunModule are the ordinary way to run code. Errors are those of the three
// run methods.
func (r *Remote) Exchange(ctx context.Context, msg *plimsollv1.RunRequest) (*plimsollv1.RunResponse, *sandbox.RunRecord, error) {
	return r.run(ctx, msg)
}

// run sends one envelope and returns the response envelope with its run record
// checked against what was sent and received; a response without one is DataLoss
// wrapping record.ErrNoRecord. A transport or server error is restored to the sandbox package's
// sentinels where one applies. A record that does not match, or whose isolation is
// below the request's floor (sandbox.ErrIsolationEvidenceMismatch), is DataLoss,
// since the run may have executed; the response still comes back with it, so the
// caller keeps the result it was given. Only an exchange that checked reaches the
// Recorder.
func (r *Remote) run(ctx context.Context, msg *plimsollv1.RunRequest) (*plimsollv1.RunResponse, *sandbox.RunRecord, error) {
	req := connect.NewRequest(msg)
	r.auth(req)
	resp, err := r.client.Run(ctx, req)
	if err != nil {
		return nil, nil, restoreSandboxError(err)
	}
	rec, err := record.Check(msg, resp.Msg)
	if err != nil {
		return resp.Msg, nil, connect.NewError(connect.CodeDataLoss, err)
	}
	if r.recorder != nil {
		if err := r.recorder.Record(msg, resp.Msg); err != nil {
			return resp.Msg, rec, fmt.Errorf("%w: %w", ErrNotRecorded, err)
		}
	}
	return resp.Msg, rec, nil
}

// adviceFromWire retains the caller's post-dispatch evidence for both operations.
// The service selects the audience; the client neither analyzes nor grants routes.
func adviceFromWire(in []*plimsollv1.AdviceFinding) []sandbox.AdviceFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]sandbox.AdviceFinding, 0, len(in))
	for _, f := range in {
		out = append(out, sandbox.AdviceFinding{
			Pattern: f.GetPattern(), Severity: f.GetSeverity(), Remedy: f.GetRemedy(),
			Method: f.GetMethod(), Route: f.GetRoute(), Detail: f.GetDetail(),
			SuggestedMethod: f.GetSuggestedMethod(), SuggestedRoute: f.GetSuggestedRoute(),
			ExtraCalls:   int(f.GetExtraCalls()),
			AddedLatency: time.Duration(f.GetAddedLatencyMs()) * time.Millisecond,
			BytesMoved:   f.GetBytesMoved(),
		})
	}
	return out
}

// restoreSandboxError preserves Sandbox's local error contract across RPC while
// retaining the underlying Connect error (and therefore its status code/details).
// This keeps errors.Is behavior identical when a consumer swaps a local provider
// for Remote, and so does sandbox.NotDispatchedReason: the daemon's NotDispatched
// detail comes back as the same sandbox.NotDispatchedError a local provider
// returns. The detail's reason, not the message text, separates the two meanings
// FailedPrecondition and Unimplemented each carry.
func restoreSandboxError(err error) error {
	if err == nil {
		return nil
	}
	reason, limit, marked := notDispatchedDetail(err)
	var sentinel error
	if end, ok := sessionEndedDetail(err); ok {
		sentinel = end
	}
	switch code := connect.CodeOf(err); code {
	case connect.CodeCanceled, connect.CodeDeadlineExceeded:
		ctxErr := context.Canceled
		if code == connect.CodeDeadlineExceeded {
			ctxErr = context.DeadlineExceeded
		}
		// A session's end stated beside the code is kept: the call was canceled or ran
		// out of time, and the session ended too (finding release-89).
		if sentinel != nil {
			sentinel = errors.Join(ctxErr, sentinel)
		} else {
			sentinel = ctxErr
		}
	case connect.CodeFailedPrecondition:
		switch {
		case sentinel != nil: // the session ended
		case reason == sandbox.RefusalPermission:
			// Another worker attached the session (or its generation is spent); the
			// session has not ended.
			sentinel = ErrStaleOwner
		case reason == sandbox.RefusalRequest:
			// An attach whose checkpoint is not the head, or a call whose head is not, told
			// by the daemon's constant text and, for a call, the daemon's head beside it; any
			// other refusal with this reason is left without a sentinel.
			if checkpointMismatch(err) {
				sentinel = ErrCheckpointMismatch
				if headMismatchDetail(err) != nil {
					sentinel = ErrHeadMismatch
				}
			}
		case reason == sandbox.RefusalIsolation:
			sentinel = sandbox.ErrInsufficientIsolation
		case reason == sandbox.RefusalEnvironment:
			sentinel = sandbox.ErrSoftwareMismatch
		default:
			sentinel = sandbox.ErrDisabled
		}
	case connect.CodeUnimplemented:
		if reason == sandbox.RefusalProtocol {
			sentinel = ErrProtocolMismatch
		} else {
			sentinel = sandbox.ErrUnsupported
		}
	case connect.CodeResourceExhausted:
		// Only the daemon's capacity refusal is "at capacity, retry later". The same code
		// also refuses an over-size request (reason request: retrying the same request
		// fails the same way) and is connect-go's own error for an answer over the
		// client's read limit, which arrives after the code ran and carries no mark
		// (review, 2026-10-23).
		switch {
		case marked && reason == sandbox.RefusalCapacity:
			sentinel = sandbox.ErrAtCapacity
		case marked && reason == sandbox.RefusalRequest:
			sentinel = sandbox.ErrInvalidRequest
		}
	case connect.CodeInvalidArgument:
		sentinel = sandbox.ErrInvalidRequest
	}
	if sentinel != nil && !errors.Is(err, sentinel) {
		err = errors.Join(sentinel, err)
	}
	if marked && reason == sandbox.RefusalCapacity {
		// The limit that shed it, so sandbox.CapacityLimitOf tells a limit a close of the
		// caller's own sessions frees from one no close cures (finding release-115), and the
		// wait the refusal states, which sandbox.RetryAfterOf reads.
		wait, _ := retryAfterDetail(err)
		return sandbox.WithRetryAfter(sandbox.AtCapacity(limit, err), wait)
	}
	if marked {
		return sandbox.NotDispatched(reason, err)
	}
	return err
}

// notDispatchedDetail reads the daemon's NotDispatched error detail: the reason and,
// on a capacity refusal, the limit (CapacityUnstated when the daemon stated none or one
// this client cannot name). false means the daemon did not state that nothing ran, so
// execution may have occurred.
func notDispatchedDetail(err error) (sandbox.Refusal, sandbox.CapacityLimit, bool) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return sandbox.RefusalUnknown, sandbox.CapacityUnstated, false
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if nd, ok := v.(*plimsollv1.NotDispatched); ok {
			reason := wireenum.RefusalFromWire(nd.GetReason())
			limit := sandbox.CapacityUnstated
			if reason == sandbox.RefusalCapacity {
				limit = wireenum.CapacityLimitFromWire(nd.GetLimit())
			}
			return reason, limit, true
		}
	}
	return sandbox.RefusalUnknown, sandbox.CapacityUnstated, false
}

// sessionEndedDetail reads the daemon's SessionEnded error detail as the
// sandbox package's typed end, so errors.Is(err, sandbox.ErrSessionEnded) and
// sandbox.SessionEndReason work across RPC as they do in process.
func sessionEndedDetail(err error) (*sandbox.SessionEndedError, bool) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return nil, false
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if se, ok := v.(*plimsollv1.SessionEnded); ok {
			// The detail itself says the session ended, so an unspecified reason is an end
			// this client cannot name, never "open", as the TypeScript client already read
			// it (review B8, 2026-10-23).
			reason := wireenum.SessionEndFromWire(se.GetReason())
			if reason == sandbox.SessionOpen {
				reason = sandbox.SessionUnknown
			}
			return &sandbox.SessionEndedError{Reason: reason, Detail: se.GetDetail()}, true
		}
	}
	return nil, false
}

// compile-time check
var _ sandbox.Sandbox = (*Remote)(nil)
