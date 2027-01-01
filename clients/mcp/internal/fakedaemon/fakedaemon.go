// Package fakedaemon serves the real plimsolld RPC handler over test providers, for
// the MCP server's tests. It is test support: nothing else imports it.
package fakedaemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// Cells and fresh code the providers answer specially.
const (
	// Block waits until the test calls Release.
	Block = "plimsoll-test:block"
	// Breaks answers, then fails the call as a lost relay does: the code ran, the
	// answer is lost, and the daemon chains an unanswered record.
	Breaks = "plimsoll-test:breaks"
	// EndsSession answers, then the session ends (sandboxtest.CellEndsSession).
	EndsSession = sandboxtest.CellEndsSession
	// CutStderr writes more to stderr than is kept (sandboxtest.CellCutStderr).
	CutStderr = sandboxtest.CellCutStderr
)

var exitCode = regexp.MustCompile(`^exit ([0-9]+)$`)

// Provider keeps sessions as the in-memory provider does (a cell answers
// "<language> <n>: <code>" and lists its files on stderr) and runs fresh projects,
// answering the cell file of a fresh call with "fresh <language>: <code>", its other
// files on stderr and the exit code a cell of "exit N" asks for.
type Provider struct {
	*sandboxtest.Sessions
	// Tier is the tier it states (default container); ResultTier, when set, is the
	// one its results report instead, as a provider whose evidence changed would.
	Tier, ResultTier sandbox.IsolationClass
	// SessionLanguages, when set, is what a session states it runs (SetSessionLanguages
	// changes it while the daemon serves).
	SessionLanguages []sandbox.Language
	// OpenDelay holds every session open this long; CloseDelay is how long an ended
	// session's sandbox takes to delete.
	OpenDelay, CloseDelay time.Duration
	// Sentence is the qualification it states beside its tier (Describe's isolation_qualification).
	Sentence string

	mu      sync.Mutex
	release chan struct{}
	blocked chan struct{}
	budget  time.Duration
	waiting int
	ends    chan string
}

// How a Block call ended (Ends).
const (
	// Canceled: the context the daemon ran it under ended, as when its caller left.
	Canceled = "canceled"
	// Released: the test called Release.
	Released = "released"
)

// Waiting is how many Block calls are waiting now.
func (p *Provider) Waiting() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waiting
}

// Ends carries how each Block call ended, Canceled or Released, one value a call in the
// order they stopped waiting. It holds 256 that nobody has read; a test that lets more
// end unread loses the later ones.
func (p *Provider) Ends() <-chan string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ends == nil {
		p.ends = make(chan string, 256)
	}
	return p.ends
}

// Budget is the time the last fresh run was asked to have.
func (p *Provider) Budget() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.budget
}

// Qualification is the sentence the provider states beside its tier, "" for none.
func (p *Provider) Qualification() string { return p.Sentence }

func (p *Provider) tier() sandbox.IsolationClass {
	if p.Tier == sandbox.IsolationUnknown {
		return sandbox.IsolationContainer
	}
	return p.Tier
}

func (p *Provider) resultTier() sandbox.IsolationClass {
	if p.ResultTier != sandbox.IsolationUnknown {
		return p.ResultTier
	}
	return p.tier()
}

func (p *Provider) Name() string                           { return "fake-sessions" }
func (p *Provider) IsolationClass() sandbox.IsolationClass { return p.tier() }
func (*Provider) SupportsProjects() bool                   { return true }
func (*Provider) Environments() sandbox.Environments {
	langs := []sandbox.Language{sandbox.LanguagePython, sandbox.LanguageJavaScript}
	return sandbox.Environments{Project: sandbox.PayloadEnvironment{Languages: langs}}
}

// SetSessionLanguages changes what sessions state they run, as a restarted daemon would.
func (p *Provider) SetSessionLanguages(langs []sandbox.Language) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.SessionLanguages = langs
}

func (p *Provider) SessionEnvironments() sandbox.Environments {
	p.mu.Lock()
	langs := p.SessionLanguages
	p.mu.Unlock()
	if langs == nil {
		langs = []sandbox.Language{sandbox.LanguagePython, sandbox.LanguageJavaScript}
	}
	// Describe states a session's languages from its JavaScript payload environment.
	env := sandbox.PayloadEnvironment{Languages: langs}
	return sandbox.Environments{JavaScript: env, Project: env}
}

// Ended waits up to within for the next Block call to end and says how, Canceled or
// Released; "" when none ended in that time.
func (p *Provider) Ended(within time.Duration) string {
	select {
	case how := <-p.Ends():
		return how
	case <-time.After(within):
		return ""
	}
}

// Stopped fails t unless the oldest Block end that nobody has read, or else the next one
// within the given time, is a cancellation: the work itself stopped, which a caller giving
// up its wait does not show. A test that lets an earlier run end unread reads that one here.
// when says what had just happened, for the failure. A call still waiting is released, so
// that the test's stops need not wait for it.
func (p *Provider) Stopped(t testing.TB, within time.Duration, when string) {
	t.Helper()
	switch how := p.Ended(within); how {
	case Canceled:
	case "":
		if p.Waiting() > 0 {
			p.Release()
		}
		t.Fatalf("%s: %s later the run was still going at the provider", when, within)
	default:
		t.Fatalf("%s: the run ended at the provider as %s, want canceled", when, how)
	}
}

// Blocked returns a channel closed when a Block call is waiting; Release lets it go.
func (p *Provider) Blocked() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked == nil {
		p.blocked, p.release = make(chan struct{}), make(chan struct{})
	}
	return p.blocked
}

func (p *Provider) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	close(p.release)
}

// Rearm makes Block calls wait again after a Release, until the next one.
func (p *Provider) Rearm() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blocked, p.release = nil, nil
}

func (p *Provider) wait(ctx context.Context) {
	p.Blocked()
	p.Ends()
	p.mu.Lock()
	release, ends := p.release, p.ends
	// Under the lock: two calls that block at once must not both close it.
	select {
	case <-p.blocked:
	default:
		close(p.blocked)
	}
	p.waiting++
	p.mu.Unlock()
	how := Released
	select {
	case <-release:
	case <-ctx.Done():
		how = Canceled
	}
	p.mu.Lock()
	p.waiting--
	p.mu.Unlock()
	select {
	case ends <- how:
	default:
	}
}

func (p *Provider) RunProject(ctx context.Context, req sandbox.ProjectRequest) (sandbox.ProjectResult, error) {
	p.mu.Lock()
	p.budget = req.Timeout
	p.mu.Unlock()
	var lang, code string
	var others []string
	for _, f := range req.Files {
		switch f.Path {
		case ".plimsoll/cell.py":
			lang, code = "python", f.Content
		case ".plimsoll/cell.js":
			lang, code = "javascript", f.Content
		default:
			if !strings.HasPrefix(f.Path, ".plimsoll/") {
				others = append(others, f.Path+"\n")
			}
		}
	}
	if code == Block {
		p.wait(ctx)
	}
	exit := 0
	if m := exitCode.FindStringSubmatch(code); m != nil {
		exit, _ = strconv.Atoi(m[1])
	}
	step := sandbox.StepResult{Command: req.Steps[0], ExitCode: exit, Stdout: fmt.Sprintf("fresh %s: %s", lang, code), Stderr: strings.Join(others, "")}
	if code == CutStderr {
		step.Stderr, step.StderrTruncated = "the start", true
	}
	return sandbox.ProjectResult{
		Sandbox: "fake-sessions", Isolation: p.resultTier(), Outcome: sandbox.ProjectOutcomeCompleted, Steps: []sandbox.StepResult{step},
	}, nil
}

func (p *Provider) OpenSession(ctx context.Context, opts sandbox.SessionOptions) (sandbox.Session, error) {
	if p.OpenDelay > 0 {
		time.Sleep(p.OpenDelay)
	}
	s, err := p.Sessions.OpenSession(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &session{FakeSession: s.(*sandboxtest.FakeSession), p: p}, nil
}

type session struct {
	*sandboxtest.FakeSession
	p          *Provider
	deleteOnce sync.Once
}

func (s *session) Isolation() sandbox.IsolationClass { return s.p.resultTier() }

func (s *session) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	result, err := s.FakeSession.RunJavaScript(ctx, req)
	result.Isolation = s.p.resultTier()
	return result, err
}

func (s *session) RunProject(ctx context.Context, req sandbox.ProjectRequest) (sandbox.ProjectResult, error) {
	result, err := s.FakeSession.RunProject(ctx, req)
	result.Isolation = s.p.resultTier()
	return result, err
}

func (s *session) Environments() sandbox.Environments { return s.p.SessionEnvironments() }

// Close ends the session at once, as every provider's does; its sandbox is gone (Done)
// once the delete has taken CloseDelay.
func (s *session) Close(ctx context.Context) error {
	err := s.FakeSession.Close(ctx)
	s.deleteOnceEnded()
	return err
}

// deleteOnceEnded starts the delete of a session that has ended, once.
func (s *session) deleteOnceEnded() {
	if s.p.CloseDelay <= 0 || s.Err() == nil {
		return
	}
	s.deleteOnce.Do(func() { time.AfterFunc(s.p.CloseDelay, s.FinishDelete) })
}

func (s *session) RunCell(ctx context.Context, req sandbox.CellRequest) (sandbox.CellResult, error) {
	if req.Code == Block {
		s.p.wait(ctx)
	}
	res, err := s.FakeSession.RunCell(ctx, req)
	s.deleteOnceEnded()
	res.Isolation = s.p.resultTier()
	if err == nil && req.Code == Breaks {
		return res, errors.New("the relay was lost after the code ran")
	}
	return res, err
}

// Daemon is one served fake.
type Daemon struct {
	URL      string
	Provider *Provider
	Service  *rpc.SandboxService
	stop     func()
	calls    *callCount
}

// callCount counts the procedures the daemon was asked for, by name.
type callCount struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *callCount) add(name string) {
	c.mu.Lock()
	c.n[name]++
	c.mu.Unlock()
}

// Calls is how many times the daemon was asked for a procedure ("Run", "OpenSession").
func (d *Daemon) Calls(name string) int {
	d.calls.mu.Lock()
	defer d.calls.mu.Unlock()
	return d.calls.n[name]
}

// Stop takes the daemon away, as a crash or a lost network would.
func (d *Daemon) Stop() { d.stop() }

// Options shape a daemon.
type Options struct {
	Sessions int // open sessions at once; 0 = sessions off
	Tier     sandbox.IsolationClass
	// ResultTier, SessionLanguages: see Provider.
	ResultTier       sandbox.IsolationClass
	SessionLanguages []sandbox.Language
	OpenDelay        time.Duration
	CloseDelay       time.Duration
	// PerOwner is the daemon's cap on one owner's sessions (SANDBOX_MAX_SESSIONS_PER_OWNER).
	PerOwner int
	// StripRequestID removes the daemon's echo of the request ID from every Run and
	// SessionRun answer, as an intermediary serving another request's answer would.
	StripRequestID bool
	// Pool is the session pool the daemon states (SANDBOX_SESSION_POOL); Warm is how
	// many warm-only opens the provider hands a session before it refuses them.
	Pool, Warm int
	// Qualification is the sentence the daemon states beside its tier.
	Qualification string
}

// Serve starts a daemon over a Provider.
func Serve(t testing.TB, o Options) *Daemon {
	t.Helper()
	p := &Provider{Sessions: &sandboxtest.Sessions{Warm: o.Warm, HoldDeletes: o.CloseDelay > 0}, Tier: o.Tier, ResultTier: o.ResultTier, SessionLanguages: o.SessionLanguages, OpenDelay: o.OpenDelay, CloseDelay: o.CloseDelay, Sentence: o.Qualification}
	svc := rpc.NewSandboxService(p)
	svc.Sessions = rpc.SessionConfig{MaxSessions: o.Sessions, MaxPerOwner: o.PerOwner, Pool: o.Pool, Lifetime: time.Hour, IdleTimeout: time.Hour}
	calls := &callCount{n: map[string]int{}}
	url, stop := serve(t, svc, o.StripRequestID, calls)
	return &Daemon{URL: url, Provider: p, Service: svc, stop: stop, calls: calls}
}

// ServeWasm starts a daemon over the wasm provider: snippets only, no sessions.
func ServeWasm(t testing.TB) string {
	t.Helper()
	url, _ := serve(t, rpc.NewSandboxService(sandboxtest.Wasm()), false, &callCount{n: map[string]int{}})
	return url
}

func serve(t testing.TB, svc *rpc.SandboxService, strip bool, calls *callCount) (string, func()) {
	return serveWith(t, svc, strip, calls, nil)
}

// serveWith is serve behind a token verifier (nil: open, as a development daemon is).
func serveWith(t testing.TB, svc *rpc.SandboxService, strip bool, calls *callCount, v rpc.TokenVerifier) (string, func()) {
	svc.Logger = slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(v)))
	mux.Handle(path, h)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.add(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		if strip && (strings.HasSuffix(r.URL.Path, "/Run") || strings.HasSuffix(r.URL.Path, "/SessionRun")) {
			w = stripping{w}
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(handler)
	// A run nobody released holds its request, which Close alone would wait for without a limit.
	stop := func() { srv.CloseClientConnections(); srv.Close() }
	t.Cleanup(stop)
	return srv.URL, stop
}

type stripping struct{ http.ResponseWriter }

func (s stripping) WriteHeader(code int) {
	s.Header().Del(protocol.RequestIDHeader)
	s.ResponseWriter.WriteHeader(code)
}

func (s stripping) Write(b []byte) (int, error) {
	s.Header().Del(protocol.RequestIDHeader)
	return s.ResponseWriter.Write(b)
}

func (s stripping) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// OpenSessions is how many of the daemon's sessions still hold a sandbox: open ones, and
// ended ones whose delete is not done.
func (d *Daemon) OpenSessions() int {
	n := 0
	for _, s := range d.Provider.Opened() {
		select {
		case <-s.Done():
		default:
			n++
		}
	}
	return n
}

// DownURL is a URL nothing answers.
func DownURL(t testing.TB) string {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	return url
}
