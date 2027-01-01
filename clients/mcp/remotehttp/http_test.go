package remotehttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/plimsollmark/plimsoll/clients/mcp/server"
	"github.com/plimsollmark/plimsoll/sandbox"
	"golang.org/x/net/netutil"
)

func TestRemoteConfigurationRefusesUnsafeStartup(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8750", PublicURL: testOrigin, StateDir: filepath.Join(t.TempDir(), "state"), Daemon: server.Config{Token: "dedicated", MinimumIsolation: sandbox.IsolationKernel, SigningKeyFile: "key", ReceiptsDir: "receipts"}}
	for _, change := range []func(*Config){func(c *Config) { c.Listen = "0.0.0.0:8750" }, func(c *Config) { c.Listen = "localhost:8750" }, func(c *Config) { c.Listen = "127.0.0.1:0" }, func(c *Config) { c.Listen = "127.0.0.1:65536" }, func(c *Config) { c.PublicURL = "http://mcp.example.test" }, func(c *Config) { c.PublicURL = testOrigin + "/mcp" }, func(c *Config) { c.PublicURL = "https://user@mcp.example.test" }, func(c *Config) { c.PublicURL = testOrigin + "?" }, func(c *Config) { c.PublicURL = "https://127.0.0.1" }, func(c *Config) { c.PublicURL = testOrigin + ":443" }, func(c *Config) { c.PublicURL = testOrigin + ":0" }, func(c *Config) { c.PublicURL = testOrigin + ":08443" }, func(c *Config) { c.VisitorHeader = "X-Forwarded-For: 1" }, func(c *Config) { c.VisitorHeader = "Authorization" }, func(c *Config) { c.StateDir = "relative" }, func(c *Config) { c.StateDir = "/" + strings.Repeat("d", maxSocketPath-len("//control.sock")+1) }, func(c *Config) { c.Daemon.Token = "" }, func(c *Config) { c.Daemon.MinimumIsolation = sandbox.IsolationContainer }, func(c *Config) { c.Daemon.InsecureHTTP = true }, func(c *Config) { c.Daemon.ReceiptsDir = "" }, func(c *Config) { c.Daemon.MaxSandboxes = 1 }} {
		cfg := base
		change(&cfg)
		if cfg.validate() == nil {
			t.Fatal("unsafe remote configuration accepted")
		}
	}
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
	longest := base
	longest.StateDir = "/" + strings.Repeat("d", maxSocketPath-len("//control.sock"))
	if err := longest.validate(); err != nil {
		t.Fatalf("a state directory whose socket path just fits was refused: %v", err)
	}
	withPort := base
	withPort.PublicURL = testOrigin + ":8443"
	if err := withPort.validate(); err != nil {
		t.Fatalf("a non-default HTTPS port was refused: %v", err)
	}
	if _, err := New(base); err == nil {
		t.Fatal("startup accepted an unenrolled owner")
	}
	f := newFixture(t)
	if err := f.e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.Daemon.Token = "incorrect"
	if _, err := New(cfg); err == nil {
		t.Fatal("startup accepted a refused daemon credential")
	}
	cfg = f.cfg
	// Make even the anonymous probe authenticated to prove startup rejects it.
	cfg.Daemon.HTTPClient = &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set("Authorization", "Bearer "+testDaemonToken)
		return http.DefaultTransport.RoundTrip(clone)
	})}
	if _, err := New(cfg); err == nil {
		t.Fatal("startup accepted a daemon admitting anonymous requests")
	}
}

func TestDedicatedHTTPRouteHostOriginAndDiscoveryPolicy(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/", "/metrics", "/debug/pprof/", "/oauth/authorize/", "/mcp/", "//mcp", "/a/../mcp", "/%6dcp", "/mcp%2f", "/owner/enable", "/plimsoll.v1.SandboxService/Run", "/state.json", "/audit.jsonl"} {
		requireStatus(t, request(f.e, "GET", path, nil, browser{}), 404)
	}
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "mcp.example.test"
		r.Header.Set("Forwarded", "host=attacker.example;proto=http")
		r.Header.Set("X-Forwarded-Host", "attacker.example")
		w := httptest.NewRecorder()
		f.e.ServeHTTP(w, r)
		requireStatus(t, w, 200)
		if strings.Contains(w.Body.String(), "attacker") || !strings.Contains(w.Body.String(), testOrigin) {
			t.Fatal("discovery trusted forwarded input")
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatal("unsafe discovery headers")
		}
	}
	requireStatus(t, request(f.e, "POST", "/.well-known/oauth-protected-resource", nil, browser{}), 405)
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Host = "attacker.example"
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 403)
	r.Host = "mcp.example.test"
	r.Header.Set("Origin", "null")
	w = httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 403)
	r.Header.Set("Origin", "https://claude.ai")
	r.Header.Add("Origin", testOrigin)
	w = httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 403)
	r.Header.Del("Origin")
	r.Header.Set("X-HTTP-Method-Override", "GET")
	w = httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 404)
	requireStatus(t, request(f.e, "GET", "/mcp?access_token=not-accepted", nil, browser{}), 400)
	for _, method := range []string{"POST", "GET", "DELETE"} {
		w = request(f.e, method, "/mcp", nil, browser{})
		requireStatus(t, w, 401)
		if !strings.Contains(w.Header().Get("WWW-Authenticate"), testOrigin+"/.well-known/oauth-protected-resource") {
			t.Fatal("missing OAuth discovery challenge")
		}
	}
}

func TestHTTPAdmissionLimitsAndFailClosedAudit(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	verifier := strings.Repeat("b", 43)
	b := authorizeBrowser(t, f.e, id, verifier)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), verifier)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.Host = "mcp.example.test"
	r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	r.ContentLength = mcpBodyLimit + 1
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 413)
	r.ContentLength = 2
	if !f.e.bodyBudget.TryAcquire(64 << 20) {
		t.Fatal("could not hold body budget")
	}
	w = httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 429)
	f.e.bodyBudget.Release(64 << 20)
	f.e.audit.mu.Lock()
	f.e.audit.failed = true
	f.e.audit.mu.Unlock()
	w = httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 503)
	requireStatus(t, request(f.e, "POST", "/mcp", nil, browser{}), 503) // Audit failure takes precedence.
}

func TestDisableOwnerRecoveryAndOfflineRestart(t *testing.T) {
	f := newFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.e.cfg.Listen = listener.Addr().String()
	_ = listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.e.Run(ctx) }()
	defer cancel()
	socket := filepath.Join(f.cfg.StateDir, "control.sock")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err = os.Lstat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("local control listener did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err = checkSocket(socket); err != nil {
		t.Fatal(err)
	}
	status, err := Operator(context.Background(), f.cfg.StateDir, "disable")
	if err != nil || !status.Disabled || !status.CleanupComplete {
		t.Fatal("running local disable failed")
	}
	status, err = Operator(context.Background(), f.cfg.StateDir, "enroll")
	if err != nil || status.EnrollmentCode == "" || status.EnrollmentURL != testOrigin+"/owner/enroll" {
		t.Fatal("local enrollment authorization failed")
	}
	status, err = Operator(context.Background(), f.cfg.StateDir, "enable")
	if err != nil || status.Disabled {
		t.Fatal("running local enable failed")
	}
	cancel()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP shutdown did not finish")
	}
	status, err = Operator(context.Background(), f.cfg.StateDir, "disable")
	if err != nil || !status.Disabled {
		t.Fatal("offline disable failed")
	}
	if _, err = Operator(context.Background(), f.cfg.StateDir, "enable"); err == nil {
		t.Fatal("offline enable bypassed daemon verification")
	}
	status, err = Operator(context.Background(), f.cfg.StateDir, "reset-owner")
	if err != nil || !status.Disabled || status.Passkeys != 0 {
		t.Fatal("owner recovery retained owner credentials")
	}
	if _, err = New(f.cfg); err == nil {
		t.Fatal("normal restart admitted a recovered owner without enrollment")
	}
}

func TestExpiredGrantClosesItsSandboxes(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("c", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	cs := connectMCP(t, f.e, pair.AccessToken)
	out, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "open_sandbox", Arguments: map[string]any{}})
	if err != nil || out.IsError {
		data, _ := json.Marshal(out)
		t.Fatalf("could not open sandbox: %v, %s", err, data)
	}
	future := time.Now().Add(idleLifetime + time.Hour)
	f.e.state.mu.Lock()
	f.e.state.now = func() time.Time { return future }
	f.e.state.mu.Unlock()
	f.e.expire(context.Background())
	if _, err = f.e.state.access(pair.AccessToken, f.e.resource()); err == nil {
		t.Fatal("idle authority remained valid")
	}
	f.e.mu.Lock()
	n := len(f.e.grantLimits)
	f.e.mu.Unlock()
	if n != 0 {
		t.Fatal("expired grant retained its admission bucket")
	}
}

func TestAuditRotationAndStorageFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	a, err := openAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A security line, then three times the tool stream's cap in tool lines: the tool
	// stream rotates, and the security line is still there (hunt-security-26).
	a.event("token_issued", strings.Repeat("g", 45), strings.Repeat("d", 64))
	for i := 0; i < 18000; i++ {
		a.event("checked_record", strings.Repeat("g", 45), strings.Repeat("a", 64))
	}
	if !a.healthy() {
		t.Fatal("rotation failed")
	}
	for _, name := range []string{"tools.jsonl", "tools.previous.jsonl", "audit.jsonl"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Size() > 1<<20 || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s exceeded its byte or permission boundary: %v", name, err)
		}
	}
	security, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(security), `"event":"token_issued"`) || strings.Contains(string(security), "checked_record") {
		t.Fatalf("after 3 MiB of tool lines the security file holds: %.200s (%v)", security, err)
	}
	if err = a.security.file.Close(); err != nil {
		t.Fatal(err)
	}
	a.event("disk_failure", "", "")
	if a.healthy() {
		t.Fatal("audit write failure did not poison admission")
	}
	_ = a.close()
}

// An anonymous flood must not starve what a connected client needs to recover
// from an expired token: the 401 challenge, the metadata, and the token endpoint.
func TestAnonymousFloodCannotStarveRefreshOrChallenge(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("f", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	for range 500 {
		requireStatus(t, request(f.e, "GET", "/.well-known/oauth-authorization-server", nil, browser{}), 200)
		requireStatus(t, request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {randomID("r_")[:45]}}, browser{}), 400)
		requireStatus(t, request(f.e, "POST", "/oauth/authorize", url.Values{"tx": {"forged"}, "csrf": {"x"}, "decision": {"approve"}}, browser{}), 403)
	}
	for _, method := range []string{"GET", "POST"} {
		requireStatus(t, request(f.e, method, "/mcp", nil, browser{}), 401)
	}
	requireStatus(t, request(f.e, "OPTIONS", "/mcp", nil, browser{}), 204)
	requireStatus(t, request(f.e, "GET", "/.well-known/oauth-protected-resource/mcp", nil, browser{}), 200)
	// Anonymous approvals store nothing, so a flood of them cannot crowd out
	// the owner's next approval.
	marked := func() int {
		f.e.marks.mu.Lock()
		defer f.e.marks.mu.Unlock()
		return len(f.e.marks.entries)
	}
	before := marked()
	for range 200 {
		authorizeBrowser(t, f.e, id, strings.Repeat("g", 43))
	}
	if n := marked(); n != before {
		t.Fatalf("anonymous approvals added %d entries", n-before)
	}
	owner := authorizeBrowser(t, f.e, id, v)
	login(t, f, owner)
	approveCode(t, f.e, owner)
	r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {pair.RefreshToken}, "scope": {"offline_access code:run"}}, browser{})
	requireStatus(t, r, 200)
	// Refused attempts were audited up to the refusal budget, then counted.
	raw, err := os.ReadFile(filepath.Join(f.cfg.StateDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), "consent_refused"); n == 0 || n > 31 {
		t.Fatalf("%d refusal events written for 500 refusals", n)
	}
}

func TestChunkedPublicBodiesAreBounded(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest("POST", "/oauth/revoke", strings.NewReader(strings.Repeat(" ", 8193)))
	r.Host = "mcp.example.test"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ContentLength = -1
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 400)
}

func TestDisableGenerationInvalidatesDelayedApproval(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	b := authorizeBrowser(t, f.e, id, strings.Repeat("d", 43))
	if _, err := f.e.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Enable(); err != nil {
		t.Fatal(err)
	}
	// The approval was sealed before the disable; its generation is now stale.
	requireStatus(t, request(f.e, "POST", "/owner/login/options", input(b), b), 403)
}

func TestHTTPRefreshRotationAndLateReuseRevokeTheFamily(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("r", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	first := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	rotate := func(token, resource string) *httptest.ResponseRecorder {
		return request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {token}, "resource": {resource}}, browser{})
	}
	requireStatus(t, rotate(first.RefreshToken, "https://wrong.example/mcp"), 400)
	current := first
	for i := 0; i < 2; i++ {
		r := rotate(current.RefreshToken, f.e.resource())
		requireStatus(t, r, 200)
		if err := json.Unmarshal(r.Body.Bytes(), &current); err != nil {
			t.Fatal(err)
		}
	}
	requireStatus(t, rotate(first.RefreshToken, f.e.resource()), 400)
	if _, err := f.e.state.access(current.AccessToken, f.e.resource()); err == nil {
		t.Fatal("late refresh reuse left current access valid")
	}
	requireStatus(t, rotate(current.RefreshToken, f.e.resource()), 400)
}

func TestAuthorizationCanBeVerifiedWithExecutionDisabled(t *testing.T) {
	f := newFixture(t)
	f.e.cfg.ExecutionEnabled = false
	id := clientID(t, f.e)
	v := strings.Repeat("e", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_code","arguments":{"code":"must not run"}}}`))
	r.Host = "mcp.example.test"
	r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	requireStatus(t, w, 503)
	requireStatus(t, request(f.e, "POST", "/mcp", nil, browser{}), 401)
	if f.e.status().ExecutionEnabled {
		t.Fatal("status reported execution enabled during authorization-only verification")
	}
}

// A fault on this side must not tell the client to discard a valid refresh token.
func TestTokenEndpointAnswersServerFaultsAsUnavailable(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("u", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {pair.RefreshToken}}
	f.e.audit.mu.Lock()
	f.e.audit.failed = true
	f.e.audit.mu.Unlock()
	requireStatus(t, request(f.e, "POST", "/oauth/token", refresh, browser{}), 503)
	f.e.audit.mu.Lock()
	f.e.audit.failed = false
	f.e.audit.mu.Unlock()
	f.e.state.write = func([]byte) error { return errors.New("disk full") }
	requireStatus(t, request(f.e, "POST", "/oauth/token", refresh, browser{}), 503)
	requireStatus(t, request(f.e, "POST", "/oauth/token", refresh, browser{}), 503)
}

// A refresh that meets the tool server stopping is answered 503 and leaves the grant
// as it was, so the client's retry with the credential it sent succeeds: the engine is
// closed and a new one opened on the same state, as a restarted process is, and the
// credential refreshes there, and the credentials it returns work.
func TestARefreshThatMeetsAStoppingToolServerKeepsTheGrant(t *testing.T) {
	f, id, refresh := refreshMeetsAStoppingToolServer(t)
	activeGrants := func(e *Engine) int {
		e.state.mu.Lock()
		defer e.state.mu.Unlock()
		active := 0
		for _, g := range e.state.data.Grants {
			if activeGrant(&e.state.data, g, e.state.now()) {
				active++
			}
		}
		return active
	}
	if active := activeGrants(f.e); active != 1 {
		t.Fatalf("%d active grants after a refresh met the stopping tool server, want 1", active)
	}
	restarted := restart(t, f)
	if active := activeGrants(restarted); active != 1 {
		t.Fatalf("%d active grants after the restart, want 1", active)
	}
	r := request(restarted, "POST", "/oauth/token", refresh, browser{})
	requireStatus(t, r, 200)
	var pair tokenPair
	if err := json.Unmarshal(r.Body.Bytes(), &pair); err != nil || pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatalf("the earlier credential's refresh after the restart: %v, %s", err, r.Body.String())
	}
	cs := connectMCP(t, restarted, pair.AccessToken)
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatalf("the access token the restarted engine issued: %v", err)
	}
	next := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {pair.RefreshToken}, "resource": {restarted.resource()}}
	requireStatus(t, request(restarted, "POST", "/oauth/token", next, browser{}), 200)
}

// The same retry after a restart longer than refreshGrace: the refused refresh rotated
// nothing, so the credential is still the grant's current one and no reuse at any delay.
// Presented again after that rotation and past the grace, it is reuse and revokes.
func TestARefreshRetriedPastTheGraceAfterARestartKeepsTheGrant(t *testing.T) {
	f, _, refresh := refreshMeetsAStoppingToolServer(t)
	restarted := restart(t, f)
	later := time.Now().Add(refreshGrace + time.Second)
	restarted.state.mu.Lock()
	restarted.state.now = func() time.Time { return later }
	restarted.state.mu.Unlock()
	r := request(restarted, "POST", "/oauth/token", refresh, browser{})
	requireStatus(t, r, 200)
	var pair tokenPair
	if err := json.Unmarshal(r.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.state.access(pair.AccessToken, restarted.resource()); err != nil {
		t.Fatalf("the access token of the retried refresh: %v", err)
	}
	restarted.state.mu.Lock()
	later = later.Add(refreshGrace + time.Second)
	restarted.state.mu.Unlock()
	requireStatus(t, request(restarted, "POST", "/oauth/token", refresh, browser{}), 400)
	if _, err := restarted.state.access(pair.AccessToken, restarted.resource()); err == nil {
		t.Fatal("the rotated credential presented past the grace left the grant active")
	}
}

// Reuse is detected while the tool server is stopping too: a credential already rotated,
// presented past the grace, revokes the grant rather than being answered 503.
func TestRefreshReuseRevokesWhileTheToolServerStops(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("x", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	first := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {first.RefreshToken}}
	r := request(f.e, "POST", "/oauth/token", refresh, browser{})
	requireStatus(t, r, 200)
	var next tokenPair
	if err := json.Unmarshal(r.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(refreshGrace + time.Second)
	f.e.state.mu.Lock()
	f.e.state.now = func() time.Time { return later }
	f.e.state.mu.Unlock()
	f.e.tools.Shutdown()
	requireStatus(t, request(f.e, "POST", "/oauth/token", refresh, browser{}), 400)
	if _, err := f.e.state.access(next.AccessToken, f.e.resource()); err == nil {
		t.Fatal("reuse while the tool server stops left the grant active")
	}
}

// refreshMeetsAStoppingToolServer issues a grant, stops the tool server, and refreshes
// twice with the grant's refresh credential (the refresh, then its retry), each answered
// 503. It returns the fixture, the client id and that refresh request.
func refreshMeetsAStoppingToolServer(t *testing.T) (*fixture, string, url.Values) {
	t.Helper()
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("s", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	f.e.tools.Shutdown()
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {pair.RefreshToken}, "resource": {f.e.resource()}}
	for range 2 { // the refresh, then its retry with the same credential
		r := request(f.e, "POST", "/oauth/token", refresh, browser{})
		requireStatus(t, r, 503)
		if !strings.Contains(r.Body.String(), "temporarily_unavailable") {
			t.Fatalf("the refresh's answer: %s", r.Body.String())
		}
	}
	return f, id, refresh
}

// restart closes the fixture's engine and opens a new one on the same state directory
// and configuration, as a restarted process does.
func restart(t *testing.T, f *fixture) *Engine {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	e, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.pages.install(e)
	if err = e.Enable(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return e
}

// A grant the store pruned before the expiry sweep ran still has a workspace,
// and disable must cancel it.
func TestDisableCancelsWorkspacesTheStoreAlreadyPruned(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("p", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	cs := connectMCP(t, f.e, pair.AccessToken)
	if out, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "open_sandbox", Arguments: map[string]any{}}); err != nil || out.IsError {
		t.Fatalf("could not open sandbox: %v", err)
	}
	future := time.Now().Add(idleLifetime + time.Hour)
	f.e.state.mu.Lock()
	f.e.state.now = func() time.Time { return future }
	f.e.state.mu.Unlock()
	if err := f.e.state.update(func(*stateData) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(f.e.tools.Grants()) != 1 {
		t.Fatal("the workspace was not registered")
	}
	complete, err := f.e.Disable(context.Background())
	if err != nil || !complete {
		t.Fatalf("disable: complete %v, %v", complete, err)
	}
	if g := f.e.tools.Grants(); len(g) != 0 {
		t.Fatalf("disable left workspaces %v", g)
	}
}

// A tool request without a declared length holds budget for what it sends.
func TestChunkedToolBodyHoldsOnlyWhatItSends(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("k", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	if !f.e.bodyBudget.TryAcquire(63 << 20) {
		t.Fatal("could not hold body budget")
	}
	defer f.e.bodyBudget.Release(63 << 20)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host = "mcp.example.test"
	r.ContentLength = -1
	r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	if w.Code == 429 || w.Code == 413 {
		t.Fatalf("a small chunked body was refused with %d", w.Code)
	}
}

// Meters of grants the store no longer holds never refuse a new grant.
func TestStaleGrantMetersMakeRoom(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("m", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	f.e.mu.Lock()
	for i := range maxMeters {
		f.e.grantLimits[fmt.Sprint("gone_", i)] = &grantRate{}
	}
	f.e.mu.Unlock()
	grant, err := f.e.state.lookupRefresh(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.e.takeCall(grant); !ok {
		t.Fatal("stale meters refused a live grant")
	}
}

// The visitor key: the proxy's last address, an IPv6 address by its /64, an
// IPv4-mapped address as IPv4, and one shared key for anything unreadable.
func TestVisitorKeys(t *testing.T) {
	e := &Engine{cfg: Config{VisitorHeader: "X-Forwarded-For"}}
	key := func(values ...string) string {
		r := httptest.NewRequest("POST", "/oauth/token", nil)
		for _, v := range values {
			r.Header.Add("X-Forwarded-For", v)
		}
		return e.visitor(r)
	}
	for _, c := range []struct{ got, want string }{
		{key("198.51.100.1, 203.0.113.9"), "203.0.113.9"},
		{key("198.51.100.1", "203.0.113.9"), "203.0.113.9"},
		{key("::ffff:203.0.113.9"), "203.0.113.9"},
		{key("2001:db8:1:2::5"), key("2001:db8:1:2:ffff::1")},
		{key("2001:db8:1:2::5"), "2001:db8:1:2::/64"},
		{key(), "unknown"},
		{key("not an address"), "unknown"},
	} {
		if c.got != c.want {
			t.Errorf("visitor key %q, want %q", c.got, c.want)
		}
	}
	if (&Engine{}).visitor(httptest.NewRequest("GET", "/", nil)) != "" {
		t.Error("without a configured header every visitor must share the total")
	}
	if key("2001:db8:1:2::5") == key("2001:db8:1:3::5") {
		t.Error("different /64 blocks share a key")
	}
}

// Slow anonymous bodies take places only from their own lane: one visitor holds at
// most its lane's share, a request past it is refused at once and its connection
// closes though the body never comes, another visitor still gets in, owner and
// registration lanes full of slow bodies leave a connected app's token refresh
// answering, a full token lane still leaves /mcp's challenge and a signed-in tool call
// answering, and every place comes back.
func TestSlowAnonymousBodiesCannotCrowdOutOthers(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("s", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	f.e.cfg.VisitorHeader = "X-Forwarded-For"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := f.e.HTTPServer()
	go func() { _ = srv.Serve(netutil.LimitListener(l, maxConnections)) }()
	t.Cleanup(func() { _ = srv.Close() })
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			_ = c.Close()
		}
	})
	// send writes a request's headers, declaring a body it never sends.
	send := func(path, visitor string) net.Conn {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: mcp.example.test\r\nX-Forwarded-For: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\n", path, visitor)
		return c
	}
	inLane := func(lane string) int {
		f.e.mu.Lock()
		defer f.e.mu.Unlock()
		return f.e.lanesInUse[lane]
	}
	waitFor := func(lane string, n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for inLane(lane) != n {
			if time.Now().After(deadline) {
				t.Fatalf("lane %s holds %d places, want %d", lane, inLane(lane), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// answeredAtOnce reads the answer to a request whose body was never sent: the
	// status must come at once and the connection must close after it.
	answeredAtOnce := func(c net.Conn, want int) {
		t.Helper()
		start := time.Now()
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("status %d, want %d", resp.StatusCode, want)
		}
		if _, err = io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("the connection stayed open after the answer: %v", err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("answer and close took %s while the body was held back", d)
		}
		_ = c.Close()
	}
	post := func(path, visitor string, form url.Values, bearer string) *http.Response {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		} else {
			body = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		}
		req, err := http.NewRequest("POST", "http://"+l.Addr().String()+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "mcp.example.test"
		req.Header.Set("X-Forwarded-For", visitor)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	// One visitor holds at most its share of the token lane.
	for range lanes["recovery"].perVisitor {
		held = append(held, send("/oauth/token", "203.0.113.9"))
	}
	waitFor("recovery", lanes["recovery"].perVisitor)
	answeredAtOnce(send("/oauth/token", "203.0.113.9"), 429)
	// Fill the owner and revocation lanes, one slow body per visitor.
	for i := range lanes["owner"].places {
		held = append(held, send("/owner/login/options", fmt.Sprintf("192.0.2.%d", i+1)))
	}
	for i := range lanes["other"].places {
		held = append(held, send("/oauth/revoke", fmt.Sprintf("198.51.100.%d", i+1)))
	}
	waitFor("owner", lanes["owner"].places)
	waitFor("other", lanes["other"].places)
	answeredAtOnce(send("/owner/login/options", "192.0.2.200"), 429)
	// The connected app still renews its access.
	resp := post("/oauth/token", "198.18.0.1", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {pair.RefreshToken}}, "")
	var renewed tokenPair
	if err := json.NewDecoder(resp.Body).Decode(&renewed); err != nil || resp.StatusCode != 200 {
		t.Fatalf("a token refresh got %d (%v) while the other lanes were full", resp.StatusCode, err)
	}
	_ = resp.Body.Close()
	// A full token lane still leaves /mcp answering.
	for i := range lanes["recovery"].places - lanes["recovery"].perVisitor {
		held = append(held, send("/oauth/token", fmt.Sprintf("198.18.1.%d", i+1)))
	}
	waitFor("recovery", lanes["recovery"].places)
	answeredAtOnce(send("/oauth/token", "198.18.2.1"), 429)
	answeredAtOnce(send("/mcp", "198.18.2.2"), 401)
	resp = post("/mcp", "198.18.2.3", nil, renewed.AccessToken)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("a signed-in tool call got %d while every anonymous lane was full", resp.StatusCode)
	}
	requireStatus(t, request(f.e, "GET", "/.well-known/oauth-protected-resource/mcp", nil, browser{}), 200)
	// Places come back when the bodies end.
	for _, c := range held {
		_ = c.Close()
	}
	held = nil
	for _, name := range []string{"recovery", "owner", "other"} {
		waitFor(name, 0)
	}
	f.e.mu.Lock()
	n := len(f.e.visitors)
	f.e.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d visitor entries left behind", n)
	}
}

// One approved app holds at most half of the tool-call slots; another app's call
// still gets one, and the places come back.
func TestOneAppHoldsAtMostHalfTheToolSlots(t *testing.T) {
	e := newEngine(Config{}, nil)
	half := cap(e.requests) / 2
	var releases []func()
	for range half {
		release, ok := e.takeAppSlot("app_a")
		if !ok {
			t.Fatal("an app was refused a place within its half")
		}
		releases = append(releases, release)
	}
	if _, ok := e.takeAppSlot("app_a"); ok {
		t.Fatalf("one app took more than %d of %d tool-call slots", half, cap(e.requests))
	}
	release, ok := e.takeAppSlot("app_b")
	if !ok {
		t.Fatal("another app was refused while the first held its half")
	}
	release()
	for _, r := range releases {
		r()
	}
	if len(e.appCalls) != 0 {
		t.Fatalf("app places left behind: %v", e.appCalls)
	}
}

// A JSON-RPC batch is many calls charged as one: it is refused before the SDK sees it.
func TestBatchesAreRefused(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("b", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	batch := `  [{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(batch))
	r.Host = "mcp.example.test"
	r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", "2025-03-26")
	w := httptest.NewRecorder()
	f.e.ServeHTTP(w, r)
	if w.Code != 400 || strings.Contains(w.Body.String(), "tools") {
		t.Fatalf("a batch was answered %d: %.200s", w.Code, w.Body.String())
	}
}

// The remote transport's tool-call slots are the calls that run code the tool server holds
// at once, and a grant's burst is all of them: the transport's number is the server's own
// (hunt-quality-58: it was a second 16 that a comment said was the same).
func TestToolSlotsAreTheServersOutstandingCalls(t *testing.T) {
	if toolSlots != server.MaxOutstanding || grantBurst != server.MaxOutstanding || sharedBurst != 4*server.MaxOutstanding {
		t.Errorf("toolSlots %d, a grant's burst %d and the shared burst %d; want the server's %d calls, the same, and four times it",
			toolSlots, grantBurst, sharedBurst, server.MaxOutstanding)
	}
	if e := newFixture(t).e; cap(e.requests) != server.MaxOutstanding {
		t.Errorf("the engine serves %d tool requests at once, want the server's %d", cap(e.requests), server.MaxOutstanding)
	}
}

// A request refused before the MCP handler made no call, so the grant's meter gets its
// charge back, whichever refusal it was: more batches and over-budget bodies than the
// grant's whole burst leave its meter full (hunt-quality-46).
func TestARequestRefusedBeforeTheHandlerKeepsTheGrantsMeter(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	v := strings.Repeat("m", 43)
	b := authorizeBrowser(t, f.e, id, v)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), v)
	g, err := f.e.state.access(pair.AccessToken, f.e.resource())
	if err != nil {
		t.Fatal(err)
	}
	send := func(body string) int {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
		r.Host = "mcp.example.test"
		r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		f.e.ServeHTTP(w, r)
		return w.Code
	}
	meter := func() float64 {
		f.e.mu.Lock()
		defer f.e.mu.Unlock()
		return f.e.grantLimits[g.ID].calls.tokens
	}
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`
	for i := range 2 * grantBurst {
		if code := send(batch); code != 400 {
			t.Fatalf("batch %d was answered %d, not refused as a batch", i, code)
		}
	}
	if left := meter(); left < grantBurst-0.5 {
		t.Errorf("after refused batches the grant's meter holds %.1f of %d", left, grantBurst)
	}
	if !f.e.bodyBudget.TryAcquire(mcpBodyBudget) {
		t.Fatal("could not hold the body budget")
	}
	for i := range 2 * grantBurst {
		if code := send(`{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 429 {
			t.Fatalf("body %d was answered %d with the body budget held", i, code)
		}
	}
	f.e.bodyBudget.Release(mcpBodyBudget)
	if left := meter(); left < grantBurst-0.5 {
		t.Errorf("after bodies over the budget the grant's meter holds %.1f of %d", left, grantBurst)
	}
	// A request that reaches the handler is charged.
	if code := send(`{"jsonrpc":"2.0","id":1,"method":"ping"}`); code == 429 || code == 400 {
		t.Fatalf("a ping was answered %d", code)
	}
	if left := meter(); left > grantBurst-0.5 {
		t.Errorf("a request the handler served was not charged: the meter holds %.1f", left)
	}
}

// A call its own grant's meter refuses takes nothing from the meter every grant shares;
// a call a later admission refuses gets its charge back.
func TestARefusedCallLeavesTheSharedAllowance(t *testing.T) {
	f := newFixture(t)
	for range 16 {
		if _, ok := f.e.takeCall("busy"); !ok {
			t.Fatal("the grant's burst was refused")
		}
	}
	for range 40 {
		if _, ok := f.e.takeCall("busy"); ok {
			t.Fatal("a call past the grant's burst was taken")
		}
	}
	f.e.mu.Lock()
	left := f.e.authenticated.tokens
	f.e.mu.Unlock()
	if left < 47 {
		t.Errorf("the shared allowance fell to %.1f; the refused calls drained it", left)
	}
	refund, ok := f.e.takeCall("other")
	if !ok {
		t.Fatal("another grant was refused")
	}
	refund()
	f.e.mu.Lock()
	after := f.e.authenticated.tokens
	f.e.mu.Unlock()
	if after < left-0.5 {
		t.Errorf("a refunded call kept its charge: %.1f then %.1f", left, after)
	}
}

// A new connection that works, with all 16 places taken and nobody holding a live access
// credential, retires one older connection and closes that one's workspace, and only that.
func TestANewConnectionAtCapacityClosesTheRetiredWorkspace(t *testing.T) {
	f := newFixture(t)
	a, verifier := testChatGPT, strings.Repeat("p", 43)
	clock := time.Now()
	connect := func() {
		code := randomID("c_")
		f.e.state.mu.Lock()
		now := clock
		f.e.state.now = func() time.Time { return now }
		f.e.state.mu.Unlock()
		if err := f.e.state.update(func(d *stateData) error {
			d.Codes[digest(code)] = codeRecord{Client: a.id, Redirect: a.redirect, Resource: f.e.resource(), Scope: "code:run offline_access", Challenge: challenge(verifier), Expires: now.Add(codeLifetime)}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		exchangeCode(t, f.e, a.id, code, verifier)
		clock = clock.Add(time.Second)
	}
	connect()
	oldest := f.e.tools.Grants()
	for range maxGrants - 1 {
		connect()
	}
	clock = clock.Add(accessLifetime)
	before := f.e.tools.Grants()
	connect()
	after := f.e.tools.Grants()
	if len(oldest) != 1 || len(before) != maxGrants || len(after) != maxGrants {
		t.Fatalf("workspaces after the first connection, at capacity and after one more: %d, %d and %d, want 1, %d and %d", len(oldest), len(before), len(after), maxGrants, maxGrants)
	}
	for _, id := range before {
		if kept := slices.Contains(after, id); kept == (id == oldest[0]) {
			t.Errorf("workspace %s is open after the new connection: %v (the oldest is %s)", id, kept, oldest[0])
		}
	}
	if n := auditCount(t, f, "grant_retired"); n != 1 {
		t.Errorf("%d connections were retired, want 1", n)
	}
}

// A new connection that fails costs no older one. All 16 places are taken and two of their
// holders are between calls (no live access credential), so the next connection retires the
// one renewed longest ago. When that connection cannot be made (the tool server is stopping,
// its workspace table is full, or the state cannot be written) the answer is 503, nothing is
// retired, no workspace is left behind, and the code is not spent: after a restart the
// oldest connection renews and the same token request succeeds.
func TestANewConnectionThatFailsCostsNoOlderOne(t *testing.T) {
	for name, fail := range map[string]func(*testing.T, *Engine){
		"the tool server is stopping": func(_ *testing.T, e *Engine) { e.tools.Shutdown() },
		"the workspace table is full": func(t *testing.T, e *Engine) {
			for i := 0; e.tools.RegisterGrant(fmt.Sprintf("fill_%d", i), testClaude.key) == nil; i++ {
				if i > 1000 {
					t.Fatal("the workspace table has no limit")
				}
			}
		},
		"the state cannot be written": func(_ *testing.T, e *Engine) {
			e.state.mu.Lock()
			e.state.write = func([]byte) error { return errors.New("disk full") }
			e.state.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			a, verifier := testClaude, strings.Repeat("o", 43)
			clock := time.Now()
			at := func(e *Engine, now time.Time) {
				e.state.mu.Lock()
				e.state.now = func() time.Time { return now }
				e.state.mu.Unlock()
			}
			connect := func() tokenPair {
				code := randomID("c_")
				if err := f.e.state.update(func(d *stateData) error {
					d.Codes[digest(code)] = codeRecord{Client: a.id, Redirect: a.redirect, Resource: f.e.resource(), Scope: "code:run offline_access", Challenge: challenge(verifier), Expires: f.e.state.now().Add(codeLifetime)}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {a.id}, "code": {code}, "redirect_uri": {a.redirect}, "resource": {f.e.resource()}, "code_verifier": {verifier}}, browser{})
				requireStatus(t, r, 200)
				var pair tokenPair
				if err := json.Unmarshal(r.Body.Bytes(), &pair); err != nil {
					t.Fatal(err)
				}
				return pair
			}
			at(f.e, clock)
			oldest := connect()
			clock = clock.Add(time.Second)
			at(f.e, clock)
			connect()
			clock = clock.Add(accessLifetime + time.Second)
			at(f.e, clock)
			for range maxGrants - 2 {
				connect()
			}
			b := browserOf(t, request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, verifier).Encode(), nil, browser{}))
			login(t, f, b)
			r := request(f.e, "POST", "/oauth/authorize", url.Values{"tx": {b.tx}, "csrf": {b.csrf}, "decision": {"approve"}}, b)
			requireStatus(t, r, 303)
			back, _ := url.Parse(r.Header().Get("Location"))
			exchange := url.Values{"grant_type": {"authorization_code"}, "client_id": {a.id}, "code": {back.Query().Get("code")}, "redirect_uri": {a.redirect}, "resource": {f.e.resource()}, "code_verifier": {verifier}}
			renew := url.Values{"grant_type": {"refresh_token"}, "client_id": {a.id}, "refresh_token": {oldest.RefreshToken}}

			fail(t, f.e)
			workspaces := f.e.tools.Grants()
			slices.Sort(workspaces)
			for range 2 { // the exchange, then the same one again
				r = request(f.e, "POST", "/oauth/token", exchange, browser{})
				if r.Code != 503 || r.Header().Get("Retry-After") != "5" {
					t.Errorf("the new connection was answered %d %s (come back after %q), want 503 and 5", r.Code, strings.TrimSpace(r.Body.String()), r.Header().Get("Retry-After"))
				}
			}
			left := f.e.tools.Grants()
			slices.Sort(left)
			if !slices.Equal(left, workspaces) {
				t.Errorf("%d workspaces before the connection that failed and %d after it, want the same ones", len(workspaces), len(left))
			}
			if n := auditCount(t, f, "grant_retired"); n != 0 {
				t.Errorf("%d older connections were retired for one that was never made", n)
			}

			restarted := restart(t, f)
			at(restarted, clock)
			if r = request(restarted, "POST", "/oauth/token", renew, browser{}); r.Code != 200 {
				t.Errorf("the oldest connection's renewal after the restart got %d %s, want 200", r.Code, strings.TrimSpace(r.Body.String()))
			}
			var renewed tokenPair
			_ = json.Unmarshal(r.Body.Bytes(), &renewed)
			if code := ping(restarted, renewed.AccessToken); code != 200 {
				t.Errorf("the oldest connection's call after the restart got %d, want 200", code)
			}
			if r = request(restarted, "POST", "/oauth/token", exchange, browser{}); r.Code != 200 {
				t.Errorf("the same token request after the restart got %d %s, want 200", r.Code, strings.TrimSpace(r.Body.String()))
			}
		})
	}
}
