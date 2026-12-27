package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/sandbox"
)

type verifierFunc func(context.Context, string) (Principal, bool, error)

func (f verifierFunc) VerifyToken(ctx context.Context, token string) (Principal, bool, error) {
	return f(ctx, token)
}

type panicOnReadBody struct{ closed atomic.Bool }

func (*panicOnReadBody) Read([]byte) (int, error) { panic("unauthenticated body was read") }
func (b *panicOnReadBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestAuthenticateHTTPRejectsBeforeReadingBody(t *testing.T) {
	body := &panicOnReadBody{}
	req := httptest.NewRequest(http.MethodPost, plimsollv1connect.SandboxServiceRunProcedure, nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	AuthenticateHTTP(fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}}, next).ServeHTTP(recorder, req)
	if called {
		t.Fatal("unauthenticated request reached Connect handler")
	}
	// Closing is reading here: Go's HTTP/1.x server drains a small unread body on
	// Close, so a refusal leaves the body alone and the server's unreadbody wrapper
	// closes the connection instead.
	if body.closed.Load() {
		t.Fatal("refusal closed the request body, which drains it")
	}
}

// fakeVerifier accepts exactly one token and returns a principal with fixed scopes.
type fakeVerifier struct {
	token  string
	scopes []string
}

func (v fakeVerifier) VerifyToken(_ context.Context, token string) (Principal, bool, error) {
	if token != v.token {
		return Principal{}, false, nil
	}
	return Principal{UserID: "u1", Scopes: v.scopes}, true, nil
}

func newAuthTestClient(t *testing.T, verifier TokenVerifier) plimsollv1connect.SandboxServiceClient {
	t.Helper()
	svc := NewSandboxService(&fakeSandbox{
		jsResult:  sandbox.Result{Stdout: "ok", Sandbox: "fake"},
		modResult: sandbox.ModuleResult{Sandbox: "fake", Outcome: sandbox.ProjectOutcomeCompleted},
	})
	mux := http.NewServeMux()
	path, h := NewHandler(svc, connect.WithInterceptors(AuthInterceptor(verifier)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux) // Connect unary works over HTTP/1.1
	t.Cleanup(srv.Close)
	return plimsollv1connect.NewSandboxServiceClient(srv.Client(), srv.URL)
}

func callRun(client plimsollv1connect.SandboxServiceClient, token string) error {
	req := jsReq("console.log(1)")
	if token != "" {
		req.Header().Set("Authorization", "Bearer "+token)
	}
	_, err := client.Run(context.Background(), req)
	return err
}

func TestAuthAllowsTokenWithScope(t *testing.T) {
	client := newAuthTestClient(t, fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}})
	if err := callRun(client, "good"); err != nil {
		t.Fatalf("expected success, got %v (code %v)", err, connect.CodeOf(err))
	}
}

// Every payload kind rides the one procedure and so the one scope entry. The
// module case is the regression: before the envelope, the module procedure was
// absent from the scope map, and an unlisted procedure is refused whenever a
// verifier is configured, so module runs worked only in open dev mode.
func TestAuthAllowsEveryKindWithCodeRunScope(t *testing.T) {
	client := newAuthTestClient(t, fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}})
	for name, req := range map[string]*connect.Request[plimsollv1.RunRequest]{
		"javascript": withFloor(jsReq("1"), "process"),
		"project":    withFloor(projectReq(&plimsollv1.ProjectRun{Steps: []string{"true"}}), "process"),
		"module":     withFloor(moduleReq(moduleRequest([]float64{1, 2, 0})), "process"),
	} {
		req.Header().Set("Authorization", "Bearer good")
		if _, err := client.Run(context.Background(), req); err != nil {
			t.Fatalf("%s under a configured verifier: %v", name, err)
		}
	}
}

func TestAuthRejectsMissingToken(t *testing.T) {
	client := newAuthTestClient(t, fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}})
	if code := connect.CodeOf(callRun(client, "")); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated", code)
	}
}

func TestAuthRejectsUnknownToken(t *testing.T) {
	client := newAuthTestClient(t, fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}})
	if code := connect.CodeOf(callRun(client, "wrong")); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated", code)
	}
}

func TestAuthRejectsTokenWithoutScope(t *testing.T) {
	client := newAuthTestClient(t, fakeVerifier{token: "good", scopes: []string{"devices:read"}})
	if code := connect.CodeOf(callRun(client, "good")); code != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", code)
	}
}

func TestAuthDevModeAllowsEverything(t *testing.T) {
	client := newAuthTestClient(t, nil) // nil verifier = open dev mode
	if err := callRun(client, ""); err != nil {
		t.Fatalf("dev mode should allow unauthenticated calls, got %v", err)
	}
}

func TestAuthRejectsIdentitylessPrincipal(t *testing.T) {
	for _, id := range []string{"", "*", " alice ", "alice\nadmin", string([]byte{0xff})} {
		t.Run(fmt.Sprintf("%q", id), func(t *testing.T) {
			v := verifierFunc(func(context.Context, string) (Principal, bool, error) {
				return Principal{UserID: id, Scopes: []string{ScopeCodeRun}}, true, nil
			})
			if code := connect.CodeOf(callRun(newAuthTestClient(t, v), "token")); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated", code)
			}
		})
	}
}

func TestAuthVerifierFailureIsUnavailableAndRedacted(t *testing.T) {
	v := verifierFunc(func(context.Context, string) (Principal, bool, error) {
		return Principal{}, false, errors.New("database password leaked in detail")
	})
	err := callRun(newAuthTestClient(t, v), "token")
	if code := connect.CodeOf(err); code != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable", code)
	}
	if strings.Contains(err.Error(), "password") {
		t.Fatalf("verifier detail leaked to caller: %v", err)
	}
	// It refused no credential, so none is counted as refused (hunt-quality-160).
	noted := &refusalCounter{}
	req := httptest.NewRequest(http.MethodPost, plimsollv1connect.SandboxServiceRunProcedure, nil)
	req.Header.Set("Authorization", "Bearer token")
	AuthenticateHTTP(v, http.NotFoundHandler(), noted).ServeHTTP(httptest.NewRecorder(), req)
	if noted.credentials != 0 {
		t.Fatalf("%d refused credentials after a verifier that could not answer; want 0", noted.credentials)
	}
}

type refusalCounter struct{ credentials int }

func (*refusalCounter) NoteRefusal(string, string, error) {}
func (c *refusalCounter) NoteRefusedCredential()          { c.credentials++ }

func TestBearerTokenRequiresBearerScheme(t *testing.T) {
	for header, want := range map[string]string{
		"Bearer token": "token",
		"bearer token": "token",
		"BEARER token": "token",
		"token":        "",
		"Basic token":  "",
		"Bearer":       "",
		"Bearer a b":   "",
		"":             "",
	} {
		if got := bearerToken(header); got != want {
			t.Errorf("bearerToken(%q) = %q, want %q", header, got, want)
		}
	}
}

// Every procedure the service declares has a scope. An unmapped one is refused to
// every caller (fail-closed), which is safe but breaks the procedure outright; this
// catches the omission in the gate instead of at a live daemon.
func TestEveryProcedureHasAScope(t *testing.T) {
	svc := plimsollv1.File_plimsoll_v1_sandbox_proto.Services().ByName("SandboxService")
	if svc == nil {
		t.Fatal("no SandboxService in the descriptor")
	}
	methods := svc.Methods()
	for i := 0; i < methods.Len(); i++ {
		proc := "/plimsoll.v1.SandboxService/" + string(methods.Get(i).Name())
		if _, ok := requiredScopes[proc]; !ok {
			t.Errorf("%s has no required scope, so every caller is refused", proc)
		}
	}
}

func withPrincipal(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{UserID: id, Scopes: []string{ScopeCodeRun}}))
}

// One caller must not be able to hold every decode slot: neither with requests whose
// handlers run long after their bodies were read (a long run, a queued session call),
// nor with bodies it never finishes sending (v0.15.0 review, M4).
func TestLimitHTTPConcurrencyLeavesRoomForOtherCallers(t *testing.T) {
	release := make(chan struct{})
	h := LimitHTTPConcurrency(4, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if r.Header.Get("X-Hold") != "" {
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	done := make(chan struct{}, 8)
	var stalled []*io.PipeWriter
	defer func() {
		close(release)
		for _, pw := range stalled {
			_ = pw.Close()
		}
		for range 8 {
			<-done
		}
	}()
	// Four long handlers whose bodies were read, and four bodies never finished.
	for i := range 8 {
		var req *http.Request
		if i < 4 {
			req = httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}"))
			req.Header.Set("X-Hold", "1")
		} else {
			pr, pw := io.Pipe()
			stalled = append(stalled, pw)
			req = httptest.NewRequest(http.MethodPost, "/x", pr)
		}
		go func() { h.ServeHTTP(httptest.NewRecorder(), withPrincipal(req, "greedy")); done <- struct{}{} }()
	}
	// fixed-wait: 100 ms stands for "the greedy caller's requests hold their slots"; not shown safe: if they do not yet, the other caller is served anyway and the limit is not what was tested
	time.Sleep(100 * time.Millisecond)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}")), "other"))
	if rec.Code != http.StatusOK {
		t.Fatalf("another caller: status %d (%s); want 200", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

// A decode slot covers decoding, not only the body's bytes: Connect reads the whole
// body before it decompresses and unmarshals it, so a slot given back at the body's
// end let more decoding run at once than the slots allow (round-7 review, 2026-10-08).
// It is given back by ReleaseDecodeSlot, which Connect runs on a decoded request, or
// when the handler returns.
func TestDecodeSlotIsHeldUntilTheRequestIsDecoded(t *testing.T) {
	read, decoded, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
	given := make(chan struct{}, 2)
	release := ReleaseDecodeSlot()(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) { return nil, nil })
	h := LimitHTTPConcurrency(2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body) // the body is read to its end: decoding comes next
		read <- struct{}{}
		<-decoded
		_, _ = release(r.Context(), nil) // what the first interceptor does
		given <- struct{}{}
		<-finish
		w.WriteHeader(http.StatusOK)
	}))
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), withPrincipal(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}")), "alice"))
		close(done)
	}()
	<-read
	// One slot per caller of two: while the first request decodes, a second of the same
	// caller is refused, though its first's body has been read to the end.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}")), "alice"))
	if rec.Code == http.StatusOK {
		t.Fatal("a second request was admitted while the first still decoded; want the slot held until the request is decoded")
	}
	close(decoded)
	<-given
	// Decoded and given back: the caller's next request is admitted while the first
	// still runs.
	admitted := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}")), "alice"))
		admitted <- rec.Code
	}()
	<-read
	close(finish)
	if code := <-admitted; code != http.StatusOK {
		t.Fatalf("after the first was decoded: status %d; want the next admitted", code)
	}
	<-done
}

// Open dev mode has no credential, so a page that rebinds its own name to 127.0.0.1
// must still be refused: its requests name the page's host (security scan,
// 2026-10-27). The refusal is a marked permission refusal and never reaches the handler.
func TestOpenModeAnswersOnlyLoopbackHosts(t *testing.T) {
	for _, tc := range []struct {
		host string
		ok   bool
	}{
		{"127.0.0.1:8746", true},
		{"localhost:8746", true},
		{"LOCALHOST", true},
		{"[::1]:8746", true},
		{"::1", true},
		{"127.0.0.2", true},
		{"rebind.attacker.example:8746", false},
		{"127.0.0.1.attacker.example", false},
		{"localhost.attacker.example:8746", false},
		{"0.0.0.0:8746", false},
		{"10.0.0.1:8746", false},
		{"plimsolld:8746", false},
		{"", false},
	} {
		req := httptest.NewRequest(http.MethodPost, plimsollv1connect.SandboxServiceRunProcedure, nil)
		req.Host = tc.host
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		called := false
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
		AuthenticateHTTP(nil, next).ServeHTTP(recorder, req)
		if called != tc.ok {
			t.Errorf("Host %q: handler reached = %v, want %v", tc.host, called, tc.ok)
		}
		if !tc.ok {
			if recorder.Code != http.StatusForbidden {
				t.Errorf("Host %q: status %d, want 403 (permission_denied)", tc.host, recorder.Code)
			}
			if !strings.Contains(recorder.Body.String(), "NotDispatched") {
				t.Errorf("Host %q: the refusal carries no not-dispatched mark: %s", tc.host, recorder.Body.String())
			}
		}
	}
}

// credentialLine is one line of authFailureLog's, as the JSON handler writes it.
type credentialLine struct {
	Time  time.Time `json:"time"`
	Msg   string    `json:"msg"`
	Count int       `json:"count"`
}

func credentialLines(t *testing.T, logs *syncBuffer) (lines []credentialLine, total int) {
	t.Helper()
	for _, raw := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if raw == "" {
			continue
		}
		var l credentialLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("%v in %q", err, raw)
		}
		if l.Msg != "refused requests with an unknown or malformed credential" {
			t.Fatalf("an unexpected line: %s", raw)
		}
		lines = append(lines, l)
		total += l.Count
	}
	return lines, total
}

// credentialServer is AuthenticateHTTP in front of nothing, told of refusals, with the
// service's log captured; refused sends it one request with a credential it does not know.
func credentialServer(t *testing.T) (logs *syncBuffer, svc *SandboxService, refused func()) {
	logs = &syncBuffer{}
	svc = NewSandboxService(&fakeSandbox{})
	svc.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	h := AuthenticateHTTP(fakeVerifier{token: "good", scopes: []string{ScopeCodeRun}}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a refused request reached the handler")
	}), svc)
	return logs, svc, func() {
		r := httptest.NewRequest(http.MethodPost, plimsollv1connect.SandboxServiceRunProcedure, http.NoBody)
		r.Header.Set("Authorization", "Bearer guessed-secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", w.Code)
		}
	}
}

// armedTimer is the log's timer, read under its lock.
func (a *authFailureLog) armedTimer() *time.Timer {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.timer
}

// A guesser who sends 1,000 bad tokens in 20 seconds and stops used to appear as count 1
// for as long as nothing else was refused. The count is in the log by the end of the
// window, from one timer for the whole burst, and nothing of the attempts is.
func TestRefusedCredentialBurstThenSilenceIsCountedWithinOneWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, svc, refused := credentialServer(t)
		refused()
		if lines, _ := credentialLines(t, logs); len(lines) != 1 || lines[0].Count != 1 {
			t.Fatalf("the first refusal is not on a line at once: %v", lines)
		}
		refused()
		timer := svc.authFailures.armedTimer()
		if timer == nil {
			t.Fatal("no timer is armed for a refusal within the window")
		}
		var wg sync.WaitGroup
		for range 499 {
			wg.Go(func() {
				refused()
				time.Sleep(20 * time.Second)
				refused()
			})
		}
		wg.Wait()
		if svc.authFailures.armedTimer() != timer {
			t.Error("the burst armed more than one timer")
		}
		if lines, _ := credentialLines(t, logs); len(lines) != 1 {
			t.Errorf("%d lines within the window, want 1", len(lines))
		}
		// fixed-wait: synctest's clock, so the time is exact and is the thing under test
		time.Sleep(authFailureLogEvery - 20*time.Second) // silence, to the window's end
		synctest.Wait()
		lines, total := credentialLines(t, logs)
		if len(lines) != 2 || total != 1000 {
			t.Errorf("%d lines counting %d refusals at the window's end, want 2 counting 1000", len(lines), total)
		}
		if svc.authFailures.armedTimer() != nil {
			t.Error("a timer is armed with nothing left to count")
		}
		// fixed-wait: synctest's clock, so the time is exact and is the thing under test
		time.Sleep(10 * authFailureLogEvery)
		synctest.Wait()
		if lines, _ := credentialLines(t, logs); len(lines) != 2 {
			t.Errorf("silence wrote %d more lines", len(lines)-2)
		}
		if strings.Contains(logs.String(), "guessed") {
			t.Errorf("the log holds something of the attempt:\n%s", logs.String())
		}
	})
}

// Guessing that never stops gets one line per window, and every refusal is on one.
func TestRefusedCredentialLogStaysRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, _, refused := credentialServer(t)
		const n = 1000 // one each 100 ms: 100 seconds
		for range n {
			refused()
			time.Sleep(100 * time.Millisecond)
		}
		// fixed-wait: synctest's clock, so the time is exact and is the thing under test
		time.Sleep(authFailureLogEvery)
		synctest.Wait()
		lines, total := credentialLines(t, logs)
		if total != n {
			t.Errorf("%d refusals counted, want %d", total, n)
		}
		// At 0, 30, 60 and 90 seconds, and one for the rest.
		if len(lines) != 5 {
			t.Errorf("%d lines in 130 seconds, want 5", len(lines))
		}
		for i := 1; i < len(lines); i++ {
			if d := lines[i].Time.Sub(lines[i-1].Time); d < authFailureLogEvery {
				t.Errorf("lines %d and %d are %v apart, want at least %v", i-1, i, d, authFailureLogEvery)
			}
		}
	})
}

// Closing writes the count owed and leaves no timer; a refusal after it arms none.
func TestClosingTheRefusedCredentialLogLeavesNoTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, svc, refused := credentialServer(t)
		for range 7 {
			refused()
		}
		timer := svc.authFailures.armedTimer()
		svc.CloseRefusedCredentials()
		if lines, total := credentialLines(t, logs); len(lines) != 2 || total != 7 {
			t.Errorf("after close: %d lines counting %d, want 2 counting 7", len(lines), total)
		}
		if timer.Stop() {
			t.Error("the timer was still pending after close")
		}
		refused()
		if svc.authFailures.armedTimer() != nil {
			t.Error("a refusal after close armed a timer")
		}
		// The timer's call, had it already been waiting for the lock when close took it.
		svc.authFailures.windowEnded()
		svc.CloseRefusedCredentials()
		// fixed-wait: synctest's clock, so the time is exact and is the thing under test
		time.Sleep(2 * authFailureLogEvery)
		synctest.Wait()
		if lines, _ := credentialLines(t, logs); len(lines) != 2 {
			t.Errorf("%d lines after close, want 2", len(lines))
		}
		refused() // the window has passed: a line of its own, as before close
		if lines, total := credentialLines(t, logs); len(lines) != 3 || total != 9 {
			t.Errorf("%d lines counting %d, want 3 counting 9", len(lines), total)
		}
	})
}

// Refusals racing close, for the race detector: none is lost and none is counted twice.
func TestRefusedCredentialsRacingClose(t *testing.T) {
	logs, svc, refused := credentialServer(t)
	const callers, each = 16, 100
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range each {
				refused()
			}
		})
	}
	wg.Go(svc.CloseRefusedCredentials)
	wg.Wait()
	_, total := credentialLines(t, logs)
	if owed := svc.authFailures.count; total+owed != callers*each {
		t.Errorf("%d logged and %d owed, want %d in all", total, owed, callers*each)
	}
	if svc.authFailures.timer != nil {
		t.Error("a timer outlives close")
	}
}
