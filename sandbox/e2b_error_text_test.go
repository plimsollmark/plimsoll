package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// The credentials E2B's requests carry, none of a form redact.Forms knows, so only
// their removal by value can take them out.
const (
	e2bTestKey     = "opaque-key-0123456789"
	e2bTestAccess  = "opaque-access-0123456789"
	e2bTestTraffic = "opaque-traffic-0123456789"
)

func holdsE2BCredential(s string) bool {
	return strings.Contains(s, e2bTestKey) || strings.Contains(s, e2bTestAccess) || strings.Contains(s, e2bTestTraffic)
}

// e2bCalls is one call through each request the provider builds, by what it carries: the
// account's key to the control plane, or the sandbox's two tokens to envd.
func e2bCalls() (control, envd map[string]func(e *E2B) error) {
	ctx := context.Background()
	vm := e2bVM{id: "sb-1", accessToken: e2bTestAccess, trafficAccessToken: e2bTestTraffic}
	control = map[string]func(e *E2B) error{
		"create": func(e *E2B) error { _, err := e.create(ctx, 30*time.Second, e2bCreate{}); return err },
		"verify": func(e *E2B) error { return e.verifyResources(ctx, vm) },
		"list":   func(e *E2B) error { _, err := e.listSandboxes(ctx, nil); return err },
		"delete": func(e *E2B) error { return e.deleteSandbox(ctx, vm.id) },
		"record": func(e *E2B) error { _, err := e.record(ctx, vm.id); return err },
	}
	envd = map[string]func(e *E2B) error{
		"read":  func(e *E2B) error { _, _, err := e.readFile(ctx, vm, "/a", 9); return err },
		"write": func(e *E2B) error { return e.writeFile(ctx, vm, "/a", "x") },
		"run": func(e *E2B) error {
			_, err := e.envdRun(ctx, vm, envdProcess{cmd: "true"}, 9, 9)
			return err
		},
		"send input": func(e *E2B) error {
			return (&e2bAttached{e: e, vm: vm, ctx: ctx}).send([]byte("{}"))
		},
	}
	return control, envd
}

func e2bAt(url string) *E2B {
	return &E2B{APIKey: e2bTestKey, APIBase: url, EnvdHost: func(string) string { return url }, MaxMemoryMB: 512}
}

// captureSlog takes slog's default logger for the test, which must not be parallel. A lost
// create reconciles in the background, so its lines can come while the test reads.
func captureSlog(t *testing.T) *lockedBuffer {
	t.Helper()
	var logged lockedBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logged
}

// Go's HTTP client quotes an answer it cannot read, so an answer that repeats what the
// request carried would put the account's key, or a sandbox's tokens, into the error.
func TestE2BBrokenAnswersHideTheCredentials(t *testing.T) { // not parallel: it takes slog's default
	logged := captureSlog(t)
	control, envd := e2bCalls()
	for _, set := range []struct {
		calls   map[string]func(*E2B) error
		carried []string
	}{{control, []string{e2bTestKey}}, {envd, []string{e2bTestAccess, e2bTestTraffic}}} {
		for call, send := range set.calls {
			for _, secret := range set.carried {
				for name, answer := range map[string]string{
					"a status line":       secret + "\r\n\r\n",
					"a status code":       "HTTP/1.1 " + secret + "\r\n\r\n",
					"a header line":       "HTTP/1.1 200 OK\r\n" + secret + "\r\n\r\n",
					"a transfer encoding": "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + secret + "\r\n\r\n",
					"a Location":          "HTTP/1.1 302 Found\r\nLocation: http://x/%zz?t=" + secret + "\r\nContent-Length: 0\r\n\r\n",
					"a trailer line":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + secret + "\r\n\r\n",
				} {
					if name == "a trailer line" && (call == "delete" || call == "write" || call == "send input") {
						continue // the call reads no error of the body
					}
					t.Run(call+"/"+secret+"/"+name, func(t *testing.T) {
						err := send(e2bAt(rawAnswerServer(t, answer)))
						if err == nil {
							t.Fatal("a broken answer was taken for a good one")
						}
						if holdsE2BCredential(err.Error()) {
							t.Fatalf("the error carries a credential: %v", err)
						}
					})
				}
			}
		}
	}
	if holdsE2BCredential(logged.String()) {
		t.Errorf("the log holds a credential:\n%s", logged.String())
	}
}

// A refusal's body is quoted in the error, so one that repeats the request's headers is
// scrubbed of what they held, whatever its form.
func TestE2BRefusalsHideTheCredentials(t *testing.T) { // not parallel: it takes slog's default
	logged := captureSlog(t)
	control, envd := e2bCalls()
	for _, code := range []int{400, 429, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(code)
			_ = r.Header.Write(w)
		}))
		for _, calls := range []map[string]func(*E2B) error{control, envd} {
			for call, send := range calls {
				err := send(e2bAt(srv.URL))
				if err == nil || holdsE2BCredential(err.Error()) {
					t.Errorf("%s answered %d: %v", call, code, err)
				}
			}
		}
		srv.Close()
	}
	if holdsE2BCredential(logged.String()) {
		t.Errorf("the log holds a credential:\n%s", logged.String())
	}
}

// A Connect stream is refused in its last frame, under HTTP 200, so what the request carried
// is taken out of that text too, on both providers.
func TestStreamRefusalsHideTheCredentials(t *testing.T) {
	t.Parallel()
	const bearer = "opaque-bearer-0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		said := "refused: " + r.Header.Get("X-Access-Token") + r.Header.Get("e2b-traffic-access-token") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		_, _ = w.Write(frame(2, []byte(`{"error":{"code":"`+said+`","message":"`+said+`"}}`)))
	}))
	defer srv.Close()
	_, envd := e2bCalls()
	d := &DockerCloud{access: bearer, accessExp: time.Now().Add(time.Hour)}
	vm := dcVM{id: "sb-1", endpoint: srv.URL}
	_, _, download := dcConnect{d}.download(context.Background(), vm, []string{"/a"})
	for call, err := range map[string]error{
		"e2b run":              envd["run"](e2bAt(srv.URL)),
		"dockercloud upload":   dcConnect{d}.upload(context.Background(), vm, []File{{Path: "/a", Content: "x"}}),
		"dockercloud download": download,
	} {
		if err == nil || holdsE2BCredential(err.Error()) || strings.Contains(err.Error(), bearer) || strings.Count(err.Error(), "refused: <redacted>") != 2 {
			t.Errorf("%s: %v", call, err)
		}
	}
}

// A credential is taken out as it was sent, without the spaces around it that the HTTP
// client leaves off, and whole when another of the request's is the start of it.
func TestE2BCredentialsAreTakenOutAsSent(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "["+r.Header.Get("X-API-Key")+r.Header.Get("e2b-traffic-access-token")+"]")
	}))
	defer srv.Close()
	e := e2bAt(srv.URL)
	e.APIKey = " " + e2bTestKey + "\t"
	vm := e2bVM{id: "sb-1", accessToken: e2bTestAccess, trafficAccessToken: e2bTestAccess + "-more"}
	_, _, read := e.readFile(context.Background(), vm, "/a", 9)
	for call, err := range map[string]error{"verify": e.verifyResources(context.Background(), vm), "read": read} {
		if err == nil || !strings.HasSuffix(err.Error(), "[<redacted>]") {
			t.Errorf("%s: %v", call, err)
		}
	}
}

// A create or a resume answered with a success this provider does not expect still holds
// the sandbox's tokens, which no request has carried yet: its body is not quoted.
func TestE2BAnUnexpectedSuccessIsNotQuoted(t *testing.T) { // not parallel: it takes slog's default
	logged := captureSlog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"sandboxID":"sb-1","envdAccessToken":"`+e2bTestAccess+`","trafficAccessToken":"`+e2bTestTraffic+`"}`)
	}))
	defer srv.Close()
	control, _ := e2bCalls()
	delete(control, "delete") // any success deletes
	s := &e2bSession{e: e2bAt(srv.URL), vm: e2bVM{id: "sb-1"}, life: sessionkit.NewLife("sb-1", sessionkit.Hooks{})}
	control["resume"] = func(*E2B) error { return s.resume(context.Background()) }
	for call, send := range control {
		if err := send(e2bAt(srv.URL)); err == nil || holdsE2BCredential(err.Error()) || !strings.Contains(err.Error(), "202") {
			t.Errorf("%s: %v", call, err)
		}
	}
	if holdsE2BCredential(logged.String()) {
		t.Errorf("the log holds a credential:\n%s", logged.String())
	}
}

// Each field of a sandbox's record that a refusal of it quotes loses what is formed like a
// credential.
func TestE2BRecordFieldsHideACredentialsForm(t *testing.T) {
	t.Parallel()
	const key = "e2b_0123456789ab"
	no, denied := false, []string{"0.0.0.0/0"}
	network := func(n e2bNetwork) *e2bNetwork { n.AllowPublicTraffic = &no; return &n }
	good := e2bRecord{State: "running", Metadata: map[string]string{"lease": "l", "session": "1"}, Network: network(e2bNetwork{DenyOut: denied})}
	for name, change := range map[string]func(r *e2bRecord){
		"state":     func(r *e2bRecord) { r.State = key },
		"metadata":  func(r *e2bRecord) { r.Metadata = map[string]string{"session": key} },
		"allowOut":  func(r *e2bRecord) { r.Network = network(e2bNetwork{AllowOut: []string{key}, DenyOut: denied}) },
		"denyOut":   func(r *e2bRecord) { r.Network = network(e2bNetwork{DenyOut: []string{key}}) },
		"onTimeout": func(r *e2bRecord) { _ = json.Unmarshal([]byte(`{"lifecycle":{"onTimeout":"`+key+`"}}`), r) },
	} {
		r := good
		change(&r)
		err := r.checkOpen(e2bVM{lease: "l"}, map[string]string{"session": "1"}, nil)
		if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "<redacted>") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := good.checkOpen(e2bVM{lease: "l"}, map[string]string{"session": "1"}, nil); err != nil {
		t.Errorf("the good record: %v", err)
	}
}

// The same for a session whose sandbox is no longer running: the end's detail goes to the log.
func TestE2BSessionEndHidesACredentialsForm(t *testing.T) {
	t.Parallel()
	const key = "e2b_0123456789ab"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"sandboxID":"sb-1","state":"`+key+`"}`)
	}))
	defer srv.Close()
	s := &e2bSession{e: e2bAt(srv.URL), vm: e2bVM{id: "sb-1"}, life: sessionkit.NewLife("sb-1", sessionkit.Hooks{})}
	err := s.readBack(context.Background())
	if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "<redacted>") {
		t.Fatalf("the session's end: %v", err)
	}
}
