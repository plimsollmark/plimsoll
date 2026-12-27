package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// faultyE2B is the recording stand-in with fault in front of it: a request fault answers
// (true) never reaches the stand-in.
func faultyE2B(t *testing.T, fault func(w http.ResponseWriter, req *http.Request, body string) bool) (*E2B, *e2bRecorder) {
	t.Helper()
	e, rec := newE2BRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if !fault(w, req, string(body)) {
			req.Body = io.NopCloser(strings.NewReader(string(body)))
			rec.serve(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	e.APIBase, e.EnvdHost = srv.URL, func(string) string { return srv.URL }
	return e, rec
}

// An upload the run's own timeout ends is a run that timed out, not an error.
func TestE2BUploadPastTheTimeoutIsATimeout(t *testing.T) {
	t.Parallel()
	e, _ := faultyE2B(t, func(_ http.ResponseWriter, req *http.Request, _ string) bool {
		if req.URL.Path != "/files" {
			return false
		}
		<-req.Context().Done()
		return true
	})
	r, err := e.RunJavaScript(context.Background(), Request{Code: "0", Timeout: time.Second})
	if err != nil || !r.TimedOut || r.ExitCode != 124 {
		t.Errorf("snippet: %+v, %v; want a timeout, exit 124", r, err)
	}
	p, err := e.RunProject(context.Background(), ProjectRequest{Files: []File{{Path: "a.txt", Content: "1"}}, Steps: []string{"true"}, Timeout: time.Second})
	if err != nil || p.Outcome != ProjectOutcomeTimedOut {
		t.Errorf("project: %+v, %v; want %s", p, err, ProjectOutcomeTimedOut)
	}
}

// A list of artifacts over the 64 KiB an output is cut at is read whole.
func TestE2BArtifactListLongerThanAnOutput(t *testing.T) {
	t.Parallel()
	var paths []string
	for i := range 100 {
		paths = append(paths, fmt.Sprintf("%s%02d.txt", strings.Repeat("d", 200)+"/"+strings.Repeat(strings.Repeat("e", 200)+"/", 4), i))
	}
	e, _ := faultyE2B(t, func(w http.ResponseWriter, req *http.Request, body string) bool {
		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/files":
			_, _ = io.WriteString(w, "x")
		case strings.Contains(body, "plimsoll-artifacts"):
			var list strings.Builder
			for _, p := range paths {
				list.WriteString(p + "\x00/work/" + p + "\x00")
			}
			data, _ := json.Marshal(map[string]any{"event": map[string]any{"data": map[string]any{"stdout": base64.StdEncoding.EncodeToString([]byte(list.String()))}}})
			w.Header().Set("Content-Type", "application/connect+json")
			for _, f := range [][]byte{frame(0, []byte(`{"event":{"start":{"pid":42}}}`)), frame(0, data),
				frame(0, []byte(`{"event":{"end":{"exitCode":0,"exited":true}}}`)), frame(0x2, []byte(`{}`))} {
				_, _ = w.Write(f)
			}
		default:
			return false
		}
		return true
	})
	p, err := e.RunProject(context.Background(), ProjectRequest{Steps: []string{"true"}, Artifacts: paths})
	if err != nil || p.Outcome != ProjectOutcomeCompleted || len(p.Artifacts) != len(paths) {
		t.Fatalf("%s %q, %d artifacts, %v; want completed with %d", p.Outcome, p.Detail, len(p.Artifacts), err, len(paths))
	}
}

// A relay's start that envd takes and never answers, or answers with output and no PID,
// ends at its budget.
func TestE2BAttachEndsWhenEnvdNeverAnswers(t *testing.T) {
	for name, answer := range map[string][]byte{"no answer": nil, "output first": frame(0, []byte(`{"event":{"data":{"stdout":"eA=="}}}`))} {
		t.Run(name, func(t *testing.T) { attachEnds(t, answer) })
	}
}

func attachEnds(t *testing.T, answer []byte) {
	setForTest(t, &e2bAttachBudget, 200*time.Millisecond)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if answer != nil {
			w.Header().Set("Content-Type", "application/connect+json")
			_, _ = w.Write(answer)
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	s := &e2bSession{e: &E2B{EnvdHost: func(string) string { return srv.URL }}, uid: 61000, vm: e2bVM{id: "x"},
		bins: map[string]string{"node": "/usr/bin/node"}, life: sessionkit.NewLife("e2b-test", sessionkit.Hooks{})}
	if !within(20*time.Second, func() {
		if _, err := s.attach(sessionkit.NodeArgv("-e", "0"), nil); err == nil {
			t.Error("attach answered a relay nothing started")
		}
	}) {
		t.Fatal("attach still waits 20 s after its budget of 200 ms")
	}
}

// A pause the service was too busy for or failed is tried again, and the session lives.
func TestE2BPauseIsTriedAgain(t *testing.T) {
	setForTest(t, &e2bPauseWait, time.Millisecond)
	for _, codes := range [][]int{{429}, {500, 502}, {503, 429}, {0}} { // 0: the connection drops
		var pauses atomic.Int32
		e, _ := faultyE2B(t, func(w http.ResponseWriter, req *http.Request, _ string) bool {
			if !strings.HasSuffix(req.URL.Path, "/pause") {
				return false
			}
			n := int(pauses.Add(1))
			if n > len(codes) {
				return false
			}
			if codes[n-1] == 0 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(codes[n-1])
			return true
		})
		s, err := e.OpenSession(context.Background(), SessionOptions{Lifetime: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if held, err := s.Suspend(context.Background()); err != nil || held || int(pauses.Load()) != len(codes)+1 {
			t.Errorf("answers %v: holding resources %v, %v, after %d pauses", codes, held, err, pauses.Load())
		}
		if until := s.(*e2bSession).billEnd; !strings.Contains(until.String(), " m=") {
			t.Errorf("the billing end %v lost its monotonic reading", until)
		}
		_ = s.Close(context.Background())
		<-s.Done()
	}
}

// A granted call's network rule whose removal fails once is removed at the second try.
func TestE2BCallRuleRemovalIsTriedAgain(t *testing.T) {
	t.Parallel()
	var puts atomic.Int32
	var last atomic.Value
	e, _ := faultyE2B(t, func(w http.ResponseWriter, req *http.Request, body string) bool {
		if !strings.HasSuffix(req.URL.Path, "/network") {
			return false
		}
		if puts.Add(1) == 2 { // the first removal
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		last.Store(body)
		w.WriteHeader(http.StatusNoContent)
		return true
	})
	s := &e2bSession{e: e, vm: e2bVM{id: e2bRecID}, routes: NewRouteBudget()}
	rule := e2bCallRule{endpoint: &guardEndpoint{URL: "https://guard.example/v1/e2b/guard", Host: "guard.example"}}
	_, release, err := rule.lend(context.Background(), s, &HostAPIGrant{BaseURL: "https://api.internal", Allow: []HostRoute{{Method: "GET", Path: "/x"}}, Minter: StaticToken("minted-token")}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if body, _ := last.Load().(string); puts.Load() != 3 || strings.Contains(body, "guard.example") {
		t.Fatalf("%d network updates, the last %s; want 3, the last deny-all", puts.Load(), body)
	}
}
