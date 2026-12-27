package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/attest"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// TestMain runs the program itself when a test starts this binary with its arguments.
func TestMain(m *testing.M) {
	if args := os.Getenv("NEMOTRON_AGENT_TEST_ARGS"); args != "" {
		os.Args = append(os.Args[:1], strings.Fields(args)...)
		main()
		return
	}
	os.Exit(m.Run())
}

// A single task has no spending limit, so one stated for it is refused before the key is
// read, naming the flag that gives it a meaning; it was once ignored without a word.
func TestALimitWithoutABatchIsRefused(t *testing.T) {
	for _, flags := range []string{"-budget 0.01", "-task x -token-cap 1000"} {
		cmd := exec.Command(os.Args[0])
		cmd.Env = []string{"NEMOTRON_AGENT_TEST_ARGS=" + flags, "PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "needs -suite") {
			t.Errorf("%s: %v\n%s", flags, err, out)
		}
	}
}

// Closing the terminal ends a batch as Ctrl-C does, with a row for the session it was running;
// under nohup, which ignores that signal, the batch goes on.
func TestAClosedTerminalKeepsTheRunningSessionsRow(t *testing.T) {
	for _, nohup := range []bool{false, true} {
		asked, answer := make(chan struct{}, 1), make(chan struct{})
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // read, so the server sees the caller leave
			asked <- struct{}{}
			select {
			case <-answer:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
		}))
		svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
		svc.Sessions = rpc.SessionConfig{MaxSessions: 1, Lifetime: time.Minute, IdleTimeout: time.Minute}
		mux := http.NewServeMux()
		path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
		mux.Handle(path, h)
		daemon := httptest.NewServer(mux)
		out := t.TempDir()
		argv := []string{os.Args[0]}
		if nohup {
			argv = []string{"nohup", os.Args[0]}
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "NEBIUS_API_KEY=made-up", "NEMOTRON_AGENT_TEST_ARGS=-suite suite/tasks.json -only luhn -tries 1 -models nvidia/Nemotron-3_5-Lightning -budget 1 -base " + fake.URL + " -daemon " + daemon.URL + " -suite-out " + out}
		var said bytes.Buffer
		cmd.Stdout, cmd.Stderr = &said, &said
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-asked:
		case <-time.After(time.Minute):
			_ = cmd.Process.Kill()
			t.Fatalf("nohup %v: the batch never called the model:\n%s", nohup, said.String())
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		if nohup {
			close(answer)
		}
		_ = cmd.Wait()
		rows, err := readRows(out)
		if err != nil || len(rows) != 1 || rows[0].CostUSD == 0 || (rows[0].Error == "") != nohup {
			t.Errorf("nohup %v: %+v (err %v); want one row with its cost, finished only under nohup\n%s", nohup, rows, err, said.String())
		}
		fake.Close()
		daemon.Close()
	}
}

// The loop against a scripted model and an in-memory daemon with sessions: the model asks
// for one run, sees its result (the record's digest among it), answers; the bundle
// verifies with the key the program wrote, and the page shows the run and its record.
func TestAgentRunsCodeAndTheBundleVerifies(t *testing.T) {
	calls := 0
	var sawTool string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Messages []message `json:"messages"`
			Tools    []tool    `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Tools) != 1 || req.Tools[0].Function.Name != "run_code" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"run_code","arguments":"{\"language\":\"python\",\"code\":\"print(2+2)\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
			return
		}
		last := req.Messages[len(req.Messages)-1]
		sawTool = last.Role + ":" + last.Content
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"I ran print(2+2) and read the output."},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":8,"total_tokens":28}}`)
	}))
	t.Cleanup(fake.Close)

	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 2, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)

	m := &chat{base: fake.URL, key: "test-key", model: "fake-nemotron", http: fake.Client()}
	dir := t.TempDir()
	out := filepath.Join(dir, "index.html")
	if err := run(context.Background(), m, "add two and two", daemon.URL, "", "", 4, out); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2", calls)
	}
	if !strings.HasPrefix(sawTool, "tool:") || !strings.Contains(sawTool, `"record_sha256":"`) || !strings.Contains(sawTool, `"exit_code":0`) {
		t.Fatalf("the model was not shown the run's result and record: %s", sawTool)
	}
	bundle, err := os.ReadFile(filepath.Join(dir, "bundle.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(filepath.Join(dir, "harness.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := attest.ParsePublicKey(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := attest.ReadBundle(bytes.NewReader(bundle))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := attest.VerifyBundle(entries, attest.NewVerifier(pub))
	if err != nil {
		t.Fatalf("the bundle the program wrote does not verify: %v", err)
	}
	if len(rep.Sessions) != 1 || rep.Sessions[0].Calls != 1 {
		t.Fatalf("report %+v, want one session of one call", rep)
	}
	page, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var ev evidence
	transcript, err := os.ReadFile(filepath.Join(dir, "transcript.json"))
	if err != nil || json.Unmarshal(transcript, &ev) != nil || len(ev.Runs) != 1 || !ev.Verified {
		t.Fatalf("transcript: %v, %+v", err, ev)
	}
	shown := html.UnescapeString(string(page)) // the template escapes "+" and quotes in text
	for _, want := range []string{ev.Runs[0].Record, "print(2+2)", "I ran print(2+2)", "verified"} {
		if !strings.Contains(shown, want) {
			t.Fatalf("the page lacks %q", want)
		}
	}
	// Tampering: one byte of a stored response changes, and the bundle is refused.
	tampered := bytes.Replace(bundle, []byte(`"response":"`), []byte(`"response":"A`), 1)
	if bytes.Equal(tampered, bundle) {
		t.Fatal("the tamper found no response to change")
	}
	if entries, err := attest.ReadBundle(bytes.NewReader(tampered)); err == nil {
		if _, err := attest.VerifyBundle(entries, attest.NewVerifier(pub)); err == nil {
			t.Fatal("a tampered bundle verified")
		}
	}
}

// A model that keeps calling the tool is stopped at the turn budget, and the page says so.
func TestAgentStopsAtItsTurnBudget(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c","type":"function","function":{"name":"run_code","arguments":"{\"language\":\"javascript\",\"code\":\"1\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 2, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	m := &chat{base: fake.URL, key: "k", model: "fake", http: fake.Client()}
	out := filepath.Join(t.TempDir(), "index.html")
	if err := run(context.Background(), m, "loop", daemon.URL, "", "", 3, out); err != nil {
		t.Fatal(err)
	}
	page, _ := os.ReadFile(out)
	if !strings.Contains(string(page), "budget of 3 turns") {
		t.Fatal("the page does not say the budget ended the agent")
	}
}

// TestWhenAdmittedRetriesOnlyCapacityRefusals: a capacity refusal (admission full, the
// rate limit) is asked again, since no code ran; any other refusal, or an error with no
// not-dispatched mark (execution may have happened), comes back at once.
func TestWhenAdmittedRetriesOnlyCapacityRefusals(t *testing.T) {
	defer func(p time.Duration) { admitPause = p }(admitPause)
	admitPause = time.Millisecond
	capacity := sandbox.NotDispatched(sandbox.RefusalCapacity, fmt.Errorf("rate limit: 30 runs/min per caller"))
	cases := []struct {
		name      string
		errs      []error
		wantCalls int
		wantErr   bool
	}{
		{"admitted after two capacity refusals", []error{capacity, capacity, nil}, 3, false},
		{"capacity every time gives up after the retries", []error{capacity, capacity, capacity, capacity, capacity, capacity, capacity}, admitRetries + 1, true},
		{"a request refusal is not retried", []error{sandbox.NotDispatched(sandbox.RefusalRequest, fmt.Errorf("bad"))}, 1, true},
		{"an unmarked error is not retried", []error{fmt.Errorf("connection reset")}, 1, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			v, err := whenAdmitted(context.Background(), func() (int, error) {
				err := c.errs[calls]
				calls++
				return calls, err
			})
			if calls != c.wantCalls || (err != nil) != c.wantErr {
				t.Fatalf("calls %d err %v, want %d calls and error %v", calls, err, c.wantCalls, c.wantErr)
			}
			if err == nil && v != calls {
				t.Fatalf("value %d, want the last call's %d", v, calls)
			}
		})
	}
}
