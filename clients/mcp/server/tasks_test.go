package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/plimsollmark/plimsoll/clients/mcp/internal/fakedaemon"
	"github.com/plimsollmark/plimsoll/clients/mcp/server"
)

// taskHost speaks revision 2026-07-28 over HTTP by hand, since the SDK's client knows no
// tasks: what it reads is what a host reads.
type taskHost struct {
	t     *testing.T
	s     *server.Server
	d     *fakedaemon.Daemon
	ts    *httptest.Server
	conns atomic.Int64 // connections the HTTP server has accepted
}

// serveTasks serves a server whose calls answer with a ticket after 100 ms and whose
// answers are kept as given. With grants (ID to app), each request names its own.
func serveTasks(t *testing.T, keep, readKeep time.Duration, set func(*server.Config), grants map[string]string) *taskHost {
	t.Helper()
	return serveTasksOver(t, false, keep, readKeep, set, grants)
}

// serveTasksOver is serveTasks over HTTP/2 (with TLS; h.ts.Client() speaks it), where one
// connection carries several requests at once, or over HTTP/1.
func serveTasksOver(t *testing.T, h2 bool, keep, readKeep time.Duration, set func(*server.Config), grants map[string]string) *taskHost {
	t.Helper()
	t.Cleanup(server.TaskTimes(100*time.Millisecond, keep, readKeep))
	d := fakedaemon.Serve(t, fakedaemon.Options{Sessions: 4})
	cfg := local(d.URL)
	cfg.RequireGrant = grants != nil
	if set != nil {
		set(&cfg)
	}
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for id, app := range grants {
		if err := s.RegisterGrant(id, app); err != nil {
			t.Fatal(err)
		}
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.MCP() }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, PropagateRequestCancellation: true})
	host := &taskHost{t: t, s: s, d: d}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := server.FollowRequest(r.Context())
		if grants != nil {
			var err error
			if ctx, err = s.GrantContext(ctx, r.URL.Query().Get("grant")); err != nil {
				http.Error(w, "not authorized", http.StatusUnauthorized)
				return
			}
		}
		h.ServeHTTP(w, r.WithContext(ctx))
	}))
	ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			host.conns.Add(1)
		}
	}
	if ts.EnableHTTP2 = h2; h2 {
		ts.StartTLS()
	} else {
		ts.Start()
	}
	host.ts = ts
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
		// Close waits for every request in progress, without a limit, and a run that
		// outlived its call and the stop (a fault tests here look for) keeps its request. The
		// wait is bounded, so such a server fails its test where it hung the package; the
		// stand-in daemon's own cleanup then cuts the run's connection.
		closed := make(chan struct{})
		go func() { ts.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Error("a request was still being served 5 s after the server stopped: a run outlived its call")
		}
	})
	return host
}

const declared, undeclared = `{"extensions":{"io.modelcontextprotocol/tasks":{}}}`, `{}`

// startWait bounds a wait for something a right server does within 100 ms (a ticket, which
// serveTasks makes due then) or at once (a run reaching the daemon): 100 times that, for a
// loaded machine. A server that never does it fails its test in seconds, where a wait
// without a bound hung the whole package (hunt of 2026-12-31, finding 5).
const startWait = 10 * time.Second

// send makes one request and returns the result and the error, each as sent.
func (h *taskHost) send(grant, caps, method, name string, params map[string]any) (result, failed json.RawMessage) {
	h.t.Helper()
	return h.sendWithin(context.Background(), grant, caps, method, name, params)
}

// sendWithin is send for a request given up when ctx ends, which then returns nothing.
func (h *taskHost) sendWithin(ctx context.Context, grant, caps, method, name string, params map[string]any) (result, failed json.RawMessage) {
	h.t.Helper()
	params["_meta"] = map[string]any{mcp.MetaKeyProtocolVersion: "2026-07-28", mcp.MetaKeyClientCapabilities: json.RawMessage(caps)}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequestWithContext(ctx, "POST", h.ts.URL+"?grant="+grant, bytes.NewReader(body))
	for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Mcp-Name": name} {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil // the connection was cut
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m struct{ Result, Error json.RawMessage }
	if err := json.Unmarshal(b, &m); err != nil {
		h.t.Fatalf("%s: HTTP %d %s", method, resp.StatusCode, b)
	}
	// The SDK states the server on every message, a tasks/get as a whole included.
	return json.RawMessage(strings.Replace(string(m.Result), `"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"plimsoll","version":"`+server.Version+`"}},`, "", 1)), m.Error
}

func (h *taskHost) run(grant, caps string, args map[string]any) json.RawMessage {
	h.t.Helper()
	res, failed := h.send(grant, caps, "tools/call", "run_code", map[string]any{"name": "run_code", "arguments": args})
	if len(failed) > 0 {
		h.t.Fatalf("run_code: %s", failed)
	}
	return res
}

type taskSeen struct {
	ResultType, TaskID, Status, StatusMessage, CreatedAt, LastUpdatedAt string

	TTLMs, PollIntervalMs int64
	Result                json.RawMessage
}

func seen(t *testing.T, b json.RawMessage) (s taskSeen) {
	t.Helper()
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return s
}

// ticket runs code that blocks and returns the ticket it answers with, within startWait: a
// call that gets no ticket would wait for its run, which nothing releases.
func (h *taskHost) ticket(grant string, args map[string]any) taskSeen {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startWait)
	defer cancel()
	b, failed := h.sendWithin(ctx, grant, declared, "tools/call", "run_code", map[string]any{"name": "run_code", "arguments": args})
	if ctx.Err() != nil {
		h.t.Fatalf("no ticket within %s of a call that blocks", startWait)
	}
	if len(failed) > 0 {
		h.t.Fatalf("run_code: %s", failed)
	}
	s := seen(h.t, b)
	if s.ResultType != "task" || s.Status != "working" || !regexp.MustCompile(`^task_[A-Z2-7]{26}$`).MatchString(s.TaskID) || s.TTLMs <= 0 || s.PollIntervalMs <= 0 || s.CreatedAt == "" || s.LastUpdatedAt == "" {
		h.t.Fatalf("not a ticket: %s", b)
	}
	return s
}

func (h *taskHost) ask(grant, method, id string) (json.RawMessage, json.RawMessage) {
	h.t.Helper()
	return h.send(grant, declared, method, id, map[string]any{"taskId": id})
}

func (h *taskHost) final(grant, id string) taskSeen {
	h.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		b, failed := h.ask(grant, "tasks/get", id)
		if failed != nil {
			h.t.Fatalf("tasks/get: %s", failed)
		}
		if s := seen(h.t, b); s.ResultType != "complete" {
			h.t.Fatalf("tasks/get answered with resultType %q", s.ResultType)
		} else if s.Status != "working" {
			return s
		}
	}
	h.t.Fatal("the ticket was never answered")
	return taskSeen{}
}

var digests = regexp.MustCompile(`[0-9a-f]{64}`)

func block() map[string]any { return map[string]any{"code": fakedaemon.Block} }

// The answer behind a ticket is the call's own, byte for byte but for the record's digest,
// and its record is one get_record returns.
func TestALongRunAnswersWithATicketAndThenItsOwnAnswer(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	k := h.ticket("", block())
	if b, _ := h.ask("", "tasks/get", k.TaskID); seen(t, b).Status != "working" || seen(t, b).Result != nil {
		t.Errorf("a running call's ticket: %s", b)
	}
	h.d.Provider.Release()
	got := h.final("", k.TaskID)
	if got.Status != "completed" || got.TaskID != k.TaskID {
		t.Fatalf("the ticket ended as %+v", got)
	}
	plain := h.run("", undeclared, block())
	if a, b := digests.ReplaceAllString(string(got.Result), "#"), digests.ReplaceAllString(string(plain), "#"); a != b {
		t.Errorf("the late answer\n%s\nis not the call's own\n%s", a, b)
	}
	digest := digests.FindString(string(got.Result))
	if b, _ := h.send("", undeclared, "tools/call", "get_record", map[string]any{"name": "get_record", "arguments": map[string]any{"recordSha256": digest}}); !strings.Contains(string(b), "resultSha256") {
		t.Errorf("get_record of the late answer's record: %s", b)
	}
}

func TestOnlyALongRunOfAHostThatDeclaresTasksGetsATicket(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	quick := map[string]any{"code": "1"}
	a, b := string(h.run("", declared, quick)), string(h.run("", undeclared, quick))
	if digests.ReplaceAllString(a, "#") != digests.ReplaceAllString(b, "#") || strings.Contains(a, "taskId") {
		t.Errorf("a quick call answered\n%s\nto a host that declares tasks and\n%s\nto one that does not", a, b)
	}
	if n := server.TasksHeld(h.s); n != 0 {
		t.Errorf("a quick call left %d places held", n)
	}
	time.AfterFunc(400*time.Millisecond, h.d.Provider.Release)
	if b := h.run("", undeclared, block()); strings.Contains(string(b), "taskId") || !strings.Contains(string(b), "structuredContent") {
		t.Errorf("a long call of a host that does not declare tasks: %s", b)
	}
	for _, method := range []string{"tasks/get", "tasks/cancel"} {
		if _, failed := h.send("", undeclared, method, "x", map[string]any{"taskId": "x"}); !strings.Contains(string(failed), "-32021") || !strings.Contains(string(failed), `"requiredCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}`) {
			t.Errorf("%s of a host that does not declare tasks: %s", method, failed)
		}
	}
}

// A ticket answers the connection it was given to, and to any other reads as one that never
// was. Revoking the connection drops it.
func TestATicketAnswersOnlyItsOwnConnection(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, map[string]string{"first": "app", "second": "app"})
	k := h.ticket("first", block())
	for _, method := range []string{"tasks/get", "tasks/cancel"} {
		_, other := h.ask("second", method, k.TaskID)
		_, unknown := h.ask("second", method, "task_"+strings.Repeat("A", 26))
		if other == nil || string(other) != string(unknown) || !strings.Contains(string(other), "-32602") {
			t.Errorf("another connection's %s: %s; an unknown ticket's: %s", method, other, unknown)
		}
	}
	h.d.Provider.Release()
	if got := h.final("first", k.TaskID); got.Status != "completed" {
		t.Errorf("its own connection got %+v", got)
	}
	if err := h.s.RevokeGrant(context.Background(), "first"); err != nil {
		t.Fatal(err)
	}
	if n := server.TasksHeld(h.s); n != 0 {
		t.Errorf("%d answers outlived their connection's grant", n)
	}
}

// One app's tickets take at most half of the places and of the calls that run at once, and
// past its places a call answers when it is done, as it would without tickets.
func TestTicketsAreBoundedInNumber(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, map[string]string{"first": "app", "again": "app", "other": "elsewhere"})
	var given []taskSeen
	for i := range server.MaxOutstanding / 2 {
		given = append(given, h.ticket([]string{"first", "again"}[i%2], block()))
	}
	if b := string(h.run("first", declared, block())); !strings.Contains(b, `\"ran\":\"no\"`) || !strings.Contains(b, "its share") {
		t.Errorf("an app past its share of running calls: %s", b)
	}
	other := h.ticket("other", block())
	h.d.Provider.Release()
	for i, k := range given {
		h.final([]string{"first", "again"}[i%2], k.TaskID)
	}
	h.final("other", other.TaskID)
	h.d.Provider.Rearm()
	h.d.Provider.Blocked()
	time.AfterFunc(400*time.Millisecond, h.d.Provider.Release)
	if b := h.run("first", declared, block()); !strings.Contains(string(b), "structuredContent") {
		t.Errorf("a call past the app's places: %s", b)
	}
	if n := server.TasksHeld(h.s); n != server.MaxOutstanding/2+1 {
		t.Errorf("%d places held, want the %d tickets given", n, server.MaxOutstanding/2+1)
	}
}

func TestALateAnswerIsKeptForATimeAndWithinASize(t *testing.T) {
	gone := func(h *taskHost, id string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); server.TasksHeld(h.s) > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the answer was never dropped")
			}
		}
		if _, failed := h.ask("", "tasks/get", id); !strings.Contains(string(failed), "-32602") {
			t.Errorf("a dropped ticket: %s", failed)
		}
	}
	t.Run("unread", func(t *testing.T) {
		h := serveTasks(t, 0, time.Minute, func(c *server.Config) { c.RunTimeout, c.CallTimeout = time.Second, 11*time.Second }, nil)
		server.CallTimeout(h.s, time.Second)
		k := h.ticket("", block())
		if k.TTLMs != 1000 {
			t.Errorf("ttlMs %d, want the call's 1000 and none more", k.TTLMs)
		}
		h.d.Provider.Release()
		gone(h, k.TaskID)
	})
	t.Run("read", func(t *testing.T) {
		h := serveTasks(t, time.Hour, 50*time.Millisecond, nil, nil)
		k := h.ticket("", block())
		h.d.Provider.Release()
		if got := h.final("", k.TaskID); got.TTLMs >= k.TTLMs {
			t.Errorf("a read answer's ttlMs is %d, still the ticket's %d", got.TTLMs, k.TTLMs)
		}
		gone(h, k.TaskID)
	})
	t.Run("size", func(t *testing.T) {
		defer server.MaxTaskBytes(200)()
		h := serveTasks(t, time.Minute, time.Minute, nil, nil)
		k := h.ticket("", block())
		h.d.Provider.Release()
		got := h.final("", k.TaskID)
		if r := string(got.Result); got.Status != "completed" || !strings.Contains(r, `"isError":true`) || !strings.Contains(r, "answer is not kept") || strings.Contains(r, "structuredContent") || !digests.MatchString(r) {
			t.Errorf("an answer past the size: %+v %s", got, r)
		}
	})
}

// The longer budget is the operator's to set, and goes only to a call that can answer late.
func TestTheLongerBudgetGoesOnlyToACallThatTakesATicket(t *testing.T) {
	quick := map[string]any{"code": "1"}
	for _, tc := range []struct {
		set        time.Duration
		caps       string
		want, call time.Duration
	}{
		{0, declared, server.DefaultRunTimeout, server.DefaultCallTimeout},
		{2 * time.Minute, undeclared, server.DefaultRunTimeout, 0},
		{2 * time.Minute, declared, 2 * time.Minute, 150 * time.Second},
	} {
		h := serveTasks(t, 0, time.Minute, func(c *server.Config) { c.TaskTimeout = tc.set }, nil)
		h.run("", tc.caps, quick)
		if got := h.d.Provider.Budget(); got != tc.want {
			t.Errorf("TaskTimeout %s, capabilities %s: the run had %s, want %s", tc.set, tc.caps, got, tc.want)
		}
		if tc.call > 0 {
			if k := h.ticket("", block()); k.TTLMs != tc.call.Milliseconds() {
				t.Errorf("TaskTimeout %s: the call has %d ms, want %s", tc.set, k.TTLMs, tc.call)
			}
		}
	}
	for _, bad := range []time.Duration{time.Second, server.DefaultRunTimeout, server.MaxTaskTimeout + 1} {
		cfg := local("http://127.0.0.1:1")
		cfg.TaskTimeout = bad
		if _, err := server.New(cfg); err == nil || !strings.Contains(err.Error(), "PLIMSOLL_TASK_TIMEOUT_MS") {
			t.Errorf("TaskTimeout %s: %v", bad, err)
		}
	}
	cfg, err := server.FromEnv(func(k string) string {
		return map[string]string{"PLIMSOLL_URL": "http://127.0.0.1:1", "PLIMSOLL_TASK_TIMEOUT_MS": "120000"}[k]
	})
	if err != nil || cfg.TaskTimeout != 2*time.Minute {
		t.Errorf("FromEnv: %s, %v", cfg.TaskTimeout, err)
	}
}

// Canceling a ticket does what a host's cancellation does to a call without one: a fresh
// run is stopped, and a run in a sandbox goes on, its sandbox kept.
func TestCancelingATicketStopsAFreshRunOnly(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	b, _ := h.send("", undeclared, "tools/call", "open_sandbox", map[string]any{"name": "open_sandbox", "arguments": map[string]any{}})
	handle := regexp.MustCompile(`sbx_[A-Za-z0-9_-]{22}`).FindString(string(b))
	fresh, kept := h.ticket("", block()), h.ticket("", map[string]any{"code": fakedaemon.Block, "sandbox": handle})
	for _, k := range []taskSeen{fresh, kept} {
		if b, failed := h.ask("", "tasks/cancel", k.TaskID); failed != nil || string(b) != `{"resultType":"complete"}` {
			t.Errorf("tasks/cancel: %s %s", b, failed)
		}
	}
	if got := h.final("", fresh.TaskID); got.Status != "cancelled" || got.Result != nil || !strings.Contains(got.StatusMessage, `"ran":"maybe"`) {
		t.Errorf("a canceled fresh run: %+v", got)
	}
	if b, _ := h.ask("", "tasks/get", kept.TaskID); seen(t, b).Status != "working" {
		t.Errorf("a canceled run in a sandbox: %s", b)
	}
	h.d.Provider.Release()
	if got := h.final("", kept.TaskID); got.Status != "completed" || strings.Contains(string(got.Result), `"isError":true`) {
		t.Errorf("a canceled run in a sandbox ended as %+v", got)
	}
}

// Once the ticket is out, the run no longer depends on the connection that asked for it.
func TestARunWithATicketOutlivesItsConnection(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	k := h.ticket("", block())
	h.ts.CloseClientConnections()
	http.DefaultClient.CloseIdleConnections()
	// fixed-wait: a run that wrongly ended with its connection has time to end before the
	// release; too short a wait could only miss that fault, never fail a right server.
	time.Sleep(100 * time.Millisecond)
	h.d.Provider.Release()
	if got := h.final("", k.TaskID); got.Status != "completed" || strings.Contains(string(got.Result), `"isError":true`) {
		t.Errorf("after its connection was gone the run ended as %+v", got)
	}
}

// Until the ticket is out, a host that gives up stops its run, as without tickets.
func TestAHostThatGivesUpBeforeItsTicketStopsTheRun(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	defer server.TaskTimes(time.Minute, time.Minute, time.Minute)()
	blocked := h.d.Provider.Blocked()
	go func() {
		<-blocked
		h.ts.CloseClientConnections()
	}()
	if b := h.run("", declared, block()); len(b) > 0 {
		t.Fatalf("the connection was cut, and the call was answered: %s", b)
	}
	for end := time.Now().Add(5 * time.Second); server.TasksHeld(h.s) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the run went on after its host gave up")
		}
	}
}

func TestShutdownEndsARunWithATicket(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	k := h.ticket("", block())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.s.Close(ctx); err != nil {
		t.Fatalf("the server's stop did not end the run: %v", err)
	}
	if got := h.final("", k.TaskID); got.Status != "completed" || !strings.Contains(string(got.Result), `\"ran\":\"maybe\"`) {
		t.Errorf("a run the stop ended: %+v %s", got, got.Result)
	}
}
