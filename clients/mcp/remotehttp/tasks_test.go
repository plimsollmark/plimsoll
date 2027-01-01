package remotehttp

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/plimsollmark/plimsoll/clients/mcp/internal/fakedaemon"
)

// A late run answers a signed-in app with a ticket, only that connection can read it, and
// reading it needs nothing the endpoint's own checks refuse.
func TestALateRunsTicketAnswersOnlyTheConnectionThatAskedForIt(t *testing.T) {
	f := newFixture(t)
	connect := func() string {
		id, verifier := clientID(t, f.e), strings.Repeat("p", 43)
		b := authorizeBrowser(t, f.e, id, verifier)
		login(t, f, b)
		return exchangeCode(t, f.e, id, approveCode(t, f.e, b), verifier).AccessToken
	}
	type answer struct {
		Result struct {
			ResultType, TaskID, Status string
			Result                     json.RawMessage
		}
		Error struct{ Message string }
	}
	send := func(token, method, name string, params map[string]any) answer {
		t.Helper()
		params["_meta"] = map[string]any{mcp.MetaKeyProtocolVersion: "2026-07-28", mcp.MetaKeyClientInfo: map[string]any{"name": "app", "version": "0"},
			mcp.MetaKeyClientCapabilities: map[string]any{"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}}}}
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(body)))
		r.Host = "mcp.example.test"
		for k, v := range map[string]string{"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream",
			"Content-Type": "application/json", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Mcp-Name": name} {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		f.e.ServeHTTP(w, r)
		var a answer
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatalf("%s: status %d, %q: %v", method, w.Code, w.Body, err)
		}
		return a
	}
	app, other := connect(), connect()
	ticket := send(app, "tools/call", "run_code", map[string]any{"name": "run_code", "arguments": map[string]any{"code": fakedaemon.Block}})
	id := ticket.Result.TaskID
	if ticket.Result.ResultType != "task" || id == "" {
		t.Fatalf("a run that had not answered gave %+v, want a ticket", ticket)
	}
	get := func(token, id string) answer { return send(token, "tasks/get", id, map[string]any{"taskId": id}) }
	if a := get(app, id); a.Result.Status != "working" {
		t.Fatalf("its own ticket reads %+v, want working", a)
	}
	if a, unknown := get(other, id), get(other, "task_unknown"); a.Error.Message == "" || a.Error != unknown.Error {
		t.Fatalf("another connection's ticket reads %+v, an unknown one %+v; want the same refusal", a, unknown)
	}
	f.daemon.Provider.Release()
	a := get(app, id)
	for deadline := time.Now().Add(5 * time.Second); a.Result.Status == "working" && time.Now().Before(deadline); a = get(app, id) {
		time.Sleep(500 * time.Millisecond) // the endpoint's own rate for one connection
	}
	if a.Result.Status != "completed" || !strings.Contains(string(a.Result.Result), "recordSha256") {
		t.Fatalf("the finished ticket reads %+v, want the call's own result", a)
	}
}
