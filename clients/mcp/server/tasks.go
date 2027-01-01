package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MCP tasks (the io.modelcontextprotocol/tasks extension, revision 2026-07-28): a run_code
// call that has not answered after Config.TaskAfter answers with a ticket, and tasks/get gives the
// call's own answer once there is one. Only a request that declares the extension gets one.
// The call is the same call, with its admission, deadline, shutdown and revocation (answer):
// a ticket is a second way to read its answer, and ends with the process.

const (
	tasksExtension = "io.modelcontextprotocol/tasks"
	// TaskPoll is how often a host is asked to look: slow enough that one connection's eight
	// tickets, and every ticket there can be, stay under the remote transport's meters
	// (remotehttp's grantPerSecond and sharedPerSecond, whose test reads this number).
	TaskPoll = 10 * time.Second
	// MaxTaskTimeout is the longest TaskTimeout. The checked client waits seven minutes for
	// the daemon's answer (client.New), which is a five-minute run with its start and cleanup.
	MaxTaskTimeout = 5 * time.Minute
)

// Variables, so a test can shorten them.
var (
	// taskAfter is Config.TaskAfter's default. A host that gets a ticket goes on without the
	// output, so one given early would take it from a run that was about to answer.
	taskAfter = 45 * time.Second
	// taskKeep is how long an answer nobody reads is kept past the call's own deadline, and
	// taskReadKeep how long one that was read stays, for a host whose connection lost it,
	// and how long a canceled call's does, since a host need not ask again after a cancel.
	taskKeep, taskReadKeep = 15 * time.Minute, time.Minute
	// maxTaskBytes bounds one kept answer: enough for four pictures of 1 MiB as base64.
	maxTaskBytes = 8 << 20
)

// task is one run_code call that may answer, or has answered, with a ticket. It holds its
// place from the call's start, so a ticket is never given that could not be kept. Server.mu
// guards what changes once the ticket is out: updated, expires and what follows them.
type task struct {
	id     string
	owner  grantRef // the connection it answers; empty over stdio
	cancel context.CancelFunc

	created, updated, expires time.Time
	expiry                    *time.Timer
	canceled                  bool
	status, note              string
	result                    json.RawMessage
	err                       *jsonrpc.Error
}

// taskMessage is every tasks/* answer and the ticket itself, as the extension writes them.
type taskMessage struct {
	mcp.ResultBase
	ResultType     string          `json:"resultType"`
	TaskID         string          `json:"taskId,omitempty"`
	Status         string          `json:"status,omitempty"`
	StatusMessage  string          `json:"statusMessage,omitempty"`
	CreatedAt      string          `json:"createdAt,omitempty"`
	LastUpdatedAt  string          `json:"lastUpdatedAt,omitempty"`
	TTLMs          int64           `json:"ttlMs,omitempty"`
	PollIntervalMs int64           `json:"pollIntervalMs,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          *jsonrpc.Error  `json:"error,omitempty"`
}

type taskParams struct {
	mcp.ParamsBase
	TaskID string `json:"taskId"`
}

// ticketKey marks the context of a call that holds a place for a ticket.
type ticketKey struct{}

// declaresTasks reports whether the request itself declares the extension: a declaration
// made earlier, or on an older revision, does not count.
func declaresTasks(meta map[string]any) bool {
	revision, _ := meta[mcp.MetaKeyProtocolVersion].(string)
	caps, _ := meta[mcp.MetaKeyClientCapabilities].(map[string]any)
	extensions, _ := caps["extensions"].(map[string]any)
	return revision >= "2026-07-28" && extensions[tasksExtension] != nil
}

// carriesGrant reports whether a run_code call with these arguments carries the installer's
// grant: on a server installed with one, every call that names no sandbox does (runCode).
// Arguments that cannot be read name none.
func (s *Server) carriesGrant(arguments json.RawMessage) bool {
	var in map[string]json.RawMessage
	var name string
	if json.Unmarshal(arguments, &in) == nil {
		_ = json.Unmarshal(in["sandbox"], &name)
	}
	return s.plan != nil && name == ""
}

// tickets answers a run_code call with a ticket when it takes longer than Config.TaskAfter.
// Until then the host's cancellation reaches the call as it always did; from then on only
// tasks/cancel does, since a host drops the request it was answered on. A call that carries
// the grant gets no ticket and keeps its request's own context, as before tickets and as a
// call that selects a grant profile does under the daemon's keep-running switch. That context
// ends when the host leaves or cancels over stdio, and over HTTP, from revision 2026-07-28
// on, when the SDK sees the request end (its PropagateRequestCancellation). At an older
// revision the SDK does not pass a request's end on, so where the handler marked the
// request (FollowRequest, as plimsoll-mcp's endpoint does) runCode follows it itself for
// such a call, at every revision. A cancel message over HTTP ends it at no revision: on an
// endpoint without sessions it is a request of its own and reaches no call.
func (s *Server) tickets(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		call, ok := req.(*mcp.CallToolRequest)
		if !ok || call.Params == nil || call.Params.Name != "run_code" || !declaresTasks(call.Params.GetMeta()) || s.carriesGrant(call.Params.Arguments) {
			return next(ctx, method, req)
		}
		runCtx, cancel := context.WithCancel(context.WithValue(context.WithoutCancel(ctx), ticketKey{}, true))
		t := s.newTask(ctx, cancel)
		if t == nil {
			cancel()
			return next(ctx, method, req)
		}
		var res mcp.Result
		var err error
		done := make(chan struct{})
		go func() {
			defer cancel()
			defer close(done)
			res, err = next(runCtx, method, req)
		}()
		select {
		case <-time.After(s.cfg.TaskAfter):
			ticket := t.message("task")
			go func() {
				<-done
				s.settleTask(t, res, err)
			}()
			return ticket, nil
		case <-ctx.Done():
			cancel()
			<-done
		case <-done:
		}
		s.dropTask(t)
		return res, err
	}
}

// newTask holds a place for a call that may answer with a ticket, or returns nil when there
// is none: the call then runs as it would for a host without tickets, on the ordinary
// budget. An answer is never pushed out to make room for another. One approved app holds at
// most half of the places, as it does of the remote transport's tool-call slots.
func (s *Server) newTask(ctx context.Context, cancel context.CancelFunc) *task {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.grantLocked(ctx)
	if s.stopped || len(s.tasks) >= MaxOutstanding || s.cfg.RequireGrant && g == nil {
		return nil
	}
	held := 0
	for _, other := range s.tasks {
		if g != nil && other.owner.g != nil && other.owner.g.group == g.group {
			held++
		}
	}
	if held >= MaxOutstanding/2 {
		return nil
	}
	_, call := s.budgets(context.WithValue(ctx, ticketKey{}, true))
	now, ttl := time.Now(), call+taskKeep
	t := &task{id: "task_" + rand.Text(), cancel: cancel, status: "working", created: now, updated: now, expires: now.Add(ttl)}
	t.owner, _ = ctx.Value(grantContextKey{}).(grantRef)
	t.expiry = time.AfterFunc(ttl, func() { s.dropTask(t) })
	s.tasks[t.id] = t
	return t
}

func (s *Server) dropTask(t *task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.expiry.Stop()
	delete(s.tasks, t.id)
}

// settleTask keeps the answer of a call that gave a ticket, as the call would have sent it.
func (s *Server) settleTask(t *task, res mcp.Result, err error) {
	call, _ := res.(*mcp.CallToolResult)
	b, merr := json.Marshal(res)
	if err == nil && merr == nil && call != nil && len(b) > maxTaskBytes {
		// The output's record and receipt have the same names in a failure.
		f := failure{Ran: "maybe"}
		structured, _ := call.StructuredContent.(json.RawMessage)
		_ = json.Unmarshal(structured, &f)
		f.Summary = fmt.Sprintf("The code ran, and its answer is not kept: it takes %d bytes, and this server keeps at most %d of a late answer. Print less, or make fewer pictures.", len(b), maxTaskBytes)
		small := *call // the SDK's own marks on it stay, as in schemaRefusals
		small.IsError, small.StructuredContent, small.Content = true, nil, toolError(&f).Content
		b, merr = json.Marshal(&small)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.updated = time.Now()
	switch err = errors.Join(err, merr); {
	case err != nil:
		t.status, t.note = "failed", "The call failed without an answer; its code may have run."
		// A host shows its model the error's message, and the note only when there is none.
		t.err = &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: shown(err)}
		if e := (*jsonrpc.Error)(nil); errors.As(err, &e) {
			*t.err = *e
		}
		t.err.Message += " (" + t.note + ")"
	case t.canceled && call != nil && call.IsError:
		// The status carries no result, so the failure (whether anything ran) goes beside it.
		t.status, t.note = "cancelled", call.Content[0].(*mcp.TextContent).Text
	default:
		t.status, t.result = "completed", b
	}
	if t.canceled {
		t.endSoon()
	}
}

// endSoon leaves t, whose call has ended, taskReadKeep more at most. Server.mu is held.
func (t *task) endSoon() {
	if soon := time.Now().Add(taskReadKeep); t.expires.After(soon) {
		t.expires = soon
		t.expiry.Reset(taskReadKeep)
	}
}

// message is t as the extension writes it.
func (t *task) message(resultType string) *taskMessage {
	return &taskMessage{ResultType: resultType, TaskID: t.id, Status: t.status, StatusMessage: t.note,
		CreatedAt: timeString(t.created), LastUpdatedAt: timeString(t.updated), TTLMs: t.expires.Sub(t.created).Milliseconds(),
		PollIntervalMs: TaskPoll.Milliseconds(), Result: t.result, Error: t.err}
}

// taskLocked finds the ticket a request names among its own connection's. Another
// connection's reads exactly like one that never was.
func (s *Server) taskLocked(ctx context.Context, p *taskParams) (*task, error) {
	if p == nil || !declaresTasks(p.GetMeta()) {
		// Not the SDK's type for it, which asks for "roots" as well.
		data := json.RawMessage(`{"requiredCapabilities":{"extensions":{"` + tasksExtension + `":{}}}}`)
		return nil, &jsonrpc.Error{Code: mcp.CodeMissingRequiredClientCapabilities, Message: "tasks need a 2026-07-28 request that declares the " + tasksExtension + " extension", Data: data}
	}
	owner, _ := ctx.Value(grantContextKey{}).(grantRef)
	if t := s.tasks[p.TaskID]; t != nil && t.owner == owner {
		return t, nil
	}
	return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "Task not found: this server gave this connection no such ticket, or no longer keeps it"}
}

func (s *Server) getTask(ctx context.Context, _ *mcp.ServerSession, p *taskParams) (*taskMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.taskLocked(ctx, p)
	if err != nil {
		return nil, err
	}
	if t.status != "working" {
		t.endSoon()
	}
	return t.message("complete"), nil
}

// cancelTask does to the call what a host's cancellation does to one without a ticket: a
// call without a sandbox is stopped, and one in a sandbox runs on, since cutting it off
// would cost the sandbox (runCode).
func (s *Server) cancelTask(ctx context.Context, _ *mcp.ServerSession, p *taskParams) (*taskMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.taskLocked(ctx, p)
	if err != nil {
		return nil, err
	}
	t.canceled = true
	t.cancel()
	if t.status != "working" {
		t.endSoon()
	}
	return &taskMessage{ResultType: "complete"}, nil
}

// budgets are the run's time and the whole call's: RunTimeout and CallTimeout, or, for a call
// that holds a place for a ticket, TaskTimeout and as much more. The daemon cuts a run's to
// its provider's own ceiling, whatever is asked.
func (s *Server) budgets(ctx context.Context) (run, call time.Duration) {
	run, call = s.cfg.RunTimeout, s.cfg.CallTimeout
	if ctx.Value(ticketKey{}) != nil && s.cfg.TaskTimeout > 0 {
		run, call = s.cfg.TaskTimeout, call-run+s.cfg.TaskTimeout
	}
	return run, call
}
