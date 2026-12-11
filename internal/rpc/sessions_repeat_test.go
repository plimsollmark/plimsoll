package rpc

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandboxtest"
	"google.golang.org/protobuf/proto"
)

func repeatService(enabled bool, n int) *SandboxService {
	svc := NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = SessionConfig{MaxSessions: 8, Lifetime: time.Minute, IdleTimeout: time.Minute, DiskBytes: 1 << 20,
		KeptAnswerBytes: 4 << 20, KeptAnswersTotalBytes: 64 << 20, RepeatHint: enabled, RepeatHintN: n}
	return svc
}

func openRepeat(t *testing.T, svc *SandboxService, ask bool) (context.Context, string, *plimsollv1.OpenSessionResponse) {
	t.Helper()
	ctx := authenticatedContext("alice")
	req := openReq()
	req.Msg.RepeatHint = ask
	o, err := svc.OpenSession(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, o.Msg.GetSessionId(), o.Msg
}

// sameProject is a call the fake session answers identically every time.
func sameProject(id, marker string) *connect.Request[plimsollv1.SessionRunRequest] {
	return connect.NewRequest(&plimsollv1.SessionRunRequest{Protocol: protocol.Number, SessionId: id,
		Payload: &plimsollv1.SessionRunRequest_Project{Project: &plimsollv1.ProjectRun{
			Files: []*plimsollv1.ProjectFile{{Path: "a.txt", Content: marker}}, Steps: []string{"true"}}}})
}

func runRepeat(t *testing.T, svc *SandboxService, ctx context.Context, req *connect.Request[plimsollv1.SessionRunRequest]) *plimsollv1.SessionRunResponse {
	t.Helper()
	r, err := headRun(svc, ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	return r.Msg
}

func TestRepeatHintOffByDefaultAndIgnoredUnlessBothAsk(t *testing.T) {
	for _, tc := range []struct {
		name         string
		enabled, ask bool
	}{{"neither", false, false}, {"caller only", false, true}, {"operator only", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			svc := repeatService(tc.enabled, 3)
			ctx, id, o := openRepeat(t, svc, tc.ask)
			if o.GetRepeatHintAfter() != 0 {
				t.Fatalf("repeat_hint_after = %d, want 0", o.GetRepeatHintAfter())
			}
			for i := 0; i < 5; i++ {
				if h := runRepeat(t, svc, ctx, sameProject(id, "x")).GetRepeatHint(); h != nil {
					t.Fatalf("call %d carries a hint %v", i+1, h)
				}
			}
		})
	}
}

func TestRepeatHintOnTheNthIdenticalAnswerAndResets(t *testing.T) {
	svc := repeatService(true, 3)
	ctx, id, o := openRepeat(t, svc, true)
	if o.GetRepeatHintAfter() != 3 {
		t.Fatalf("repeat_hint_after = %d, want 3", o.GetRepeatHintAfter())
	}
	var last *plimsollv1.SessionRunResponse
	for i := 1; i <= 4; i++ {
		last = runRepeat(t, svc, ctx, sameProject(id, "x"))
		h := last.GetRepeatHint()
		switch {
		case i < 3 && h != nil:
			t.Fatalf("call %d carries a hint before the threshold: %v", i, h)
		case i >= 3 && (h == nil || h.GetCount() != uint32(i) || h.GetAfter() != 3):
			t.Fatalf("call %d: hint %v, want count %d after 3", i, h, i)
		}
	}
	h := last.GetRepeatHint()
	req := sameProject(id, "x")
	if h.GetRequestSha256() != record.SessionRunRequestDigest(req.Msg) || h.GetResultSha256() != last.GetRun().GetRecord().GetResultSha256() {
		t.Fatalf("hint digests %q %q are not the call's own", h.GetRequestSha256(), h.GetResultSha256())
	}
	// A different request, with its own result, starts a streak of one.
	if runRepeat(t, svc, ctx, sameProject(id, "y")).GetRepeatHint() != nil {
		t.Fatal("a different request kept the streak")
	}
	// A snippet answers differently on each call (n "x" characters): the same request
	// with a changing result never reaches the threshold.
	for i := 0; i < 5; i++ {
		if runRepeat(t, svc, ctx, callReq(id, "1")).GetRepeatHint() != nil {
			t.Fatal("the same request with a different result gave a hint")
		}
	}
	// The streak counts from the different result: it takes three again.
	for i := 1; i <= 3; i++ {
		got := runRepeat(t, svc, ctx, sameProject(id, "x")).GetRepeatHint() != nil
		if got != (i == 3) {
			t.Fatalf("after the reset, call %d hint = %v", i, got)
		}
	}
}

// A hint is advice: the same script with the hint on and off gives the same result bytes.
func TestRepeatHintNeverChangesARun(t *testing.T) {
	var runs [2][][]byte
	for i, enabled := range []bool{false, true} {
		svc := repeatService(enabled, 2)
		ctx, id, _ := openRepeat(t, svc, true)
		for j := 0; j < 4; j++ {
			r := runRepeat(t, svc, ctx, sameProject(id, "x"))
			run := proto.Clone(r.GetRun()).(*plimsollv1.RunResponse)
			// Times and the session's own ids differ between daemons; the result does not.
			b, err := proto.MarshalOptions{Deterministic: true}.Marshal(run.GetProject())
			if err != nil {
				t.Fatal(err)
			}
			runs[i] = append(runs[i], append(b, run.GetRecord().GetResultSha256()...))
		}
	}
	for j := range runs[0] {
		if !bytes.Equal(runs[0][j], runs[1][j]) {
			t.Fatalf("call %d: the result differs with the hint on", j+1)
		}
	}
}

func TestRepeatHintStateIsFreedWithTheSession(t *testing.T) {
	svc := repeatService(true, 2)
	ctx, id, _ := openRepeat(t, svc, true)
	runRepeat(t, svc, ctx, sameProject(id, "x"))
	e := entryOf(t, svc, id)
	if _, err := svc.CloseSession(ctx, closeReq(id)); err != nil {
		t.Fatal(err)
	}
	// Only digests and a count are held, never code or output.
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.repeat.request) != 64 || len(e.repeat.result) != 64 {
		t.Fatalf("the streak holds %d and %d bytes, want two hex digests", len(e.repeat.request), len(e.repeat.result))
	}
}

func TestRepeatableExcludesWritingFileCalls(t *testing.T) {
	w := &filesKind{p: &plimsollv1.FilesRun{Op: &plimsollv1.FilesRun_Write{Write: &plimsollv1.FilesWrite{}}}}
	r := &filesKind{p: &plimsollv1.FilesRun{Op: &plimsollv1.FilesRun_Read{Read: &plimsollv1.FilesRead{}}}}
	if repeatable(w) || !repeatable(r) || !repeatable(&cellKind{}) {
		t.Fatal("repeatable must exclude a write and include a read and a cell")
	}
}

// The streak itself, with the cases the fake provider cannot make: a call that is not
// repeatable, or has no result digest, ends a streak instead of extending it.
func TestRepeatStreakObserve(t *testing.T) {
	var r repeatStreak
	req, res := "r", "s"
	for i, want := range []uint32{0, 2, 3} {
		h := r.observe(true, req, res, 2)
		if (want == 0) != (h == nil) || (h != nil && h.GetCount() != want) {
			t.Fatalf("call %d: hint %v, want count %d", i+1, h, want)
		}
	}
	if r.observe(false, req, res, 2) != nil || r.count != 0 {
		t.Fatal("a call that is not repeatable did not end the streak")
	}
	r.observe(true, req, res, 2)
	if r.observe(true, req, "", 2) != nil || r.count != 0 {
		t.Fatal("a call with no result digest did not end the streak")
	}
	if r.observe(true, req, res, 2) != nil || r.observe(true, req, res, 2) == nil {
		t.Fatal("a streak after a reset did not start from one")
	}
}

// The operator's half: each answer that carries the hint is one audit line with the count and the call's kind and one
// count in /metrics's series by kind, and neither holds a digest.
func TestRepeatHintIsCountedAndLoggedWithoutADigest(t *testing.T) {
	svc := repeatService(true, 3)
	var buf bytes.Buffer
	svc.Logger = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, id, _ := openRepeat(t, svc, true)
	var last *plimsollv1.SessionRunResponse
	for i := 0; i < 4; i++ {
		last = runRepeat(t, svc, ctx, sameProject(id, "x"))
	}
	kinds, counts := svc.RepeatHintCounts()
	if len(kinds) != 1 || kinds[0] != "project" || counts[0] != 2 {
		t.Fatalf("counts = %v %v, want project 2 (calls 3 and 4)", kinds, counts)
	}
	lines := 0
	for _, l := range strings.Split(buf.String(), "\n") {
		if !strings.Contains(l, "session repeat hint") {
			continue
		}
		lines++
		for _, d := range []string{last.GetRepeatHint().GetRequestSha256(), last.GetRepeatHint().GetResultSha256()} {
			if strings.Contains(l, d) {
				t.Fatalf("the audit line holds a digest: %s", l)
			}
		}
		if !strings.Contains(l, `"op":"project"`) || !strings.Contains(l, `"after":3`) {
			t.Fatalf("audit line lacks the kind or the threshold: %s", l)
		}
	}
	if lines != 2 {
		t.Fatalf("%d audit lines, want 2:\n%s", lines, buf.String())
	}
}

func TestRepeatHintOffLeavesNoCountOrLine(t *testing.T) {
	svc := repeatService(false, 3)
	var buf bytes.Buffer
	svc.Logger = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, id, _ := openRepeat(t, svc, true)
	for i := 0; i < 4; i++ {
		runRepeat(t, svc, ctx, sameProject(id, "x"))
	}
	if kinds, _ := svc.RepeatHintCounts(); len(kinds) != 0 || strings.Contains(buf.String(), "session repeat hint") {
		t.Fatalf("a hint nobody asked for was counted or logged: %v\n%s", kinds, buf.String())
	}
}
