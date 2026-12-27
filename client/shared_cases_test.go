package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/clientcases"
	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// TestSharedCases is the Go client's runner for the shared cases on the client package's
// paths (internal/clientcases): the checkpoint vectors, the daemon answers of
// protocol/testdata/answers.json, the cut answers of the cut daemon and the one a caller's
// own HTTP client hands over, every forged attach answer of the attach liar, the takeover
// from a recovering checkpoint across a later lost call, and the record cases of
// internal/clientcases/testdata/records.json on the attach-lost path.
// Each verdict is judged at the end against what the files state, so a case this runner
// skips fails as surely as a wrong one.
func TestSharedCases(t *testing.T) {
	var vs []clientcases.Verdict
	say := func(id, path string, says any) { vs = append(vs, clientcases.Say(id, path, says)) }
	ctx := context.Background()

	var cps struct{ Valid, Invalid []struct{ Name, JSON string } }
	if err := json.Unmarshal(clientsuite.CheckpointVectors, &cps); err != nil {
		t.Fatal(err)
	}
	for _, c := range cps.Valid {
		got := "refused"
		if _, err := ParseCheckpoint([]byte(c.JSON)); err == nil {
			got = "parsed"
		}
		say("checkpoint/valid/"+c.Name, clientcases.PathCheckpoint, got)
	}
	for _, c := range cps.Invalid {
		got := "parsed"
		if _, err := ParseCheckpoint([]byte(c.JSON)); errors.Is(err, ErrInvalidCheckpoint) {
			got = "refused"
		}
		say("checkpoint/invalid/"+c.Name, clientcases.PathCheckpoint, got)
	}

	// Each answer served over HTTP with its echo and header, read through Describe, as
	// TestEveryClientReadsTheSharedAnswersAlike reads it.
	b, err := os.ReadFile("../protocol/testdata/answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var answers struct {
		Answers []struct {
			Name, ContentType, Body, Echo, Mark string
			Status                              int
		}
	}
	if err := json.Unmarshal(b, &answers); err != nil {
		t.Fatal(err)
	}
	for _, a := range answers.Answers {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch a.Echo {
			case "match":
				w.Header().Set(protocol.RequestIDHeader, r.Header.Get(protocol.RequestIDHeader))
			case "other":
				w.Header().Set(protocol.RequestIDHeader, "another-request")
			}
			if a.Mark != "" {
				w.Header().Set(protocol.NotDispatchedHeader, a.Mark)
			}
			w.Header().Set("Content-Type", a.ContentType)
			w.WriteHeader(a.Status)
			_, _ = w.Write([]byte(a.Body))
		}))
		_, err := newRemote(t, srv.URL, WithRateLimitRetries(0, 0)).Describe(ctx)
		srv.Close()
		if err == nil {
			say("answers/"+a.Name, clientcases.PathErrorAnswer, "accepted")
			continue
		}
		nd := ""
		if reason, marked := sandbox.NotDispatchedReason(err); marked {
			nd = reason.String()
		}
		end := ""
		if e := sandbox.SessionEndReason(err); e != sandbox.SessionOpen {
			end = e.String()
		}
		say("answers/"+a.Name, clientcases.PathErrorAnswer, map[string]any{
			"code": connect.CodeOf(err).String(), "notDispatched": nd, "sessionEnded": end, "answerNotBound": errors.Is(err, ErrAnswerNotBound),
			"capacityLimit": capacityLimitName(err), "retryAfterMs": retryAfterMs(err),
		})
	}

	// Each cut answer, and each whole one beside it, read through Describe from the cut
	// daemon.
	cutURL := clientsuite.ServeCut(t)
	for _, c := range clientsuite.CutAnswers(t) {
		_, err := newRemote(t, cutURL+"/"+c.Path).Describe(ctx)
		if err == nil {
			say(clientcases.CutAnswerID(c.Name), clientcases.PathCutAnswer, "accepted")
			continue
		}
		say(clientcases.CutAnswerID(c.Name), clientcases.PathCutAnswer, map[string]string{"code": connect.CodeOf(err).String(), "notDispatched": markOf(err)})
	}

	// The same cut handed over as if whole by an HTTP client of the caller's own.
	_, err = newRemote(t, "http://127.0.0.1", WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
		return answered(req, http.StatusNotFound, "unsupported", 40, strings.NewReader("404 page")), nil
	}))).Describe(ctx)
	say(clientcases.CutAnswerOwnStack, clientcases.PathCutAnswerOwnStack, map[string]string{"code": connect.CodeOf(err).String(), "notDispatched": markOf(err)})

	// Every forged attach answer, through a whole attach against the attach liar.
	d := clientsuite.ServeAttachLiar(t)
	s, err := reattachRemote(t, d.URL).OpenSession(ctx, SessionOptions{MinimumIsolation: sandbox.IsolationContainer})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunCell(ctx, cell("1")); err != nil {
		t.Fatal(err)
	}
	cp, err := s.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	attacher := reattachRemote(t, d.URL)
	for _, name := range append(append([]string{}, clientsuite.AttachForgeries...), "none") {
		_, err := attacher.AttachSession(NewTraceContext(ctx, "forge-"+name), cp, AttachOptions{})
		say("attach/forgeries/"+name, clientcases.PathAttachLive, clientcases.SaysOf(err))
	}
	_, gapCp, lost := lostCallSession(t, d.URL, sandbox.IsolationContainer)
	for _, name := range append(append([]string{}, clientsuite.AttachLostForgeries...), "lost-none") {
		_, err := attacher.AttachSession(NewTraceContext(ctx, "forge-"+name), gapCp, AttachOptions{LostRequestSHA256: lost})
		say("attach/lost-forgeries/"+name, clientcases.PathAttachLive, clientcases.SaysOf(err))
	}

	// A call the daemon refuses for its head stops the session: the call after it is
	// refused before it is sent.
	h, err := reattachRemote(t, d.URL).OpenSession(ctx, SessionOptions{MinimumIsolation: sandbox.IsolationContainer})
	if err != nil {
		t.Fatal(err)
	}
	outcome := func(err error) string { o, _, _ := strings.Cut(clientcases.SaysOf(err), "/"); return o }
	_, callErr := h.RunCell(NewTraceContext(ctx, clientsuite.HeadMismatchTrace), cell("1"))
	before := d.SessionCalls(h.Fingerprint())
	_, nextErr := h.RunCell(ctx, cell("1"))
	say("session/head-mismatch", clientcases.PathSessionHead, map[string]any{
		"call": outcome(callErr), "next": outcome(nextErr), "nextSent": d.SessionCalls(h.Fingerprint()) != before,
	})

	// A takeover from a checkpoint saved while recovering, across a later lost call
	// (release-135): which lost call the session recovers from, which it keeps beside it,
	// where its head is, and which the checkpoint it saves names.
	saved, first, later := recoveringAcrossLostCall(t, d.URL)
	took, err := reattachRemote(t, d.URL).AttachSession(ctx, saved, AttachOptions{LostRequestSHA256: later})
	if err != nil {
		t.Fatal(err)
	}
	which := func(digest string) string {
		switch digest {
		case "":
			return "none"
		case first:
			return "first"
		case later:
			return "later"
		}
		return "other"
	}
	recoveringFrom, kept := "", ""
	if lc := took.LostCall(); lc != nil {
		recoveringFrom = lc.RequestSHA256
	}
	if lw := took.LostWhileRecovering(); lw != nil {
		kept = lw.RequestSHA256
	}
	tookCp, err := took.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	head := "other"
	switch {
	case tookCp.Calls == saved.Calls && tookCp.LastRecordSHA256 == saved.LastRecordSHA256:
		head = "saved"
	case tookCp.Calls == saved.Calls+1:
		head = "later"
	}
	say(clientcases.RecoveringAcrossLostCall, clientcases.PathAttachRecovering, map[string]string{
		"recoveringFrom": which(recoveringFrom), "lostWhileRecovering": which(kept), "head": head, "saves": which(tookCp.RecoveringRequestSHA256),
	})

	// The record cases on the attach-lost path: the lost call's record an attach answer
	// returns, checked by lostRecord, which the attach calls first; the attach refuses
	// every error of it as a broken chain (Remote.AttachSession), as here.
	rb, err := os.ReadFile(filepath.Join("..", clientcases.RecordsFile))
	if err != nil {
		t.Fatal(err)
	}
	var records struct {
		Cases []struct {
			ID    string   `json:"id"`
			Paths []string `json:"paths"`
			Input struct {
				Record     json.RawMessage `json:"record"`
				Checkpoint string          `json:"checkpoint"`
				Lost       string          `json:"lost"`
			} `json:"input"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(rb, &records); err != nil {
		t.Fatal(err)
	}
	for _, c := range records.Cases {
		for _, p := range c.Paths {
			if p != clientcases.PathAttachLost {
				continue
			}
			cp, err := ParseCheckpoint([]byte(c.Input.Checkpoint))
			if err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			m := &plimsollv1.RunRecord{}
			if err := protojson.Unmarshal(c.Input.Record, m); err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			if _, err := lostRecord(cp, c.Input.Lost, m); err != nil {
				err = connect.NewError(connect.CodeDataLoss, fmt.Errorf("%w: the daemon's answer to the attach %s", record.ErrChain, err))
				say(c.ID, p, clientcases.SaysOf(err))
			} else {
				say(c.ID, p, "accept")
			}
		}
	}

	// The shared file-call cases, each a session's calls through RunFiles against the
	// files daemon.
	vs = append(vs, filesCallVerdicts(t)...)

	// The status answers, the caller's inputs and the rejected open's close.
	vs = append(vs, agreementVerdicts(t, cutURL)...)

	a, err := clientcases.Load("..")
	if err != nil {
		t.Fatal(err)
	}
	clientcases.Judge(t, a, "go", vs, "client/shared_cases_test.go")
}

// agreementVerdicts runs the cases of finding hunt-quality-96, where the clients disagreed until
// 2026-12-03:
// each status answer read through Describe from the cut daemon, each base URL given to New,
// each unreachable loopback port asked for its description, each length of time as an open
// and a run send it, and a session refused at its open whose close is never answered.
func agreementVerdicts(t *testing.T, cutURL string) []clientcases.Verdict {
	t.Helper()
	var vs []clientcases.Verdict
	say := func(id, path string, says any) { vs = append(vs, clientcases.Say(id, path, says)) }
	ctx := context.Background()

	// The bodies are JSON, as the Python and TypeScript clients send and read every message,
	// so this client reads them with Connect's JSON codec.
	for _, a := range clientsuite.StatusAnswers(t) {
		_, err := newRemote(t, cutURL+"/"+a.Path, WithConnectOptions(connect.WithProtoJSON())).Describe(ctx)
		if err == nil {
			say(clientcases.StatusAnswerID(a.Name), clientcases.PathAnswerStatus, "accepted")
			continue
		}
		say(clientcases.StatusAnswerID(a.Name), clientcases.PathAnswerStatus, map[string]string{"code": connect.CodeOf(err).String(), "notDispatched": markOf(err)})
	}

	b, err := os.ReadFile(filepath.Join("..", clientcases.InputsFile))
	if err != nil {
		t.Fatal(err)
	}
	var inputs struct {
		BaseURLs []struct {
			Name, URL string
			Insecure  bool
		} `json:"baseUrls"`
		Unreachable []struct{ Name, URL string } `json:"unreachable"`
		Durations   []struct {
			Name string
			MS   float64 `json:"ms"`
		} `json:"durations"`
	}
	if err := json.Unmarshal(b, &inputs); err != nil {
		t.Fatal(err)
	}
	for _, u := range inputs.BaseURLs {
		var opts []Option
		if u.Insecure {
			opts = append(opts, WithInsecureHTTP())
		}
		got := "accepted"
		if _, err := New(u.URL, opts...); err != nil {
			got = "refused"
		}
		say(clientcases.BaseURLPrefix+u.Name, clientcases.PathBaseURL, got)
	}
	for _, u := range inputs.Unreachable {
		_, err := newRemote(t, u.URL).Describe(ctx)
		got := "accepted"
		if err != nil {
			got = "may_have_run"
			if reason, marked := sandbox.NotDispatchedReason(err); marked {
				got = "not_dispatched:" + reason.String()
			}
		}
		say(clientcases.UnreachablePrefix+u.Name, clientcases.PathUnreachable, got)
	}
	for _, d := range inputs.Durations {
		dur := time.Duration(math.Round(d.MS * float64(time.Millisecond)))
		say(clientcases.DurationPrefix+d.Name, clientcases.PathSessionDuration, durationMs(dur))
		say(clientcases.DurationPrefix+d.Name, clientcases.PathRunTimeout, timeoutMs(dur))
	}

	vs = append(vs, payloadVerdicts(t)...)
	vs = append(vs, networkVerdicts(t)...)

	// The close of a session refused at its open waits its own budget, here 300 ms, and
	// not the request's 20 s.
	old := rejectedCloseBudget
	rejectedCloseBudget = 300 * time.Millisecond
	defer func() { rejectedCloseBudget = old }()
	const requestTimeout = 20 * time.Second
	liar := newRemote(t, clientsuite.ServeLiar(t), WithHTTPClient(&http.Client{Timeout: requestTimeout}))
	start := time.Now()
	_, err = liar.OpenSession(NewTraceContext(ctx, clientsuite.LiarStalledClose), SessionOptions{})
	waited := "budget"
	if time.Since(start) >= requestTimeout/2 {
		waited = "request-timeout"
	}
	say(clientcases.RejectedOpenStalledClose, clientcases.PathRejectedClose, map[string]string{"code": connect.CodeOf(err).String(), "waited": waited})
	return vs
}

// sendCounter is an HTTP client that counts the requests it is handed and sends none.
type sendCounter struct{ sent int }

func (c *sendCounter) Do(*http.Request) (*http.Response, error) {
	c.sent++
	return nil, errors.New("the payload runner sends nothing")
}

// payloadVerdicts runs each payload case of internal/clientcases/testdata/inputs.json: the
// smallest valid request of its kind with one thing at or past a wire limit, through the
// run method a caller uses, over an HTTP client that sends nothing. "accepted" when the
// request reached that client, else the refusal's outcome.
func payloadVerdicts(t *testing.T) []clientcases.Verdict {
	t.Helper()
	payloads, err := clientcases.LoadPayloads("..")
	if err != nil {
		t.Fatal(err)
	}
	var vs []clientcases.Verdict
	for _, p := range payloads {
		counter := &sendCounter{}
		r := newRemote(t, "http://127.0.0.1:9", WithHTTPClient(counter))
		ctx := context.Background()
		n, s := p.Size(), p.String()
		var err error
		switch p.Kind {
		case "javascript":
			in := sandbox.Request{Code: "1"}
			switch p.Vary {
			case "code":
				in.Code = s
			case "traceId":
				ctx = NewTraceContext(ctx, s)
			case "identities":
				in.Software = sandbox.SoftwareRule{Mode: sandbox.SoftwareApproved}
				for i := range n {
					in.Software.Identities = append(in.Software.Identities, fmt.Sprintf("i%d", i))
				}
			case "identityBytes":
				in.Software = sandbox.SoftwareRule{Mode: sandbox.SoftwareExact, Identities: []string{s}}
			}
			_, err = r.RunJavaScript(ctx, in)
		case "cell":
			in := sandbox.CellRequest{Language: "python", Code: "1"}
			if p.Vary == "code" {
				in.Code = s
			} else {
				in.Files = payloadFiles(p)
			}
			_, err = r.RunCell(ctx, in, CellOptions{})
		case "project":
			in := sandbox.ProjectRequest{Steps: []string{"true"}}
			switch p.Vary {
			case "steps":
				in.Steps = nil
				for range n {
					in.Steps = append(in.Steps, "true")
				}
			case "stepBytes":
				in.Steps = []string{s}
			case "artifacts":
				for i := range n {
					in.Artifacts = append(in.Artifacts, fmt.Sprintf("a%d", i))
				}
			case "artifactPath":
				in.Artifacts = []string{s}
			default:
				in.Files = payloadFiles(p)
			}
			_, err = r.RunProject(ctx, in)
		case "module":
			in := sandbox.ModuleRequest{Model: "m", Rows: [][]float64{{1}}, EndTime: 1, Step: 1}
			switch p.Vary {
			case "moduleRows":
				in.Rows = make([][]float64, n)
				for i := range in.Rows {
					in.Rows[i] = []float64{1}
				}
			case "moduleRowWidth":
				in.Rows = [][]float64{make([]float64, n)}
				for i := range in.Rows[0] {
					in.Rows[0][i] = 1
				}
			case "moduleSteps":
				in.EndTime = float64(n)
			case "moduleResultRows":
				in.EndTime = 1022
				in.Rows = make([][]float64, n)
				for i := range in.Rows {
					in.Rows[i] = []float64{1}
				}
			case "model":
				in.Model = s
			}
			_, err = r.RunModule(ctx, in)
		}
		got := "accepted"
		if counter.sent == 0 {
			got = "may_have_run"
			if reason, marked := sandbox.NotDispatchedReason(err); marked {
				got = "not_dispatched:" + reason.String()
			}
		}
		vs = append(vs, clientcases.Say(clientcases.PayloadPrefix+p.Name, clientcases.PathPayload, got))
	}
	return vs
}

// payloadFiles is the files a payload case's request writes: one file of its size, its
// number of empty files, or one empty file at its path.
func payloadFiles(p clientcases.Payload) []sandbox.File {
	switch p.Vary {
	case "fileBytes":
		return []sandbox.File{{Path: "a.txt", Content: p.String()}}
	case "files":
		var fs []sandbox.File
		for i := range p.Size() {
			fs = append(fs, sandbox.File{Path: fmt.Sprintf("f%d", i)})
		}
		return fs
	}
	return []sandbox.File{{Path: p.String()}}
}
