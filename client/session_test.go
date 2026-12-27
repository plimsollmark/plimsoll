package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/plimsollmark/plimsoll/attest"
	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/internal/wireenum"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// sessionServer is a real daemon handler over the fake session provider.
func sessionServer(t *testing.T) (string, *sandboxtest.Sessions) {
	t.Helper()
	return sessionServerIdle(t, time.Minute)
}

// sessionServerIdle is sessionServer with the given idle timeout.
func sessionServerIdle(t *testing.T, idle time.Duration) (string, *sandboxtest.Sessions) {
	t.Helper()
	p := &sandboxtest.Sessions{}
	svc := rpc.NewSandboxService(p)
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, MaxPerOwner: 1, Lifetime: time.Minute, IdleTimeout: idle}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, p
}

// A session's calls, recorded by the harness through the client, form a bundle
// that verifies: every record signed, chained, and closed with the daemon's count.
func TestSessionThroughTheClientVerifiesAsABundle(t *testing.T) {
	url, _ := sessionServer(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var bundle bytes.Buffer
	harness := attest.NewHarness(attest.NewSigner(key), &bundle)
	r := newRemote(t, url, WithRecorder(harness))
	info, err := r.Describe(context.Background())
	if err != nil || !info.SupportsSessions || info.SessionLifetime != time.Minute {
		t.Fatalf("describe: %+v, %v", info, err)
	}
	s, err := r.OpenSession(context.Background(), SessionOptions{MinimumIsolation: sandbox.IsolationContainer})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		res, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "console.log(1)"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Stdout) != i || res.Record == nil || res.Record.Sequence != uint64(i) || res.Record.Session != s.Fingerprint() {
			t.Fatalf("call %d: %+v", i, res)
		}
	}
	if _, err := s.RunProject(context.Background(), sandbox.ProjectRequest{Steps: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	// Two cells, the second with a file: each is checked and chained like any call.
	for i, c := range []sandbox.CellRequest{
		{Language: sandbox.LanguagePython, Code: "x = 1"},
		{Language: sandbox.LanguagePython, Code: "x + 1", Files: []sandbox.File{{Path: "in/a.csv", Content: "a,b"}}},
	} {
		res, err := s.RunCell(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("python %d: %s", i+1, c.Code)
		if res.Stdout != want || res.InterpreterStarted != (i == 0) || res.Record == nil || res.Record.Sequence != uint64(5+i) {
			t.Fatalf("cell %d: %+v", i+1, res)
		}
	}
	sum, err := s.Close(context.Background())
	if err != nil || sum.Calls != 6 || sum.End != sandbox.SessionClosed {
		t.Fatalf("close: %+v, %v", sum, err)
	}
	if err := harness.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	entries, err := attest.ReadBundle(&bundle)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := attest.VerifyBundle(entries, attest.NewVerifier(key.Public().(ed25519.PublicKey)))
	if err != nil || len(rep.Sessions) != 1 || rep.Sessions[0].Calls != 6 {
		t.Fatalf("bundle: %+v, %v", rep, err)
	}
}

func TestClientOpenSessionRestoresSoftwareMismatch(t *testing.T) {
	url, p := sessionServer(t) // the fake session provider states no software identity
	rule := sandbox.SoftwareRule{Mode: sandbox.SoftwareExact, Identities: []string{"oci-manifest:linux/amd64@sha256:" + strings.Repeat("a", 64)}}
	_, err := newRemote(t, url).OpenSession(context.Background(), SessionOptions{Software: rule})
	if !errors.Is(err, sandbox.ErrSoftwareMismatch) {
		t.Fatalf("open mismatch lost its typed error: %v", err)
	}
	if reason, ok := sandbox.NotDispatchedReason(err); !ok || reason != sandbox.RefusalEnvironment {
		t.Fatalf("open mismatch lost its environment refusal: %v, %v", reason, ok)
	}
	if len(p.Opened()) != 0 {
		t.Fatal("a mismatched OpenSession reached the provider")
	}
}

// A language hint travels to the provider without repeats, and a hint naming a
// language plimsoll does not know is refused before anything is sent.
func TestClientOpenSessionSendsTheLanguageHint(t *testing.T) {
	url, p := sessionServer(t)
	r := newRemote(t, url)
	s, err := r.OpenSession(context.Background(), SessionOptions{Languages: []sandbox.Language{sandbox.LanguagePython, sandbox.LanguagePython}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(context.Background())
	if got := p.Opened()[0].Options.Languages; !slices.Equal(got, []sandbox.Language{sandbox.LanguagePython}) {
		t.Fatalf("the provider was asked for languages %v; want python", got)
	}
	_, err = r.OpenSession(context.Background(), SessionOptions{Languages: []sandbox.Language{"cobol"}})
	if reason, ok := sandbox.NotDispatchedReason(err); !errors.Is(err, sandbox.ErrInvalidRequest) || !ok || reason != sandbox.RefusalRequest {
		t.Fatalf("an unknown language: %v; want a request refusal", err)
	}
	if len(p.Opened()) != 1 {
		t.Fatal("a hint naming an unknown language reached the daemon")
	}
}

// The client reads the daemon's pool from Describe and sends WarmOnly; a warm-only
// open the daemon refuses for want of a waiting member is a capacity refusal, not
// dispatched, so the caller can run fresh.
func TestClientWarmOnlyOpen(t *testing.T) {
	p := &sandboxtest.Sessions{Warm: 1}
	svc := rpc.NewSandboxService(p)
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, Pool: 2, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r := newRemote(t, srv.URL)
	info, err := r.Describe(context.Background())
	if err != nil || info.SessionPool != 2 {
		t.Fatalf("Describe: pool %d, %v; want 2", info.SessionPool, err)
	}
	s, err := r.OpenSession(context.Background(), SessionOptions{WarmOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(context.Background())
	if !p.Opened()[0].Options.WarmOnly {
		t.Fatal("the provider was not asked for a warm-only open")
	}
	_, err = r.OpenSession(context.Background(), SessionOptions{WarmOnly: true})
	if reason, ok := sandbox.NotDispatchedReason(err); !errors.Is(err, sandbox.ErrAtCapacity) || !ok || reason != sandbox.RefusalCapacity {
		t.Fatalf("a warm-only open with none waiting: %v; want a capacity refusal, not dispatched", err)
	}
}

// A call made by another holder of the session ID moves the daemon's head, so the daemon
// refuses this client's next call for its head before it runs, the client stops the
// session over the broken chain, and the close's count shows the foreign call. A holder
// that never saw the head is refused the same way.
func TestSessionClientCatchesACallItDidNotMake(t *testing.T) {
	url, _ := sessionServer(t)
	r := newRemote(t, url)
	s, err := r.OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	blind := &Session{r: r, id: s.id, generation: s.generation, fingerprint: s.fingerprint}
	if _, err := blind.RunJavaScript(context.Background(), sandbox.Request{Code: "2"}); !errors.Is(err, ErrHeadMismatch) {
		t.Fatalf("a holder that never saw the head: %v", err)
	}
	// The other holder knows the head, so its call executes.
	other := &Session{r: r, id: s.id, generation: s.generation, fingerprint: s.fingerprint, calls: s.calls, last: s.last}
	if _, err := other.RunJavaScript(context.Background(), sandbox.Request{Code: "2"}); err != nil {
		t.Fatalf("the other holder's call: %v", err)
	}
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "3"})
	if _, marked := sandbox.NotDispatchedReason(err); !errors.Is(err, ErrHeadMismatch) || !marked {
		t.Fatalf("the call after a foreign one: %v", err)
	}
	if !errors.Is(s.Stopped(), record.ErrChain) {
		t.Fatalf("the session after the foreign call: %v", s.Stopped())
	}
	if _, err := s.Close(context.Background()); !errors.Is(err, record.ErrChain) {
		t.Fatalf("the close after a foreign call: %v", err)
	}
}

// An ended session's refusal comes back as the sandbox package's typed end, marked
// not dispatched, exactly as a local session reports it.
func TestSessionEndCrossesTheWireTyped(t *testing.T) {
	url, p := sessionServer(t)
	s, err := newRemote(t, url).OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.Opened()[0].End(sandbox.SessionDiskExceeded)
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if !errors.Is(err, sandbox.ErrSessionEnded) || sandbox.SessionEndReason(err) != sandbox.SessionDiskExceeded {
		t.Fatalf("a call on an ended session: %v", err)
	}
	if r, ok := sandbox.NotDispatchedReason(err); !ok || r != sandbox.RefusalRequest {
		t.Fatalf("not marked as not dispatched: %v", err)
	}
	if sandbox.SessionEndReason(s.Ended()) != sandbox.SessionDiskExceeded {
		t.Fatalf("Ended: %v", s.Ended())
	}
	sum, err := s.Close(context.Background())
	if err != nil || sum.End != sandbox.SessionDiskExceeded || sum.Calls != 0 {
		t.Fatalf("close after the end: %+v, %v", sum, err)
	}
}

// lossyHTTP drops the answer to every SessionRun while drop is set, after the daemon
// handled it: a dropped connection, a proxy's error, a lost reply.
type lossyHTTP struct{ drop atomic.Bool }

func (l *lossyHTTP) Do(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultClient.Do(req)
	if err == nil && l.drop.Load() && strings.HasSuffix(req.URL.Path, "/SessionRun") {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, errors.New("the connection dropped after the daemon answered")
	}
	return resp, err
}

// A call that ended without an answer may have run, so the session refuses every
// later call before sending it, marked not dispatched, instead of sending calls that
// would run and then fail the chain check.
func TestSessionSendsNothingAfterAnUnansweredCall(t *testing.T) {
	url, p := sessionServer(t)
	lossy := &lossyHTTP{}
	r := newRemote(t, url, WithHTTPClient(lossy))
	s, err := r.OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Stopped() != nil || s.Ended() != nil {
		t.Fatal("a newly opened session is stopped or ended")
	}
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "refused", MinimumIsolation: sandbox.IsolationVM})
	if reason, marked := sandbox.NotDispatchedReason(err); !marked || reason != sandbox.RefusalIsolation {
		t.Fatalf("the marked refusal: %v, want isolation", err)
	}
	if s.Stopped() != nil || s.Ended() != nil {
		t.Fatal("a marked refusal stopped or ended the session")
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	lossy.drop.Store(true)
	_, lost := s.RunJavaScript(context.Background(), sandbox.Request{Code: "2"})
	if lost == nil {
		t.Fatal("the call whose answer was dropped succeeded")
	}
	if stopped := s.Stopped(); !errors.Is(stopped, ErrSessionUnanswered) || !errors.Is(stopped, lost) {
		t.Fatalf("Stopped = %v, want ErrSessionUnanswered wrapping %v", stopped, lost)
	}
	if s.Ended() != nil {
		t.Fatalf("a dropped answer reported an end: %v", s.Ended())
	}
	lossy.drop.Store(false)
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "3"})
	if reason, marked := sandbox.NotDispatchedReason(err); !errors.Is(err, ErrSessionUnanswered) || !marked || reason != sandbox.RefusalRequest {
		t.Fatalf("the call after an unanswered one: %v; want ErrSessionUnanswered, marked request", err)
	}
	if n := p.Opened()[0].Calls(); n != 2 {
		t.Fatalf("the daemon ran %d calls, want 2: the refused call was sent", n)
	}
}

func TestSessionStateAccessorsDoNotWaitForAnInFlightCall(t *testing.T) {
	url, _ := sessionServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	r := newRemote(t, url, WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/SessionRun") {
			close(entered)
			<-release
		}
		return http.DefaultClient.Do(req)
	})))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := r.OpenSession(ctx, SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	callDone := make(chan error, 1)
	go func() {
		_, err := s.RunJavaScript(ctx, sandbox.Request{Code: "1"})
		callDone <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the call never entered the transport")
	}
	state := make(chan [2]error, 1)
	go func() { state <- [2]error{s.Stopped(), s.Ended()} }()
	select {
	case got := <-state:
		if got[0] != nil || got[1] != nil {
			t.Fatalf("state during the call = %v, want no stop or end", got)
		}
	case <-ctx.Done():
		t.Fatal("the state accessors waited for the network exchange")
	}
	unblock()
	if err := <-callDone; err != nil {
		t.Fatal(err)
	}
}

// recordingHTTP keeps every SessionRun request the client sends.
type recordingHTTP struct {
	mu   sync.Mutex
	runs []*plimsollv1.SessionRunRequest
}

func (h *recordingHTTP) Do(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/SessionRun") {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		m := &plimsollv1.SessionRunRequest{}
		if err := proto.Unmarshal(body, m); err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.runs = append(h.runs, m)
		h.mu.Unlock()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return http.DefaultClient.Do(req)
}

// The floor given at open goes with every call, the stronger of it and the call's
// own, so a call never asks for less than the session was opened with.
func TestSessionCallsCarryTheSessionFloor(t *testing.T) {
	url, _ := sessionServer(t)
	rec := &recordingHTTP{}
	r := newRemote(t, url, WithHTTPClient(rec))
	s, err := r.OpenSession(context.Background(), SessionOptions{MinimumIsolation: sandbox.IsolationContainer})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	if got := rec.runs[0].GetMinimumIsolation(); got != "container" {
		t.Fatalf("the call's floor on the wire: %q; want the session's, container", got)
	}
}

// fingerprintLiar opens sessions whose fingerprint is not their ID's, and counts the
// closes it receives.
type fingerprintLiar struct {
	plimsollv1connect.UnimplementedSandboxServiceHandler
	closes atomic.Int32
}

func (*fingerprintLiar) OpenSession(context.Context, *connect.Request[plimsollv1.OpenSessionRequest]) (*connect.Response[plimsollv1.OpenSessionResponse], error) {
	return connect.NewResponse(&plimsollv1.OpenSessionResponse{Generation: 1, SessionId: "00112233445566778899aabbccddeeff", Session: "not-its-fingerprint", Isolation: "container"}), nil
}

func (l *fingerprintLiar) CloseSession(context.Context, *connect.Request[plimsollv1.CloseSessionRequest]) (*connect.Response[plimsollv1.CloseSessionResponse], error) {
	l.closes.Add(1)
	return connect.NewResponse(&plimsollv1.CloseSessionResponse{}), nil
}

// stallingLiar is a fingerprintLiar whose close never answers.
type stallingLiar struct{ fingerprintLiar }

func (*stallingLiar) CloseSession(ctx context.Context, _ *connect.Request[plimsollv1.CloseSessionRequest]) (*connect.Response[plimsollv1.CloseSessionResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// The close of a session refused at open runs within its own budget, so a close that
// stalls cannot hold the refusal past it (the MCP server's whole-call deadline relies on
// this).
func TestARejectedOpensCloseIsBounded(t *testing.T) {
	old := rejectedCloseBudget
	rejectedCloseBudget = 200 * time.Millisecond
	t.Cleanup(func() { rejectedCloseBudget = old })
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(&stallingLiar{})
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	start := time.Now()
	_, err := newRemote(t, srv.URL).OpenSession(context.Background(), SessionOptions{})
	if connect.CodeOf(err) != connect.CodeDataLoss {
		t.Fatalf("a mismatched fingerprint: %v; want DataLoss", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the refusal took %v; the stalled close should have been cut at its budget", took)
	}
}

// A session whose fingerprint does not match its ID is refused, and closed first: it
// exists on the daemon either way, and nothing else holds its ID.
func TestSessionFingerprintMismatchClosesTheSession(t *testing.T) {
	liar := &fingerprintLiar{}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(liar)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, err := newRemote(t, srv.URL).OpenSession(context.Background(), SessionOptions{})
	if connect.CodeOf(err) != connect.CodeDataLoss {
		t.Fatalf("a mismatched fingerprint: %v; want DataLoss", err)
	}
	if n := liar.closes.Load(); n != 1 {
		t.Fatalf("the session was closed %d times; want 1", n)
	}
}

// generationLiar opens a session whose answer states no ownership generation, and
// keeps the generation each close it receives carries.
type generationLiar struct {
	plimsollv1connect.UnimplementedSandboxServiceHandler
	closes []uint64
}

func (*generationLiar) OpenSession(context.Context, *connect.Request[plimsollv1.OpenSessionRequest]) (*connect.Response[plimsollv1.OpenSessionResponse], error) {
	id := "00112233445566778899aabbccddeeff"
	return connect.NewResponse(&plimsollv1.OpenSessionResponse{SessionId: id, Session: record.SessionFingerprint(id), Isolation: "container"}), nil
}

func (l *generationLiar) CloseSession(_ context.Context, req *connect.Request[plimsollv1.CloseSessionRequest]) (*connect.Response[plimsollv1.CloseSessionResponse], error) {
	l.closes = append(l.closes, req.Msg.GetGeneration())
	return connect.NewResponse(&plimsollv1.CloseSessionResponse{}), nil
}

// An open answer whose generation is 0 is refused as a broken chain, and the session it
// names is closed first, with generation 1, the one every daemon opens a session at.
func TestOpenAnswerWithoutGenerationClosesTheSession(t *testing.T) {
	liar := &generationLiar{}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(liar)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, err := newRemote(t, srv.URL).OpenSession(context.Background(), SessionOptions{})
	if connect.CodeOf(err) != connect.CodeDataLoss || !errors.Is(err, record.ErrChain) {
		t.Fatalf("an open answer with generation 0: %v; want DataLoss wrapping record.ErrChain", err)
	}
	if len(liar.closes) != 1 || liar.closes[0] != 1 {
		t.Fatalf("closes carried generations %v; want one close with generation 1", liar.closes)
	}
}

// breakingSessions opens fake sessions whose second snippet call runs (the fake
// counts it) and then returns an unmarked error, as an exec stream that broke after
// the code ran does.
type breakingSessions struct{ *sandboxtest.Sessions }

func (p *breakingSessions) OpenSession(ctx context.Context, opts sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.Sessions.OpenSession(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &breakingSession{Session: s}, nil
}

type breakingSession struct {
	sandbox.Session
	n int
}

func (s *breakingSession) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	res, err := s.Session.RunJavaScript(ctx, req)
	if s.n++; s.n == 2 {
		return res, errors.New("the exec stream broke after the code ran")
	}
	return res, err
}

// A session call that may have run but ended in an error is in the chain: the client
// checks the record the daemon sends with the error, the session goes on, the harness
// signs it, and the bundle verifies with the close counting every call that ran.
func TestUnansweredCallIsSignedAndTheSessionGoesOn(t *testing.T) {
	p := &breakingSessions{Sessions: &sandboxtest.Sessions{}}
	svc := rpc.NewSandboxService(p)
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var bundle bytes.Buffer
	harness := attest.NewHarness(attest.NewSigner(key), &bundle)
	r := newRemote(t, srv.URL, WithRecorder(harness))
	s, err := r.OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "2"})
	var ue *UnansweredCallError
	if !errors.As(err, &ue) || ue.Record.Sequence != 2 || ue.Record.Unanswered == "" {
		t.Fatalf("the call that broke after running: %v; want an UnansweredCallError for call 2", err)
	}
	if _, marked := sandbox.NotDispatchedReason(err); marked {
		t.Fatal("a call that may have run came back marked not dispatched")
	}
	res, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: "3"})
	if err != nil || res.Record.Sequence != 3 {
		t.Fatalf("the call after: %+v, %v; want call 3 on the same session", res, err)
	}
	sum, err := s.Close(context.Background())
	if ran := p.Opened()[0].Calls(); err != nil || sum.Calls != uint64(ran) {
		t.Fatalf("close: %+v, %v; the session ran %d calls", sum, err, ran)
	}
	if err := harness.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	entries, err := attest.ReadBundle(&bundle)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := attest.VerifyBundle(entries, attest.NewVerifier(key.Public().(ed25519.PublicKey)))
	if err != nil || len(rep.Sessions) != 1 || rep.Sessions[0].Calls != 3 {
		t.Fatalf("bundle: %+v, %v; want one session of 3 calls", rep, err)
	}
}

// fullRecorder records which kinds of entries it was handed.
type fullRecorder struct {
	runs, unanswered, closes atomic.Int32
}

func (f *fullRecorder) Record(*plimsollv1.RunRequest, *plimsollv1.RunResponse) error {
	f.runs.Add(1)
	return nil
}
func (f *fullRecorder) RecordUnanswered(*plimsollv1.RunRequest, *plimsollv1.RunRecord) error {
	f.unanswered.Add(1)
	return nil
}
func (f *fullRecorder) RecordClose(string, uint64, string) error { f.closes.Add(1); return nil }

// sessionLiar opens one session honestly and then lies: its CloseSession reports
// closeCalls calls, and its SessionRun fails with an unanswered record whose evidence
// is the given provider, tier and software identity.
type sessionLiar struct {
	plimsollv1connect.UnimplementedSandboxServiceHandler
	closeCalls                   uint64
	provider, isolation, softwar string
}

const liarID = "00112233445566778899aabbccddeeff"

// OpenSession echoes the floor and rule it was sent, as the daemon does.
func (l *sessionLiar) OpenSession(_ context.Context, req *connect.Request[plimsollv1.OpenSessionRequest]) (*connect.Response[plimsollv1.OpenSessionResponse], error) {
	return connect.NewResponse(&plimsollv1.OpenSessionResponse{Generation: 1, SessionId: liarID, Session: record.SessionFingerprint(liarID),
		Sandbox: "fake", Isolation: "vm", ExpiresUnixMs: time.Now().Add(time.Minute).UnixMilli(),
		MinimumIsolation: req.Msg.GetMinimumIsolation(), SoftwareRule: req.Msg.GetSoftwareRule()}), nil
}

func (l *sessionLiar) SessionRun(_ context.Context, req *connect.Request[plimsollv1.SessionRunRequest]) (*connect.Response[plimsollv1.SessionRunResponse], error) {
	rec := record.StampUnanswered(sandbox.RunRecord{
		RequestSHA256: record.SessionRunRequestDigest(req.Msg), Provider: l.provider, Isolation: l.isolation,
		SoftwareIdentity: l.softwar, SoftwareRuleID: softwareRuleOf(req.Msg).ID(),
		Started: time.UnixMilli(1790000000000), Ended: time.UnixMilli(1790000000100),
		Session: record.SessionFingerprint(liarID), Sequence: 1,
	}, "unknown")
	ce := connect.NewError(connect.CodeUnknown, errors.New("the stream broke"))
	if d, err := connect.NewErrorDetail(&plimsollv1.UnansweredCall{Record: rec}); err == nil {
		ce.AddDetail(d)
	}
	return nil, ce
}

func softwareRuleOf(m *plimsollv1.SessionRunRequest) sandbox.SoftwareRule {
	r := m.GetSoftwareRule()
	return sandbox.SoftwareRule{Mode: sandbox.SoftwareMode(r.GetMode()), Identities: r.GetIdentities()}
}

func (l *sessionLiar) CloseSession(context.Context, *connect.Request[plimsollv1.CloseSessionRequest]) (*connect.Response[plimsollv1.CloseSessionResponse], error) {
	return connect.NewResponse(&plimsollv1.CloseSessionResponse{Session: record.SessionFingerprint(liarID), Calls: l.closeCalls}), nil
}

func liarRemote(t *testing.T, l *sessionLiar, rec Recorder) *Remote {
	t.Helper()
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(l)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return newRemote(t, srv.URL, WithRecorder(rec))
}

// A close whose count differs from the client's chain is DataLoss and is never signed;
// nor is the close of a session refused at open (v0.15.0 review, M5.2).
func TestAMismatchedCloseIsNotSigned(t *testing.T) {
	rec := &fullRecorder{}
	s, err := liarRemote(t, &sessionLiar{closeCalls: 7}, rec).OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Close(context.Background()); connect.CodeOf(err) != connect.CodeDataLoss || !errors.Is(err, record.ErrChain) {
		t.Fatalf("a close counting 7 calls of none: %v; want DataLoss wrapping record.ErrChain", err)
	}
	if n := rec.closes.Load(); n != 0 {
		t.Fatalf("the mismatched close was signed %d times", n)
	}
	liar := &fingerprintLiar{}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(liar)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	if _, err := newRemote(t, srv.URL, WithRecorder(rec)).OpenSession(context.Background(), SessionOptions{}); err == nil {
		t.Fatal("a mismatched fingerprint opened")
	}
	if n := rec.closes.Load(); n != 0 || liar.closes.Load() != 1 {
		t.Fatalf("the refused open's close was signed %d times (closed %d)", n, liar.closes.Load())
	}
}

// An unanswered call's record must state the evidence the session stated at open and
// meet the call's floor and software rule, or it is DataLoss and never signed
// (v0.15.0 review, M5.3).
func TestAnUnansweredRecordIsCheckedAgainstTheSession(t *testing.T) {
	for name, l := range map[string]*sessionLiar{
		"below the floor":      {provider: "fake", isolation: "process"},
		"another provider":     {provider: "other, as asked", isolation: "vm"},
		"another tier":         {provider: "fake", isolation: "kernel"},
		"software not allowed": {provider: "fake", isolation: "vm", softwar: "oci-manifest:linux/amd64@sha256:" + strings.Repeat("b", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &fullRecorder{}
			rule := sandbox.SoftwareRule{Mode: sandbox.SoftwareApproved, Identities: []string{"oci-manifest:linux/amd64@sha256:" + strings.Repeat("a", 64)}}
			if name != "software not allowed" {
				rule = sandbox.SoftwareRule{}
			}
			s, err := liarRemote(t, l, rec).OpenSession(context.Background(), SessionOptions{MinimumIsolation: sandbox.IsolationKernel})
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "1", Software: rule})
			var ue *UnansweredCallError
			if connect.CodeOf(err) != connect.CodeDataLoss || errors.As(err, &ue) {
				t.Fatalf("err = %v; want DataLoss, not an accepted unanswered call", err)
			}
			// The daemon's words are quoted, so none reads as part of the client's own sentence.
			if name == "another provider" && !strings.Contains(err.Error(), `names "other, as asked" at`) {
				t.Fatalf("the error does not quote the provider the record names: %v", err)
			}
			if n := rec.unanswered.Load(); n != 0 {
				t.Fatalf("the record was signed %d times", n)
			}
		})
	}
}

// recordOnly is a Recorder that cannot keep a session's unanswered calls or close.
type recordOnly struct{}

func (recordOnly) Record(*plimsollv1.RunRequest, *plimsollv1.RunResponse) error { return nil }

// A Recorder that cannot keep a whole chain is refused at open, before anything is
// sent, instead of silently dropping records (v0.15.0 review, M5.4).
func TestARecorderThatCannotKeepAChainIsRefusedAtOpen(t *testing.T) {
	url, p := sessionServer(t)
	_, err := newRemote(t, url, WithRecorder(recordOnly{})).OpenSession(context.Background(), SessionOptions{})
	if _, marked := sandbox.NotDispatchedReason(err); err == nil || !marked {
		t.Fatalf("open with a recorder that cannot keep a chain: %v; want a not-dispatched refusal", err)
	}
	if n := len(p.Opened()); n != 0 {
		t.Fatalf("%d sessions were opened", n)
	}
}

// The owner digest is the same in every official client: this vector is repeated in
// the Python and TypeScript suites.
func TestOwnerDigestGoldenVector(t *testing.T) {
	for _, c := range []struct{ token, want string }{
		{"golden-token-0123456789abcdefghijklmnop", "a7305a43c4fad079f2784707cb25f3deee16b1c4d7da700ee664f5657084f80b"},
		{"", "b261355cb5012097b8b4ca487cfe786bf9a7fcbc616c9c2fc38469a1c3e5bc8e"},
		// Past HMAC's 64-byte block, where a raw key would be replaced by the
		// token_sha256 the clients file stores.
		{strings.Repeat("x", 96), "8ba693de695d11b0bc31a1f6d91c883f07cceca84910df18d7fbb918ee799c8f"},
	} {
		if got := ownerDigest(c.token, "alice@example.com"); got != c.want {
			t.Fatalf("ownerDigest(%q): %s; want %s", c.token, got, c.want)
		}
	}
	if ownerDigest("t", "") != "" {
		t.Fatal("no owner must send none")
	}
}

// An owner's second session replaces its first on a daemon capping owners at one,
// and the first's next call comes back as a typed, not-dispatched replaced end.
func TestSessionReplacedForItsOwnerCrossesTheWireTyped(t *testing.T) {
	url, p := sessionServer(t)
	r := newRemote(t, url)
	first, err := r.OpenSession(context.Background(), SessionOptions{Owner: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.OpenSession(context.Background(), SessionOptions{Owner: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if p.Opened()[0].Err() == nil {
		t.Fatal("the owner's first session was not replaced")
	}
	_, err = first.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if r, ok := sandbox.NotDispatchedReason(err); sandbox.SessionEndReason(err) != sandbox.SessionReplaced || !ok || r != sandbox.RefusalRequest {
		t.Fatalf("a call on the replaced session: %v; want a not-dispatched replaced end", err)
	}
	if _, err := r.OpenSession(context.Background(), SessionOptions{Owner: "bob@example.com"}); err != nil || p.Opened()[1].Err() != nil {
		t.Fatalf("another owner's session: %v", err)
	}
}

// Describe states the session caps, so an app relying on the per-owner cap can see
// whether it is in force.
func TestDescribeStatesTheSessionCaps(t *testing.T) {
	url, _ := sessionServer(t)
	info, err := newRemote(t, url).Describe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.SessionsPerOwner != 1 || info.SessionsPerCaller != 0 {
		t.Fatalf("per owner %d, per caller %d; want the server's 1 and none", info.SessionsPerOwner, info.SessionsPerCaller)
	}
}

// An end a newer daemon has and this client does not is an end, never "open".
func TestAnUnknownSessionEndIsAnEnd(t *testing.T) {
	if got := wireenum.SessionEndFromWire(plimsollv1.SessionEnd(99)); got != sandbox.SessionUnknown {
		t.Fatalf("end 99: %v; want unknown", got)
	}
	if got := wireenum.SessionEndFromWire(plimsollv1.SessionEnd_SESSION_END_UNSPECIFIED); got != sandbox.SessionOpen {
		t.Fatalf("no end: %v; want open", got)
	}
	// Inside a SessionEnded detail, unspecified is an end too: the detail says the session
	// ended (review B8, 2026-10-23, where TypeScript already read it so).
	d, err := connect.NewErrorDetail(&plimsollv1.SessionEnded{})
	if err != nil {
		t.Fatal(err)
	}
	ce := connect.NewError(connect.CodeFailedPrecondition, errors.New("ended"))
	ce.AddDetail(d)
	if end, ok := sessionEndedDetail(ce); !ok || end.Reason != sandbox.SessionUnknown {
		t.Fatalf("a SessionEnded detail with no reason: %v, %v; want unknown", end, ok)
	}
}

// A session the daemon has forgotten (a restart) comes back as a typed end, so the
// client stops sending on it.
func TestAForgottenSessionIsAnEnd(t *testing.T) {
	url, _ := sessionServer(t)
	s, err := newRemote(t, url).OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.id = "00000000000000000000000000000000" // what a restarted daemon finds: no such session
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if sandbox.SessionEndReason(err) != sandbox.SessionNotFound || sandbox.SessionEndReason(s.Ended()) != sandbox.SessionNotFound {
		t.Fatalf("a call on a forgotten session: %v (Ended %v); want a not_found end", err, s.Ended())
	}
}

// A session no request named by its first idle timeout is closed by the daemon (the
// answer to its open was lost; here, the client waited): its next call comes back as a
// typed, not-dispatched unclaimed end.
func TestAnUnclaimedSessionIsAnEnd(t *testing.T) {
	url, p := sessionServerIdle(t, time.Second) // the shortest the daemon takes
	s, err := newRemote(t, url).OpenSession(context.Background(), SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.WaitEnded(waitCtx); err != nil {
		t.Fatal("the daemon never closed the unclaimed session")
	}
	_, err = s.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if r, ok := sandbox.NotDispatchedReason(err); sandbox.SessionEndReason(err) != sandbox.SessionUnclaimed || !ok || r != sandbox.RefusalRequest {
		t.Fatalf("a call on the unclaimed session: %v; want a not-dispatched unclaimed end", err)
	}
	if sandbox.SessionEndReason(s.Ended()) != sandbox.SessionUnclaimed {
		t.Fatalf("Ended: %v; want unclaimed", s.Ended())
	}
	if got := wireenum.SessionEndFromWire(plimsollv1.SessionEnd_SESSION_END_UNCLAIMED); got.String() != "unclaimed" {
		t.Fatalf("end 10 is named %q; want unclaimed", got)
	}
}
