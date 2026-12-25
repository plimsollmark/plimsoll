package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/internal/wirelists"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// markOf is an error's not-dispatched mark, empty for none.
func markOf(err error) string {
	if reason, marked := sandbox.NotDispatchedReason(err); marked {
		return reason.String()
	}
	return ""
}

// believedInNothing fails t unless err is an error that states nothing about the call:
// this code, no mark, no session end, no detail.
func believedInNothing(t *testing.T, name string, err error, code connect.Code) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", name)
		return
	}
	if connect.CodeOf(err) != code || markOf(err) != "" || sandbox.SessionEndReason(err) != sandbox.SessionOpen {
		t.Errorf("%s: code %v, mark %q, session end %v; want %v and nothing more (%v)", name, connect.CodeOf(err), markOf(err), sandbox.SessionEndReason(err), code, err)
	}
	var ce *connect.Error
	if errors.As(err, &ce) && len(ce.Details()) != 0 {
		t.Errorf("%s: the error carries %d details", name, len(ce.Details()))
	}
}

// Finding hunt-quality-120: an error answer whose body ends before its framing says it
// does (a stated length the bytes do not make, a chunked body without its end) is
// believed in nothing, where the same answer whole says that nothing ran. Before the
// fix every cut answer marked by its header kept its mark: connect-go drops the failed
// read of an error body and keeps the status, and the mark came from the header. The
// answers are the shared ones every client reads (internal/clientsuite cut.go).
func TestAnErrorAnswerCutShortIsBelievedInNothing(t *testing.T) {
	url := clientsuite.ServeCut(t)
	answers := clientsuite.CutAnswers(t)
	if len(answers) < 10 {
		t.Fatalf("%d cut answers", len(answers))
	}
	for _, a := range answers {
		_, err := newRemote(t, url+"/"+a.Path).Describe(context.Background())
		if err == nil {
			t.Errorf("%s: no error", a.Name)
			continue
		}
		if got := connect.CodeOf(err).String(); got != a.Expect.Code || markOf(err) != a.Expect.NotDispatched {
			t.Errorf("%s: code %s, mark %q; want %s, %q (%v)", a.Name, got, markOf(err), a.Expect.Code, a.Expect.NotDispatched, err)
		}
		if errors.Is(err, errNotWhole) == a.Whole {
			t.Errorf("%s: whole is %v, and the error %v", a.Name, a.Whole, err)
		}
		if !a.Whole {
			believedInNothing(t, a.Name, err, connect.CodeUnavailable)
		}
		if errors.Is(err, ErrAnswerNotBound) {
			t.Errorf("%s: read as not bound: %v", a.Name, err)
		}
	}
}

// An error answer the daemon leaves unfinished without closing ends at the caller's own
// deadline or cancellation, with that code and no mark: before the fix the header's mark
// was read at the deadline, on an answer whose body never arrived.
func TestAnErrorAnswerLeftUnfinishedEndsAtTheCallersDeadlineUnmarked(t *testing.T) {
	url := clientsuite.ServeCut(t) + "/" + clientsuite.CutSilent + "/"
	for _, path := range []string{"page-short", "early-short", "page-chunked-no-end"} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, err := newRemote(t, url+path).Describe(ctx)
		cancel()
		believedInNothing(t, path+", the caller's deadline", err, connect.CodeDeadlineExceeded)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errNotWhole) {
			t.Errorf("%s: the error does not wrap the deadline and the cut: %v", path, err)
		}

		ctx, cancel = context.WithCancel(context.Background())
		timer := time.AfterFunc(300*time.Millisecond, cancel)
		_, err = newRemote(t, url+path).Describe(ctx)
		timer.Stop()
		cancel()
		believedInNothing(t, path+", the caller's cancellation", err, connect.CodeCanceled)

		_, err = newRemote(t, url+path, WithHTTPClient(&http.Client{Timeout: 300 * time.Millisecond})).Describe(context.Background())
		believedInNothing(t, path+", the HTTP client's timeout", err, connect.CodeDeadlineExceeded)
	}
	// The same answer whole and then silence is whole: nothing is waited for.
	start := time.Now()
	_, err := newRemote(t, url+"page-whole").Describe(context.Background())
	if markOf(err) != "unsupported" || time.Since(start) > 10*time.Second {
		t.Errorf("a whole answer followed by silence: mark %q after %v (%v)", markOf(err), time.Since(start), err)
	}
}

// answered is an HTTP answer as an HTTP client of the caller's own might hand it over:
// bound to its request, with this status, header mark, stated length and body.
func answered(req *http.Request, status int, mark string, stated int64, body io.Reader) *http.Response {
	h := http.Header{protocol.RequestIDHeader: req.Header.Values(protocol.RequestIDHeader), "Content-Type": {"application/proto"}}
	if mark != "" {
		h.Set(protocol.NotDispatchedHeader, mark)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: h, ContentLength: stated, Body: io.NopCloser(body), Request: req}
}

// The stated length is compared with the bytes read by this client itself, so an HTTP
// client of the caller's own (WithHTTPClient) that ends a short body without an error,
// as net/http's transport never does, gets the same verdict.
func TestAStatedLengthIsHeldToWhateverHTTPClientDeliveredTheAnswer(t *testing.T) {
	describe := func(status int, mark string, stated int64, body string) error {
		_, err := newRemote(t, "http://127.0.0.1", WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
			return answered(req, status, mark, stated, strings.NewReader(body)), nil
		}))).Describe(context.Background())
		return err
	}
	if err := describe(http.StatusNotFound, "unsupported", 8, "404 page"); markOf(err) != "unsupported" || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("a whole page: %v", err)
	}
	if err := describe(http.StatusNotFound, "unsupported", -1, "404 page"); markOf(err) != "unsupported" {
		t.Errorf("a page that states no length: %v", err)
	}
	for name, stated := range map[string]int64{"8 bytes of a stated 40": 40, "8 bytes of a stated 4": 4} {
		err := describe(http.StatusNotFound, "unsupported", stated, "404 page")
		believedInNothing(t, name, err, connect.CodeUnavailable)
		if !errors.Is(err, errNotWhole) || !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "is 8 bytes, and its stated length is") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A 200: an empty body is a whole, empty answer; short of a stated length it is one
	// this client could not read.
	if err := describe(http.StatusOK, "", 0, ""); err != nil {
		t.Errorf("an empty 200: %v", err)
	}
	err := describe(http.StatusOK, "", 8, "")
	believedInNothing(t, "a 200 short of its stated length", err, connect.CodeDataLoss)
	if !errors.Is(err, errUnreadableAnswer) {
		t.Errorf("a 200 short of its stated length: %v", err)
	}
}

// A 200 states nothing ahead of its body, but a header mark on one whose body was never
// read whole is not believed either: before the fix a 200 carrying the header, its body
// still unread at the caller's deadline, read "not dispatched".
func TestAMarkOnA200WhoseBodyWasNotReadWholeIsNotBelieved(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := newRemote(t, "http://127.0.0.1", WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
		return answered(req, http.StatusOK, "request", -1, untilDone{req.Context()}), nil
	}))).Describe(ctx)
	believedInNothing(t, "a marked 200 unread at the deadline", err, connect.CodeDeadlineExceeded)
}

// untilDone is a body whose read ends only when its context does, with the context's error.
type untilDone struct{ ctx context.Context }

func (u untilDone) Read([]byte) (int, error) {
	<-u.ctx.Done()
	return 0, u.ctx.Err()
}

// A real server that gives up on an error answer partway (a handler that aborts after
// its headers and part of its body) leaves a chunked body without its end over HTTP/1.1
// and a reset stream over HTTP/2: both are cut answers.
func TestAnErrorAnswerTheServerAbortedIsBelievedInNothing(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(protocol.RequestIDHeader, r.Header.Get(protocol.RequestIDHeader))
			w.Header().Set(protocol.NotDispatchedHeader, "unsupported")
			if r.URL.Query().Get("whole") != "" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404 page")
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		name := map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[h2]
		var proto string
		hc := srv.Client()
		r := newRemote(t, srv.URL, WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := hc.Do(req)
			if resp != nil {
				proto = resp.Proto
			}
			return resp, err
		})))
		_, err := r.Describe(context.Background())
		believedInNothing(t, name, err, connect.CodeUnavailable)
		if !errors.Is(err, errNotWhole) {
			t.Errorf("%s: %v", name, err)
		}
		if h2 != (proto == "HTTP/2.0") {
			t.Errorf("%s: the answer came over %s", name, proto)
		}
		// The control: the same server's whole answer keeps its mark.
		wholeURL := srv.URL + "/plimsoll.v1.SandboxService/Describe?whole=1"
		_, err = newRemote(t, srv.URL, WithHTTPClient(answerHTTPFunc(func(req *http.Request) (*http.Response, error) {
			whole, perr := http.NewRequestWithContext(req.Context(), req.Method, wholeURL, req.Body)
			if perr != nil {
				return nil, perr
			}
			whole.Header = req.Header
			return hc.Do(whole)
		}))).Describe(context.Background())
		if markOf(err) != "unsupported" {
			t.Errorf("%s, whole: mark %q (%v)", name, markOf(err), err)
		}
		srv.Close()
	}
}

// An error answer larger than the client's cap on any answer is not read whole, so it is
// believed in nothing either; connect-go v1.20.0 reads an error body without a cap.
func TestAnErrorAnswerPastTheCapIsBelievedInNothing(t *testing.T) {
	url := serveHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(protocol.RequestIDHeader, r.Header.Get(protocol.RequestIDHeader))
		w.Header().Set(protocol.NotDispatchedHeader, "unsupported")
		w.WriteHeader(http.StatusNotFound)
		block := make([]byte, 1<<20)
		for range MaxResponseBytes>>20 + 1 {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	}))
	_, err := newRemote(t, url).Describe(context.Background())
	believedInNothing(t, "an error answer past the cap", err, connect.CodeResourceExhausted)
	if !errors.Is(err, errNotWhole) || !errors.Is(err, errAnswerTooLarge) {
		t.Errorf("%v", err)
	}
}

// answering is a daemon that answers every call with body under status and h, bound to the
// request it answers, and keeps what each request accepted.
func answering(t *testing.T, status int, h map[string]string, body []byte) (url string, accepted *[]string) {
	t.Helper()
	accepted = new([]string)
	return serveHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*accepted = append(*accepted, r.Header.Get("Accept-Encoding"))
		w.Header().Set(protocol.RequestIDHeader, r.Header.Get(protocol.RequestIDHeader))
		w.Header().Set(protocol.NotDispatchedHeader, "unsupported")
		for k, v := range h {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})), accepted
}

// made is how many MiB f allocates.
func made(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) >> 20
}

func gzipOf(t *testing.T, open string, mib int, shut string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, open)
	for range mib {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 1<<20))
	}
	_, _ = io.WriteString(w, shut)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The client asks for uncompressed answers. connect-go decompresses an error answer with no
// limit (2 MB of one took 6 GB), so a compressed one is believed in nothing, whether or not
// the caller compresses its requests; of a compressed success nothing past MaxResponseBytes
// is kept.
func TestACompressedErrorAnswerIsNotDecompressed(t *testing.T) {
	packed := map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}
	for name, opts := range map[string][]Option{"by default": nil, "requests compressed": {WithConnectOptions(connect.WithSendGzip())}} {
		url, accepted := answering(t, http.StatusNotFound, packed, gzipOf(t, `{"code":"internal","message":"`, 64, `"}`))
		var err error
		if n := made(func() { _, err = newRemote(t, url, opts...).Describe(context.Background()) }); n > 32 {
			t.Errorf("%s: %d MiB made for a compressed error answer", name, n)
		}
		believedInNothing(t, "a compressed error answer, "+name, err, connect.CodeUnavailable)
		if !errors.Is(err, errAnswerCompressed) {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(*accepted, []string{"identity"}) {
			t.Errorf("%s: the request accepted %q", name, *accepted)
		}
	}

	url, _ := answering(t, http.StatusOK, map[string]string{"Content-Type": "application/proto", "Content-Encoding": "gzip"}, gzipOf(t, "", 64, ""))
	_, err := newRemote(t, url).Describe(context.Background())
	believedInNothing(t, "a compressed success past the cap", err, connect.CodeDataLoss)
}

// connect.WithSendGzip is the one switch for compression, for both ways: the request goes out
// compressed, and the daemon answers in kind. A refusal, which is not compressed, reads as one.
func TestSendGzipCompressesBothWays(t *testing.T) {
	daemon := http.NewServeMux()
	daemon.Handle(rpc.NewHandler(rpc.NewSandboxService(sandboxtest.Wasm()), rpc.LimitMessages(8<<20)))
	var sent, answered []string
	url := serveHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.Header.Get("Content-Encoding"))
		daemon.ServeHTTP(w, r)
		answered = append(answered, w.Header().Get("Content-Encoding"))
	}))
	c := newRemote(t, url, WithConnectOptions(connect.WithSendGzip()))
	res, err := c.RunJavaScript(context.Background(), sandbox.Request{Code: "console.log(1)"})
	if err != nil || string(res.Stdout) != "1\n" {
		t.Errorf("a compressed run: %q, %v", res.Stdout, err)
	}
	_, err = c.RunJavaScript(context.Background(), sandbox.Request{Code: "1", MinimumIsolation: sandbox.IsolationVM})
	if why, marked := sandbox.NotDispatchedReason(err); !marked || why != sandbox.RefusalIsolation {
		t.Errorf("a refused run: %v, marked %v %v", err, marked, why)
	}
	if !slices.Equal(sent, []string{"gzip", "gzip"}) || !slices.Equal(answered, []string{"gzip", ""}) {
		t.Errorf("requests sent %q, answered %q", sent, answered)
	}
}

// An empty list item is two or three bytes in an answer and up to 200 in memory: an answer
// of nothing else, within the cap on bytes, is refused before it is decoded.
func TestAnAnswerOfTooManyListItemsIsNotDecoded(t *testing.T) {
	details := []byte(`{"code":"internal","details":[` + strings.Repeat("{},", 10<<20) + `{}]}`)
	url, _ := answering(t, http.StatusNotFound, map[string]string{"Content-Type": "application/json"}, details)
	var err error
	if n := made(func() { _, err = newRemote(t, url).Describe(context.Background()) }); n > 256 {
		t.Errorf("%d MiB made for an error answer of empty details", n)
	}
	believedInNothing(t, "an error answer of empty details", err, connect.CodeResourceExhausted)

	steps, err := proto.Marshal(&plimsollv1.RunResponse{Result: &plimsollv1.RunResponse_Project{
		Project: &plimsollv1.ProjectResult{Steps: make([]*plimsollv1.StepResult, maxAnswerItems+1)}}})
	if err != nil {
		t.Fatal(err)
	}
	url, _ = answering(t, http.StatusOK, map[string]string{"Content-Type": "application/proto"}, steps)
	_, err = newRemote(t, url).RunProject(context.Background(), sandbox.ProjectRequest{Steps: []string{"true"}})
	believedInNothing(t, "a success of too many steps", err, connect.CodeDataLoss)
	if !strings.Contains(err.Error(), wirelists.ErrTooMany.Error()) {
		t.Errorf("%v", err)
	}
}

// A 200 whose body read failed is never a success, even if what read it reported none:
// connect-go fails such a read, so this holds the client to the rule should a reader
// drop the failure.
func TestASuccessWhoseBodyWasNotReadWholeIsNotBelieved(t *testing.T) {
	ex := &exchange{id: "abc", answered: true, echo: []string{"abc"}, status: http.StatusOK, mark: "request", cut: io.ErrUnexpectedEOF}
	_, err := ex.settle(connect.NewResponse(&struct{}{}), nil)
	believedInNothing(t, "a 200 cut short, read as a success", err, connect.CodeDataLoss)
	if !errors.Is(err, errUnreadableAnswer) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("%v", err)
	}
}
