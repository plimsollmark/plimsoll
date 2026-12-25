package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// HostAPISocketEnv names the environment variable the injected host client reads
// for the Unix socket it sends its calls to.
const HostAPISocketEnv = "HOST_API_SOCKET"

// GrantBroker is one granted run's host-API broker for a provider outside this
// package: the shared enforcement core (the frozen grant, the credential minted
// for this run, the exact-route check, the budgets, the upstream request and the
// metadata-only call trace) behind the HTTP framing the docker provider's socket
// serves, which the injected client speaks. Serve it on connections that carry
// only what the guest sent: everything arriving on them is checked here, and the
// credential never leaves this process.
type GrantBroker struct {
	core *brokerSession
}

// NewGrantBroker mints the run's credential (bounded by timeout) and returns the
// broker. The caller closes it when the run ends. routes is the session's route
// budget for a call in a session (see RouteBudget), nil for a run.
func NewGrantBroker(ctx context.Context, grant *HostAPIGrant, timeout time.Duration, routes *RouteBudget) (*GrantBroker, error) {
	if grant == nil {
		return nil, errors.New("host api broker: grant is nil")
	}
	core, err := brokerSessionForGrant(ctx, grant, timeout, routes)
	if err != nil {
		return nil, err
	}
	return &GrantBroker{core: core}, nil
}

// Serve serves the broker on l in the background, with the docker socket's server
// settings, and returns the server so the caller can close it.
func (b *GrantBroker) Serve(l net.Listener) *http.Server {
	srv := newBrokerServer(b.core)
	go func() { _ = srv.Serve(l) }()
	return srv
}

// Trace is the run's call trace so far: route templates, statuses and sizes, never
// a path, body or credential. Nil when the run made no call.
func (b *GrantBroker) Trace() *CallTrace { return b.core.traceSnapshot() }

// End ends the run's authority: a call in flight is cut off upstream, a later one
// is refused, and End waits briefly for calls in flight, so Trace after it holds
// every call that reached the API. Call it before reading the run's final trace.
func (b *GrantBroker) End() { b.core.End() }

// Close ends the run's authority and releases the broker's idle upstream connections.
func (b *GrantBroker) Close() { b.core.Close() }

// HostClientSnippet returns code with the injected host client (and the grant's
// preamble) in front of it; the client sends its calls to the socket named by
// HOST_API_SOCKET. Code is returned unchanged for a nil grant.
func HostClientSnippet(code string, grant *HostAPIGrant) string { return withHostSDK(code, grant) }

// HostClientModule returns the same client as a module the project runner preloads
// into every step (the plan's hostSDK); "" for a nil grant.
func HostClientModule(grant *HostAPIGrant) string { return hostSDKModule(grant) }

// httpSink writes an answer to the guest's HTTP response, whole or piece by piece, with
// the connection's write deadline set to hostStreamIdleTimeout before each piece: a
// guest that stops reading is cut after that long, and neither a long answer nor the time
// the API took to give it counts against it. r and body are the request being answered
// (body nil when it has been read already).
type httpSink struct {
	w    http.ResponseWriter
	r    *http.Request
	body *guestBody
}

// Begin starts an upstream's answer. The no-retry mark never goes on one: it is the
// broker's own.
func (s httpSink) Begin(status int, contentType string, length int64) io.Writer {
	return s.begin(status, contentType, length, false)
}

func (s httpSink) begin(status int, contentType string, length int64, fromBroker bool) io.Writer {
	if status < 100 || status > 599 {
		status = http.StatusBadGateway
	}
	h := s.w.Header()
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	h.Del(brokerNoRetryHeader)
	if fromBroker {
		h.Set(brokerNoRetryHeader, "false")
	}
	if length >= 0 { // an answer given whole: nothing more of the request is wanted
		s.body.release()
		drainSmallBody(s.w, s.r)
		if status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified {
			h.Set("Content-Length", strconv.FormatInt(length, 10))
		}
	}
	s.w.WriteHeader(status)
	return streamWriter{s.w, s.r.ProtoMajor == 2}
}

// streamWriter is the writer httpSink.Begin returns: each piece is written and flushed to
// the client at once, under a write deadline of its own, so a nil error means that the
// piece is on the guest's connection. The exception is a middleware's writer that hides
// Flush: there net/http sends the piece when its buffer is full or the handler returns.
// An empty piece sends the status and the headers
// alone; it is flushed and not written, since net/http's HTTP/2 writer refuses any write,
// an empty one too, on an answer that has no body (204, 304). On HTTP/2 the deadline is
// taken back after each piece: it is a timer there, which resets the stream when it
// passes, also while the API, and not the guest, is what the answer waits for. On HTTP/1.x
// it stays, as the bound on what net/http writes after the handler. On HTTP/2 an empty piece
// is not judged by Flush: a guest that has all of an answer may close the call as soon as
// its headers arrive, and Flush then reports the closed stream. So a guest already gone when
// an empty piece is written is counted as answered.
type streamWriter struct {
	w     http.ResponseWriter
	http2 bool
}

func (s streamWriter) Write(p []byte) (int, error) {
	rc := http.NewResponseController(s.w)
	_ = rc.SetWriteDeadline(time.Now().Add(hostStreamIdleTimeout))
	n, err := 0, error(nil)
	if len(p) > 0 {
		n, err = s.w.Write(p)
	}
	if err == nil {
		if err = rc.Flush(); errors.Is(err, http.ErrNotSupported) || s.http2 && len(p) == 0 {
			err = nil
		}
	}
	if s.http2 {
		_ = rc.SetWriteDeadline(time.Time{})
	}
	return n, err
}

// writeBrokerResponse writes an answer the call returned, most often the broker's own
// refusal, which carries brokerNoRetryHeader.
func writeBrokerResponse(s httpSink, resp brokerResponse) {
	_, _ = s.begin(resp.Status, resp.ContentType, int64(len(resp.Body)), resp.FromBroker).Write(resp.Body)
}

// finish ends the handler of an answered call: it writes an answer the call returned, and
// breaks off one that went to the sink and was cut. http.ErrAbortHandler is net/http's own way
// to do that: it closes an HTTP/1.x connection with the answer's last chunk or declared length
// missing, and resets an HTTP/2 stream, so the client's read ends in an error. (HTTP/1.0 has
// no chunks, so there a stream's end and a broken connection are the same thing.)
// On HTTP/1.x a whole one gets a write limit of its own for its ending, which net/http writes
// after the handler: what the last piece had left of its own may have passed while the API said
// nothing. On HTTP/2 the limit is a timer that would reset the stream after its end.
func (s httpSink) finish(resp brokerResponse) {
	if !resp.Streamed {
		writeBrokerResponse(s, resp)
	} else if resp.Cut {
		panic(http.ErrAbortHandler)
	} else if s.r.ProtoMajor != 2 {
		_ = http.NewResponseController(s.w).SetWriteDeadline(time.Now().Add(hostStreamIdleTimeout))
	}
}

// The broker server's limits on one request, counted from its headers; variables so a test
// can shorten them. Each holds only until the first piece of the body or of the answer
// moves: from then on guestBody and httpSink set the deadline, piece by piece.
var (
	brokerReadTimeout  = 10 * time.Second
	brokerWriteTimeout = 30 * time.Second
)

// newBrokerServer is the HTTP server every socket-framed broker adapter runs: the
// target is taken from RequestURI, exactly as it arrived, because r.URL.Path has
// already lost percent-encoding and cannot prove approve==wire.
func newBrokerServer(core *brokerSession) *http.Server {
	return newBrokerServerFor(func() *brokerSession { return core })
}

// newBrokerServerFor serves whichever core current returns when each request
// arrives: a docker session's socket outlives its calls, and between them (or in a
// call without a grant) current returns nil, which the broker answers 503.
func newBrokerServerFor(current func() *brokerSession) *http.Server {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RequestURI as it arrived: an absolute-form target ("http://host/x") or a
		// CONNECT authority ("host:443") reaches the core whole and fails its
		// leading-slash check, so a client that names an origin of its own is refused.
		// The body goes to the core as a reader: a JSON body is buffered there under the
		// route's limit, an upload on a route the profile raised is passed through as it
		// arrives.
		body := newGuestBody(w, r, r.Body, hostRequestIdleTimeout)
		defer body.release()
		sink := httpSink{w, r, body}
		sink.finish(current().Call(r.Context(), brokerCall{Method: r.Method, RawTarget: r.RequestURI, Headers: r.Header, Body: body, ContentLength: r.ContentLength, Stream: sink}))
	})
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       brokerReadTimeout,
		WriteTimeout:      brokerWriteTimeout,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// brokerDrainBytes is the most of a request body the broker's server reads and discards
// before answering a call that did not read it (a refusal raised before the body: a type
// the route does not take, a budget spent, the broker at capacity). It is net/http's own
// tolerance for an unread body (maxPostHandlerReadBytes, 256 KiB).
const brokerDrainBytes = 256 << 10

// brokerDrainTimeout bounds the whole of that read: a guest that stalls in a small body
// is answered no later than this, and its connection closed
// (TestBrokerDrainGivesUpOnAStalledSmallBody). Its size, from the two ways it can be wrong:
// too short only costs what the drain exists to avoid, a refusal seen as a closed
// connection as for a body past brokerDrainBytes, never a wrong answer, since nothing read
// here goes upstream; too long holds a refusal back from a guest that stalls its own small
// body. It must stay well below hostRequestIdleTimeout (10 s), the stall this socket
// allows between pieces anywhere else; with no deadline of its own the drain waits out the
// one the server set when the request began (ReadTimeout, 10 s; the test measured 10.0 s
// with this deadline removed). 2 s asks a body of brokerDrainBytes to arrive at 128 KiB/s
// (about 1 Mbit/s): the docker broker's comes from the in-sandbox forwarder over a local
// Unix socket, and the egress guard's raw route's from an E2B sandbox over the provider's
// network; neither rate is measured, but 600 loaded runs under gVisor of the 16 KiB body
// of TestDockerProjectGrantCarriesTheCheckersUploads were never cut by it (2026-11-27).
var brokerDrainTimeout = 2 * time.Second

// drainSmallBody reads what is left of a request body of at most brokerDrainBytes
// (declared, or undeclared and ending within it) and discards it, before the answer is
// written. The answer of a refusal raised before the body was read then reaches the
// client: net/http does not drain an unread body itself when the request says
// Connection: close (Python's urllib always does), and a Unix socket closed with unread
// data resets its peer, so the forwarder in the sandbox could cut the guest's connection
// before the answer, and the guest saw a closed connection instead of the 415 and its
// no-retry mark (under gVisor, 32 of 600 loaded runs of
// TestDockerProjectGrantCarriesTheCheckersUploads on two image sets, none of 600 runs
// after this drain under gVisor and runc, 2026-11-27). A declared body over the
// bound is not read: its refusal may still reach the client as a closed connection. The
// bytes read here go nowhere: not upstream, not to the trace. A body the call already
// read to its end costs one read that returns EOF. A writer that takes no read deadline
// (a wrapper that hides the connection) gets no drain at all: the read would then be bounded
// only by the server's own read timeout, not by brokerDrainTimeout (session-files-24).
func drainSmallBody(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil || r.ContentLength == 0 || r.ContentLength > brokerDrainBytes {
		return
	}
	if http.NewResponseController(w).SetReadDeadline(time.Now().Add(brokerDrainTimeout)) != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, r.Body, brokerDrainBytes+1); err == io.EOF {
		// The body has ended, so net/http is reading the connection in the background
		// (guestBody): the drain's deadline must not end that read.
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	}
}

// hostRequestIdleTimeout bounds the gap between two pieces of a request body on the
// broker's socket: a guest that sends nothing for this long is cut. The server's 10 s
// read timeout, set once per request, would cut a long upload that is still moving.
var hostRequestIdleTimeout = 10 * time.Second

// guestBody is a request body read with a limit on the gap between two pieces: the
// connection's read deadline is moved out by idle before each read. The deadline belongs
// to the connection and not to the body, so it is set only while a read of the body can
// still wait for the guest:
//
//   - never for a body that is empty or has ended. On HTTP/1.x net/http then reads the
//     connection itself, to notice a guest that leaves, and takes a deadline that passes as
//     one that left: it cancels this request and every later one on the connection. The
//     client that sends the call upstream reads a declared body once more after its end.
//   - on HTTP/2, never between two reads: there the deadline is a timer that ends the body
//     when it passes, also while the API, and not the guest, is what holds the upload back.
//     On HTTP/1.x it stays, as the bound on what net/http reads of an unfinished body
//     after the handler.
//   - never once the handler is done with the body (release). The transport reads it on a
//     goroutine of its own and may start a read after the handler has returned, when an
//     HTTP/2 response has no deadline to set and net/http panics.
//
// A connection that takes no deadline (a test's recorder) is read under the server's own
// timeout.
type guestBody struct {
	r     io.Reader
	rc    *http.ResponseController
	idle  time.Duration
	http2 bool

	mu   sync.Mutex // held while a deadline is set, never during a read
	done bool
}

// newGuestBody reads body, which is r's body or a wrapper around it.
func newGuestBody(w http.ResponseWriter, r *http.Request, body io.Reader, idle time.Duration) *guestBody {
	return &guestBody{r: body, rc: http.NewResponseController(w), idle: idle, http2: r.ProtoMajor == 2, done: r.ContentLength == 0}
}

func (b *guestBody) Read(p []byte) (int, error) {
	b.setDeadline(time.Now().Add(b.idle))
	n, err := b.r.Read(p)
	if b.http2 {
		b.setDeadline(time.Time{})
	}
	if err != nil {
		b.release()
	}
	return n, err
}

func (b *guestBody) setDeadline(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.done {
		_ = b.rc.SetReadDeadline(t)
	}
}

// release ends the body's hold on the connection's deadline: no read sets one after it.
// The handler calls it before it returns. Nil-safe and idempotent.
func (b *guestBody) release() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.done = true
	b.mu.Unlock()
}
