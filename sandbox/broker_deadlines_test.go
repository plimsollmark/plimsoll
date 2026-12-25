package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The broker's limits on its guest's connection, scaled down for these tests with their
// order kept: 10 s without a piece of the body, the server's 10 s to read and 30 s to
// write become shortIdle, shortIdle and shortWrite. The limits on the API's answer
// (hostCallTimeout, hostStreamIdleTimeout: 60 s) stay as they are unless a test sets them,
// so only a limit on the guest's connection can cut a call here. None of these tests runs
// in parallel with another: the limits are package variables.
const (
	shortIdle  = 250 * time.Millisecond
	shortWrite = 750 * time.Millisecond
)

func setForTest[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

func shortGuestLimits(t *testing.T) {
	t.Helper()
	setForTest(t, &hostRequestIdleTimeout, shortIdle)
	setForTest(t, &egressGuardBodyDeadline, shortIdle)
	setForTest(t, &brokerReadTimeout, shortIdle)
	setForTest(t, &brokerWriteTimeout, shortWrite)
}

// guestSide is one way a guest's request reaches the broker core over a real connection.
type guestSide struct {
	client *http.Client
	base   string // the origin and prefix a route's path is added to
	header http.Header
	dial   func(t *testing.T) net.Conn // a raw HTTP/1.1 connection; nil on HTTP/2
	prefix string                      // the path prefix of a raw request
	core   *brokerSession
}

func (g *guestSide) do(method, path, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, g.base+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range g.header {
		req.Header[k] = v
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return g.client.Do(req)
}

// guestSides are the broker's connections to a guest: the docker socket's server (which
// OpenShell serves too) and the egress guard's raw route (E2B and Docker Cloud) over
// HTTP/1.1 and HTTP/2, which the daemon's listener both speaks.
var guestSides = []struct {
	name string
	open func(t *testing.T, grant *HostAPIGrant) *guestSide
}{
	{"socket", openSocketSide},
	{"guard raw HTTP/1.1", func(t *testing.T, grant *HostAPIGrant) *guestSide { return openGuardSide(t, grant, false) }},
	{"guard raw HTTP/2", func(t *testing.T, grant *HostAPIGrant) *guestSide { return openGuardSide(t, grant, true) }},
}

// settledTrace is the trace once every call has written its row. A guest has its whole
// answer a moment before the broker marks the row delivered.
func settledTrace(core *brokerSession) *CallTrace {
	core.inflight.Wait()
	return core.traceSnapshot()
}

func openSocketSide(t *testing.T, grant *HostAPIGrant) *guestSide {
	t.Helper()
	b, err := startDockerBroker(grant, "tok-12345")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	client := socketClient(b.sock)
	t.Cleanup(client.CloseIdleConnections)
	return &guestSide{client: client, base: "http://broker", core: b.core, dial: func(t *testing.T) net.Conn {
		conn, err := net.Dial("unix", b.sock)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}}
}

func openGuardSide(t *testing.T, grant *HostAPIGrant, http2 bool) *guestSide {
	t.Helper()
	return openGuardBehind(t, grant, http2, func(h http.Handler) http.Handler { return h })
}

// fixedSendBuffer gives a server's TCP connection a small send buffer of a fixed size, so
// that a guest that reads nothing holds the server back on every machine. Left to itself,
// Linux sizes the buffer from what it remembers of earlier connections to the address,
// and on a machine that remembers reordering for 127.0.0.1 it takes a 3 MiB answer whole
// (hunt-two-small-2026-12-24, finding 1).
func fixedSendBuffer(ctx context.Context, conn net.Conn) context.Context {
	if c, ok := conn.(*tls.Conn); ok {
		conn = c.NetConn()
	}
	if c, ok := conn.(*net.TCPConn); ok {
		_ = c.SetWriteBuffer(64 << 10)
	}
	return ctx
}

// openGuardBehind is openGuardSide with a middleware of the embedder's around the handler.
func openGuardBehind(t *testing.T, grant *HostAPIGrant, http2 bool, middleware func(http.Handler) http.Handler) *guestSide {
	t.Helper()
	reg := &guardRegistry{}
	grant.Minter = StaticToken("minted-token")
	token, core, cleanup, err := reg.open(context.Background(), grant, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	// The daemon's listener: 30 s to read a request, minutes to write its answer.
	srv := httptest.NewUnstartedServer(middleware(EgressGuardHTTPHandler(&registryGuard{reg: reg}, "/v1/e2b/guard", 0, 0)))
	srv.Config.ReadTimeout = shortWrite
	srv.Config.WriteTimeout = time.Minute
	srv.Config.ConnContext = fixedSendBuffer
	g := &guestSide{core: core, header: http.Header{EgressGuardHeader: {token}}, prefix: "/v1/e2b/guard/raw"}
	if http2 {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
		g.dial = func(t *testing.T) net.Conn {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			return conn
		}
	}
	t.Cleanup(srv.Close)
	g.client, g.base = srv.Client(), srv.URL+g.prefix
	// A small HTTP/2 window, so that a client that reads nothing holds the server back.
	g.client.Transport.(*http.Transport).HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10}
	return g
}

// lateAPI answers each call only after wait: a JSON object that names the body bytes it
// read, on /v1/stream one event every tenth of wait, for wait in all, or on /v1/empty an
// event stream that ends with no event in it.
func lateAPI(t *testing.T, wait time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return
		}
		pause := func(d time.Duration) bool {
			select {
			case <-time.After(d):
				return true
			case <-r.Context().Done():
				return false
			}
		}
		switch r.URL.Path {
		case "/v1/now":
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range 10 {
				_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
				_ = http.NewResponseController(w).Flush()
				if !pause(wait / 10) {
					return
				}
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		default:
			if !pause(wait) {
				return
			}
		}
		if r.URL.Path == "/v1/empty" {
			w.Header().Set("Content-Type", "text/event-stream")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"read":%d}`, n)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func lateGrant(baseURL string) *HostAPIGrant {
	g := uploadGrant(baseURL, 8<<20, 64<<20)
	g.Allow = append(g.Allow, HostRoute{Method: "GET", Path: "/v1/item"}, HostRoute{Method: "GET", Path: "/v1/stream"}, HostRoute{Method: "GET", Path: "/v1/now"}, HostRoute{Method: "GET", Path: "/v1/empty"})
	return g
}

// TestBrokerDeliversALateAnswerWhole: an API that takes longer than any limit on the
// guest's own connection (hunt-quality-450) still has its answer delivered whole, to a GET,
// a GET event stream, one with no event in it, an upload with a declared length and a JSON
// POST; the call's row says so, with the time the whole answer took; and the connection serves the next call, whose request's context net/http derives
// from the same connection.
func TestBrokerDeliversALateAnswerWhole(t *testing.T) {
	shortGuestLimits(t)
	upload := string(uploadBodyOf(2 << 20))
	calls := []struct{ name, method, path, contentType, body, want string }{
		{"GET", "GET", "/v1/item", "", "", `{"read":0}`},
		{"GET event stream", "GET", "/v1/stream", "", "", "data: [DONE]\n\n"},
		{"GET empty event stream", "GET", "/v1/empty", "", "", ""},
		{"declared upload", "POST", "/v1/files", "multipart/form-data; boundary=x", upload, fmt.Sprintf(`{"read":%d}`, len(upload))},
		{"JSON POST", "POST", "/v1/json", "application/json", `{"a":1}`, `{"read":7}`},
	}
	for _, side := range guestSides {
		for _, wait := range []time.Duration{2 * shortIdle, 2 * shortWrite} {
			for _, c := range calls {
				t.Run(fmt.Sprintf("%s/%s/%v", side.name, c.name, wait), func(t *testing.T) {
					g := side.open(t, lateGrant(lateAPI(t, wait).URL))
					var body io.Reader
					if c.body != "" {
						body = strings.NewReader(c.body)
					}
					started := time.Now()
					resp, err := g.do(c.method, c.path, c.contentType, body)
					if err != nil {
						t.Fatalf("no answer after %v: %v (trace %+v)", time.Since(started), err, g.core.traceSnapshot())
					}
					got, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil || resp.StatusCode != http.StatusOK || !strings.HasSuffix(string(got), c.want) {
						t.Fatalf("after %v: %d %q, %v; want 200 ending in %q (trace %+v)", time.Since(started), resp.StatusCode, got, err, c.want, g.core.traceSnapshot())
					}
					if took := time.Since(started); took < wait {
						t.Fatalf("answered after %v, before the API did (%v): the call was not late", took, wait)
					}
					g.core.inflight.Wait()
					trace := g.core.traceSnapshot()
					if trace.Len() != 1 || !trace.Calls[0].Delivered || trace.Calls[0].Status != 200 || trace.Calls[0].RespBytes != len(got) {
						t.Fatalf("trace = %+v, want one call delivered with %d bytes", trace, len(got))
					}
					if took := trace.Calls[0].Latency; took < wait {
						t.Fatalf("the row says the call took %v; its answer ended %v after the API had it", took, wait)
					}
					resp, err = g.do("GET", "/v1/now", "", nil)
					if err != nil {
						t.Fatalf("the next call on the connection: %v", err)
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("the next call on the connection got %d, want 200", resp.StatusCode)
					}
				})
			}
		}
	}
}

// TestBrokerSaysAnAPINeverAnswered: when the API has not answered within the call's own
// limit, which is longer than the server's write limit, the guest gets the broker's 502 and
// its no-retry mark, not a closed connection.
func TestBrokerSaysAnAPINeverAnswered(t *testing.T) {
	shortGuestLimits(t)
	setForTest(t, &hostCallTimeout, 2*shortWrite)
	for _, side := range guestSides {
		for _, method := range []string{"GET", "POST"} {
			t.Run(side.name+"/"+method, func(t *testing.T) {
				g := side.open(t, lateGrant(lateAPI(t, time.Minute).URL))
				path, body := "/v1/item", io.Reader(nil)
				if method == "POST" {
					path, body = "/v1/json", strings.NewReader(`{}`)
				}
				started := time.Now()
				resp, err := g.do(method, path, "", body)
				if err != nil {
					t.Fatalf("no answer after %v: %v", time.Since(started), err)
				}
				msg, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusBadGateway || resp.Header.Get(brokerNoRetryHeader) != "false" || !strings.Contains(string(msg), "host api unavailable") {
					t.Fatalf("%d %q %q, %v; want the broker's 502 with the no-retry mark", resp.StatusCode, msg, resp.Header.Get(brokerNoRetryHeader), err)
				}
				if took := time.Since(started); took < hostCallTimeout {
					t.Fatalf("refused after %v, before the call's own limit of %v", took, hostCallTimeout)
				}
			})
		}
	}
}

// TestBrokerCutsAStalledUpload: a guest that declares an upload, sends half of it and then
// nothing is cut within the limit between two pieces, not held until the call's own limit:
// the API's request breaks off, the call ends, and the row says it was not delivered.
func TestBrokerCutsAStalledUpload(t *testing.T) {
	shortGuestLimits(t)
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			upstream, seen := newUploadUpstream(t)
			g := side.open(t, lateGrant(upstream.URL))
			whole := uploadBodyOf(2 << 20)
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write(whole[:1<<20]) }() // and then nothing
			req, _ := http.NewRequest("POST", g.base+"/v1/files", pr)
			for k, v := range g.header {
				req.Header[k] = v
			}
			req.ContentLength = int64(len(whole))
			req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
			go func() {
				if resp, err := g.client.Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			select {
			case <-seen.firstByte:
			case <-time.After(10 * time.Second):
				t.Fatal("the upload never reached the API")
			}
			started := time.Now()
			if !within(10*time.Second, g.core.inflight.Wait) {
				t.Fatalf("the call still runs %v after the guest stopped sending; the limit is %v", time.Since(started), shortIdle)
			}
			trace := g.core.traceSnapshot()
			if trace.Len() != 1 || trace.Calls[0].Delivered || trace.Calls[0].ReqBytes >= len(whole) {
				t.Fatalf("trace = %+v, want one call not delivered with part of the body", trace)
			}
		})
	}
}

// within reports whether f returns in time.
func within(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// bigAPI answers every call at once with a body of size bytes.
func bigAPI(t *testing.T, contentType string, size int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestBrokerCutsAGuestThatStopsReading: a guest that asks and never reads the answer holds
// the call no longer than the limit between two pieces, for a buffered answer and for a
// stream, and the row says that the answer was not delivered.
func TestBrokerCutsAGuestThatStopsReading(t *testing.T) {
	shortGuestLimits(t)
	setForTest(t, &hostStreamIdleTimeout, shortIdle)
	const size = 3 << 20 // under the answer cap, over what a socket's buffers hold
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		for _, side := range guestSides {
			t.Run(side.name+"/"+contentType, func(t *testing.T) {
				g := side.open(t, lateGrant(bigAPI(t, contentType, size).URL))
				if g.dial != nil {
					conn := g.dial(t)
					defer conn.Close()
					if tcp, ok := conn.(*net.TCPConn); ok {
						_ = tcp.SetReadBuffer(4 << 10)
					}
					head := "GET " + g.prefix + "/v1/item HTTP/1.1\r\nHost: broker\r\n"
					for k, v := range g.header {
						head += k + ": " + v[0] + "\r\n"
					}
					if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
						t.Fatal(err)
					}
				} else {
					resp, err := g.do("GET", "/v1/item", "", nil)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close() // read nothing: HTTP/2's own window fills
				}
				for end := time.Now().Add(10 * time.Second); g.core.callsMade.Load() == 0; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("the call never reached the broker")
					}
				}
				if !within(10*time.Second, g.core.inflight.Wait) {
					t.Fatalf("the call still runs 10 s after a guest that reads nothing; the limit is %v", shortIdle)
				}
				trace := g.core.traceSnapshot()
				if trace.Len() != 1 || trace.Calls[0].Status != 200 || trace.Calls[0].Delivered || trace.Calls[0].RespBytes >= size {
					t.Fatalf("trace = %+v, want one call not delivered whole", trace)
				}
			})
		}
	}
}

// TestBrokerDeliversToASteadySlowReader: a guest that takes longer over a whole answer than
// the limit between two pieces, and never stops for that long, gets all of it.
func TestBrokerDeliversToASteadySlowReader(t *testing.T) {
	setForTest(t, &hostStreamIdleTimeout, shortWrite)
	const size = 3 << 20 // over what a socket's buffers hold
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			g := side.open(t, lateGrant(bigAPI(t, "application/json", size).URL))
			resp, err := g.do("GET", "/v1/item", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			started, got := time.Now(), int64(0)
			for err == nil {
				// fixed-wait: the guest's own pace is the thing under test
				time.Sleep(shortWrite / 8)
				var n int64
				n, err = io.CopyN(io.Discard, resp.Body, size/16)
				got += n
			}
			if err != io.EOF || got != size {
				t.Fatalf("read %d of %d bytes in %v, then %v", got, size, time.Since(started), err)
			}
			if took := time.Since(started); took < shortWrite {
				t.Fatalf("read it all in %v, within one limit of %v: the guest was not slow", took, shortWrite)
			}
		})
	}
}

// TestBrokerSlowReaderKeepsItsConnection: a guest that takes longer to read an answer than
// the broker waits for the rest of a refused body (drainSmallBody) keeps its connection:
// the answer arrives whole and the next call on it is served.
func TestBrokerSlowReaderKeepsItsConnection(t *testing.T) {
	setForTest(t, &brokerDrainTimeout, shortIdle)
	const size = 3 << 20
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			g := side.open(t, lateGrant(bigAPI(t, "application/json", size).URL))
			for call := range 2 {
				resp, err := g.do("POST", "/v1/json", "application/json", strings.NewReader(`{}`))
				if err != nil {
					t.Fatalf("call %d: %v", call, err)
				}
				// fixed-wait: the guest's own pause is the thing under test
				time.Sleep(3 * shortIdle)
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || n != size {
					t.Fatalf("call %d: %d with %d bytes, %v; want 200 with %d", call, resp.StatusCode, n, err, size)
				}
			}
		})
	}
}

// oneConn is a listener whose only connection is the one it holds.
type oneConn chan net.Conn

func (l oneConn) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l oneConn) Close() error   { close(l); return nil }
func (l oneConn) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "unix"} }

// TestBrokerRunEndTracesAnAnswerStillBeingWritten: a run that ends while its guest is not
// reading an answer still has that call in its trace, as not delivered. The guest's
// connection is a net.Pipe, which has no buffer: once the guest has read one byte and no
// more, the write of the rest of it is stuck.
func TestBrokerRunEndTracesAnAnswerStillBeingWritten(t *testing.T) {
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		t.Run(contentType, func(t *testing.T) {
			t.Parallel()
			core, err := newBrokerSession(lateGrant(bigAPI(t, contentType, 3<<20).URL), "tok-12345", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer core.Close()
			conn, server := net.Pipe()
			defer conn.Close()
			l := make(oneConn, 1)
			l <- server
			srv := newBrokerServer(core)
			go func() { _ = srv.Serve(l) }()
			defer srv.Close()
			if _, err := io.WriteString(conn, "GET /v1/item HTTP/1.1\r\nHost: broker\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil { // the answer has begun
				t.Fatal(err)
			}
			started := time.Now()
			if !within(brokerEndWait+5*time.Second, core.End) {
				t.Fatal("End waits for a guest that does not read")
			}
			if took := time.Since(started); took < brokerEndWait {
				t.Fatalf("End returned after %v, before its wait of %v was over: the write was not stuck", took, brokerEndWait)
			}
			if trace := core.traceSnapshot(); trace.Len() != 1 || trace.Calls[0].Status != 200 || trace.Calls[0].Delivered {
				t.Fatalf("trace = %+v, want the call, not delivered", trace)
			}
		})
	}
}

// TestBrokerRunEndStopsAnAnswerAtItsNextPiece: a guest that still reads when its run ends
// gets no more than what was already on its connection.
func TestBrokerRunEndStopsAnAnswerAtItsNextPiece(t *testing.T) {
	const size = 3 << 20 // over what a socket's buffers hold
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		t.Run(contentType, func(t *testing.T) {
			g := openSocketSide(t, lateGrant(bigAPI(t, contentType, size).URL))
			resp, err := g.do("GET", "/v1/item", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			ended := make(chan struct{})
			go func() { g.core.End(); close(ended) }()
			<-g.core.life.Done()
			if n, _ := io.Copy(io.Discard, resp.Body); n >= size {
				t.Fatalf("the guest got all %d bytes after its run had ended", n)
			}
			<-ended
			if trace := g.core.traceSnapshot(); trace.Len() != 1 || trace.Calls[0].Delivered {
				t.Fatalf("trace = %+v, want one call not delivered", trace)
			}
		})
	}
}

// TestBrokerUploadWaitsForASlowAPI: an API that takes an upload's first bytes and then
// reads nothing for longer than the limit between two of the guest's pieces still gets the
// whole body: the limit is on a guest that stops sending, and this guest is held back.
func TestBrokerUploadWaitsForASlowAPI(t *testing.T) {
	shortGuestLimits(t)
	const size = 8 << 20 // past the buffers between the guest and the API
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			var read atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var one [1]byte
				_, _ = io.ReadFull(r.Body, one[:])
				// fixed-wait: the API's own pause is the thing under test
				time.Sleep(3 * shortIdle)
				n, err := io.Copy(io.Discard, r.Body)
				read.Store(n + 1)
				if err == nil {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{}`)
				}
			}))
			defer srv.Close()
			g := side.open(t, lateGrant(srv.URL))
			resp, err := g.do("POST", "/v1/files", "multipart/form-data; boundary=x", bytes.NewReader(uploadBodyOf(size)))
			if err != nil {
				t.Fatalf("no answer: %v (the API read %d bytes)", err, read.Load())
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || read.Load() != size {
				t.Fatalf("%d, and the API read %d bytes of %d", resp.StatusCode, read.Load(), size)
			}
		})
	}
}

// steadyBody gives size bytes in pieces, with pause before each: a guest on a slow line
// that never stops.
type steadyBody struct {
	r     io.Reader
	piece int
	pause time.Duration
}

func (b steadyBody) Read(p []byte) (int, error) {
	// fixed-wait: the guest's own pace is the thing under test
	time.Sleep(b.pause)
	return b.r.Read(p[:min(len(p), b.piece)])
}

// TestBrokerUploadMayOutlastTheCallLimit: an upload that keeps moving for longer than an
// answer may take arrives whole, and the API then has the whole limit for its answer.
func TestBrokerUploadMayOutlastTheCallLimit(t *testing.T) {
	setForTest(t, &hostCallTimeout, shortWrite)
	const size = 1 << 20
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			g := side.open(t, lateGrant(lateAPI(t, shortWrite/2).URL))
			body := steadyBody{bytes.NewReader(uploadBodyOf(size)), size / 16, shortWrite / 8} // two limits in all
			started := time.Now()
			resp, err := g.do("POST", "/v1/files", "multipart/form-data; boundary=x", io.NopCloser(body))
			if err != nil {
				t.Fatalf("no answer after %v: %v", time.Since(started), err)
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if want := fmt.Sprintf(`{"read":%d}`, size); resp.StatusCode != http.StatusOK || string(got) != want {
				t.Fatalf("after %v: %d %s, want 200 %s", time.Since(started), resp.StatusCode, got, want)
			}
		})
	}
}

// TestBrokerCutsAnUploadTheAPIStopsTaking: an API that takes an upload's first byte and
// nothing more holds the call for one limit, not for the run.
func TestBrokerCutsAnUploadTheAPIStopsTaking(t *testing.T) {
	setForTest(t, &hostCallTimeout, shortWrite)
	over := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var one [1]byte
		_, _ = io.ReadFull(r.Body, one[:])
		<-over
	}))
	defer srv.Close()
	defer close(over)
	for _, side := range guestSides {
		t.Run(side.name, func(t *testing.T) {
			g := side.open(t, lateGrant(srv.URL))
			started := time.Now()
			// The answer may be a 502 or a connection closed on the upload still being sent.
			if resp, err := g.do("POST", "/v1/files", "multipart/form-data; boundary=x", bytes.NewReader(uploadBodyOf(8<<20))); err == nil {
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadGateway {
					t.Errorf("status = %d, want 502", resp.StatusCode)
				}
			}
			if !within(10*time.Second, g.core.inflight.Wait) || time.Since(started) < shortWrite {
				t.Fatalf("the call ended after %v, want about one limit of %v", time.Since(started), shortWrite)
			}
			if trace := g.core.traceSnapshot(); trace.Len() != 1 || trace.Calls[0].Status != 0 || trace.Calls[0].Delivered {
				t.Fatalf("trace = %+v, want one call the API never answered", trace)
			}
		})
	}
}

// keptBodyGuard is a guard that goes on reading the request body on a goroutine of its own
// after it has answered, as net/http's transport may (it reads once past a declared body).
type keptBodyGuard struct {
	stream   bool // answer with a stream, which the handler has not released the body for
	returned chan struct{}
	read     chan any // what the late read panicked with, or nil
}

func (g *keptBodyGuard) EgressGuardPath() string           { return "/v1/e2b/guard" }
func (g *keptBodyGuard) EgressGuardKnownToken(string) bool { return true }
func (g *keptBodyGuard) EgressGuardCall(_ context.Context, _ string, call GuardRequest) EgressGuardResponse {
	go func() {
		defer func() { g.read <- recover() }()
		<-g.returned
		var one [1]byte
		_, _ = call.Body.Read(one[:])
	}()
	if g.stream {
		_, _ = io.WriteString(call.Stream.Begin(http.StatusOK, "text/event-stream", -1), "data: x\n\n")
		return EgressGuardResponse{Streamed: true}
	}
	return EgressGuardResponse{Status: http.StatusOK, Body: []byte("{}")}
}

// TestGuestBodyReadAfterTheHandlerReturned: a read of the body that starts once the
// request's handler has returned touches no deadline. On HTTP/2 the response writer has
// none left to set, and net/http panics in the reader's goroutine, which would end the
// daemon. An answer given whole and a stream each end the body's hold in their own place.
func TestGuestBodyReadAfterTheHandlerReturned(t *testing.T) {
	for i := range 4 {
		http2, stream := i%2 == 1, i >= 2
		guard := &keptBodyGuard{stream: stream, returned: make(chan struct{}), read: make(chan any, 1)}
		h := EgressGuardHTTPHandler(guard, "/v1/e2b/guard", 0, 0)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		req, _ := http.NewRequest("POST", srv.URL+"/v1/e2b/guard/raw/v1/files", strings.NewReader("abc"))
		req.Header.Set(EgressGuardHeader, "any")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		// The next answer on the connection: the first handler has returned.
		// fixed-wait: 100 ms for the server to finish the first request; if it has not, the read is an ordinary one and the test passes for another reason
		time.Sleep(100 * time.Millisecond)
		close(guard.returned)
		select {
		case p := <-guard.read:
			if p != nil {
				t.Errorf("HTTP/2 %v, stream %v: the late read panicked: %v", http2, stream, p)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the late read never returned")
		}
		srv.Close()
	}
}

// TestBrokerAnswersWithNoBodyAreDelivered: the usual answers to a DELETE, a PUT or a cached
// GET have no body, reach the guest and are recorded as delivered.
func TestBrokerAnswersWithNoBodyAreDelivered(t *testing.T) {
	for _, side := range guestSides {
		for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
			t.Run(fmt.Sprintf("%s/%d", side.name, status), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
				defer srv.Close()
				g := side.open(t, lateGrant(srv.URL))
				resp, err := g.do("GET", "/v1/item", "", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				g.core.inflight.Wait()
				if trace := g.core.traceSnapshot(); resp.StatusCode != status || trace.Len() != 1 || trace.Calls[0].Status != status || !trace.Calls[0].Delivered {
					t.Fatalf("the guest got %d, trace %+v; want %d, delivered", resp.StatusCode, trace, status)
				}
			})
		}
	}
}

// TestBrokerServesAnswersLeftUnread: a program that opens more answers than a run has call
// slots, and reads them only then, gets all of them whole: an answer that waits to be read
// holds a connection and not a slot.
func TestBrokerServesAnswersLeftUnread(t *testing.T) {
	const size, calls = 1 << 20, maxHostConcurrent + 4 // each answer over what the socket's buffers hold
	g := openSocketSide(t, lateGrant(bigAPI(t, "application/json", size).URL))
	var held []*http.Response
	for i := range calls {
		resp, err := g.do("GET", "/v1/item", "", nil)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		defer resp.Body.Close()
		held = append(held, resp)
	}
	for i, resp := range held {
		if n, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != http.StatusOK || n != size {
			t.Errorf("call %d: %d with %d bytes, %v; want 200 with %d", i, resp.StatusCode, n, err, size)
		}
	}
}

// slotSink is a guest that notes how many call slots are held while its answer is written,
// and then does what then says.
type slotSink struct {
	core *brokerSession
	then func()
	held int
}

func (s *slotSink) Begin(int, string, int64) io.Writer { return s }
func (s *slotSink) Write(p []byte) (int, error) {
	s.held = len(s.core.requests)
	s.then()
	return len(p), nil
}

// TestBrokerGivesACallSlotBackOnce: whatever becomes of a call, it gives back its own slot
// and no other. Another call holds one throughout; a slot given back twice would take
// that one, and a slot kept would leave two.
func TestBrokerGivesACallSlotBackOnce(t *testing.T) {
	for _, c := range []struct {
		name, contentType, path string
		then                    func(core *brokerSession)
		held                    int // slots held while the answer is written, 0 when none is
	}{
		{"answer", "application/json", "/v1/item", func(*brokerSession) {}, 1},
		{"stream", "text/event-stream", "/v1/item", func(*brokerSession) {}, 2},
		{"refused", "", "/v1/none", nil, 0},
		{"answer, the writer panics", "application/json", "/v1/item", func(*brokerSession) { panic("writer") }, 1},
		{"stream, the writer panics", "text/event-stream", "/v1/item", func(*brokerSession) { panic("writer") }, 2},
		{"answer, the run ends in it", "application/json", "/v1/item", (*brokerSession).revoke, 1},
		{"stream, the run ends in it", "text/event-stream", "/v1/item", (*brokerSession).revoke, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			core, err := newBrokerSession(lateGrant(bigAPI(t, c.contentType, 3*streamPiece).URL), "tok-12345", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer core.Close()
			core.requests <- struct{}{} // the other call
			sink := &slotSink{core: core, then: func() { c.then(core) }}
			if !within(10*time.Second, func() {
				defer func() { _ = recover() }()
				core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: c.path, Stream: sink})
			}) {
				t.Fatal("the call never returned")
			}
			if held := len(core.requests); held != 1 || sink.held != c.held {
				t.Fatalf("%d slots held after the call, %d while its answer was written; want 1 and %d", held, sink.held, c.held)
			}
		})
	}
}

// TestBrokerWriteLimitEndsWithThePiece: the limit on a guest that takes a piece runs only
// while the piece is written, so an API that then says nothing for longer does not use it
// up. On HTTP/2 a deadline left in place resets the stream with no write in flight.
func TestBrokerWriteLimitEndsWithThePiece(t *testing.T) {
	setForTest(t, &hostStreamIdleTimeout, shortIdle)
	for _, http2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s := httpSink{w: w, r: r}.Begin(http.StatusOK, "text/event-stream", -1)
			_, _ = io.WriteString(s, "first ")
			// fixed-wait: the API's silence is the thing under test
			time.Sleep(3 * shortIdle)
			_, _ = io.WriteString(s, "last")
		}))
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		resp, err := srv.Client().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		srv.Close()
		if err != nil || string(got) != "first last" {
			t.Errorf("HTTP/2 %v: %q, %v; want both pieces", http2, got, err)
		}
	}
}

// TestBrokerStreamEndsWholeAfterASlowPiece (hunt-quality-643): a guest that takes most of the
// limit over a stream's last piece, and then an API that says nothing for most of it before it
// ends the stream, are each within their own limit, so the stream ends whole. On HTTP/1.x its
// ending used to be written under what the last piece had left.
func TestBrokerStreamEndsWholeAfterASlowPiece(t *testing.T) {
	const limit = time.Second
	setForTest(t, &hostStreamIdleTimeout, limit)
	taken := make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: all of it\n\n")
		_ = http.NewResponseController(w).Flush()
		<-taken
		// fixed-wait: the API's silence is the thing under test
		time.Sleep(6 * limit / 10)
	}))
	defer api.Close()
	core, err := newBrokerSession(lateGrant(api.URL), "tok-12345", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	guest, server := net.Pipe() // no buffer: a piece is written when the guest takes it
	defer guest.Close()
	l := make(oneConn, 1)
	l <- server
	srv := newBrokerServer(core)
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	_, _ = io.WriteString(guest, "GET /v1/item HTTP/1.1\r\nHost: broker\r\n\r\n")
	// fixed-wait: the guest's own slowness, the other thing under test
	time.Sleep(6 * limit / 10)
	resp, err := http.ReadResponse(bufio.NewReaderSize(guest, 16), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, len("data: all of it\n\n"))
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	close(taken)
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Errorf("after the whole stream the guest read %q, %v; want its end", rest, err)
	}
}

// slowSink is a guest that takes each piece after pause.
type slowSink struct {
	pause time.Duration
	got   bytes.Buffer
}

func (s *slowSink) Begin(int, string, int64) io.Writer { return s }
func (s *slowSink) Write(p []byte) (int, error) {
	// fixed-wait: the guest's own pace is the thing under test
	time.Sleep(s.pause)
	return s.got.Write(p)
}

// TestBrokerGuestsTimeIsNotTheAPIs: a stream whose guest takes longer over a piece than the
// API may be silent is not cut for it: the API's limit does not run while a piece is written.
func TestBrokerGuestsTimeIsNotTheAPIs(t *testing.T) {
	setForTest(t, &hostStreamIdleTimeout, shortWrite)
	core, err := newBrokerSession(lateGrant(lateAPI(t, shortIdle).URL), "tok-12345", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	sink := &slowSink{pause: 2 * shortWrite}
	core.Call(context.Background(), brokerCall{Method: "GET", RawTarget: "/v1/stream", Stream: sink})
	if trace := core.traceSnapshot(); !strings.HasSuffix(sink.got.String(), "data: [DONE]\n\n") || trace.Len() != 1 || !trace.Calls[0].Delivered {
		t.Fatalf("the guest got %q, trace %+v; want the whole stream", sink.got.String(), trace)
	}
}

// TestBrokerAnswersPastTheTraceCap: a call past the last row the trace holds is counted and
// answered like any other, buffered or streamed.
func TestBrokerAnswersPastTheTraceCap(t *testing.T) {
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		t.Run(contentType, func(t *testing.T) {
			grant := lateGrant(bigAPI(t, contentType, 200).URL)
			grant.MaxCalls = 2 * maxTraceRows
			g := openSocketSide(t, grant)
			for i := range maxTraceRows + 2 {
				resp, err := g.do("GET", "/v1/item", "", nil)
				if err != nil {
					t.Fatalf("call %d: %v", i+1, err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || n != 200 {
					t.Fatalf("call %d: %d with %d bytes, %v", i+1, resp.StatusCode, n, err)
				}
			}
			g.core.inflight.Wait()
			if trace := g.core.traceSnapshot(); trace.Len() != maxTraceRows || trace.Dropped != 2 {
				t.Fatalf("%d rows and %d dropped, want %d and 2", trace.Len(), trace.Dropped, maxTraceRows)
			}
		})
	}
}

// eventBody is an upload of two pieces, the second given only once the answer has begun.
type eventBody struct {
	begun <-chan struct{}
	reads int
}

func (b *eventBody) Read(p []byte) (int, error) {
	b.reads++
	switch b.reads {
	case 1:
		return copy(p, "first "), nil
	case 2:
		<-b.begun
		return copy(p, "second"), nil
	}
	return 0, io.EOF
}

// begunSink closes begun at the first piece of the answer.
type begunSink struct {
	bytes.Buffer
	once  sync.Once
	begun chan struct{}
}

func (s *begunSink) Begin(int, string, int64) io.Writer { return s }
func (s *begunSink) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.begun) })
	return s.Buffer.Write(p)
}

// TestBrokerUploadStillMovingDoesNotCutItsStream: an API that streams its answer while it
// still takes the upload is held to a stream's limit alone: a piece it takes after its
// answer began does not start the call's limit again.
func TestBrokerUploadStillMovingDoesNotCutItsStream(t *testing.T) {
	setForTest(t, &hostCallTimeout, shortWrite)
	read := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		_ = rc.Flush()
		got, _ := io.ReadAll(r.Body)
		read <- string(got)
		select {
		// fixed-wait: an answer longer than the call's limit is the thing under test
		case <-time.After(2 * shortWrite):
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	core, err := newBrokerSession(lateGrant(srv.URL), "tok-12345", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	sink := &begunSink{begun: make(chan struct{})}
	core.Call(context.Background(), brokerCall{
		Method: "POST", RawTarget: "/v1/files", Headers: http.Header{"Content-Type": {"multipart/form-data; boundary=x"}},
		Body: &eventBody{begun: sink.begun}, ContentLength: -1, Stream: sink,
	})
	if got := <-read; got != "first second" {
		t.Fatalf("the API read %q: the upload did not go on under the answer", got)
	}
	if trace := core.traceSnapshot(); !strings.HasSuffix(sink.String(), "data: [DONE]\n\n") || trace.Len() != 1 || !trace.Calls[0].Delivered {
		t.Fatalf("the guest got %q, trace %+v; want the whole stream", sink.String(), trace)
	}
}
