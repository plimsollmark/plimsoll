package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1/plimsollv1connect"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// bigGuard is a provider whose guard answers "run-stalls" with 8 MiB, more than the kernel
// holds for a client that reads nothing, "run-slow" with slowAnswer bytes, and every other run
// with two, piece by piece as the broker does.
type bigGuard struct {
	countingSandbox
	stalled atomic.Int64 // calls of run-stalls that have started
}

const slowAnswer = 512 << 10

func (g *bigGuard) EgressGuardPath() string                 { return "/v1/e2b/guard" }
func (g *bigGuard) EgressGuardKnownToken(token string) bool { return strings.HasPrefix(token, "run-") }
func (g *bigGuard) EgressGuardCall(_ context.Context, token string, call sandbox.GuardRequest) sandbox.EgressGuardResponse {
	size := 2
	switch token {
	case "run-stalls":
		size = 8 << 20
		g.stalled.Add(1)
	case "run-slow":
		size = slowAnswer
	}
	w := call.Stream.Begin(http.StatusOK, "application/json", int64(size))
	for buf := make([]byte, 32<<10); size > 0; {
		n, err := w.Write(buf[:min(size, len(buf))])
		if err != nil {
			return sandbox.EgressGuardResponse{Streamed: true, Cut: true}
		}
		size -= n
	}
	return sandbox.EgressGuardResponse{Streamed: true}
}

// RunJavaScript answers with slowAnswer bytes of output, for a caller of the RPC listener.
func (g *bigGuard) RunJavaScript(context.Context, sandbox.Request) (sandbox.Result, error) {
	return sandbox.Result{Sandbox: g.Name(), Isolation: g.IsolationClass(), Stdout: strings.Repeat("x", slowAnswer)}, nil
}

// smallBuffers gives each accepted connection a small send buffer, so that a server's write
// waits for the client and not for the kernel to fill megabytes.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		_ = c.(*net.TCPConn).SetWriteBuffer(16 << 10)
	}
	return c, err
}

// serveScaled serves h with the daemon's own server settings, limit, the one on a stopped
// HTTP/2 connection, divided by 60 (a minute becomes a second), and returns its address.
func serveScaled(t *testing.T, h http.Handler, secure bool, limit time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var tlsConf *tls.Config
	if secure {
		ts := httptest.NewUnstartedServer(nil)
		ts.StartTLS() // for its certificate
		tlsConf = &tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}
		ts.Close()
	}
	srv := newHTTPServer(ln.Addr().String(), h, tlsConf, limit/60)
	go func() {
		if secure {
			_ = srv.ServeTLS(smallBuffers{ln}, "", "")
		} else {
			_ = srv.Serve(smallBuffers{ln})
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// dialH2 opens a connection for HTTP/2, over TLS or with prior knowledge; wrap, when set,
// goes around the TCP connection.
func dialH2(t *testing.T, addr string, secure bool, wrap func(net.Conn) net.Conn) (net.Conn, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
	if wrap != nil {
		c = wrap(c)
	}
	if secure {
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	}
	return c, nil
}

func forBothTransports(t *testing.T, run func(t *testing.T, secure bool)) {
	t.Helper()
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			t.Parallel()
			run(t, secure)
		})
	}
}

// TestGuestThatReadsNothingLosesItsGuardSlots (hunt-security-122): on the guard's listener,
// over HTTP/2, a guest that opens calls and then reads nothing of its connection loses the
// connection and gives its shared slots back within twice http2WriteByteTimeout (over TLS,
// once and the 5 s of its close), and another run is served. The two calls here hold every slot the guard has.
func TestGuestThatReadsNothingLosesItsGuardSlots(t *testing.T) {
	t.Parallel()
	forBothTransports(t, func(t *testing.T, secure bool) {
		guard := &bigGuard{}
		addr := serveScaled(t, guardHandler(guard, guard.EgressGuardPath(), 1), secure, http2WriteByteTimeout)
		c, err := dialH2(t, addr, secure, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, http2.ClientPreface)
		f := http2.NewFramer(c, nil)
		// Windows wide open, so that nothing but the unread connection holds the answers back.
		_ = f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
		_ = f.WriteWindowUpdate(0, 1<<30)
		for _, id := range []uint32{1, 3} {
			var block bytes.Buffer
			enc := hpack.NewEncoder(&block)
			for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", addr}, {":path", "/v1/e2b/guard/raw/v1/item"}, {strings.ToLower(sandbox.EgressGuardHeader), "run-stalls"}} {
				_ = enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
			}
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
				t.Fatal(err)
			}
		}
		started := time.Now()
		for guard.stalled.Load() < 2 {
			if time.Since(started) > 10*time.Second {
				t.Fatal("the two calls did not start")
			}
			time.Sleep(time.Millisecond)
		}
		started = time.Now()
		other := func() int {
			conn := &http.Client{Transport: &http2.Transport{AllowHTTP: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
				return dialH2(t, addr, secure, nil)
			}}}
			defer conn.CloseIdleConnections()
			req, _ := http.NewRequest("GET", "http://"+addr+"/v1/e2b/guard/raw/v1/item", nil)
			req.Header.Set(sandbox.EgressGuardHeader, "run-other")
			resp, err := conn.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			return resp.StatusCode
		}
		if got := other(); got != http.StatusServiceUnavailable {
			t.Fatalf("while both slots are held another run got %d, want 503: the test's own setup is off", got)
		}
		for got := 0; got != http.StatusOK; got = other() {
			if time.Since(started) > 20*time.Second {
				t.Fatalf("another run is still refused %v after a guest stopped reading; the limit here is 1 s", time.Since(started).Round(time.Second))
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Logf("another run was served %v after the guest stopped reading", time.Since(started).Round(10*time.Millisecond))
	})
}

// slowConn reads at most 4 KiB every 40 ms, about 100 KB/s, so slowAnswer takes 5 s or more.
type slowConn struct{ net.Conn }

func (c slowConn) Read(p []byte) (int, error) {
	time.Sleep(40 * time.Millisecond) // fixed-wait: the client's own slowness, the thing under test
	return c.Conn.Read(p[:min(len(p), 4<<10)])
}

// TestSlowHTTP2ReaderIsNotCut: the limit that ends a connection to the guard that nobody reads
// leaves one that is read slowly alone: the answer takes several times the limit to arrive and
// arrives whole.
func TestSlowHTTP2ReaderIsNotCut(t *testing.T) {
	t.Parallel()
	forBothTransports(t, func(t *testing.T, secure bool) {
		sb := &bigGuard{}
		addr := serveScaled(t, guardHandler(sb, sb.EgressGuardPath(), 1), secure, http2WriteByteTimeout)
		client := h2Client(t, addr, secure, func(c net.Conn) net.Conn { return slowConn{c} })
		req, _ := http.NewRequest("GET", "http://"+addr+"/v1/e2b/guard/raw/v1/item", nil)
		req.Header.Set(sandbox.EgressGuardHeader, "run-slow")
		started := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.Copy(io.Discard, resp.Body)
		took := time.Since(started).Round(10 * time.Millisecond)
		if err != nil || got != slowAnswer {
			t.Fatalf("got %d of %d bytes after %v: %v", got, slowAnswer, took, err)
		}
		if took < 3*time.Second {
			t.Fatalf("the answer took %v, under three times the limit of 1 s, so this proves nothing", took)
		}
		t.Logf("%d bytes arrived whole in %v; the limit is 1 s", got, took)
	})
}

// h2Client is an HTTP/2 client of addr with small buffers, whose connection wrap goes around.
func h2Client(t *testing.T, addr string, secure bool, wrap func(net.Conn) net.Conn) *http.Client {
	tr := &http2.Transport{AllowHTTP: true, DisableCompression: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return dialH2(t, addr, secure, wrap)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// pausedConn stops reading once, for pause, after its first 64 KiB.
type pausedConn struct {
	net.Conn
	pause time.Duration
	got   int
}

func (c *pausedConn) Read(p []byte) (int, error) {
	if c.got > 64<<10 {
		time.Sleep(c.pause) // fixed-wait: the client's own pause, the thing under test
		c.pause = 0
	}
	n, err := c.Conn.Read(p)
	c.got += n
	return n, err
}

// TestCallerThatPausesKeepsItsAnswer (hunt-quality-642): a caller that stands still for 75 s,
// scaled as the limits are, while the answer of its finished run arrives over HTTP/2 gets the
// whole answer under the RPC listener's limit. Over TLS the guard's limit loses it, which shows
// that the pause here is long enough to matter.
func TestCallerThatPausesKeepsItsAnswer(t *testing.T) {
	t.Parallel()
	const pause = 75 * time.Second / 60
	forBothTransports(t, func(t *testing.T, secure bool) {
		run := func(limit time.Duration) (int, error) {
			sb := &bigGuard{}
			addr := serveScaled(t, rpcMux(rpc.NewSandboxService(sb), nil, 1, sb), secure, limit)
			client := h2Client(t, addr, secure, func(c net.Conn) net.Conn {
				// Large enough that the answer moves at once after the pause, small enough to stall in it.
				_ = c.(*net.TCPConn).SetReadBuffer(64 << 10)
				return &pausedConn{Conn: c, pause: pause}
			})
			resp, err := plimsollv1connect.NewSandboxServiceClient(client, "http://"+addr, connect.WithAcceptCompression("gzip", nil, nil)).Run(context.Background(), snippetRequest("1"))
			if err != nil {
				return 0, err
			}
			return len(resp.Msg.GetJavascript().GetStdout()), nil
		}
		if got, err := run(rpcWriteBound(5 * time.Minute)); err != nil || got != slowAnswer {
			t.Errorf("the RPC listener's limit: %d of %d bytes, %v", got, slowAnswer, err)
		}
		if got, err := run(http2WriteByteTimeout); secure && err == nil {
			t.Errorf("the guard's limit: all %d bytes arrived, so the pause proves nothing", got)
		}
	})
}
