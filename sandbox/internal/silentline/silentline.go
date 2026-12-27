// Package silentline is an in-memory network line for tests whose open connections can go
// silent, as a connection does when the machine behind it moves or a box between forgets
// it: nothing is closed, nothing more arrives, and a new connection works. It has no real
// socket, so it works under testing/synctest's clock.
package silentline

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Line carries connections to one HTTP/2 server.
type Line struct {
	accept chan net.Conn
	done   chan struct{}
	close  sync.Once
	epoch  atomic.Int64
	conns  atomic.Int64
}

// Serve starts an HTTP/2 server for handler that is reached only over the returned line,
// and that ends with the test.
func Serve(t testing.TB, handler http.Handler) (*httptest.Server, *Line) {
	t.Helper()
	l := &Line{accept: make(chan net.Conn), done: make(chan struct{})}
	srv := httptest.NewUnstartedServer(handler)
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, l
}

// Accept, Close and Addr are the server's listener. Nothing listens at the address, which is
// one the server's certificate names.
func (l *Line) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Line) Close() error { l.close.Do(func() { close(l.done) }); return nil }

func (l *Line) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

// Dial opens a connection over the line, whatever the address: a transport's DialContext.
func (l *Line) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, near := net.Pipe()
	far, server := net.Pipe()
	select {
	case l.accept <- server:
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	l.conns.Add(1)
	born := l.epoch.Load()
	go l.pipe(far, near, born)
	go l.pipe(near, far, born)
	return client, nil
}

// pipe copies src to dst until the line goes silent, then reads on and passes nothing.
func (l *Line) pipe(dst, src net.Conn, born int64) {
	defer func() { _ = dst.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && l.epoch.Load() == born {
			_, _ = dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// Replaced fails the test unless ask, which makes one call over the line's one connection,
// keeps that connection through a quiet minute and, once it goes silent, is answered over a
// new one within a minute. Call it in a synctest bubble.
func (l *Line) Replaced(t testing.TB, ask func() error) {
	t.Helper()
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute) // a well server answers the pings
	if err := ask(); err != nil || l.conns.Load() != 1 {
		t.Fatalf("after a quiet minute: %v over %d connections; want the first one kept", err, l.conns.Load())
	}
	l.epoch.Add(1)
	start, lost := time.Now(), 0
	for ask() != nil {
		if lost++; time.Since(start) > 2*time.Minute {
			t.Fatalf("%d calls lost in %v over %d connections; want a new one that works within a minute", lost, time.Since(start), l.conns.Load())
		}
	}
	took := time.Since(start)
	t.Logf("%d calls lost, a good answer after %v", lost, took)
	if lost == 0 || took > time.Minute {
		t.Errorf("%d calls lost, a good answer after %v; want one lost at least, and an answer within a minute", lost, took)
	}
}
