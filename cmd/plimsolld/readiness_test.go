package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// countingPreflight is a provider with no cache of its own: every Preflight is counted,
// takes delay, and passes.
type countingPreflight struct {
	sandbox.Disabled
	delay time.Duration

	calls, inFlight, maxInFlight atomic.Int64
}

func (p *countingPreflight) Preflight(ctx context.Context) error {
	p.calls.Add(1)
	n := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		m := p.maxInFlight.Load()
		if n <= m || p.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	select {
	// fixed-wait: the fake provider's own check time, ended early by its context; it stands for nothing else
	case <-time.After(p.delay):
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// countingListener counts the connections it accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

// The reviewer's case (hunt-security-2): the daemon's own RPC mux behind its own server,
// no credential, a provider whose Preflight takes 300 ms and has no cache, and 250
// /readyz requests at once over one HTTP/2 connection. Before the daemon's cache, that
// was 250 Preflights at once; now it is one, and every request reads its answer.
func TestReadyzFloodRunsOnePreflight(t *testing.T) {
	sb := &countingPreflight{delay: 300 * time.Millisecond}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &countingListener{Listener: raw}
	srv := newHTTPServer(ln.Addr().String(), rpcMux(rpc.NewSandboxService(sb), nil, 1), nil, http2WriteByteTimeout)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	url := "http://" + ln.Addr().String() + "/readyz"
	// One request first, so the connection exists before the flood shares it.
	if resp, err := client.Get("http://" + ln.Addr().String() + "/healthz"); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
	}

	const n = 250
	var wg sync.WaitGroup
	var ready, other atomic.Int64
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(url)
			if err != nil {
				other.Add(1)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready.Add(1)
			} else {
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := sb.calls.Load(); got != 1 {
		t.Errorf("%d concurrent /readyz requests ran %d Preflights, want 1", n, got)
	}
	if got := sb.maxInFlight.Load(); got != 1 {
		t.Errorf("at most %d Preflights were in flight at once, want 1", got)
	}
	if ready.Load() != n || other.Load() != 0 {
		t.Errorf("ready answers %d, others %d; want all %d ready", ready.Load(), other.Load(), n)
	}
	if got := ln.accepted.Load(); got != 1 {
		t.Errorf("the requests used %d connections, want 1", got)
	}
}
