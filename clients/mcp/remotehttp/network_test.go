package remotehttp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHTTPProxyAndSupportedProtocolRevisions(t *testing.T) {
	f := newFixture(t)
	id := clientID(t, f.e)
	verifier := strings.Repeat("p", 43)
	b := authorizeBrowser(t, f.e, id, verifier)
	login(t, f, b)
	pair := exchangeCode(t, f.e, id, approveCode(t, f.e, b), verifier)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.e.cfg.Listen = listener.Addr().String()
	_ = listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.e.Run(ctx) }()
	backend, _ := url.Parse("http://" + f.e.cfg.Listen)
	proxy := httputil.NewSingleHostReverseProxy(backend)
	ts := httptest.NewTLSServer(proxy)
	defer ts.Close()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("proxy backend did not stop")
		}
	}()
	// Wait for the actual bounded listener, rather than assuming Run has started.
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", backend.Host, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("backend did not listen")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, revision := range []string{"2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"} {
		for _, origin := range []string{"", "https://claude.ai"} {
			method := "initialize"
			params := map[string]any{"protocolVersion": revision, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "local-proxy-check", "version": "0"}}
			if revision == "2026-07-28" {
				method = "server/discover"
				params = map[string]any{"_meta": map[string]any{mcp.MetaKeyProtocolVersion: revision, mcp.MetaKeyClientInfo: map[string]any{"name": "local-proxy-check", "version": "0"}, mcp.MetaKeyClientCapabilities: map[string]any{}}}
			}
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
			r, _ := http.NewRequest("POST", ts.URL+"/mcp", strings.NewReader(string(body)))
			r.Host = "mcp.example.test"
			r.Header.Set("Authorization", "Bearer "+pair.AccessToken)
			r.Header.Set("Accept", "application/json, text/event-stream")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("MCP-Protocol-Version", revision)
			r.Header.Set("Mcp-Method", method)
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			response, err := ts.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Result struct {
					Protocol  string   `json:"protocolVersion"`
					Supported []string `json:"supportedVersions"`
				} `json:"result"`
			}
			err = json.NewDecoder(response.Body).Decode(&result)
			_ = response.Body.Close()
			if err != nil || response.StatusCode != 200 || result.Result.Protocol != revision && !slices.Contains(result.Result.Supported, revision) {
				t.Fatalf("protocol %s over real proxy failed: status %d protocol %s: %v", revision, response.StatusCode, result.Result.Protocol, err)
			}
		}
	}
}
