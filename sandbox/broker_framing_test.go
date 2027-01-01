package sandbox

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestBrokerSocketFramingCannotSmuggleARequest sends the broker's socket requests whose
// framing two HTTP parsers can read differently (a body length stated twice, both a
// length and chunked framing, a spelling of Transfer-Encoding some parsers skip), each
// followed by a second request for a route the grant does not allow. The broker parses a
// request and sends the API a new one of its own framing, so whatever it makes of the
// bytes, no request for the forbidden route and no body other than one it parsed may
// reach the API. (A relay that copies bytes and reads the framing one way while the API
// reads it another is how a smuggled request gets through a proxy; sandbox-runtime's
// issues 543 and 798 are framing faults of that kind in a relay that rewrites bodies.)
func TestBrokerSocketFramingCannotSmuggleARequest(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" body="+string(body))
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	b, err := startDockerBroker(&HostAPIGrant{BaseURL: upstream.URL, Allow: sampleAllow}, "tok-framing-123")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	const smuggled = "GET /v1/forbidden HTTP/1.1\r\nHost: h\r\n\r\n"
	cases := map[string]string{
		"length and chunked": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"5\r\nhello\r\n0\r\n\r\n" + smuggled,
		"chunked and length": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 40\r\n\r\n" +
			"0\r\n\r\n" + smuggled,
		"two lengths": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nContent-Length: 39\r\n\r\n" + smuggled,
		"a spaced Transfer-Encoding": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nContent-Length: 39\r\nTransfer-Encoding : chunked\r\n\r\n" +
			"0\r\n\r\n" + smuggled,
		"chunked, then identity": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nTransfer-Encoding: chunked, identity\r\n\r\n" +
			"0\r\n\r\n" + smuggled,
		"a chunk size with junk": "PUT /v1/lights/1/on HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"5;x\nhello\r\n0\r\n\r\n" + smuggled,
	}
	for name, raw := range cases {
		c, err := net.Dial("unix", b.sock)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, raw); err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}
		// Read every answer the broker gives on this connection until it closes.
		r := bufio.NewReader(c)
		var statuses []int
		for {
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				break
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statuses = append(statuses, resp.StatusCode)
		}
		_ = c.Close()
		t.Logf("%s: broker answered %v", name, statuses)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		t.Logf("the API received: %s", s)
		// Every path the guest's bytes name is under /v1/. Another is a late call of a parallel test to a port this server was
		// given after that test's own closed.
		if _, path, _ := strings.Cut(s, " "); !strings.HasPrefix(path, "/v1/") {
			continue
		}
		if strings.Contains(s, "/v1/forbidden") {
			t.Errorf("a smuggled request for a route the grant does not allow reached the API: %s", s)
		}
		if !strings.HasPrefix(s, "PUT /v1/lights/1/on body=") {
			t.Errorf("the API received a request the guest did not frame as the allowed one: %s", s)
		}
		if body := strings.TrimPrefix(s, "PUT /v1/lights/1/on body="); body != "" && body != "hello" {
			t.Errorf("the API received a body that is neither empty nor the chunked one: %q", body)
		}
	}
}
