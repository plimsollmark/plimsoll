package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cutAPI answers each path with an event stream: a first event, then, once the test has read
// it and sent on the returned channel, what the path names.
// /v1/whole ends as it should; /v1/exact is a whole stream of exactly maxHostResponseBytes;
// /v1/flood goes past them; /v1/silent says no more until the caller is gone;
// /v1/broken drops the connection; /v1/echo repeats the call's own credential.
func cutAPI(t *testing.T) (*httptest.Server, chan<- struct{}) {
	t.Helper()
	goOn := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(s string) {
			_, _ = io.WriteString(w, s)
			_ = http.NewResponseController(w).Flush()
		}
		send(cutFirst)
		select {
		case <-goOn:
		case <-r.Context().Done():
			return
		}
		switch r.URL.Path {
		case "/v1/whole":
			send("data: [DONE]\n\n")
		case "/v1/exact":
			send("data: " + strings.Repeat("x", maxHostResponseBytes-len(cutFirst)-len("data: \n\n")) + "\n\n")
		case "/v1/flood":
			send("data: " + strings.Repeat("x", maxHostResponseBytes) + "\n\ndata: [DONE]\n\n")
		case "/v1/silent":
			<-r.Context().Done()
		case "/v1/broken":
			panic(http.ErrAbortHandler)
		case "/v1/echo":
			send("data: you sent " + r.Header.Get("Authorization") + "\n\ndata: [DONE]\n\n")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, goOn
}

const cutFirst = "data: Give 5 mg daily\n\n"

// TestBrokerCutStreamReadsAsABrokenConnection (hunt-quality-582): an event stream the
// broker cuts, for each reason it has, ends in an error for the client, never in the
// ordinary end of an answer, which a client library takes for a whole one; a stream that is
// whole, one of exactly the cap included, ends without an error. On the socket, on the
// guard's raw route over HTTP/1.1 and HTTP/2, and on the guard's envelope route, which the
// injected client uses. Each call gives its slot back.
func TestBrokerCutStreamReadsAsABrokenConnection(t *testing.T) {
	api, goOn := cutAPI(t)
	cases := []struct {
		name, path string
		whole      bool
	}{
		{"whole", "/v1/whole", true},
		{"whole, exactly the cap", "/v1/exact", true},
		{"past the cap", "/v1/flood", false},
		{"the API goes quiet", "/v1/silent", false},
		{"the API breaks off", "/v1/broken", false},
		{"the run ends", "/v1/silent", false},
		{"a copy of the credential", "/v1/echo", false},
	}
	for _, side := range guestSides {
		for _, envelope := range []bool{false, true} {
			if envelope && side.name == "socket" {
				continue // the envelope is the guard's
			}
			for _, c := range cases {
				t.Run(fmt.Sprintf("%s/envelope=%v/%s", side.name, envelope, c.name), func(t *testing.T) {
					if c.name == "the API goes quiet" { // only here: a busy machine can pause a whole stream this long
						setForTest(t, &hostStreamIdleTimeout, 400*time.Millisecond)
					}
					g := side.open(t, &HostAPIGrant{BaseURL: api.URL, Allow: []HostRoute{{Method: "GET", Path: "/v1/*"}}})
					method, path, contentType, body := "GET", c.path, "", io.Reader(nil)
					if envelope {
						g.base = strings.TrimSuffix(g.base, EgressGuardRawPath)
						method, path, contentType, body = "POST", "", "application/json", strings.NewReader(`{"method":"GET","path":"`+c.path+`"}`)
					}
					resp, err := g.do(method, path, contentType, body)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					first := make([]byte, len(cutFirst))
					if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != cutFirst {
						t.Fatalf("the first event: %q, %v", first, err)
					}
					goOn <- struct{}{}
					if c.name == "the run ends" {
						g.core.revoke()
					}
					rest, err := io.ReadAll(resp.Body)
					if (err == nil) != c.whole {
						t.Errorf("the client read %d bytes after the first event and got the error %v; want an error: %v", len(rest), err, !c.whole)
					}
					g.core.End()
					trace := g.core.traceSnapshot()
					if trace == nil || len(trace.Calls) != 1 || trace.Calls[0].Delivered != c.whole {
						t.Errorf("trace = %+v, want one call, Delivered %v", trace, c.whole)
					}
					if held := len(g.core.requests); held != 0 {
						t.Errorf("%d call slots still held", held)
					}
				})
			}
		}
	}
}

// statusLogger is the usual middleware that logs an answer's status: its ResponseWriter
// passes on neither Flush nor the writer under it.
type statusLogger struct {
	http.ResponseWriter
	status int
}

func (l *statusLogger) WriteHeader(status int) {
	l.status = status
	l.ResponseWriter.WriteHeader(status)
}

// TestGuardAnswersThroughAStatusLogger (hunt-quality-641): behind a middleware that hides
// Flush, over HTTP/1.1 and HTTP/2, an answer given whole and an event stream reach the guest
// whole and their rows say so, and a stream the API breaks off still ends in an error.
func TestGuardAnswersThroughAStatusLogger(t *testing.T) {
	middleware := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(&statusLogger{ResponseWriter: w}, r)
		})
	}
	const events = "data: 5 mg\n\ndata: [DONE]\n\n"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/item":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"dose":"5 mg"}`)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, events[:12])
			_ = http.NewResponseController(w).Flush()
			if r.URL.Path == "/v1/broken" {
				panic(http.ErrAbortHandler)
			}
			_, _ = io.WriteString(w, events[12:])
		}
	}))
	defer api.Close()
	for _, http2 := range []bool{false, true} {
		for path, want := range map[string]string{"/v1/item": `{"dose":"5 mg"}`, "/v1/stream": events, "/v1/broken": ""} {
			t.Run(fmt.Sprintf("http2=%v%s", http2, path), func(t *testing.T) {
				g := openGuardBehind(t, &HostAPIGrant{BaseURL: api.URL, Allow: []HostRoute{{Method: "GET", Path: "/v1/*"}}}, http2, middleware)
				resp, err := g.do("GET", path, "", nil)
				var got []byte
				if err == nil {
					got, err = io.ReadAll(resp.Body)
					resp.Body.Close()
				}
				whole := want != ""
				if (err == nil) != whole || (whole && string(got) != want) {
					t.Errorf("the guest got %q, %v; want %q, an error: %v", got, err, want, !whole)
				}
				g.core.End()
				if trace := g.core.traceSnapshot(); trace == nil || len(trace.Calls) != 1 || trace.Calls[0].Delivered != whole {
					t.Errorf("trace = %+v, want one call, Delivered %v", trace, whole)
				}
			})
		}
	}
}

// TestInjectedClientRejectsABrokenAnswer (hunt-quality-583): the injected client's call
// rejects when the connection closes in the middle of an answer. It used to settle never,
// so a program that awaited it ended there, with exit 0 inside an async function.
func TestInjectedClientRejectsABrokenAnswer(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir, err := os.MkdirTemp("", "cut")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
			}
			_ = c.Close()
		}
	}()
	grant := &HostAPIGrant{BaseURL: "http://localhost:1", Allow: []HostRoute{{Method: "GET", Path: "/x"}}}
	cmd := exec.Command(node, "-")
	cmd.Env = append(os.Environ(), HostAPISocketEnv+"="+sock)
	cmd.Stdin = strings.NewReader(withHostSDK(`async function main() {
  try { console.log("resolved", await host.get("/x")); } catch (e) { console.log("rejected: " + e.message); }
}
main();`, grant))
	out, err := cmd.CombinedOutput()
	if want := "rejected: host api answer broke off before its end\n"; err != nil || string(out) != want {
		t.Fatalf("the program printed %q (%v), want %q", out, err, want)
	}
}
