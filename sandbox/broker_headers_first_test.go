package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// firstPieceAfter is a guest body whose first piece is not JSON and is handed over only
// once the API has been reached (or after a wait): the transport sends the request's
// headers before it reads the body, so the API can act before the broker sees a byte.
type firstPieceAfter struct {
	reached <-chan struct{}
	sent    bool
}

func (f *firstPieceAfter) Read(p []byte) (int, error) {
	if f.sent {
		return 0, io.EOF
	}
	select {
	case <-f.reached:
	// fixed-wait: a bound, not the event: the read waits for the API's handler to start, and goes on after 2 s only so a transport that read the body before sending headers fails the test (the API acted 0 times) instead of hanging it
	case <-time.After(2 * time.Second):
	}
	f.sent = true
	return copy(p, "\x00"), nil
}

// TestBrokerRefusedJSONNeverReachesTheAPI (release-98): Go's transport sends a request's
// headers before it reads the body, and an API's handler runs on the headers: one that acts
// before reading the body (a quota or audit step, a job started from the path) would act on
// a request whose body is refused later. So the broker reads and checks a JSON body whole
// before it builds the request, on a route whose limit is raised too: here the guest's body
// waits for the API to be reached, the API never is, and the refused call spends no route
// charge and writes no row. Real transport, real HTTP/1.1 server, a route capped at one call.
func TestBrokerRefusedJSONNeverReachesTheAPI(t *testing.T) {
	t.Parallel()
	var acted atomic.Int32
	reached := make(chan struct{}, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acted.Add(1) // acts on the headers, then reads the body
		reached <- struct{}{}
		if _, err := io.ReadAll(r.Body); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	jobs := HostRoute{Method: "POST", Path: "/v1/jobs"}
	g := &HostAPIGrant{
		BaseURL:              srv.URL,
		Allow:                []HostRoute{jobs},
		RouteMaxRequestBytes: map[HostRoute]int64{jobs: 4 << 20}, // above the default limit
		RouteMaxCalls:        map[HostRoute]int{jobs: 1},
	}
	core, err := newBrokerSession(g, "tok-12345", nil) // the production transport
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	json := func() brokerCall {
		return brokerCall{Method: "POST", RawTarget: "/v1/jobs",
			Headers: map[string][]string{"Content-Type": {"application/json"}}}
	}
	refused := json()
	refused.Body, refused.ContentLength = &firstPieceAfter{reached: reached}, 1
	if resp := core.Call(context.Background(), refused); resp.Status != http.StatusBadRequest {
		t.Fatalf("the refused call: %d %q, want 400", resp.Status, resp.Body)
	}
	if n := acted.Load(); n != 0 {
		t.Fatalf("the API acted %d times on the refused call, want 0: its headers went before the body was checked", n)
	}
	for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		again := json()
		again.Body, again.ContentLength = strings.NewReader(`{}`), 2
		if resp := core.Call(context.Background(), again); resp.Status != want {
			t.Errorf("a clean call after the refusal got %d %q, want %d (the refusal spent nothing; the cap holds)", resp.Status, resp.Body, want)
		}
	}
	if n := acted.Load(); n != 1 {
		t.Errorf("the API acted %d times on a route capped at one call", n)
	}
	trace := core.traceSnapshot()
	if len(trace.Calls) != 1 || !trace.Calls[0].Delivered || trace.Denied != 2 {
		t.Errorf("trace: rows %+v, %d denied; want the delivered call's row alone and 2 denied (the refusal, the 429)", trace.Calls, trace.Denied)
	}
}
