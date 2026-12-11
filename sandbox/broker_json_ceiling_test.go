package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A body sent as JSON is read whole and checked before anything of it is sent, on every
// route, at most maxJSONBodyBytes of it (docs/capability-grants.md, "Large uploads" and
// "Method and path override"). These tests hold the parts of that rule a route whose limit
// a profile raised adds: the ceiling, the run's total charged before the read, one large
// check at a time in a run, and a deadline on the whole read.

// countingAPI is an upstream that reads each request's body to its end and records its
// declared length and the bytes read.
type countingAPI struct {
	calls    atomic.Int64
	declared atomic.Int64
	read     atomic.Int64
}

func (a *countingAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	a.calls.Add(1)
	a.declared.Store(req.ContentLength)
	var n int64
	if req.Body != nil {
		var err error
		if n, err = io.Copy(io.Discard, req.Body); err != nil {
			return nil, err
		}
	}
	a.read.Store(n)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
}

// TestBrokerJSONCeiling: on a route whose limit is 64 MiB, a JSON body of exactly
// maxJSONBodyBytes reaches the API whole with its length, declared or not, and one byte more
// is refused with 413 and a message naming the ceiling, declared (before a byte is read) or
// not (at the byte past the ceiling); neither reaches the API, writes a row or keeps any of
// the run's total. A multipart body over the ceiling on the same route is not JSON and
// still passes through.
func TestBrokerJSONCeiling(t *testing.T) {
	t.Parallel()
	api := &countingAPI{}
	core, err := newBrokerSession(uploadGrant("https://api.example", 64<<20, 256<<20), "tok-12345", api)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	at, over := jsonBodyOf(maxJSONBodyBytes), jsonBodyOf(maxJSONBodyBytes+1)
	call := func(contentType string, body io.Reader, declared int64) brokerResponse {
		return core.Call(context.Background(), brokerCall{Method: "POST", RawTarget: "/v1/files",
			Headers: map[string][]string{"Content-Type": {contentType}}, Body: body, ContentLength: declared})
	}
	var charged int64
	for _, c := range []struct {
		name     string
		body     []byte
		declared bool
		status   int
	}{
		{"at the ceiling, declared", at, true, http.StatusOK},
		{"at the ceiling, undeclared", at, false, http.StatusOK},
		{"one byte over, declared", over, true, http.StatusRequestEntityTooLarge},
		{"one byte over, undeclared", over, false, http.StatusRequestEntityTooLarge},
	} {
		before := api.calls.Load()
		declared := int64(-1)
		if c.declared {
			declared = int64(len(c.body))
		}
		resp := call("application/json", bytes.NewReader(c.body), declared)
		if resp.Status != c.status {
			t.Fatalf("%s: %d %q, want %d", c.name, resp.Status, resp.Body, c.status)
		}
		reached := api.calls.Load() - before
		if c.status == http.StatusOK {
			charged += int64(len(c.body))
			if reached != 1 || api.declared.Load() != int64(len(c.body)) || api.read.Load() != int64(len(c.body)) {
				t.Errorf("%s: the API was reached %d times, declared %d, read %d; want once, with the body's length", c.name, reached, api.declared.Load(), api.read.Load())
			}
			continue
		}
		if reached != 0 || !strings.Contains(string(resp.Body), "32 MiB") || !resp.FromBroker {
			t.Errorf("%s: the API was reached %d times, answer %q; want none, and the ceiling named", c.name, reached, resp.Body)
		}
	}
	if got := core.sent.Load(); got != charged {
		t.Errorf("the run's request bytes = %d, want %d (the two bodies that went)", got, charged)
	}
	trace := core.traceSnapshot()
	if len(trace.Calls) != 2 || trace.Denied != 2 {
		t.Errorf("trace: %d rows and %d denied, want 2 rows and 2 denied", len(trace.Calls), trace.Denied)
	}
	// Not JSON: the route's own limit, passed through.
	multipart := int64(maxJSONBodyBytes + 1<<20)
	if resp := call("multipart/form-data; boundary=x", uploadReaderOf(multipart), multipart); resp.Status != http.StatusOK || api.read.Load() != multipart {
		t.Errorf("a multipart body over the JSON ceiling: %d %q, the API read %d; want 200 and %d", resp.Status, resp.Body, api.read.Load(), multipart)
	}
}

// gatedReader hands r's bytes only once gate is closed, and closes started at its first read.
type gatedReader struct {
	gate    <-chan struct{}
	started chan<- struct{}
	once    atomic.Bool
	r       io.Reader
}

func (g *gatedReader) Read(p []byte) (int, error) {
	if g.once.CompareAndSwap(false, true) && g.started != nil {
		g.started <- struct{}{}
	}
	<-g.gate
	return g.r.Read(p)
}

// TestBrokerLargeJSONIsChargedBeforeItIsRead: a JSON body on a raised route is charged to
// the run's total before a byte of it is read, so 16 bodies arriving together never hold
// more than the total: with 20 MiB for the run and 4 MiB declared each, five are read and
// eleven are refused at once with 413. An undeclared body holds the JSON limit while it is
// read and then keeps only its own length.
func TestBrokerLargeJSONIsChargedBeforeItIsRead(t *testing.T) {
	t.Parallel()
	t.Run("declared", func(t *testing.T) {
		t.Parallel()
		api := &countingAPI{}
		core, err := newBrokerSession(uploadGrant("https://api.example", 8<<20, 20<<20), "tok-12345", api)
		if err != nil {
			t.Fatal(err)
		}
		defer core.Close()
		const each = 4 << 20
		body := jsonBodyOf(each)
		gate, started := make(chan struct{}), make(chan struct{}, maxHostConcurrent)
		results := make(chan brokerResponse, maxHostConcurrent)
		for range maxHostConcurrent {
			go func() {
				results <- core.Call(context.Background(), brokerCall{Method: "POST", RawTarget: "/v1/files",
					Headers: map[string][]string{"Content-Type": {"application/json"}},
					Body:    &gatedReader{gate: gate, started: started, r: bytes.NewReader(body)}, ContentLength: each})
			}()
		}
		for i := range maxHostConcurrent - 5 {
			select {
			case resp := <-results:
				if resp.Status != http.StatusRequestEntityTooLarge || !strings.Contains(string(resp.Body), "exhausted") {
					t.Fatalf("refusal %d: %d %q, want 413 (the run's total)", i, resp.Status, resp.Body)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("only %d of 11 calls were refused within 10 s: bodies were read before the run's total was charged", i)
			}
		}
		for range 5 {
			<-started // the five charged bodies are being read
		}
		if got := core.sent.Load(); got != 5*each {
			t.Errorf("held while the bodies are read: %d bytes, want %d", got, 5*each)
		}
		close(gate)
		for i := range 5 {
			if resp := <-results; resp.Status != http.StatusOK {
				t.Errorf("charged call %d: %d %q", i, resp.Status, resp.Body)
			}
		}
		if got, calls := core.sent.Load(), api.calls.Load(); got != 5*each || calls != 5 {
			t.Errorf("after: %d bytes charged and %d calls, want %d and 5", got, calls, 5*each)
		}
	})
	t.Run("undeclared", func(t *testing.T) {
		t.Parallel()
		api := &countingAPI{}
		core, err := newBrokerSession(uploadGrant("https://api.example", 64<<20, 100<<20), "tok-12345", api)
		if err != nil {
			t.Fatal(err)
		}
		defer core.Close()
		body := jsonBodyOf(2 << 20)
		gate, started := make(chan struct{}), make(chan struct{}, 4)
		results := make(chan brokerResponse, 4)
		for range 4 {
			go func() {
				results <- core.Call(context.Background(), brokerCall{Method: "POST", RawTarget: "/v1/files",
					Headers: map[string][]string{"Content-Type": {"application/json"}},
					Body:    &gatedReader{gate: gate, started: started, r: bytes.NewReader(body)}, ContentLength: -1})
			}()
		}
		select {
		case resp := <-results: // 100 MiB holds three of 32 MiB
			if resp.Status != http.StatusRequestEntityTooLarge {
				t.Fatalf("the fourth: %d %q, want 413", resp.Status, resp.Body)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no call was refused within 10 s: an undeclared body was read before the JSON limit was held")
		}
		for range 3 {
			<-started
		}
		if got := core.sent.Load(); got != 3*maxJSONBodyBytes {
			t.Errorf("held while three undeclared bodies are read: %d, want %d", got, 3*maxJSONBodyBytes)
		}
		close(gate)
		for range 3 {
			if resp := <-results; resp.Status != http.StatusOK {
				t.Errorf("an undeclared body: %d %q", resp.Status, resp.Body)
			}
		}
		if got := core.sent.Load(); got != 3*int64(len(body)) {
			t.Errorf("after: %d charged, want %d (what was held and not read is given back)", got, 3*len(body))
		}
	})
}

// trickle is a JSON body that never finishes in time: one byte of an open string per read,
// each after pause, for at most n reads (so a broker with no deadline still ends the test,
// with a body that is not JSON); it closes first at its first read.
type trickle struct {
	pause time.Duration
	n     int
	first chan struct{}
	reads int
}

func (s *trickle) Read(p []byte) (int, error) {
	if s.reads == 0 && s.first != nil {
		close(s.first)
	}
	if s.reads >= s.n {
		return 0, io.EOF
	}
	// fixed-wait: a fake's own delay, the guest sending slowly is the thing under test
	time.Sleep(s.pause)
	s.reads++
	if s.reads == 1 {
		return copy(p, `{`), nil
	}
	return copy(p, "x"), nil
}

// TestBrokerLargeJSONReadHasADeadline: a JSON body on a raised route must arrive within the
// session's bodyReadTimeout (hostCallTimeout): a guest that sends a byte at a time is cut
// with 408 at the deadline, though no gap between its bytes is long, and the run's total
// is given back whole; a body that runs past its limit is refused with 413 and given back
// too; and a run that ends during the read gets the grant's end, with nothing kept. None
// reaches the API or writes a row.
func TestBrokerLargeJSONReadHasADeadline(t *testing.T) {
	t.Parallel()
	newCore := func(t *testing.T, api http.RoundTripper) *brokerSession {
		core, err := newBrokerSession(uploadGrant("https://api.example", 2<<20, 64<<20), "tok-12345", api)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(core.Close)
		core.bodyReadTimeout = 150 * time.Millisecond
		return core
	}
	jsonCall := func(body io.Reader, declared int64) brokerCall {
		return brokerCall{Method: "POST", RawTarget: "/v1/files",
			Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: body, ContentLength: declared}
	}
	api := &countingAPI{}
	core := newCore(t, api)
	start := time.Now()
	resp := core.Call(context.Background(), jsonCall(&trickle{pause: 10 * time.Millisecond, n: 300}, 1<<20+1))
	if resp.Status != http.StatusRequestTimeout || !strings.Contains(string(resp.Body), "did not arrive") {
		t.Errorf("a trickled body: %d %q, want 408", resp.Status, resp.Body)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a trickled body was cut after %v; the deadline is 150 ms", took)
	}
	// The size limit is under test here, not the deadline: reading 2 MB under the race detector on a loaded
	// machine took longer than 150 ms in a landing gate (408, not 413), so this call gets a deadline it cannot meet.
	core.bodyReadTimeout = 30 * time.Second
	if resp := core.Call(context.Background(), jsonCall(bytes.NewReader(jsonBodyOf(2<<20+1)), -1)); resp.Status != http.StatusRequestEntityTooLarge {
		t.Errorf("an undeclared body past the route's limit: %d %q, want 413", resp.Status, resp.Body)
	}
	if got, calls, trace := core.sent.Load(), api.calls.Load(), core.traceSnapshot(); got != 0 || calls != 0 || len(trace.Calls) != 0 || trace.Denied != 2 {
		t.Errorf("after the refusals: %d bytes kept, %d calls, %d rows, %d denied; want 0, 0, 0 and 2", got, calls, len(trace.Calls), trace.Denied)
	}

	t.Run("the run ends during the read", func(t *testing.T) {
		t.Parallel()
		api := &countingAPI{}
		core := newCore(t, api)
		core.bodyReadTimeout = time.Minute
		body := &trickle{pause: 5 * time.Millisecond, n: 2000, first: make(chan struct{})}
		go func() {
			<-body.first
			core.End()
		}()
		resp := core.Call(context.Background(), jsonCall(body, -1))
		if resp.Status != http.StatusServiceUnavailable || !strings.Contains(string(resp.Body), errGrantEnded) {
			t.Errorf("a body read while the run ended: %d %q, want 503 and the grant's end", resp.Status, resp.Body)
		}
		if body.reads >= body.n {
			t.Errorf("the broker read the whole trickle (%d reads) after the run ended", body.reads)
		}
		if got := core.sent.Load(); got != 0 || api.calls.Load() != 0 {
			t.Errorf("after the run ended: %d bytes kept, %d calls; want 0 and 0", got, api.calls.Load())
		}
	})
}

// TestBrokerLargeJSONArrivesWholeWithItsLength: a clean 3 MiB JSON body on a raised route
// reaches the API whole, labeled JSON and with its length, through the broker's socket and
// through the egress guard's raw route, declared or sent chunked (a chunked body is read
// whole and sent with the length read).
func TestBrokerLargeJSONArrivesWholeWithItsLength(t *testing.T) {
	t.Parallel()
	body := []byte(`{"model":"m","input":"` + strings.Repeat("QUJD", (3<<20)/4) + `"}`)
	send := func(t *testing.T, client *http.Client, url, token string, chunked bool) {
		t.Helper()
		var r io.Reader = bytes.NewReader(body)
		if chunked {
			r = io.MultiReader(r) // hides the length: the client sends it chunked
		}
		req, _ := http.NewRequest(http.MethodPost, url, r)
		req.ContentLength = int64(len(body))
		if chunked {
			req.ContentLength = -1
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set(EgressGuardHeader, token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(answer) != `{"id":"file-1"}` {
			t.Fatalf("chunked %v: %d %q", chunked, resp.StatusCode, answer)
		}
	}
	check := func(t *testing.T, seen *uploadUpstream, chunked bool) {
		t.Helper()
		s := seen.last(t)
		if s.contentType != "application/json" || s.declared != int64(len(body)) || s.read != int64(len(body)) || s.digest != sha256.Sum256(body) || s.readErr != nil {
			t.Errorf("chunked %v: the API saw %q, declared %d, read %d (err %v), digest match %v", chunked, s.contentType, s.declared, s.read, s.readErr, s.digest == sha256.Sum256(body))
		}
	}
	t.Run("socket", func(t *testing.T) {
		t.Parallel()
		upstream, seen := newUploadUpstream(t)
		b, err := startDockerBroker(uploadGrant(upstream.URL, 8<<20, 64<<20), "tok-12345")
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		for _, chunked := range []bool{false, true} {
			send(t, socketClient(b.sock), "http://broker/v1/files", "", chunked)
			check(t, seen, chunked)
		}
		if got := b.core.sent.Load(); got != 2*int64(len(body)) {
			t.Errorf("the run's request bytes = %d, want %d", got, 2*len(body))
		}
	})
	t.Run("guard raw route", func(t *testing.T) {
		t.Parallel()
		upstream, seen := newUploadUpstream(t)
		reg := &guardRegistry{}
		grant := uploadGrant(upstream.URL, 8<<20, 64<<20)
		grant.Minter = StaticToken("minted-token")
		token, _, cleanup, err := reg.open(context.Background(), grant, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		guard := httptest.NewServer(EgressGuardHTTPHandler(&registryGuard{reg: reg}, "/v1/e2b/guard", 0, 0))
		defer guard.Close()
		for _, chunked := range []bool{false, true} {
			send(t, guard.Client(), guard.URL+"/v1/e2b/guard/raw/v1/files", token, chunked)
			check(t, seen, chunked)
		}
	})
}

// TestBrokerLargeJSONChecksOneAtATime: a run checks one JSON body over maxHostRequestBytes at
// a time, so the decoder's copies are paid once per run: while the run's largeCheck is held,
// a 2 MiB body read to its end does not reach the API, and a body within the default limit
// on the same route is not held up.
func TestBrokerLargeJSONChecksOneAtATime(t *testing.T) {
	t.Parallel()
	api := &countingAPI{}
	core, err := newBrokerSession(uploadGrant("https://api.example", 8<<20, 64<<20), "tok-12345", api)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	jsonCall := func(body io.Reader, n int) brokerCall {
		return brokerCall{Method: "POST", RawTarget: "/v1/files",
			Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: body, ContentLength: int64(n)}
	}
	release := holdLargeCheck(core)
	read := make(chan struct{})
	large := jsonBodyOf(2 << 20)
	done := make(chan brokerResponse, 1)
	go func() {
		done <- core.Call(context.Background(), jsonCall(&eofSignal{r: bytes.NewReader(large), eof: read}, len(large)))
	}()
	<-read
	if resp := core.Call(context.Background(), jsonCall(bytes.NewReader(jsonBodyOf(1<<20)), 1<<20)); resp.Status != http.StatusOK {
		t.Errorf("a body within the default limit while a large check waits: %d %q", resp.Status, resp.Body)
	}
	select {
	case resp := <-done:
		t.Fatalf("a large body was checked while the run's largeCheck was held: %d %q", resp.Status, resp.Body)
	// fixed-wait: a look for something that must not happen, the large call finishing while the lock is held
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if resp := <-done; resp.Status != http.StatusOK || api.calls.Load() != 2 {
		t.Errorf("the large body after the lock: %d %q, %d calls; want 200 and 2", resp.Status, resp.Body, api.calls.Load())
	}
}

// eofSignal reads r and closes eof when r is at its end.
type eofSignal struct {
	r   io.Reader
	eof chan struct{}
	hit bool
}

func (e *eofSignal) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if errors.Is(err, io.EOF) && !e.hit {
		e.hit = true
		close(e.eof)
	}
	return n, err
}

// ceilingString is a JSON body of exactly maxJSONBodyBytes: one long string, the shape of a
// file sent as base64, the usual reason for a large JSON body and the costliest to check.
func ceilingString() []byte {
	body := make([]byte, maxJSONBodyBytes)
	copy(body, `{"blob":"`)
	for i := len(`{"blob":"`); i < len(body)-2; i++ {
		body[i] = 'A'
	}
	copy(body[len(body)-2:], `"}`)
	return body
}

// jsonCheckMemoryBound is the most the one rule may allocate, as a multiple of the body,
// while it checks a body at the ceiling: encoding/json's decoder copies each value into a
// buffer that grows by doubling, and the rule decodes each top-level value twice (once whole,
// once for its keys), 8.0 times the body measured on Go 1.26.11. The bound leaves a quarter
// for another toolchain's growth; a change that doubles the cost fails. The daemon's memory
// per run is read from it (docs/limitations.md).
const jsonCheckMemoryBound = 10

// TestJSONCheckMemoryAtTheCeiling pins what checking a JSON body of exactly
// maxJSONBodyBytes allocates. It does not run in parallel, so the heap's count is the
// check's alone.
func TestJSONCheckMemoryAtTheCeiling(t *testing.T) {
	body := ceilingString()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := checkJSONBody(body); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	t.Logf("checking %d bytes allocated %.2f times the body", len(body), ratio)
	if ratio > jsonCheckMemoryBound {
		t.Errorf("checking a JSON body at the ceiling allocated %.2f times the body, over the bound of %d: the daemon's memory per run is stated from it", ratio, jsonCheckMemoryBound)
	}
}

// TestReadBrokerBodyMemoryAtTheCeiling pins what reading a JSON body of exactly
// maxJSONBodyBytes allocates: the buffer doubles up to the limit, about 2 times the body
// in all and one and a half at most at once, where growing as append does would take about
// 5 times. Not in parallel, so the heap's count is the read's alone.
func TestReadBrokerBodyMemoryAtTheCeiling(t *testing.T) {
	body := ceilingString()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := readBrokerBody(context.Background(), bytes.NewReader(body), maxJSONBodyBytes, time.Time{})
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != len(body) || cap(got) != len(body)+1 {
		t.Fatalf("read %d bytes into a buffer of %d (%v), want %d into %d", len(got), cap(got), err, len(body), len(body)+1)
	}
	ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	t.Logf("reading %d bytes allocated %.2f times the body", len(body), ratio)
	if ratio > 2.25 {
		t.Errorf("reading a JSON body at the ceiling allocated %.2f times the body, over 2.25", ratio)
	}
}

// BenchmarkJSONCheck times the one rule on a body at the ceiling and reports what it
// allocates (about 8 times the body, TestJSONCheckMemoryAtTheCeiling).
func BenchmarkJSONCheck(b *testing.B) {
	body := ceilingString()
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		if err := checkJSONBody(body); err != nil {
			b.Fatal(err)
		}
	}
}

// TestBrokerRefusedBodyKeepsNoCharge (hunt-security-48): a body whose check passed but
// whose call is refused before the request goes to the transport (the route's cap spent,
// the credential refused) gives its bytes back to the run's total, for a JSON body within
// the default limit and for one over 1 MiB on a raised route. Before the fix both stayed
// charged, so a guest could spend its own run's total with calls that never reached the
// API.
func TestBrokerRefusedBodyKeepsNoCharge(t *testing.T) {
	t.Parallel()
	small, large := jsonBodyOf(100), jsonBodyOf(2<<20)
	post := func(core *brokerSession, target string, body []byte) brokerResponse {
		return core.Call(context.Background(), brokerCall{Method: "POST", RawTarget: target,
			Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: bytes.NewReader(body), ContentLength: int64(len(body))})
	}
	t.Run("route cap spent", func(t *testing.T) {
		t.Parallel()
		api := &countingAPI{}
		grant := uploadGrant("https://api.example", 8<<20, 64<<20)
		grant.RouteMaxCalls = map[HostRoute]int{{Method: "POST", Path: "/v1/files"}: 1, {Method: "POST", Path: "/v1/json"}: 1}
		core, err := newBrokerSession(grant, "tok-12345", api)
		if err != nil {
			t.Fatal(err)
		}
		defer core.Close()
		var charged int64
		for _, c := range []struct {
			target string
			body   []byte
		}{{"/v1/json", small}, {"/v1/files", large}} {
			if resp := post(core, c.target, c.body); resp.Status != http.StatusOK {
				t.Fatalf("%s, %d bytes, first call: %d %q", c.target, len(c.body), resp.Status, resp.Body)
			}
			charged += int64(len(c.body))
			for i := range 3 {
				if resp := post(core, c.target, c.body); resp.Status != http.StatusTooManyRequests {
					t.Fatalf("%s, call %d past the cap: %d %q, want 429", c.target, i+2, resp.Status, resp.Body)
				}
			}
			if got := core.sent.Load(); got != charged {
				t.Errorf("%s, %d bytes: the run's request bytes = %d after three refused calls, want %d (only the call that went)", c.target, len(c.body), got, charged)
			}
		}
		if calls := api.calls.Load(); calls != 2 {
			t.Errorf("the API was reached %d times, want 2", calls)
		}
	})
	t.Run("credential refused", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			target string
			body   []byte
		}{{"/v1/json", small}, {"/v1/files", large}} {
			api := &countingAPI{}
			core, err := newBrokerSession(uploadGrant("https://api.example", 8<<20, 64<<20), "tok-12345", api)
			if err != nil {
				t.Fatal(err)
			}
			// The token is due for renewal and the run has made every renewal it may.
			dueIn(core, time.Second)
			core.cred.mu.Lock()
			core.cred.renewals = maxCredentialRenewals
			core.cred.mu.Unlock()
			resp := post(core, c.target, c.body)
			core.Close()
			if resp.Status != http.StatusServiceUnavailable || api.calls.Load() != 0 {
				t.Fatalf("%s: %d %q and %d calls reached the API, want 503 and none", c.target, resp.Status, resp.Body, api.calls.Load())
			}
			if got := core.sent.Load(); got != 0 {
				t.Errorf("%s, %d bytes: the run's request bytes = %d after the credential was refused, want 0", c.target, len(c.body), got)
			}
		}
	})
}

// manyValues is a JSON sequence of value, each followed by a newline, n bytes long at most.
func manyValues(value string, n int) []byte {
	return bytes.Repeat([]byte(value+"\n"), n/(len(value)+1))
}

// TestJSONCheckCostOfManyValues (hunt-security-49) pins what the one rule allocates per byte
// of a body of many small top-level values. It once took a decoder per top-level object:
// about 296 bytes allocated per byte of `{}` repeated (9.9 GB for 32 MiB) and 137 per byte of
// `{"k":0}` repeated. Now one decoder reads the values and one the keys of the whole body, so
// a value with no key allocates nothing; each key still costs what encoding/json's token
// stream allocates for it (a syntax error value it builds and drops for the byte after the
// key and after its value, about 200 bytes; 26 per byte of `{"k":0}` repeated measured on Go
// 1.26.11). The bounds leave room for another toolchain; a change that takes a decoder, or
// anything else of the heap, per value fails. Not in parallel, so the heap's count is the
// check's alone.
func TestJSONCheckCostOfManyValues(t *testing.T) {
	for _, c := range []struct {
		value string
		bound float64
	}{{`{}`, 0.5}, {`0`, 0.5}, {`[]`, 0.5}, {`{"k":0}`, 40}} {
		body := manyValues(c.value, 4<<20)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := checkJSONBody(body); err != nil {
			t.Fatalf("%s repeated: %v", c.value, err)
		}
		runtime.ReadMemStats(&after)
		ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
		t.Logf("%s repeated, %d bytes: %.3f bytes allocated per byte", c.value, len(body), ratio)
		if ratio > c.bound {
			t.Errorf("%s repeated to %d bytes: %.3f bytes allocated per byte, over the bound of %g", c.value, len(body), ratio, c.bound)
		}
	}
}

// BenchmarkJSONCheckManyObjects times the one rule on `{}` repeated to the ceiling, the body
// that cost most per byte (hunt-security-49).
func BenchmarkJSONCheckManyObjects(b *testing.B) {
	body := manyValues(`{}`, maxJSONBodyBytes)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		if err := checkJSONBody(body); err != nil {
			b.Fatal(err)
		}
	}
}

// TestBrokerLargeCheckWaitEndsWithTheCall (hunt-security-49): a large JSON body waiting for
// the run's one large check stops waiting when its call's context ends or the run's grant
// ends, gives its bytes back and reaches nothing; before, it waited for the slot whatever
// became of its call, and was checked after the run had ended.
func TestBrokerLargeCheckWaitEndsWithTheCall(t *testing.T) {
	t.Parallel()
	large := jsonBodyOf(2 << 20)
	for _, how := range []string{"call canceled", "grant ended"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			api := &countingAPI{}
			core, err := newBrokerSession(uploadGrant("https://api.example", 8<<20, 64<<20), "tok-12345", api)
			if err != nil {
				t.Fatal(err)
			}
			defer core.Close()
			release := holdLargeCheck(core)
			defer release()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			read := make(chan struct{})
			done := make(chan brokerResponse, 1)
			go func() {
				done <- core.Call(ctx, brokerCall{Method: "POST", RawTarget: "/v1/files",
					Headers: map[string][]string{"Content-Type": {"application/json"}},
					Body:    &eofSignal{r: bytes.NewReader(large), eof: read}, ContentLength: int64(len(large))})
			}()
			<-read
			if how == "call canceled" {
				cancel()
			} else {
				core.revoke()
			}
			select {
			case resp := <-done:
				if resp.Status != http.StatusServiceUnavailable || api.calls.Load() != 0 {
					t.Errorf("%d %q, %d calls reached the API; want 503 and none", resp.Status, resp.Body, api.calls.Load())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the call still waited for the large check 5 s after it ended")
			}
			if got := core.sent.Load(); got != 0 {
				t.Errorf("the run's request bytes = %d, want 0", got)
			}
		})
	}
}

// holdLargeCheck takes the run's one large-check slot, as a check in progress would, and
// returns what gives it back.
func holdLargeCheck(core *brokerSession) func() {
	core.largeCheck <- struct{}{}
	var once sync.Once
	return func() { once.Do(func() { <-core.largeCheck }) }
}

// lateEOF hands its whole body in one read that returns io.EOF with the bytes, after pause.
type lateEOF struct {
	body  string
	pause time.Duration
	done  bool
}

func (l *lateEOF) Read(p []byte) (int, error) {
	if l.done {
		return 0, io.EOF
	}
	l.done = true
	// fixed-wait: a fake's own delay, a body whose last read returns after the deadline is the thing under test
	time.Sleep(l.pause)
	return copy(p, l.body), io.EOF
}

// TestReadBrokerBodyDeadlineHoldsAtTheEnd (hunt-security-51, B4): a body whose last read
// returns, with the end of the body, after the read's deadline is refused with
// errBodyReadDeadline like one still arriving, not accepted because that read said EOF.
func TestReadBrokerBodyDeadlineHoldsAtTheEnd(t *testing.T) {
	t.Parallel()
	_, err := readBrokerBody(context.Background(), &lateEOF{body: `{}`, pause: 60 * time.Millisecond}, 1<<20, time.Now().Add(20*time.Millisecond))
	if !errors.Is(err, errBodyReadDeadline) {
		t.Errorf("a body that ended after the deadline: %v, want errBodyReadDeadline", err)
	}
	got, err := readBrokerBody(context.Background(), &lateEOF{body: `{}`}, 1<<20, time.Now().Add(time.Minute))
	if err != nil || string(got) != `{}` {
		t.Errorf("a body that ended in time: %q %v", got, err)
	}
}

// TestJSONCheckPassesABodyOfNoValue (hunt-security-51, B5): a body sent as JSON that holds
// only white space, or only a byte order mark, holds no value and so no key, and passes, as
// the byte-at-a-time check the one rule replaced answered (its recorded verdicts include
// such bodies); docs/capability-grants.md says so.
func TestJSONCheckPassesABodyOfNoValue(t *testing.T) {
	t.Parallel()
	for _, body := range []string{" ", "\n\t\r ", "\ufeff", "\ufeff \n"} {
		if err := checkJSONBody([]byte(body)); err != nil {
			t.Errorf("%q: %v, want it passed", body, err)
		}
	}
}
