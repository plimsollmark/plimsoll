package sandbox

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// closedStream is net/http's writer on a call the guest has closed: Flush fails.
type closedStream struct {
	http.ResponseWriter
	err error
}

func (c closedStream) FlushError() error                { return c.err }
func (c closedStream) SetWriteDeadline(time.Time) error { return nil }

// A guest that has the headers of an answer with nothing in it has all of it, and over
// HTTP/2 may close the call before Flush returns: that call was delivered, whatever its
// status. A piece with bytes in it, and any piece over HTTP/1.x, is judged by Flush.
func TestBrokerEmptyAnswerIsDeliveredOverHTTP2(t *testing.T) {
	gone := errors.New("stream closed")
	for _, tc := range []struct {
		name  string
		major int
		piece string
		want  error
	}{
		{"HTTP/2, empty", 2, "", nil},
		{"HTTP/2, bytes", 2, "x", gone},
		{"HTTP/1.1, empty", 1, "", gone},
	} {
		for _, status := range []int{http.StatusOK, http.StatusNoContent, http.StatusResetContent, http.StatusNotModified} {
			if tc.piece != "" && (status == http.StatusNoContent || status == http.StatusNotModified) {
				continue // net/http refuses bytes on these before any Flush
			}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.ProtoMajor = tc.major
			// length -1: the headers come first, as for a stream
			w := httpSink{w: closedStream{httptest.NewRecorder(), gone}, r: r}.Begin(status, "text/event-stream", -1)
			if _, err := w.Write([]byte(tc.piece)); !errors.Is(err, tc.want) {
				t.Errorf("%s, status %d: Write = %v, want %v", tc.name, status, err, tc.want)
			}
		}
	}
}

// A whole answer over HTTP/2 ends with END_STREAM and nothing after it: a write limit left
// running past the end of the call resets a stream the guest has already read to its end.
func TestBrokerWholeAnswerIsNotResetOverHTTP2(t *testing.T) {
	const limit = 200 * time.Millisecond
	setForTest(t, &hostStreamIdleTimeout, limit)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"a":1}`)
	}))
	defer api.Close()
	const calls = 500
	g := openGuardSide(t, &HostAPIGrant{BaseURL: api.URL, MaxCalls: calls, Allow: []HostRoute{{Method: "GET", Path: "/v1/*"}}}, true)
	conn, err := tls.Dial("tcp", strings.TrimPrefix(strings.TrimSuffix(g.base, g.prefix), "https://"),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, http2.ClientPreface)
	f := http2.NewFramer(conn, conn)
	_ = f.WriteSettings()
	_ = f.WriteSettingsAck()
	resets := 0
	for i := range calls {
		var b bytes.Buffer
		enc := hpack.NewEncoder(&b)
		for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "x"}, {":path", g.prefix + "/v1/item"},
			{strings.ToLower(EgressGuardHeader), g.header.Get(EgressGuardHeader)}} {
			_ = enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: b.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
		for ended := false; !ended; {
			fr, err := f.ReadFrame()
			if err != nil {
				t.Fatalf("call %d: %v", i, err)
			}
			switch fr.(type) {
			case *http2.RSTStreamFrame:
				resets++
			case *http2.HeadersFrame, *http2.DataFrame:
				ended = fr.Header().Flags.Has(http2.FlagDataEndStream)
			}
		}
	}
	g.core.inflight.Wait()
	_ = conn.SetReadDeadline(time.Now().Add(3 * limit)) // fixed-wait: a late reset is the thing under test
	for {
		fr, err := f.ReadFrame()
		if err != nil {
			break
		}
		if _, ok := fr.(*http2.RSTStreamFrame); ok {
			resets++
		}
	}
	if resets != 0 {
		t.Errorf("%d of %d whole answers were followed by a stream reset", resets, calls)
	}
}
