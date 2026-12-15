package clientsuite

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/protocol"
)

// CutAnswersJSON is the shared cut answers (testdata/cut-answers.json): error answers
// whose body ends before its framing says it does, and the same answers whole. Every
// client reads each through its own HTTP stack from the cut daemon and must say what the
// file states: a cut answer is believed in nothing.
//
//go:embed testdata/cut-answers.json
var CutAnswersJSON []byte

// CutAnswer is one answer of the cut daemon.
type CutAnswer struct {
	Name string `json:"name"`
	// Path is the first segment of the request path that selects this answer.
	Path string `json:"path"`
	// Whole says whether the body reaches the end its framing states.
	Whole bool `json:"whole"`
	// Answer is the bytes the daemon sends, with $ID where the request's ID goes.
	Answer string `json:"answer"`
	// Expect is what every client must say of the answer.
	Expect struct {
		Code          string `json:"code"`
		NotDispatched string `json:"notDispatched"`
	} `json:"expect"`
}

// CutAnswers is the shared cut answers, parsed.
func CutAnswers(t testing.TB) []CutAnswer {
	t.Helper()
	var v struct {
		Answers []CutAnswer `json:"answers"`
	}
	if err := json.Unmarshal(CutAnswersJSON, &v); err != nil {
		t.Fatal(err)
	}
	return v.Answers
}

// StatusAnswersJSON is the shared status answers (testdata/status-answers.json): whole
// answers to Describe whose HTTP status or content type is not a success's, and the
// successes beside them. The cut daemon serves them beside the cut answers, each under a
// path of its own, and every client reads each through its own HTTP stack.
//
//go:embed testdata/status-answers.json
var StatusAnswersJSON []byte

// StatusAnswer is one status answer of the cut daemon.
type StatusAnswer struct {
	Name string `json:"name"`
	// Path is the first segment of the request path that selects this answer.
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"contentType"` // "" sends no Content-Type
	// Body is the answer's body, with $PROTOCOL for protocol.Number, $OTHER_PROTOCOL
	// for the next number, and $BYTE_FF for the byte 0xff, which is never UTF-8 and so
	// cannot be written in the JSON file itself.
	Body string `json:"body"`
	// Expect is "accepted", or the error's code and its not-dispatched mark.
	Expect json.RawMessage `json:"expect"`
}

// StatusAnswers is the shared status answers, parsed.
func StatusAnswers(t testing.TB) []StatusAnswer {
	t.Helper()
	var v struct {
		Answers []StatusAnswer `json:"answers"`
	}
	if err := json.Unmarshal(StatusAnswersJSON, &v); err != nil {
		t.Fatal(err)
	}
	return v.Answers
}

// Bytes is the answer as the cut daemon sends it, with $ID where the request's ID goes:
// the status line, the content type, the echo, a close, the body's length and the body.
func (a StatusAnswer) Bytes() string {
	body := strings.NewReplacer("$OTHER_PROTOCOL", strconv.FormatUint(uint64(protocol.Number+1), 10),
		"$PROTOCOL", strconv.FormatUint(uint64(protocol.Number), 10), "$BYTE_FF", "\xff").Replace(a.Body)
	reason := http.StatusText(a.Status)
	if reason == "" {
		reason = "Status"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", a.Status, reason)
	if a.ContentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", a.ContentType)
	}
	fmt.Fprintf(&b, "%s: $ID\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", protocol.RequestIDHeader, len(body), body)
	return b.String()
}

// CutSilent is the path segment that, before an answer's own, makes the cut daemon say
// nothing more after the answer's bytes instead of closing its side: <URL>/silent/<path>.
const CutSilent = "silent"

// cutPatience bounds how long the cut daemon waits for a caller: to send its request,
// and to leave after the answer.
const cutPatience = 30 * time.Second

// ServeCut serves the cut daemon for t and returns its URL. It is a bare listener, since
// no HTTP server writes an answer short of its own framing: for each connection it reads
// one whole request, sends the answer the request path's first segment names (a base URL
// of <URL>/<path>: a cut answer's path or a status answer's), byte for byte with the request's own ID in place of $ID, then closes
// its sending side, a clean close, and waits for the caller to leave. Under
// <URL>/silent/<path> it sends the same bytes and says nothing more, so the caller's read
// ends only at its own deadline. A path no answer has is answered with a plain 500.
func ServeCut(t *testing.T) string {
	t.Helper()
	return serveCut(t, cutAnswerBytes(t), "")
}

// ServeCutAt serves, for t, a cut daemon that answers every request with the one answer
// path names (a cut answer's or a status answer's), whatever the request's own path, and
// returns its URL; it fails t when no answer has that path. It is for a client that sends
// each call to its fixed procedure path and takes no path in its base URL (the Rust
// client, clients/rust/client_test.go): one daemon per answer, the bytes ServeCut sends.
func ServeCutAt(t *testing.T, path string) string {
	t.Helper()
	answers := cutAnswerBytes(t)
	if _, ok := answers[path]; !ok {
		t.Fatalf("clientsuite: no cut or status answer has the path %q", path)
	}
	return serveCut(t, answers, path)
}

// cutAnswerBytes is every cut and status answer's bytes, by the path that selects it.
func cutAnswerBytes(t *testing.T) map[string]string {
	t.Helper()
	answers := map[string]string{}
	for _, a := range CutAnswers(t) {
		answers[a.Path] = a.Answer
	}
	for _, a := range StatusAnswers(t) {
		if _, taken := answers[a.Path]; taken {
			t.Fatalf("clientsuite: the status answer %q takes the path %s of another answer", a.Name, a.Path)
		}
		answers[a.Path] = a.Bytes()
	}
	return answers
}

// serveCut serves answers as ServeCut describes; a non-empty fixed is the one path every
// request is answered by.
func serveCut(t *testing.T, answers map[string]string, fixed string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Go(func() { serveCutConn(conn, answers, fixed) })
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		conns.Wait()
	})
	return "http://" + ln.Addr().String()
}

func serveCutConn(conn net.Conn, answers map[string]string, fixed string) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(cutPatience))
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		return
	}
	segments := strings.Split(strings.TrimPrefix(req.URL.Path, "/"), "/")
	silent := segments[0] == CutSilent && len(segments) > 1
	if silent {
		segments = segments[1:]
	}
	if fixed != "" {
		segments, silent = []string{fixed}, false
	}
	answer, ok := answers[segments[0]]
	if !ok {
		answer, silent = "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", false
	}
	answer = strings.ReplaceAll(answer, "$ID", req.Header.Get(protocol.RequestIDHeader))
	if _, err := io.WriteString(conn, answer); err != nil {
		return
	}
	if !silent {
		// A clean close: the caller's read ends, it does not fail.
		if c, ok := conn.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}
	// Until the caller leaves: closing with its bytes unread would reset the connection,
	// and the caller would see that instead of the answer's end.
	_, _ = io.Copy(io.Discard, conn)
}
