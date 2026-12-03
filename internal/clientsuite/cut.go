package clientsuite

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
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

// CutSilent is the path segment that, before an answer's own, makes the cut daemon say
// nothing more after the answer's bytes instead of closing its side: <URL>/silent/<path>.
const CutSilent = "silent"

// cutPatience bounds how long the cut daemon waits for a caller: to send its request,
// and to leave after the answer.
const cutPatience = 30 * time.Second

// ServeCut serves the cut daemon for t and returns its URL. It is a bare listener, since
// no HTTP server writes an answer short of its own framing: for each connection it reads
// one whole request, sends the answer the request path's first segment names (a base URL
// of <URL>/<path>), byte for byte with the request's own ID in place of $ID, then closes
// its sending side, a clean close, and waits for the caller to leave. Under
// <URL>/silent/<path> it sends the same bytes and says nothing more, so the caller's read
// ends only at its own deadline. A path no answer has is answered with a plain 500.
func ServeCut(t *testing.T) string {
	t.Helper()
	answers := map[string]string{}
	for _, a := range CutAnswers(t) {
		answers[a.Path] = a.Answer
	}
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
			conns.Go(func() { serveCutConn(conn, answers) })
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		conns.Wait()
	})
	return "http://" + ln.Addr().String()
}

func serveCutConn(conn net.Conn, answers map[string]string) {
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
