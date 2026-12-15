package clientsuite

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// The file is held to what it says of each answer: Go's HTTP reader reads a whole one to
// its end and fails on a cut one; a whole answer says that nothing ran and says it will
// close (a caller's HTTP stack must not keep the connection for its next request, since
// the daemon closes it); a cut one is expected to say nothing.
func TestCutAnswersAreCutAsTheySay(t *testing.T) {
	answers := CutAnswers(t)
	names, paths := map[string]bool{}, map[string]bool{}
	whole, cut := 0, 0
	for _, a := range answers {
		if a.Name == "" || names[a.Name] || a.Path == "" || paths[a.Path] || a.Path == CutSilent || strings.ContainsAny(a.Path, "/?#") {
			t.Errorf("%q (path %q): an answer needs a name and a one-segment path of its own", a.Name, a.Path)
		}
		names[a.Name], paths[a.Path] = true, true
		if strings.Count(a.Answer, "Plimsoll-Request-Id: $ID\r\n") != 1 {
			t.Errorf("%s: the answer does not echo the request's ID once", a.Name)
		}
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(a.Answer)), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Errorf("%s: its head is not an HTTP answer's: %v", a.Name, err)
			continue
		}
		_, err = io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK {
			t.Errorf("%s: a 200 is not an error answer", a.Name)
		}
		if a.Whole {
			whole++
			if err != nil || a.Expect.NotDispatched == "" || !resp.Close {
				t.Errorf("%s: a whole answer reads to its end (%v), says nothing ran (%q) and says it will close (%v)", a.Name, err, a.Expect.NotDispatched, resp.Close)
			}
			continue
		}
		cut++
		if err == nil || a.Expect.Code != "unavailable" || a.Expect.NotDispatched != "" {
			t.Errorf("%s: a cut answer fails its read (%v) and is expected to say nothing (%+v)", a.Name, err, a.Expect)
		}
	}
	if whole < 4 || cut < 8 {
		t.Fatalf("%d whole answers and %d cut ones", whole, cut)
	}
}

// Each status answer is whole, says it will close, carries the status and content type the
// file states, and its body is the file's with the protocol numbers in; its name and path
// are its own, and only a 200 of application/json is expected to be accepted.
func TestStatusAnswersAreWholeAndSayWhatTheFileStates(t *testing.T) {
	names, paths := map[string]bool{}, map[string]bool{}
	for _, a := range CutAnswers(t) {
		paths[a.Path] = true
	}
	answers := StatusAnswers(t)
	if len(answers) < 8 {
		t.Fatalf("only %d status answers", len(answers))
	}
	for _, a := range answers {
		if a.Name == "" || names[a.Name] || a.Path == "" || paths[a.Path] || a.Path == CutSilent || strings.ContainsAny(a.Path, "/?#") {
			t.Errorf("%q (path %q): an answer needs a name and a one-segment path of its own", a.Name, a.Path)
		}
		names[a.Name], paths[a.Path] = true, true
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(strings.ReplaceAll(a.Bytes(), "$ID", "abc123"))), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Errorf("%s: %v", a.Name, err)
			continue
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != a.Status || resp.Header.Get("Content-Type") != a.ContentType || resp.Header.Get("Plimsoll-Request-Id") != "abc123" || !resp.Close {
			t.Errorf("%s: read %v, status %d, type %q, echo %q, close %v", a.Name, err, resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Plimsoll-Request-Id"), resp.Close)
		}
		if strings.Contains(string(body), "$") {
			t.Errorf("%s: the body still holds a placeholder: %s", a.Name, body)
		}
		// A 200 of application/json is accepted exactly when its body is a well-formed
		// description by protojson (which refuses a field given twice or under both its
		// names, and a byte that is not UTF-8).
		accepted := string(a.Expect) == `"accepted"`
		success := a.Status == http.StatusOK && strings.HasPrefix(a.ContentType, "application/json") &&
			protojson.Unmarshal(body, &plimsollv1.DescribeResponse{}) == nil
		if accepted != success {
			t.Errorf("%s: a %d of %q is expected %s", a.Name, a.Status, a.ContentType, a.Expect)
		}
	}
}

// The cut daemon sends an answer's bytes as the file holds them, with the request's ID,
// and then closes its side; under /silent/ it sends the same and says nothing more.
func TestTheCutDaemonSendsEachAnswerByteForByte(t *testing.T) {
	u, err := url.Parse(ServeCut(t))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(path string) net.Conn {
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(cutPatience))
		if _, err := io.WriteString(conn, "POST "+path+"/plimsoll.v1.SandboxService/Describe HTTP/1.1\r\nHost: x\r\nPlimsoll-Request-Id: abc123\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	for _, a := range CutAnswers(t) {
		want := strings.ReplaceAll(a.Answer, "$ID", "abc123")
		got, err := io.ReadAll(ask("/" + a.Path))
		if err != nil || string(got) != want {
			t.Errorf("%s: the daemon sent %q (%v), the file holds %q", a.Name, got, err, want)
		}
		// Silent: the same bytes, and then no end.
		conn := ask("/" + CutSilent + "/" + a.Path)
		got = make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
			t.Errorf("%s, silent: the daemon sent %q (%v)", a.Name, got, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s, silent: after the answer the daemon sent %d bytes or ended (%v)", a.Name, n, err)
		}
	}
	if got, _ := io.ReadAll(ask("/no-such-answer")); !strings.HasPrefix(string(got), "HTTP/1.1 500 ") {
		t.Errorf("a path no answer has: %q", got)
	}
}
