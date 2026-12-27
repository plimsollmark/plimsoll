package client_test

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/client"
)

// An answer that repeats the bearer token and cannot be read: Go's HTTP client quotes what it
// could not read, and the error must not carry the token into a log (hunt-security-191).
func TestNoErrorPrintsTheToken(t *testing.T) {
	const token = "tok-3f9a1c5e7b2d4680aa11"
	const ok = "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n"
	for name, answer := range map[string]string{
		"status line":       token + "\r\n\r\n",
		"status code":       "HTTP/1.1 " + token + " OK\r\n\r\n",
		"header line":       "HTTP/1.1 200 OK\r\n" + token + "\r\n\r\n",
		"transfer encoding": "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + token + "\r\n\r\n",
		"content length":    "HTTP/1.1 200 OK\r\nContent-Length: " + token + "\r\n\r\n",
		"content type":      "HTTP/1.1 200 OK\r\nContent-Type: " + token + "\r\nContent-Length: 0\r\n\r\n",
		"trailer":           ok + "Transfer-Encoding: chunked\r\nTrailer: " + token + "\r\n\r\n0\r\n" + token + "\r\n\r\n",
		"a refusal's message": "HTTP/1.1 503 No\r\nContent-Type: application/json\r\nContent-Length: 73\r\n\r\n" +
			`{"code":"unavailable","message":"nobody knows ` + token + `"} `,
		"a refusal's trailer": "HTTP/1.1 503 No\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" +
			token + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			sent := make(chan string, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				if req, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					sent <- req.Header.Get("Authorization")
				}
				_, _ = conn.Write([]byte(answer))
			}()
			c, err := client.New("http://"+l.Addr().String(), client.WithToken(token))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Describe(t.Context())
			if err == nil {
				t.Fatal("the answer was accepted")
			}
			if got := <-sent; got != "Bearer "+token {
				t.Fatalf("the request carried %q", got)
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("the error prints the token: %v", err)
			}
		})
	}
}
