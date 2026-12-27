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

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/protocol"
)

// NetworkJSON is the shared cases of a bad network (testdata/network.json, whose about
// lines say what each field means): what every client must say of an answer sent before
// the whole request was, of a daemon's name whose first address does not work, and of
// waits that add up.
//
//go:embed testdata/network.json
var NetworkJSON []byte

// NetworkCase is one case of NetworkJSON.
type NetworkCase struct {
	Name      string          `json:"name"`
	Send      string          `json:"send"`
	TimeoutMS int             `json:"timeoutMs"`
	WithinMS  int             `json:"withinMs"`
	Addresses []string        `json:"addresses"`
	Answers   []NetworkAnswer `json:"answers"`
	Expect    json.RawMessage `json:"expect"`
}

// NetworkAnswer is what the network daemon does with one connection.
type NetworkAnswer struct {
	Status      int    `json:"status"`
	Mark        string `json:"mark"`
	Body        string `json:"body"`
	Echo        string `json:"echo"`
	Missing     int    `json:"missing"`
	ByteEveryMS int    `json:"byteEveryMs"`
	Then        string `json:"then"`
}

// NetworkCases is the shared cases, parsed.
func NetworkCases(t testing.TB) []NetworkCase {
	t.Helper()
	var v struct {
		Cases []NetworkCase `json:"cases"`
	}
	if err := json.Unmarshal(NetworkJSON, &v); err != nil {
		t.Fatal(err)
	}
	return v.Cases
}

// NetworkSays is the part of a client's whole verdict on a case that the case asks for:
// the keys its expect names.
func (c NetworkCase) NetworkSays(whole map[string]any) (map[string]any, error) {
	var asked map[string]any
	if err := json.Unmarshal(c.Expect, &asked); err != nil {
		return nil, err
	}
	says := map[string]any{}
	for k := range asked {
		says[k] = whole[k]
	}
	return says, nil
}

// NetworkDaemon is where one case is served: its URL, and the IP addresses the runner's
// name lookup must return for the URL's host, in order (none when the host is an IP
// address).
type NetworkDaemon struct {
	URL       string   `json:"url"`
	Addresses []string `json:"addresses"`
}

// ServeNetwork serves every case of NetworkJSON for t, each on a listener of its own (the
// Rust client takes no path in its base URL), and returns where, by the case's name.
func ServeNetwork(t *testing.T) map[string]NetworkDaemon {
	t.Helper()
	out := map[string]NetworkDaemon{}
	for i, c := range NetworkCases(t) {
		addr := serveNetworkCase(t, c)
		if len(c.Addresses) == 0 {
			out[c.Name] = NetworkDaemon{URL: "http://" + addr.String()}
			continue
		}
		d := NetworkDaemon{URL: "http://case-" + strconv.Itoa(i) + ".test:" + strconv.Itoa(addr.Port)}
		for _, kind := range c.Addresses {
			switch kind {
			case "daemon":
				d.Addresses = append(d.Addresses, addr.IP.String())
			case "refused": // nothing listens there
				d.Addresses = append(d.Addresses, "127.0.0.9")
			default:
				t.Fatalf("clientsuite: the case %q names an address of kind %q", c.Name, kind)
			}
		}
		out[c.Name] = d
	}
	return out
}

func serveNetwork(t *testing.T) []string {
	t.Helper()
	b, err := json.Marshal(ServeNetwork(t))
	if err != nil {
		t.Fatal(err)
	}
	return []string{string(b)}
}

func serveNetworkCase(t *testing.T, c NetworkCase) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns sync.WaitGroup
	stop := make(chan struct{})
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		for n := 0; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			a := c.Answers[min(n, len(c.Answers)-1)]
			conns.Go(func() { a.serve(conn, stop) })
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-accepting
		close(stop)
		conns.Wait()
	})
	return ln.Addr().(*net.TCPAddr)
}

// lingerFor is how long Go's HTTP server waits, its own side ended, before it closes a
// connection whose request body it did not read (net/http's rstAvoidanceDelay).
const lingerFor = 500 * time.Millisecond

func (a NetworkAnswer) serve(conn net.Conn, stop <-chan struct{}) {
	defer func() { _ = conn.Close() }()
	// The test's end ends a connection a client left open.
	served := make(chan struct{})
	defer close(served)
	go func() {
		select {
		case <-stop:
			_ = conn.SetDeadline(time.Now())
		case <-served:
		}
	}()
	tcp := conn.(*net.TCPConn)
	_ = tcp.SetReadBuffer(32 << 10) // so a large body cannot disappear into this side's buffer
	_ = tcp.SetNoDelay(true)
	r := bufio.NewReader(conn)
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	answer, err := a.bytes(req.Header.Get(protocol.RequestIDHeader), req.Header.Get("Content-Type"))
	if err != nil {
		return // the client sees no answer, and its case fails
	}
	if a.ByteEveryMS > 0 {
		for i := range len(answer) {
			if _, err := io.WriteString(conn, answer[i:i+1]); err != nil {
				return
			}
			time.Sleep(time.Duration(a.ByteEveryMS) * time.Millisecond)
		}
	} else if _, err := io.WriteString(conn, answer); err != nil {
		return
	}
	switch a.Then {
	case "close":
	case "linger":
		_ = tcp.CloseWrite()
		select {
		case <-time.After(lingerFor):
		case <-stop:
		}
	case "drain":
		_, _ = io.Copy(io.Discard, r)
	case "hold":
		<-stop
	}
}

// bytes is the answer as it is sent to the request with this ID and content type; "" for
// none. A success is in the codec the request is in: the Go client speaks protobuf's binary
// form, the others its JSON form. An error is JSON in both.
func (a NetworkAnswer) bytes(id, contentType string) (string, error) {
	if a.Status == 0 {
		return "", nil
	}
	if a.Echo == "other" {
		id = "0123456789abcdef0123456789abcdef"
	}
	body := strings.ReplaceAll(a.Body, "$PROTOCOL", strconv.FormatUint(uint64(protocol.Number), 10))
	if a.Status != http.StatusOK || contentType != "application/proto" {
		contentType = "application/json"
	} else {
		var m plimsollv1.DescribeResponse
		if err := protojson.Unmarshal([]byte(body), &m); err != nil {
			return "", err
		}
		b, err := proto.Marshal(&m)
		if err != nil {
			return "", err
		}
		body = string(b)
	}
	mark := ""
	if a.Mark != "" {
		mark = protocol.NotDispatchedHeader + ": " + a.Mark + "\r\n"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: %s\r\n%s: %s\r\n%sConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		a.Status, http.StatusText(a.Status), contentType, protocol.RequestIDHeader, id, mark, len(body)+a.Missing, body), nil
}
