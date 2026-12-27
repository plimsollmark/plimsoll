package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every call after the token exchange carries the short-lived bearer or a sandbox's own
// credential, and Go's HTTP client quotes an answer it cannot read in its own error. The
// token here starts as none redact.Forms knows, so only its removal by value can
// take it out.
func TestDockerCloudBrokenAnswersHideTheBearer(t *testing.T) {
	t.Parallel()
	const bearer = "opaque-bearer-0123456789"
	vm := dcVM{id: "sb-1"}
	calls := map[string]func(d *DockerCloud, url string) error{
		"connect unary": func(d *DockerCloud, url string) error {
			_, _, _, err := dcConnect{d}.post(context.Background(), url, "application/json", nil, 1<<10)
			return err
		},
		"connect stream": func(d *DockerCloud, url string) error {
			resp, err := dcConnect{d}.stream(context.Background(), url, nil)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			return readConnectFrames(resp.Body, "p", 1<<10, 1<<10, func([]byte) error { return nil })
		},
		"rest": func(d *DockerCloud, url string) error {
			_, err := dcREST{d}.send(context.Background(), http.MethodPost, url, "", nil, nil, 1<<10)
			return err
		},
		"rest endpoint credential": func(d *DockerCloud, url string) error {
			d.access = ""
			_, err := dcREST{d}.send(context.Background(), http.MethodPost, url, bearer, nil, nil, 1<<10)
			return err
		},
		"rest download": func(d *DockerCloud, url string) error {
			d.access, d.restCreds = "", map[string]dcRESTCred{vm.id: {token: bearer, expires: time.Now().Add(time.Hour)}}
			resp, err := dcREST{d}.openDownload(context.Background(), dcVM{id: vm.id, endpoint: url}, []string{"/a"})
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, err = io.ReadAll(resp.Body)
			return err
		},
		"network policy": func(d *DockerCloud, url string) error {
			d.PolicyURL = url
			return d.putNetworkPolicy(context.Background(), vm, nil)
		},
	}
	for name, answer := range map[string]string{
		"a status line":       bearer + "\r\n\r\n",
		"a status code":       "HTTP/1.1 " + bearer + "\r\n\r\n",
		"a header line":       "HTTP/1.1 200 OK\r\n" + bearer + "\r\n\r\n",
		"a transfer encoding": "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + bearer + "\r\n\r\n",
		"a Location":          "HTTP/1.1 302 Found\r\nLocation: http://x/%zz?t=" + bearer + "\r\nContent-Length: 0\r\n\r\n",
		"a trailer line":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + bearer + "\r\n\r\n",
	} {
		for call, send := range calls {
			t.Run(call+"/"+name, func(t *testing.T) {
				t.Parallel()
				d := &DockerCloud{Username: "u", Token: "t", access: bearer, accessExp: time.Now().Add(time.Hour)}
				err := send(d, rawAnswerServer(t, answer))
				if err == nil {
					t.Fatal("a broken answer was taken for a good one")
				}
				if strings.Contains(err.Error(), bearer) || !strings.Contains(err.Error(), "<redacted>") {
					t.Fatalf("the error carries the token, or the answer was not quoted: %v", err)
				}
			})
		}
	}
}

// A refusal's body is quoted in the error, so one that repeats the request's token is
// scrubbed of it whatever its form.
func TestDockerCloudRefusalsHideTheBearer(t *testing.T) {
	t.Parallel()
	const bearer = "opaque-bearer-0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		if strings.HasPrefix(r.URL.Path, "/json") {
			_, _ = io.WriteString(w, `{"code":"internal","message":"refused: `+bearer+`"}`)
			return
		}
		_, _ = io.WriteString(w, "refused: "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}))
	defer srv.Close()
	for _, path := range []string{"", "/json"} {
		vm := dcVM{id: "sb-1", endpoint: srv.URL + path}
		d := &DockerCloud{APIURL: srv.URL + path, PolicyURL: srv.URL + path, access: bearer, accessExp: time.Now().Add(time.Hour),
			restCreds: map[string]dcRESTCred{vm.id: {token: bearer, expires: time.Now().Add(time.Hour)}}}
		files := []File{{Path: "/a", Content: "x"}}
		_, _, connectExec := dcConnect{d}.exec(context.Background(), vm, []string{"true"}, "", 1<<10)
		_, _, connectDownload := dcConnect{d}.download(context.Background(), vm, []string{"/a"})
		_, _, restExec := dcREST{d}.exec(context.Background(), vm, []string{"true"}, "", 1<<10)
		_, _, restDownload := dcREST{d}.download(context.Background(), vm, []string{"/a"})
		for call, err := range map[string]error{
			"connect management": dcConnect{d}.checkCapabilities(context.Background()),
			"connect exec":       connectExec,
			"connect upload":     dcConnect{d}.upload(context.Background(), vm, files),
			"connect download":   connectDownload,
			"rest management":    dcREST{d}.checkCapabilities(context.Background()),
			"rest exec":          restExec,
			"rest upload":        dcREST{d}.upload(context.Background(), vm, files),
			"rest download":      restDownload,
			"network policy":     d.putNetworkPolicy(context.Background(), vm, nil),
		} {
			if err == nil || strings.Contains(err.Error(), bearer) || !strings.Contains(err.Error(), "refused: <redacted>") {
				t.Errorf("%s%s: %v", call, path, err)
			}
		}
	}
}

// A stream's error names the address it was sent to, which the service wrote.
func TestDockerCloudEndpointAddressHidesATokensForm(t *testing.T) {
	t.Parallel()
	const token = "dckr_pat_AAAAbbbbCCCC1111"
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	d := &DockerCloud{access: "opaque-bearer-0123456789", accessExp: time.Now().Add(time.Hour)}
	err := dcConnect{d}.upload(context.Background(), dcVM{id: "sb-1", endpoint: srv.URL + "/" + token}, []File{{Path: "/a"}})
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("the error names the token in the address: %v", err)
	}
}

// The address calls go to is the one that was checked: checking trims it, and a space left on
// it made Go's own error quote it whole, or a call to another path.
func TestDockerCloudUsesTheEndpointAddressItChecked(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.HTTP = &http.Client{Transport: &leafEdit{name: "uri", token: f.srv.URL + "/ep ", names: map[string]bool{}}}
		if _, err := d.RunProject(context.Background(), ProjectRequest{Files: []File{{Path: "main.mjs", Content: "1"}}, Steps: []string{"node main.mjs"}}); err != nil {
			t.Fatal(err)
		}
	})
}

// The REST API's download is parts of one body, and Go's multipart reader quotes a line of
// it that it cannot read.
func TestDockerCloudBrokenPartsHideATokensForm(t *testing.T) {
	t.Parallel()
	const token = "dckr_pat_AAAAbbbbCCCC1111"
	d := &DockerCloud{restCreds: map[string]dcRESTCred{"sb-1": {token: "opaque-credential-0123", expires: time.Now().Add(time.Hour)}}}
	url := rawAnswerServer(t, "HTTP/1.1 200 OK\r\nContent-Type: multipart/mixed; boundary=b\r\nConnection: close\r\n\r\n"+
		"--b\r\n"+token+"\r\n\r\n{}\r\n--b--\r\n")
	_, _, err := dcREST{d}.download(context.Background(), dcVM{id: "sb-1", endpoint: url}, []string{"/a"})
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "<redacted>") {
		t.Fatalf("the error carries the token, or the line was not quoted: %v", err)
	}
}

// The scrubbed error keeps what callers read from the client's own: a request that never
// left, a context that ended, and the end of a body.
func TestDockerCloudScrubbedErrorsKeepTheirCause(t *testing.T) {
	t.Parallel()
	d := &DockerCloud{Username: "u", Token: "t", access: "opaque-bearer-0123456789", accessExp: time.Now().Add(time.Hour)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	_ = l.Close()
	_, _, _, err = dcConnect{d}.post(context.Background(), closed, "application/json", nil, 1)
	if !requestNeverLeft(err) {
		t.Fatalf("a refused connection does not read as a request that never left: %v", err)
	}
	paths := []string{"/" + strings.Repeat("a", 600)}
	d.restCreds = map[string]dcRESTCred{"sb-1": {token: "opaque-credential-0123", expires: time.Now().Add(time.Hour)}}
	_, err = dcREST{d}.openDownload(context.Background(), dcVM{id: "sb-1", endpoint: closed}, paths)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("the paths asked for pushed the cause out of the error: %v", err)
	}
	cut := rawAnswerServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort")
	if _, _, _, err = (dcConnect{d}).post(context.Background(), cut, "application/json", nil, 99); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a cut body does not match io.ErrUnexpectedEOF: %v", err)
	}
}

// Go's HTTP client writes bytes a server sends after a whole answer to the standard
// logger, which plimsolld's log takes, when it kept the connection. The token exchange
// closes its own, so an answer followed by the request's body puts no token there.
func TestDockerCloudExchangeLogsNoToken(t *testing.T) { // not parallel: it takes the standard logger's output
	const token = "legacy-1111-2222-no-prefix"
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hungUp := make(chan struct{})
	go func() {
		defer close(hungUp)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(req.Body)
		_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno"+string(body))
		// The client hangs up once it has read the answer, after it logged if it did.
		_, _ = io.Copy(io.Discard, r)
	}()
	d := &DockerCloud{Username: "u", Token: token, AuthURL: "http://" + l.Addr().String(), HTTP: &http.Client{Transport: &http.Transport{}}}
	if _, err := d.bearer(context.Background()); !dcCodeIs(err, "unauthenticated") {
		t.Fatalf("the refusal was not read: %v", err)
	}
	<-hungUp
	if strings.Contains(logged.String(), token) {
		t.Fatalf("the standard logger was given the token: %s", logged.String())
	}
}

// leafEdit replaces values (strings and numbers) of the JSON in Docker Cloud's answers with
// a token: the at-th, counted over every answer in the order received, or, when name is
// set, every one of the fields called name.
type leafEdit struct {
	at, seen int
	name     string
	token    string
	where    string          // the last value replaced
	names    map[string]bool // every field name seen
}

func (e *leafEdit) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil || strings.Contains(r.URL.Path, "/auth/token") {
		return resp, err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	var out []byte
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/connect+json") {
		for len(b) >= 5 {
			n := 5 + int(binary.BigEndian.Uint32(b[1:5]))
			frame := e.edit(r.URL.Path, b[5:n])
			out = append(out, b[0])
			out = binary.BigEndian.AppendUint32(out, uint32(len(frame)))
			out = append(out, frame...)
			b = b[n:]
		}
	} else { // JSON, or parts with JSON lines in them
		lines := bytes.Split(b, []byte("\r\n"))
		for i := range lines {
			lines[i] = e.edit(r.URL.Path, lines[i])
		}
		out = bytes.Join(lines, []byte("\r\n"))
	}
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(out)), int64(len(out))
	resp.Header.Del("Content-Length")
	return resp, nil
}

func (e *leafEdit) edit(path string, doc []byte) []byte {
	var v any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return doc
	}
	hit := false
	var walk func(at, name string, v any) any
	walk = func(at, name string, v any) any {
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v[k] = walk(at+"."+k, k, v[k])
			}
		case []any:
			for i := range v {
				v[i] = walk(at+"[]", name, v[i])
			}
		case string, json.Number:
			e.seen++
			e.names[name] = true
			if e.name == "" && e.seen-1 == e.at || e.name != "" && e.name == name {
				hit, e.where = true, at
				return e.token
			}
		}
		return v
	}
	v = walk(path, "", v)
	if !hit {
		return doc
	}
	b, _ := json.Marshal(v)
	return b
}

// No value a service's answer holds puts a token into a run's error or the log: every
// string and number of every answer of a run is replaced by one in turn, on both APIs, and
// then every field of one name at once, since a value one answer holds is read again from
// the next.
func TestDockerCloudNoAnswerFieldPutsATokenInAnError(t *testing.T) { // not parallel: it takes slog's default
	const token = "dckr_pat_AAAAbbbbCCCC1111"
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(old)
		if strings.Contains(logged.String(), token) {
			t.Errorf("the log holds the token:\n%s", logged.String())
		}
	})
	eachDCAPI(t, func(t *testing.T, api string) {
		var failed atomic.Int32
		run := func(t *testing.T, e *leafEdit) {
			f := newDCFakeAPI(t, api)
			f.files = map[string][]byte{"/tmp/plimsoll-project/out/result.txt": []byte("artifact")}
			d := f.provider()
			e.token, e.names, d.HTTP = token, map[string]bool{}, &http.Client{Transport: e}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			res, err := d.RunProject(ctx, ProjectRequest{
				Files:     []File{{Path: "main.mjs", Content: "1"}},
				Steps:     []string{"node main.mjs"},
				Artifacts: []string{"out/result.txt"},
			})
			if err != nil {
				failed.Add(1)
				if strings.Contains(err.Error(), token) {
					t.Errorf("%s: %v", e.where, err)
				}
			}
			if strings.Contains(res.Detail, token) {
				t.Errorf("%s: detail %q", e.where, res.Detail)
			}
		}
		whole := &leafEdit{at: -1}
		run(t, whole)
		if failed.Load() != 0 || whole.seen < 20 || !whole.names["mode"] || !whole.names["memoryMib"] || !whole.names["path"] {
			t.Fatalf("a run with nothing replaced failed, or its answers were not read: %d values, fields %v", whole.seen, whole.names)
		}
		t.Run("replaced", func(t *testing.T) {
			edits := make([]*leafEdit, whole.seen)
			for at := range edits {
				edits[at] = &leafEdit{at: at}
			}
			for name := range whole.names {
				edits = append(edits, &leafEdit{name: name})
			}
			for _, e := range edits {
				t.Run(fmt.Sprintf("%d%s", e.at, e.name), func(t *testing.T) {
					t.Parallel()
					if run(t, e); e.where == "" {
						t.Error("nothing was replaced")
					}
				})
			}
		})
		if failed.Load() < 20 {
			t.Errorf("only %d of the runs failed: the replacing does not reach what the provider reads", failed.Load())
		}

		// The networks a grant run's policy allows, which a run without one never quotes.
		f := newDCFakeAPI(t, api)
		f.policyAllow = []string{token}
		if err := f.provider().verifyEgress(context.Background(), dcVM{id: "sb-1"}, []string{"guard.example.com:443"}); err == nil || strings.Contains(err.Error(), token) {
			t.Errorf("an allowed network that is not the guard's: %v", err)
		}
	})
}
