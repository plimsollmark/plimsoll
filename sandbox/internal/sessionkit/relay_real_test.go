package sessionkit

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// realRelay is relay.js on the machine's node beside an interpreter the test plays: the
// test holds the two FIFOs' write ends and listens on the control socket.
type realRelay struct {
	t        *testing.T
	in       *json.Encoder
	frames   chan frame
	server   net.Listener
	out, err *os.File
}

func startRealRelay(t *testing.T) *realRelay {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH: relay.js cannot run here")
	}
	dir, err := os.MkdirTemp("", "relay") // short: a Unix socket's path is limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &realRelay{t: t, frames: make(chan frame, 1024)}
	fifo := func(name string) *os.File {
		p := filepath.Join(dir, name)
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0) // as launch.sh opens it, which never waits
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	r.out, r.err = fifo("out"), fifo("err")
	if r.server, err = net.Listen("unix", filepath.Join(dir, "ctl.sock")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.server.Close() })
	cmd := exec.Command(path, "-e", relayJS, dir, dir)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{})
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-read; _ = cmd.Wait() })
	go func() {
		defer close(read)
		for sc := bufio.NewScanner(out); sc.Scan(); {
			var f frame
			if json.Unmarshal(sc.Bytes(), &f) == nil {
				r.frames <- f
			}
		}
	}()
	r.in = json.NewEncoder(in)
	r.until(func(f frame) bool { return f.Ready != "" })
	return r
}

// until returns the first frame want accepts, with every byte of standard output the
// frames up to it carried.
func (r *realRelay) until(want func(frame) bool) (frame, string) {
	r.t.Helper()
	var out strings.Builder
	limit := time.After(30 * time.Second)
	for {
		select {
		case f := <-r.frames:
			b, err := base64.StdEncoding.DecodeString(f.O)
			if err != nil {
				r.t.Fatal(err)
			}
			out.Write(b)
			if want(f) {
				return f, out.String()
			}
		case <-limit:
			r.t.Fatalf("the relay sent no such frame within 30 seconds (output so far %q)", out.String())
		}
	}
}

// cell starts a cell and returns the interpreter's end of its connection, once the
// interpreter has its code and has written its start markers.
func (r *realRelay) cell(nonce string) net.Conn {
	r.t.Helper()
	send := func(v any) {
		if err := r.in.Encode(v); err != nil {
			r.t.Fatal(err)
		}
	}
	send(map[string]any{"nonce": nonce, "files": []File{}})
	conn, err := r.server.Accept()
	if err != nil {
		r.t.Fatal(err)
	}
	r.until(func(f frame) bool { return f.Prepared })
	send(map[string]any{"nonce": nonce, "code": "1"})
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		r.t.Fatal(err)
	}
	r.write(r.out, cellMarker("start", nonce))
	r.write(r.err, cellMarker("start", nonce))
	return conn
}

func (r *realRelay) write(f *os.File, s string) {
	r.t.Helper()
	if _, err := f.WriteString(s); err != nil {
		r.t.Fatal(err)
	}
}

func cellMarker(kind, nonce string) string { return "\x00plimsoll-cell-" + kind + "-" + nonce + "\x00" }

func isDone(f frame) bool { return f.Done != nil }

func holds(f frame, streams string) bool { return f.Held != nil && *f.Held == streams }

// The end marker never reaches the caller, wherever two reads split it, and the output
// before it always does. The relay says it is holding bytes back once it has read the
// first part, which is when the test writes the rest.
func TestRelayEndMarkerSplitAtAnyByteStaysOut(t *testing.T) {
	t.Parallel()
	r := startRealRelay(t)
	const nonce = "00112233445566778899aabbccddeeff"
	end := cellMarker("end", nonce)
	for split := 1; split < len(end); split++ {
		conn := r.cell(nonce)
		// The output ends with a beginning of the marker of its own.
		r.write(r.out, "tail\x00plim"+end[:split])
		_, first := r.until(func(f frame) bool { return holds(f, "o") })
		r.write(r.out, end[split:])
		r.write(r.err, end)
		if _, err := conn.Write([]byte(`{"status":"ok","lost":""}` + "\n")); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		done, rest := r.until(isDone)
		if got := first + rest; got != "tail\x00plim" || done.OT || done.ET || *done.Done != cellRan {
			t.Errorf("split after %d bytes: output %q, done %d, cut %v/%v; want tail\\x00plim, whole", split, got, *done.Done, done.OT, done.ET)
		}
	}
}

// Output arrives as it is written, not when the cell ends: a deadline kills the relay with
// whatever it holds. Only an ending that begins the end marker waits, and the relay says so.
func TestRelaySendsOutputAsItArrives(t *testing.T) {
	t.Parallel()
	r := startRealRelay(t)
	r.cell("n")
	r.write(r.out, "a")
	if _, got := r.until(func(f frame) bool { return f.O != "" }); got != "a" {
		t.Fatalf("the relay sent %q; want a", got)
	}
	r.write(r.out, "b\x00")
	if _, got := r.until(func(f frame) bool { return holds(f, "o") }); got != "b" {
		t.Fatalf("the relay sent %q before it said it held a byte back; want b", got)
	}
	r.write(r.out, "c")
	if _, got := r.until(func(f frame) bool { return holds(f, "") }); got != "\x00c" {
		t.Fatalf("the relay sent %q before it said it held nothing; want \\x00c", got)
	}
}

// An interpreter that ends without a reply is answered as soon as both its streams ended,
// with every byte they carried; the 2 s wait is for a stream something else still holds.
func TestRelayAnswersADeadInterpreterAtTheEndOfItsStreams(t *testing.T) {
	t.Parallel()
	r := startRealRelay(t)
	conn := r.cell("n")
	r.write(r.out, "last words\x00plimsoll")
	start := time.Now()
	_ = conn.Close()
	_, _ = r.out.Close(), r.err.Close()
	done, got := r.until(isDone)
	if *done.Done != cellEnded || got != "last words\x00plimsoll" || done.OT {
		t.Errorf("done %d, output %q, cut %v; want %d and every byte", *done.Done, got, done.OT, cellEnded)
	}
	if took := time.Since(start); took >= 2*time.Second {
		t.Errorf("the answer took %v: the relay waited for markers a dead interpreter cannot write", took)
	}
}

// A result whose end marker never came is cut when the interpreter answered, since it writes
// the marker before it answers; not when the interpreter ended, which its own status says. A
// stream the interpreter says a write failed on is cut though its marker came; a reply that
// says nothing of failed writes, or not in a string, marks none ("undefined" has an e in it).
func TestRelaySaysAnUnseenEndIsCut(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reply      string
		outEnds, errEnds bool
		status           int
		out, err         bool
	}{
		{"ran, no marker on stdout", `{"status":"ok","lost":""}`, false, true, cellRan, true, false},
		{"raised, no marker on stderr", `{"status":"error","lost":""}`, true, false, cellRaised, false, true},
		{"ended, no marker", "", false, false, cellEnded, false, false},
		{"ran, both markers", `{"status":"ok","lost":""}`, true, true, cellRan, false, false},
		{"ran, both markers, a failed write on stdout", `{"status":"ok","lost":"o"}`, true, true, cellRan, true, false},
		{"raised, both markers, failed writes on both", `{"status":"error","lost":"oe"}`, true, true, cellRaised, true, true},
		{"ran, both markers, a reply with no word on failed writes", `{"status":"ok"}`, true, true, cellRan, false, false},
		{"ran, both markers, a reply whose word on failed writes is no string", `{"status":"ok","lost":true}`, true, true, cellRan, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := startRealRelay(t)
			conn := r.cell("n")
			r.write(r.out, "some")
			if tc.outEnds {
				r.write(r.out, cellMarker("end", "n"))
			}
			if tc.errEnds {
				r.write(r.err, cellMarker("end", "n"))
			}
			if _, err := conn.Write([]byte(tc.reply)); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			done, got := r.until(isDone)
			if *done.Done != tc.status || got != "some" || done.OT != tc.out || done.ET != tc.err {
				t.Errorf("done %d, output %q, cut %v/%v; want %d, some, cut %v/%v", *done.Done, got, done.OT, done.ET, tc.status, tc.out, tc.err)
			}
		})
	}
}
