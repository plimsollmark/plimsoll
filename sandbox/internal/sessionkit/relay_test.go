package sessionkit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stuckRelay is a relay that reported its identity and then stopped reading: a
// write to its stdin blocks until Close, as a full pipe or a stalled stream does.
type stuckRelay struct {
	inR    *io.PipeReader
	inW    *io.PipeWriter
	outR   *io.PipeReader
	outW   *io.PipeWriter
	closed chan struct{}
	once   sync.Once
}

func newStuckRelay() *stuckRelay {
	a := &stuckRelay{closed: make(chan struct{})}
	a.inR, a.inW = io.Pipe()
	a.outR, a.outW = io.Pipe()
	return a
}

func (a *stuckRelay) Stdin() io.Writer  { return a.inW }
func (a *stuckRelay) Stdout() io.Reader { return a.outR }
func (a *stuckRelay) Close() {
	a.once.Do(func() {
		close(a.closed)
		_ = a.inR.CloseWithError(io.ErrClosedPipe)
		_ = a.outR.CloseWithError(io.ErrClosedPipe)
	})
}

// launched is a launcher that reports the interpreter it was asked to start.
func launched(_ context.Context, _ []string, env map[string]string, _ []byte, _, _ int) (ExecResult, error) {
	return ExecResult{Stdout: launchedID(strings.TrimPrefix(env["PLIMSOLL_INTERP_DIR"], interpRoot)), Exited: true}, nil
}

func launchedID(lang string) string { return "7:1:" + argvHex(mustInterpArgv(lang)) }

// readyFrame is the line a relay started as argv prints first.
func readyFrame(argv []string) string { return `{"ready":"8:1:` + argvHex(argv) + `"}` }

// A relay that stops reading must not hold a cell past its deadline: the request
// write blocks, and only the deadline can end the call. The write that blocks is the
// prepare's, so the code was never sent: ErrUnsent, a refusal, not a timed-out cell
// (v0.15.0 review, L3).
func TestRelayedCellBlockedWriteTimesOut(t *testing.T) {
	att := newStuckRelay()
	attach := func(argv []string, _ map[string]string) (Attached, error) {
		go func() { _, _ = fmt.Fprintln(att.outW, readyFrame(argv)) }()
		return att, nil
	}
	var in Interpreters
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	out, err := in.RunRelayed(ctx, launched, attach, Cell{Language: "python", Code: "1", Work: "/work", OutCap: 1 << 10, ErrCap: 1 << 10})
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the cell took %v against a 200ms deadline", took)
	}
	if !errors.Is(err, ErrUnsent) || out.TimedOut {
		t.Fatalf("outcome %+v, err %v: want ErrUnsent, the code never sent", out, err)
	}
	select {
	case <-att.closed:
	default:
		t.Fatal("the relay was not let go after the deadline")
	}
	if keep := in.Keep(nil); len(keep) != 0 {
		t.Fatalf("the sweep would still keep %v", keep)
	}
}

// After a cell ends on its deadline nobody reads the relay's frames again; a relay
// that keeps writing must not strand the goroutine that reads it.
func TestRelayReaderExitsAfterClose(t *testing.T) {
	before := runtime.NumGoroutine()
	att := newStuckRelay()
	attach := func(argv []string, _ map[string]string) (Attached, error) {
		go func() {
			_, _ = fmt.Fprintln(att.outW, readyFrame(argv))
			sc := bufio.NewScanner(att.inR)
			for sc.Scan() {
				var req relayRequest
				_ = json.Unmarshal(sc.Bytes(), &req)
				if req.Code == nil {
					_, _ = fmt.Fprintf(att.outW, "{\"n\":%q,\"prepared\":true}\n", req.Nonce)
					continue
				}
				// Far more output frames than the reader's buffer, and never a done frame.
				for i := 0; i < 1000; i++ {
					if _, err := fmt.Fprintf(att.outW, "{\"n\":%q,\"o\":\"eA==\"}\n", req.Nonce); err != nil {
						return
					}
				}
			}
			<-att.closed
		}()
		return att, nil
	}
	var in Interpreters
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if out, err := in.RunRelayed(ctx, launched, attach, Cell{Language: "python", Code: "1", Work: "/work", OutCap: 1 << 10, ErrCap: 1 << 10}); err != nil || !out.TimedOut {
		t.Fatalf("outcome %+v, err %v: want a timed-out cell", out, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines left behind (%d before):\n%s", runtime.NumGoroutine()-before, before, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// relayRequest is a request line as the relay reads it: a prepare carries files and
// no code, a run carries code.
type relayRequest struct {
	Nonce string  `json:"nonce"`
	Code  *string `json:"code"`
}

// scriptedRelay answers the nth request line (prepares and runs both count) with the
// frames answer gives it; "%N" in a frame is replaced by the request's nonce. Every
// relay it starts counts its run requests in runs.
func scriptedRelay(runs *atomic.Int64, answer func(n int, run bool) []string) AttachFunc {
	return func(argv []string, _ map[string]string) (Attached, error) {
		a := newStuckRelay()
		go func() {
			_, _ = fmt.Fprintln(a.outW, readyFrame(argv))
			sc := bufio.NewScanner(a.inR)
			sc.Buffer(make([]byte, 1<<16), 1<<20)
			for n := 0; sc.Scan(); n++ {
				var req relayRequest
				if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
					return
				}
				if req.Code != nil && runs != nil {
					runs.Add(1)
				}
				for _, f := range answer(n, req.Code != nil) {
					if _, err := fmt.Fprintln(a.outW, strings.ReplaceAll(f, "%N", req.Nonce)); err != nil {
						return
					}
				}
			}
		}()
		return a, nil
	}
}

// honest answers as a working relay does: prepared, then the cell's output and done.
func honest(_ int, run bool) []string {
	if !run {
		return []string{`{"n":"%N","prepared":true}`}
	}
	return []string{`{"n":"%N","o":"Mgo="}`, `{"n":"%N","done":0}`}
}

var plainCell = Cell{Language: "python", Code: "2", Work: "/work", OutCap: 1 << 10, ErrCap: 1 << 10}

// A cell whose files the relay could not write is an error naming the file and the
// errno, since its code never ran; the relay's own text never reaches it. A fresh
// interpreter that cell started is reported by the next cell that answers.
func TestRelayedCellFilesFailed(t *testing.T) {
	for _, c := range []struct{ frame, want string }{
		{`{"n":"%N","done":3,"file":1,"errno":"EISDIR"}`, "file 2 of 2: EISDIR"},
		{`{"n":"%N","done":3,"file":7,"errno":"EISDIR"}`, "a file: EISDIR"},
		{`{"n":"%N","done":3,"file":0,"errno":"E; the code ran"}`, "file 1 of 2: an unnamed error"},
	} {
		var in Interpreters
		var runs atomic.Int64
		attach := scriptedRelay(&runs, func(n int, run bool) []string {
			if n == 0 {
				return []string{c.frame}
			}
			return honest(n, run)
		})
		cell := Cell{Language: "python", Code: "1", Work: "/work", OutCap: 1 << 10, ErrCap: 1 << 10,
			Files: []File{{Path: "a", Content: "1"}, {Path: "d", Content: "2"}}}
		_, err := in.RunRelayed(context.Background(), launched, attach, cell)
		if !errors.Is(err, ErrFiles) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "did not run") {
			t.Fatalf("frame %s: err %v; want ErrFiles saying %q", c.frame, err, c.want)
		}
		if runs.Load() != 0 {
			t.Fatalf("frame %s: the code was sent although the prepare refused it", c.frame)
		}
		out, err := in.RunRelayed(context.Background(), launched, attach, plainCell)
		if err != nil || !out.Started || out.Stdout != "2\n" {
			t.Fatalf("the cell after: %+v, %v; want it to report the interpreter the failed cell started", out, err)
		}
		out, err = in.RunRelayed(context.Background(), launched, attach, plainCell)
		if err != nil || out.Started {
			t.Fatalf("the cell after that: %+v, %v; want the same interpreter, not reported again", out, err)
		}
	}
}

// Code of the session can write frames into the relay's stdout. After the code was
// sent, no frame may turn the call into a refusal (an error the session maps to
// "nothing ran") or make the provider send the code again: each forgery below ends
// in an interpreter that ended, with the result unknown, and one send.
func TestRelayedCellForgedFramesAfterTheCodeWasSent(t *testing.T) {
	for _, forged := range []string{
		`{"n":"%N","done":3,"file":0,"errno":"EIO"}`, // files failed: would be "did not run"
		`{"n":"%N","done":75}`,                       // no interpreter: would send the code again
		`{"done":0}`,                                 // another cell's done, or none
		`{"n":"0123","o":"Zm9yZ2VkCg=="}`,            // output of another cell
	} {
		var in Interpreters
		var runs atomic.Int64
		attach := scriptedRelay(&runs, func(n int, run bool) []string {
			if !run {
				return []string{`{"n":"%N","prepared":true}`}
			}
			return []string{forged, `{"n":"%N","done":0}`}
		})
		out, err := in.RunRelayed(context.Background(), launched, attach, plainCell)
		if err != nil {
			t.Fatalf("forged %s: err %v; want an answered cell whose result is unknown, never a refusal", forged, err)
		}
		if !out.Ended || !out.Raised {
			t.Fatalf("forged %s: outcome %+v; want the interpreter ended, the result unknown", forged, out)
		}
		attackMarkerSeen(t, int(runs.Load()), "the code's send, after which the forged frame came")
		if n := runs.Load(); n != 1 {
			t.Fatalf("forged %s: the code was sent %d times", forged, n)
		}
		if keep := in.Keep(nil); len(keep) != 0 {
			t.Fatalf("forged %s: the sweep would still keep %v", forged, keep)
		}
	}
}

// A stream that passed its cap is said to be cut in a frame of its own, when it happens: a
// cell that then runs to its deadline gets no done, and its result still says so.
func TestRelayedCellCutBeforeItsDeadlineSaysSo(t *testing.T) {
	for _, stream := range []string{"o", "e"} {
		var in Interpreters
		attach := scriptedRelay(nil, func(_ int, run bool) []string {
			if !run {
				return []string{`{"n":"%N","prepared":true}`}
			}
			return []string{`{"n":"%N","cut":"` + stream + `"}`, `{"n":"%N","o":"Mgo="}`}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		out, err := in.RunRelayed(ctx, launched, attach, plainCell)
		cancel()
		if err != nil || !out.TimedOut || out.Stdout != "2\n" || out.StdoutTruncated != (stream == "o") || out.StderrTruncated != (stream == "e") {
			t.Errorf("a cell cut on %q before its deadline: %+v, %v; want timed out with that stream alone cut", stream, out, err)
		}
	}
}

// A cut frame that is in the queue when the cell's deadline has passed still counts: the
// two are ready together, and the answer must not depend on which one a select takes.
func TestRelayTakesQueuedFramesBeforeItAnswersTheDeadline(t *testing.T) {
	t.Parallel()
	const trials = 400
	lost := 0
	for range trials {
		a := newStuckRelay()
		argv := RelayArgv("python", "/work")
		go func() { _, _ = fmt.Fprintln(a.outW, readyFrame(argv)) }()
		r, err := startRelay(context.Background(), func([]string, map[string]string) (Attached, error) { return a, nil }, argv)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = fmt.Fprintln(a.outW, `{"n":"N","cut":"o"}`) }()
		for len(r.frames) == 0 {
			time.Sleep(50 * time.Microsecond)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, _, err := r.run(ctx, "N", "1", 10, 10)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a cell whose deadline had passed: %v; want the deadline's error", err)
		}
		if !res.StdoutTruncated {
			lost++
		}
		r.close()
	}
	if lost > 0 {
		t.Errorf("a cut frame queued before the deadline passed: %d of %d results did not say cut", lost, trials)
	}
}

// A frame written into the relay's stdout between calls (a timer of an earlier cell)
// must not be read as the next cell's answer.
func TestRelayedCellIgnoresAFrameLeftBetweenCalls(t *testing.T) {
	var in Interpreters
	var runs atomic.Int64
	attach := scriptedRelay(&runs, func(n int, run bool) []string {
		if run && n == 1 {
			// The first cell's answer, then a stale done that arrives before the next cell.
			return []string{`{"n":"%N","o":"MQo="}`, `{"n":"%N","done":0}`, `{"done":1}`, `{"n":"%N","done":1}`}
		}
		return honest(n, run)
	})
	if out, err := in.RunRelayed(context.Background(), launched, attach, Cell{Language: "python", Code: "1", Work: "/work", OutCap: 1 << 10, ErrCap: 1 << 10}); err != nil || out.Stdout != "1\n" {
		t.Fatalf("first cell: %+v, %v", out, err)
	}
	// fixed-wait: 50 ms stands for "the stale frames have reached the reader"; not shown safe: if they have not, the next call does not meet them
	time.Sleep(50 * time.Millisecond) // the stale frames reach the reader
	out, err := in.RunRelayed(context.Background(), launched, attach, plainCell)
	if err != nil || out.Stdout != "2\n" || out.Raised || out.ExitCode != 0 {
		t.Fatalf("second cell: %+v, %v; want its own answer, not a frame left before it", out, err)
	}
}

// A relay that dies in the prepare has not been sent the code: the cell is refused
// as an interpreter that could not start (the session marks that not dispatched),
// and a relay that answers no interpreter twice is the same.
func TestRelayedCellPrepareFailuresSendNoCode(t *testing.T) {
	for name, answer := range map[string]func(int, bool) []string{
		"out of turn":    func(int, bool) []string { return []string{`{"n":"other","prepared":true}`} },
		"no interpreter": func(int, bool) []string { return []string{`{"n":"%N","done":75}`} },
	} {
		var in Interpreters
		var runs atomic.Int64
		_, err := in.RunRelayed(context.Background(), launched, scriptedRelay(&runs, answer), plainCell)
		if !errors.Is(err, ErrLaunch) {
			t.Fatalf("%s: err %v; want ErrLaunch", name, err)
		}
		if runs.Load() != 0 {
			t.Fatalf("%s: the code was sent", name)
		}
	}
}

// A cell in a language its environment does not state is ErrNoInterpreter before
// anything starts; one in a stated language whose launch fails, as a refused docker
// exec reports (exit 1) or an identity check that cannot run, is ErrLaunch and never
// ErrNoInterpreter: only the environment's statement says the image cannot run it.
func TestRelayedCellUnstatedLanguageIsNoInterpreterAndAFailedLaunchIsNot(t *testing.T) {
	var launches atomic.Int64
	counted := func(ctx context.Context, argv []string, env map[string]string, stdin []byte, outCap, errCap int) (ExecResult, error) {
		launches.Add(1)
		return launched(ctx, argv, env, stdin, outCap, errCap)
	}
	unstated := plainCell
	unstated.Stated = []string{"javascript"}
	var in Interpreters
	_, err := in.RunRelayed(context.Background(), counted, scriptedRelay(nil, honest), unstated)
	if !errors.Is(err, ErrNoInterpreter) || errors.Is(err, ErrLaunch) || launches.Load() != 0 {
		t.Fatalf("an unstated language: err %v after %d launches; want ErrNoInterpreter before any", err, launches.Load())
	}
	// The refusal says why, in plimsoll's words only (release-66): what the image runs,
	// and the program it lacks. Before, a reader was told the interpreter could not start.
	const why = "the sandbox runs no interpreter for the language: the session's image is stated to run javascript, not python: a python cell needs python3 in the image, which plimsoll's startup check did not show there"
	if err.Error() != why {
		t.Fatalf("an unstated language reads %q; want %q", err, why)
	}

	stated := plainCell
	stated.Stated = []string{"javascript", "python"}
	refusedExec := func(context.Context, []string, map[string]string, []byte, int, int) (ExecResult, error) {
		return ExecResult{Exited: true, ExitCode: 1, Stderr: "Error response from daemon"}, nil
	}
	checkCannotRun := Interpreters{Checker: func(context.Context, []string, map[string]string, []byte, int, int) (ExecResult, error) {
		return ExecResult{}, errors.New("docker exec could not start")
	}}
	for name, run := range map[string]func() error{
		"a refused launch": func() error {
			var in Interpreters
			_, err := in.RunRelayed(context.Background(), refusedExec, scriptedRelay(nil, honest), stated)
			return err
		},
		"an identity check that cannot run": func() error {
			_, err := checkCannotRun.RunRelayed(context.Background(), launched, scriptedRelay(nil, honest), stated)
			return err
		},
	} {
		if err := run(); !errors.Is(err, ErrLaunch) || errors.Is(err, ErrNoInterpreter) {
			t.Fatalf("%s in a stated language: err %v; want ErrLaunch, not ErrNoInterpreter", name, err)
		}
	}
}

// An identity the provider's check does not confirm refuses the cell before any code
// is sent: the launcher's (interp) and the relay's alike.
func TestRelayedCellUnconfirmedIdentitySendsNoCode(t *testing.T) {
	for _, refuse := range []string{"interp:", "relay:"} {
		var runs atomic.Int64
		var checked []string
		in := Interpreters{Checker: func(_ context.Context, argv []string, _ map[string]string, _ []byte, _, _ int) (ExecResult, error) {
			id := argv[len(argv)-1]
			checked = append(checked, id)
			if strings.HasPrefix(id, refuse) {
				return ExecResult{Exited: true, ExitCode: 1}, nil
			}
			return ExecResult{Exited: true}, nil
		}}
		_, err := in.RunRelayed(context.Background(), launched, scriptedRelay(&runs, honest), plainCell)
		if !errors.Is(err, ErrLaunch) {
			t.Fatalf("%s refused: err %v; want ErrLaunch", refuse, err)
		}
		if runs.Load() != 0 {
			t.Fatalf("%s refused: the code was sent", refuse)
		}
		if keep := in.Keep(nil); len(keep) != 0 {
			t.Fatalf("%s refused: the sweep would keep %v", refuse, keep)
		}
		if want := []string{"interp:" + launchedID(plainCell.Language), "relay:8:1:" + argvHex(RelayArgv(plainCell.Language, plainCell.Work))}; refuse == "relay:" && strings.Join(checked, ",") != strings.Join(want, ",") {
			t.Fatalf("checked %v, want %v", checked, want)
		}
	}
}

// A reported identity must be the program plimsoll started, whatever the provider's
// check says about it being live: a launcher naming a decoy and a relay naming the
// container's init (which also has parent 0) refuse the cell before any code is sent
// (v0.15.0 review, L1).
func TestReportedIdentityMustBeTheProgramStarted(t *testing.T) {
	confirmAll := func(context.Context, []string, map[string]string, []byte, int, int) (ExecResult, error) {
		return ExecResult{Exited: true}, nil
	}
	decoy := func(context.Context, []string, map[string]string, []byte, int, int) (ExecResult, error) {
		return ExecResult{Stdout: "7:1:" + argvHex([]string{"sleep", "600"}), Exited: true}, nil
	}
	var runs atomic.Int64
	in := Interpreters{Checker: confirmAll}
	if _, err := in.RunRelayed(context.Background(), decoy, scriptedRelay(&runs, honest), plainCell); !errors.Is(err, ErrLaunch) || runs.Load() != 0 {
		t.Fatalf("a launcher naming a decoy: err %v, runs %d; want ErrLaunch and no code sent", err, runs.Load())
	}
	initRelay := func([]string, map[string]string) (Attached, error) {
		a := newStuckRelay()
		go func() {
			_, _ = fmt.Fprintln(a.outW, `{"ready":"1:1:`+argvHex([]string{"/sbin/docker-init", "--", "sleep", "infinity"})+`"}`)
		}()
		return a, nil
	}
	in = Interpreters{Checker: confirmAll}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := in.RunRelayed(ctx, launched, initRelay, plainCell); !errors.Is(err, ErrLaunch) {
		t.Fatalf("a relay naming the container's init: err %v; want ErrLaunch", err)
	}
	if keep := in.Keep(nil); len(keep) != 0 {
		t.Fatalf("the sweep would keep %v", keep)
	}
}

// A warmed interpreter serves the first cell without a launch or a relay of its own,
// and that cell still reports the interpreter as new, since no cell defined anything
// in it; the next cell does not.
func TestWarmServesTheFirstCellAsNew(t *testing.T) {
	var in Interpreters
	var launches, relays atomic.Int64
	exec := func(ctx context.Context, argv []string, env map[string]string, stdin []byte, outCap, errCap int) (ExecResult, error) {
		launches.Add(1)
		return launched(ctx, argv, env, stdin, outCap, errCap)
	}
	honestRelay := scriptedRelay(nil, honest)
	attach := func(argv []string, env map[string]string) (Attached, error) {
		relays.Add(1)
		return honestRelay(argv, env)
	}
	if err := in.Warm(context.Background(), exec, attach, "python", "/work"); err != nil {
		t.Fatal(err)
	}
	if !in.Attached("python") || in.Attached("javascript") {
		t.Fatalf("attached: python %v, javascript %v; want only python", in.Attached("python"), in.Attached("javascript"))
	}
	out, err := in.RunRelayed(context.Background(), exec, attach, plainCell)
	if err != nil || !out.Started || out.Stdout != "2\n" {
		t.Fatalf("first cell: %+v, %v; want 2, reported as a new interpreter", out, err)
	}
	if launches.Load() != 1 || relays.Load() != 1 {
		t.Fatalf("%d launches and %d relays; want the warmed one of each", launches.Load(), relays.Load())
	}
	if out, err = in.RunRelayed(context.Background(), exec, attach, plainCell); err != nil || out.Started {
		t.Fatalf("second cell: %+v, %v; want the same interpreter, not reported again", out, err)
	}
}

// Warm keeps nothing it cannot confirm: a relay reporting another program leaves no
// interpreter or relay behind, and a relay whose stream ends is no longer attached.
func TestWarmKeepsOnlyWhatItConfirms(t *testing.T) {
	var in Interpreters
	impostor := func(_ []string, env map[string]string) (Attached, error) {
		return scriptedRelay(nil, honest)(RelayArgv("javascript", "/work"), env)
	}
	if err := in.Warm(context.Background(), launched, impostor, "python", "/work"); !errors.Is(err, ErrLaunch) {
		t.Fatalf("err %v; want ErrLaunch for a relay that is not the python relay", err)
	}
	if in.Attached("python") || len(in.Keep(nil)) != 0 {
		t.Fatalf("after a refused warm: attached %v, keep %v; want nothing kept", in.Attached("python"), in.Keep(nil))
	}
	if err := in.Warm(context.Background(), launched, scriptedRelay(nil, honest), "cobol", "/work"); err == nil {
		t.Fatal("an unknown language was warmed")
	}
	var a *stuckRelay
	ending := func(argv []string, _ map[string]string) (Attached, error) {
		a = newStuckRelay()
		go func() { _, _ = fmt.Fprintln(a.outW, readyFrame(argv)) }()
		return a, nil
	}
	if err := in.Warm(context.Background(), launched, ending, "python", "/work"); err != nil {
		t.Fatal(err)
	}
	_ = a.outW.Close()
	for i := 0; in.Attached("python"); i++ {
		if i == 200 {
			t.Fatal("a relay whose stream ended still counts as attached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// attackMarkerSeen is the positive control of an attack-style test of this package (the lint of package
// sandbox, TestHostileTestsAssertAStartMarker, requires a call to it): the attack's own effect was seen,
// so a verdict of "not accepted" cannot mean the attack never ran.
func attackMarkerSeen(t *testing.T, seen int, what string) {
	t.Helper()
	if seen == 0 {
		t.Fatalf("positive control: %s was never observed, so the attack never started", what)
	}
}

// A relay that ends with the cell's output and its done still queued: the cell is answered
// whole, whichever of the two a select would take, and the relay reads as gone, so the
// next cell gets a new one.
func TestRelayTakesQueuedFramesBeforeItAnswersItsEnd(t *testing.T) {
	t.Parallel()
	const trials = 400
	lost, kept := 0, 0
	for range trials {
		a := newStuckRelay()
		argv := RelayArgv("python", "/work")
		go func() { _, _ = fmt.Fprintln(a.outW, readyFrame(argv)) }()
		r, err := startRelay(context.Background(), func([]string, map[string]string) (Attached, error) { return a, nil }, argv)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintln(a.outW, `{"n":"N","o":"Mgo="}`)
		_, _ = fmt.Fprintln(a.outW, `{"n":"N","done":0}`)
		_ = a.outW.Close()
		for len(r.errc) == 0 {
			time.Sleep(50 * time.Microsecond)
		}
		if res, f, err := r.run(context.Background(), "N", "1", 10, 10); err != nil || f.Done == nil || res.Stdout != "2\n" {
			lost++
		}
		if !r.gone() {
			kept++
		}
		r.close()
	}
	if lost > 0 || kept > 0 {
		t.Errorf("a finished cell whose relay then ended: of %d, %d answers lost its output or its end, %d dead relays read as alive", trials, lost, kept)
	}
}
