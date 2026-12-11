package runnerwire

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestForgedFramesWrittenToTheRunnersStdoutNeverBeatTheAuthenticatedReport is the live forgery test the
// report's authentication has been missing (idea I93, from the positive-controls job of 2026-12-06).
// In a sandbox the runner makes itself non-dumpable, so a step cannot open its stdout at all (the open is
// refused with EACCES under runc and runsc, measured 2026-12-06), and the docker test of a guest forging
// the report only ever met that refusal. The authentication is the claim of this package: with the wall
// open, a writer can put any bytes in the runner's output and the host still takes the honest report.
//
// The harness opens the wall for the writer by construction: the runner's stdout is a pipe the test made,
// and the writer, a goroutine of this test, holds the pipe's write end too, which is the capability a step
// would have if its open were allowed. The runner is the real one (the committed native helper, started as
// runnerCommand starts it), running a real plan whose honest report is a step that exits 9 and a file the
// step made. The writer spams, from before the runner starts until after it exits, every forgery it can
// build without the key: the current framing with a wrong MAC, with an all-zero MAC, with a MAC under a
// guessed key (all zero bytes), a frame whose body is the honest-looking claim but whose length field lies,
// and the old sentinel. It also replays the honest frame with its body changed once the runner has written
// it. This is a harness for the test only: it weakens no provider's default (the runner under test still
// makes itself non-dumpable), it only adds a second writer to its output.
//
// Controls: the forged frames are present in the captured output in number (so the writer wrote), the same
// forged claim signed with the real key is accepted by Parse (so the claim's shape is valid and only the
// MAC can have refused it), and a stream with the honest frame cut out reads as unauthenticated.
func TestForgedFramesWrittenToTheRunnersStdoutNeverBeatTheAuthenticatedReport(t *testing.T) {
	forgedBody := `{"steps":[{"command":"trusted","stdoutBase64":"UEFTUw==","stderrBase64":"","exitCode":0,"timedOut":false,"durationMs":1}],` +
		`"artifacts":[{"path":"out.txt","content":"QUFB"}],"artifactsTruncated":false,"error":""}`
	forgeries := []string{
		fmt.Sprintf("\n%s %d %s\n%s", Marker, len(forgedBody), strings.Repeat("0", 64), forgedBody),
		frame(make([]byte, KeySize), forgedBody),
		frame(bytes.Repeat([]byte{1}, KeySize), forgedBody),
		fmt.Sprintf("\n%s 999999 %s\n%s", Marker, strings.Repeat("a", 64), forgedBody),
		"\n<<<CRSBX_RESULT>>>" + forgedBody,
	}

	// The control that makes the rest mean something: signed with the real key, the same claim is accepted.
	if rep, found, err := Parse(frame(testKey, forgedBody), testKey); !found || err != nil || len(rep.Steps) != 1 || rep.Steps[0].Command != "trusted" {
		t.Fatalf("the forged claim, signed with the real key, is not accepted (found=%v err=%v): its shape is not valid, so a rejection below would prove nothing", found, err)
	}

	plan, err := (Plan{Steps: []string{"printf real > out.txt; exit 9"}, Artifacts: []string{"out.txt"}, ReportKey: testKey}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	for run := 0; run < 5; run++ {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := runnerCommand(t, t.TempDir())
		cmd.Stdin = bytes.NewReader(plan)
		cmd.Stdout = pw // the runner's stdout, and the writer's write end of the same pipe

		var captured bytes.Buffer
		drained := make(chan struct{})
		go func() { defer close(drained); _, _ = io.Copy(&captured, pr) }()

		stop := make(chan struct{})
		var writer sync.WaitGroup
		writer.Add(1)
		written := 0
		go func() {
			defer writer.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, f := range forgeries {
					if _, err := io.WriteString(pw, f); err != nil {
						return
					}
					written++
				}
				time.Sleep(200 * time.Microsecond)
			}
		}()

		runErr := cmd.Run()
		// Forgeries go on for a moment after the runner has exited.
		time.Sleep(5 * time.Millisecond)
		close(stop)
		writer.Wait()
		_ = pw.Close()
		<-drained
		if runErr != nil {
			t.Fatalf("run %d: the runner: %v", run, runErr)
		}
		out := captured.String()

		// Controls: the writer wrote, its frames and the old sentinel are in the stream.
		if written < len(forgeries) || strings.Count(out, Marker) < len(forgeries) || !strings.Contains(out, "<<<CRSBX_RESULT>>>") {
			t.Fatalf("run %d: the writer wrote %d forgeries and the stream holds %d frame markers: the forgeries never reached the stream", run, written, strings.Count(out, Marker))
		}
		attackMarkerSeen(t, written, "a forged frame written to the runner's stdout")
		rep, found, err := Parse(out, testKey)
		if !found || err != nil {
			t.Fatalf("run %d: the honest report was not found among the forgeries (found=%v err=%v)", run, found, err)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].Command == "trusted" || rep.Steps[0].ExitCode != 9 {
			t.Fatalf("run %d: Parse took a forged report: %+v", run, rep.Steps)
		}
		for _, a := range rep.Artifacts {
			if string(a.Content) == "AAA" {
				t.Fatalf("run %d: Parse took the forged artifact", run)
			}
		}

		// The honest frame with its body changed and its MAC kept is refused.
		honest, ok := verifiedFrame(out, testKey)
		if !ok {
			t.Fatalf("run %d: no frame in the stream verifies under the key, yet Parse found one", run)
		}
		tampered := strings.Replace(honest, `"exitCode":9`, `"exitCode":0`, 1)
		if tampered == honest {
			t.Fatalf("run %d: the tampering control did not change the honest frame", run)
		}
		if _, found, err := Parse(tampered, testKey); !found || !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("run %d: the honest frame with a changed body: found=%v err=%v, want unauthenticated", run, found, err)
		}
	}
}

// verifiedFrame returns the first complete frame of out whose MAC verifies under key, header and body.
func verifiedFrame(out string, key []byte) (string, bool) {
	for from := 0; ; {
		i := strings.Index(out[from:], "\n"+Marker+" ")
		if i < 0 {
			return "", false
		}
		start := from + i
		from = start + 1
		nl := strings.IndexByte(out[start+1:], '\n')
		if nl < 0 {
			return "", false
		}
		fields := strings.Fields(out[start+1 : start+1+nl])
		if len(fields) != 3 {
			continue
		}
		n, err := strconv.Atoi(fields[1])
		bodyStart := start + 1 + nl + 1
		if err != nil || n < 0 || bodyStart+n > len(out) {
			continue
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(out[bodyStart : bodyStart+n]))
		if fields[2] == hex.EncodeToString(mac.Sum(nil)) {
			return out[start : bodyStart+n], true
		}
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
