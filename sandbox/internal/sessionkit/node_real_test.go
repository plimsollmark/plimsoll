package sessionkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// These two tests hold what this package believes about node to a real node: the one on this
// machine's PATH. The tests in node_test.go check plimsoll's reading of words and versions
// that were written into the tests by hand, which pass whatever node does.

// realNode runs the machine's node with args and returns its exit code, standard output and
// standard error. The test is skipped on a machine with no node.
func realNode(t *testing.T, args ...string) (exit int, stdout, stderr string) {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH: node's own words and exit code cannot be read here")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var outb, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outb, &errb
	err = cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, outb.String(), errb.String()
	case errors.As(err, &exitErr) && exitErr.Exited():
		return exitErr.ExitCode(), outb.String(), errb.String()
	}
	t.Fatalf("node %q could not be run: %v (stdout %q, stderr %q)", args, err, outb.String(), errb.String())
	return 0, "", ""
}

// realNodeAnswer runs the machine's node with args and decodes the one JSON value it prints
// into into. The printed value is the result: node 24 and 26 sometimes hang inside
// process.exit() after the program is done (nodejs/node issue 67596), so a node still there
// nodeExitGrace after its answer is killed and the answer kept. A node that does exit must
// exit 0, and nothing may follow the value.
func realNodeAnswer(t *testing.T, into any, args ...string) {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH: node's own answer cannot be read here")
	}
	nodeAnswer(t, into, path, args...)
}

const nodeExitGrace = 2 * time.Second

func nodeAnswer(t *testing.T, into any, path string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var seen, errb bytes.Buffer
	cmd.Stderr = &errb
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s %q could not be started: %v", path, args, err)
	}
	out := io.TeeReader(pipe, &seen)
	dec := json.NewDecoder(out)
	decodeErr := dec.Decode(into)
	var hung atomic.Bool
	if decodeErr == nil {
		grace := time.AfterFunc(nodeExitGrace, func() {
			hung.Store(true)
			_ = cmd.Process.Kill()
		})
		defer grace.Stop()
	}
	rest, _ := io.ReadAll(io.MultiReader(dec.Buffered(), out))
	waitErr := cmd.Wait()
	switch {
	case decodeErr != nil:
		t.Fatalf("%s %q printed no whole answer: %v, %v (stdout %q, stderr %q)", path, args, decodeErr, waitErr, seen.String(), errb.String())
	case len(bytes.TrimSpace(rest)) != 0:
		t.Fatalf("%s %q printed %q after its answer", path, args, rest)
	case hung.Load():
		t.Logf("%s was killed %v after its whole answer: it had not exited", path, nodeExitGrace)
	case waitErr != nil:
		t.Fatalf("%s %q answered, then: %v (stdout %q, stderr %q)", path, args, waitErr, seen.String(), errb.String())
	}
}

// A node that prints its whole answer and never exits still gives its answer. The stand-in
// is a shell, so the case does not wait for the rare hang.
func TestAnAnswerCountsWhenTheProgramNeverExits(t *testing.T) {
	t.Parallel()
	var got struct{ Sent int }
	nodeAnswer(t, &got, "/bin/sh", "-c", `echo '{"Sent":7}'; exec sleep 60`)
	if got.Sent != 7 {
		t.Errorf("the answer was read as %d, want 7", got.Sent)
	}
}

// A real node refuses an option it does not know with exit 9 and the words nodeRefusedOption
// reads. The option is one no node has, so the test reads node's wording on any version.
func TestRealNodeRefusesAnUnknownOptionInTheseWords(t *testing.T) {
	t.Parallel()
	const option = "--plimsoll-no-such-option"
	exit, _, stderr := realNode(t, option, "-e", "0")
	if exit != 9 {
		t.Errorf("node exited %d for an option it does not know; the providers read 9 as the refusal of %s (stderr %q)", exit, NodeSignalFlag, stderr)
	}
	if !nodeRefusedOption(stderr, option) {
		t.Errorf("node's words for an unknown option are %q, which NodeFlagRefused does not read: an image with an old node would be refused without the words that name the version needed", stderr)
	}
	if nodeRefusedOption(stderr, NodeSignalFlag) {
		t.Errorf("node's refusal of %s was read as its refusal of %s", option, NodeSignalFlag)
	}
}

// The version rule and the real node agree: a node CheckNodeVersion accepts takes
// NodeSignalFlag and runs, and one it refuses exits 9 with the words NodeFlagRefused reads.
func TestRealNodeAgreesWithTheVersionRule(t *testing.T) {
	t.Parallel()
	exit, stdout, stderr := realNode(t, "--version")
	if exit != 0 {
		t.Fatalf("node --version exited %d: %q", exit, stderr)
	}
	version := string(bytes.TrimSpace([]byte(stdout)))
	if !nodeVersion.MatchString(version) {
		t.Fatalf("node states its version as %q, which CheckNodeVersion cannot read", version)
	}
	accepted := CheckNodeVersion(version) == nil
	exit, _, stderr = realNode(t, NodeSignalFlag, "-e", "0")
	switch {
	case accepted && exit != 0:
		t.Errorf("CheckNodeVersion accepts node %s, but it exited %d given %s: %q", version, exit, NodeSignalFlag, stderr)
	case !accepted && (exit != 9 || !NodeFlagRefused(stderr)):
		t.Errorf("CheckNodeVersion refuses node %s, but it exited %d given %s and said %q, which is not the refusal the providers read", version, exit, NodeSignalFlag, stderr)
	}
}
