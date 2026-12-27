package fanjob_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/plimsollmark/plimsoll/examples/internal/fanjob"
	"github.com/plimsollmark/plimsoll/examples/internal/fanjob/fanjobtest"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// job is eight pieces, each printing its own number.
type job struct{}

func (job) Prefix() string { return "cut" }
func (job) Pieces() (p [][2]int) {
	for i := range 8 {
		p = append(p, [2]int{i, 0})
	}
	return p
}
func (job) Program(p [2]int) string { return fmt.Sprintf("console.log(%d)", p[0]) }

// A fan-out cut short, by its time limit or a Ctrl-C, says so and publishes nothing: the
// calls it ended were booked as failures, and the smaller bundle still verified, so it
// replaced the good one with no error (hunt-quality-828: 128 published runs became 31).
func TestARunCutShortLeavesThePublishedOne(t *testing.T) {
	dir := t.TempDir()
	published := filepath.Join(dir, "published")
	if err := os.Mkdir(published, 0o755); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Int32
	var cutAfter atomic.Pointer[context.CancelFunc]
	serve := func(name string) fanjob.Daemon {
		s := fanjobtest.Renamed{WasmSandbox: sandboxtest.Wasm(), Provider: name, Alter: func(out string) string {
			if cancel := cutAfter.Load(); ran.Add(1) == 6 && cancel != nil {
				(*cancel)()
			}
			return out
		}}
		return fanjob.Daemon{URL: fanjobtest.Serve(t, s), TokenFile: token, Concurrency: 1}
	}
	rooms := []fanjob.Room{{ID: "a", Provider: "one", Tier: "process", Engine: "quickjs"}, {ID: "b", Provider: "two", Tier: "process", Engine: "quickjs"}}
	daemons := map[string]fanjob.Daemon{"a": serve("one"), "b": serve("two")}
	if err := fanjob.RunAndPublish(t.Context(), published, rooms, daemons, job{}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ran.Store(0)
	cutAfter.Store(&cancel)
	err := fanjob.RunAndPublish(ctx, published, rooms, daemons, job{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the run cut short returned %v", err)
	}
	l, err := fanjob.Load(published, rooms, job{})
	if err != nil {
		t.Fatal(err)
	}
	if l.Runs != 16 || len(l.Failures) != 0 {
		t.Errorf("published now: %d runs and %d failures; want the 16 of the whole run", l.Runs, len(l.Failures))
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".fanout-staging-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
