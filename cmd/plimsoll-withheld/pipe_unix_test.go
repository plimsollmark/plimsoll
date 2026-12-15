//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestReadBoundedRefusesAPipeSwappedIn: the walk stats a path, sees a regular file and
// calls readBounded, but a named pipe may be put in its place before the open. An os.Open
// of a pipe with no writer waits forever, so readBounded must open without waiting and
// report the pipe as not a regular file (nil content), at once.
func TestReadBoundedRefusesAPipeSwappedIn(t *testing.T) {
	p := filepath.Join(t.TempDir(), "swapped")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		content []byte
		err     error
	}
	done := make(chan answer, 1)
	go func() {
		content, _, err := readBounded(p)
		done <- answer{content, err}
	}()
	select {
	case a := <-done:
		if a.err != nil || a.content != nil {
			t.Fatalf("readBounded of a named pipe: %d bytes, %v; want nil content and no error", len(a.content), a.err)
		}
	case <-time.After(10 * time.Second): // the refusal takes microseconds; the old open never returned
		t.Fatal("readBounded is still waiting on a named pipe with no writer")
	}
}

// TestReadBoundedHoldsNoMoreThanTheBound: a file past the bound is cut, and the buffer kept
// alive behind the cut content is the bound plus one byte, not what io.ReadAll's growth
// left (it grows by appending, past the bound).
func TestReadBoundedHoldsNoMoreThanTheBound(t *testing.T) {
	old := maxScanFileBytes
	maxScanFileBytes = 1000
	t.Cleanup(func() { maxScanFileBytes = old })
	p := filepath.Join(t.TempDir(), "big")
	writeBytes(t, p, 5000)
	content, cut, err := readBounded(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cut || len(content) != 1000 {
		t.Fatalf("got %d bytes, cut %v; want 1000, cut", len(content), cut)
	}
	if cap(content) > 1001 {
		t.Fatalf("the buffer behind the cut content holds %d bytes, past the bound plus one", cap(content))
	}
}

func writeBytes(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.WriteFile(p, make([]byte, n), 0o600); err != nil {
		t.Fatal(err)
	}
}
