//go:build unix

package boundedfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestReadRefusesANamedPipeAtOnce: os.Open of a named pipe with no writer waits until one
// appears, so a reader that opens before it asks what it opened never returns. Read must
// refuse the pipe at once, with or without a writer, and read nothing from it.
func TestReadRefusesANamedPipeAtOnce(t *testing.T) {
	for _, writer := range []bool{false, true} {
		name := "no writer"
		if writer {
			name = "a writer holding data"
		}
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "pipe")
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			if writer {
				// O_RDWR opens a pipe with no reader yet without waiting for one.
				w, err := os.OpenFile(p, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { w.Close() })
				if _, err := w.Write([]byte("held")); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() {
				_, _, err := Read(p, 8)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrNotRegular) {
					t.Fatalf("Read of a named pipe: %v; want ErrNotRegular", err)
				}
			case <-time.After(10 * time.Second): // the refusal takes microseconds; the old open never returned
				t.Fatal("Read of a named pipe is still waiting: it opened without O_NONBLOCK")
			}
		})
	}
}

// TestReadGrowsPastTheStatedSize: a file whose stated size is short of what it holds (a
// /proc file states 0) is read whole by doubling the buffer, and past the bound is cut with
// the buffer no larger than the bound plus one.
func TestReadGrowsPastTheStatedSize(t *testing.T) {
	const p = "/proc/self/maps" // states size 0, holds well over 100 bytes in any Go process
	if fi, err := os.Stat(p); err != nil || fi.Size() != 0 || !fi.Mode().IsRegular() {
		t.Skipf("no /proc file stating size 0 here: %v", err)
	}
	whole, cut, err := Read(p, 1<<20)
	if err != nil || cut || len(whole) < 100 {
		t.Fatalf("read %d bytes, cut %v, %v; want the whole file, over 100 bytes", len(whole), cut, err)
	}
	got, cut, err := Read(p, 100)
	if err != nil || !cut || len(got) != 100 || cap(got) > 101 {
		t.Fatalf("read %d bytes (capacity %d), cut %v, %v; want 100, cut, capacity at most 101", len(got), cap(got), cut, err)
	}
}
