//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCheckReadsNoMoreThanAnEnvelope: check refused a receipt file over attest.MaxLineBytes
// only after reading the whole of it, so a file of any size was held in memory first. The
// file here is a sparse file stating 1 TiB: a reader that reads to the end does not return
// within the test's wait, one that stops at the bound returns at once.
func TestCheckReadsNoMoreThanAnEnvelope(t *testing.T) {
	dir := t.TempDir()
	_, _, priv := keys(t, dir, "harness")
	p := filepath.Join(dir, "huge")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 40); err != nil {
		f.Close()
		t.Skipf("the file system holds no 1 TiB sparse file: %v", err)
	}
	f.Close()
	done := make(chan error, 1)
	go func() { done <- check(priv.Public().(ed25519.PublicKey), p, fixtureLog, nil, time.Minute, io.Discard) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("check on a receipt file past the bound: %v", err)
		}
	case <-time.After(30 * time.Second): // 64 MiB of a sparse file reads in well under a second here
		t.Fatal("check is still reading a receipt file past the bound: it reads to the end before refusing")
	}
}

// TestCheckRefusesANamedPipe: an os.Open of a named pipe with no writer waits until one
// appears, so a pipe passed as the receipt hung the check. It is refused at once.
func TestCheckRefusesANamedPipe(t *testing.T) {
	dir := t.TempDir()
	_, _, priv := keys(t, dir, "harness")
	p := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- check(priv.Public().(ed25519.PublicKey), p, fixtureLog, nil, time.Minute, io.Discard) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("check on a named pipe: %v; want refused as not a regular file", err)
		}
	case <-time.After(10 * time.Second): // the refusal takes microseconds; the old open never returned
		t.Fatal("check is still waiting on a named pipe with no writer")
	}
}

// A log that keeps the reader busy ends at -timeout, signed or checked, with nothing said
// about it. A named pipe nobody writes to never ends, whatever the reader's own limits are.
func TestReadingTheLogEndsAtTheTimeout(t *testing.T) {
	dir := t.TempDir()
	key, pub, _ := keys(t, dir, "harness")
	out := filepath.Join(dir, "receipt.intoto.json")
	if err := run([]string{"-log", fixtureLog, "-key", key, "-out", out}, io.Discard); err != nil {
		t.Fatal(err)
	}
	endless := filepath.Join(dir, "endless.json")
	if err := syscall.Mkfifo(endless, 0o600); err != nil {
		t.Fatal(err)
	}
	unsigned := filepath.Join(dir, "unsigned.json")
	for _, args := range [][]string{
		{"-check", out, "-pub", pub, "-log", endless, "-timeout", "50ms"},
		{"-log", endless, "-key", key, "-out", unsigned, "-timeout", "50ms"},
	} {
		var stdout bytes.Buffer
		err := run(args, &stdout)
		if err == nil || !strings.Contains(err.Error(), "not checked") || stdout.Len() != 0 {
			t.Errorf("%s: err %v, printed %q", args[0], err, stdout.String())
		}
	}
	if _, err := os.Stat(unsigned); err == nil {
		t.Error("a receipt was written for a log that was not read to its end")
	}
	if err := run([]string{"-check", out, "-pub", pub, "-log", fixtureLog, "-timeout", "0s"}, io.Discard); err == nil || !strings.Contains(err.Error(), "must be more than 0") {
		t.Error("-timeout 0 was taken")
	}
}

// A receipt that could not be written whole (a full disk, here a limit on the size of a file)
// is removed, so signing again is not refused for a file that is there.
func TestAReceiptHalfWrittenIsRemoved(t *testing.T) {
	key, _, _ := keys(t, t.TempDir(), "harness")
	out := filepath.Join(t.TempDir(), "receipt.json")
	args := []string{"-log", fixtureLog, "-key", key, "-out", out}
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 100, Max: was.Max}); err != nil {
		t.Fatal(err)
	}
	err := run(args, io.Discard)
	if e := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was); e != nil {
		t.Fatal(e)
	}
	if err == nil {
		t.Fatal("a receipt cut at 100 bytes was called signed")
	}
	if err := run(args, io.Discard); err != nil {
		t.Errorf("signing again: %v", err)
	}
}
