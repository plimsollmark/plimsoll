//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"crypto/ed25519"
	"io"
	"os"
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
	go func() { done <- check(priv.Public().(ed25519.PublicKey), p, fixtureLog, nil, io.Discard) }()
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
	go func() { done <- check(priv.Public().(ed25519.PublicKey), p, fixtureLog, nil, io.Discard) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("check on a named pipe: %v; want refused as not a regular file", err)
		}
	case <-time.After(10 * time.Second): // the refusal takes microseconds; the old open never returned
		t.Fatal("check is still waiting on a named pipe with no writer")
	}
}
