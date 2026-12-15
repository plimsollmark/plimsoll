//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

func TestKeygenPrivateKeyPermissions(t *testing.T) {
	prefixPath := filepath.Join(t.TempDir(), "pair")
	if err := keygen([]string{"-out", prefixPath}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(prefixPath + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("private key accessible by group or others: %v", info.Mode().Perm())
	}
}

func TestKeygenPreservesSymlinkParentTraversal(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "parent", "child")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "shortcut")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	// Joining would clean away shortcut/.. before the OS can resolve the link.
	prefixPath := link + "/../pair"
	if err := keygen([]string{"-out", prefixPath}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".key", ".pub"} {
		if _, err := os.Stat(filepath.Join(dir, "parent", "pair") + suffix); err != nil {
			t.Fatalf("missing key in filesystem-resolved parent: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "pair") + suffix); !os.IsNotExist(err) {
			t.Fatalf("output reached lexically cleaned parent: %v", err)
		}
	}
}

// A bundle and a side file of unsealed records hold every run's code and output, so
// they are created owner-only whatever the umask (they were 0644 under the usual
// 022 umask); a run refuses to add to an existing
// bundle other users can read unless -shared-bundle says it is shared on purpose, and
// leaves its mode alone; and each side file is a new one, never an existing file
// another user could read.
func TestBundlesAreOwnerOnly(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	dir := t.TempDir()
	prefixPath := filepath.Join(dir, "harness")
	if err := keygen([]string{"-out", prefixPath}); err != nil {
		t.Fatal(err)
	}
	signer, err := loadSigner(prefixPath + ".key")
	if err != nil {
		t.Fatal(err)
	}
	req := &plimsollv1.RunRequest{Protocol: 1, Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "secret()"}}}
	resp := &plimsollv1.RunResponse{Sandbox: "fake", Isolation: "vm",
		Result: &plimsollv1.RunResponse_Javascript{Javascript: &plimsollv1.JavaScriptResult{Stdout: []byte("1\n")}}}
	resp.Record = record.Stamp(sandbox.RunRecord{RequestSHA256: record.RunRequestDigest(req)}, resp)
	bundle := filepath.Join(dir, "bundle.jsonl")
	if err := appendRun(bundle, signer, req, resp, false); err != nil {
		t.Fatal(err)
	}
	side, err := keepUnsealed(bundle, signer, req, resp)
	if err != nil {
		t.Fatal(err)
	}
	again, err := keepUnsealed(bundle, signer, req, resp)
	if err != nil {
		t.Fatal(err)
	}
	if again == side {
		t.Fatal("a second unsealed record went into the first one's file; each must be a new file")
	}
	for _, p := range []string{bundle, side, again} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s was created %v; want 0600", filepath.Base(p), st.Mode().Perm())
		}
	}

	if err := os.Chmod(bundle, 0o640); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(bundle)
	err = appendRun(bundle, signer, req, resp, false)
	if err == nil || !strings.Contains(err.Error(), "open to other users") {
		t.Fatalf("appending to a bundle its group can read: %v; want refused", err)
	}
	if after, _ := os.ReadFile(bundle); !bytes.Equal(before, after) {
		t.Fatal("the refused append still wrote to the bundle")
	}
	if err := checkAppendable(bundle, signer, false); err == nil {
		t.Fatal("the check before a run passed a bundle its group can read")
	}
	if err := appendRun(bundle, signer, req, resp, true); err != nil {
		t.Fatalf("-shared-bundle: %v", err)
	}
	if st, _ := os.Stat(bundle); st.Mode().Perm() != 0o640 {
		t.Fatalf("the bundle's mode became %v; a run never changes it", st.Mode().Perm())
	}
}

// hugeFile is a sparse file stating 1 TiB: a reader that reads to its end does not return
// within a test's wait, and one that stops at a bound returns at once.
func hugeFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "huge")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 40); err != nil {
		f.Close()
		t.Skipf("the file system holds no 1 TiB sparse file: %v", err)
	}
	f.Close()
	return p
}

// TestOpenStatementReadsNoMoreThanAnEnvelope: open-statement refused a file over
// MaxLineBytes only after reading the whole of it, so a file of any size was held in memory
// first. It now stops reading one byte past the bound.
func TestOpenStatementReadsNoMoreThanAnEnvelope(t *testing.T) {
	harness := filepath.Join(t.TempDir(), "harness")
	if err := keygen([]string{"-out", harness}); err != nil {
		t.Fatal(err)
	}
	p := hugeFile(t)
	done := make(chan error, 1)
	go func() {
		done <- openStatement([]string{"-pub", harness + ".pub", "-type", "https://example.com/t", p}, io.Discard)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("open-statement on a file past the bound: %v", err)
		}
	case <-time.After(30 * time.Second): // 64 MiB of a sparse file reads in well under a second here
		t.Fatal("open-statement is still reading a file past the bound: it reads to the end before refusing")
	}
}

// TestOpenStatementRefusesANamedPipe: an os.Open of a named pipe with no writer waits until
// one appears, so a pipe passed as the envelope hung open-statement. It is refused at once.
func TestOpenStatementRefusesANamedPipe(t *testing.T) {
	harness := filepath.Join(t.TempDir(), "harness")
	if err := keygen([]string{"-out", harness}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- openStatement([]string{"-pub", harness + ".pub", "-type", "https://example.com/t", p}, io.Discard)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("open-statement on a named pipe: %v; want refused as not a regular file", err)
		}
	case <-time.After(10 * time.Second): // the refusal takes microseconds; the old open never returned
		t.Fatal("open-statement is still waiting on a named pipe with no writer")
	}
}
