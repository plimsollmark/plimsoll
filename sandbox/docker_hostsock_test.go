package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortTempBase is a new directory in the temporary directory, removed when the test
// ends: shorter than t.TempDir, whose path holds the test's name.
func shortTempBase(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// longestAllowedTMPDIR is the longest temporary directory checkHostSocketPaths accepts: the
// one under which the longest socket path is exactly the limit. k.path("") is a kind's
// directory name and socket; under a root, a slash comes before them.
func longestAllowedTMPDIR() int {
	longest := 0
	for _, k := range hostSocketDirs {
		longest = max(longest, len(k.path("")))
	}
	return unixSocketPathMax - 1 - longest
}

// tmpdirOfLength makes a directory whose path is exactly n bytes under base, or skips when
// base is already too long.
func tmpdirOfLength(t *testing.T, base string, n int) string {
	t.Helper()
	pad := n - len(base) - 1
	if pad < 1 {
		t.Skipf("the test's temporary directory %q is %d bytes, too long to make one of %d", base, len(base), n)
	}
	dir := filepath.Join(base, strings.Repeat("t", pad))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(dir) != n {
		t.Fatalf("made %q, %d bytes, want %d", dir, len(dir), n)
	}
	return dir
}

// With TMPDIR at every length from 55 to 80 bytes, the startup check and every kind of
// socket directory agree, 200 times each: either the check passes and every socket binds,
// or the check refuses, naming the limit and TMPDIR, and every directory is refused the
// same way before anything is made. Before every directory went through makeHostSocketDir,
// the smoke test's socket bound at lengths where most session brokers could not.
func TestHostSocketPathsAgreeWithTheStartupCheckAtEveryTMPDIRLength(t *testing.T) {
	base := shortTempBase(t)
	const tries = 200
	passed, refused := 0, 0
	for n := 55; n <= 80; n++ {
		root := tmpdirOfLength(t, base, n)
		t.Setenv("TMPDIR", root)
		checkErr := checkHostSocketPaths(os.TempDir())
		if checkErr == nil {
			passed++
		} else {
			refused++
			for _, want := range []string{"TMPDIR", fmt.Sprintf("%d-byte limit", unixSocketPathMax), root} {
				if !strings.Contains(checkErr.Error(), want) {
					t.Errorf("TMPDIR of %d bytes: the refusal %q does not name %q", n, checkErr, want)
				}
			}
		}
		for _, k := range hostSocketDirs {
			for range tries {
				dir, sock, err := makeHostSocketDir(k)
				if checkErr != nil {
					if !errors.Is(err, errHostSocketPathTooLong) {
						t.Fatalf("TMPDIR of %d bytes: the startup check refused it, but a %s directory was %q, %v", n, k.prefix, dir, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("TMPDIR of %d bytes: %s: %v", n, k.prefix, err)
				}
				if len(sock) != len(k.path(root)) {
					t.Fatalf("%s socket %q is %d bytes; the check counted %d", k.prefix, sock, len(sock), len(k.path(root)))
				}
				l, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatalf("TMPDIR of %d bytes: the startup check passed it, but a %s socket of %d bytes did not bind: %v", n, k.prefix, len(sock), err)
				}
				_ = l.Close()
				_ = os.RemoveAll(dir)
			}
		}
	}
	if passed == 0 || refused == 0 {
		t.Errorf("lengths 55 to 80: %d passed and %d refused; the boundary should fall inside the range", passed, refused)
	}
}

// The longest TMPDIR the check allows is the one at which the longest socket path is
// exactly the limit, and one byte more is refused: the check counts the path bind sees.
func TestHostSocketPathCheckFallsAtTheLimit(t *testing.T) {
	allowed := longestAllowedTMPDIR()
	base := shortTempBase(t)
	at := tmpdirOfLength(t, base, allowed)
	if err := checkHostSocketPaths(at); err != nil {
		t.Errorf("a TMPDIR of %d bytes, whose longest socket path is the %d-byte limit, was refused: %v", allowed, unixSocketPathMax, err)
	}
	over := tmpdirOfLength(t, base, allowed+1)
	err := checkHostSocketPaths(over)
	if !errors.Is(err, errHostSocketPathTooLong) {
		t.Fatalf("a TMPDIR of %d bytes was not refused: %v", allowed+1, err)
	}
	if want := fmt.Sprintf("at most %d bytes", allowed); !strings.Contains(err.Error(), want) {
		t.Errorf("the refusal %q does not say %q", err, want)
	}
}

// Preflight, the startup check every provider's readiness runs first, refuses a TMPDIR one
// byte past the longest allowed, not dispatched for its environment, in the sentence that
// names the limit and TMPDIR; nothing about docker is asked first.
func TestDockerPreflightRefusesATMPDIRTooLongForItsSockets(t *testing.T) {
	over := tmpdirOfLength(t, shortTempBase(t), longestAllowedTMPDIR()+1)
	t.Setenv("TMPDIR", over)
	err := DefaultDocker("").Preflight(context.Background())
	if !errors.Is(err, errHostSocketPathTooLong) {
		t.Fatalf("Preflight with a TMPDIR of %d bytes: %v, want the socket path refusal", len(over), err)
	}
	if reason, marked := NotDispatchedReason(err); !marked || reason != RefusalEnvironment {
		t.Errorf("the refusal is marked %v, %v; want not dispatched, environment", reason, marked)
	}
	for _, want := range []string{"TMPDIR", fmt.Sprintf("%d-byte limit", unixSocketPathMax)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not name %q", err, want)
		}
	}
}

// At the longest TMPDIR the startup check allows, a docker provider passes its readiness
// check and opens a session (whose broker socket is one of the two longest paths) and runs
// a call in it; one byte longer, the readiness check and the session are both refused,
// with the same sentence.
func TestDockerSessionsOpenAtTheLongestTMPDIRTheStartupCheckAllows(t *testing.T) {
	d := testDocker()
	requireProjectImage(t, d)
	base := shortTempBase(t)
	at := tmpdirOfLength(t, base, longestAllowedTMPDIR())
	over := tmpdirOfLength(t, base, longestAllowedTMPDIR()+1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	t.Setenv("TMPDIR", at)
	if err := d.Preflight(ctx); err != nil {
		t.Fatalf("Preflight with a TMPDIR of %d bytes: %v", len(at), err)
	}
	s, err := d.OpenSession(ctx, SessionOptions{Lifetime: 2 * time.Minute})
	if err != nil {
		t.Fatalf("OpenSession with a TMPDIR of %d bytes: %v", len(at), err)
	}
	if ds, ok := s.(*dockerSession); !ok || !strings.HasPrefix(ds.broker.sock, at+"/") || len(ds.broker.sock) != len(sessionBrokerDir.path(at)) {
		_ = s.Close(context.Background())
		t.Fatalf("the session's broker socket is not a %d-byte path under the long TMPDIR: %T %+v", len(sessionBrokerDir.path(at)), s, s)
	}
	t.Logf("the session's broker socket is %d bytes; the limit is %d", len(sessionBrokerDir.path(at)), unixSocketPathMax)
	r, err := s.RunJavaScript(ctx, Request{Code: "console.log(require('node:fs').statSync(process.env.HOST_API_SOCKET || '/run/host-api.sock').isSocket())", Timeout: 20 * time.Second})
	_ = s.Close(context.Background())
	if err != nil || strings.TrimSpace(r.Stdout) != "true" || r.ExitCode != 0 {
		t.Fatalf("a call in the session: %+v, %v; want the broker's socket in place", r, err)
	}

	t.Setenv("TMPDIR", over)
	if err := d.Preflight(ctx); !errors.Is(err, errHostSocketPathTooLong) {
		t.Fatalf("Preflight with a TMPDIR of %d bytes: %v, want the socket path refusal", len(over), err)
	}
	if s, err := d.OpenSession(ctx, SessionOptions{Lifetime: 2 * time.Minute}); !errors.Is(err, errHostSocketPathTooLong) {
		if err == nil {
			_ = s.Close(context.Background())
		}
		t.Fatalf("OpenSession with a TMPDIR of %d bytes: %v, want the socket path refusal", len(over), err)
	}
}
