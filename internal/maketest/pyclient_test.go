package maketest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePython stands in for python3 -m venv: it makes the environment, writes a token of its own
// into it, and installs a pip that waits until the test lets it go and then fails if the
// environment it was installed into is no longer the one at that path (another build removed
// it and made its own). Each build adds a line to BUILDS.
const fakePython = `#!/bin/sh
[ "$1" = "-m" ] && [ "$2" = "venv" ] || { echo "fake python3: only -m venv" >&2; exit 64; }
dir=$3
token="$$-$(date +%s%N)"
mkdir -p "$dir/bin" && echo "$token" > "$dir/.owner" || exit 1
cat > "$dir/bin/pip" <<EOF
#!/bin/sh
n=0
while [ ! -e "$RELEASE" ] && [ \$n -lt 600 ]; do sleep 0.05; n=\$((n+1)); done
[ "\$(cat "$dir/.owner" 2>/dev/null)" = "$token" ] || { echo "pip: the environment was replaced under this build" >&2; exit 1; }
EOF
chmod +x "$dir/bin/pip" && echo build >> "$BUILDS"
`

// TestPyClientBuildsOneAtATime: two make py-client at once in a fresh tree both exit 0 and
// build the environment once (queue 486: the landing gate starts clients-python and
// audit-docker-other together, each ran py-client, and one removed the environment the other
// was building: "env: 'tmp/py-client/bin/pip': No such file or directory"). The first is held
// inside its build until the second says it is waiting, so the two overlap on every run.
func TestPyClientBuildsOneAtATime(t *testing.T) {
	for _, tool := range []string{"make", "flock", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	makefile, err := filepath.Abs(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	dir, bin := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "clients", "python"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "clients", "python", "gate-requirements.txt"), []byte("h11==0.16.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(fakePython), 0o700); err != nil {
		t.Fatal(err)
	}
	release, builds := filepath.Join(dir, "release"), filepath.Join(dir, "builds")
	env := append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"RELEASE="+release, "BUILDS="+builds, "MAKEFLAGS=", "MFLAGS=")

	type run struct {
		out bytes.Buffer
		mu  sync.Mutex
		err error
	}
	start := func(r *run, done *sync.WaitGroup) {
		cmd := exec.Command("make", "--no-print-directory", "-C", dir, "-f", makefile, "py-client")
		cmd.Env = env
		w := writerFunc(func(p []byte) (int, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.out.Write(p) })
		cmd.Stdout, cmd.Stderr = w, w
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done.Add(1)
		go func() { defer done.Done(); r.err = cmd.Wait() }()
	}
	output := func(r *run) string { r.mu.Lock(); defer r.mu.Unlock(); return r.out.String() }
	until := func(what string, ok func() bool) bool {
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return true
			}
		}
		t.Errorf("waited 20 s for %s", what)
		return false
	}

	var first, second run
	var done sync.WaitGroup
	start(&first, &done)
	until("the first make to be inside its build", func() bool {
		_, err := os.Stat(filepath.Join(dir, "tmp", "py-client", "bin", "pip"))
		return err == nil
	})
	start(&second, &done)
	waited := until("the second make to wait for the first", func() bool {
		return strings.Contains(output(&second), "py-client: waiting for another build of tmp/py-client")
	})
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	done.Wait()
	if first.err != nil || second.err != nil {
		t.Fatalf("two make py-client at once: first %v, second %v\nfirst:\n%s\nsecond:\n%s", first.err, second.err, output(&first), output(&second))
	}
	b, _ := os.ReadFile(builds)
	if n := strings.Count(string(b), "build"); n != 1 || !waited {
		t.Fatalf("built %d times (want 1), second waited %v\nfirst:\n%s\nsecond:\n%s", n, waited, output(&first), output(&second))
	}
	if strings.Contains(output(&second), "py-client: building") {
		t.Fatalf("the second make built too:\n%s", output(&second))
	}
	stamp, err := os.ReadFile(filepath.Join(dir, "tmp", "py-client", ".requirements"))
	if err != nil || len(strings.TrimSpace(string(stamp))) != 64 {
		t.Fatalf("no stamp after the build: %v %q", err, stamp)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
