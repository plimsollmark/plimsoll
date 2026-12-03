package python

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lockedH11 is the h11 release gate-requirements.txt pins.
var lockedH11 = regexp.MustCompile(`(?m)^h11==([0-9][0-9.]*) --hash=sha256:`)

// lockedPython is the python of tmp/py-client, the environment make py-client builds from
// gate-requirements.txt with every package pinned by its hashes, and the h11 release the lock
// pins. The client reads a daemon's answers with h11 (src/plimsoll_client/_exchange.py), so
// every test here that makes a call with the client runs in that environment: a python3 with
// nothing installed can import the package and cannot make a call. Nothing is installed from
// here. problem says what is missing when the environment is absent, or was built from another
// lock than the file now holds: the caller skips or fails with those words, as the framework
// suites do with theirs.
func lockedPython(t *testing.T) (python, pinned, problem string) {
	t.Helper()
	lock, err := os.ReadFile("gate-requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	m := lockedH11.FindSubmatch(lock)
	if m == nil {
		t.Fatal("gate-requirements.txt pins no h11 release")
	}
	env := filepath.Join("..", "..", "tmp", "py-client")
	python, err = filepath.Abs(filepath.Join(env, "bin", "python"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(python); err != nil {
		return "", "", fmt.Sprintf("no environment for the Python client's suite at %s: run make py-client", python)
	}
	sum := sha256.Sum256(lock)
	stamp, _ := os.ReadFile(filepath.Join(env, ".requirements"))
	if strings.TrimSpace(string(stamp)) != hex.EncodeToString(sum[:]) {
		return "", "", fmt.Sprintf("the environment at %s was not built from gate-requirements.txt as it is now: run make py-client", env)
	}
	return python, string(m[1]), ""
}

// newestH11Modules are the suite's modules that put raw answers in front of the installed h11
// and need no daemon: every raw-answer case through the reader alone, with the check of the
// installed h11 that the client makes before its first call, and every case through
// Transport.call against a raw-socket stand-in. TestPython runs them with the rest of the
// suite on the pinned release; TestPythonExchangeAtNewest runs them on the newest.
var newestH11Modules = []string{"tests.test_exchange", "tests.test_raw_answers_transport"}

// TestPythonExchangeAtNewest runs newestH11Modules in tmp/py-client-newest, where make
// py-newest-h11 installed the newest h11 release whatever the lock says. A user's install
// takes whatever release is newest (the client requires h11>=0.16.0), so this is the weekly
// question of whether that release still reads every case as the pinned one does. make
// py-newest-h11-suite sets PLIMSOLL_EXCHANGE_NEWEST=1 and is the only way it runs
// (.github/workflows/newest-frameworks.yml); every other run skips it, and clients-suite
// leaves it out. It needs no daemon and no network; a missing environment, a skipped case or
// a run of no tests fails.
func TestPythonExchangeAtNewest(t *testing.T) {
	if os.Getenv("PLIMSOLL_EXCHANGE_NEWEST") != "1" {
		t.Skip("runs the newest h11 release from the package index: make py-newest-h11 py-newest-h11-suite")
	}
	python, err := filepath.Abs(filepath.Join("..", "..", "tmp", "py-client-newest", "bin", "python"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(python); err != nil {
		t.Fatalf("no environment at %s: run make py-newest-h11", python)
	}
	cmd := exec.Command(python, append([]string{"-B", "-m", "unittest", "-v"}, newestH11Modules...)...)
	cmd.Env = append(os.Environ(),
		"PYTHONPATH=src",
		"PYTHONDONTWRITEBYTECODE=1",
		"TMPDIR="+t.TempDir(),
		"PLIMSOLL_H11_LOCKED=newest",
	)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("%s -m unittest %s: %v", python, strings.Join(newestH11Modules, " "), err)
	}
	if pythonSkip.Match(out) {
		t.Fatal("the suite skipped a case on the newest h11; under this test every case must run")
	}
	if !pythonRan.Match(out) {
		t.Fatal("the suite ran no test on the newest h11")
	}
}

// pythonRan is unittest's last count for a run of at least one test.
var pythonRan = regexp.MustCompile(`(?m)^Ran [1-9][0-9]* tests? in `)

// TestNewestH11ModulesAreTestModules: each module the weekly run names is a test file of the
// suite, so a renamed or deleted one fails here and not in a week.
func TestNewestH11ModulesAreTestModules(t *testing.T) {
	for _, m := range newestH11Modules {
		if _, err := os.Stat(filepath.Join("tests", strings.TrimPrefix(m, "tests.")+".py")); err != nil {
			t.Errorf("%s is run on the newest h11 and is not a test module under tests/: %v", m, err)
		}
	}
}
