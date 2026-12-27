// Package rust holds no Go code but this test: it runs the Rust client's shared-case suite
// (tests/shared_cases.rs, and src/client/tests.rs for the cases of a bad network) and judges the verdicts it writes against every shared case
// (internal/clientcases), so a case the suite skipped, or answered otherwise than its file
// states, fails here even when every Rust assertion passed.
package rust

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/clientcases"
	"github.com/plimsollmark/plimsoll/internal/clientsuite"
)

// TestRustSharedCases runs only under make rust-suite, which sets PLIMSOLL_RUST_SUITE=1: the
// ordinary gate needs no Rust toolchain.
func TestRustSharedCases(t *testing.T) {
	if os.Getenv("PLIMSOLL_RUST_SUITE") != "1" {
		t.Skip("the Rust client's suites run under make rust-suite (PLIMSOLL_RUST_SUITE=1)")
	}
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		home, _ := os.UserHomeDir()
		cargo = filepath.Join(home, ".cargo", "bin", "cargo")
		if _, err := os.Stat(cargo); err != nil {
			t.Fatalf("cargo is not installed: %v", err)
		}
	}
	verdicts := filepath.Join(t.TempDir(), "verdicts.jsonl")
	args := []string{"test", "--locked", "--lib", "--test", "shared_cases"}
	// --offline unless RUST_OFFLINE says otherwise (set, even empty: CI downloads the packages).
	if offline, set := os.LookupEnv("RUST_OFFLINE"); !set {
		args = append(args, "--offline")
	} else if offline != "" {
		args = append(args, offline)
	}
	cmd := exec.Command(cargo, args...)
	// The files daemon of internal/clientsuite (and the rest of its table, as the Python
	// suite is given them) serves the file-call cases.
	cmd.Env = append(append(os.Environ(), clientsuite.Env(t)...), "PLIMSOLL_CASE_VERDICTS="+verdicts,
		"PLIMSOLL_CUT_URLS="+cutURLs(t))
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	judge(t, verdicts)
	if err != nil {
		t.Fatalf("cargo test --lib --test shared_cases: %v", err)
	}
}

// cutURLs serves one cut daemon per shared cut answer and status answer
// (internal/clientsuite cut.go), each answering every request with its one answer, and
// returns a JSON object of each answer's path to its daemon's URL. The Python and
// TypeScript suites reach an answer by a path after the cut daemon's URL; the Rust client
// takes no path in its base URL, so it is given a daemon per answer instead, sending the
// same bytes.
func cutURLs(t *testing.T) string {
	t.Helper()
	urls := map[string]string{}
	for _, a := range clientsuite.CutAnswers(t) {
		urls[a.Path] = clientsuite.ServeCutAt(t, a.Path)
	}
	for _, a := range clientsuite.StatusAnswers(t) {
		urls[a.Path] = clientsuite.ServeCutAt(t, a.Path)
	}
	b, err := json.Marshal(urls)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func judge(t *testing.T, path string) {
	t.Helper()
	a, err := clientcases.Load("../..")
	if err != nil {
		t.Fatal(err)
	}
	vs, err := clientcases.ReadVerdicts(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	clientcases.Judge(t, a, "rust", vs)
}
