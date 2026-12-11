package sessionkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
)

// sweepCaseWant is one entry of testdata/sweep-cases.json: the verdict both programs must give.
type sweepCaseWant struct {
	Exit    any             `json:"exit"`
	Running map[string]bool `json:"running"`
	Private bool            `json:"private"`
}

func loadSweepCases(t *testing.T) map[string]sweepCaseWant {
	t.Helper()
	b, err := os.ReadFile("testdata/sweep-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]sweepCaseWant{}
	for k, v := range raw {
		if k == "_comment" {
			continue
		}
		var w sweepCaseWant
		if err := json.Unmarshal(v, &w); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		out[k] = w
	}
	return out
}

// testNativeHelper is the helper a test runs: PLIMSOLL_TEST_NATIVE_HELPER_FILE when set (another
// build, as sandbox's runner equivalence suite takes one), else the committed build for this
// machine, copied out to a file of its own.
func testNativeHelper(t *testing.T) string {
	t.Helper()
	if f := os.Getenv("PLIMSOLL_TEST_NATIVE_HELPER_FILE"); f != "" {
		abs, err := filepath.Abs(f)
		if err != nil {
			t.Fatal(err)
		}
		return abs
	}
	if runtime.GOARCH != "amd64" {
		t.Skipf("the native helper is built for amd64 alone, not %s", runtime.GOARCH)
	}
	b, err := nativehelper.Program(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "plimsoll-helper")
	if err := os.WriteFile(p, b, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSweepProgramsAgreeInANamespace runs every case of testdata/sweep-cases.py that needs no
// private file system against both sweep programs, node's scripts and the native helper's
// commands, each as process 1's child in a user and PID namespace of its own on this machine's
// kernel (the program kills every process but its ancestors, so it can see nothing else), and
// requires each program's verdict to be the case's. sandbox's TestDockerSweepProgramsAgree runs
// the same cases in containers, under runc and gVisor, with the cases that need root or a
// private tmpfs too.
func TestSweepProgramsAgreeInANamespace(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare (util-linux) on this machine's PATH")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 on this machine's PATH")
	}
	helper := testNativeHelper(t)
	script, err := filepath.Abs("testdata/sweep-cases.py")
	if err != nil {
		t.Fatal(err)
	}
	nodeSweep := append([]string{node}, NodeArgv("-e", SweepScript)[1:]...)
	nodeQuiesce := append([]string{node}, NodeArgv("-e", QuiesceScript)[1:]...)
	programs := []struct {
		name           string
		sweep, quiesce []string
	}{
		{"node", nodeSweep, nodeQuiesce},
		{"native", append([]string{helper}, nativehelper.Sweep[1:]...), append([]string{helper}, nativehelper.Quiesce[1:]...)},
	}
	cases := loadSweepCases(t)
	names := make([]string, 0, len(cases))
	for k := range cases {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		want := cases[name]
		if want.Private {
			continue
		}
		t.Run(name, func(t *testing.T) {
			for _, p := range programs {
				sw, _ := json.Marshal(p.sweep)
				qu, _ := json.Marshal(p.quiesce)
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				cmd := exec.CommandContext(ctx, unshare, "--user", "--map-current-user", "--pid", "--fork", "--mount-proc", python, "-I", script, name)
				cmd.Env = []string{"PATH=/usr/bin:/bin", "PLIMSOLL_SWEEP=" + string(sw), "PLIMSOLL_QUIESCE=" + string(qu), "PLIMSOLL_CASE_DIR=" + t.TempDir()}
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err := cmd.Run()
				cancel()
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) && bytes.Contains(stderr.Bytes(), []byte("unshare")) {
					t.Skipf("this machine refuses a user and PID namespace of this user's: %s", bytes.TrimSpace(stderr.Bytes()))
				}
				if err != nil {
					t.Fatalf("%s: the case: %v\n%s%s", p.name, err, stdout.Bytes(), stderr.Bytes())
				}
				judgeSweepCase(t, p.name, stdout.Bytes(), want)
			}
		})
	}
}

// judgeSweepCase compares one program's report on a case with the case's verdict.
func judgeSweepCase(t *testing.T, program string, out []byte, want sweepCaseWant) {
	t.Helper()
	var got struct {
		Exit    any             `json:"exit"`
		Running map[string]bool `json:"running"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &got); err != nil {
		t.Fatalf("%s: the case printed %q: %v", program, out, err)
	}
	if !reflect.DeepEqual(got.Exit, want.Exit) || !reflect.DeepEqual(got.Running, want.Running) {
		t.Errorf("%s: exit %v, running %v; want exit %v, running %v", program, got.Exit, got.Running, want.Exit, want.Running)
	}
}
