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

// A scan is clean only when it saw everything there was. Each program runs over a made-up /proc
// (a small file system mounted over the real one, in a namespace of its own), where what a racing
// process does for a moment can be held still: a process listed and gone before its files could be
// read may have started another, and a pid given out while the scan listed may be one the listing
// passed by. Both once read as a clean sandbox. Neither is given up on in under a second: a kept
// interpreter whose threads start things is clean at some moment, and rarely at the first. However
// the sweep ends, the kept interpreter, stopped while it looked, runs again after it.
func TestSweepIsNotCleanOnWhatItCouldNotSee(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare (util-linux) on this machine's PATH")
	}
	programs := []struct {
		name string
		argv []string
	}{
		{"node", append([]string{node}, QuiesceArgv(nil)[1:]...)},
		{"native", append([]string{testNativeHelper(t)}, nativehelper.Quiesce[1:]...)},
	}
	const still = `echo "0.00 0.00 0.00 1/1 60" >loadavg; `
	for _, c := range []struct {
		name, proc string
		exit       int
		tries      bool // whether the program looks again for a second first
		late       bool // whether the case can miss its moment, and is then run again
	}{
		{"nothing listed, no pid given out", still, QuiesceClean, false, false},
		{"gone before its stat was read", still + `mkdir 50`, 1, true, false},
		{"gone before its command line was read", still + `mkdir 50; echo "50 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7" >50/stat`, 1, true, false},
		{"pids given out at every listing", `mkfifo loadavg; (n=0; while :; do n=$((n+1)); echo "0.00 0.00 0.00 1/1 $n" >loadavg; sleep 0.005; done) &`, 1, true, false},
		{"no newest pid to read", ``, 1, false, false},
		// One process turns up while the first listing runs, and only the second has it.
		{"there from the second listing on", `seq -f "x%g" 60000 | xargs touch; mkdir -p new/task/50; mkfifo loadavg
echo "50 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7" | tee new/stat >new/task/50/stat; echo x >new/cmdline
(echo "0.00 0.00 0.00 1/1 60" >loadavg; sleep 0.003; mv new 50; while :; do echo "0.00 0.00 0.00 1/1 60" >loadavg; sleep 0.002; done) &`, 1, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range programs {
				late := 0
			again:
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				argv := append([]string{"--user", "--map-root-user", "--mount", "--pid", "--fork", "--kill-child", "sh", "-c",
					`sleep 600 & interp=$! real=$1; shift; mount -t proc none "$real" && mount -t tmpfs none /proc && cd /proc || exit 99
mkdir $interp; echo "$interp (sleep) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7 0" >$interp/stat; printf 'sleep\000600\000' >$interp/cmdline
` + c.proc + `
"$@" "interp:$interp:7:736c6565700036303000"; code=$?
read -r _ _ state _ <"$real/$interp/stat"; [ "$state" != T ] || echo "the interpreter was left stopped"; exit $code`, "sh", t.TempDir()}, p.argv...)
				cmd := exec.CommandContext(ctx, unshare, argv...)
				cmd.Env = []string{"PATH=/usr/bin:/bin"}
				cmd.WaitDelay = 5 * time.Second
				began := time.Now()
				out, err := cmd.CombinedOutput()
				took := time.Since(began)
				cancel()
				var exitErr *exec.ExitError
				if err != nil && !errors.As(err, &exitErr) {
					t.Fatalf("%s: %v", p.name, err)
				}
				if exitErr != nil && (exitErr.ExitCode() == 99 || bytes.Contains(out, []byte("unshare"))) {
					t.Skipf("this machine refuses a namespace of this user's: %s", bytes.TrimSpace(out))
				}
				got := cmd.ProcessState.ExitCode()
				// Nothing makes the late process arrive before the second listing, and on a busy
				// machine it can come after it, which reads as clean. A program with one listing
				// alone reads as clean every time.
				if c.late && got == QuiesceClean && late < 5 {
					late++
					goto again
				}
				if got != c.exit {
					t.Errorf("%s: exit %d, want %d: %s", p.name, got, c.exit, bytes.TrimSpace(out))
				} else if bytes.Contains(out, []byte("left stopped")) || bytes.Contains(out, []byte("cannot open")) {
					t.Errorf("%s: %s", p.name, bytes.TrimSpace(out))
				} else if c.tries && took < time.Second {
					t.Errorf("%s: gave up after %v; want at least a second of looking", p.name, took)
				}
			}
		})
	}
}

// The scan lists /proc twice and takes both. A pid is given out a moment before its process can
// be listed, so a listing that began in between can pass that pid by without the newest pid having
// moved since: about one scan in 700,000 against a chain made to do it. The second listing has it.
func TestTheScanListsTheProcessesTwice(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH")
	}
	out, err := exec.Command(node, "-e", `const lists=[["1","self"],["1","60","self"]],fs={readdirSync:()=>lists.shift()};`+clearFn+
		`process.stdout.write([...pids()].join(" "))`).CombinedOutput()
	if err != nil || string(out) != "1 60" {
		t.Errorf("the scan reads %q (%v); want 1 and 60, which only the second listing has", out, err)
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
