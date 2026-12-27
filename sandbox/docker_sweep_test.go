package sandbox_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// sweepProgram is one of the two programs that run a session's sweep and quiesce: node with
// sessionkit's scripts (every provider but docker) and the native helper's commands (docker's,
// sessionkit.NativeSweeper). The tests below run each case against both, and every case must
// give the same verdict from both: the rule is written twice, and this is what keeps it one.
type sweepProgram struct {
	name           string
	sweep, quiesce []string // the command line before the arguments
}

func sweepPrograms() []sweepProgram {
	native := sessionkit.NativeSweeper
	return []sweepProgram{
		{"node", sessionkit.NodeSweeper.SweepArgv(0, "", nil, nil)[:len(sessionkit.NodeArgv("-e", sessionkit.SweepScript))], sessionkit.NodeSweeper.QuiesceArgv(nil)},
		{"native", native.SweepArgv(0, "", nil, nil)[:2], native.QuiesceArgv(nil)},
	}
}

// shellWords is argv quoted for sh.
func shellWords(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// throwaway runs script (sh) in a throwaway container of d's project image as user, with the
// native helper a test handed in mounted over the image's, and returns its combined output.
// The sweep and the quiesce kill every process but their ancestors, so they can only be tried
// inside a container of their own.
func throwaway(t *testing.T, d *sandbox.DockerSandbox, user, script string, docker ...string) string {
	t.Helper()
	args := append([]string{"run", "--rm", "--network", "none", "--user", user}, runtimeArgs(d)...)
	args = append(args, sandbox.NativeHelperMountArgs()...)
	args = append(args, docker...)
	args = append(args, "--entrypoint", "sh", d.ProjectImage, "-c", script)
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// sweepIn runs script (sh, with $SWEEP holding node's sweep program) in a throwaway container
// of the project image as the provider's default guest uid.
func sweepIn(t *testing.T, script string, docker ...string) string {
	t.Helper()
	d := sessionDocker(t) // the same skip-or-require rules as the session tests
	return throwaway(t, d, "61000:61000", script, append([]string{"-e", "SWEEP=" + sessionkit.SweepScript}, docker...)...)
}

// A disk budget of 0 means no bound, so the sweep measures nothing: past the entry
// bound, or at a directory it cannot read, it used to end the session anyway. Node's alone:
// the walk is not ported to the native helper (sessionkit.NativeSweeper), and the budget of 0
// is the differential cases' budget-zero-missing.
func TestDockerSweepWithNoBudgetMeasuresNothing(t *testing.T) {
	t.Parallel()
	sandbox.HeavyDockerTest(t)
	got := sweepIn(t, `node -e 'const fs = require("fs"); fs.mkdirSync("/tmp/d"); for (let i = 0; i <= 200000; i++) fs.writeFileSync("/tmp/d/" + i, "")'
node -e "$SWEEP" 0 200000 walk /tmp >/dev/null; echo "none=$?"
node -e "$SWEEP" 1073741824 200000 walk /tmp >/dev/null; echo "budget=$?"`,
		// In memory, not the image's layer: 200,001 files made and deleted on a hosted runner's disk
		// went with 7 s in which no other docker test finished (2026-12-27).
		"--tmpfs", "/tmp:size=16m,nr_inodes=250000")
	if got != "none=0\nbudget=10" {
		t.Fatalf("got %q; want no verdict on files without a budget (none=0), and the entry bound with one (budget=10)", got)
	}
}

// The walk opens a folder the guest closed (mode 000) to count what is in it, and puts its
// mode back: the next call meets it closed, as the guest left it (OpenShell's conformance case
// FileListingNamesAFolderItCannotEnter failed when the walk left it 0700, 2026-11-27).
// sessionkit's TestSweepWalkMeasuresAClosedFolderAndLeavesItClosed is the same case on the
// machine's own kernel, where a namespace of this user's can be made. Node's alone (the walk).
func TestDockerSweepWalkKeepsAFolderModeTheGuestSet(t *testing.T) {
	t.Parallel()
	got := sweepIn(t, `mkdir -p /tmp/w/shut/inner && echo b > /tmp/w/shut/b && echo c > /tmp/w/shut/inner/c && chmod 000 /tmp/w/shut/inner /tmp/w/shut
node -e "$SWEEP" 1073741824 200000 walk /tmp/w; echo " exit=$?"
stat -c %a /tmp/w/shut; ls /tmp/w/shut >/dev/null 2>&1 && echo ls=read || echo ls=refused
chmod 700 /tmp/w/shut; stat -c %a /tmp/w/shut/inner`)
	lines := strings.Split(got, "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], `"entries":4`) || !strings.HasSuffix(lines[0], " exit=0") || lines[1] != "0" || lines[2] != "ls=refused" || lines[3] != "0" {
		t.Fatalf("got %q; want a clean sweep counting the 4 entries (shut, b, inner, c), then shut and inner still mode 0 and shut unreadable", got)
	}
}

// Measured by statfs, a session's tmpfs counts a file deleted while a process still
// holds it open, which a walk of the directory cannot see. Both programs measure by statfs;
// the walk is node's alone.
func TestDockerSweepStatfsCountsAnOpenDeletedFile(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	for _, p := range sweepPrograms() {
		script := `node -e 'require("fs").writeFileSync("/m/big", Buffer.alloc(16 << 20))'
exec 3</m/big; rm /m/big
` + shellWords(p.sweep) + ` 8388608 200000 statfs /m >/dev/null; echo "statfs=$?"`
		want := "statfs=10"
		if p.name == "node" {
			script += "\n" + shellWords(p.sweep) + ` 8388608 200000 walk /m >/dev/null; echo "walk=$?"`
			want += "\nwalk=0"
		}
		if got := throwaway(t, d, "61000:61000", script, "--tmpfs", "/m:size=32m"); got != want {
			t.Errorf("%s: got %q; want the deleted 16 MiB over an 8 MiB budget by statfs (10), and invisible to node's walk (0)", p.name, got)
		}
	}
}

// identJS prints one process's identity as the sweep and the quiesce read it
// (pid:starttime:cmdline-hex); stateJS one process's state, or "gone".
const (
	identJS = `const fs=require("node:fs");const d=process.argv[1];
const st=fs.readFileSync("/proc/"+d+"/stat","latin1");const f=st.slice(st.lastIndexOf(")")+2).split(" ");
process.stdout.write(d+":"+f[19]+":"+fs.readFileSync("/proc/"+d+"/cmdline").toString("hex"))`
	stateJS = `const fs=require("node:fs");const d=process.argv[1];let st;
try{st=fs.readFileSync("/proc/"+d+"/stat","latin1")}catch{process.stdout.write("gone");process.exit(0)}
process.stdout.write(st.slice(st.lastIndexOf(")")+2).split(" ")[0])`
)

// The quiesce before a project call kills every process of the session's, the
// interpreters it keeps included, so that nothing of it runs while plimsoll starts a
// process in the container: until the runner guard has loaded, a process of the same
// uid can read the starting process's stdin, which carries the report key, and its
// memory. It spares only plimsoll's own processes, named by identity.
//
// Killing, not stopping: a stopped process can arrange its own SIGCONT before it is
// stopped (an asynchronous descriptor notification, a POSIX timer), so a stop is not a
// lasting boundary. Both programs.
func TestDockerQuiesceKillsEverythingOfTheSessions(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	for _, p := range sweepPrograms() {
		got := throwaway(t, d, "61000:61000", `node -e 'setInterval(()=>{}, 1000)' & interp=$!
sleep 600 & stray=$!
sleep 1
own=$(node -e "$IDENT" $$)
`+shellWords(p.quiesce)+` "$own" >/dev/null 2>&1; echo "quiesce=$?"
echo "interp=$(node -e "$STATE" $interp)"
echo "stray=$(node -e "$STATE" $stray)"`, "-e", "IDENT="+identJS, "-e", "STATE="+stateJS)
		// Checked line by line: a shell may report a killed background job of its own.
		for _, want := range []string{"quiesce=0", "interp=gone", "stray=gone"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: got %q; want %q among its lines (everything of the session's killed)", p.name, got, want)
			}
		}
	}
}

// asGuestJS runs its arguments as a command under the provider's default guest uid and
// exits with its status (99 for none).
const asGuestJS = `process.setgid(61000);process.setuid(61000);
const r=require("child_process").spawnSync(process.argv[1],process.argv.slice(2),{stdio:"ignore"});process.exit(r.status===null?99:r.status)`

// A process the quiesce may not signal is never counted as dealt with: a kill refused
// for permission leaves it unresolved, so the quiesce gives up, exit 1, and the call
// does not start. Every process of a session's container runs as the guest uid, so the
// test makes the one exception itself: the container starts as root, leaves a process
// running as root, and runs the quiesce as the guest uid. Both programs.
func TestDockerQuiesceFailsOnAProcessItCannotKill(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	for _, p := range sweepPrograms() {
		got := throwaway(t, d, "0:0", `sleep 600 & root=$!
sleep 1
node -e "$ASGUEST" `+shellWords(p.quiesce)+`; echo "quiesce=$?"
echo "root=$(test -d /proc/$root && echo alive || echo gone)"`, "-e", "ASGUEST="+asGuestJS)
		for _, want := range []string{"quiesce=1", "root=alive"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: got %q; want %q among its lines (a process the quiesce cannot kill fails it)", p.name, got, want)
			}
		}
	}
}

// runtimeArgs runs a throwaway container under the suite's runtime, so these programs
// are tried under gVisor too when SANDBOX_DOCKER_RUNTIME=runsc: their reads of /proc
// differ there (a zombie lists no threads).
func runtimeArgs(d *sandbox.DockerSandbox) []string {
	if d.Runtime == "" {
		return nil
	}
	args := []string{"--runtime", d.Runtime}
	if d.Runtime == "runsc" {
		args = append(args, "--security-opt", "seccomp=unconfined") // as every run under gVisor (lockdownFlags)
	}
	return args
}

// zombieWorkload, a Python program, leaves two processes for a program in $PROG (a JSON
// command line: the sweep or the quiesce, with its arguments) to clear: a child killed and not
// reaped, so a zombie, and a process whose leader exited while another thread runs,
// named like a stat line to try the parse. gVisor lists no threads under task/ for
// either; the thread count tells them apart. It prints both states before and after,
// and the program's exit status. Waits are bounded polls, not fixed sleeps.
const zombieWorkload = `cat > /tmp/half.py <<'PY'
import ctypes, threading, time
libc = ctypes.CDLL(None)
libc.prctl(15, b"x) Z 1 1 (", 0, 0, 0)
def spin():
    while True: time.sleep(0.05)
threading.Thread(target=spin).start()
time.sleep(0.1)
libc.pthread_exit(None)
PY
python3 - <<'PY'
import json, os, signal, subprocess, time
def state(pid):
    try:
        st = open("/proc/%d/stat" % pid).read()
    except FileNotFoundError:
        return "gone"
    f = st[st.rindex(")") + 2:].split()
    return f[0] + " " + f[17]
def until(pid, want):
    for _ in range(250):
        if state(pid) == want:
            return
        time.sleep(0.02)
zombie = subprocess.Popen(["sleep", "9000"])
os.kill(zombie.pid, signal.SIGKILL)
half = subprocess.Popen(["python3", "/tmp/half.py"])
until(zombie.pid, "Z 1"); until(half.pid, "Z 2")
print("before", state(zombie.pid), "/", state(half.pid))
r = subprocess.run(json.loads(os.environ["PROG"]), capture_output=True)
print("exit", r.returncode)
until(half.pid, "Z 1")
print("after", state(zombie.pid), "/", state(half.pid))
PY`

// A child the sweep killed stays a zombie until its parent reaps it, and a Python
// interpreter idling between cells does not; under gVisor such a zombie once ended
// every session after the cell that left it (2026-10-15). The sweep and the quiesce,
// which share the kill loop, both clear the zombie, and kill the half-exited process
// rather than take it for dead. Both programs.
func TestDockerSweepAndQuiesceClearAZombieAndAHalfExitedProcess(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	for _, p := range sweepPrograms() {
		for _, c := range []struct {
			name string
			argv []string
		}{
			{"sweep", append(append([]string(nil), p.sweep...), "0", "200000", "statfs", "")},
			{"quiesce", p.quiesce},
		} {
			prog, _ := json.Marshal(c.argv)
			got := throwaway(t, d, "61000:61000", zombieWorkload, "-e", "PROG="+string(prog))
			if got != "before Z 1 / Z 2\nexit 0\nafter Z 1 / Z 1" {
				t.Errorf("%s %s: got %q; want the zombie (Z, one thread) and the half-exited process (Z, two threads) before, a clean exit, and both zombies after", p.name, c.name, got)
			}
		}
	}
}

// A zombie resolves only after a kill to it succeeded: one the program may not signal
// (root's, the program run as the guest uid) keeps the loop open until it gives up,
// exit 1, under gVisor (where the zombie lists no threads) as under runc. Both programs.
func TestDockerSweepFailsOnAZombieItCannotSignal(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	const script = `python3 - <<'PY'
import json, os, signal, subprocess, time
zombie = subprocess.Popen(["sleep", "9000"])
os.kill(zombie.pid, signal.SIGKILL)
for _ in range(250):
    st = open("/proc/%d/stat" % zombie.pid).read()
    if st[st.rindex(")") + 2] == "Z":
        break
    time.sleep(0.02)
def guest():
    os.setgid(61000); os.setuid(61000)
r = subprocess.run(json.loads(os.environ["PROG"]) + ["0", "200000", "statfs", ""], preexec_fn=guest, capture_output=True)
print("sweep", r.returncode)
PY`
	for _, p := range sweepPrograms() {
		prog, _ := json.Marshal(p.sweep)
		if got := throwaway(t, d, "0:0", script, "-e", "PROG="+string(prog)); got != "sweep 1" {
			t.Errorf("%s: got %q; want sweep 1 (a zombie it could not signal is never resolved)", p.name, got)
		}
	}
}

// TestDockerSweepProgramsAgree runs every case of sessionkit's testdata/sweep-cases.py (the
// differential cases: leftovers, a respawning process, kept identities and near misses of
// them, a zombie, a half-exited process, the disk budget by statfs to the byte, a missing
// folder, the quiesce) against both programs, each in a throwaway container of the Python
// image as process 1, under the suite's runtime, and requires each program's verdict to be the
// case's (sessionkit's testdata/sweep-cases.json). sessionkit's
// TestSweepProgramsAgreeInANamespace runs the same cases on this machine's own kernel.
func TestDockerSweepProgramsAgree(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	script, err := os.ReadFile("internal/sessionkit/testdata/sweep-cases.py")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("internal/sessionkit/testdata/sweep-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	type verdict struct {
		Exit    any             `json:"exit"`
		Running map[string]bool `json:"running"`
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		if k != "_comment" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var want verdict
		if err := json.Unmarshal(raw[name], &want); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, p := range sweepPrograms() {
			sw, _ := json.Marshal(p.sweep)
			qu, _ := json.Marshal(p.quiesce)
			args := append([]string{"run", "--rm", "--network", "none", "--user", "61000:61000", "--tmpfs", "/m:size=32m,mode=1777",
				"-e", "PLIMSOLL_SWEEP=" + string(sw), "-e", "PLIMSOLL_QUIESCE=" + string(qu),
				"-e", "PLIMSOLL_CASE_DIR=/m", "-e", "PLIMSOLL_CASE_PRIVATE=1"}, runtimeArgs(d)...)
			args = append(args, sandbox.NativeHelperMountArgs()...)
			args = append(args, "--entrypoint", "python3", d.ProjectImage, "-I", "-c", string(script), name)
			out, err := exec.Command("docker", args...).CombinedOutput()
			if err != nil {
				t.Errorf("%s, %s: docker run: %v\n%s", name, p.name, err, out)
				continue
			}
			var got verdict
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &got); err != nil {
				t.Errorf("%s, %s: the case printed %q: %v", name, p.name, out, err)
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %s: exit %v, running %v; want exit %v, running %v", name, p.name, got.Exit, got.Running, want.Exit, want.Running)
			}
		}
	}
}
