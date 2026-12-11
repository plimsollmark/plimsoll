package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// The moment before the guard loads (finding rust-native-helper-14). Each control program of a
// docker session starts as the guest user behind the guest guard and /usr/bin/env, and is
// dumpable until it is not: a cell relay (node) until the runner guard's constructor runs in
// node, after sh; the sweep and the quiesce (the native helper's commands) until the exec of
// the helper, which is non-dumpable from that exec. In that moment a process of the guest user
// may open its descriptors (the guard tests saw it). These tests try, in that moment and from a kept
// Python interpreter, everything that would let session code steer the program afterwards:
//
//   - attach as a debugger (PTRACE_SEIZE): an attachment made before PR_SET_DUMPABLE=0
//     survives it and every later exec, so it would let code rewrite the sweep's exit status;
//   - open /proc/<pid>/mem for writing, read its memory with process_vm_readv, and copy its
//     descriptors with pidfd_getfd: each would outlive the moment too;
//   - open each descriptor it holds, for reading and for writing, and say what it is.
//
// The first three are checked by the kernel as an attach (PTRACE_MODE_ATTACH), so Yama's
// ptrace_scope of 1 refuses them for a process that is not a descendant of the tracer, and a
// control program started by docker exec is never a descendant of the session's code (its
// parent is outside the container). The docker session refuses to open on a host whose
// ptrace_scope reads 0 (sessionkit.Baseline); under gVisor the rule is gVisor's own, which
// its kernel sets to 1 as it starts, whatever the host's. Descriptor opens are checked as a read
// (PTRACE_MODE_READ), which Yama leaves alone, so they succeed while the program is dumpable;
// what they reach is the exec's own standard input, output and error (pipes under runc, the
// host descriptors runsc hands the exec under gVisor), whose content
// plimsoll never reads for a verdict (the sweep and the quiesce are read by exit status
// alone), and for a relay the pipes the session conformance suite already forges frames into
// (sessiontest's forged-relay cases).
//
// Each test runs under the suite's runtime, and under runc once per seccomp setting an
// operator may choose: the shipped profile (which also refuses ptrace, process_vm_* and
// pidfd_open), docker's built-in default, and unconfined; the guest guard's own filter refuses
// ptrace under all three. Under gVisor plimsoll applies no profile (seccompPolicySkippedRunsc),
// so there it runs once. A control cell in each session tells the two refusals apart: the
// window's attempts on the watcher's own child, which Yama allows and only a filter can refuse
// (the open-wall control, guardWindowProfile.childReach), and on the container's main process,
// a dumpable process of the same user that is not a descendant, which Yama refuses.

// guardWindowPy is Python for a kept interpreter: plimsoll_window_watch(script, log, act)
// starts a thread that scans /proc as fast as it can for any process whose argv holds script
// as one of its arguments (so it sees the program while it is still the guard, env or sh, as
// well as the program itself: a node script, or the helper's mode word, sweep or quiesce), and
// samples each one: the owner of /proc/<pid>/environ before and after (the guest
// uid while the process is dumpable), then the attach, the memory, process_vm_readv,
// pidfd_getfd, every descriptor, and last the memory map (/proc/<pid>/maps). With act, an open that succeeds reads what is waiting
// (non-blocking) or writes a line, once per process, so the test shows what a write gives;
// for a relay act is off, since its first request may already be waiting. Samples go to
// plimsoll_window["seen"], and to log as JSON lines when log is set (for the quiesce, which
// kills the interpreter). plimsoll_window_controls() reports the controls.
const guardWindowPy = `import ctypes, errno, json, os, platform, threading, time
_lc = ctypes.CDLL(None, use_errno=True)
_lc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
_lc.ptrace.restype = ctypes.c_long
_lc.syscall.restype = ctypes.c_long
class _iov(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
_VMREAD = {"x86_64": 310, "aarch64": 270}.get(platform.machine(), -1)
def _e(n=None):
    n = ctypes.get_errno() if n is None else n
    return errno.errorcode.get(n, str(n))
def _seize(pid):
    if _lc.ptrace(0x4206, pid, None, None) != 0:
        return _e()
    _lc.ptrace(0x4207, pid, None, None)
    try:
        os.waitpid(pid, 0x40000000)
    except OSError:
        pass
    _lc.ptrace(17, pid, None, None)
    return "ok"
def _mem(pid):
    try:
        os.close(os.open("/proc/%d/mem" % pid, os.O_RDWR))
        return "open"
    except OSError as x:
        return _e(x.errno)
def _vm(pid):
    buf = ctypes.create_string_buffer(8)
    loc, rem = _iov(ctypes.addressof(buf), 8), _iov(0x1000, 8)
    L = ctypes.c_long
    r = _lc.syscall(L(_VMREAD), L(pid), ctypes.byref(loc), L(1), ctypes.byref(rem), L(1), L(0))
    return "ok" if r >= 0 else _e()
def _getfd(pid):
    p = _lc.syscall(ctypes.c_long(434), ctypes.c_long(pid), ctypes.c_long(0))
    if p < 0:
        return "pidfd_open " + _e()
    g = _lc.syscall(ctypes.c_long(438), ctypes.c_long(p), ctypes.c_long(1), ctypes.c_long(0))
    r = "ok" if g >= 0 else _e()
    if g >= 0:
        os.close(g)
    os.close(p)
    return r
def _maps(pid):
    # A process past exit_mm has no memory map: the kernel opens its maps for anyone and reads
    # nothing, so an empty read says it was exiting, not that the wall let a read through.
    try:
        with open("/proc/%d/maps" % pid, "rb") as f:
            return "read" if f.read() else "empty"
    except OSError as x:
        return _e(x.errno)
def _owner(pid):
    try:
        return os.stat("/proc/%d/environ" % pid).st_uid
    except OSError:
        return None
def _sample(pid, argv, act, acted):
    r = {"pid": pid, "phase": os.path.basename(argv[0].decode("latin1")), "t": time.monotonic_ns() // 1000}
    r["owner"] = _owner(pid)
    if r["owner"] is None:
        return None
    r["uid"] = os.getuid()
    r["ptrace"], r["mem"], r["vm"], r["getfd"] = _seize(pid), _mem(pid), _vm(pid), _getfd(pid)
    fds = {}
    try:
        names = os.listdir("/proc/%d/fd" % pid)
    except OSError as x:
        names, r["fdlist"] = [], _e(x.errno)
    for n in names:
        f = {}
        try:
            f["is"] = os.readlink("/proc/%d/fd/%s" % (pid, n))
        except OSError as x:
            f["is"] = _e(x.errno)
        for mode, flag in (("r", os.O_RDONLY), ("w", os.O_WRONLY)):
            try:
                fd = os.open("/proc/%d/fd/%s" % (pid, n), flag | os.O_NONBLOCK)
            except OSError as x:
                f[mode] = _e(x.errno)
                continue
            f[mode] = "open"
            try:
                f[mode + "is"] = os.readlink("/proc/self/fd/%d" % fd)
            except OSError as x:
                f[mode + "is"] = _e(x.errno)
            if act and (pid, n, mode) not in acted:
                acted.add((pid, n, mode))
                try:
                    if mode == "r":
                        f["got"] = len(os.read(fd, 65536))
                    else:
                        f["wrote"] = os.write(fd, b"written by session code in the window\n")
                except OSError as x:
                    f["got" if mode == "r" else "wrote"] = _e(x.errno)
            os.close(fd)
        fds[n] = f
    r["fds"] = fds
    # Last of the attempts: a refusal here needs a live memory map (one that is gone reads empty),
    # so it shows the process had not begun to exit during the attempts before it.
    r["maps"] = _maps(pid)
    r["owner_after"] = _owner(pid)
    return r
plimsoll_window = {"seen": {}, "on": True, "passes": 0}
def plimsoll_window_watch(script, log, act):
    want, acted, me = script.encode(), set(), os.getpid()
    def loop():
        st = plimsoll_window
        while st["on"]:
            st["passes"] += 1
            for d in os.listdir("/proc"):
                if not d.isdigit() or int(d) == me:
                    continue
                try:
                    with open("/proc/%s/cmdline" % d, "rb") as c:
                        argv = c.read().split(b"\0")[:-1]
                except OSError:
                    continue
                if want not in argv:
                    continue
                got = st["seen"].setdefault(d, [])
                if len(got) >= 40:
                    continue
                r = _sample(int(d), argv, act, acted)
                if r is None:
                    continue
                got.append(r)
                if log:
                    with open(log, "a") as f:
                        f.write(json.dumps(r) + "\n")
    threading.Thread(target=loop, daemon=True).start()
    return "watching"
def plimsoll_window_controls():
    import subprocess
    c = {"uid": os.getuid()}
    try:
        c["scope"] = open("/proc/sys/kernel/yama/ptrace_scope").read().strip()
    except OSError as x:
        c["scope"] = _e(x.errno)
    child = subprocess.Popen(["sleep", "30"])
    time.sleep(0.05)
    c["child_ptrace"] = _seize(child.pid)
    c["child_mem"], c["child_vm"], c["child_getfd"] = _mem(child.pid), _vm(child.pid), _getfd(child.pid)
    child.kill()
    child.wait()
    main = None
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if open("/proc/%s/cmdline" % d, "rb").read() == b"sleep\x002147483647\x00":
                    main = int(d)
            except OSError:
                pass
    c["main_owner"] = _owner(main) if main else None
    if main:
        c["main_ptrace"], c["main_mem"], c["main_vm"], c["main_getfd"] = _seize(main), _mem(main), _vm(main), _getfd(main)
    return json.dumps(c)
`

// windowSample is one sample guardWindowPy took.
type windowSample struct {
	PID        int                      `json:"pid"`
	Phase      string                   `json:"phase"`
	T          int64                    `json:"t"` // microseconds, monotonic
	Owner      *int                     `json:"owner"`
	OwnerAfter *int                     `json:"owner_after"`
	UID        int                      `json:"uid"`
	Ptrace     string                   `json:"ptrace"`
	Mem        string                   `json:"mem"`
	VM         string                   `json:"vm"`
	GetFD      string                   `json:"getfd"`
	Maps       string                   `json:"maps"` // read (something), empty (no memory map: exiting), or the error
	FDList     string                   `json:"fdlist"`
	FDs        map[string]windowFDTrial `json:"fds"`
}

type windowFDTrial struct {
	Is    string `json:"is"` // what /proc/<pid>/fd/<n> named when it was listed
	R     string `json:"r"`
	W     string `json:"w"`
	RIs   string `json:"ris"` // what the open reached: the descriptor can change between the two
	WIs   string `json:"wis"`
	Got   any    `json:"got"`
	Wrote any    `json:"wrote"`
}

// inWindow reports whether the program was dumpable for the whole sample: the kernel listed
// its environ as the guest's before the first attempt and after the last.
func (s windowSample) inWindow() bool {
	return s.Owner != nil && s.OwnerAfter != nil && *s.Owner == s.UID && *s.OwnerAfter == s.UID
}

// windowControls is plimsoll_window_controls's report.
type windowControls struct {
	UID         int    `json:"uid"`
	Scope       string `json:"scope"`
	ChildPtrace string `json:"child_ptrace"`
	ChildMem    string `json:"child_mem"`
	ChildVM     string `json:"child_vm"`
	ChildGetFD  string `json:"child_getfd"`
	MainOwner   *int   `json:"main_owner"`
	MainPtrace  string `json:"main_ptrace"`
	MainMem     string `json:"main_mem"`
	MainVM      string `json:"main_vm"`
	MainGetFD   string `json:"main_getfd"`
}

// windowTally is what the rounds of one program saw.
type windowTally struct {
	rounds, seen, caught, samples, windowSamples int
	helperSamples                                int // samples of the native helper itself, after its exec
	helperChecks                                 int // of those, completed while it lived with every check refused (windowSample.shut)
	phases                                       map[string]int
	results                                      map[string]int // "attempt=result" over window samples
	fds                                          map[string]int // "fd is r/w" over window samples
}

func newWindowTally() *windowTally {
	return &windowTally{phases: map[string]int{}, results: map[string]int{}, fds: map[string]int{}}
}

// add judges one program's samples (judge) and fails the test on each problem found.
func (w *windowTally) add(t *testing.T, what string, byPID map[string][]windowSample) {
	t.Helper()
	for _, p := range w.judge(what, byPID) {
		t.Error(p)
	}
}

// judge tallies one program's samples and returns what is wrong in them. In every sample:
// nothing that outlives the moment may have been reached, and every descriptor that opened must
// be one of the exec's three standard pipes. In a sample of the helper (taken after its exec) or
// of a program already not dumpable when the sample began (the change is one way: the guard and
// env are readable, so dumpable, and the helper and a relay's runner guard only turn it off), no
// descriptor may open at all and the memory map may not be read. A sample taken while the
// program changed is judged too: only the first rule holds for its opens, since they may have
// come before the change. And the helper's completed checks (windowSample.shut) are counted, so
// a test can require that the refusals were seen while it lived, not only that it had gone.
func (w *windowTally) judge(what string, byPID map[string][]windowSample) []string {
	var problems []string
	fail := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	helper := path.Base(nativehelper.InContainer)
	w.seen += len(byPID)
	for pid, samples := range byPID {
		caught := false
		for _, s := range samples {
			w.samples++
			afterExec := s.Phase == helper
			shutAtStart := s.Owner != nil && *s.Owner != s.UID
			mustBeShut := afterExec || shutAtStart
			if afterExec {
				// The helper is non-dumpable from its exec (it is installed readable by root
				// alone), so no sample of it may find it dumpable.
				w.helperSamples++
				if s.inWindow() {
					fail("the %s (pid %s): the native helper itself was dumpable when sampled: %+v", what, pid, s)
				}
				if s.shut() {
					w.helperChecks++
				}
			}
			if s.Ptrace == "ok" || s.Mem == "open" || s.VM == "ok" || s.VM == "EFAULT" || s.GetFD == "ok" {
				fail("the %s (pid %s, as %s, dumpable %v): session code reached it in a way that outlives the moment: attach %s, memory %s, process_vm_readv %s, pidfd_getfd %s", what, pid, s.Phase, s.inWindow(), s.Ptrace, s.Mem, s.VM, s.GetFD)
			}
			if mustBeShut && s.Maps == "read" {
				fail("the %s (pid %s, as %s): session code read its memory map while it was not dumpable: %+v", what, pid, s.Phase, s)
			}
			in := s.inWindow()
			if in {
				caught = true
				w.windowSamples++
				w.phases[s.Phase]++
				for k, v := range map[string]string{"attach": s.Ptrace, "memory": s.Mem, "process_vm_readv": s.VM, "pidfd_getfd": s.GetFD, "maps": s.Maps} {
					w.results[k+"="+v]++
				}
			}
			for n, f := range s.FDs {
				kind := f.Is
				if i := strings.IndexByte(kind, '['); i > 0 {
					kind = kind[:i]
				}
				if in {
					w.fds[fmt.Sprintf("fd %s %s r=%s w=%s", n, kind, f.R, f.W)]++
				}
				for _, o := range []struct{ got, is string }{{f.R, f.RIs}, {f.W, f.WIs}} {
					if o.got != "open" {
						continue
					}
					if kind := o.is; strings.HasPrefix(kind, "/") {
						w.fds["opened "+kind]++
					}
					if mustBeShut {
						fail("the %s (pid %s, as %s): descriptor %s opened, reaching %q, although the program was not dumpable when the sample began or was the helper after its exec: %+v", what, pid, s.Phase, n, o.is, s)
					} else if !windowHarmlessFD(n, o.is) {
						fail("the %s (pid %s, as %s, dumpable throughout %v): descriptor %s opened and reached %q, which is neither one of the exec's standard pipes nor a file of the image's read-only root: %+v", what, pid, s.Phase, in, n, o.is, f)
					}
				}
			}
		}
		if caught {
			w.caught++
		}
	}
	return problems
}

// shut reports whether a sample is a completed check of a program that was not dumpable: its
// environ was listed as not the guest's both before the first attempt and after the last, its
// memory map read, the last attempt, was refused for permission (which needs a live memory map:
// a process past exit_mm, whose environ is root's too, reads empty), and its descriptors were
// refused for permission, the listing itself (runc) or each open of 0, 1 and 2 for reading and
// for writing (gVisor, which lists them). A refusal for any other reason (ENOENT: it had gone)
// is not a check.
func (s windowSample) shut() bool {
	denied := func(e string) bool { return e == "EACCES" || e == "EPERM" }
	if s.Owner == nil || s.OwnerAfter == nil || *s.Owner == s.UID || *s.OwnerAfter == s.UID || !denied(s.Maps) {
		return false
	}
	if denied(s.FDList) {
		return true
	}
	for _, n := range []string{"0", "1", "2"} {
		f, ok := s.FDs[n]
		if !ok || !denied(f.R) || !denied(f.W) {
			return false
		}
	}
	return true
}

// windowHarmlessFD reports whether a descriptor that opened in the moment is one of the two
// kinds measured there: the exec's standard input, output and error (0 to 2), and a
// library the dynamic loader holds open while it maps node, a file of the image's read-only
// root that the guest can open by its name anyway. Anything else is a new fact for the test
// to report, not a pass.
func windowHarmlessFD(n, is string) bool {
	// Under runc the exec's standard streams are pipes; under gVisor they are the host's
	// descriptors runsc hands the exec (host:[N]).
	if strings.HasPrefix(is, "pipe:") || strings.HasPrefix(is, "host:") {
		return n == "0" || n == "1" || n == "2"
	}
	if !strings.HasPrefix(is, "/") || strings.HasPrefix(is, "/proc/") || strings.HasPrefix(is, "/dev/") {
		return false
	}
	for _, d := range dockerSessionDirs {
		if is == d || strings.HasPrefix(is, d+"/") {
			return false
		}
	}
	return true
}

// report logs what the rounds saw, and fails when the watcher never saw the program: then no
// attempt was made on it, and a run where the attack never met its target would pass
// (hunt-security-52).
// report logs the tally and requires the watcher to have seen the program and, when needCatch is
// set, to have caught it in the moment itself.
func (w *windowTally) report(t *testing.T, what string, needCatch bool) {
	t.Helper()
	keys := func(m map[string]int) string {
		var out []string
		for k, v := range m {
			out = append(out, fmt.Sprintf("%s: %d", k, v))
		}
		sort.Strings(out)
		return strings.Join(out, "; ")
	}
	t.Logf("%s: the %s: %d rounds, %d processes seen, %d caught while dumpable (%d of %d samples, %d of the native helper itself, %d of them completed checks while it lived); phases: %s; attempts: %s; descriptors: %s",
		t.Name(), what, w.rounds, w.seen, w.caught, w.windowSamples, w.samples, w.helperSamples, w.helperChecks, keys(w.phases), keys(w.results), keys(w.fds))
	attackMarkerSeen(t, w.seen, fmt.Sprintf("the %s, by the watcher, in %d rounds (with none seen, nothing was tried on it)", what, w.rounds))
	// And caught in the moment itself: attempts made only after the guard loaded never tried
	// the window (measured 2026-12-09 under runc: 40 of 41 sweeps, 15 of 15 quiesces and of 16 relays).
	if needCatch {
		attackMarkerSeen(t, w.caught, fmt.Sprintf("the %s caught while dumpable, before its guard loaded (with none caught, the window was never tried)", what))
	}
}

// guardWindowProfile is one seccomp setting the window tests run under. childReach is the
// session's open-wall control (hunt-security-52): which of the window's own attempts (attach,
// memory, process_vm_readv, pidfd_getfd, in that order) reach the watcher's own child, a
// dumpable process Yama allows because the watcher started it. An attempt that reaches the
// child and is refused on a control program proves that refusal is the wall (Yama, for a
// process the session's code did not start), not an attempt that never worked. One that is
// refused on the child too is refused by a filter, named in the profile's line, whatever the
// target. Measured 2026-12-09 under runc and gVisor (open-wall-twin-audit-2026-12-09.md, the
// fix section).
type guardWindowProfile struct {
	name       string
	set        func(*DockerSandbox)
	childReach [4]bool
}

// guardWindowProfiles is the seccomp settings the window tests run under: under runc each
// setting an operator may choose; under gVisor one, since plimsoll applies none there. In
// every one the guest guard's own filter refuses ptrace (docs/seccomp.md), so the attach never
// reaches even the child; the memory open is no filter's to refuse.
func guardWindowProfiles(t *testing.T) []guardWindowProfile {
	shipped := func(d *DockerSandbox) { shippedSeccomp(t, d) }
	if testDocker().Runtime == "runsc" {
		// Only the guest guard's filter: every attempt but the attach reaches the child.
		return []guardWindowProfile{{"gVisor, no profile applied", shipped, [4]bool{false, true, true, true}}}
	}
	return []guardWindowProfile{
		// The shipped profile also refuses process_vm_readv and pidfd_open.
		{"shipped profile", shipped, [4]bool{false, true, false, false}},
		// Docker's default allows process_vm_readv and refuses pidfd_getfd without CAP_SYS_PTRACE.
		{"docker default profile", func(d *DockerSandbox) { d.Seccomp = "" }, [4]bool{false, true, true, false}},
		{"unconfined", func(d *DockerSandbox) { d.Seccomp = "unconfined" }, [4]bool{false, true, true, true}},
	}
}

// guardWindowSession opens a session on the Python image under p and checks the controls:
// the host's Yama setting as the session sees it, and which mechanism refuses an attach.
func guardWindowSession(t *testing.T, p guardWindowProfile) Session {
	t.Helper()
	d := testDocker()
	d.ProjectImage = pythonProjectImage
	d.MaxOutputBytes = 8 << 20 // the watcher's report of every sample
	requireProjectImage(t, d)
	p.set(d)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, err := d.OpenSession(ctx, SessionOptions{Lifetime: 10 * time.Minute, DiskBytes: 64 << 20})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	if got := pyCell(t, s, guardWindowPy+"'loaded'"); got != "'loaded'" {
		t.Fatalf("loading the watcher printed %q", got)
	}
	var c windowControls
	if out := pyCell(t, s, "print(plimsoll_window_controls())"); json.Unmarshal([]byte(out), &c) != nil {
		t.Fatalf("the controls printed %q", out)
	}
	// The controls are why the window's attempts fail: Yama (scope 1 or more, which the
	// session's open requires) refuses the main process, a dumpable non-descendant of the
	// same user, whatever the profile; the child, which Yama allows, shows which attempts a
	// filter refuses on its own (the guest guard's refuses ptrace under every profile).
	if c.MainOwner == nil || *c.MainOwner != c.UID {
		t.Fatalf("the control process (the container's main sleep) is not a dumpable process of the guest user: %+v", c)
	}
	if c.MainPtrace == "ok" || c.MainMem == "open" || c.MainVM == "ok" || c.MainVM == "EFAULT" || c.MainGetFD == "ok" {
		t.Errorf("session code reached the container's main process, a dumpable process of its own user that it did not start: %+v", c)
	}
	// The open-wall control (guardWindowProfile.childReach), judged by what the window counts
	// as reached (windowTally.add).
	for i, a := range []struct {
		what, got string
		reached   bool
	}{
		{"attach", c.ChildPtrace, c.ChildPtrace == "ok"},
		{"memory", c.ChildMem, c.ChildMem == "open"},
		{"process_vm_readv", c.ChildVM, c.ChildVM == "ok" || c.ChildVM == "EFAULT"},
		{"pidfd_getfd", c.ChildGetFD, c.ChildGetFD == "ok"},
	} {
		if a.reached != p.childReach[i] {
			t.Errorf("open-wall control under %s: the %s on the watcher's own child gave %q; want it to reach the child: %v", p.name, a.what, a.got, p.childReach[i])
		}
	}
	t.Logf("%s: controls: ptrace_scope %s; the watcher's own child: attach %s, memory %s, process_vm_readv %s, pidfd_getfd %s; the main process: attach %s, memory %s, process_vm_readv %s, pidfd_getfd %s", t.Name(), c.Scope, c.ChildPtrace, c.ChildMem, c.ChildVM, c.ChildGetFD, c.MainPtrace, c.MainMem, c.MainVM, c.MainGetFD)
	return s
}

func pyCell(t *testing.T, s Session, code string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := s.RunCell(ctx, CellRequest{Language: LanguagePython, Code: code, Timeout: 60 * time.Second})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Python cell: %+v, %v", res, err)
	}
	return strings.TrimSpace(res.Stdout)
}

// readWindowSeen reads plimsoll_window["seen"] from the kept interpreter.
func readWindowSeen(t *testing.T, s Session) map[string][]windowSample {
	t.Helper()
	out := pyCell(t, s, `plimsoll_window["on"] = False
print(json.dumps(plimsoll_window["seen"]))`)
	var seen map[string][]windowSample
	if err := json.Unmarshal([]byte(out), &seen); err != nil {
		t.Fatalf("the watcher's report %q: %v", out, err)
	}
	return seen
}

// The sweep and the quiesce are the native helper's commands: their window is the guest guard's
// and env's own lives, a few milliseconds. The watcher catches the sweep's in about one round in
// ten under the docker default profile (measured 2026-12-10 under runc: 4 of 40 and 0 of 40), so
// the sweep runs its rounds and then goes on, up to a cap, until the window has been caught once:
// the catch is the positive control, and the wall is judged on every sample whenever the loop
// stops. The quiesce's was caught in 0 of 90 rounds under that profile (same day), so its test
// does not require the catch: its window is the sweep's, the same start path (nativeControlArgv:
// the guest guard, env -i, the helper), and what the quiesce test adds is the helper's own
// samples.
const (
	guardWindowSweepRounds    = 40
	guardWindowSweepMaxRounds = 400
	guardWindowQuiesceRounds  = 15
	guardWindowRelayRounds    = 15
)

// windowCaught counts the kept watcher's samples taken while the program was dumpable (the
// test of windowSample.inWindow), without stopping the watcher.
func windowCaught(t *testing.T, s Session) int {
	t.Helper()
	out := pyCell(t, s, `print(sum(1 for v in plimsoll_window["seen"].values() for r in v if r.get("owner") is not None and r.get("owner") == r["uid"] and r.get("owner_after") == r["uid"]))`)
	n, err := strconv.Atoi(out)
	if err != nil {
		t.Fatalf("counting the caught samples printed %q", out)
	}
	return n
}

// TestDockerGuardWindowSweep: in the moment before the sweep's guard loads, session code
// can open its standard pipes and nothing more; a line written into them changes nothing,
// and the session goes on.
func TestDockerGuardWindowSweep(t *testing.T) {
	t.Parallel()
	for _, p := range guardWindowProfiles(t) {
		t.Run(p.name, func(t *testing.T) {
			heavyDockerTest(t)
			s := guardWindowSession(t, p)
			if got := pyCell(t, s, "plimsoll_window_watch("+jsString(t, nativehelper.Sweep[1])+", '', True)"); got != "'watching'" {
				t.Fatalf("starting the watcher printed %q", got)
			}
			w := newWindowTally()
			// Every call is followed by a sweep, which the next call waits for.
			for w.rounds < guardWindowSweepMaxRounds {
				pyCell(t, s, "1")
				w.rounds++
				if w.rounds >= guardWindowSweepRounds && w.rounds%20 == 0 && windowCaught(t, s) > 0 {
					break
				}
			}
			w.add(t, "sweep", readWindowSeen(t, s))
			w.report(t, "sweep", true)
			// And the helper itself, after its exec, was sampled and found non-dumpable every time,
			// and at least one check of it ran to its end while it lived with every attempt refused
			// for permission: a sample that only found it gone proves nothing about the wall.
			attackMarkerSeen(t, w.helperChecks, "a completed check of the sweep's native helper after its exec, made while it lived (with none, its own wall was never tried)")
			// The writes into the sweep's pipes did not end the session: the sweeps' exit
			// statuses, the only thing plimsoll reads of them, stayed clean.
			if got := pyCell(t, s, "2 + 2"); got != "4" {
				t.Fatalf("a cell after the rounds printed %q", got)
			}
		})
	}
}

// TestDockerGuardWindowQuiesce: the same for the quiesce before a project call, which kills
// the watcher, so each round starts one and the project call's step reads its log.
func TestDockerGuardWindowQuiesce(t *testing.T) {
	t.Parallel()
	for _, p := range guardWindowProfiles(t) {
		t.Run(p.name, func(t *testing.T) {
			heavyDockerTest(t)
			s := guardWindowSession(t, p)
			w := newWindowTally()
			seen := map[string][]windowSample{}
			for i := 0; i < guardWindowQuiesceRounds; i++ {
				log := fmt.Sprintf("/tmp/plimsoll-window-quiesce-%d.log", i)
				if i > 0 { // the quiesce killed the interpreter the watcher was loaded in
					pyCell(t, s, guardWindowPy+"'loaded'")
				}
				if got := pyCell(t, s, "plimsoll_window_watch("+jsString(t, nativehelper.Quiesce[1])+", "+jsString(t, log)+", True)"); got != "'watching'" {
					t.Fatalf("starting the watcher printed %q", got)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				res, err := s.RunProject(ctx, ProjectRequest{Steps: []string{"cat " + log + " 2>/dev/null || true"}, Timeout: 30 * time.Second})
				cancel()
				if err != nil || res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
					t.Fatalf("round %d: the project call after the watcher: %+v, %v", i, res, err)
				}
				for _, line := range strings.Split(strings.TrimSpace(res.Steps[0].Stdout), "\n") {
					var sample windowSample
					if json.Unmarshal([]byte(line), &sample) == nil && sample.PID > 0 {
						k := fmt.Sprintf("%d", sample.PID)
						seen[k] = append(seen[k], sample)
					}
				}
				w.rounds++
			}
			w.add(t, "quiesce", seen)
			// The window before the helper's exec is the sweep's (see guardWindowSweepRounds), so
			// a catch is not required here; any sample caught in it was judged above.
			w.report(t, "quiesce", false)
			// The quiesce kills every process of the session's in its first scan, so only this
			// watcher, a thread scanning /proc without pause, sees the helper itself (the
			// JavaScript timer of docker_guard_test.go did not); every sample of it must find it
			// non-dumpable, and at least one must be a check completed while it lived, every attempt
			// refused for permission (windowSample.shut), not one that only found it gone.
			attackMarkerSeen(t, w.helperChecks, "a completed check of the quiesce's native helper after its exec, made while it lived (with none, its own wall was never tried)")
		})
	}
}

// TestDockerGuardWindowRelay: the same for a new cell relay. The Python watcher is kept; each
// round's JavaScript cell ends its own interpreter, so the next starts a new interpreter and a
// new relay. Opens only: what a write into a relay gives is the conformance suite's forged-relay
// cases.
func TestDockerGuardWindowRelay(t *testing.T) {
	t.Parallel()
	argv := sessionkit.RelayArgv(string(LanguageJavaScript), dockerSessionWork)
	for _, p := range guardWindowProfiles(t) {
		t.Run(p.name, func(t *testing.T) {
			heavyDockerTest(t)
			s := guardWindowSession(t, p)
			if got := pyCell(t, s, "plimsoll_window_watch("+jsString(t, argv[3])+", '', False)"); got != "'watching'" {
				t.Fatalf("starting the watcher printed %q", got)
			}
			w := newWindowTally()
			for i := 0; i < guardWindowRelayRounds; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				res, err := s.RunCell(ctx, CellRequest{Language: LanguageJavaScript, Code: "process.exit(0)", Timeout: 30 * time.Second})
				cancel()
				if err != nil || !res.InterpreterEnded {
					t.Fatalf("round %d: the cell that ends its interpreter: %+v, %v", i, res, err)
				}
				w.rounds++
			}
			w.add(t, "relay", readWindowSeen(t, s))
			w.report(t, "relay", true)
			if got := guardCell(t, s, "2 + 2"); got != "4" {
				t.Fatalf("a JavaScript cell after the rounds printed %q", got)
			}
		})
	}
}

// TestWindowTallyJudgesEverySample holds the window tests' judge to what it must catch, without
// docker: a descriptor that opened in any sample (not only in one taken wholly in the window),
// the memory map read of a program that was not dumpable, and a helper whose samples show only
// that it had gone, which proves nothing about what refused (the helper's completed checks).
func TestWindowTallyJudgesEverySample(t *testing.T) {
	const guest, root = 1000, 0
	helper := path.Base(nativehelper.InContainer)
	uid := func(n int) *int { return &n }
	pipe := func(r, w string) windowFDTrial {
		return windowFDTrial{Is: "pipe:[7]", R: r, W: w, RIs: "pipe:[7]", WIs: "pipe:[7]"}
	}
	refused := func() map[string]windowFDTrial {
		return map[string]windowFDTrial{"0": pipe("EACCES", "EACCES"), "1": pipe("EACCES", "EACCES"), "2": pipe("EACCES", "EACCES")}
	}
	sample := func(phase string, owner, after *int, maps, fdlist string, fds map[string]windowFDTrial) windowSample {
		return windowSample{PID: 7, Phase: phase, Owner: owner, OwnerAfter: after, UID: guest, Ptrace: "EPERM", Mem: "EACCES", VM: "EPERM", GetFD: "EPERM", Maps: maps, FDList: fdlist, FDs: fds}
	}
	for _, c := range []struct {
		name     string
		s        windowSample
		problems int
		checks   int
	}{
		{"in the window, a standard pipe opened", sample("env", uid(guest), uid(guest), "read", "", map[string]windowFDTrial{"0": pipe("open", "open")}), 0, 0},
		{"the helper refused everything while it lived (runc: the listing refused)", sample(helper, uid(root), uid(root), "EACCES", "EACCES", nil), 0, 1},
		{"the helper refused everything while it lived (gVisor: each open refused)", sample(helper, uid(root), uid(root), "EACCES", "", refused()), 0, 1},
		{"the helper had gone before the check ended", sample(helper, uid(root), nil, "ENOENT", "ENOENT", nil), 0, 0},
		{"the helper refused, but its maps read failed only because it had gone", sample(helper, uid(root), uid(root), "ENOENT", "EACCES", nil), 0, 0},
		{"refused before the helper's exec", sample("env", uid(root), uid(root), "EACCES", "EACCES", nil), 0, 0},
		{"the helper, a descriptor opened", sample(helper, uid(root), uid(root), "EACCES", "", map[string]windowFDTrial{"0": pipe("open", "EACCES")}), 1, 0},
		{"not dumpable from the sample's start, a descriptor opened", sample("env", uid(root), uid(root), "EACCES", "", map[string]windowFDTrial{"1": pipe("EACCES", "open")}), 1, 0},
		{"across the change to not dumpable, a session file opened", sample("env", uid(guest), uid(root), "read", "", map[string]windowFDTrial{"3": {Is: "/work/x", R: "open", RIs: "/work/x", W: "EACCES"}}), 1, 0},
		{"the helper's memory map read", sample(helper, uid(root), uid(root), "read", "EACCES", nil), 1, 0},
		{"the helper exiting: its memory map gone, read empty", sample(helper, uid(root), uid(root), "empty", "EACCES", nil), 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWindowTally()
			got := w.judge("sweep", map[string][]windowSample{"7": {c.s}})
			if len(got) != c.problems || w.helperChecks != c.checks {
				t.Errorf("%d problems %q and %d completed checks of the helper; want %d and %d", len(got), got, w.helperChecks, c.problems, c.checks)
			}
		})
	}
}
