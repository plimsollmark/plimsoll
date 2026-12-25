# The leftover cases the sweep's two programs (node's SweepScript and QuiesceScript, and the native
# helper's sweep and quiesce commands) are held to: sessionkit's TestSweepProgramsAgreeInANamespace
# runs each in a user and PID namespace of its own on this machine's kernel, and sandbox's
# TestDockerSweepProgramsAgree in a throwaway container of the project image (under runc, and
# under gVisor with SANDBOX_DOCKER_RUNTIME=runsc). The program kills every process but its
# ancestors, so each case runs as process 1 of a namespace or container of its own.
#
#   python3 -I sweep-cases.py CASE
#
# PLIMSOLL_SWEEP and PLIMSOLL_QUIESCE are JSON lists: the program's command line before its
# arguments. PLIMSOLL_CASE_DIR is a folder the case may fill (a private tmpfs in a container);
# PLIMSOLL_CASE_PRIVATE=1 says nothing else writes to its file system, so a budget can be set to
# the byte. It prints one JSON line: the program's exit status, and for each process the case
# started whether it is still running (a zombie counts as not, a half-exited process as running).
import ctypes, json, os, signal, subprocess, sys, time

SWEEP = json.loads(os.environ["PLIMSOLL_SWEEP"])
QUIESCE = json.loads(os.environ["PLIMSOLL_QUIESCE"])
CASE_DIR = os.environ.get("PLIMSOLL_CASE_DIR", "/tmp")
PRIVATE = os.environ.get("PLIMSOLL_CASE_PRIVATE") == "1"
ENTRIES = "200000"


def stat_fields(pid):
    st = open("/proc/%d/stat" % pid, "rb").read()
    return st[st.rindex(b")") + 2:].split(b" ")


def state(pid):
    try:
        return stat_fields(pid)[0].decode()
    except FileNotFoundError:
        return "gone"


def running(pid):
    # A zombie (Z or X, one thread) is not; a process whose leader exited while another thread
    # runs reads Z with more than one, and is.
    try:
        f = stat_fields(pid)
    except FileNotFoundError:
        return False
    return not (f[0] in (b"Z", b"X") and f[17] == b"1")


def until(pred, what):
    for _ in range(500):
        if pred():
            return
        time.sleep(0.01)
    raise SystemExit("the case never reached: " + what)


def find(cmd):
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if open("/proc/%s/cmdline" % d, "rb").read() == cmd:
                    return int(d)
            except OSError:
                pass
    return None


def ident(pid, start=None, cmd=None):
    f = stat_fields(pid)
    if cmd is None:
        cmd = open("/proc/%d/cmdline" % pid, "rb").read()
    return "%d:%s:%s" % (pid, start if start is not None else f[19].decode(), cmd.hex())


def sleeper(n):
    p = subprocess.Popen(["sleep", str(n)])
    until(lambda: open("/proc/%d/cmdline" % p.pid, "rb").read() == b"sleep\0%d\0" % n, "sleep %d started" % n)
    return p


def used(path):
    s = os.statvfs(path)
    return (s.f_blocks - s.f_bfree) * s.f_bsize


def run(prog, args):
    return subprocess.run(prog + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def sweep(budget, measure, dirs, keep=()):
    return run(SWEEP, [str(budget), ENTRIES, measure, dirs] + list(keep))


def report(code, **procs):
    print(json.dumps({"exit": code, "running": {k: running(v) for k, v in sorted(procs.items())}}, sort_keys=True))


def fill(n):
    with open(os.path.join(CASE_DIR, "plimsoll-case-fill"), "wb") as f:
        f.write(b"\1" * n)
        f.flush()
        os.fsync(f.fileno())


case = sys.argv[1]
if case == "clean":
    report(sweep(0, "statfs", ""))
elif case == "leftovers":
    a, b = sleeper(600), sleeper(601)
    c = subprocess.Popen(["sleep", "602"], start_new_session=True)
    # An orphan: its parent, a shell, exits at once, so it is reparented to this process.
    subprocess.run(["sh", "-c", "sleep 603 >/dev/null 2>&1 &"])
    until(lambda: find(b"sleep\x00603\x00") is not None, "the orphan started")
    orphan = find(b"sleep\x00603\x00")
    report(sweep(0, "statfs", ""), a=a.pid, b=b.pid, c=c.pid, orphan=orphan)
elif case == "respawner":
    # Starts a new child each time one ends, so a round that kills only the child finds another.
    r = subprocess.Popen(["sh", "-c", "while :; do sleep 0.05 & wait; done"])
    time.sleep(0.2)
    report(sweep(0, "statfs", ""), respawner=r.pid)
elif case == "chain":
    # Each process starts the next and exits, so one that was listed may be gone, with another
    # running, by the time it is read: the sweep ends the chain or fails, never exits 0 while it
    # runs. The pipe every link holds open tells whether one does. The kept processes have lower
    # pids, so the scan reads them between listing a link and reading it.
    kept = [subprocess.Popen(["sleep", "610"]) for _ in range(60)]
    until(lambda: all(open("/proc/%d/cmdline" % k.pid, "rb").read() == b"sleep\x00610\x00" for k in kept), "the kept processes started")
    keep = [ident(k.pid) for k in kept]
    r, w = os.pipe()
    if os.fork() == 0:
        while True:
            if os.fork():
                os._exit(0)
    os.close(w)
    time.sleep(0.02)
    p = subprocess.Popen(SWEEP + ["0", ENTRIES, "statfs", ""] + keep, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while True:  # process 1 here: it reaps the links as well as the sweep
        pid, st = os.wait()
        if pid == p.pid:
            break
    p.returncode = os.waitstatus_to_exitcode(st)
    os.set_blocking(r, False)
    try:
        runs = os.read(r, 1) != b""
    except BlockingIOError:
        runs = True
    print(json.dumps({"exit": "clean while the chain runs" if p.returncode == 0 and runs else "ended or refused", "running": {}}))
elif case in ("kept", "kept-other-cmdline", "kept-other-start"):
    kept, stray = sleeper(604), sleeper(605)
    if case == "kept":
        k = ident(kept.pid)
    elif case == "kept-other-cmdline":
        k = ident(kept.pid, cmd=b"sleep\x00606\x00")
    else:
        k = ident(kept.pid, start=stat_fields(kept.pid)[19].decode() + "0")
    report(sweep(0, "statfs", "", [k]), kept=kept.pid, stray=stray.pid)
elif case == "interp":
    # Only the kept processes marked as interpreters are stopped while the sweep looks, and each goes
    # on after; not one the marked identity does not fit (its pid came back to another process).
    interp, second, other, reused, stray = (sleeper(n) for n in (611, 615, 612, 613, 614))
    keep = ["interp:" + ident(interp.pid), "interp:" + ident(second.pid), ident(other.pid), ident(reused.pid),
            "interp:" + ident(reused.pid, start=stat_fields(reused.pid)[19].decode() + "0")]
    # On a busy machine a sweep can be over before an interpreter has taken its SIGSTOP, and then nothing stopped or
    # went on (the sweep does not wait for it: its scans decide). So sweep again until both were seen to, 40 at most.
    stopped, code = dict.fromkeys(("interp", "second", "other", "reused"), False), 0
    for _ in range(40):
        code = code or sweep(0, "statfs", "", keep)
        for k, p in (("interp", interp), ("second", second), ("other", other), ("reused", reused)):
            stopped[k] = stopped[k] or os.waitid(os.P_PID, p.pid, os.WCONTINUED | os.WNOHANG) is not None
        if stopped["interp"] and stopped["second"]:
            break
    report({"sweep": code, "stopped and went on": stopped}, interp=interp.pid, second=second.pid, other=other.pid, reused=reused.pid, stray=stray.pid)
elif case == "interp-busy":
    # An honest interpreter whose four threads start one program after another: no sweep of ten
    # gives up on it.
    src = """import subprocess, threading
def w():
    while True: subprocess.run(["true"])
for _ in range(4): threading.Thread(target=w).start()
"""
    k = subprocess.Popen([sys.executable, "-I", "-c", src])
    until(lambda: find(b"true\x00") is not None, "the interpreter started a program")
    codes = [sweep(0, "statfs", "", ["interp:" + ident(k.pid)]) for _ in range(10)]
    report(codes, interp=k.pid)
elif case == "zombie":
    z = subprocess.Popen(["sleep", "9000"])
    os.kill(z.pid, signal.SIGKILL)
    until(lambda: state(z.pid) == "Z", "the zombie")
    report(sweep(0, "statfs", ""), zombie=z.pid)
elif case == "half-exited":
    # A process whose leader called pthread_exit while another thread runs: its /proc entry
    # reads Z while it runs on.
    src = """import ctypes, threading, time
libc = ctypes.CDLL(None)
libc.prctl(15, b"x) Z 1 1 (", 0, 0, 0)
def spin():
    while True: time.sleep(0.05)
threading.Thread(target=spin).start()
time.sleep(0.1)
libc.pthread_exit(None)
"""
    h = subprocess.Popen([sys.executable, "-I", "-c", src])
    until(lambda: state(h.pid) == "Z" and stat_fields(h.pid)[17] == b"2", "the half-exited process")
    code = sweep(0, "statfs", "")
    # Its last thread dies a moment after the kill; a sweep that did not kill it leaves it running.
    for _ in range(100):
        if state(h.pid) == "gone" or (state(h.pid) == "Z" and stat_fields(h.pid)[17] == b"1"):
            break
        time.sleep(0.01)
    report(code, half=h.pid)
elif case == "statfs-under":
    report(sweep(1 << 62, "statfs", "/proc," + CASE_DIR))
elif case == "statfs-over":
    fill(1 << 20)
    report(sweep(1, "statfs", CASE_DIR))
elif case == "statfs-exact":
    if not PRIVATE:
        raise SystemExit("statfs-exact needs a private file system (PLIMSOLL_CASE_PRIVATE=1)")
    fill(1 << 20)
    n = used(CASE_DIR)
    print(json.dumps({"exit": [sweep(n, "statfs", CASE_DIR), sweep(n - 1, "statfs", CASE_DIR)], "running": {}}, sort_keys=True))
elif case == "statfs-missing":
    report(sweep(1, "statfs", "/no/such/plimsoll-folder"))
elif case == "statfs-second-missing":
    report(sweep(1 << 62, "statfs", "/proc,/no/such/plimsoll-folder"))
elif case == "budget-zero-missing":
    report(sweep(0, "statfs", "/no/such/plimsoll-folder"))
elif case == "budget-negative":
    # Refused before anything is killed: node takes "-1" for an option of its own (exit 9), the
    # helper refuses it as a malformed command (exit 2); either way the session reads a non-zero
    # status as an unproven sweep. Reported as "refused" so both programs give one verdict.
    stray = sleeper(609)
    code = sweep(-1, "statfs", CASE_DIR)
    report("refused" if code != 0 else code, stray=stray.pid)
elif case == "quiesce":
    kept, stray = sleeper(607), sleeper(608)
    report(run(QUIESCE, [ident(kept.pid)]), kept=kept.pid, stray=stray.pid)
elif case == "quiesce-clean":
    report(run(QUIESCE, []))
else:
    raise SystemExit("no case " + case)
