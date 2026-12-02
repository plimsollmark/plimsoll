"""What a tool call did on the machine the framework runs on: HostWatch records it, and
ToolCases (_shared.py) asserts that for a refused call it was nothing.

HostWatch looks in two ways, since neither is enough alone. Snapshots before and after the
call compare this process's descendants, the resource use of the children it has reaped,
and a private file tree that holds the working directory, HOME and the temporary directory
for the length of the call: they see what any code left there, native code included, and a
child that came and went. A Python audit hook (PEP 578) sees, in every thread while the
call is in flight, each start of a process, each opening of a file for writing and each
other change of a file anywhere on the machine, and each compile or execution of the
call's code in this process. Linux only: the process snapshot reads /proc.

Not seen: what native code (a C extension, ctypes) does when it leaves nothing in the
private tree and no child this process reaps or still holds; a write to a file that was
open before the call; a read, or a connection out; the call's code run in this process
after its text was changed; and anything after the second snapshot."""

from __future__ import annotations

import contextlib
import hashlib
import os
import resource
import stat
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple
from unittest.mock import patch

# Audit events that start a process. Python raises them wherever the function was imported
# from and however it is called: os.popen, asyncio's subprocesses and os.spawnv end in one.
PROCESS_EVENTS = frozenset({
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "os.spawn", "pty.spawn",
})
# Audit events that change a file; "open" is judged by its flags.
FILE_EVENTS = frozenset({
    "os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.link", "os.symlink", "os.truncate", "os.chmod", "os.chown",
    "os.utime", "os.setxattr", "os.removexattr", "sqlite3.connect",
})
WRITING = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

# The one watch in flight. A hook cannot be removed once added, so it is added once for the
# process, and does nothing while no watch is in flight.
_watching: Optional["HostWatch"] = None
_hook_added = False


def _hook(event: str, args: Tuple[Any, ...]) -> None:
    watch = _watching
    if watch is not None:
        watch.audit(event, args)


def _holds(code: types.CodeType, marker: str) -> bool:
    return any(_holds(c, marker) if isinstance(c, types.CodeType) else isinstance(c, str) and marker in c
               for c in code.co_consts)


class HostWatch:
    """``with HostWatch(marker).watching() as watch: ...`` then ``watch.findings``: one line
    for each thing seen, its kind first (process, child, reaped, file, tree, code).
    ``marker`` is a string the call's code holds. ``hook=False`` leaves the audit hook out
    and ``snapshots=False`` the snapshots, so a test can show what each sees on its own."""

    def __init__(self, marker: str, *, hook: bool = True, snapshots: bool = True) -> None:
        self.marker = marker
        self.hook = hook
        self.snapshots = snapshots
        self.findings: List[str] = []
        self.root = Path()

    def kinds(self) -> Set[str]:
        return {f.split(":", 1)[0] for f in self.findings}

    def audit(self, event: str, args: Tuple[Any, ...]) -> None:
        if event in PROCESS_EVENTS:
            self.findings.append(f"process: {event} {args!r:.300}")
        elif event == "open":
            path, _, flags = args
            # An int is a file that is open already (a pipe's end, say).
            if not isinstance(path, int) and isinstance(flags, int) and flags & WRITING:
                self.findings.append(f"file: open for writing {path!r}")
        elif event in FILE_EVENTS:
            self.findings.append(f"file: {event} {args!r:.300}")
        elif event == "compile":
            source = args[0]
            text = source.decode("utf-8", "replace") if isinstance(source, (bytes, bytearray)) else source
            if isinstance(text, str) and self.marker in text:
                self.findings.append(f"code: compiled in this process as {args[1]!r}")
        elif event == "exec" and isinstance(args[0], types.CodeType) and _holds(args[0], self.marker):
            self.findings.append(f"code: executed in this process as {args[0].co_filename!r}")

    @contextlib.contextmanager
    def _fork_exec(self) -> Iterator[None]:
        # multiprocessing's spawn and forkserver start a child by _posixsubprocess.fork_exec,
        # which raises no audit event. subprocess.Popen holds its own reference, and raises one.
        import _posixsubprocess

        real = _posixsubprocess.fork_exec

        def fork_exec(*args: Any) -> Any:
            self.findings.append(f"process: _posixsubprocess.fork_exec {args[0]!r:.300}")
            return real(*args)

        with patch.object(_posixsubprocess, "fork_exec", fork_exec):
            yield

    @contextlib.contextmanager
    def _armed(self) -> Iterator[None]:
        global _watching, _hook_added
        if not self.hook:
            yield
            return
        if not _hook_added:
            sys.addaudithook(_hook)
            _hook_added = True
        if _watching is not None:
            raise RuntimeError("one HostWatch at a time")
        with self._fork_exec():
            _watching = self
            try:
                yield
            finally:
                _watching = None

    @contextlib.contextmanager
    def watching(self) -> Iterator["HostWatch"]:
        with tempfile.TemporaryDirectory(prefix="plimsoll-host-watch-") as d, contextlib.ExitStack() as restore:
            self.root = Path(d).resolve()
            for name in ("work", "home", "tmp"):
                (self.root / name).mkdir()
                (self.root / name / "kept.txt").write_text("as it was\n")
            # Times in the past: a file made and removed between the snapshots moves its
            # directory's time, however soon after the first one.
            for path in [self.root, *self.root.rglob("*")]:
                os.utime(path, ns=(0, 0))
            restore.callback(os.chdir, os.getcwd())
            os.chdir(self.root / "work")
            tmp = str(self.root / "tmp")
            settings = {"HOME": str(self.root / "home"), "TMPDIR": tmp, "TEMP": tmp, "TMP": tmp}
            restore.enter_context(patch.dict(os.environ, settings))
            restore.enter_context(patch.object(tempfile, "tempdir", tmp))
            before = self._snapshot()
            with self._armed():
                yield self
            if self.snapshots:
                self._compare(before, self._snapshot())

    def _snapshot(self) -> Tuple[Set[Tuple[int, str, str]], Any, Dict[str, Any]]:
        return _descendants(), resource.getrusage(resource.RUSAGE_CHILDREN), _tree(self.root)

    def _compare(self, before: Any, after: Any) -> None:
        for pid, _, name in sorted(after[0] - before[0]):
            self.findings.append(f"child: process {pid} ({name}) is new")
        if after[1] != before[1]:
            self.findings.append("reaped: a child process ran and was waited for")
        for path in sorted(set(before[2]) | set(after[2])):
            if path not in before[2]:
                self.findings.append(f"tree: {path} is new")
            elif path not in after[2]:
                self.findings.append(f"tree: {path} is gone")
            elif before[2][path] != after[2][path]:
                self.findings.append(f"tree: {path} changed")


def _descendants() -> Set[Tuple[int, str, str]]:
    """This process's descendants, zombies included, as (pid, start time, name): never the
    whole machine's list, where an unrelated process may start at any time."""
    stats: Dict[int, Tuple[int, str, str]] = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                text = Path("/proc", entry, "stat").read_text(errors="replace")
            except OSError:  # it ended while the list was read
                continue
            # The name is in parentheses and may hold any character; the fields follow it.
            name, rest = text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2:].split()
            stats[int(entry)] = (int(rest[1]), rest[19], name)
    if os.getpid() not in stats:
        raise RuntimeError("/proc does not list this process, so a snapshot of its children would prove nothing")
    found: Set[int] = set()
    level = {os.getpid()}
    while level:
        level = {pid for pid, (parent, _, _) in stats.items() if parent in level} - found
        found |= level
    return {(pid, stats[pid][1], stats[pid][2]) for pid in found}


def _tree(root: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for path in [root, *root.rglob("*")]:
        st = path.lstat()
        content = ""
        if stat.S_ISLNK(st.st_mode):
            content = os.readlink(path)
        elif stat.S_ISREG(st.st_mode):
            content = hashlib.sha256(path.read_bytes()).hexdigest()
        out[str(path.relative_to(root))] = (st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, content)
    return out
