"""The agent workspace against a fake session: what it sends (file calls for files, fixed
steps for commands, the model's text only in files), what it refuses, and how it reads
results. The real thing runs in docker_workspace_check.py, which client_test.go runs when
docker is there."""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
import unittest
import unittest.mock
from typing import Any, Callable, Dict, List, Optional, Tuple

from plimsoll_client import CancelHandle, ExecOutcome, Workspace, WorkspaceCallError, WorkspaceChangedError, WorkspacePathError, WorkspaceTooLargeError
from plimsoll_client.errors import RequestCanceledError
from plimsoll_client import files as fs
from plimsoll_client import workspace as ws
from plimsoll_client.types import Artifact, ProjectResult, SessionSummary, StepResult
from tests import _local_helper
from tests._files_fake import MemoryFiles, glob_match, glob_refused
from tests._files_fake import result as files_result

ROOT = "/work"
MAX = ws.MAX_READ_BYTES
HERE = os.path.dirname(os.path.abspath(__file__))


def result(
    *,
    exit_code: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    artifacts: Optional[Dict[str, bytes]] = None,
    timed_out: bool = False,
    outcome: str = "completed",
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
    steps: Optional[List[StepResult]] = None,
) -> ProjectResult:
    if steps is None:
        steps = [
            StepResult(
                command="",
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                timed_out=timed_out,
                duration_ms=1,
                stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            )
        ]
    return ProjectResult(
        provider="fake",
        isolation="container",
        environment="",
        software_identity="",
        duration_ms=1,
        record=None,
        outcome=outcome,
        detail="",
        steps=tuple(steps),
        artifacts=tuple(Artifact(p, c) for p, c in (artifacts or {}).items()),
        artifacts_truncated=False,
        advice=(),
    )


def own(files: Dict[str, str], name: str) -> str:
    """What a call sent in one of a command's own files, whose name ends in the call's own digits."""
    (found,) = [content for path, content in files.items() if path.startswith(name)]
    return found


def run_argv(files: Dict[str, str]) -> List[str]:
    """The program a run call starts: the words after `exec` in its script."""
    words = shlex.split(own(files, ws._RUN), posix=True)
    return words[words.index("exec") + 1 :]


class FakeSession:
    """Records every project call and every file call. A project call answers the queued
    results, else what ``on_run`` makes of a run call's program, else a completed call whose
    requested artifacts come from ``artifacts``. A file call goes to ``mem``, a tree in
    memory answered as the helper answers."""

    def __init__(self) -> None:
        self.calls: List[Tuple[Dict[str, str], List[str], List[str], Optional[float]]] = []
        self.kwargs: List[Dict[str, Any]] = []
        self.file_kwargs: List[Dict[str, Any]] = []
        self.replies: List[ProjectResult] = []
        self.artifacts: Dict[str, bytes] = {ws.STATE_DIR + "/cwd": (ROOT + "\n").encode()}
        self.on_run: Optional[Callable[[List[str]], ProjectResult]] = None
        self.mem = MemoryFiles(ROOT)
        self.work_dir = ROOT
        self.closed = False

    def run_project(self, files: Any, steps: List[str], artifacts: List[str] = (), *, timeout: Optional[float] = None, **kw: Any) -> ProjectResult:
        self.calls.append((dict(files or {}), list(steps), list(artifacts), timeout))
        self.kwargs.append(kw)
        if self.replies:
            return self.replies.pop(0)
        if self.on_run is not None and [ws.step_kind(step) for step in steps] == ["run"]:
            return self.on_run(run_argv(files))
        return result(artifacts={a: self.artifacts[a] for a in artifacts if a in self.artifacts})

    def run_files(self, op: fs.FilesOperation, **kw: Any) -> fs.FilesResult:
        self.file_kwargs.append(kw)
        return self.mem.run_files(op)

    def close(self) -> SessionSummary:
        self.closed = True
        return SessionSummary(session="fake", calls=len(self.calls), last_record_sha256="", end="closed")

    @property
    def last(self) -> Tuple[Dict[str, str], List[str], List[str], Optional[float]]:
        return self.calls[-1]

    @property
    def ops(self) -> List[fs.FilesOperation]:
        return self.mem.calls


class ExecTests(unittest.TestCase):
    def test_command_travels_as_a_file_and_the_step_is_fixed(self) -> None:
        s = FakeSession()
        s.replies.append(result(stdout=b"hi\n", artifacts={ws.STATE_DIR + "/cwd": b"/work/src\n"}))
        out = Workspace(s).exec("cd src && echo hi")
        files, steps, artifacts, timeout = s.last
        (name,) = files
        self.assertRegex(name, r"^\.plimsoll-shell\.cmd-[0-9a-f]{16}$")
        self.assertEqual(files[name], "cd src && echo hi")
        self.assertEqual(steps, [f"__plimsoll_t={name[-16:]}; {ws._EXEC_STEP}"])
        self.assertNotIn("echo hi", steps[0])
        self.assertEqual(artifacts, [ws.STATE_DIR + "/cwd"])
        self.assertEqual(timeout, 120.0)
        self.assertIsInstance(out, ExecOutcome)
        self.assertEqual(out.stdout, b"hi\n")
        self.assertEqual(out.stdout_text, "hi\n")
        self.assertEqual(out.exit_code, 0)
        self.assertEqual(out.cwd, "/work/src")
        self.assertEqual(out.result.outcome, "completed")

    def test_the_exec_step_writes_its_state_only_inside_the_folder_it_checked(self) -> None:
        # Finding release-139: code in the sandbox can make the state folder a link. The step
        # removes a link there (the link alone), goes into the folder and checks it by its
        # physical name and owner, before the command and again before saving, and writes
        # only relative to the folder it entered, each new file made where nothing was.
        step = ws._EXEC_STEP
        enter = '{ cd "$__plimsoll_s" && [ "$(pwd -P)" = "$__plimsoll_s" ] && [ -O . ]; }'
        self.assertEqual(step.count(enter), 2)
        first, second = step.index(enter), step.rindex(enter)
        self.assertLess(step.index('[ -L "$__plimsoll_s" ] && rm -f "$__plimsoll_s"'), first)
        self.assertLess(first, step.index('mv -f "$__plimsoll_w/.plimsoll-shell.cmd-$__plimsoll_t" cmd'))
        self.assertLess(step.index('. "$__plimsoll_s/cmd"'), second)
        self.assertLess(second, step.index("rm -f env.new cwd.new && (set -C; "))
        self.assertIn("(set -C; printf '%s\\n' \"$__plimsoll_d\" > cwd.new && unset ", step)
        self.assertIn("&& export -p > env.new)", step)
        self.assertIn("&& mv -f env.new env && mv -f cwd.new cwd; then", step)
        self.assertIn("exit 125", step[:step.index('mv -f "$__plimsoll_w/')])
        # Nothing after the first check names a file of the state by its full path but the
        # reads (the saved exports and the command), so a swap after it changes no write.
        for write in ('> "$__plimsoll_s', 'mv -f "$__plimsoll_s', '>> "$__plimsoll_s'):
            self.assertNotIn(write, step)

    def test_nonzero_exit_and_timeout_are_outcomes(self) -> None:
        s = FakeSession()
        s.replies.append(result(exit_code=3, stderr=b"no\n"))
        out = Workspace(s).exec("false")
        self.assertEqual((out.exit_code, out.stderr, out.timed_out), (3, b"no\n", False))
        s.replies.append(result(exit_code=124, timed_out=True, outcome="timed_out"))
        out = Workspace(s).exec("sleep 99", timeout=1)
        self.assertTrue(out.timed_out)
        self.assertEqual(s.last[3], 1.0)

    def test_the_root_is_the_opens_and_costs_no_call(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        self.assertEqual(w.root, ROOT)
        self.assertEqual((s.calls, s.ops), ([], []))
        # A session whose open stated none is asked once, by a program: no shell text.
        s.work_dir = ""
        s.replies.append(result(stdout=b"/home/user\n"))
        w = Workspace(s)
        self.assertEqual((w.root, w.root), ("/home/user", "/home/user"))
        self.assertEqual(len(s.calls), 1)
        self.assertEqual(run_argv(s.last[0]), ["pwd"])
        s.replies.append(result(stdout=b"not a path\n"))
        with self.assertRaises(RuntimeError):
            Workspace(s).root
        s.replies.append(result(steps=[]))  # a daemon that answers no step's report
        with self.assertRaises(ws.WorkspaceCallError):
            Workspace(s).root
        self.assertEqual(s.ops, [])

    def test_a_timeout_past_the_ceiling_is_clamped(self) -> None:
        s = FakeSession()
        w = Workspace(s, timeout=10, max_timeout=30)
        w.exec("true", timeout=300)
        self.assertEqual(s.last[3], 30.0)
        s.mem.put("f", b"x")
        w.read("f")
        self.assertEqual(s.file_kwargs[-1]["timeout"], 10.0)

    def test_refusals(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        with self.assertRaises(ValueError):
            w.exec("echo \x00")
        with self.assertRaises(TypeError):
            w.exec(b"ls")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Workspace(s, timeout=0)
        self.assertEqual(s.calls, [])

    def test_a_timeout_that_is_not_a_number_is_refused_before_any_call(self) -> None:
        # NaN is neither above nor below 0, so a check written "timeout <= 0" let it through
        # and every call of the workspace was then refused: an adapter that checks before
        # its open had opened a session nothing could run in.
        s = FakeSession()
        nan = float("nan")
        for bad in (nan, 0, -1, True, "30", None):
            with self.subTest(timeout=bad), self.assertRaises(ValueError):
                ws.check_timeout(bad)
        with self.assertRaises(ValueError):
            Workspace(s, timeout=nan)
        with self.assertRaises(ValueError):
            Workspace(s, max_timeout=nan)
        self.assertEqual(s.calls, [])
        # Infinity is a timeout a call can use: it is cut to the longest budget the wire holds.
        self.assertEqual(ws.check_timeout(float("inf")), float("inf"))
        self.assertEqual(ws.check_timeout(30), 30.0)

    def test_a_calls_own_timeout_is_held_to_the_same_rule(self) -> None:
        # A call's timeout had a copy of the rule that took True as 1 s and "5" as 5 s, and
        # handed NaN to the session past the cap.
        s = FakeSession()
        w = Workspace(s, max_timeout=30)
        for bad in (float("nan"), True, "5", 0, -1):
            for name, call in (("exec", lambda: w.exec("true", timeout=bad)), ("run", lambda: w.run(["true"], timeout=bad))):
                with self.subTest(call=name, timeout=bad), self.assertRaises(ValueError):
                    call()
        self.assertEqual((s.calls, s.file_kwargs), ([], []))
        w.exec("true", timeout=5)
        self.assertEqual(s.last[3], 5.0)

    def test_an_answer_without_a_usable_result_is_an_error_that_keeps_the_answer(self) -> None:
        # The answer was checked like any other (its tier, its record), so an adapter can
        # still state what the daemon said about the call.
        for outcome, steps, said in (("setup_failed", [], "did not run"), ("runner_failed", [], "may have run"),
                                     ("protocol_error", None, "may have run"), ("completed", [], "may have run")):
            with self.subTest(outcome=outcome):
                s = FakeSession()
                answer = result(outcome=outcome, steps=steps)
                s.replies.append(answer)
                with self.assertRaises(ws.WorkspaceCallError) as caught:
                    Workspace(s).exec("true")
                self.assertIsInstance(caught.exception, RuntimeError)
                self.assertIs(caught.exception.result, answer)
                self.assertIn(said, str(caught.exception))

    def test_the_same_command_is_the_same_request_in_one_workspace_alone(self) -> None:
        # The session's repeat hint compares requests (finding hunt-quality-740).
        def requests(call: Callable[[Workspace], Any], *workspaces: Workspace) -> int:
            n = len(s.calls)
            for w in workspaces:
                call(w)
            return len({json.dumps(c) for c in s.calls[n:]})

        s = FakeSession()
        w, other = Workspace(s), Workspace(s)
        same: List[Callable[[Workspace], Any]] = [lambda w: w.exec("true"), lambda w: w.run(["true"]), lambda w: w.run(["true"], env={}, stdin="")]
        for call in same:
            self.assertEqual(requests(call, w, w, w), 1)
            self.assertEqual(requests(call, w, other), 2)
        # A second name of a file, made after one call, keeps what the next call of the same
        # digits writes there: a call that can carry a credential never has the same digits.
        for secret in (lambda w: w.run(["true"], env={"TOKEN": "x"}), lambda w: w.run(["true"], stdin="x")):
            self.assertEqual(requests(secret, w, w, w), 3)
        s.calls.clear()
        for call in (*same[:2], lambda w: w.exec("true "), lambda w: w.run(["true", ""])):
            call(w)
        self.assertEqual(len({name[-16:] for files, _, _, _ in s.calls for name in files}), 4)


class PathTests(unittest.TestCase):
    def test_resolve(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        self.assertEqual(w.resolve("a/b.txt"), "a/b.txt")
        self.assertEqual(w.resolve("./a/../b"), "b")
        self.assertEqual(w.resolve("."), ".")
        self.assertEqual(w.resolve(ROOT + "/x/y"), "x/y")
        self.assertEqual(w.resolve(ROOT), ".")
        self.assertEqual((s.calls, s.ops), ([], []))
        for bad in ("", "../x", "a/../../x", "/etc/passwd", ROOT + "x/y", "a\nb", "a\\b", "a\x01b"):
            with self.assertRaises(WorkspacePathError, msg=bad):
                w.resolve(bad)
        with self.assertRaises(WorkspacePathError):
            w.read(".")
        with self.assertRaises(WorkspacePathError):
            w.write(ws.STATE_DIR + "/cmd", "x")
        with self.assertRaises(WorkspacePathError):
            w.read(ws.STATE_DIR)
        with self.assertRaises(WorkspacePathError):
            w.remove(ws.STATE_DIR + "/env")
        for mine in (ws._CMD, ws._RUN, ws._IN_B64, ws._IN, ws.STATE_DIR + ".persist-1.tar", ws.STATE_DIR + ".x/y"):
            with self.assertRaises(WorkspacePathError, msg=mine):
                w.write(mine, "x")
        self.assertEqual(w._path(".plimsoll-shellx", folder=False), ".plimsoll-shellx")  # only the folder's name and a dot after it are plimsoll's
        self.assertEqual(s.ops, [])

    def test_a_double_slash_is_resolved_as_the_sandbox_reads_it(self) -> None:
        # Finding release-47 (candidate d): resolve("/work//etc/passwd") returned
        # "/etc/passwd", an absolute path naming another file, from the method that promises
        # one relative to the work directory; the sandbox reads it as /work/etc/passwd.
        w = Workspace(FakeSession())
        self.assertEqual(w.resolve(ROOT + "//etc/passwd"), "etc/passwd")
        self.assertEqual(w.resolve(ROOT + "/a//b"), "a/b")
        self.assertEqual(w.resolve(ROOT + "/"), ".")
        for bad in (ROOT + "//../etc", ROOT + "/a/../../etc", "//etc/passwd"):
            with self.assertRaises(WorkspacePathError, msg=bad):
                w.resolve(bad)

    def test_the_state_directory_is_refused_however_the_slashes_are_written(self) -> None:
        for confined in (True, False):
            s = FakeSession()
            w = Workspace(s, confined=confined)
            for lead in ("/", "//", "///", "//./"):
                for rest in ("", "/env", ".cmd"):
                    path = lead + ROOT.lstrip("/") + "/" + ws.STATE_DIR + rest
                    for op in (w.read, w.read_whole, w.stat, w.remove, lambda p: w.write(p, b"x"), lambda p: list(w.list(p))):
                        with self.assertRaises(WorkspacePathError, msg=path):
                            op(path)
            self.assertEqual(s.ops, [])

    def test_a_name_a_listing_returned_as_bytes_is_named_back_by_them(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.mem.put("caf\udce9.txt", b"latin-1 name")  # the byte 0xe9, not UTF-8
        [entry] = list(w.list())
        self.assertEqual(entry.path, b"caf\xe9.txt")
        self.assertEqual(w.read(entry.path), b"latin-1 name")
        self.assertEqual(w.read(os.fsdecode(entry.path)), b"latin-1 name")
        self.assertEqual(s.ops[-1].path, b"caf\xe9.txt")


class FileTests(unittest.TestCase):
    def test_read_is_one_file_call(self) -> None:
        s = FakeSession()
        s.mem.put("a.txt", b"hello world")
        w = Workspace(s)
        self.assertEqual(w.read("a.txt", max_bytes=5), b"hello")
        self.assertEqual(s.ops[-1], fs.FilesRead(b"a.txt", offset=0, max_bytes=5, scope="work"))
        self.assertEqual(w.read("a.txt", max_bytes=5, offset=6), b"world")
        self.assertEqual(w.read("a.txt", offset=99), b"")
        self.assertEqual(s.calls, [])
        for bad in ({"max_bytes": MAX + 1}, {"max_bytes": 0}, {"offset": -1}, {"max_bytes": True}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                w.read("a.txt", **bad)  # type: ignore[arg-type]

    def test_each_error_is_the_python_error_it_names(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.mem.put("dir/f", b"x")
        s.mem.put("secret", b"x")
        s.mem.unreadable.add(s.mem.abs("secret"))
        s.mem.link("out", "/etc")
        s.mem.link("inside", "dir/f")
        with self.assertRaises(FileNotFoundError) as caught:
            w.read("missing")
        self.assertEqual((caught.exception.errno, caught.exception.filename), (errno.ENOENT, "missing"))
        with self.assertRaises(IsADirectoryError):
            w.read("dir")
        with self.assertRaises(PermissionError):
            w.read("secret")
        with self.assertRaises(NotADirectoryError):
            w.read("dir/f/x")
        with self.assertRaises(WorkspacePathError):
            w.read("out/passwd")  # a link that leaves the work directory
        self.assertEqual(w.read("inside"), b"x")  # one that stays inside is followed
        for error, cls, code in (("not_regular", OSError, errno.ENXIO), ("no_space", OSError, errno.ENOSPC),
                                 ("read_only", OSError, errno.EROFS), ("too_large", OSError, errno.EFBIG),
                                 ("other", OSError, errno.EIO), ("scan_limit", WorkspaceTooLargeError, None)):
            with self.subTest(error=error):
                s.mem.fail["FilesRead"] = [files_result(error=error, errno="EIO" if error == "other" else "")]
                with self.assertRaises(cls) as caught:
                    w.read("dir/f")
                if code is not None:
                    self.assertEqual(caught.exception.errno, code)
        # An "other" error's errno is read by its name, and only a name for a number: an answer
        # naming another attribute of the errno module is EIO, an OSError still.
        for name, code in (("ENOSPC", errno.ENOSPC), ("errorcode", errno.EIO), ("__doc__", errno.EIO), ("EBOGUS", errno.EIO), ("", errno.EIO)):
            with self.subTest(errno_name=name):
                s.mem.fail["FilesRead"] = [files_result(error="other", errno=name)]
                with self.assertRaises(OSError) as caught:
                    w.read("dir/f")
                self.assertEqual((type(caught.exception), caught.exception.errno), (OSError, code))

    def test_a_call_that_timed_out_or_got_no_answer_is_an_error_and_is_not_repeated(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.mem.fail["FilesWrite"] = [files_result(outcome="timed_out")]
        with self.assertRaises(TimeoutError):
            w.write("f", b"x")
        self.assertEqual(len(s.ops), 1)
        for outcome in ("runner_failed", "protocol_error"):
            answer = files_result(outcome=outcome)
            s.mem.fail["FilesWrite"] = [answer]
            with self.subTest(outcome=outcome), self.assertRaises(ws.WorkspaceCallError) as caught:
                w.write("f", b"x")
            self.assertIs(caught.exception.result, answer)
            self.assertIn("may have run", str(caught.exception))
        self.assertEqual(len(s.ops), 3)
        self.assertIsNone(s.mem.get("f"))

    def test_write_is_one_replace_that_makes_the_folders(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        w.write("src/x.py", "print('é')\n")
        self.assertEqual(s.ops, [fs.FilesWrite(b"src/x.py", "print('é')\n".encode(), mode="replace", make_parents=True, scope="work")])
        self.assertEqual(s.mem.get("src/x.py"), "print('é')\n".encode())
        w.write("nul", "a\x00b")  # text with a NUL is bytes like any other now
        self.assertEqual(s.mem.get("nul"), b"a\x00b")
        w.write("empty", b"")
        self.assertEqual(s.mem.get("empty"), b"")
        self.assertEqual(s.calls, [])
        with self.assertRaises(TypeError):
            w.write("x", 3)  # type: ignore[arg-type]

    def test_a_write_past_4_mib_is_pieces_then_one_join_never_an_append_or_a_shell(self) -> None:
        # Finding release-143: an append follows a link at the name, so a later piece could
        # reach a file of the guest's choosing. Each piece is a new file at a name of
        # plimsoll's, and one join call, the helper's own, makes the file of them: no project
        # call, so no shell text.
        s = FakeSession()
        s.mem.put("blob.bin", b"old")
        data = bytes(range(256)) * ((2 * ws.MAX_WRITE_BYTES + 5) // 256 + 1)  # three pieces
        Workspace(s).write("blob.bin", data)
        writes = [o for o in s.ops if isinstance(o, fs.FilesWrite)]
        # First the file there is opened for writing, by an append of nothing.
        self.assertEqual((writes[0].path, writes[0].mode, bytes(writes[0].content)), (b"blob.bin", "append", b""))
        pieces = writes[1:]
        self.assertEqual([o.mode for o in pieces], ["create_only"] * 3)
        self.assertTrue(all(ws._is_state_name(bytes(o.path).decode()) for o in pieces), [o.path for o in pieces])
        self.assertEqual(len({o.path for o in pieces}), 3)
        self.assertTrue(all(len(o.content) <= ws.MAX_WRITE_BYTES for o in pieces))
        self.assertEqual(b"".join(o.content for o in pieces), data)
        self.assertEqual(s.calls, [])
        # The join is the last call: the file's name, the pieces in order, the digest of the
        # whole content, a replace that makes the folders on the way.
        join = s.ops[-1]
        self.assertIsInstance(join, fs.FilesJoin)
        self.assertEqual((join.path, list(join.pieces), join.mode, join.make_parents, join.scope),
                         (b"blob.bin", [o.path for o in pieces], "replace", True, "work"))
        self.assertEqual(join.sha256, hashlib.sha256(data).digest())
        self.assertFalse(any(isinstance(o, fs.FilesRename) for o in s.ops))
        self.assertEqual(s.mem.get("blob.bin"), data)
        self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])

    def test_a_write_past_4_mib_names_its_file_only_to_look_at_it_and_to_join_into_it(self) -> None:
        # A new file: nothing to open; the join makes the folders on the way, as a write does.
        s = FakeSession()
        data = b"n" * (ws.MAX_WRITE_BYTES + 1)
        Workspace(s).write("deep/er/new.bin", data)
        self.assertEqual(s.mem.get("deep/er/new.bin"), data)
        self.assertEqual([o for o in s.ops if isinstance(o, fs.FilesMakeDir)], [])
        named = [o for o in s.ops if getattr(o, "path", None) == b"deep/er/new.bin"]
        self.assertEqual([type(o).__name__ for o in named], ["FilesStat", "FilesJoin"])
        # A link at the name is replaced by the new file, its target untouched, as a replace does.
        s = FakeSession()
        s.mem.put("victim", b"keep")
        s.mem.link("big", "victim")
        Workspace(s).write("big", data)
        self.assertEqual(s.mem.get("victim"), b"keep")
        self.assertEqual(s.mem.get("big"), data)
        self.assertNotIn(s.mem.abs("big"), s.mem.links)
        self.assertFalse(any(isinstance(o, fs.FilesWrite) and o.mode == "append" for o in s.ops))
        # Outside the work directory, in an unconfined workspace, the pieces sit beside the
        # file, whose folder is made before them.
        s = FakeSession()
        Workspace(s, confined=False).write("/tmp/out/x.bin", data)
        self.assertEqual(s.mem.get("/tmp/out/x.bin"), data)
        made = [o for o in s.ops if isinstance(o, fs.FilesMakeDir)]
        self.assertEqual([(o.path, o.parents, o.scope) for o in made], [(b"/tmp/out", True, "sandbox")])
        pieces = [bytes(o.path) for o in s.ops if isinstance(o, fs.FilesWrite)]
        self.assertTrue(all(p.startswith(b"/tmp/out/.plimsoll-shell.write-") for p in pieces), pieces)
        join = s.ops[-1]
        self.assertEqual((join.path, [bytes(p) for p in join.pieces], join.scope), (b"/tmp/out/x.bin", pieces, "sandbox"))
        self.assertLess(s.ops.index(made[0]), min(i for i, o in enumerate(s.ops) if isinstance(o, fs.FilesWrite)))

    def test_a_create_only_past_4_mib_is_refused_at_once_and_again_by_the_join(self) -> None:
        # _write's create_only (hydrate's and persist's pieces are small; an adapter's upload
        # may not be): a name already there is FileExistsError before any piece, and the join
        # is sent in the same mode, so one made meanwhile is refused at the publish.
        data = b"c" * (ws.MAX_WRITE_BYTES + 1)
        s = FakeSession()
        s.mem.put("there", b"old")
        with self.assertRaises(FileExistsError):
            Workspace(s)._write("there", "there", data, "create_only", None)
        self.assertFalse(any(isinstance(o, (fs.FilesWrite, fs.FilesJoin)) for o in s.ops))
        s = FakeSession()
        Workspace(s)._write("fresh", "fresh", data, "create_only", None)
        self.assertEqual(s.ops[-1].mode, "create_only")
        self.assertEqual(s.mem.get("fresh"), data)
        s = FakeSession()
        s.mem.hook = lambda op: s.mem.put("late", b"planted") if isinstance(op, fs.FilesJoin) else None
        with self.assertRaises(FileExistsError):
            Workspace(s)._write("late", "late", data, "create_only", None)
        self.assertEqual(s.mem.get("late"), b"planted")
        self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])

    def test_a_write_past_4_mib_refuses_what_a_replace_refuses_before_any_piece(self) -> None:
        data = b"r" * (ws.MAX_WRITE_BYTES + 1)
        for setup, name, error in (
            (lambda m: m.dirs.add(m.abs("d")), "d", IsADirectoryError),
            (lambda m: (m.put("ro", b"x"), m.unreadable.add(m.abs("ro"))), "ro", PermissionError),
            (lambda m: m.put("f", b"x"), "f/x", NotADirectoryError),
        ):
            s = FakeSession()
            setup(s.mem)
            with self.subTest(error.__name__):
                with self.assertRaises(error):
                    Workspace(s).write(name, data)
                self.assertEqual(s.calls, [])
                self.assertFalse(any(isinstance(o, fs.FilesWrite) and o.content for o in s.ops))

    def test_a_write_past_4_mib_refuses_a_pipe_or_a_device_at_its_name_before_any_piece(self) -> None:
        s = FakeSession()
        s.mem.fail["FilesStat"] = [files_result("stat", fs.FilesStatAnswer(type="other", size=0, mode=0o644))]
        with self.assertRaises(OSError) as caught:
            Workspace(s).write("pipe", b"p" * (ws.MAX_WRITE_BYTES + 1))
        self.assertEqual(caught.exception.errno, errno.ENXIO)
        self.assertEqual(s.calls, [])
        self.assertFalse(any(isinstance(o, fs.FilesWrite) for o in s.ops))

    def test_a_write_past_4_mib_that_fails_partway_leaves_the_file_as_it_was(self) -> None:
        s = FakeSession()
        s.mem.put("blob", b"old")
        data = b"a" * ws.MAX_WRITE_BYTES + b"b" * ws.MAX_WRITE_BYTES + b"c"
        real = s.mem.run_files
        sent: List[fs.FilesWrite] = []

        def second_fails(op, **kw):
            if isinstance(op, fs.FilesWrite) and op.content:
                sent.append(op)
                if len(sent) == 2:
                    return files_result(error="no_space", errno="ENOSPC")
            return real(op)

        s.mem.run_files = second_fails  # type: ignore[method-assign]
        with self.assertRaises(OSError) as caught:
            Workspace(s).write("blob", data)
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.assertEqual(len(sent), 2)  # the third piece is not sent
        self.assertFalse(any(isinstance(o, fs.FilesJoin) for o in s.ops))  # nor the join
        self.assertEqual(s.calls, [])
        self.assertEqual(s.mem.get("blob"), b"old")
        self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])  # the first piece removed

    def test_a_write_past_4_mib_whose_join_fails_leaves_the_file_as_it_was(self) -> None:
        data = b"j" * (ws.MAX_WRITE_BYTES + 1)
        for reply, error, code in (
            (files_result(error="changed"), WorkspaceChangedError, errno.EIO),
            (files_result(error="no_space", errno="ENOSPC"), OSError, errno.ENOSPC),
            (files_result(error="permission_denied", errno="EACCES"), PermissionError, errno.EACCES),
            (files_result(error="other", errno="EMFILE"), OSError, errno.EMFILE),
            (files_result("join", fs.FilesWriteAnswer(written=len(data) - 1)), OSError, errno.EIO),
        ):
            s = FakeSession()
            s.mem.put("blob", b"old")
            s.mem.fail["FilesJoin"] = [reply]
            with self.subTest(error=reply.error, answer=reply.answer):
                with self.assertRaises(error) as caught:
                    Workspace(s).write("blob", data)
                self.assertEqual(caught.exception.errno, code)
                self.assertEqual(s.mem.get("blob"), b"old")
                self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])
                self.assertEqual(s.calls, [])
        # A join that got no answer may have been made: the error says so, and the pieces go.
        for outcome, error in (("timed_out", TimeoutError), ("runner_failed", WorkspaceCallError), ("protocol_error", WorkspaceCallError)):
            s = FakeSession()
            s.mem.fail["FilesJoin"] = [files_result(outcome=outcome)]
            with self.subTest(outcome=outcome):
                with self.assertRaises(error):
                    Workspace(s).write("blob", data)
                self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])

    def test_pieces_changed_before_the_join_are_refused_and_the_file_is_as_it_was(self) -> None:
        # Code in the sandbox can find the pieces by their names. One removed, replaced by a
        # link (even to a file that holds the piece's own bytes) or rewritten in place before
        # the join is WorkspaceChangedError, and nothing is written at the name.
        data = b"p" * ws.MAX_WRITE_BYTES + b"q" * 7

        def piece(s: FakeSession, i: int) -> bytes:
            return sorted(p for p in s.mem.files if b".plimsoll-shell.write-" in p)[i]

        def remove(s: FakeSession) -> None:
            del s.mem.files[piece(s, 1)]

        def link_to_the_same_bytes(s: FakeSession) -> None:
            p = piece(s, 1)
            s.mem.put("copy", s.mem.files.pop(p))
            s.mem.links[p] = b"copy"

        def rewrite(s: FakeSession) -> None:
            s.mem.files[piece(s, 0)] = b"x" * ws.MAX_WRITE_BYTES

        for change in (remove, link_to_the_same_bytes, rewrite):
            s = FakeSession()
            s.mem.put("blob", b"old")
            s.mem.hook = lambda op, s=s, change=change: change(s) if isinstance(op, fs.FilesJoin) else None
            with self.subTest(change.__name__):
                with self.assertRaises(WorkspaceChangedError) as caught:
                    Workspace(s).write("blob", data)
                self.assertEqual(caught.exception.errno, errno.EIO)
                self.assertEqual(s.mem.get("blob"), b"old")
                self.assertEqual([p for p in list(s.mem.files) + list(s.mem.links) if b".plimsoll-shell" in p], [])

    def test_a_write_past_what_one_join_takes_is_refused_before_anything_is_sent(self) -> None:
        # One join takes 512 pieces (2 GiB): a longer write is refused at once, not after its
        # pieces were sent. The bound is lowered here to two pieces, so the test holds 8 MiB.
        s = FakeSession()
        with unittest.mock.patch.object(fs, "MAX_JOIN_PIECES", 2):
            Workspace(s).write("fits", b"f" * (2 * ws.MAX_WRITE_BYTES))
            with self.assertRaises(WorkspaceTooLargeError):
                Workspace(s).write("past", b"p" * (2 * ws.MAX_WRITE_BYTES + 1))
        self.assertEqual(len(s.mem.get("fits") or b""), 2 * ws.MAX_WRITE_BYTES)
        self.assertFalse(any(getattr(o, "path", None) == b"past" for o in s.ops))
        self.assertEqual([p for p in s.mem.files if b".plimsoll-shell" in p], [])

    def test_no_file_method_sends_a_project_call(self) -> None:
        # File methods go through file calls, a write past 4 MiB and the edit of one
        # included: nothing they send is shell text.
        for confined in (True, False):
            s = FakeSession()
            w = Workspace(s, confined=confined)
            w.write("z.bin", b"a" + b"z" * ws.MAX_WRITE_BYTES)
            w.edit("z.bin", "a", "aa")
            self.assertEqual(w.read_whole("z.bin"), b"aa" + b"z" * ws.MAX_WRITE_BYTES)
            self.assertEqual(s.calls, [])
        self.assertFalse(hasattr(ws, "_JOIN"))

    def test_a_write_answered_with_another_count_is_an_error(self) -> None:
        s = FakeSession()
        s.mem.fail["FilesWrite"] = [files_result("write", fs.FilesWriteAnswer(written=1))]
        with self.assertRaises(OSError):
            Workspace(s).write("f", b"xyz")

    def test_edit(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.mem.put("f", b"a b a")
        with self.assertRaises(ValueError):
            w.edit("f", "a", "c")
        self.assertEqual(w.edit("f", "a", "c", replace_all=True), 2)
        self.assertEqual(s.mem.get("f"), b"c b c")
        self.assertEqual(w.edit("f", "b", "d"), 1)
        self.assertEqual(s.mem.get("f"), b"c d c")
        with self.assertRaises(ValueError):
            w.edit("f", "z", "d")
        s.mem.put("bin", b"\xff\xfe")
        with self.assertRaises(ValueError):
            w.edit("bin", "a", "b")
        with self.assertRaises(ValueError):
            w.edit("f", "", "b")
        # A file past one read is refused, not cut to its first 8 MiB and written back.
        s.mem.fail["FilesRead"] = [files_result("read", fs.FilesReadAnswer(content=b"a" * MAX, size_at_open=MAX + 1))]
        with self.assertRaises(WorkspaceTooLargeError):
            w.edit("f", "a", "b")
        self.assertEqual(s.mem.get("f"), b"c d c")

    def test_stat_list_read_many_make_dir_remove_rename(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.mem.put("d/a.txt", b"aa")
        s.mem.put("d/e/b.txt", b"b")
        s.mem.link("d/l", "a.txt")
        st = w.stat("d/a.txt")
        self.assertEqual((st.type, st.size), ("file", 2))
        self.assertEqual(w.stat(".").type, "dir")
        self.assertEqual(w.stat("d/l").type, "link")
        self.assertEqual([(e.path, e.type) for e in w.list("d")], [(b"a.txt", "file"), (b"e", "dir"), (b"l", "link")])
        self.assertEqual([e.path for e in w.list("d", recursive=True)], [b"a.txt", b"e", b"e/b.txt", b"l"])
        self.assertEqual([e.path for e in w.list("d", recursive=True, match="**/*.txt")], [b"a.txt", b"e/b.txt"])
        items = w.read_many(["d/a.txt", "nope", "d/e/b.txt"])
        self.assertEqual([(i.error, i.content) for i in items], [("none", b"aa"), ("not_found", b""), ("none", b"b")])
        w.make_dir("n/m", parents=True)
        self.assertEqual(w.stat("n/m").type, "dir")
        with self.assertRaises(FileExistsError):
            w.make_dir("d/a.txt")
        w.rename("d/a.txt", "d/c.txt")
        self.assertEqual(s.mem.get("d/c.txt"), b"aa")
        with self.assertRaises(FileExistsError):
            w.rename("d/c.txt", "d/e/b.txt")
        w.rename("d/c.txt", "d/e/b.txt", replace=True)
        w.remove("d/l")
        self.assertIsNone(s.mem.links.get(s.mem.abs("d/l")))
        with self.assertRaises(IsADirectoryError):
            w.remove("n/m")
        w.remove("n/m", dir=True)
        with self.assertRaises(OSError) as caught:
            w.remove("d", dir=True)
        self.assertEqual(caught.exception.errno, errno.ENOTEMPTY)
        with self.assertRaises(FileNotFoundError):
            list(w.list("nope"))
        self.assertEqual(s.calls, [])

    def test_a_listing_is_read_page_by_page_and_leaves_the_state_out(self) -> None:
        s = FakeSession()
        s.mem.page = 2
        for n in ("a", "b", "c", "d", "e"):
            s.mem.put(n)
        s.mem.put(ws.STATE_DIR + "/cmd")
        self.assertEqual([e.path for e in Workspace(s).list(recursive=True)], [b"a", b"b", b"c", b"d", b"e"])
        lists = [o for o in s.ops if isinstance(o, fs.FilesList)]
        self.assertEqual([o.after for o in lists], [b"", b".plimsoll-shell/cmd", b"b", b"d"])

    def test_a_listing_leaves_out_every_name_of_plimsolls_beside_the_state(self) -> None:
        s = FakeSession()
        for n in ("a", ws._CMD, ws.STATE_DIR + ".hydrate-1.0", ".plimsoll-shellx"):
            s.mem.put(n)
        self.assertEqual([e.path for e in Workspace(s).list()], [b".plimsoll-shellx", b"a"])

    def test_a_listing_page_with_more_and_no_entry_is_a_call_error(self) -> None:
        # Such a page names no cursor to ask again from: the workspace's own error, never an
        # IndexError reading the last entry of none (the pre-scan clients review, 2026-11-27).
        s = FakeSession()
        s.mem.fail["FilesList"] = [files_result("list", fs.FilesListAnswer(entries=(), more=True))]
        with self.assertRaises(ws.WorkspaceCallError):
            list(Workspace(s).list())

    def test_read_many_asks_again_for_what_did_not_fit(self) -> None:
        s = FakeSession()
        s.mem.page = 2
        for n in "abcde":
            s.mem.put(n, n.encode())
        items = Workspace(s).read_many(list("abcde"))
        self.assertEqual([i.content for i in items], [b"a", b"b", b"c", b"d", b"e"])
        self.assertEqual([len(o.paths) for o in s.ops], [5, 3, 1])
        self.assertEqual(Workspace(s).read_many([]), [])
        s.mem.fail["FilesReadMany"] = [files_result("read_many", fs.FilesReadManyAnswer(items=(), more=True))]
        with self.assertRaises(ws.WorkspaceCallError):
            Workspace(s).read_many(["a"])

    def test_read_many_keeps_each_call_inside_the_daemons_request_cap(self) -> None:
        # A call names at most 16,384 paths (the helper's cap) and 4 MiB of their bytes: paths
        # travel in base64 under the daemon's 8 MiB request cap, so 16,384 long paths in one
        # call would be refused.
        s = FakeSession()
        s.mem.page = 1 << 20  # every page whole: the bounds alone split the calls
        names = [f"f{i}" for i in range(ws._READ_MANY_PATHS + 1)]
        s.mem.put(names[-1], b"last")
        items = Workspace(s).read_many(names)
        self.assertEqual([len(o.paths) for o in s.ops], [ws._READ_MANY_PATHS, 1])
        self.assertEqual((len(items), items[-1].content, items[0].error), (len(names), b"last", "not_found"))

        s = FakeSession()
        s.mem.page = 1 << 20
        long = ["d" * 3000 + f"/{i:05}" for i in range(1500)]
        s.mem.put(long[-1], b"end")
        items = Workspace(s).read_many(long)
        counts = [len(o.paths) for o in s.ops]
        self.assertEqual(sum(counts), len(long))
        self.assertGreater(len(counts), 1)
        for o in s.ops:
            sent = sum(len(fs.path_bytes(p)) for p in o.paths)
            self.assertLessEqual(sent, ws._READ_MANY_PATH_BYTES)
            if o is not s.ops[-1]:
                self.assertGreater(sent + len(long[0]), ws._READ_MANY_PATH_BYTES)  # filled, not cut early
        self.assertEqual(items[-1].content, b"end")


class WholeReadTests(unittest.TestCase):
    """read_pieces and read_whole: a file of any size, never a cut or spliced copy."""

    def piece(self, content: bytes, size: int) -> fs.FilesResult:
        return files_result("read", fs.FilesReadAnswer(content=content, size_at_open=size))

    def test_a_file_of_one_piece_is_one_call(self) -> None:
        s = FakeSession()
        s.mem.put("f.txt", b"small")
        self.assertEqual(Workspace(s).read_whole("f.txt"), b"small")
        self.assertEqual(len(s.ops), 1)
        s.mem.put("empty", b"")
        self.assertEqual(list(Workspace(s).read_pieces("empty")), [])
        s.mem.put("exact", b"a" * MAX)
        self.assertEqual(len(Workspace(s).read_whole("exact")), MAX)
        self.assertEqual(len(s.ops), 3)  # one each: the size the read states says it is whole

    def test_a_longer_file_is_read_in_pieces_by_the_size_its_first_read_states(self) -> None:
        s = FakeSession()
        data = b"a" * MAX + b"bcd"
        s.mem.put("-f.bin", data)  # a dash-led name is just a name (finding release-42)
        self.assertEqual(list(Workspace(s).read_pieces("-f.bin")), [b"a" * MAX, b"bcd"])
        self.assertEqual([(o.offset, o.max_bytes) for o in s.ops], [(0, MAX), (MAX, 3)])
        self.assertEqual(s.calls, [])  # no size call: each read states it

    def test_a_file_longer_than_the_limit_is_refused_on_its_first_answer(self) -> None:
        # Finding release-46: a whole read had no limit, and a sandbox can make a file of
        # any size for nothing (a sparse one), so the caller's process held all of it.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, ws.MAX_WHOLE_BYTES + 1)]
        pieces = Workspace(s).read_pieces("f.bin")
        with self.assertRaises(WorkspaceTooLargeError) as caught:
            next(pieces)  # refused before anything is yielded
        self.assertIn(str(ws.MAX_WHOLE_BYTES + 1), str(caught.exception))
        self.assertEqual(len(s.ops), 1)
        s.mem.put("f.txt", b"abc")
        with self.assertRaises(WorkspaceTooLargeError):
            Workspace(s).read_whole("f.txt", limit=2)
        for bad in (-1, 1.5, True, "8"):
            with self.subTest(limit=bad), self.assertRaises(ValueError):
                Workspace(FakeSession()).read_whole("f.txt", limit=bad)  # type: ignore[arg-type]

    def test_the_limit_is_the_callers_to_lift(self) -> None:
        s = FakeSession()
        big = ws.MAX_WHOLE_BYTES + 1
        s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, big), self.piece(b"b", big)]
        pieces = Workspace(s).read_pieces("f.bin", limit=None)
        self.assertEqual(next(pieces), b"a" * MAX)
        self.assertEqual(next(pieces), b"b")  # read on, past 64 MiB, as asked
        pieces.close()

    def test_a_head_of_any_length_is_read_in_pieces_and_checked(self) -> None:
        s = FakeSession()
        s.mem.put("f.bin", b"a" * MAX + b"bcdefg")
        self.assertEqual(Workspace(s).read_head("f.bin", MAX + 3), b"a" * MAX + b"bcd")
        self.assertEqual(s.ops[-1].max_bytes, 3)  # exactly what the head still needs
        s.mem.put("f.txt", b"abc")
        self.assertEqual(Workspace(s).read_head("f.txt", 2), b"ab")
        self.assertEqual(s.ops[-1].max_bytes, 2)
        s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, MAX + 100), self.piece(b"", MAX + 100)]
        with self.assertRaises(ws.WorkspaceChangedError):
            Workspace(s).read_head("f.bin", MAX + 3)  # shrank between its pieces
        with self.assertRaises(ValueError):
            Workspace(FakeSession()).read_head("f.txt", 0)
        # A sparse file past the whole-read limit: a head of it reads only the head.
        s.mem.fail["FilesRead"] = [self.piece(b"\0" * MAX, ws.MAX_WHOLE_BYTES + 1), self.piece(b"\0" * 3, ws.MAX_WHOLE_BYTES + 1)]
        self.assertEqual(Workspace(s).read_head("sparse", MAX + 3), bytes(MAX + 3))

    def test_a_file_that_changed_while_read_is_an_error(self) -> None:
        size = MAX + 3
        for name, rest in (("grew between pieces", [self.piece(b"bcd", size + 5)]),
                           ("shrank", [self.piece(b"", size - 2)]),
                           ("cut", [self.piece(b"", size)]),
                           ("removed", [files_result(error="not_found", errno="ENOENT")])):
            s = FakeSession()
            s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, size)] + rest
            with self.subTest(change=name), self.assertRaises(ws.WorkspaceChangedError) as caught:
                Workspace(s).read_whole("f.bin")
            self.assertIsInstance(caught.exception, OSError)
            self.assertIn("changed while it was read", str(caught.exception))
        # More bytes than its own open counted: it grew while the one read was made.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"abcdef", 3)]
        with self.assertRaises(ws.WorkspaceChangedError):
            list(Workspace(s).read_pieces("f"))

    def test_a_kernel_file_that_states_size_zero_is_read_to_its_end(self) -> None:
        # The helper reads such a file to its end whatever its open states (file contract 6),
        # as procfs answers /proc/self/status: size 0, content all the same.
        status = b"Name:\tplimsoll-helpe\nUid:\t1000\t1000\t1000\t1000\n"
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(status, 0)]
        self.assertEqual(Workspace(s).read_whole("status"), status)
        self.assertEqual(len(s.ops), 1)  # a short piece is the end
        # One longer than a call: read on from where it got until a piece comes back short.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, 0), self.piece(b"bc", 0)]
        self.assertEqual(list(Workspace(s).read_pieces("k")), [b"a" * MAX, b"bc"])
        self.assertEqual([(o.offset, o.max_bytes) for o in s.ops], [(0, MAX), (MAX, MAX)])
        # Exactly one call long: the next piece is empty, and that is the end.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, 0), self.piece(b"", 0)]
        self.assertEqual(Workspace(s).read_whole("k"), b"a" * MAX)
        # A head stops at its length.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"abc", 0)]
        self.assertEqual(Workspace(s).read_head("k", 3), b"abc")
        self.assertEqual(len(s.ops), 1)
        # The limit holds as the bytes arrive.
        s = FakeSession()
        s.mem.fail["FilesRead"] = [self.piece(b"abcdef", 0)]
        with self.assertRaises(WorkspaceTooLargeError):
            Workspace(s).read_whole("k", limit=5)
        # A later piece whose open states a size: the file changed.
        for rest in ([self.piece(b"x", 7)], [files_result(error="not_found", errno="ENOENT")]):
            s = FakeSession()
            s.mem.fail["FilesRead"] = [self.piece(b"a" * MAX, 0)] + rest
            with self.subTest(rest=rest), self.assertRaises(ws.WorkspaceChangedError):
                Workspace(s).read_whole("k")

    def test_a_missing_file_and_a_folder_are_their_errors(self) -> None:
        s = FakeSession()
        with self.assertRaises(FileNotFoundError):
            Workspace(s).read_whole("nope")
        s.mem.put("d/x")
        with self.assertRaises(IsADirectoryError):
            Workspace(s).read_whole("d")


class GlobTests(unittest.TestCase):
    def tree(self) -> FakeSession:
        s = FakeSession()
        for p in ("a.py", "b.py", ".env.py", "my file1.txt", "my", "src/x/a.ts", "src/x/y/b.ts", "src/lib.py",
                  ws.STATE_DIR + "/cmd", ws.STATE_DIR + "/x.py", ws.STATE_DIR + ".x.py"):
            s.mem.put(p)
        s.mem.link("link.py", "/etc/passwd")
        return s

    def test_the_helper_matches_and_a_dot_is_not_special(self) -> None:
        s = self.tree()
        w = Workspace(s)
        self.assertEqual(w.glob("*.py"), [".env.py", "a.py", "b.py", "link.py"])
        self.assertEqual(s.ops[-1], fs.FilesList(b".", recursive=False, match=b"*.py", after=b"", budget_bytes=1 << 20, scope="work"))
        self.assertEqual(w.glob("my file*.txt"), ["my file1.txt"])  # one pattern, a space and all (release-41)
        self.assertEqual(w.glob("**/*.ts", "src"), ["x/a.ts", "x/y/b.ts"])
        self.assertTrue(s.ops[-1].recursive)
        self.assertEqual(w.glob("**/b.ts"), ["src/x/y/b.ts"])
        self.assertEqual(w.glob("*.nothing"), [])
        self.assertEqual(w.glob("./*.py"), w.glob("*.py"))  # `./x` is `x`, as a shell reads it
        self.assertEqual(w.glob("src/./*.py"), ["src/lib.py"])
        self.assertEqual(s.calls, [])

    def test_a_literal_lead_lists_from_that_folder(self) -> None:
        s = self.tree()
        w = Workspace(s)
        self.assertEqual(w.glob("src/*.py"), ["src/lib.py"])
        self.assertEqual((s.ops[-1].path, s.ops[-1].match, s.ops[-1].recursive), (b"src", b"*.py", False))
        self.assertEqual(w.glob("src/x/**"), ["src/x/a.ts", "src/x/y", "src/x/y/b.ts"])
        self.assertEqual(w.glob("lib/**", "src"), [])  # a folder the pattern names is not there
        self.assertEqual(w.glob("a.py/*"), [])  # nor one that is a file
        self.assertEqual(w.glob(ws.STATE_DIR + "/*"), [])

    def test_sorted_by_bytes_and_cut_to_the_limit_across_pages(self) -> None:
        s = FakeSession()
        s.mem.page = 7
        names = [f"d{i:03d}/f.txt" for i in range(ws.GLOB_LIMIT + 50)] + ["a.txt", "a-b.txt"]
        for n in names:
            s.mem.put(n)
        got = Workspace(s).glob("**/*.txt")
        self.assertEqual(got, sorted(names, key=lambda n: n.encode())[: ws.GLOB_LIMIT])
        self.assertEqual(got[:2], ["a-b.txt", "a.txt"])  # by bytes, across folders: not depth first

    def test_refusals(self) -> None:
        s = self.tree()
        w = Workspace(s)
        with self.assertRaises(FileNotFoundError):
            w.glob("*", "missing")
        with self.assertRaises(FileNotFoundError):
            w.glob("x/*", "missing")
        for bad in ("/etc/*", "../*", "a\nb", "", ".", "./"):
            with self.assertRaises(ValueError, msg=bad):
                w.glob(bad)
        for bad in ("a**", "[abc", "x\\"):
            with self.subTest(pattern=bad), self.assertRaises(ValueError):
                w.glob(bad)  # the daemon refuses it as the helper would read it, before the call

    def test_the_fakes_glob_is_the_helpers(self) -> None:
        # The fake every adapter test leans on matches by the helper's own vectors.
        with open(os.path.join(HERE, "..", "..", "..", "sandbox", "internal", "nativehelper", "testdata", "glob-vectors.json")) as f:
            cases = json.load(f)["cases"]
        for c in cases:
            pattern = c["pattern"].encode()
            with self.subTest(pattern=c["pattern"]):
                if c.get("invalid"):
                    self.assertTrue(glob_refused(pattern))
                    continue
                for p in c.get("match", []):
                    self.assertTrue(glob_match(pattern, p.encode()), p)
                for p in c.get("no_match", []):
                    self.assertFalse(glob_match(pattern, p.encode()), p)


class GrepTests(unittest.TestCase):
    def test_grep_is_one_program_with_an_argument_list(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        s.replies.append(result(stdout=b"./a.py:1:import os\n./.plimsoll-shell/cmd:1:import os\n./.plimsoll-shell.run:1:import os\n"))
        self.assertEqual(w.grep("import"), "a.py:1:import os")
        self.assertEqual([ws.step_kind(step) for step in s.last[1]], ["run"])
        self.assertEqual(run_argv(s.last[0]), ["grep", "-rnHE", "-e", "import", "--", "."])
        s.replies.append(result(exit_code=1))
        self.assertEqual(w.grep("nothing", "src"), "")
        self.assertEqual(run_argv(s.last[0])[-1], "src")
        s.replies.append(result(exit_code=2, stderr=b"grep: bad regex\n"))
        with self.assertRaises(ValueError):
            w.grep("(")
        s.replies.append(result(exit_code=2, stdout=b"a:1:x\n", stderr=b"grep: ./shut: Permission denied\n"))
        self.assertEqual(w.grep("x"), "a:1:x\n[not all searched: grep: ./shut: Permission denied]")
        s.replies.append(result(stdout=b"a:1:x\n", stdout_truncated=True))
        self.assertEqual(w.grep("x"), "a:1:x\n[output truncated]")
        with self.assertRaises(ValueError):
            w.grep("")
        s.replies.append(result(exit_code=124, timed_out=True, outcome="timed_out"))
        with self.assertRaises(TimeoutError):
            w.grep("x")

    def test_a_file_name_with_a_digit_int_refuses_still_sorts(self) -> None:
        # Finding release-47: "²".isdigit() is true and int("²") raises, so a file the
        # sandbox named `x:²:y` made grep raise ValueError, which adapters read as a bad pattern.
        s = FakeSession()
        s.replies.append(result(stdout="./x:\u00b2:y:3:hit\n./a.py:2:hit\n./a.py:1:hit\n".encode()))
        self.assertEqual(Workspace(s).grep("hit"), "a.py:1:hit\na.py:2:hit\nx:\u00b2:y:3:hit")


class TreeTests(unittest.TestCase):
    def tar_session(self, archive: bytes = b"TAR", exit_code: int = 0) -> FakeSession:
        s = FakeSession()
        s.ran = []  # type: ignore[attr-defined]

        def on_run(argv: List[str]) -> ProjectResult:
            s.ran.append(argv)  # type: ignore[attr-defined]
            if argv[:2] == ["tar", "-cf"] and exit_code == 0:
                s.mem.put(argv[2], archive)
            return result(exit_code=exit_code, stderr=b"tar: failed\n" if exit_code else b"")

        s.on_run = on_run
        return s

    def test_persist_tars_in_the_sandbox_and_reads_the_archive_by_file_calls(self) -> None:
        archive = bytes(range(256)) * ((MAX + 1000) // 256)  # past 8 MiB: two reads
        s = self.tar_session(archive)
        self.assertEqual(Workspace(s).persist(), archive)
        [argv] = s.ran  # type: ignore[attr-defined]
        name = argv[2]
        self.assertTrue(name.startswith(ws.STATE_DIR + ".persist-") and name.endswith(".tar"), name)
        self.assertEqual(argv, ["tar", "-cf", name, "--exclude=./.plimsoll-shell", "--exclude=./.plimsoll-shell/*",
                                "--exclude=./.plimsoll-shell.*", "-C", ".", "."])
        reads = [o for o in s.ops if isinstance(o, fs.FilesRead)]
        self.assertEqual([(o.path, o.offset) for o in reads], [(name.encode(), 0), (name.encode(), MAX)])
        self.assertEqual(s.ops[-1], fs.FilesRemove(name.encode(), scope="work"))
        self.assertIsNone(s.mem.get(name))

    def test_persist_leaves_out_each_excluded_path_as_written(self) -> None:
        # The OpenAI Agents SDK adapter needs its skip set left out. Each
        # path is anchored at the archive's root, and tar's pattern characters are escaped,
        # so a name with * or [ leaves out only itself.
        s = self.tar_session()
        Workspace(s).persist(exclude=["secret.env", "cfg/", "./st*r", "a[1]/x?", "secret.env"])
        [argv] = s.ran  # type: ignore[attr-defined]
        self.assertEqual(argv[3:9], ["--exclude=./.plimsoll-shell", "--exclude=./.plimsoll-shell/*", "--exclude=./.plimsoll-shell.*",
                                     "--exclude=./a\\[1\\]/x\\?", "--exclude=./cfg", "--exclude=./secret.env"])
        self.assertEqual(argv[9:], ["--exclude=./st\\*r", "-C", ".", "."])

    def test_persist_refuses_an_exclude_outside_the_work_directory_before_anything_is_sent(self) -> None:
        for bad in ["/etc/passwd", "..", "../x", "a/../../b", ".", "", "a\\b", "x\ny"]:
            s = self.tar_session()
            with self.assertRaises(WorkspacePathError, msg=bad):
                Workspace(s).persist(exclude=[bad])
            self.assertEqual(s.ran, [], bad)  # type: ignore[attr-defined]
        with self.assertRaises(TypeError):
            Workspace(self.tar_session()).persist(exclude="secret.env")  # type: ignore[arg-type]

    def test_persist_past_its_limit_or_a_failed_tar_is_an_error_and_the_archive_is_removed(self) -> None:
        s = self.tar_session(b"x" * 10)
        with self.assertRaises(WorkspaceTooLargeError):
            Workspace(s).persist(limit=5)
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)
        self.assertEqual([p for p in s.mem.files if b"persist-" in p], [])
        s = self.tar_session(exit_code=1)
        with self.assertRaises(RuntimeError):
            Workspace(s).persist()
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)  # tidied, though nothing was made

    def test_hydrate_writes_the_archive_by_file_calls_then_extracts_it(self) -> None:
        s = self.tar_session()
        data = b"T" * (ws.MAX_WRITE_BYTES + 1)
        Workspace(s).hydrate(data)
        writes = [o for o in s.ops if isinstance(o, fs.FilesWrite)]
        names = [w.path.decode() for w in writes]
        base = names[0][: -len(".0")]
        self.assertTrue(base.startswith(ws.STATE_DIR + ".hydrate-"), base)
        # Each piece a file of its own, made where nothing was: never appended to, so a link
        # left at a piece's name is refused, not written through (finding release-139).
        self.assertEqual(names, [base + ".0", base + ".1"])
        self.assertEqual([(w.mode, len(w.content)) for w in writes], [("create_only", ws.MAX_WRITE_BYTES), ("create_only", 1)])
        self.assertEqual(s.ran, [["sh", "-c", ws._HYDRATE, "sh", *names]])  # type: ignore[attr-defined]
        self.assertEqual(s.ops[-2:], [fs.FilesRemove(n.encode(), scope="work") for n in names])
        self.assertTrue(ws._HYDRATE.endswith('cat -- "$@" | tar -xf - -C .'))
        with self.assertRaises(TypeError):
            Workspace(s).hydrate("TAR")  # type: ignore[arg-type]
        s = self.tar_session(exit_code=2)
        with self.assertRaises(RuntimeError):
            Workspace(s).hydrate(b"TAR")
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)

    def cancelling_session(self, archive: bytes, after: type) -> Tuple[FakeSession, CancelHandle]:
        """A tar session whose calls refuse a cancelled handle as the client does (not
        dispatched, nothing sent), and whose handle is cancelled once the first file call of
        kind ``after`` has been answered."""
        s = self.tar_session(archive)
        handle = CancelHandle()
        answer = s.run_files

        def run_files(op: fs.FilesOperation, **kw: Any) -> fs.FilesResult:
            c = kw.get("cancel")
            if c is not None and c.cancelled:
                s.file_kwargs.append(kw)
                raise RequestCanceledError("plimsoll: the request was canceled before it was sent", not_dispatched="request")
            out = answer(op, **kw)
            if isinstance(op, after):
                handle.cancel()
            return out

        s.run_files = run_files  # type: ignore[method-assign]
        return s, handle

    def test_a_persist_or_hydrate_cut_by_its_cancel_handle_still_removes_its_archive(self) -> None:
        # release-128: the tidy's remove went with the same, already cancelled handle, so it
        # was refused before it was sent and the archive stayed in the work folder.
        s, handle = self.cancelling_session(b"x" * (MAX + 10), fs.FilesRead)  # two reads
        with self.assertRaises(RequestCanceledError):
            Workspace(s).persist(cancel=handle)
        self.assertEqual([p for p in s.mem.files if b"persist-" in p], [])
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)
        self.assertIsNone(s.file_kwargs[-1].get("cancel"))
        s, handle = self.cancelling_session(b"", fs.FilesWrite)
        with self.assertRaises(RequestCanceledError):
            Workspace(s).hydrate(b"T" * (ws.MAX_WRITE_BYTES + 1), cancel=handle)  # two writes
        self.assertEqual([p for p in s.mem.files if b"hydrate-" in p], [])
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)
        self.assertEqual(s.ran, [])  # type: ignore[attr-defined]  # the tar was never started

    def test_a_persist_or_hydrate_out_of_room_in_the_work_folder_is_a_size_error(self) -> None:
        # release-129: the archive is staged in the work folder, so a tree past about half
        # of it cannot be saved or restored; that is a size error naming the cause, not tar's
        # words in a RuntimeError.
        s = FakeSession()
        s.on_run = lambda argv: result(exit_code=2, stderr=b"tar: write error: No space left on device\n")
        with self.assertRaises(WorkspaceTooLargeError) as e:
            Workspace(s).persist()
        self.assertIn("work folder", str(e.exception))
        self.assertIsInstance(s.ops[-1], fs.FilesRemove)
        with self.assertRaises(WorkspaceTooLargeError) as e:
            Workspace(s).hydrate(b"TAR")
        self.assertIn("work folder", str(e.exception))
        # The archive's own write meets a full work folder: the helper's no_space answer.
        s = FakeSession()
        real = s.mem.run_files

        def full(op: fs.FilesOperation) -> fs.FilesResult:
            if isinstance(op, fs.FilesWrite):
                return files_result("write", error="no_space", errno="ENOSPC")
            return real(op)

        s.mem.run_files = full  # type: ignore[method-assign]
        with self.assertRaises(WorkspaceTooLargeError) as e:
            Workspace(s).hydrate(b"TAR")
        self.assertIsInstance(e.exception.__cause__, OSError)
        # Any other failure of tar stays tar's own words.
        s = FakeSession()
        s.on_run = lambda argv: result(exit_code=2, stderr=b"tar: This does not look like a tar archive\n")
        with self.assertRaises(RuntimeError) as e:
            Workspace(s).hydrate(b"TAR")
        self.assertNotIsInstance(e.exception, WorkspaceTooLargeError)


class NoProjectCallTests(unittest.TestCase):
    """Every file method goes through the session's file calls, with no shell text."""

    def test_no_file_method_sends_a_project_call_or_a_snippet(self) -> None:
        class Spy(FakeSession):
            def run_project(self, *a: Any, **kw: Any) -> ProjectResult:
                raise AssertionError("a file method sent a project call")

            def run_javascript(self, *a: Any, **kw: Any) -> Any:
                raise AssertionError("a file method sent a snippet")

            def run_cell(self, *a: Any, **kw: Any) -> Any:
                raise AssertionError("a file method sent a cell")

        for confined in (True, False):
            s = Spy()
            s.mem.put("x.txt", b"a b")
            s.mem.put("big", b"z" * (MAX + 1))
            w = Workspace(s, confined=confined)
            w.root
            w.read("x.txt")
            w.read("x.txt", offset=1)
            w.read_whole("big")
            list(w.read_pieces("big"))
            w.read_head("big", MAX + 1)
            w.write("y.txt", "text")
            w.edit("x.txt", "a", "c")
            w.glob("*.txt")
            w.glob("**/*.bin")
            w.stat("x.txt")
            list(w.list(recursive=True))
            w.read_many(["x.txt", "y.txt"])
            w.make_dir("d")
            w.rename("y.txt", "d/y.txt")
            w.remove("d/y.txt")
            if not confined:
                s.mem.put("/tmp/out.txt", b"o")
                self.assertEqual(w.read("/tmp/out.txt"), b"o")
            self.assertGreater(len(s.ops), 15)
            self.assertEqual(s.calls, [])


class ShellSession:
    """A session whose project calls run the workspace's fixed steps under this machine's
    sh (dash here), in a work directory of its own: the command steps' shell behavior,
    proved with no daemon. docker_workspace_check.py proves them on the images' BusyBox."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.work_dir = root

    def run_project(self, files: Any, steps: List[str], artifacts: List[str] = (), *, timeout: Optional[float] = None, **kw: Any) -> ProjectResult:
        for name, content in (files or {}).items():
            p = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            try:  # as the runner writes a call's files: in place, never through a link at the name
                f = os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644), "wb")
            except OSError as e:
                return result(outcome="setup_failed", steps=[], stderr=str(e).encode())
            with f:
                f.write(content.encode("utf-8") if isinstance(content, str) else content)
        ran = []
        for step in steps:
            r = subprocess.run(["sh", "-c", step], cwd=self.root, capture_output=True, timeout=60,
                               env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
            ran.append(StepResult(command=step, stdout=r.stdout, stderr=r.stderr, exit_code=r.returncode, timed_out=False, duration_ms=1,
                                  stdout_truncated=False, stderr_truncated=False))
            if r.returncode != 0:
                break
        found = {}
        for a in artifacts:
            p = os.path.join(self.root, a)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    found[a] = f.read()
        return result(steps=ran, artifacts=found)


class ShellStepTests(unittest.TestCase):
    """The command steps on a real shell: what a fake session cannot show."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._dir.name)
        self.w = Workspace(ShellSession(self.root))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def test_grep_takes_its_pattern_and_path_as_given(self) -> None:
        with open(os.path.join(self.root, "-dash.txt"), "w") as f:
            f.write("one $(id) two\nthree\n")
        self.assertEqual(self.w.grep("\\$\\(id\\) two", "-dash.txt"), "-dash.txt:1:one $(id) two")
        self.assertEqual(self.w.grep("three"), "-dash.txt:2:three")
        self.assertEqual(self.w.grep("absent"), "")

    def test_exec_keeps_its_directory_and_exports(self) -> None:
        os.makedirs(os.path.join(self.root, "a"))
        self.w.exec("cd a && export X=1")
        out = self.w.exec("pwd; echo $X")
        self.assertEqual(out.stdout_text.split("\n")[:2], [self.root + "/a", "1"])
        self.assertEqual(out.cwd, self.root + "/a")

    def test_an_export_of_many_lines_is_kept_whole_and_never_run(self) -> None:
        # A value's line that reads like one of the step's own names was cut out of the saved
        # exports, so the quotes no longer matched: the next variable's value ran as commands.
        title, body = "note\nexport PWD='x'\nexport __plimsoll_w\nend", "; echo pwned > pwned; #"
        for name, value in (("title", title), ("body", body)):
            with open(os.path.join(self.root, name), "w") as f:
                f.write(value)
        self.w.exec('export A="$(cat title)"; export B="$(cat body)"')
        out = self.w.exec('printf "%s|" "$A" "$B"')
        self.assertEqual((out.exit_code, out.stdout_text, out.stderr_text), (0, f"{title}|{body}|", ""))
        self.assertFalse(os.path.exists(os.path.join(self.root, "pwned")))

    def test_the_steps_own_variables_are_never_saved(self) -> None:
        # Exported by the command, each with every variable it sets (set -a): a later step must
        # not take where it keeps its state, or its directory, from the saved text.
        self.w.exec("set -a; export PWD OLDPWD __plimsoll_w __plimsoll_s __plimsoll_c __plimsoll_d __plimsoll_t __plimsoll_f __plimsoll_rc; KEPT=1")
        with open(os.path.join(self.root, ws.STATE_DIR, "env")) as f:
            saved = f.read()
        self.assertIn("export KEPT=", saved)
        # dash keeps a mark, `export NAME`, for a name unset: it gives no value.
        self.assertNotRegex(saved, r"(?m)^export (PWD|OLDPWD|__plimsoll_\w+)=")

    def test_a_second_name_an_earlier_command_made_keeps_nothing_of_a_run(self) -> None:
        # The runner writes a file that is there already in place, so a hard link made to a
        # fixed name beforehand kept the run's environment and stdin for a later command.
        fixed = " ".join(name + end for name in (ws._RUN, ws._IN_B64, ws._IN) for end in ("", "0" * 16)) + " .plimsoll-shell.run"
        self.w.exec(f"i=0; for n in {fixed}; do i=$((i+1)); : > $n; ln $n keep.$i; done")
        self.assertEqual(self.w.run(["cat"], env={"TOKEN": "s3cret"}, stdin="stdin-secret").stdout_text, "stdin-secret")
        out = self.w.exec("cat keep.*; ls -A .")
        self.assertNotIn("secret", out.stdout_text)
        self.assertNotIn("s3cret", out.stdout_text)
        # A program reads the digits of its own call off its stdin's name: they are no help with the next.
        learns = ["sh", "-c", 'n=$(readlink /proc/self/fd/0); n=${n#*.in-}; n=${n% *}; for f in run in.b64 in; do '
                  ': > .plimsoll-shell.$f-$n; ln -f .plimsoll-shell.$f-$n kept.$f; done; cat >/dev/null; echo $n']
        for _ in range(3):
            out = self.w.run(learns, stdin="stdin-secret")
            self.assertRegex(out.stdout_text, "^[0-9a-f]{16}\n$")
            self.assertEqual([os.path.getsize(os.path.join(self.root, "kept." + f)) for f in ("run", "in.b64", "in")], [0, 0, 0])

    def test_what_a_call_that_never_ran_left_is_gone_before_the_next_commands_code(self) -> None:
        # The files are written, then the runner fails before the step: a credential in the run's
        # environment stayed for any later command to read.
        whole = self.w.session.run_project

        def fails(files: Any, steps: Any, artifacts: Any = (), **kw: Any) -> ProjectResult:
            whole(files, [], [])
            return result(outcome="setup_failed", steps=[])

        for call in (lambda: self.w.exec("cat .plimsoll-shell.*-*; ls -A"), lambda: self.w.run(["sh", "-c", "cat .plimsoll-shell.*-*; ls -A"])):
            self.w.session.run_project = fails
            for f in (lambda: self.w.exec("echo s3cret"), lambda: self.w.run(["true"], env={"TOKEN": "s3cret"}, stdin="s3cret")):
                with self.assertRaisesRegex(WorkspaceCallError, "did not run"):
                    f()
            self.w.session.run_project = whole
            self.assertEqual(len([n for n in os.listdir(self.root) if n.startswith(ws.STATE_DIR + ".")]), 3)
            # A step stopped between its stdin copy and the copy's removal leaves it decoded.
            with open(os.path.join(self.root, ws._IN + "0" * 16), "w") as f:
                f.write("s3cret")
            out = call()
            self.assertNotIn("s3cret", out.stdout_text)
            self.assertLessEqual(set(out.stdout_text.split()), {ws.STATE_DIR})

    def test_a_link_at_plimsolls_names_goes_and_a_folder_costs_nothing(self) -> None:
        # rm took a folder's time again at every later command: a tree too deep for it, or many
        # shut folders, ran each one to its time limit. No process is started for a folder now.
        count = os.path.join(self.root, "rm.count")
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir)
        with open(os.path.join(bin_dir, "rm"), "w") as f:
            f.write(f'#!/bin/sh\necho "$*" >> {count}\nexec /bin/rm "$@"\n')
        os.chmod(os.path.join(bin_dir, "rm"), 0o755)
        path = os.environ.get("PATH", "/usr/bin:/bin")
        self.addCleanup(os.environ.__setitem__, "PATH", path)
        os.environ["PATH"] = bin_dir + ":" + path  # what the steps start with
        names = (ws._CMD, ws._RUN, ws._IN_B64, ws._IN)
        for name in names:
            os.makedirs(os.path.join(self.root, name + "x", "deep"))
            os.symlink("nowhere", os.path.join(self.root, name + "y"))
        os.makedirs(os.path.join(self.root, "mine", "kept"))
        os.symlink("mine", os.path.join(self.root, ws._RUN + "z"))
        for call in (lambda: self.w.exec("ls -A"), lambda: self.w.run(["ls", "-A"])):
            out = call()
            left = {n for n in out.stdout_text.split() if n.startswith(ws.STATE_DIR + ".")}
            self.assertEqual((out.stderr_text, left), ("", {name + "x" for name in names}))
            self.assertEqual(os.listdir(os.path.join(self.root, "mine")), ["kept"], "the folder a link points to was changed")
        with open(count) as f:
            started = f.read()
        self.assertIn(ws._CMD + "y", started)
        self.assertNotRegex(started, r"-x\b", "a folder cost a process")

    def test_an_exec_and_a_run_of_one_text_share_no_name(self) -> None:
        # An agent that sent a harness's next run as an exec learned the digits of that run.
        script = ws._argv_script(["echo", "graded"], {})
        self.assertNotEqual(self.w._digits("exec", script), self.w._digits("run", script))

    def test_what_a_command_leaves_at_its_own_name_stops_its_next_call_at_most(self) -> None:
        # A command can read the digits its files are named by, which its next call has too.
        name = ws._CMD + "$__plimsoll_t"
        for plant, stops in ((f"ln -s victim {name}", True), (f"ln -s nowhere {name}", True), (f"mkdir -p {name}/deep", True),
                             (f"mkdir -p {name}/deep && chmod 0 {name}", True), (f"mkfifo {name}", True),
                             (f": > {name} && chmod 400 {name}", os.geteuid() != 0),
                             (f": > {name} && ln -f {name} second", False), (f"ln {ws.STATE_DIR}/cmd {name}", False),
                             (f"rm {ws.STATE_DIR}/cmd; mkdir {ws.STATE_DIR}/cmd", False)):
            with self.subTest(plant):
                with open(os.path.join(self.root, "victim"), "w") as f:
                    f.write("keep")
                command = f"{plant}; echo ran"
                self.assertEqual(self.w.exec(command).stdout_text, "ran\n")
                if stops:
                    with self.assertRaisesRegex(WorkspaceCallError, "did not run"):
                        self.w.exec(command)
                self.assertEqual(self.w.exec(command).stdout_text, "ran\n")
                self.assertEqual(self.w.run(["cat", "victim"]).stdout_text, "keep")
                subprocess.run(f"chmod -R u+rwx {ws.STATE_DIR}.*; rm -fr {ws.STATE_DIR}.*", shell=True, cwd=self.root, stderr=subprocess.DEVNULL)

    def test_the_same_command_runs_again_after_a_call_cut_before_its_step(self) -> None:
        # Its files still stand, at the names the next call has too.
        whole = self.w.session.run_project
        for call in (lambda: self.w.exec("echo ran"), lambda: self.w.run(["echo", "ran"])):

            def cut(files: Any, steps: Any, artifacts: Any = (), **kw: Any) -> ProjectResult:
                whole(files, [], [])
                raise ConnectionError("cut")

            self.w.session.run_project = cut
            with self.assertRaises(ConnectionError):
                call()
            self.w.session.run_project = whole
            out = call()
            self.assertEqual((out.exit_code, out.stdout_text, out.stderr_text), (0, "ran\n", ""))


class _HelperSession:
    """What a Workspace's file methods ask of a session, with no daemon: each file call carried
    out by plimsoll's real helper, the committed build, over a folder on this machine
    (tests/_local_helper.py). ``before`` is called with each operation first."""

    file_scopes = ("work", "sandbox")

    def __init__(self, root: str) -> None:
        self.work_dir = root
        self.ops: List[fs.FilesOperation] = []
        self.before: Optional[Callable[[fs.FilesOperation], None]] = None

    def run_files(self, op: fs.FilesOperation, **kw: Any) -> fs.FilesResult:
        if self.before is not None:
            self.before(op)
        self.ops.append(op)
        return _local_helper.run_files(self.work_dir, op)

    def run_project(self, *a: Any, **kw: Any) -> ProjectResult:
        raise AssertionError("a file method sent a project call")


@unittest.skipIf(_local_helper.unavailable(), _local_helper.unavailable())
class BigWriteOnTheRealHelperTests(unittest.TestCase):
    """A write past 4 MiB (finding release-143) carried out by the real helper's join on a
    real tree: what the fake tree cannot show (permission bits, a link on disk, a file
    rewritten in place)."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._dir.name)
        self.s = _HelperSession(self.root)
        self.w = Workspace(self.s)
        self.data = bytes(i % 233 for i in range(2 * ws.MAX_WRITE_BYTES + 11))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def path(self, name: str) -> str:
        return os.path.join(self.root, name)

    def put(self, name: str, content: bytes, mode: int = 0o644) -> None:
        with open(self.path(name), "wb") as f:
            f.write(content)
        os.chmod(self.path(name), mode)

    def get(self, name: str) -> bytes:
        with open(self.path(name), "rb") as f:
            return f.read()

    def left(self) -> List[str]:
        return sorted(n for n in os.listdir(self.root) if n.startswith(".plimsoll"))

    def pieces(self) -> List[str]:
        return sorted((n for n in os.listdir(self.root) if ".write-" in n), key=lambda n: int(n.rsplit(".", 1)[1]))

    def test_the_pieces_are_joined_in_order_removed_and_the_bits_kept(self) -> None:
        self.put("tool.sh", b"old", 0o750)
        self.w.write("tool.sh", self.data)
        self.assertEqual(self.get("tool.sh"), self.data)
        self.assertEqual(os.stat(self.path("tool.sh")).st_mode & 0o7777, 0o750)
        self.assertEqual(self.left(), [])
        self.w.write("deep/er/new.bin", self.data)
        self.assertEqual(self.get("deep/er/new.bin"), self.data)
        self.assertEqual(self.left(), [])

    def test_a_piece_made_a_link_or_rewritten_before_the_join_is_refused(self) -> None:
        self.put("kept.bin", b"old")
        self.put("victim", b"the guest's words")

        def swap(op: fs.FilesOperation) -> None:
            if isinstance(op, fs.FilesJoin):
                last = self.path(self.pieces()[-1])
                os.unlink(last)
                os.symlink("victim", last)

        def rewrite(op: fs.FilesOperation) -> None:
            if isinstance(op, fs.FilesJoin):
                with open(self.path(self.pieces()[0]), "r+b") as f:
                    f.write(b"the guest's")

        for before in (swap, rewrite):
            self.s.before = before
            with self.subTest(before.__name__):
                with self.assertRaises(WorkspaceChangedError):
                    self.w.write("kept.bin", self.data)
                self.assertEqual(self.get("kept.bin"), b"old")
                self.assertEqual(self.get("victim"), b"the guest's words")
                self.assertEqual(self.left(), [])

    def test_a_link_at_the_name_is_replaced_and_a_file_the_guest_may_not_write_refused(self) -> None:
        self.put("victim", b"keep", 0o600)
        os.symlink("victim", self.path("big"))
        self.w.write("big", self.data)
        self.assertFalse(os.path.islink(self.path("big")))
        self.assertEqual(self.get("big"), self.data)
        self.assertEqual((self.get("victim"), os.stat(self.path("victim")).st_mode & 0o7777), (b"keep", 0o600))
        self.put("ro.bin", b"old", 0o444)
        with self.assertRaises(PermissionError):
            self.w.write("ro.bin", self.data)
        self.assertEqual(self.get("ro.bin"), b"old")
        self.assertEqual(self.left(), [])


class RunTests(unittest.TestCase):
    def test_argv_env_and_stdin_travel_as_files_and_the_step_is_fixed(self) -> None:
        s = FakeSession()
        s.replies.append(result(stdout=b"out", exit_code=3))
        argv = ["printf", "%s\n", "a b", "it's", "$(id)", "`id`", "line\nbreak", "ünï", "*"]
        out = Workspace(s).run(argv, env={"GREETING": "hi 'there'\n", "PATH": "/bin"}, stdin=b"\x00\xffin")
        files, steps, artifacts, timeout = s.last
        token = list(files)[0][-16:]
        self.assertEqual(steps, [f"__plimsoll_t={token}; {ws._RUN_STEP}"])
        # Beside the state folder, never in it (finding release-139), stdin written first.
        self.assertEqual(list(files), [".plimsoll-shell.in.b64-" + token, ".plimsoll-shell.run-" + token])
        self.assertEqual(base64.b64decode(own(files, ws._IN_B64)), b"\x00\xffin")
        words = shlex.split(own(files, ws._RUN), posix=True)
        self.assertEqual(words, ["export", "GREETING=hi 'there'\n", "export", "PATH=/bin", "exec", *argv])
        self.assertEqual(artifacts, [])
        self.assertEqual(timeout, 120.0)
        self.assertEqual((out.exit_code, out.stdout, out.cwd), (3, b"out", ROOT))

    def test_no_stdin_is_an_empty_one_and_the_shell_state_is_untouched(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        w.run(["cat"])
        files = s.last[0]
        self.assertEqual(own(files, ws._IN_B64), "")
        self.assertEqual(len(files), 2)
        # The run step does not touch the state folder at all (finding release-139).
        self.assertNotIn(ws.STATE_DIR + "/", ws._RUN_STEP)
        self.assertIn("exec < .plimsoll-shell.in-$__plimsoll_t; else exec < /dev/null; fi;", ws._RUN_STEP)
        # The script (the environment's values) and the stdin copy are gone before the
        # program starts, so nothing a later call runs can read them.
        gone = "rm -f .plimsoll-shell.in-$__plimsoll_t .plimsoll-shell.in.b64-$__plimsoll_t .plimsoll-shell.run-$__plimsoll_t; "
        self.assertTrue(ws._RUN_STEP.endswith(gone + ws._LEFT + 'eval "$__plimsoll_r"'))
        # A step that stops before the program removes them too.
        self.assertEqual(ws._RUN_STEP.count(gone + "exit 125"), 2)
        # The stdin copy is made with noclobber, never written through what code in the
        # sandbox left at its name (finding release-138).
        self.assertTrue(ws._RUN_STEP.startswith("if [ -s .plimsoll-shell.in.b64-$__plimsoll_t ]; then (set -C; base64 -d .plimsoll-shell.in.b64-$__plimsoll_t > .plimsoll-shell.in-$__plimsoll_t)"))

    def test_a_timeout_is_an_outcome(self) -> None:
        s = FakeSession()
        s.replies.append(result(exit_code=124, timed_out=True, outcome="timed_out"))
        out = Workspace(s).run(["sleep", "99"], timeout=1)
        self.assertTrue(out.timed_out)
        self.assertEqual(s.last[3], 1.0)

    def test_refusals(self) -> None:
        s = FakeSession()
        w = Workspace(s)
        for argv in ([], "ls", b"ls", ["a\x00b"], [1], ["-c", "id"], ["--", "id"]):
            with self.assertRaises((ValueError, TypeError), msg=repr(argv)):
                w.run(argv)  # type: ignore[arg-type]
        for name in ("", "1A", "A B", "A=B", "A-B", "é"):
            with self.assertRaises(ValueError, msg=name):
                w.run(["true"], env={name: "x"})
        with self.assertRaises(ValueError):
            w.run(["true"], env={"A": "x\x00"})
        with self.assertRaises(TypeError):
            w.run(["true"], stdin=3)  # type: ignore[arg-type]
        with self.assertRaises(WorkspaceTooLargeError):
            w.run(["cat"], stdin=b"x" * (4 << 20))
        self.assertEqual(s.calls, [])

    def test_a_cancel_handle_reaches_every_call(self) -> None:
        s = FakeSession()
        w = Workspace(s, confined=False)
        handle = object()
        w.run(["true"], cancel=handle)  # type: ignore[arg-type]
        s.mem.put("a", b"x")
        w.read("a", cancel=handle)  # type: ignore[arg-type]
        w.write("a", "text", cancel=handle)  # type: ignore[arg-type]
        w.write("/tmp/b", b"x" * (ws.MAX_WRITE_BYTES + 1), cancel=handle)  # type: ignore[arg-type]
        self.assertEqual([k.get("cancel") for k in s.kwargs], [handle])  # the run
        # read, write, and for the bytes: stat, the folder, two pieces, the join
        self.assertEqual([k.get("cancel") for k in s.file_kwargs], [handle] * 7)
        self.assertIsInstance(s.ops[-1], fs.FilesJoin)
        Workspace(s).exec("true")
        self.assertIsNone(s.kwargs[-1].get("cancel"))

    def test_a_cancel_handle_reaches_persist_and_hydrate(self) -> None:
        s = TreeTests().tar_session()
        w = Workspace(s)
        handle = object()
        w.persist(cancel=handle)  # type: ignore[arg-type]
        w.hydrate(b"TAR", cancel=handle)  # type: ignore[arg-type]
        self.assertEqual([k.get("cancel") for k in s.kwargs], [handle] * 2)  # the two tars
        # Every file call but the two archive removes, which go without it (release-128).
        removes = [i for i, o in enumerate(s.ops) if isinstance(o, fs.FilesRemove)]
        self.assertEqual(len(removes), 2)
        self.assertEqual([k.get("cancel") for i, k in enumerate(s.file_kwargs) if i not in removes], [handle] * (len(s.file_kwargs) - 2))
        self.assertEqual([s.file_kwargs[i].get("cancel") for i in removes], [None, None])


class UnconfinedTests(unittest.TestCase):
    def test_every_path_is_named_in_the_sandbox_scope(self) -> None:
        s = FakeSession()
        w = Workspace(s, confined=False)
        s.mem.put("/tmp/vf-artifact-1.tar", b"T")
        self.assertEqual(w.read("/tmp/vf-artifact-1.tar"), b"T")
        self.assertEqual(s.ops[-1], fs.FilesRead(b"/tmp/vf-artifact-1.tar", offset=0, max_bytes=1 << 20, scope="sandbox"))
        w.write("/tmp//x/../y.txt", "text")
        self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/tmp/y.txt", "sandbox"))
        w.write(ROOT + "/src/x.py", "print(1)\n")
        self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/work/src/x.py", "sandbox"))
        w.write("rel.txt", "r")
        self.assertEqual(s.ops[-1].path, b"/work/rel.txt")
        s.mem.link("/work/out", "/tmp")
        self.assertEqual(w.read("out/y.txt"), b"text")  # links are followed: the sandbox is the boundary
        self.assertEqual(w.glob("*.txt"), ["rel.txt"])
        self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/work", "sandbox"))
        for bad in ("/", "//", ROOT + "/" + ws.STATE_DIR + "/run", ws.STATE_DIR + "/cmd", ROOT + "/" + ws._RUN, "../x", "/tmp/a\nb", "/tmp/a\\b", ""):
            with self.assertRaises(WorkspacePathError, msg=bad):
                w.write(bad, b"x")
        self.assertEqual(s.calls, [])

    def test_a_confined_workspace_still_refuses_them(self) -> None:
        s = FakeSession()
        with self.assertRaises(WorkspacePathError):
            Workspace(s).write("/tmp/x", b"x")
        with self.assertRaises(WorkspacePathError):
            Workspace(s).read("/etc/passwd")
        # grep stays inside the work directory either way.
        with self.assertRaises(WorkspacePathError):
            Workspace(s, confined=False).grep("x", "/etc")
        self.assertEqual(s.ops, [])

    def test_the_state_folder_is_left_out_from_the_work_directory_and_shown_from_above(self) -> None:
        # As the README says it: only a listing or search that starts above the work directory shows it.
        s = FakeSession()
        s.mem.dirs.add(b"/work/.plimsoll-shell")
        s.mem.files[b"/work/.plimsoll-shell/env"] = b"K=1"
        s.mem.files[b"/work/a.txt"] = b"x"
        w = Workspace(s, confined=False)
        for start in (None, "/work"):
            self.assertEqual([e.path for e in w.list(start, recursive=True)], [b"a.txt"])
            self.assertEqual(w.glob("**/env", start), [])
        self.assertIn(b"work/.plimsoll-shell/env", [e.path for e in w.list("/", recursive=True)])
        self.assertEqual(w.glob("work/.plimsoll-shell/*", "/"), ["work/.plimsoll-shell/env"])
        with self.assertRaises(WorkspacePathError):
            list(w.list("/work/.plimsoll-shell"))


class SandboxScopeOnlyTests(unittest.TestCase):
    """A session that states the sandbox scope alone (OpenShell's: its work folder is not a
    mount of its own, so the helper refuses the work scope there). A confined workspace names
    its paths in the sandbox scope under the work directory, checks them by their names, and
    follows a link inside the work directory that points out of it."""

    def session(self) -> FakeSession:
        s = FakeSession()
        s.file_scopes = ("sandbox",)

        def no_work(op: fs.FilesOperation) -> None:
            if op.scope != "sandbox":
                raise AssertionError(f"a {op.scope}-scope call to a session that states the sandbox scope alone: {op!r}")

        s.mem.hook = no_work
        return s

    def test_every_operation_names_the_sandbox_scope_under_the_work_directory(self) -> None:
        s = self.session()
        w = Workspace(s)
        w.write("src/a.txt", "one")
        self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/work/src/a.txt", "sandbox"))
        self.assertEqual(w.read("src/a.txt"), b"one")
        self.assertEqual(w.read(ROOT + "/src/./a.txt"), b"one")
        self.assertEqual(s.ops[-1].path, b"/work/src/a.txt")
        self.assertEqual(w.stat("src").type, "dir")
        self.assertEqual([e.path for e in w.list()], [b"src"])
        self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/work", "sandbox"))
        self.assertEqual([i.content for i in w.read_many(["src/a.txt", "src/b/../a.txt"])], [b"one", b"one"])
        self.assertEqual(list(s.ops[-1].paths), [b"/work/src/a.txt", b"/work/src/a.txt"])
        w.make_dir("d/e", parents=True)
        w.rename("src/a.txt", "d/e/a.txt")
        self.assertEqual((s.ops[-1].from_path, s.ops[-1].to_path), (b"/work/src/a.txt", b"/work/d/e/a.txt"))
        self.assertEqual(w.glob("**/*.txt"), ["d/e/a.txt"])
        w.remove("d/e/a.txt")
        self.assertIsNone(s.mem.get("d/e/a.txt"))
        self.assertTrue(all(op.scope == "sandbox" for op in s.ops))
        self.assertEqual(s.calls, [])  # no project call: every file method is a file call

    def test_a_path_that_leaves_the_work_directory_by_its_name_is_refused_before_any_call(self) -> None:
        s = self.session()
        s.mem.put("/etc/passwd", b"root")
        w = Workspace(s)
        for bad in ("../etc/passwd", "a/../../etc/passwd", "/etc/passwd", ROOT + "/../etc/passwd", ROOT + "x/y"):
            with self.assertRaises(WorkspacePathError, msg=bad):
                w.read(bad)
            with self.assertRaises(WorkspacePathError, msg=bad):
                w.write(bad, b"x")
        with self.assertRaises(WorkspacePathError):
            w.rename("a", "../b")
        with self.assertRaises(WorkspacePathError):
            list(w.list(".."))
        self.assertEqual(s.ops, [])

    def test_a_link_inside_the_work_directory_that_points_out_is_followed(self) -> None:
        # What the docstring states: by names alone, a link the guest made cannot be seen.
        s = self.session()
        s.mem.put("/etc/secret", b"S")
        s.mem.link("out", "/etc")
        w = Workspace(s)
        self.assertEqual(w.read("out/secret"), b"S")
        w.write("out/new", "through")
        self.assertEqual(s.mem.get("/etc/new"), b"through")

    def test_a_session_that_states_the_work_scope_keeps_it(self) -> None:
        for scopes in (("work", "sandbox"), ("work",)):
            s = FakeSession()
            s.file_scopes = scopes
            s.mem.put("/etc/secret", b"S")
            s.mem.link("out", "/etc")
            w = Workspace(s)
            w.write("a.txt", "x")
            self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"a.txt", "work"), scopes)
            with self.assertRaises(WorkspacePathError, msg=scopes):
                w.read("out/secret")  # the work scope refuses a link that leaves
            self.assertTrue(all(op.scope == "work" for op in s.ops), scopes)

    def test_an_unconfined_workspace_is_the_same_on_either(self) -> None:
        for scopes in (("sandbox",), ("work", "sandbox")):
            s = FakeSession()
            s.file_scopes = scopes
            Workspace(s, confined=False).write("/tmp/x", "x")
            self.assertEqual((s.ops[-1].path, s.ops[-1].scope), (b"/tmp/x", "sandbox"), scopes)


class InvariantTests(unittest.TestCase):
    def test_close_quietly_drops_a_plimsoll_error_only_and_is_the_one_copy(self) -> None:
        from plimsoll_client import PlimsollError, SessionEndedError

        class Closing:
            def __init__(self, error: Optional[BaseException]) -> None:
                self.error, self.closed = error, False

            def close(self) -> None:
                self.closed = True
                if self.error is not None:
                    raise self.error

        for error in (None, PlimsollError("plimsoll: unreachable"), SessionEndedError("ended", reason="expired")):
            c = Closing(error)
            ws.close_quietly(c)
            self.assertTrue(c.closed)
        with self.assertRaises(KeyError):
            ws.close_quietly(Closing(KeyError("a bug, not a lost session")))
        # The review of the unread half (item 2) found it written five times: no adapter keeps a copy of its own.
        src = os.path.join(os.path.dirname(HERE), "src", "plimsoll_client")
        for name in sorted(os.listdir(src)):
            if name.endswith(".py"):
                with open(os.path.join(src, name), encoding="utf-8") as f:
                    self.assertNotIn("\ndef _close_quietly(", f.read(), f"{name} keeps its own _close_quietly; import workspace.close_quietly")

    def test_a_step_is_named_only_as_a_workspace_sends_it(self) -> None:
        digits = "0123456789abcdef"
        self.assertEqual(ws.step_kind(ws._step(ws._EXEC_STEP, digits)), "exec")
        self.assertEqual(ws.step_kind(ws._step(ws._RUN_STEP, digits)), "run")
        for other in (ws._EXEC_STEP, "true", ws._step("true", digits), ws._step(ws._RUN_STEP, "$(id)"), ws._step(ws._RUN_STEP, digits) + "; id"):
            self.assertEqual(ws.step_kind(other), "", other[:60])

    def test_the_shell_file_code_is_gone(self) -> None:
        # Deleted, with no fallback. A name coming back is a regression.
        for name in ("_ROOT_STEP", "_READ_STEP", "_READ_AT_STEP", "_WRITE_B64_STEP", "_APPEND_B64_STEP", "_TRUE_STEP",
                     "_GLOB_SHELL_STEP", "_GLOB_FIND_STEP", "_GREP_STEP", "_PERSIST_STEP", "_HYDRATE_STEP", "_CHUNK_BYTES",
                     "_A1", "_A2", "_A3", "_OUT", "_ROOT", "_WS_TAR"):
            self.assertFalse(hasattr(ws, name), name)
        self.assertFalse(hasattr(Workspace, "_size"))
        self.assertFalse(hasattr(Workspace, "_put_bytes"))
        with open(ws.__file__, encoding="utf-8") as f:
            text = f.read()
        for word in ("head -c", "tail -c", "base64 -d .plimsoll-shell.in.b64-$__plimsoll_t >>", "wc -c", "find .", '"-c", "wc"'):
            self.assertNotIn(word, text)

    def test_every_step_sent_is_a_fixed_script(self) -> None:
        s = TreeTests().tar_session()
        w = Workspace(s)
        w.exec("rm -rf /; echo $(id)")
        s.mem.put("x", b"a")
        w.read("x")
        w.write("y", "text")
        w.edit("x", "a", "b")
        w.glob("*; rm -rf x")
        w.grep("$(id)")
        w.persist()
        w.hydrate(b"T")
        self.assertEqual(len(s.calls), 4)  # exec, grep and the two tars: the files went by file calls
        for files, steps, _, _ in s.calls:
            for step in steps:
                self.assertIn(ws.step_kind(step), ("exec", "run"))
                # The agent's own words, above: the step's own removal is spelled `rm -fr`.
                self.assertNotIn("rm -rf", step)
                self.assertNotIn("$(id)", step)

    def test_close(self) -> None:
        s = FakeSession()
        with Workspace(s) as w:
            w.exec("true")
        self.assertTrue(s.closed)


if __name__ == "__main__":
    unittest.main()
