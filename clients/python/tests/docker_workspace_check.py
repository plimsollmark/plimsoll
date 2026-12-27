"""The agent workspace on a real docker session: its file calls through plimsoll's own
helper in the sandbox (docs/session-files.md), and what the command scripts do there. Not a test_*.py, so `unittest discover` does not pick it up: the daemon-backed
suites must never skip, and this one needs docker. client_test.go's
TestPythonWorkspaceDocker serves a docker daemon with sessions on, sets
PLIMSOLL_DOCKER_SESSIONS_URL and runs this module by name; `make docker-suite` runs that
test. Without the setting every case skips, unless PLIMSOLL_DOCKER_REQUIRED=1."""

from __future__ import annotations

import errno
import io
import os
import tarfile
import time
import unittest
from typing import Optional

from plimsoll_client import CancelHandle, Client, Workspace, WorkspaceCallError, WorkspaceChangedError, WorkspacePathError, WorkspaceTooLargeError
from plimsoll_client.errors import RequestCanceledError
from plimsoll_client import files as fs
from plimsoll_client import workspace as ws


def _url() -> str:
    url = os.environ.get("PLIMSOLL_DOCKER_SESSIONS_URL", "")
    if not url:
        if os.environ.get("PLIMSOLL_DOCKER_REQUIRED") == "1":
            raise RuntimeError("PLIMSOLL_DOCKER_SESSIONS_URL is not set, and PLIMSOLL_DOCKER_REQUIRED=1")
        raise unittest.SkipTest("PLIMSOLL_DOCKER_SESSIONS_URL is not set; run through go test ./clients/python -run TestPythonWorkspaceDocker")
    return url


class _CancelAfter:
    """A session that cancels ``handle`` once a file call of kind ``after`` is answered, so
    the operation's next call is refused before it is sent; everything else is the session's."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.handle: Optional[CancelHandle] = None
        self.after: Optional[type] = None

    def run_files(self, op, **kw):
        out = self.inner.run_files(op, **kw)
        if self.after is not None and self.handle is not None and isinstance(op, self.after):
            self.handle.cancel()
        return out

    def __getattr__(self, name: str):
        return getattr(self.inner, name)


# A cell that leaves a timer running in the kept interpreter (node; its working folder is the
# work folder), as code in the sandbox could, then stops after its one move:
#   "name": once big.bin is a regular file of at least 4 MiB, it moves the file to big.seen and
#           leaves a link to victim.bin at its name (relative, so the work scope follows it);
#   "piece": once the first piece of a write appears under plimsoll's name, it leaves a link to
#           victim.bin at the name of the second.
# Either way it marks `swapped`. The interpreter's event loop runs it during the file calls.
_SWAPPER = """
{
  const fs = process.getBuiltinModule ? process.getBuiltinModule("node:fs") : process.mainModule.require("fs");
  const mode = "MODE";
  const end = Date.now() + 60000;
  const t = setInterval(() => {
    if (Date.now() > end) { clearInterval(t); return; }
    if (mode === "piece") {
      const first = fs.readdirSync(".").find((n) => /^[.]plimsoll-shell[.]write-[0-9a-f]+[.]0$/.test(n));
      if (!first) return;
      clearInterval(t);
      fs.symlinkSync("victim.bin", first.slice(0, -1) + "1");
      fs.writeFileSync("swapped", "");
      return;
    }
    let st;
    try { st = fs.lstatSync("big.bin"); } catch (e) { return; }
    if (st.isFile() && st.size >= 4 << 20) {
      clearInterval(t);
      fs.renameSync("big.bin", "big.seen");
      fs.symlinkSync("victim.bin", "big.bin");
      fs.writeFileSync("swapped", "");
    }
  }, 1);
}
"""


# A cell that leaves a timer in the kept interpreter which races the join of a write's pieces,
# as code in the sandbox could (it runs as the guest and can list the work folder). Once the
# first piece appears it spins, without yielding, for at most 20 s or until that piece is gone
# (the join removes the pieces once it is done):
#   "late-piece": when a name the joined file is staged under appears (the helper's
#           .plimsoll-write-*, or one named as the pieces without an index), it replaces the
#           last piece with a link to victim.bin: a join that checked its pieces and then read
#           them by name copies victim.bin into the file;
#   "output": when that name appears, it replaces it with a link to victim.bin: a join that
#           sets the permission bits by name sets victim.bin's, and one that publishes by name
#           publishes the link;
#   "planted": it keeps a link to victim.bin at the pieces' name without an index, made again
#           whenever it is removed: a join that stages under a name code in the sandbox can know
#           beforehand, removing what is there and then making it, cannot make it.
# It marks `raced` when its move was made (for "planted", when the first link was). Where the
# work folder's file system has unnamed files (runc's tmpfs) the helper's staging name exists
# only for the moment before its rename, so the first two rarely catch it there; under gVisor,
# whose tmpfs has none, every write and join stages under a name for its whole copy, so they
# catch a piece's own write too (the write then fails, and the file is as it was). The helper's
# own suite drives each of these moments exactly, through its pause points
# (sandbox/internal/nativehelper/program/tests/files.rs).
_RACER = """
{
  const fs = process.getBuiltinModule ? process.getBuiltinModule("node:fs") : process.mainModule.require("fs");
  const mode = "MODE";
  const t = setInterval(() => {
    const first = fs.readdirSync(".").find((n) => /^[.]plimsoll-shell[.]write-[0-9a-f]+[.]0$/.test(n));
    if (!first) return;
    clearInterval(t);
    const base = first.slice(0, -2);
    const end = Date.now() + 20000;
    let marked = false;
    const mark = () => { if (!marked) { marked = true; fs.writeFileSync("raced", ""); } };
    while (Date.now() < end && fs.existsSync(first)) {
      if (mode === "planted") {
        try { fs.symlinkSync("victim.bin", base); mark(); } catch (e) {}
        continue;
      }
      const names = fs.readdirSync(".");
      const out = names.find((n) => n === base || n.startsWith(".plimsoll-write-"));
      if (!out) continue;
      try {
        if (mode === "late-piece") {
          const index = (n) => Number(n.slice(base.length + 1));
          const last = names.filter((n) => n.startsWith(base + ".")).sort((a, b) => index(a) - index(b)).pop();
          fs.unlinkSync(last);
          fs.symlinkSync("victim.bin", last);
        } else {
          fs.unlinkSync(out);
          fs.symlinkSync("victim.bin", out);
        }
        mark();
      } catch (e) {}
      break;
    }
  }, 1);
}
"""


class _WaitAfterFirstWrite:
    """A session that, once the first file write of an operation is answered, waits up to
    two seconds for the swapper thread's mark, so the thread's swap comes before the next
    piece whatever the timing; everything else is the session's."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.waited = False

    def swapped(self, timeout: float = 2.0) -> bool:
        end = time.monotonic() + timeout
        while True:
            if self.inner.run_files(fs.FilesStat(b"swapped")).error == "none":  # not_found until the mark
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.05)

    def run_files(self, op, **kw):
        out = self.inner.run_files(op, **kw)
        if isinstance(op, fs.FilesWrite) and not self.waited:
            self.waited = True
            self.swapped()
        return out

    def __getattr__(self, name: str):
        return getattr(self.inner, name)


class _ChangePieceBeforeJoin:
    """A session that, when a write's join is about to be sent, first changes the write's
    first piece as code in the sandbox could (it can list the work folder): ``how`` "link"
    replaces it with a link to victim.txt, "rewrite" writes other bytes over its start in
    place. Everything else is the session's."""

    def __init__(self, inner, how: str) -> None:
        self.inner = inner
        self.how = how
        self.changed = False

    def run_files(self, op, **kw):
        if isinstance(op, fs.FilesJoin) and not self.changed:
            listed = self.inner.run_files(fs.FilesList(b".", match=b".plimsoll-shell.write-*.0")).answer.entries
            pieces = sorted(e.path_text for e in listed)
            self.changed = len(pieces) == 1
            script = 'rm -f "$1" && ln -s victim.txt "$1"' if self.how == "link" else 'printf "the guest wrote this" | dd of="$1" conv=notrunc 2>/dev/null'
            out = Workspace(self.inner).run(["sh", "-c", script, "sh", *pieces])
            if out.exit_code != 0:
                raise AssertionError(out.stderr_text)
        return self.inner.run_files(op, **kw)

    def __getattr__(self, name: str):
        return getattr(self.inner, name)

    def __getattr__(self, name: str):
        return getattr(self.inner, name)


class WorkspaceOnDocker(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = Client(_url())

    def workspace(self) -> Workspace:
        return Workspace(self.client.open_session(minimum_isolation="container"), timeout=60)

    def test_cwd_and_exports_persist_across_commands(self) -> None:
        with self.workspace() as w:
            root = w.root
            self.assertTrue(root.startswith("/"), root)
            out = w.exec("mkdir -p a/b && cd a/b && export GREETING=hello && echo $PWD")
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            self.assertEqual(out.stdout_text.strip(), root + "/a/b")
            self.assertEqual(out.cwd, root + "/a/b")
            out = w.exec("pwd; echo $GREETING")
            self.assertEqual(out.stdout_text.split("\n")[:2], [root + "/a/b", "hello"])
            # A command's own exports cannot move the state directory of a later step.
            w.exec("export __plimsoll_s=/tmp/elsewhere; export PWD=/tmp")
            out = w.exec("echo $GREETING; pwd")
            self.assertEqual(out.stdout_text.split("\n")[:2], ["hello", root + "/a/b"])
            self.assertEqual(out.exit_code, 0)
            out = w.exec("exit 7")
            self.assertEqual(out.exit_code, 7)
            out = w.exec("false")
            self.assertEqual(out.exit_code, 1)

    def test_files_search_and_edit(self) -> None:
        with self.workspace() as w:
            w.write("src/app.py", "import os\nprint('one')\n")
            w.write("src/lib/util.py", "import sys\n")
            w.write("data.bin", bytes(range(256)) * 3)
            self.assertEqual(w.read("src/app.py"), b"import os\nprint('one')\n")
            self.assertEqual(w.read("data.bin"), bytes(range(256)) * 3)
            self.assertEqual(w.read("data.bin", max_bytes=4), bytes(range(4)))
            self.assertEqual(w.read(w.root + "/src/app.py"), b"import os\nprint('one')\n")
            with self.assertRaises(FileNotFoundError):
                w.read("missing.txt")
            with self.assertRaises(IsADirectoryError):
                w.read("src")
            with self.assertRaises(WorkspacePathError):
                w.read("/etc/passwd")
            self.assertEqual(w.glob("*.py", "src"), ["app.py"])
            self.assertEqual(w.glob("src/**/*.py"), ["src/app.py", "src/lib/util.py"])
            self.assertEqual(w.glob("**/util.py"), ["src/lib/util.py"])
            self.assertEqual(w.glob("*.nothing"), [])
            # A pattern with a space is one pattern on BusyBox sh too (finding release-41).
            w.write("my", "m")
            w.write("my file1.txt", "f")
            self.assertEqual(w.glob("my file*.txt"), ["my file1.txt"])
            # A dash-led name past one piece is just a name (finding release-42).
            dashed = bytes(range(256)) * ((ws.MAX_READ_BYTES + 3000) // 256)
            w.write("-big", dashed)
            self.assertEqual(w.read_whole("-big"), dashed)
            self.assertEqual(w.grep("^import", "src"), "src/app.py:1:import os\nsrc/lib/util.py:1:import sys")
            self.assertEqual(w.grep("print", "src/app.py"), "src/app.py:2:print('one')")
            self.assertEqual(w.grep("absent"), "")
            with self.assertRaises(ValueError):
                w.grep("(")
            self.assertEqual(w.edit("src/app.py", "'one'", "'two'"), 1)
            self.assertEqual(w.read("src/app.py"), b"import os\nprint('two')\n")
            out = w.exec("cat src/app.py | wc -l")
            self.assertEqual(out.stdout_text.strip(), "2")

    def test_persist_then_hydrate_into_another_session(self) -> None:
        big = os.urandom(9 << 20)  # past 8 MiB: the archive is read and written in pieces
        with self.workspace() as a:
            a.write("keep/me.txt", "kept\n")
            a.write("blob", b"\x00\x01\x02")
            a.write("big.bin", big)
            a.exec("export X=1")
            tar = a.persist()
            self.assertGreater(len(tar), 9 << 20)
            # The archive is gone from the sandbox once read, and no file method sees the state.
            out = a.exec("ls -a . .plimsoll-shell")
            self.assertNotIn("persist-", out.stdout_text)
        names = {m.name.lstrip("./") for m in tarfile.open(fileobj=io.BytesIO(tar)).getmembers()}
        self.assertIn("keep/me.txt", names)
        self.assertIn("blob", names)
        self.assertFalse(any(n.startswith(".plimsoll-shell") for n in names), names)
        with self.workspace() as b:
            b.hydrate(tar)
            self.assertEqual(b.read("keep/me.txt"), b"kept\n")
            self.assertEqual(b.read("blob"), b"\x00\x01\x02")
            self.assertEqual(b.read_whole("big.bin"), big)
            self.assertNotIn("hydrate-", b.exec("ls -a . .plimsoll-shell").stdout_text)
        with self.workspace() as c:
            c.write("small", "x")
            with self.assertRaises(WorkspaceTooLargeError):
                c.persist(limit=100)

    def test_persist_leaves_out_each_excluded_path_and_only_it(self) -> None:
        # The sandbox's own tar, with names that are tar patterns when
        # unescaped (st*r would also leave out stXr, a[1] would leave out a1).
        with self.workspace() as w:
            for name in ["keep.txt", "secret.env", "sub/secret.env", "cfg/mount.conf", "cfgx.txt", "st*r", "stXr", "a[1]/x", "a1"]:
                w.write(name, "x")
            tar = w.persist(exclude=["secret.env", "cfg", "st*r", "a[1]"])
        names = {m.name.lstrip("./") for m in tarfile.open(fileobj=io.BytesIO(tar)).getmembers()}
        for kept in ["keep.txt", "sub/secret.env", "cfgx.txt", "stXr", "a1"]:
            self.assertIn(kept, names)
        for gone in ["secret.env", "cfg", "cfg/mount.conf", "st*r", "a[1]", "a[1]/x"]:
            self.assertNotIn(gone, names)

    def test_a_persist_or_hydrate_cut_by_its_cancel_handle_leaves_no_archive(self) -> None:
        # release-128: the handle is cancelled once the first piece is answered, so the next
        # call is refused before it is sent and the session goes on; the archive must go.
        s = _CancelAfter(self.client.open_session(minimum_isolation="container"))
        with Workspace(s, timeout=60) as w:
            w.write("big.bin", os.urandom(9 << 20))  # past 8 MiB: the archive is read in two pieces
            for method, args, after in (
                (w.persist, (), fs.FilesRead),
                (w.hydrate, (b"x" * ((4 << 20) + 1),), fs.FilesWrite),  # two writes
            ):
                s.handle, s.after = CancelHandle(), after
                with self.assertRaises(RequestCanceledError):
                    method(*args, cancel=s.handle)
                s.after = None
                out = w.exec("ls -a . .plimsoll-shell")
                self.assertEqual(out.exit_code, 0, out.stderr_text)
                self.assertNotIn("persist-", out.stdout_text)
                self.assertNotIn("hydrate-", out.stdout_text)

    def test_a_persist_past_half_the_work_folder_is_a_size_error(self) -> None:
        # release-129, and the outside fact py-tar-no-space-words: tar in the image prints the
        # C library's "No space left on device" when /work (a 128 MiB tmpfs) cannot hold the
        # archive beside the tree.
        with self.workspace() as w:
            # 60 percent of /work, made by a command: a write of it would need its room twice
            # until its join is done (docs/session-files.md, "Joining pieces"), which /work has not.
            out = w.run(["sh", "-c", "head -c $((77 << 20)) /dev/urandom > big.bin"])
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            with self.assertRaises(OSError) as full:
                w.write("copy.bin", os.urandom(40 << 20))  # 40 MiB of pieces fit beside it; their join does not
            self.assertEqual(full.exception.errno, errno.ENOSPC)
            self.assertEqual(w.session.run_files(fs.FilesList(b".", match=b".plimsoll*")).answer.entries, ())
            with self.assertRaises(WorkspaceTooLargeError) as e:
                w.persist(limit=None)
            self.assertIn("work folder", str(e.exception))
            self.assertNotIn("persist-", w.exec("ls -a . .plimsoll-shell").stdout_text)

    def test_links_folders_pipes_and_odd_names_through_the_helper(self) -> None:
        with self.workspace() as w:
            w.write("a.txt", "A")
            out = w.exec("mkdir -p d && ln -s a.txt inside && ln -s ../a.txt d/up && ln -s /etc out && mkfifo pipe "
                         "&& printf x > \"$(printf 'caf\\351')\" && printf h > .env")
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            # A link that stays inside the work directory is followed; one that leaves is refused.
            self.assertEqual(w.read("inside"), b"A")
            self.assertEqual(w.read("d/up"), b"A")
            with self.assertRaises(WorkspacePathError):
                w.read("out/passwd")
            self.assertEqual(w.stat("inside").type, "link")
            kinds = {e.path: e.type for e in w.list()}
            self.assertEqual((kinds[b"inside"], kinds[b"out"], kinds[b"d"], kinds[b"a.txt"]), ("link", "link", "dir", "file"))
            self.assertEqual(kinds[b"pipe"], "other")
            self.assertNotIn(ws.STATE_DIR.encode(), kinds)
            # A FIFO is never opened: an answered error at once, not a hang until the deadline.
            with self.assertRaises(OSError) as caught:
                w.read("pipe")
            self.assertEqual(caught.exception.errno, errno.ENXIO)
            with self.assertRaises(IsADirectoryError):
                w.read_whole("d")
            # A name that is not UTF-8 is listed by its bytes and read back by them.
            self.assertIn(b"caf\xe9", kinds)
            self.assertEqual(w.read(b"caf\xe9"), b"x")
            # `*` matches dot files now (the helper's glob).
            self.assertIn(".env", w.glob("*"))
            self.assertIn("inside", w.glob("*"))
            # stat, rename, make_dir, remove.
            w.make_dir("n/m", parents=True)
            w.rename("a.txt", "n/m/a.txt")
            self.assertEqual(w.read("n/m/a.txt"), b"A")
            with self.assertRaises(FileNotFoundError):
                w.read("inside")  # a dangling link now
            w.remove("inside")
            with self.assertRaises(OSError) as caught:
                w.remove("n", dir=True)
            self.assertEqual(caught.exception.errno, errno.ENOTEMPTY)
            items = w.read_many(["n/m/a.txt", "nope", "d"])
            self.assertEqual([(i.error, i.content) for i in items], [("none", b"A"), ("not_found", b""), ("is_dir", b"")])

    def test_a_recursive_listing_names_a_folder_it_cannot_enter_and_goes_on(self) -> None:
        # As Workspace.list's docstring states (the pre-scan clients review, finding release-131):
        # an entry of type unreadable, no error; only the folder listed itself is PermissionError.
        with self.workspace() as w:
            out = w.exec("mkdir -p a/locked/deep b && touch a/locked/deep/x b/y && chmod 000 a/locked")
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            got = [(e.path, e.type) for e in w.list(recursive=True)]
            self.assertEqual(got, [(b"a", "dir"), (b"a/locked", "unreadable"), (b"b", "dir"), (b"b/y", "file")])
            with self.assertRaises(PermissionError):
                list(w.list("a/locked"))

    def test_a_page_ended_by_its_budget_a_listing_past_its_bounds_and_a_call_past_its_deadline(self) -> None:
        with self.workspace() as w:
            s = w.session
            out = w.exec("mkdir many && cd many && i=0; while [ $i -lt 600 ]; do : > \"a-name-of-forty-bytes-or-thereabouts-$i\"; i=$((i+1)); done")
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            # Paged by hand at the least budget: every page holds an entry and ends with more,
            # and the cursor picks up after the last entry, nothing missed or repeated.
            pages, paths, after = 0, [], b""
            while True:
                r = s.run_files(fs.FilesList(b"many", after=after, budget_bytes=8192))
                self.assertEqual((r.outcome, r.error, r.op), ("completed", "none", "list"))
                self.assertTrue(r.answer.entries)
                pages += 1
                paths += [e.path for e in r.answer.entries]
                if not r.answer.more:
                    break
                after = r.answer.entries[-1].path
            self.assertGreater(pages, 2)
            self.assertEqual(len(paths), 600)
            self.assertEqual(paths, sorted(set(paths)))
            self.assertEqual([e.path for e in w.list("many")], paths)
            # A tree deeper than a listing walks in one call: scan_limit, never a cut answer.
            w.run(["mkdir", "-p", "/".join(["deep"] + ["a"] * 520)])
            r = s.run_files(fs.FilesList(b"deep", recursive=True))
            self.assertEqual((r.outcome, r.error, r.answer), ("completed", "scan_limit", None))
            with self.assertRaises(WorkspaceTooLargeError):
                list(w.list("deep", recursive=True))
            # A call past its deadline is timed_out (an answer, in the chain); the session goes on.
            r = s.run_files(fs.FilesStat(b"."), timeout=0.001)
            self.assertEqual(r.outcome, "timed_out")
            self.assertIsNotNone(r.record)
            with self.assertRaises(TimeoutError):
                Workspace(s, timeout=0.001).stat(".")
            self.assertEqual(w.stat("many").type, "dir")

    def test_an_unconfined_workspace_names_paths_in_the_sandbox(self) -> None:
        session = self.client.open_session(minimum_isolation="container")
        with Workspace(session, timeout=60, confined=False) as w:
            w.write("/tmp/staged/x.txt", "outside")
            self.assertEqual(w.read("/tmp/staged/x.txt"), b"outside")
            w.write("inside.txt", "in")
            self.assertEqual(w.read(w.root + "/inside.txt"), b"in")
            self.assertEqual(w.exec("cat /tmp/staged/x.txt inside.txt").stdout_text, "outsidein")
            # A kernel file whose open states size 0 is read whole all the same: the helper's
            # own /proc/self/status, the guest's uid in it.
            status = w.read_whole("/proc/self/status")
            self.assertTrue(status.startswith(b"Name:\t"), status[:80])
            self.assertIn(b"\nUid:\t", status)

    def test_no_call_writes_through_a_state_folder_made_a_link(self) -> None:
        # Finding release-139: code in the sandbox can replace the state folder itself with a
        # link to a folder of its own. No call of plimsoll's then writes, truncates or removes
        # anything there: a command's files sit beside the state folder, never in it, and exec
        # removes the link (never its target) and makes a fresh folder, or saves nothing.
        names = ("cmd", "cwd", "env", "env.new", "in", "in.b64", "run")
        state = ws.STATE_DIR
        with self.workspace() as w:
            root = w.root
            self.assertEqual(w.exec("export KEPT=1").exit_code, 0)
            for n in names:
                w.write(f"mine/{n}", b"keep")

            def plant() -> None:
                out = w.run(["sh", "-c", f"rm -rf {state} && ln -s {root}/mine {state}"])
                self.assertEqual(out.exit_code, 0, out.stderr_text)

            def unchanged(what: str) -> None:
                got = {e.path_text: w.read(f"mine/{e.path_text}") for e in w.list("mine")}
                with self.subTest(what):
                    self.assertEqual(got, {n: b"keep" for n in names}, f"{what} changed the folder the state link points to")
                for name in set(got) - set(names):  # put it back, so each call is judged alone
                    w.remove(f"mine/{name}")
                for n in names:
                    w.write(f"mine/{n}", b"keep")

            def state_type() -> str:
                return w.session.run_files(fs.FilesStat(state.encode())).answer.type

            plant()
            out = w.run(["cat"], stdin=b"data")
            self.assertEqual((out.exit_code, out.stdout), (0, b"data"), out.stderr_text)
            unchanged("run")
            self.assertEqual(w.grep("keep", "mine/run"), "mine/run:1:keep")
            unchanged("grep")
            out = w.exec("echo hi")
            self.assertEqual((out.exit_code, out.stdout_text), (0, "hi\n"), out.stderr_text)
            unchanged("exec")
            self.assertEqual(state_type(), "dir")  # the link removed, a fresh folder made
            plant()
            tar = w.persist()
            unchanged("persist")
            members = {m.name.lstrip("./") for m in tarfile.open(fileobj=io.BytesIO(tar)).getmembers()}
            self.assertIn("mine/run", members)
            self.assertFalse(any(m.startswith(state) for m in members), members)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                info = tarfile.TarInfo("hydrated.txt")
                info.size = 1
                t.addfile(info, io.BytesIO(b"h"))
            w.hydrate(buf.getvalue())
            unchanged("hydrate")
            self.assertEqual(w.read("hydrated.txt"), b"h")
            self.assertEqual(state_type(), "link")  # nothing but exec touches it
            # A command that makes the folder a link itself: nothing is saved through it.
            out = w.exec("export LOST=1; cd mine; rm -rf ../.plimsoll-shell && ln -s ../mine ../.plimsoll-shell")
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            self.assertIn("not saved", out.stderr_text)
            unchanged("a command that made the state a link")
            out = w.exec("echo ${LOST:-unset}; pwd")
            self.assertEqual(out.stdout_text, f"unset\n{root}\n", out.stderr_text)
            unchanged("exec after it")
            # A file where the state folder belongs is the guest's: exec refuses, and leaves it.
            w.run(["sh", "-c", f"rm -rf {state} && printf mine > {state}"])
            out = w.exec("echo never")
            self.assertEqual(out.exit_code, 125)
            self.assertNotIn("never", out.stdout_text)
            self.assertIn("plimsoll", out.stderr_text)
            self.assertEqual(w.run(["cat", state]).stdout, b"mine")
            # And no call left a file of its own beside it.
            listed = w.session.run_files(fs.FilesList(b".", match=b".plimsoll-shell*")).answer.entries
            self.assertEqual([(e.path, e.type) for e in listed], [(state.encode(), "file")])

    def test_a_big_write_lands_nowhere_but_the_file_it_names(self) -> None:
        # Finding release-143: a write past 4 MiB is several file calls. A timer of the kept
        # interpreter waits for the file to reach its first piece, moves it aside and leaves a
        # link to victim.bin at its name (before the fix the later pieces were appended through
        # it). Then one that plants a link at the name of the write's second piece. No piece
        # may reach victim.bin either way.
        size = 9 << 20
        data = bytes(i % 251 for i in range(size))
        for mode in ("name", "piece"):
            with self.subTest(mode), self.workspace() as w:
                w.write("victim.bin", b"keep")
                cell = w.session.run_cell(_SWAPPER.replace("MODE", mode), "javascript")
                self.assertEqual(cell.exit_code, 0, cell.stderr)
                waiter = _WaitAfterFirstWrite(w.session)
                failed = None
                try:
                    Workspace(waiter, timeout=60).write("big.bin", data)
                except OSError as e:
                    failed = e
                self.assertEqual(w.read("victim.bin"), b"keep", "a piece of the write reached the file the link points to")
                if mode == "piece":
                    # The timer planted its link before the second piece: that piece is made
                    # where nothing is, so the write fails, and the file is never made.
                    self.assertTrue(waiter.swapped(timeout=0), "the timer never saw the first piece")
                    self.assertIsInstance(failed, FileExistsError)
                    with self.assertRaises(FileNotFoundError):
                        w.stat("big.bin")
                else:
                    # The name is touched once, by the join, after every piece was written:
                    # the timer (if it still runs then; a command call's sweep may end it) can
                    # only move the whole content aside.
                    self.assertIsNone(failed)
                    seen = "big.seen" if waiter.swapped(timeout=3) else "big.bin"
                    self.assertEqual(w.read_whole(seen), data)
                listed = w.session.run_files(fs.FilesList(b".", match=b".plimsoll-shell*")).answer.entries
                self.assertEqual([e.path for e in listed], [], "the write left a file of its own behind")

    def test_a_big_write_whose_join_runs_out_of_room_leaves_the_file_as_it_was(self) -> None:
        # The pieces fit and the join does not: the work folder is filled to 11 MiB free, a
        # 9 MiB write's pieces take 9, and the joined file finds 2. The helper answers it as
        # its own code for no space, and removes the file it was staging.
        with self.workspace() as w:
            w.write("kept.bin", b"old")
            out = w.run(["sh", "-c", "free=$(df -k . | awk 'NR==2 {print $4}'); head -c $(( (free - 11264) * 1024 )) /dev/zero > fill"])
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            with self.assertRaises(OSError) as caught:
                w.write("kept.bin", b"n" * (9 << 20))
            self.assertEqual(caught.exception.errno, errno.ENOSPC, caught.exception)
            self.assertEqual(w.read("kept.bin"), b"old")
            listed = w.session.run_files(fs.FilesList(b".", match=b".plimsoll*")).answer.entries
            self.assertEqual([e.path for e in listed], [], "the write left a file of its own behind")
            w.remove("fill")
            w.write("kept.bin", b"n" * (9 << 20))
            self.assertEqual(w.stat("kept.bin").size, 9 << 20)

    def test_a_big_write_keeps_what_a_replace_keeps_and_refuses_what_it_refuses(self) -> None:
        big = b"k" * (5 << 20)
        with self.workspace() as w:
            w.write("tool.sh", b"#!/bin/sh\n")
            w.write("ro.bin", b"old")
            out = w.run(["sh", "-c", "chmod 755 tool.sh && chmod 444 ro.bin && mkfifo pipe"])
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            w.write("tool.sh", big)
            self.assertEqual((w.stat("tool.sh").mode, w.stat("tool.sh").size), (0o755, len(big)))
            with self.assertRaises(PermissionError):
                w.write("ro.bin", big)
            self.assertEqual(w.read("ro.bin"), b"old")
            with self.assertRaises(OSError) as caught:
                w.write("pipe", big)
            self.assertEqual(caught.exception.errno, errno.ENXIO)
            self.assertEqual(w.stat("pipe").type, "other")
            listed = w.session.run_files(fs.FilesList(b".", match=b".plimsoll-shell*")).answer.entries
            self.assertEqual([e.path for e in listed], [])

    def test_a_big_write_refuses_pieces_changed_before_the_join(self) -> None:
        # Code in the sandbox can find a piece by its name and, before the join reads it,
        # replace it with a link or write other bytes into it in place (the same file, so
        # nothing about its name or kind changes): the join refuses either, and the file is
        # not changed.
        for how in ("link", "rewrite"):
            with self.subTest(how), self.workspace() as w:
                w.write("victim.txt", b"the guest's words")
                w.write("kept.bin", b"old")
                changer = _ChangePieceBeforeJoin(w.session, how)
                with self.assertRaises(WorkspaceChangedError) as caught:
                    Workspace(changer, timeout=60).write("kept.bin", b"p" * (5 << 20))
                self.assertTrue(changer.changed)
                self.assertEqual(caught.exception.errno, errno.EIO)
                self.assertEqual(w.read("kept.bin"), b"old")
                self.assertEqual(w.read("victim.txt"), b"the guest's words")
                listed = w.session.run_files(fs.FilesList(b".", match=b".plimsoll*")).answer.entries
                self.assertEqual([e.path for e in listed], [])

    def _race_a_big_write(self, mode: str):
        """Writes 21 MiB (six pieces) over big.bin (mode 0755, holding b"old") while a timer of
        the kept interpreter races the join (_RACER); victim.bin is mode 0600 and holds
        b"keep". Returns the workspace's own view after it: the write's error or None, the
        data, whether the timer made its move, victim.bin's content and mode, and big.bin's
        type, mode and content. A write whose join gave no answer (the helper found another
        file at the name it published, so what the name holds is not known) is an error too."""
        data = bytes(i % 239 for i in range(21 << 20))
        with self.workspace() as w:
            w.write("victim.bin", b"keep")
            w.write("big.bin", b"old")
            out = w.run(["sh", "-c", "chmod 600 victim.bin && chmod 755 big.bin"])
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            cell = w.session.run_cell(_RACER.replace("MODE", mode), "javascript")
            self.assertEqual(cell.exit_code, 0, cell.stderr)
            failed = None
            try:
                w.write("big.bin", data)
            except (OSError, WorkspaceCallError) as e:
                failed = e
            raced = w.session.run_files(fs.FilesStat(b"raced")).error == "none"
            victim = (w.read("victim.bin"), w.stat("victim.bin").mode)
            at = w.stat("big.bin")
            content = w.read_whole("big.bin") if at.type in ("file", "link") else None
            print(f"race {mode}: raced={raced} write error={failed!r} big.bin type={at.type} mode={at.mode:o} "
                  f"holds the data={content == data} victim={victim[0]!r} mode={victim[1]:o}")
            return failed, data, raced, victim, at, content

    def test_a_piece_swapped_after_the_join_looked_at_it_is_never_copied_from(self) -> None:
        # A join that checks each piece by name and reads it by name later copies a link's
        # target into the file when a piece is replaced by a link in between, and the write
        # answers done (measured on a join done by a shell script, a process racing inside its
        # call: the file held the first five pieces and victim.bin's four bytes). The helper
        # copies through the descriptors it checked: a write that answers done holds the
        # caller's bytes, and one that fails leaves the file as it was.
        failed, data, _, victim, at, content = self._race_a_big_write("late-piece")
        self.assertEqual(victim, (b"keep", 0o600))
        if failed is None:
            self.assertEqual((at.type, at.mode), ("file", 0o755))
            self.assertTrue(content == data, "the write answered done and the file does not hold its content")
        else:
            self.assertEqual(content, b"old", failed)

    def test_the_joined_file_swapped_for_a_link_changes_no_other_files_bits(self) -> None:
        # A join that sets the permission bits by the joined file's name and publishes by that
        # name changes the bits of a link's target when a link is left there, and publishes the
        # link as the file (measured on a join done by a shell script: victim.bin went from
        # 0600 to 0755 and the file became a link to it, the write answering done). The helper
        # sets the bits on the descriptor, so no other file's bits change, and a publish that
        # moved another file than the one it wrote is never answered as done.
        failed, data, _, victim, at, content = self._race_a_big_write("output")
        self.assertEqual(victim, (b"keep", 0o600), "the write changed the file a link pointed to")
        if failed is None:
            self.assertEqual((at.type, at.mode), ("file", 0o755))
            self.assertTrue(content == data, "the write answered done and the file does not hold its content")

    def test_a_name_planted_where_a_join_could_stage_its_file_does_not_stop_the_write(self) -> None:
        # A join that stages its file under a name code in the sandbox can know beforehand
        # fails whenever a link is kept there (measured on a join done by a shell script: every
        # write past 4 MiB failed). The helper stages under no such name (an unnamed file, or a
        # random name made where nothing is).
        failed, data, raced, victim, at, content = self._race_a_big_write("planted")
        self.assertTrue(raced, "the timer never planted its link")
        self.assertIsNone(failed)
        self.assertEqual(victim, (b"keep", 0o600))
        self.assertEqual((at.type, at.mode), ("file", 0o755))
        self.assertTrue(content == data)

    def test_nothing_left_before_a_call_keeps_or_stops_what_the_call_sends(self) -> None:
        # A command's own files had one name each, the same in every call. A link left there
        # failed every later command (finding release-144); a second name (a hard link) kept
        # what the next run wrote there, its environment and stdin, since the runner writes a
        # file that is there in place. Each name now ends in digits: the same for the same
        # command, and a call's own when it has an environment or a stdin.
        with self.workspace() as w:
            w.write("victim.txt", b"keep")
            fixed = ("cmd", "run", "in", "in.b64")
            out = w.exec(" && ".join(f": > .plimsoll-shell.{n} && ln .plimsoll-shell.{n} kept.{n}" for n in fixed))
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            out = w.run(["sh", "-c", 'cat; echo "$TOKEN"'], env={"TOKEN": "s3cret"}, stdin="data ")
            self.assertEqual((out.exit_code, out.stdout_text), (0, "data s3cret\n"), out.stderr_text)
            out = w.exec("cat kept.*; ls -A")
            self.assertEqual(out.stdout_text.split(), sorted([".plimsoll-shell", "kept.cmd", "kept.in", "kept.in.b64", "kept.run", "victim.txt",
                                                              *(f".plimsoll-shell.{n}" for n in fixed)]), out.stderr_text)
            out = w.exec(" && ".join(f"ln -sf victim.txt .plimsoll-shell.{n}" for n in fixed))
            self.assertEqual(out.exit_code, 0, out.stderr_text)
            self.assertEqual(w.exec("echo hi").stdout_text, "hi\n")
            self.assertEqual(w.run(["cat"], stdin=b"data").stdout, b"data")
            self.assertEqual(w.read("victim.txt"), b"keep")

    def test_the_session_says_that_a_command_repeats(self) -> None:
        # Finding hunt-quality-740: the digits are the same for the same command.
        with Workspace(self.client.open_session(repeat_hint=True), timeout=60) as w:
            for call in (lambda: w.exec("echo same"), lambda: w.run(["echo", "same"])):
                counts = []
                for _ in range(3):
                    self.assertEqual(call().stdout_text, "same\n")
                    counts.append(w.session.last_repeat_hint and w.session.last_repeat_hint.count)
                self.assertEqual(counts, [None, None, 3])

    def test_what_a_command_leaves_at_its_own_name_stops_its_next_call_at_most(self) -> None:
        # A command can read its digits, and its next call has the same: a link or a folder it
        # leaves there fails that call before its step, and the workspace then uses others.
        name = ws._CMD + "$__plimsoll_t"
        with self.workspace() as w:
            w.write("victim.txt", b"keep")
            for plant, stops in ((f"ln -s victim.txt {name}", True), (f"ln -s nowhere {name}", True), (f"mkdir -p {name}/deep", True),
                                 (f"mkfifo {name}", True), (f": > {name} && ln -f {name} second", False),
                                 (f"ln {ws.STATE_DIR}/cmd {name}", False)):
                with self.subTest(plant):
                    command = f"{plant}; echo ran"
                    self.assertEqual(w.exec(command).stdout_text, "ran\n")
                    if stops:
                        with self.assertRaisesRegex(WorkspaceCallError, "did not run"):
                            w.exec(command)
                    out = w.exec(command)
                    self.assertEqual((out.stdout_text, out.stderr_text), ("ran\n", ""))
                    self.assertEqual(w.read("victim.txt"), b"keep")
            # The guest's own folders and pipes stay; no file of plimsoll's and no link does.
            out = w.exec(f"ls -A | grep -v '^{ws.STATE_DIR}[.]'; ls -ld {ws.STATE_DIR}.* | cut -c1")
            self.assertEqual((set(out.stdout_text.split()), out.stderr_text), ({ws.STATE_DIR, "second", "victim.txt", "d", "p"}, ""))

    def test_on_a_full_disk_a_command_cannot_start_and_remove_frees_room(self) -> None:
        with self.workspace() as w:
            w.run(["sh", "-c", "head -c 1000000000 /dev/zero > fill 2>/dev/null"])
            with self.assertRaisesRegex(WorkspaceCallError, "did not run"):
                w.run(["rm", "fill"])
            w.remove("fill")
            self.assertEqual(w.exec("echo hi").stdout_text, "hi\n")

    def test_an_export_of_many_lines_is_kept_whole(self) -> None:
        with self.workspace() as w:
            value = "note\nexport PWD\nend"
            w.write("title", value.encode())
            w.exec('export A="$(cat title)"; export B="; echo pwned > pwned; #"')
            out = w.exec('printf "%s|" "$A" "$B"; ls pwned')
            self.assertEqual(out.stdout_text, value + "|; echo pwned > pwned; #|", out.stderr_text)

    def test_a_background_process_does_not_survive_the_call(self) -> None:
        with self.workspace() as w:
            out = w.exec("(sleep 2; echo late > marker.txt) >/dev/null 2>&1 & echo started")
            self.assertEqual(out.stdout_text.strip(), "started")
            out = w.exec("sleep 3; ls marker.txt 2>&1 || echo absent")
            self.assertEqual(out.stdout_text.strip().split("\n")[-1], "absent")


if __name__ == "__main__":
    unittest.main()
