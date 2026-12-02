"""frameworks/newest.py: which release the weekly run installs, and when it fails."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, List
from unittest import mock

from frameworks import newest

PYPROJECT = """[project]
name = "crewai-plimsoll"
dependencies = [
    "crewai>=1.15.47,<1.16",
    "plimsoll-client==0.30.0",
]
keywords = ["other>=1,<2"]

[project.optional-dependencies]
extra = ["extra>=3,<4"]
"""


def wheel(version: str, yanked: Any = False) -> dict:
    return {"filename": f"crewai-{version}-py3-none-any.whl", "yanked": yanked}


def answer(*files: dict) -> dict:
    return {"files": list(files)}


class RangeTests(unittest.TestCase):
    def test_the_packages_own_range_is_read(self) -> None:
        got = newest.declared(PYPROJECT)
        self.assertEqual(got, newest.Range("crewai", (1, 15, 47), (1, 16), "crewai>=1.15.47,<1.16"))
        for name in ("crewai", "langchain"):
            path = newest.CLIENT / f"{name}-plimsoll" / "pyproject.toml"
            newest.declared(path.read_text())  # what the weekly run reads

    def test_an_exact_pin_an_open_range_and_two_ranges_are_refused(self) -> None:
        for line in ("crewai==1.15.47", "crewai>=1.15.47", "crewai>=1.16,<1.16", "crewai>=1.15.47,<1.16,!=1.15.48"):
            with self.subTest(line), self.assertRaises(SystemExit):
                newest.declared(PYPROJECT.replace("crewai>=1.15.47,<1.16", line))
        with self.assertRaises(SystemExit):
            newest.declared(PYPROJECT.replace("plimsoll-client==0.30.0", "b>=1,<2"))
        with self.assertRaises(SystemExit):
            newest.declared("[project]\nname = 'x'\n")

    def test_the_range_holds_its_floor_and_not_its_ceiling(self) -> None:
        r = newest.declared(PYPROJECT)
        for text, want in (("1.15.46", False), ("1.15.47", True), ("1.15.100", True), ("1.16", False), ("1.16.0", False), ("1.16.1", False), ("2.0.0", False)):
            version = newest.final(text)
            assert version is not None
            self.assertEqual(r.holds(version), want, text)

    def test_a_version_with_trailing_zeros_is_the_same_version(self) -> None:
        # The index may list "1.16" and pip report "1.16.0" (or a floor say 1.16.0 of a release
        # listed as 1.16): one version either way, inside the range and as installed.
        self.assertEqual(newest.final("1.16.0"), newest.final("1.16"))
        self.assertEqual(newest.final("2.0.0"), (2,))
        self.assertNotEqual(newest.final("1.16.1"), newest.final("1.16"))
        r = newest.declared(PYPROJECT.replace("crewai>=1.15.47,<1.16", "crewai>=1.16.0,<1.17"))
        version = newest.final("1.16")
        assert version is not None
        self.assertTrue(r.holds(version), "1.16 is the floor 1.16.0")


class ReleaseTests(unittest.TestCase):
    def test_final_releases_with_a_file_in_order_of_number(self) -> None:
        got = newest.released(
            answer(wheel("1.15.9"), wheel("1.15.10"), wheel("1.16.0.dev20261201"), wheel("1.16.0rc1"), wheel("1.15.11", yanked=True),
                   wheel("1.15.12", yanked="a reason"), {"filename": "crewai-1.15.8.tar.gz", "yanked": False}),
            "crewai",
        )
        self.assertEqual([text for _, text in got], ["1.15.8", "1.15.9", "1.15.10"])

    def test_a_release_with_one_file_left_counts(self) -> None:
        got = newest.released(answer(wheel("1.15.9", yanked=True), {"filename": "crewai-1.15.9.tar.gz", "yanked": False}), "crewai")
        self.assertEqual([text for _, text in got], ["1.15.9"])

    def test_no_final_release_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            newest.released(answer(wheel("1.16.0.dev1")), "crewai")

    def test_the_suites_test_tools_are_its_other_lines(self) -> None:
        text = "# a comment\nlangchain-core==1.8.5\nlangchain-tests==1.2.0  # tests\n\nlangchain-core-extra==1\n"
        self.assertEqual(newest.test_tools(text, "langchain-core"), ["langchain-tests==1.2.0", "langchain-core-extra==1"])


class RunTests(unittest.TestCase):
    """install and range as the weekly run calls them, with the index and pip stood in for."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        client = self.root / "clients" / "python"
        (client / "crewai-plimsoll").mkdir(parents=True)
        (client / "frameworks" / "crewai").mkdir(parents=True)
        (client / "crewai-plimsoll" / "pyproject.toml").write_text(PYPROJECT)
        (client / "frameworks" / "crewai" / "requirements.in").write_text("crewai==1.15.47\nplug-tests==1\n")
        self.files = [wheel("1.15.47")]
        self.installed = "1.15.47"
        self.pip_exit = 0
        self.ran: List[List[str]] = []
        for target, value in (
            ("CLIENT", client), ("ENVIRONMENTS", self.root / "tmp"), ("index", lambda _: answer(*self.files)),
        ):
            patch = mock.patch.object(newest, target, value)
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, *argv: str) -> tuple:
        def run(args: List[str], **_: Any) -> Any:
            self.ran.append(args)
            out = json.dumps([{"name": "CrewAI", "version": self.installed}]).encode() if "list" in args else b""
            return subprocess.CompletedProcess(args, self.pip_exit if "install" in args else 0, out)

        said = io.StringIO()
        with mock.patch.object(subprocess, "run", run), contextlib.redirect_stderr(said), contextlib.redirect_stdout(io.StringIO()):
            code = newest.main(argv)
        return code, said.getvalue()

    def test_the_newest_inside_the_range_is_installed_fresh_from_the_index_and_cached_nowhere(self) -> None:
        self.files = [wheel("1.15.47"), wheel("1.15.48"), wheel("1.16.0")]
        self.installed = "1.15.48"
        stale = self.root / "tmp" / "crewai" / "stale"
        stale.mkdir(parents=True)
        self.assertEqual(self.call("install", "crewai"), (0, ""))
        self.assertFalse(stale.exists())
        (pip,) = [args for args in self.ran if "install" in args]
        self.assertEqual(pip[-2:], ["crewai>=1.15.47,<1.16", "plug-tests==1"])
        self.assertIn("--no-cache-dir", pip)
        self.assertEqual(pip[pip.index("--index-url") + 1], "https://pypi.org/simple/")

    def test_another_version_installed_fails(self) -> None:
        # pip settles on an older release when a dependency or the Python rules the newest out.
        self.files = [wheel("1.15.47"), wheel("1.15.48")]
        code, said = self.call("install", "crewai")
        self.assertEqual(code, 1)
        self.assertIn("pip installed crewai 1.15.47, and the newest release inside the range is 1.15.48", said)

    def test_a_failed_install_fails(self) -> None:
        self.pip_exit = 1
        code, said = self.call("install", "crewai")
        self.assertEqual(code, 1)
        self.assertIn("pip could not install", said)

    def test_no_release_inside_the_range_fails(self) -> None:
        self.files = [wheel("1.16.0")]
        code, said = self.call("install", "crewai")
        self.assertEqual(code, 1)
        self.assertIn("no release inside", said)

    def test_a_newest_release_outside_the_range_fails_range_and_not_install(self) -> None:
        self.files = [wheel("1.15.47"), wheel("1.16.0")]
        code, said = self.call("range", "crewai")
        self.assertEqual(code, 1)
        self.assertIn("the newest release is crewai 1.16.0, outside the accepted range", said)
        self.assertEqual(self.call("install", "crewai"), (0, ""))

    def test_a_newest_release_inside_the_range_passes(self) -> None:
        self.assertEqual(self.call("range", "crewai"), (0, ""))

    def test_no_framework_named_is_not_a_pass(self) -> None:
        for argv in ((), ("install",), ("range",), ("nonsense", "crewai")):
            with self.subTest(argv):
                self.assertEqual(self.call(*argv)[0], 2)

    def test_a_name_that_is_not_a_directorys_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            self.call("install", "../crewai")


if __name__ == "__main__":
    unittest.main()
