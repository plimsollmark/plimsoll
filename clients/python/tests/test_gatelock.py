"""gatelock.py: what the gate's lock pins, when the advisory check fails, and when the
weekly run says a newer release is out. No package index is asked here: the answers are
written in the form the index gave on 2026-12-02 for h11 0.16.0 and 0.14.0."""

from __future__ import annotations

import contextlib
import io
import unittest
from typing import Any, Dict, List, Tuple
from unittest import mock

import gatelock

# https://pypi.org/pypi/h11/0.14.0/json on 2026-12-02, less the fields the check does not read.
VULNERABLE: Dict[str, Any] = {
    "info": {"name": "h11", "version": "0.14.0"},
    "urls": [],
    "vulnerabilities": [
        {
            "id": "GHSA-vqfr-h8mv-ghfj",
            "aliases": ["CVE-2025-43859", "PYSEC-2026-348"],
            "fixed_in": ["0.16.0"],
            "link": "https://osv.dev/vulnerability/GHSA-vqfr-h8mv-ghfj",
            "withdrawn": None,
        },
        {
            "id": "PYSEC-2026-348",
            "aliases": ["CVE-2025-43859", "GHSA-vqfr-h8mv-ghfj"],
            "fixed_in": ["0.16.0"],
            "link": "https://osv.dev/vulnerability/PYSEC-2026-348",
            "withdrawn": None,
        },
    ],
}
CLEAN: Dict[str, Any] = {"info": {"name": "h11", "version": "0.16.0"}, "urls": [], "vulnerabilities": []}
HASH = "--hash=sha256:" + "ab" * 32


def run(command: Any, locked: List[Tuple[str, str]]) -> Tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = command(locked)
    return code, out.getvalue()


class Pins(unittest.TestCase):
    def test_the_gates_own_lock(self) -> None:
        locked = gatelock.pins(gatelock.LOCK.read_text(encoding="utf-8"))
        self.assertEqual([name for name, _ in locked], ["h11"])
        self.assertRegex(locked[0][1], r"^[0-9]+(\.[0-9]+)+$")

    def test_each_line_is_a_hashed_pin(self) -> None:
        self.assertEqual(gatelock.pins(f"# why\nH11==0.16.0 {HASH} {HASH}\n\nother-one==2.0 \\\n    {HASH}\n"), [("h11", "0.16.0"), ("other-one", "2.0")])
        for bad in ("h11==0.16.0\n", "h11>=0.16.0 " + HASH, "h11 " + HASH, "h11==0.16.0 --hash=sha256:abc", "# nothing pinned\n", "", f"h11==0.16.0 {HASH}\nh11==0.15.0 {HASH}\n", f"h11==0.16.0 {HASH} --no-binary"):
            with self.subTest(lock=bad), self.assertRaises(SystemExit):
                gatelock.pins(bad)


class Advisories(unittest.TestCase):
    def check(self, answers: Dict[Tuple[str, str], Any], locked: List[Tuple[str, str]]) -> Tuple[int, str]:
        with mock.patch.object(gatelock, "release", side_effect=lambda name, version: answers[(name, version)]):
            return run(gatelock.check_advisories, locked)

    def test_a_pinned_release_with_none_passes(self) -> None:
        code, said = self.check({("h11", "0.14.0"): VULNERABLE, ("h11", "0.16.0"): CLEAN}, [("h11", "0.16.0")])
        self.assertEqual(code, 0, said)
        self.assertIn("h11 0.16.0: the index lists no advisory", said)

    def test_a_pinned_release_with_one_fails_and_names_it(self) -> None:
        code, said = self.check({("h11", "0.14.0"): VULNERABLE}, [("h11", "0.14.0")])
        self.assertEqual(code, 1)
        self.assertIn("h11 0.14.0: GHSA-vqfr-h8mv-ghfj, CVE-2025-43859, PYSEC-2026-348 (fixed in 0.16.0): https://osv.dev/vulnerability/GHSA-vqfr-h8mv-ghfj", said)

    def test_an_index_that_no_longer_lists_the_known_advisory_fails(self) -> None:
        quiet = dict(VULNERABLE, vulnerabilities=[])
        code, said = self.check({("h11", "0.14.0"): quiet, ("h11", "0.16.0"): CLEAN}, [("h11", "0.16.0")])
        self.assertEqual(code, 1)
        self.assertIn("does not list GHSA-vqfr-h8mv-ghfj for h11 0.14.0", said)
        # Known by an alias only is still known.
        renamed = dict(VULNERABLE, vulnerabilities=[dict(VULNERABLE["vulnerabilities"][1])])
        self.assertEqual(self.check({("h11", "0.14.0"): renamed, ("h11", "0.16.0"): CLEAN}, [("h11", "0.16.0")])[0], 0)

    def test_an_answer_without_the_list_is_refused(self) -> None:
        for answer in ({"info": {}}, {"vulnerabilities": None}, {"vulnerabilities": {}}, [], None, {"vulnerabilities": ["GHSA-x"]}, {"vulnerabilities": [{"aliases": []}]}):
            with self.subTest(answer=answer), self.assertRaises(SystemExit):
                gatelock.advisories(answer)
        with self.assertRaises(SystemExit):
            self.check({("h11", "0.14.0"): VULNERABLE, ("h11", "0.16.0"): {"info": {}}}, [("h11", "0.16.0")])

    def test_a_withdrawn_advisory_is_not_one(self) -> None:
        withdrawn = {"vulnerabilities": [dict(VULNERABLE["vulnerabilities"][0], withdrawn="2026-01-01T00:00:00Z")]}
        self.assertEqual(gatelock.advisories(withdrawn), [])
        self.assertEqual(len(gatelock.advisories(VULNERABLE)), 2)


class Newest(unittest.TestCase):
    def test_a_newer_release_fails_and_the_pinned_one_passes(self) -> None:
        with mock.patch.object(gatelock, "newest_of", return_value="0.16.0"):
            code, said = run(gatelock.newest_is_locked, [("h11", "0.16.0")])
        self.assertEqual(code, 0, said)
        with mock.patch.object(gatelock, "newest_of", return_value="0.17.0"):
            code, said = run(gatelock.newest_is_locked, [("h11", "0.16.0")])
        self.assertEqual(code, 1)
        self.assertIn("h11 0.17.0 is out and the gate pins 0.16.0", said)

    def test_the_command_line(self) -> None:
        for argv in ([], ["advisories", "more"], ["install"]):
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                self.assertEqual(gatelock.main(argv), 2)
            self.assertIn("usage:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
