"""The stand-in daemon of tests/_standin.py, held to the Go-computed vectors and to its own refusals.

The client's checks pass against the stand-in only if the stand-in's digests are the daemon's, so
its three digest functions reproduce the project vectors of record/testdata/golden.json, which the
Go record package computed; and what it does not implement is refused with a 501 that names it.
"""

import json
import pathlib
import unittest

from plimsoll_client import Client
from plimsoll_client.errors import PlimsollError

from . import _standin

GOLDEN = json.loads((pathlib.Path(__file__).resolve().parents[3] / "record" / "testdata" / "golden.json").read_text())


def vector(group: str, name: str) -> dict:
    return next(v for v in GOLDEN[group] if v["name"] == name)


class DigestsAreTheDaemonsTests(unittest.TestCase):
    def test_a_project_request_digests_as_go_digests_it(self):
        v = vector("requests", "project request")
        self.assertEqual(_standin.request_digest(v["request"]), v["sha256"])

    def test_a_project_result_digests_as_go_digests_it(self):
        v = vector("results", "project result, version 6")
        self.assertEqual(_standin.result_digest(v["response"]), v["sha256"])

    def test_a_record_digests_as_go_digests_it(self):
        v = vector("records", "record")
        r = {"version": 6, **{_snake(k): x for k, x in v["record"].items()}}
        self.assertEqual(_standin.record_digest(r), v["sha256"])


def _snake(name: str) -> str:
    return "".join("_" + c.lower() if c.isupper() else c for c in name)


class RefusesWhatItDoesNotImplementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.daemon = _standin.Daemon("tool-echo")
        cls.client = Client(cls.daemon.url)

    @classmethod
    def tearDownClass(cls):
        cls.daemon.stop()

    def test_a_snippet_is_not_implemented(self):
        with self.assertRaises(PlimsollError) as caught:
            self.client.run_javascript("1")
        self.assertEqual(caught.exception.http_status, 501)
        self.assertIn("stand-in daemon", str(caught.exception))
        self.assertIsNone(caught.exception.not_dispatched)  # it says nothing about whether anything ran

    def test_a_marker_in_the_code_is_not_implemented(self):
        with self.assertRaises(PlimsollError) as caught:
            self.client.run_project({"a.py": "ECHO:EXIT"}, ["python a.py"])
        self.assertEqual(caught.exception.http_status, 501)
        self.assertIn("stand-in daemon", str(caught.exception))

    def test_another_procedure_is_not_implemented(self):
        with self.assertRaises(PlimsollError) as caught:
            self.client.open_session()
        self.assertEqual(caught.exception.http_status, 501)
        self.assertIn("stand-in daemon", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
