"""The shared cases of finding hunt-quality-96 (the decision of 2026-12-03), where the
three clients disagreed and now read alike, judged with every other shared case
(internal/clientcases): answers to Describe whose HTTP status or content type is not a
success's (internal/clientsuite/testdata/status-answers.json, from the cut daemon), base
URLs, loopback ports where nothing listens and lengths of time
(internal/clientcases/testdata/inputs.json), and a session refused at its open whose close
the liar daemon never answers. A case this client answers otherwise by design is stated in
internal/clientcases/testdata/differences.json and held here to what that list says."""

from __future__ import annotations

import json
import time
import unittest
from typing import Any, Dict
from unittest import mock

from plimsoll_client import Client, PlimsollError
from plimsoll_client import _validate as v
from plimsoll_client import client as client_module

from ._cases import ROOT, verdict
from ._env import setting

STATUS = json.loads((ROOT / "internal" / "clientsuite" / "testdata" / "status-answers.json").read_text())["answers"]
INPUTS = json.loads((ROOT / "internal" / "clientcases" / "testdata" / "inputs.json").read_text())
STATED: Dict[str, Any] = {
    case: d["says"]
    for d in json.loads((ROOT / "internal" / "clientcases" / "testdata" / "differences.json").read_text())["differences"]
    if d["client"] == "python"
    for case in d["cases"]
}


def outcome(e: BaseException) -> str:
    if isinstance(e, PlimsollError) and e.not_dispatched:
        return "not_dispatched:" + e.not_dispatched
    return "may_have_run"


class Agreement(unittest.TestCase):
    def test_every_status_answer_reads_as_the_file_says(self) -> None:
        url = setting("PLIMSOLL_CUT_URL")
        self.assertGreaterEqual(len(STATUS), 8)
        for a in STATUS:
            case = "status-answers/" + a["name"]
            with self.subTest(a["name"]):
                got: Any = "accepted"
                try:
                    Client(f"{url}/{a['path']}", request_timeout=20).describe()
                except PlimsollError as e:
                    got = {"code": e.code, "notDispatched": e.not_dispatched or ""}
                verdict(case, "answer-status", got)
                self.assertEqual(got, STATED.get(case, a["expect"]))

    def test_every_base_url_is_taken_or_refused_as_the_file_says(self) -> None:
        for u in INPUTS["baseUrls"]:
            with self.subTest(u["name"]):
                got = "accepted"
                try:
                    Client(u["url"], insecure_http=u.get("insecure", False))
                except PlimsollError:
                    got = "refused"
                verdict("base-urls/" + u["name"], "base-url", got)
                self.assertEqual(got, u["expect"])

    def test_a_port_where_nothing_listens_ran_nothing(self) -> None:
        for u in INPUTS["unreachable"]:
            with self.subTest(u["name"]):
                got = "accepted"
                try:
                    Client(u["url"], request_timeout=20).describe()
                except PlimsollError as e:
                    got = outcome(e)
                verdict("unreachable/" + u["name"], "unreachable", got)
                self.assertEqual(got, u["expect"])

    def test_every_length_of_time_is_sent_as_the_file_says(self) -> None:
        for d in INPUTS["durations"]:
            with self.subTest(d["name"]):
                seconds = d["ms"] / 1000
                got = {"session-duration": v.duration_ms(seconds, "lifetime"), "run-timeout": v.timeout_ms(seconds)}
                for path, ms in got.items():
                    verdict("durations/" + d["name"], path, ms)
                self.assertEqual(got, d["expect"])

    def test_a_rejected_opens_close_waits_its_budget_not_the_request_timeout(self) -> None:
        url = setting("PLIMSOLL_LIAR_URL")
        request_timeout = 20.0
        with mock.patch.object(client_module, "_REJECTED_CLOSE_BUDGET", 0.3):
            start = time.monotonic()
            with self.assertRaises(PlimsollError) as cm:
                Client(url, request_timeout=request_timeout).open_session(trace_id="bad-fingerprint-stalled-close")
            took = time.monotonic() - start
        got = {"code": cm.exception.code, "waited": "budget" if took < request_timeout / 2 else "request-timeout"}
        verdict("session/rejected-open-stalled-close", "rejected-close", got)
        self.assertEqual(got, {"code": "data_loss", "waited": "budget"})


if __name__ == "__main__":
    unittest.main()
