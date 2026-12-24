"""A refusal marked not dispatched, reason capacity, that states a wait (a daemon's rate
states the time until the caller's next token, as a google.rpc.RetryInfo detail) is
waited out and sent again; nothing else is (queue item 26: both stopped runs of the D1
review died on such a refusal). The real daemon is client_test.go's rate daemon
(PLIMSOLL_RATE_URL: 60 runs a minute, burst 1); the loop's rules run against the shared
answers (protocol/testdata/answers.json) with the transport's send replaced."""

from __future__ import annotations

import json
import pathlib
import time
import unittest
from typing import Any, List, Optional

from plimsoll_client import AtCapacityError, CancelHandle, Client, InvalidOptionError, PlimsollError, RequestCanceledError
from plimsoll_client._transport import Transport
from plimsoll_client._wire import error_from_wire

from ._env import setting

ANSWERS = {a["name"]: a for a in json.loads((pathlib.Path(__file__).resolve().parents[3] / "protocol" / "testdata" / "answers.json").read_text())["answers"]}


def refusal(name: str, bound: bool = True) -> PlimsollError:
    a = ANSWERS[name]
    return error_from_wire(a["status"], a["body"].encode(), bound=bound, mark=a.get("mark") or None)


class TheRateDaemon(unittest.TestCase):
    def setUp(self) -> None:
        # The daemon refills its one token every second; this waits for it so each test's
        # first run is admitted whatever ran before it.
        time.sleep(1.01)

    def test_a_rate_refusal_is_waited_out_and_sent_again(self) -> None:
        c = Client(setting("PLIMSOLL_RATE_URL"))
        c.run_javascript("1")
        start = time.monotonic()
        self.assertEqual(c.run_javascript("console.log(2)").stdout, b"2\n")
        self.assertGreaterEqual(time.monotonic() - start, 0.9, "sent again before the stated wait")

    def test_with_retries_off_the_refusal_states_its_wait(self) -> None:
        c = Client(setting("PLIMSOLL_RATE_URL"), rate_limit_retries=0)
        c.run_javascript("1")
        with self.assertRaises(AtCapacityError) as cm:
            c.run_javascript("1")
        e = cm.exception
        self.assertEqual((e.not_dispatched, e.limit), ("capacity", "rate"))
        self.assertIsNotNone(e.retry_after)
        assert e.retry_after is not None
        self.assertGreater(e.retry_after, 0)
        self.assertLessEqual(e.retry_after, 1.0)


class Scripted(Transport):
    """A transport whose every send raises the error given, counting the sends."""

    def __init__(self, error: PlimsollError, **kwargs: Any) -> None:
        super().__init__("http://127.0.0.1:1", None, 5.0, None, **kwargs)
        self.error = error
        self.sent = 0
        self.waits: List[float] = []
        self._wait = self._record

    def _record(self, seconds: float, cancel: Optional[CancelHandle]) -> bool:
        self.waits.append(seconds)
        return True

    def _send(self, *args: Any, **kwargs: Any) -> Any:
        self.sent += 1
        raise self.error


class TheLoop(unittest.TestCase):
    def test_only_a_bound_marked_capacity_refusal_with_a_wait_is_sent_again(self) -> None:
        for name, bound, sent in [
            ("a rate refusal whose wait has a field a newer daemon added", True, 3),
            ("a rate refusal whose wait has a field a newer daemon added", False, 1),
            ("a wait with no mark, which may have run", True, 1),
            ("a wait beside a mark for the request", True, 1),
            ("a rate refusal whose wait does not decode", True, 1),
            ("a rate refusal whose wait is negative", True, 1),
            ("at capacity: a call already waiting for its session's turn", True, 1),
        ]:
            with self.subTest(name, bound=bound):
                t = Scripted(refusal(name, bound))
                with self.assertRaises(PlimsollError):
                    t.call("Run", {}, "RunResponse")
                self.assertEqual(t.sent, sent)
                self.assertEqual(len(t.waits), sent - 1)
                for w in t.waits:
                    self.assertGreaterEqual(w, 1.5, "waited less than the stated 1.5 s")
                    self.assertLessEqual(w, 1.8, "waited more than a fifth past the stated 1.5 s")

    def test_the_budget_and_the_calls_timeout_bound_the_waits(self) -> None:
        e = refusal("a rate refusal whose wait has a field a newer daemon added")  # 1.5 s
        t = Scripted(e, rate_limit_retries=5, rate_limit_max_wait=3.0)
        with self.assertRaises(AtCapacityError):
            t.call("Run", {}, "RunResponse")
        self.assertEqual((t.sent, len(t.waits)), (2, 1), "a second wait of 1.5 s or more passes a budget of 3 s")
        t = Scripted(e)
        with self.assertRaises(AtCapacityError):
            t.call("Run", {}, "RunResponse", timeout=1.0)
        self.assertEqual((t.sent, t.waits), (1, []), "a wait as long as the call's own timeout is not begun")
        t = Scripted(refusal("at capacity: the caller's runs per minute"))  # a minute, past the default 30 s
        with self.assertRaises(AtCapacityError) as cm:
            t.call("Run", {}, "RunResponse")
        self.assertEqual((t.sent, t.waits), (1, []))
        self.assertEqual(cm.exception.retry_after, 60.0)
        t = Scripted(e, rate_limit_retries=0)
        with self.assertRaises(AtCapacityError):
            t.call("Run", {}, "RunResponse")
        self.assertEqual(t.sent, 1)

    def test_a_wait_of_centuries_is_not_waited(self) -> None:
        # Seconds as a float cannot wrap as an integer count of nanoseconds can: the wait is
        # past the budget, so the call is sent once.
        for seconds in (9_000_000_000.0, 300_000_000_000.0):
            with self.subTest(seconds=seconds):
                t = Scripted(AtCapacityError("rate limit", not_dispatched="capacity", capacity_limit="rate", retry_after=seconds))
                with self.assertRaises(AtCapacityError):
                    t.call("Run", {}, "RunResponse")
                self.assertEqual((t.sent, t.waits), (1, []))

    def test_a_cancel_during_the_wait_is_marked_not_dispatched(self) -> None:
        t = Scripted(refusal("a rate refusal whose wait has a field a newer daemon added"))
        t._wait = lambda seconds, cancel: False
        with self.assertRaises(RequestCanceledError) as cm:
            t.call("Run", {}, "RunResponse", cancel=CancelHandle())
        self.assertEqual(cm.exception.not_dispatched, "request")
        self.assertEqual(t.sent, 1)

    def test_the_options_are_checked(self) -> None:
        for kwargs in [{"rate_limit_retries": -1}, {"rate_limit_retries": True}, {"rate_limit_retries": 1.5},
                       {"rate_limit_max_wait": -1}, {"rate_limit_max_wait": float("inf")}, {"rate_limit_max_wait": "3"}]:
            with self.subTest(kwargs), self.assertRaises(InvalidOptionError):
                Client("http://127.0.0.1:1", **kwargs)  # type: ignore[arg-type]
