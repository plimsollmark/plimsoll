"""The shared cases of a bad network (internal/clientsuite/testdata/network.json, whose about
lines say what each field means): an answer sent before the whole request was, a daemon's
name whose first address does not work, and waits that add up. Each call goes through the
client's own transport to the network daemon, and the judge (internal/clientcases) holds the
verdicts to the file. A case this client answers otherwise by design is stated in
internal/clientcases/testdata/differences.json and held here to what that list says."""

from __future__ import annotations

import errno
import json
import socket
import ssl
import threading
import time
import unittest
from typing import Any, Dict, List, Tuple
from unittest import mock
from urllib.parse import urlsplit

from plimsoll_client import Client, PlimsollError
from plimsoll_client import _transport

from ._cases import ROOT, verdict
from ._env import setting

CASES = json.loads((ROOT / "internal" / "clientsuite" / "testdata" / "network.json").read_text())["cases"]
STATED: Dict[str, Any] = {
    case: d["says"]
    for d in json.loads((ROOT / "internal" / "clientcases" / "testdata" / "differences.json").read_text())["differences"]
    if d["client"] == "python"
    for case in d["cases"]
}


def _found(addresses: List[str], port: int) -> List[Tuple[Any, ...]]:
    """What socket.getaddrinfo gives for a name with these addresses, in this order."""
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (a, port, 0, 0)) if ":" in a else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
        for a in addresses
    ]


class Network(unittest.TestCase):
    def test_every_call_on_a_bad_network_says_what_the_file_says(self) -> None:
        daemons = json.loads(setting("PLIMSOLL_NETWORK"))
        names = {urlsplit(d["url"]).hostname: d["addresses"] for d in daemons.values() if d["addresses"]}
        real = socket.getaddrinfo

        def lookup(host: Any, port: Any, *rest: Any, **named: Any) -> Any:
            return _found(names[host], port) if host in names else real(host, port, *rest, **named)

        said: Dict[str, Tuple[Dict[str, Any], float, str]] = {}

        def one(c: Dict[str, Any]) -> None:
            client = Client(daemons[c["name"]]["url"], insecure_http=True, request_timeout=c["timeoutMs"] / 1000)
            whole: Dict[str, Any] = {"code": "", "notDispatched": ""}
            why = ""
            start = time.monotonic()
            try:
                if c["send"] == "project":
                    client.run_project({f"f{i}": "a" * (1 << 20) for i in range(4)}, ["true"])
                else:
                    client.describe()
            except PlimsollError as e:
                whole = {"code": e.code, "notDispatched": e.not_dispatched or ""}
                why = str(e)
            took = time.monotonic() - start
            whole["within"] = took * 1000 <= c["withinMs"]
            said[c["name"]] = ({k: whole[k] for k in c["expect"]}, took, why)

        with mock.patch.object(socket, "getaddrinfo", lookup):
            # Together, since most of a case's time is waiting.
            threads = [threading.Thread(target=one, args=(c,)) for c in CASES]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        for c in CASES:
            with self.subTest(c["name"]):
                says, took, why = said[c["name"]]
                verdict("network/" + c["name"], "network", says)
                self.assertEqual(says, STATED.get("network/" + c["name"], c["expect"]), f"after {took:.3f} s: {why}")

    def test_an_answer_before_the_upload_ends_is_read_over_tls_too(self) -> None:
        # The TLS daemon's HTTP server answers a path it does not serve with a 404 and reads
        # little of the body, then closes: the upload fails, and the 404 is what is raised.
        ctx = ssl.create_default_context(cafile=setting("PLIMSOLL_TLS_CA"))
        client = Client(setting("PLIMSOLL_TLS_URL") + "/nowhere", ssl_context=ctx, request_timeout=20)
        for _ in range(5):
            with self.assertRaises(PlimsollError) as cm:
                client.run_project({f"f{i}": "a" * (1 << 20) for i in range(4)}, ["true"])
            self.assertEqual((cm.exception.code, cm.exception.not_dispatched), ("unimplemented", None), str(cm.exception))


class _Clock:
    """Stands in for the module's time and for a socket's connect: each address takes the
    seconds given to answer (None: never; an OSError: fails with it at once)."""

    def __init__(self, answers: Dict[str, Any]) -> None:
        self.now, self.answers, self.tries = 100.0, answers, []  # type: ignore[var-annotated]

    def monotonic(self) -> float:
        return self.now

    def socket(self, *_: Any) -> Any:
        clock = self

        class Sock:
            timeout = 0.0

            def settimeout(self, t: float) -> None:
                self.timeout = t

            def connect(self, sa: Tuple[Any, ...]) -> None:
                clock.tries.append((sa[0], round(self.timeout, 3)))
                takes = clock.answers[sa[0]]
                if isinstance(takes, OSError):
                    raise takes
                if takes is None or takes > self.timeout:
                    clock.now += self.timeout
                    raise socket.timeout("timed out")
                clock.now += takes

            def shutdown(self, how: int) -> None: ...

            def close(self) -> None: ...

        return Sock()


class Addresses(unittest.TestCase):
    """_connect over several addresses, on a clock of the test's own."""

    def tries(self, answers: Dict[str, Any], seconds: float = 420.0) -> Tuple[Any, List[Tuple[str, float]], float]:
        clock = _Clock(answers)
        got: Any
        with mock.patch.object(_transport, "_resolve", lambda *_: _found(list(answers), 1)), \
                mock.patch.object(_transport.time, "monotonic", clock.monotonic), \
                mock.patch.object(_transport.socket, "socket", clock.socket):
            try:
                got = _transport._connect("two.test", 1, clock.now + seconds, _transport._Exchange()).timeout  # type: ignore[attr-defined]
            except OSError as e:
                got = e
        return got, clock.tries, clock.now - 100.0

    def test_one_address_is_given_ten_seconds_too(self) -> None:
        got, tries, _ = self.tries({"10.0.0.1": 9})
        self.assertEqual((got, tries), (411.0, [("10.0.0.1", 10.0)]))

    def test_a_silent_address_costs_ten_seconds_and_the_time_left_goes_to_the_exchange(self) -> None:
        got, tries, _ = self.tries({"10.0.0.1": None, "10.0.0.2": 0.1})
        self.assertEqual((got, tries), (409.9, [("10.0.0.1", 10.0), ("10.0.0.2", 10.0)]))

    def test_no_address_answering_is_no_connection_and_not_the_calls_timeout(self) -> None:
        got, tries, took = self.tries({"10.0.0.1": None, "10.0.0.2": None})
        self.assertNotIsInstance(got, socket.timeout)
        self.assertEqual((str(got), len(tries), took), ("10.0.0.2 did not accept a connection within 10 s", 2, 20.0))

    def test_an_address_that_fails_costs_nothing_and_the_last_failure_is_raised(self) -> None:
        got, tries, took = self.tries({"10.0.0.1": OSError(errno.ENETUNREACH, "unreachable"), "10.0.0.2": ConnectionRefusedError(errno.ECONNREFUSED, "refused")})
        self.assertEqual((got.errno, len(tries), took), (errno.ECONNREFUSED, 2, 0.0))

    def test_an_address_of_a_family_the_system_lacks_is_passed_over(self) -> None:
        clock = _Clock({"10.0.0.2": 0.1})

        def sockets(af: int, *_: Any) -> Any:
            if af == socket.AF_INET6:
                raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
            return clock.socket()

        found = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 1, 0, 0)), (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 1))]
        with mock.patch.object(_transport, "_resolve", lambda *_: found), \
                mock.patch.object(_transport.time, "monotonic", clock.monotonic), \
                mock.patch.object(_transport.socket, "socket", sockets):
            _transport._connect("two.test", 1, clock.now + 420, _transport._Exchange())
        self.assertEqual(clock.tries, [("10.0.0.2", 10.0)])

    def test_the_deadline_ends_the_tries(self) -> None:
        for seconds, given in ((4.0, [("10.0.0.1", 4.0)]), (14.0, [("10.0.0.1", 10.0), ("10.0.0.2", 4.0)])):
            got, tries, took = self.tries({"10.0.0.1": None, "10.0.0.2": None}, seconds)
            self.assertIsInstance(got, socket.timeout)
            self.assertEqual((tries, took), (given, seconds))
