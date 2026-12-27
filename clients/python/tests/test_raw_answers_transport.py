"""The raw-answer cases (data/raw_answers.json) through ``Transport.call``: what a caller
gets for each case is what the exchange's reader makes of its bytes
(plimsoll_client/_exchange.py), carried through the rules of binding, status, content
type and JSON that apply to every whole answer.

A stand-in daemon on a loopback socket reads the request and sends the case's bytes
back with the request's own ID in them, whole or a piece at a time, then closes, stays
silent, resets, or waits for the caller's cancel. Nothing here is recorded from the
stand-in or from the transport: the expectation is the case's verdict.

While the transport read answers with http.client, 101 of these 182 runs gave a caller
something else, and a list beside this test held each one (hunt-quality-118 and
hunt-quality-119). The list is gone: a run that differs fails here.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import re
import socket
import struct
import threading
import traceback
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from plimsoll_client import _transport
from plimsoll_client._exchange import AnswerReader
from plimsoll_client._transport import CancelHandle, Transport
from plimsoll_client._wire import parse_response
from plimsoll_client.errors import (
    AnswerNotBoundError,
    MalformedResponseError,
    PlimsollError,
    RequestCanceledError,
    RequestTimeoutError,
    ResponseTooLargeError,
    SessionEndedError,
    TransportError,
)

from . import _raw_answers as raw_answers
from ._raw_answers import Case, Expected

SILENCE = 2.0
"""The request timeout of a run whose peer stays silent, in seconds: how long a call
that is still waiting is given before it is counted as waiting. A loopback exchange
that is not waiting ends in milliseconds."""

PATIENCE = 30.0
"""The request timeout of every other run, which none should reach."""

Run = Tuple[str, str, str]  # case, end, arrival


class Peer:
    """A stand-in daemon for one request: it reads the whole request, sends the
    case's bytes as ``arrival`` says (in one send, a send for each piece, or a send
    for each byte), and ends as ``end`` says. A caller that refuses the answer and
    leaves before its last byte is not a failure of the stand-in."""

    def __init__(self, case: Case, end: str, arrival: str = "whole") -> None:
        self.case, self.end, self.arrival = case, end, arrival
        self.sent = threading.Event()
        self.failure: Optional[BaseException] = None
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self._listener.settimeout(PATIENCE)
        self.url = f"http://127.0.0.1:{self._listener.getsockname()[1]}"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._thread.join(PATIENCE)
        self._listener.close()

    def _serve(self) -> None:
        try:
            conn, _ = self._listener.accept()
        except OSError as e:
            self.failure = e
            self.sent.set()
            return
        try:
            conn.settimeout(PATIENCE)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(65536)
            head, _, body = request.partition(b"\r\n\r\n")
            length = int(re.search(rb"(?i)\r\ncontent-length: ([0-9]+)", head).group(1))  # type: ignore[union-attr]
            while len(body) < length:
                body += conn.recv(65536)
            request_id = re.search(rb"(?i)\r\nplimsoll-request-id: ([0-9a-f]{32})\r\n", head + b"\r\n").group(1).decode()  # type: ignore[union-attr]
            try:
                for read in raw_answers.reads(self.case, self.arrival, request_id):
                    conn.sendall(read)
            except OSError:
                pass  # the caller had its verdict and left: nothing more is owed to it
            self.sent.set()
            if self.end == "eof":
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            elif self.end == "reset":
                # An abortive close: the peer's read fails instead of ending.
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            self._until_the_caller_leaves(conn)
            late = self.case.late_bytes(request_id)
            if late:
                try:
                    conn.sendall(late)  # after the caller has its answer and has gone
                except OSError:
                    pass
        except BaseException as e:
            self.failure = e
            self.sent.set()
        finally:
            conn.close()

    @staticmethod
    def _until_the_caller_leaves(conn: socket.socket) -> None:
        try:
            while conn.recv(65536):
                pass
        except OSError:
            pass


def declares_json(case: Case) -> bool:
    return re.search(rb"(?i)(?:^|\n)content-type:[ \t]*application/json[ \t]*\r?\n", b"".join(case.raw())) is not None


def owed(case: Case, expected: Expected) -> str:
    """What a caller must get for a verdict: the verdict carried through the rules of
    binding, status, content type and JSON that every transport applies to a whole
    answer."""
    if expected.verdict != "answer":
        return expected.verdict
    if expected.status != 200:
        return f"error-answer {expected.status} {'bound' if expected.bound else 'unbound'}"
    if not expected.bound:
        return "not-bound"
    if not declares_json(case):
        return "malformed"
    try:
        message = parse_response(expected.body, "RunResponse")
    except MalformedResponseError:
        return "malformed"
    return "result " + digest(message.raw)


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:12]


def through_the_transport(case: Case, end: str, arrival: str = "whole", silence: float = SILENCE) -> str:
    """What ``Transport.call`` gives a caller for the case under ``end``."""
    peer = Peer(case, end, arrival)
    handle = CancelHandle()
    try:
        transport = Transport(peer.url, None, silence if end == "open" else PATIENCE, None)
        if end == "abort":

            def cancel_once_sent() -> None:
                peer.sent.wait(PATIENCE)
                handle.cancel()

            threading.Thread(target=cancel_once_sent, daemon=True).start()
        try:
            message = transport.call("Run", {}, "RunResponse", handle)
        except PlimsollError as e:
            got = error_outcome(e)
            if e.not_dispatched is not None:
                got += f" MARKED {e.not_dispatched}"
        except Exception as e:  # not an error of the client's at all
            got = f"raised {type(e).__name__}"
        else:
            got = "result " + digest(message.raw)
    finally:
        peer.close()
    if peer.failure is not None:
        raise AssertionError(f"the stand-in for {case.name} ({end}, {arrival}) failed: {peer.failure!r}")
    return got


def error_outcome(e: PlimsollError) -> str:
    if isinstance(e, AnswerNotBoundError):
        return "not-bound"
    if isinstance(e, RequestCanceledError):
        return "canceled"
    if isinstance(e, RequestTimeoutError):
        return "waits"
    if isinstance(e, ResponseTooLargeError):
        return "too-large"
    if isinstance(e, MalformedResponseError):
        return "malformed"
    if type(e) is TransportError:
        return "cut-short"
    if e.http_status is not None:
        return f"error-answer {e.http_status} {'unbound' if e.answer_not_bound else 'bound'}"
    return f"raised {type(e).__name__}"


def limited(case: Case) -> Any:
    """The transport's reader with the case's own limits, for a case about a limit."""
    assert case.caps is not None
    body, margin = case.caps["body"], case.caps["margin"]
    return patch.object(_transport, "_reader", lambda: AnswerReader(max_body=body, raw_margin=margin))


def runs(cases: List[Case]) -> List[Tuple[Case, str, str]]:
    """Every case under each of its ends, whole; and where the peer closes, also a
    piece at a time and a byte at a time, for the cases whose verdict does not turn on
    how their bytes arrive."""
    out: List[Tuple[Case, str, str]] = []
    for case in cases:
        for end in case.ends():
            for arrival in case.arrival if end == "eof" else ("whole",):
                out.append((case, end, arrival))
    return out


_measured: Optional[Dict[Run, str]] = None
_measuring = threading.Lock()


def measure() -> Dict[Run, str]:
    """(case, end, arrival) -> what the transport gives a caller; measured once."""
    global _measured
    with _measuring:
        if _measured is None:
            todo = runs(raw_answers.load())
            results: Dict[Run, str] = {}
            # A case with limits of its own runs alone: the reader it patches in is the transport module's.
            for case, end, arrival in todo:
                if case.caps is not None:
                    with limited(case):
                        results[(case.name, end, arrival)] = through_the_transport(case, end, arrival)
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                futures = {pool.submit(through_the_transport, case, end, arrival): (case.name, end, arrival) for case, end, arrival in todo if case.caps is None}
                for future in concurrent.futures.as_completed(futures):
                    results[futures[future]] = future.result()
            _measured = results
        return _measured


class ThroughTheTransport(unittest.TestCase):
    def test_every_case_reaches_a_caller_as_the_reader_reads_it(self) -> None:
        cases = raw_answers.by_name(raw_answers.load())
        measured = measure()
        self.assertEqual(len(measured), 359, "runs: 182 of a case under an end, and 177 more of a closing peer's bytes sent a piece and a byte at a time")
        differs = {run: (got, owed(cases[run[0]], cases[run[0]].expected(run[1], reader=True))) for run, got in measured.items()}
        differs = {run: pair for run, pair in differs.items() if pair[0] != pair[1]}
        self.assertEqual(differs, {}, "runs where a caller gets (first) something else than the reader's verdict owes it (second)")

    def test_no_refusal_after_the_request_was_sent_says_that_nothing_ran(self) -> None:
        marked = {run: got for run, got in measure().items() if "MARKED" in got}
        self.assertEqual(marked, {}, "a refusal after the request was sent says that nothing ran")

    def test_a_caller_gets_other_than_the_clause_owes_only_in_the_recorded_cases(self) -> None:
        # The reader's eight recorded departures from the grammar (the cases with a
        # "reader" entry) are the only runs where a caller is not given what the case's
        # clause says, and each of those is given what the entry says.
        cases = raw_answers.by_name(raw_answers.load())
        off_the_clause = sorted({run[0] for run, got in measure().items() if got != owed(cases[run[0]], cases[run[0]].expected(run[1]))})
        recorded = sorted(name for name, case in cases.items() if case.reader is not None)
        self.assertEqual(len(recorded), 8)
        self.assertEqual(off_the_clause, recorded)

    def test_the_readings_http_client_made_are_refused(self) -> None:
        # hunt-quality-118: the answers http.client read loosely, each through the whole
        # transport with the peer closing, a caller is now refused, with no mark.
        cases = raw_answers.by_name(raw_answers.load())
        for name, verdict in {
            "length-twice-conflict": "malformed",  # http.client took the first length
            "length-plus-sign": "malformed",  # it then read to the close
            "length-not-digits": "malformed",
            "coding-gzip-chunked": "malformed",  # it returned the chunk text as the body
            "chunk-bad-end": "malformed",  # the shape of h11's CVE-2025-43859
            "header-no-colon": "malformed",
            "both-length-and-chunked": "malformed",
            "neither-then-close": "malformed",
            "http10-then-close": "malformed",
            "100-then-200": "malformed",  # it skipped the 100 and went on
            "103-then-200": "malformed",  # it took the 103 for the answer
            "101-switch": "malformed",
            "chunked-with-trailers": "malformed",
        }.items():
            with self.subTest(case=name):
                self.assertEqual(cases[name].verdict, verdict)
                self.assertIsNone(cases[name].reader, "a case the reader reads as its clause says")
                for arrival in cases[name].arrival:
                    self.assertEqual(measure()[(name, "eof", arrival)], verdict)

    def test_the_runs_are_the_cases(self) -> None:
        cases = raw_answers.load()
        self.assertEqual({(run[0], run[1]) for run in measure()}, {(case.name, end) for case in cases for end in case.ends()})
        self.assertEqual(sum(len(case.ends()) for case in cases), 182)


class CutShort(unittest.TestCase):
    """hunt-quality-119: an answer that ends before its framing says it has, through
    ``Transport.call``, is refused every time, whichever of the deadline's timer and
    the socket's own timeout comes first. Each is run 20 times at once."""

    TIMES = 20

    def every_time(self, name: str, end: str, silence: float = SILENCE) -> List[str]:
        case = raw_answers.by_name(raw_answers.load())[name]
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.TIMES) as pool:
            return list(pool.map(lambda _: through_the_transport(case, end, "whole", silence), range(self.TIMES)))

    def test_a_body_shorter_than_its_stated_length_is_refused_not_returned(self) -> None:
        # 10 bytes stated, 2 sent, then a clean close: the 2 bytes are "{}", which the
        # transport on http.client handed over as a result.
        self.assertEqual(self.every_time("length-cut-short", "eof"), ["cut-short"] * self.TIMES)

    def test_a_body_shorter_than_its_stated_length_is_waited_for_until_the_deadline(self) -> None:
        self.assertEqual(self.every_time("length-cut-short", "open", 0.5), ["waits"] * self.TIMES)

    def test_a_chunked_answer_without_its_final_line_is_refused_when_the_peer_closes(self) -> None:
        self.assertEqual(self.every_time("chunk-no-final-line", "eof"), ["cut-short"] * self.TIMES)

    def test_a_chunked_answer_without_its_final_line_is_a_timeout_never_a_result(self) -> None:
        # The race: its last chunk had arrived, and at the deadline the transport on
        # http.client returned the body as a result when the deadline's timer fired
        # before the socket's own timeout, and a timeout otherwise.
        self.assertEqual(self.every_time("chunk-no-final-line", "open", 0.5), ["waits"] * self.TIMES)


class NoErrorPrintsTheToken(unittest.TestCase):
    """An answer that repeats the bearer token (whoever wrote it was sent the token): the
    error must not carry it into a log. Go's cases are the same (client/secret_test.go)."""

    TOKEN = "Tok-3f9a1c5e7B2d4680aa11"

    def error_of(self, answer: str) -> PlimsollError:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            sent: List[str] = []

            def serve() -> None:
                conn, _ = listener.accept()
                with conn:
                    got = b""
                    while not got.endswith(b"\r\n\r\n{}"):
                        got += conn.recv(4096)
                    sent.append(got.decode())
                    found = re.search(r"(?i)plimsoll-request-id: (\S+)", sent[0])
                    assert found is not None
                    conn.sendall(answer.replace("$ID", found.group(1)).encode())

            peer = threading.Thread(target=serve)
            peer.start()
            try:
                Transport(f"http://127.0.0.1:{listener.getsockname()[1]}", self.TOKEN, PATIENCE, None).call("Describe", {}, "Describe")
            except PlimsollError as e:
                return e
            finally:
                peer.join()
                self.assertIn(f"Bearer {self.TOKEN}\r\n", sent[0])
        self.fail("the answer was accepted")

    def test_no_error_prints_the_token(self) -> None:
        t = self.TOKEN
        kind = "Content-Type: application/json\r\n"
        refusal = json.dumps({"code": "unavailable", "message": f"nobody knows {t}"})
        ended = base64.b64encode(b"\x08\x01\x12" + bytes([len(t)]) + t.encode()).decode().rstrip("=")
        session = json.dumps({"code": "failed_precondition", "message": t, "details": [{"type": "plimsoll.v1.SessionEnded", "value": ended}]})
        for name, answer in {
            "status line": f"{t}\r\n\r\n",
            "status code": f"HTTP/1.1 {t} OK\r\n\r\n",
            "header line": f"HTTP/1.1 200 OK\r\n{t}\r\n\r\n",
            "transfer encoding": f"HTTP/1.1 200 OK\r\nTransfer-Encoding: {t}\r\n\r\n",
            "content length": f"HTTP/1.1 200 OK\r\nContent-Length: {t}\r\n\r\n",
            "content type": f"HTTP/1.1 200 OK\r\nPlimsoll-Request-Id: $ID\r\nContent-Type: {t}\r\nContent-Length: 0\r\n\r\n",
            "trailer": f"HTTP/1.1 200 OK\r\n{kind}Transfer-Encoding: chunked\r\n\r\n0\r\n{t}\r\n\r\n",
            "a refusal's message": f"HTTP/1.1 503 No\r\n{kind}Content-Length: {len(refusal)}\r\n\r\n{refusal}",
            "a refusal's trailer": f"HTTP/1.1 503 No\r\n{kind}Transfer-Encoding: chunked\r\n\r\n0\r\n{t}\r\n\r\n",
            "a session's end": f"HTTP/1.1 400 No\r\nPlimsoll-Request-Id: $ID\r\n{kind}Content-Length: {len(session)}\r\n\r\n{session}",
        }.items():
            with self.subTest(name):
                e = self.error_of(answer)
                shown = "".join(traceback.format_exception(type(e), e, e.__traceback__)) + repr(e) + repr(vars(e))
                self.assertNotIn(t.lower(), shown.lower())
                if name == "a session's end":
                    self.assertIsInstance(e, SessionEndedError)


if __name__ == "__main__":
    unittest.main()
