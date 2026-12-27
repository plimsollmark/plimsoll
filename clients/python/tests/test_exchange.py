"""The exchange with no socket (plimsoll_client/_exchange.py): the request it writes,
the answers its reader accepts and refuses, what it makes of a whole answer, and its
check of the installed h11.

Every raw-answer case (data/raw_answers.json) goes through the reader alone, however
its bytes arrive, and must get the verdict its clause gives. Generated answers go
through the reader and through a second reading written from the grammar
(_strict_answer.py), and the two must agree.

This module imports h11, so it runs where h11 is installed: the Go test
TestPython runs it in the environment gate-requirements.txt pins, and names the pinned
release in PLIMSOLL_H11_LOCKED.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import random
import re
import sys
import time
import traceback
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import patch

import h11

from plimsoll_client import _exchange as exchange
from plimsoll_client._exchange import AnswerReader, AnswerRefused, RequestRefused
from plimsoll_client._tables import MAX_RESPONSE_BYTES, NOT_DISPATCHED_HEADER, REQUEST_ID_HEADER
from plimsoll_client._version import __version__
from plimsoll_client.errors import AnswerNotBoundError, MalformedResponseError, PlimsollError, ResponseTooLargeError, TransportError

from . import _raw_answers as raw_answers
from . import _strict_answer as strict
from ._raw_answers import ID, Case, Expected

RULES = frozenset({"h11"} | {f"P{i}" for i in range(1, 13)})
REFUSALS = ("malformed", "too-large", "cut-short")

# The cases the plan of this suite names, so that none can be dropped unseen.
NAMED = frozenset(
    """
    length-plain chunked-plain chunked-extension chunked-uppercase-coding length-zero error-status-with-body
    length-twice-conflict length-twice-equal length-list-equal length-plus-sign length-not-digits length-over-cap
    length-cut-short length-21-digits
    both-length-and-chunked coding-gzip-chunked coding-twice chunk-size-leading-space chunk-bad-end chunk-no-final-line
    chunk-bare-line-feeds chunked-with-trailers chunked-cut-in-size-line chunked-cut-in-data
    neither-then-close http10-then-close version-2-text
    100-then-200 103-then-200 101-switch 204-with-length 304 205
    header-no-colon space-before-colon folded-line bare-line-feeds leading-blank-line status-two-digits content-encoding-gzip
    headers-over-16k chunk-line-over-16k trailers-over-16k body-over-cap-chunked raw-over-cap-tiny-chunks
    trailing-bytes-whole trailing-bytes-late second-answer-whole
    id-missing id-other id-twice id-on-error-answer
    close-before-status close-mid-headers reset-mid-body local-abort-mid-body
    """.split()
)

# Where the reader is known to give another verdict than the clause: every such case, and
# no other, records it (its "reader" entry says why). Seven are the departures of h11 from
# the grammar that _strict_answer.TOLERANCES lists; the eighth is a line that never ends.
READER_DIFFERS = frozenset(case for case, _ in strict.TOLERANCES.values()) | {"chunk-bare-line-feeds"}


def read(case: Case, arrival: str, end: str) -> Tuple[Expected, Optional[str]]:
    """The case through a fresh reader: what it made of it, and the refusing rule."""
    caps = case.caps or {"body": MAX_RESPONSE_BYTES, "margin": exchange.RAW_MARGIN}
    reader = AnswerReader(max_body=caps["body"], raw_margin=caps["margin"])
    try:
        answer = None
        for piece in raw_answers.reads(case, arrival):
            answer = reader.feed(piece)
            if answer is not None:
                break
        if answer is None and end == "eof":
            reader.end_of_input()
    except AnswerRefused as refusal:
        return Expected(refusal.verdict), refusal.rule
    if answer is None:
        # Silence, a reset and the caller's own cancel all leave the reader where it is:
        # with no answer. Which of them it was is the transport's to say.
        return Expected("waits"), None
    return Expected("answer", answer.status, answer.body, answer.values(REQUEST_ID_HEADER) == [ID]), None


def short(line: str) -> str:
    """A verdict line with its digest cut to twelve digits, for a table a person reads."""
    return re.sub(r"(sha256:[0-9a-f]{12})[0-9a-f]+", r"\1", line)


class RawAnswers(unittest.TestCase):
    cases: List[Case]

    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = raw_answers.load()

    def test_every_case_through_the_reader(self) -> None:
        table = []
        for case in self.cases:
            said = set()
            for arrival in case.arrival:
                for end in case.ends():
                    with self.subTest(case=case.name, arrival=arrival, end=end):
                        want = case.expected(end, reader=True)
                        if end in ("reset", "abort"):
                            want = Expected("waits")
                        got, rule = read(case, arrival, end)
                        self.assertEqual(got.line(), want.line())
                        if got.verdict in REFUSALS:
                            named = (case.reader or {}).get("rule", case.rule) if got.verdict != "cut-short" else "P11"
                            self.assertEqual(rule, named, "the rule the refusal names")
                        said.add((end, got.line(), rule or ""))
            clause = " / ".join(dict.fromkeys(short(case.expected(end).line()) for end in case.ends()))
            reader = " / ".join(dict.fromkeys(f"{short(line)} {rule}".strip() for _, line, rule in sorted(said)))
            table.append(f"{case.name:30} clause: {clause:42} reader: {reader}")
        print("\nraw-answer cases through the reader alone (h11 %s):\n%s" % (exchange.H11_VERSION, "\n".join(table)))

    def test_the_reader_departs_from_the_clause_only_where_recorded(self) -> None:
        recorded = {c.name for c in self.cases if c.reader is not None}
        self.assertEqual(recorded, READER_DIFFERS)
        for case in self.cases:
            if case.reader is not None:
                differs = any(case.expected(end).line() != case.expected(end, reader=True).line() for end in case.ends())
                self.assertTrue(differs, f"{case.name} records a difference that is none")

    def test_every_verdict_cites_its_clause(self) -> None:
        cited = re.compile(r"RFC 91(?:10|12) [0-9]+(?:\.[0-9]+)*|\bP(?:1[0-2]|[1-9])\b")
        for case in self.cases:
            if case.group != "request-id":  # bound or not is plimsoll's own rule, stated in the source
                self.assertRegex(case.source, cited, case.name)
            self.assertGreater(len(case.source), 20, case.name)

    def test_the_named_cases_are_all_here(self) -> None:
        self.assertEqual(NAMED - {c.name for c in self.cases}, set())
        self.assertGreaterEqual(len(self.cases), 60)

    def test_size_cases_are_the_sizes_their_names_say(self) -> None:
        by = raw_answers.by_name(self.cases)

        def head(name: str) -> int:
            whole = b"".join(by[name].raw())
            return whole.index(b"\r\n\r\n") + 4

        def chunk_line(name: str) -> int:
            whole = b"".join(by[name].raw())
            start = whole.index(b"\r\n\r\n") + 4
            return whole.index(b"\r\n", start) + 2 - start

        cap = exchange.MAX_INCOMPLETE_EVENT
        self.assertEqual(cap, 16384)
        self.assertEqual((head("headers-at-16k"), head("headers-16k-plus-1")), (cap, cap + 1))
        self.assertGreater(head("headers-over-16k"), cap)
        self.assertEqual((chunk_line("chunk-line-at-16k"), chunk_line("chunk-line-16k-plus-1")), (cap, cap + 1))
        self.assertGreater(chunk_line("chunk-line-over-16k"), cap)
        self.assertIn(b"Content-Length: %d\r\n" % (MAX_RESPONSE_BYTES + 1), b"".join(by["length-over-cap"].raw()))

    def test_bytes_that_come_after_the_answer_are_never_read(self) -> None:
        case = raw_answers.by_name(self.cases)["trailing-bytes-late"]
        reader = AnswerReader()
        self.assertIsNotNone(reader.feed(b"".join(case.raw())))
        self.assertGreater(len(case.late_bytes()), 0)
        with self.assertRaises(RuntimeError):
            reader.feed(case.late_bytes())
        with self.assertRaises(RuntimeError):
            reader.end_of_input()


class Reader(unittest.TestCase):
    OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"

    def test_a_refusal_is_final(self) -> None:
        reader = AnswerReader()
        with self.assertRaises(AnswerRefused) as first:
            reader.feed(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n")
        self.assertEqual((first.exception.rule, first.exception.verdict), ("P4", "malformed"))
        for again in (lambda: reader.feed(b"{}"), lambda: reader.feed(self.OK), reader.end_of_input):
            with self.assertRaises(AnswerRefused) as later:
                again()
            self.assertIs(later.exception, first.exception)

    def test_the_end_of_input_is_never_an_answer(self) -> None:
        for sent in (b"", b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{"):
            reader = AnswerReader()
            if sent:
                self.assertIsNone(reader.feed(sent))
            with self.assertRaises(AnswerRefused) as refused:
                reader.end_of_input()
            self.assertEqual((refused.exception.rule, refused.exception.verdict), ("P11", "cut-short"))

    def test_an_empty_read_is_nothing(self) -> None:
        reader = AnswerReader()
        self.assertIsNone(reader.feed(b""))
        self.assertIsNone(reader.feed(self.OK[:10]))
        self.assertIsNone(reader.feed(b""))  # to h11 an empty read means the peer closed; the reader never passes one on
        answer = reader.feed(self.OK[10:])
        assert answer is not None
        self.assertEqual((answer.status, answer.body, reader.raw_bytes), (200, b"{}", len(self.OK)))

    def test_any_bytes_like_read(self) -> None:
        for kind in (bytes, bytearray, memoryview):
            answer = AnswerReader().feed(kind(self.OK))  # type: ignore[arg-type]
            assert answer is not None
            self.assertEqual(answer.body, b"{}")
            self.assertIsInstance(answer.body, bytes)

    def test_the_limits_are_the_stated_ones(self) -> None:
        reader = AnswerReader()
        self.assertEqual((reader._max_body, reader._raw_cap, reader._event_cap), (MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES + (1 << 20), 16 * 1024))
        self.assertEqual(reader._conn._max_incomplete_event_size, 16 * 1024)
        # h11 is told the limit too: a second line, for an h11 that is handed more than the reader means to.
        self.assertEqual(AnswerReader(max_incomplete_event=100)._conn._max_incomplete_event_size, 100)

    def test_a_body_of_the_whole_limit_and_one_byte_more(self) -> None:
        # P7 at its real size, in reads of 64 KiB as a transport makes them: one chunk of
        # the limit is an answer, and the byte after it is refused when it arrives.
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        block = b"1" * (1 << 16)
        for extra, want in ((0, "answer"), (1, "too-large")):
            reader = AnswerReader()
            self.assertIsNone(reader.feed(head + b"%x\r\n" % (MAX_RESPONSE_BYTES + extra)))
            got: Any = None
            try:
                for _ in range(MAX_RESPONSE_BYTES >> 16):
                    self.assertIsNone(reader.feed(block))
                got = reader.feed(b"1" * extra + b"\r\n0\r\n\r\n")
            except AnswerRefused as refused:
                got = refused
            if want == "answer":
                self.assertEqual((got.status, len(got.body)), (200, MAX_RESPONSE_BYTES))
            else:
                self.assertEqual((got.rule, got.verdict), ("P7", "too-large"))

    def test_raw_bytes_past_the_limit_and_its_margin(self) -> None:
        # P1 at its real size: a megabyte of body carried in more framing than the body
        # limit and the margin together allow.
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        chunk = b"1;x=" + b"a" * 16000 + b"\r\n1\r\n"
        read = chunk * 4
        reader = AnswerReader()
        self.assertIsNone(reader.feed(head))
        with self.assertRaises(AnswerRefused) as refused:
            for _ in range((MAX_RESPONSE_BYTES + (2 << 20)) // len(read)):
                self.assertIsNone(reader.feed(read))
        self.assertEqual((refused.exception.rule, refused.exception.verdict), ("P1", "too-large"))
        self.assertEqual(reader.raw_bytes, MAX_RESPONSE_BYTES + exchange.RAW_MARGIN)

    def test_bytes_after_the_end_are_seen_when_h11_was_never_handed_them(self) -> None:
        # The reader hands h11 no more than its limit at a time. An answer of exactly that
        # many bytes ends where a piece ends, so what follows it in the same read is still
        # in the reader's hands, not in h11's: P9 counts both.
        cap = exchange.MAX_INCOMPLETE_EVENT
        head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
        size = cap - len(head % 0) - 4
        whole = head % size + b"1" * size
        self.assertEqual(len(whole), cap)
        answer = AnswerReader().feed(whole)
        assert answer is not None
        self.assertEqual(len(answer.body), size)
        with self.assertRaises(AnswerRefused) as refused:
            AnswerReader().feed(whole + b"JUNK")
        self.assertEqual((refused.exception.rule, refused.exception.verdict), ("P9", "malformed"))

    def test_a_refusal_becomes_an_error_with_no_mark(self) -> None:
        for verdict, kind in (("malformed", MalformedResponseError), ("too-large", ResponseTooLargeError), ("cut-short", TransportError)):
            error = AnswerRefused("P5", verdict, "why").error("Run")
            self.assertIs(type(error), kind)
            self.assertIsNone(error.not_dispatched)
            self.assertFalse(error.answer_not_bound)
            self.assertIn("P5", str(error))
            self.assertIn("Run", str(error))

    def test_a_body_in_one_byte_pieces_costs_its_bytes_and_not_an_object_for_each(self) -> None:
        # One-byte chunks, and a stated-length body read a byte at a time: the peer chooses
        # both. Kept as a list of the pieces h11 reports, 100,000 of them were 12 MiB.
        import tracemalloc

        n = 100_000
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1\r\n1\r\n" * n + b"0\r\n\r\n"
        stated = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % n + b"1" * n
        for raw, reads in ((chunked, [chunked[i : i + 65536] for i in range(0, len(chunked), 65536)]), (stated, [stated[i : i + 1] for i in range(len(stated))])):
            reader = AnswerReader()
            tracemalloc.start()
            try:
                answer = None
                for piece in reads:
                    answer = reader.feed(piece)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            assert answer is not None
            self.assertEqual(answer.body, b"1" * n)
            self.assertLess(peak, 8 * n, "the body's pieces are kept as objects of their own")

    def test_an_h11_that_does_what_it_never_did_reads_no_answer(self) -> None:
        # What h11 0.16.0 never does, done by stand-ins: whatever it raises or reports
        # that the reader does not know is a refusal, never an answer and never a crash.
        from types import SimpleNamespace

        def head(*fields: Tuple[bytes, bytes]) -> Any:
            return SimpleNamespace(http_version=b"1.1", status_code=200, headers=list(fields))

        for fields, rule in (
            ([(b"transfer-encoding", b"gzip")], "h11"),
            ([(b"content-length", b"2x")], "h11"),
            ([(b"content-length", b"2"), (b"content-length", b"2")], "P5"),
            ([(b"transfer-encoding", b"chunked"), (b"transfer-encoding", b"chunked")], "P5"),
        ):
            with self.subTest(fields=fields), self.assertRaises(AnswerRefused) as refused:
                AnswerReader()._check_head(head(*fields))
            self.assertEqual((refused.exception.rule, refused.exception.verdict), (rule, "malformed"))
        for attribute, stand_in in (
            ("next_event", lambda: (_ for _ in ()).throw(KeyError("gone"))),
            ("next_event", lambda: h11.PAUSED),
            ("next_event", lambda: h11.ConnectionClosed()),
            ("next_event", lambda: h11.Data(data=b"body before any status line")),
            ("next_event", lambda: h11.EndOfMessage()),
        ):
            reader = AnswerReader()
            with patch.object(reader._conn, attribute, stand_in), self.assertRaises(AnswerRefused) as refused:
                reader.feed(self.OK)
            self.assertEqual((refused.exception.rule, refused.exception.verdict), ("h11", "malformed"))
            with self.assertRaises(AnswerRefused):
                reader.feed(self.OK)
        reader = AnswerReader()
        with patch.object(type(reader._conn), "trailing_data", property(lambda self: (_ for _ in ()).throw(AttributeError("gone")))):
            with self.assertRaises(AnswerRefused) as refused:
                reader.feed(self.OK)
        self.assertEqual(refused.exception.rule, "h11")

    def test_a_refusal_does_not_repeat_a_long_line(self) -> None:
        with self.assertRaises(AnswerRefused) as refused:
            AnswerReader().feed(b"HTTP/1.1 200 OK\r\nBad Header " + b"x" * 5000 + b": 1\r\n\r\n")
        self.assertLessEqual(len(refused.exception.detail), 200)

    def test_a_refusal_quotes_no_byte_of_the_answer(self) -> None:
        # hunt-security-51 (C2): h11's text quotes the line it refuses, which a responder
        # could fill with the bearer token it was sent; the refusal keeps h11's words for
        # what it refused and drops the quote.
        for raw, words in (
            (b"HTTP/1.1 200 OK\r\nX: SECRET-TOKEN-123\x00\r\n\r\n", "illegal header line"),
            (b"HTTP/1.1 2x0 SECRET-TOKEN-123\r\n\r\n", "illegal status line"),
            (b"SECRET-TOKEN-123 garbage\r\n\r\n", "illegal status line"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz SECRET-TOKEN-123\r\n", "illegal chunk header"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: SECRET-TOKEN-123\r\n\r\n", "bad Content-Length"),
        ):
            with self.assertRaises(AnswerRefused) as refused:
                AnswerReader().feed(raw)
            message = str(refused.exception.error("Describe"))
            self.assertEqual((refused.exception.rule, refused.exception.detail), ("h11", words), raw)
            self.assertNotIn("SECRET", message, raw)


class Request(unittest.TestCase):
    def today(self, host: str, port: Optional[int], https: bool, prefix: str, token: Optional[str], body: bytes) -> bytes:
        """The request http.client writes for the transport's call today, taken from a
        socket that only records."""

        class Recorder:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, data: Any) -> None:
                self.sent += bytes(data)

            def close(self) -> None:
                pass

        conn = (http.client.HTTPSConnection if https else http.client.HTTPConnection)(host, port)
        recorder = Recorder()
        conn.sock = recorder  # type: ignore[assignment]
        headers = {
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "Accept-Encoding": "identity",
            "User-Agent": f"plimsoll-client-python/{__version__}",
            REQUEST_ID_HEADER: ID,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request("POST", f"{prefix}/{exchange.SERVICE}/Run", body=body, headers=headers)
        return recorder.sent

    def test_the_request_is_the_one_sent_today_byte_for_byte(self) -> None:
        for host, port, https, prefix, token, body in (
            ("127.0.0.1", 8080, False, "", "secret", b'{"protocol":9}'),
            ("daemon.example", None, True, "/a/b", None, b"{}"),
            ("daemon.example", 443, True, "", "secret", b""),
            ("daemon.example", 80, True, "", "secret", b"{}"),
            ("daemon.example", 80, False, "", "secret", b"{}"),
            ("[::1]", 9000, False, "", "secret", b"{}"),
            ("[::1]", None, False, "/p", "secret", b"{}"),
            ("[fe80::1%eth0]", 8080, False, "", None, b"{}"),
            ("under_score.internal", 1, False, "/x%20y", "a.b-c_d~e+f/g=", bytes(range(256))),
        ):
            if host.startswith("[") and port and sys.version_info < (3, 11):
                continue  # Python 3.10's http.client, compared with here, brackets a bracketed address twice when there is a port
            with self.subTest(host=host, port=port, https=https):
                built = exchange.build_request(exchange.host_field(host, port, https), exchange.request_target(prefix, "Run"), token, ID, body)
                self.assertEqual(built, self.today(host, port, https, prefix, token, body))

    def test_the_whole_request(self) -> None:
        built = exchange.build_request("daemon.example:8443", "/plimsoll.v1.SandboxService/Describe", "secret", ID, b"{}")
        self.assertEqual(
            built,
            b"POST /plimsoll.v1.SandboxService/Describe HTTP/1.1\r\n"
            b"Host: daemon.example:8443\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Type: application/json\r\n"
            b"Connect-Protocol-Version: 1\r\n"
            b"Accept-Encoding: identity\r\n"
            b"User-Agent: plimsoll-client-python/" + __version__.encode() + b"\r\n"
            b"Plimsoll-Request-Id: " + ID.encode() + b"\r\n"
            b"Authorization: Bearer secret\r\n"
            b"\r\n"
            b"{}",
        )
        self.assertNotIn(b"Transfer-Encoding", built)
        self.assertNotIn(b"Authorization", exchange.build_request("h", "/x", None, ID, b"{}"))
        with self.assertRaises(RequestRefused):
            exchange.build_request("h", "/x", "", ID, b"{}")  # no token is None; an empty one is no token to send

    def test_hostile_parts_are_refused_and_the_token_never_repeated(self) -> None:
        good: Dict[str, Any] = {"host": "daemon.example", "target": "/x", "token": "secret", "request_id": ID, "body": b"{}"}
        hostile = ["a\r\nX-Injected: 1", "a\nb", "a\rb", "a\x00b", "a b", "a\tb", "café", " ", "a\x7fb", "a\x01b", "", " ", "\ud800"]
        for part in ("host", "target", "token", "request_id"):
            for value in hostile:
                if value == "" and part == "token":
                    continue  # no token: no Authorization field
                with self.subTest(part=part, value=value):
                    args = dict(good)
                    args[part] = ("/" + value) if part == "target" and value else value
                    if part == "token":
                        args[part] = "secret-" + value
                    with self.assertRaises(RequestRefused) as refused:
                        exchange.build_request(**args)
                    self.assertNotIn("secret", str(refused.exception))
                    self.assertIsNone(refused.exception.__cause__)
        for bad in (None, 7, b"/x"):
            with self.assertRaises(RequestRefused):
                exchange.build_request("h", bad, None, ID, b"{}")  # type: ignore[arg-type]
        with self.assertRaises(RequestRefused):
            exchange.build_request("h", "x", None, ID, b"{}")  # a target begins with a slash
        with self.assertRaises(RequestRefused):
            exchange.build_request("h", "/x", None, ID, "{}")  # type: ignore[arg-type]
        with self.assertRaises(RequestRefused):
            exchange.build_request("h", "/x", None, "x" * 129, b"{}")

    def test_what_h11_itself_refuses_never_names_the_token(self) -> None:
        # The second line of the check: were plimsoll's own to let something through,
        # h11's refusal is reworded, since its text quotes the value it refuses.
        with patch.object(exchange, "_VISIBLE", re.compile(r"(?s).+")):
            for token in ("secret\r\nX: 1", "secret\x00", "secreté"):
                with self.assertRaises(RequestRefused) as refused:
                    exchange.build_request("h", "/x", token, ID, b"{}")
                self.assertNotIn("secret", str(refused.exception))
                # h11's error, which quotes the token, is not kept on the refusal either.
                self.assertIsNone(refused.exception.__cause__)
                self.assertIsNone(refused.exception.__context__)
            with self.assertRaises(RequestRefused):
                exchange.build_request("h", "/a b", None, ID, b"{}")

    def test_the_host_field(self) -> None:
        for (host, port, https), want in {
            ("daemon.example", None, False): "daemon.example",
            ("daemon.example", 80, False): "daemon.example",
            ("daemon.example", 443, False): "daemon.example:443",
            ("daemon.example", 443, True): "daemon.example",
            ("daemon.example", 80, True): "daemon.example:80",
            ("::1", 8080, False): "[::1]:8080",
            ("[::1]", None, True): "[::1]",
            ("fe80::1%eth0", 9, False): "[fe80::1]:9",
            ("127.0.0.1", 0, False): "127.0.0.1:0",
        }.items():
            self.assertEqual(exchange.host_field(host, port, https), want)
        for host, port in (("", None), ("a b", None), ("a/b", None), ("a@b", None), ("café", None), ("h\r\nX: 1", None), ("h", 65536), ("h", -1), ("h", True), ("h", "80"), (None, None), ("[]", None)):
            with self.subTest(host=host, port=port), self.assertRaises(RequestRefused):
                exchange.host_field(host, port, False)  # type: ignore[arg-type]

    def test_the_request_target(self) -> None:
        self.assertEqual(exchange.request_target("", "Run"), "/plimsoll.v1.SandboxService/Run")
        self.assertEqual(exchange.request_target("/a/b/", "Describe"), "/a/b/plimsoll.v1.SandboxService/Describe")
        for prefix, method in (("a", "Run"), ("/a b", "Run"), ("/café", "Run"), ("/a\r\n", "Run"), ("", "Run/../x"), ("", ""), ("", "Run\r\n"), ("", None), (None, "Run")):
            with self.subTest(prefix=prefix, method=method), self.assertRaises(RequestRefused):
                exchange.request_target(prefix, method)  # type: ignore[arg-type]


class Judge(unittest.TestCase):
    def answer(self, status: int = 200, body: bytes = b"{}", **headers: Any) -> exchange.Answer:
        fields: List[Tuple[bytes, bytes]] = [(b"content-type", b"application/json"), (REQUEST_ID_HEADER.lower().encode(), ID.encode())]
        for name, value in headers.items():
            key = name.replace("_", "-").lower().encode()
            fields = [f for f in fields if f[0] != key]
            for one in value if isinstance(value, list) else [value]:
                if one is not None:
                    fields.append((key, one.encode()))
        return exchange.Answer(status, tuple(fields), body)

    def test_a_bound_answer_is_its_message(self) -> None:
        message = exchange.judge(self.answer(body=b'{"sandbox":"wasm"}'), ID, "Describe", "DescribeResponse")
        self.assertEqual(message.get_str("sandbox"), "wasm")
        exchange.judge(self.answer(content_type="Application/JSON; charset=utf-8"), ID, "Describe", "DescribeResponse")

    def test_an_answer_without_exactly_this_id_is_bound_to_nothing(self) -> None:
        for ids in (None, "f" * 32, [ID, ID], ID + "0", ID.upper(), [ID, "f" * 32]):
            with self.subTest(ids=ids):
                with self.assertRaises(AnswerNotBoundError) as unbound:
                    exchange.judge(self.answer(plimsoll_request_id=ids), ID, "Run", "RunResponse")
                self.assertIsNone(unbound.exception.not_dispatched)
                with self.assertRaises(PlimsollError) as error:
                    exchange.judge(self.answer(503, b'{"code":"unavailable","message":"full"}', plimsoll_request_id=ids, plimsoll_not_dispatched="capacity"), ID, "Run", "RunResponse")
                self.assertTrue(error.exception.answer_not_bound)
                self.assertIsNone(error.exception.not_dispatched, "an unbound answer's mark is not believed")

    def test_a_bound_error_answer_keeps_its_mark(self) -> None:
        with self.assertRaises(PlimsollError) as error:
            exchange.judge(self.answer(503, b'{"code":"unavailable","message":"full"}', plimsoll_not_dispatched="capacity"), ID, "Run", "RunResponse")
        self.assertEqual((error.exception.not_dispatched, error.exception.http_status, error.exception.code), ("capacity", 503, "unavailable"))
        self.assertEqual(NOT_DISPATCHED_HEADER, "Plimsoll-Not-Dispatched")
        for marks in (["capacity", "capacity"], "nothing-known", None):
            with self.subTest(marks=marks), self.assertRaises(PlimsollError) as error:
                exchange.judge(self.answer(503, b"busy", plimsoll_not_dispatched=marks), ID, "Run", "RunResponse")
            self.assertIsNone(error.exception.not_dispatched)

    def test_a_bound_answer_that_is_no_json_message(self) -> None:
        for answer in (self.answer(content_type="text/html"), self.answer(content_type=None), self.answer(body=b"<html>"), self.answer(body=b""), self.answer(content_type=["application/json", "text/html"])):
            with self.assertRaises(MalformedResponseError) as malformed:
                exchange.judge(answer, ID, "Run", "RunResponse")
            self.assertIsNone(malformed.exception.not_dispatched)

    def test_header_values_are_read_as_received(self) -> None:
        answer = exchange.Answer(200, ((b"x-note", b"caf\xe9"), (b"x-note", b"two")), b"")
        self.assertEqual(answer.values("X-Note"), ["café", "two"])
        self.assertEqual(answer.values("absent"), [])


class SelfCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(self.reset, exchange._check_done, exchange._check_failed)

    @staticmethod
    def reset(done: bool = False, failed: Optional[exchange.SelfCheckFailed] = None) -> None:
        exchange._check_done, exchange._check_failed = done, failed

    def test_the_installed_h11_passes(self) -> None:
        self.reset()
        exchange.self_check()
        self.assertTrue(exchange._check_done)
        exchange.self_check()

    def test_its_answers_are_cases_of_the_suite(self) -> None:
        by = raw_answers.by_name(raw_answers.load())
        self.assertGreaterEqual(len(exchange.SELF_CHECK), 12)
        for name, raw, closes, verdict, status, digest in exchange.SELF_CHECK:
            with self.subTest(case=name):
                case = by[name]
                self.assertIsNone(case.caps)
                self.assertEqual(raw, b"".join(case.raw()))
                want = case.expected("eof" if closes else "open", reader=True)
                self.assertEqual(case.expected("eof").line(), want.line(), "the self-check takes no case the reader is known to read otherwise")
                self.assertEqual((verdict, status, digest), (want.verdict, want.status, hashlib.sha256(want.body).hexdigest() if want.verdict == "answer" else ""))
        self.assertEqual(len({name for name, *_ in exchange.SELF_CHECK}), len(exchange.SELF_CHECK))

    def test_an_h11_that_reads_one_answer_otherwise_stops_every_call(self) -> None:
        name, raw, closes, verdict, status, digest = exchange.SELF_CHECK[5]
        self.assertEqual((name, verdict), ("both-length-and-chunked", "malformed"))

        class Lenient(AnswerReader):
            """A reader over an h11 that lets Transfer-Encoding win over Content-Length."""

            def _check_head(self, head: Any) -> None:
                pass

        self.reset()
        with patch.object(exchange, "AnswerReader", Lenient):
            with self.assertRaises(exchange.SelfCheckFailed) as failed:
                exchange.self_check()
        text = str(failed.exception)
        self.assertIn(exchange.H11_VERSION, text)
        self.assertIn(name, text)
        self.assertIn("no request is sent", text)
        # It stays failed for the life of the process, with the true reader back.
        with self.assertRaises(exchange.SelfCheckFailed) as again:
            exchange.self_check()
        self.assertEqual(str(again.exception), text)

    def test_a_failed_self_check_keeps_no_callers_frames(self) -> None:
        # The failure is raised afresh at each call. Raising the kept one again would add
        # each caller's frames to its traceback: a transport's frame holds the request it
        # did not send, so every failed call would keep its request for the life of the process.
        self.reset(True, exchange.SelfCheckFailed("plimsoll: the installed h11 (x) reads ...; no request is sent"))

        def caller(request: bytes) -> exchange.SelfCheckFailed:
            try:
                exchange.self_check()
            except exchange.SelfCheckFailed as e:
                return e
            raise AssertionError("the self-check passed")

        raised = [caller(b"x" * 1000) for _ in range(3)]
        self.assertEqual({len(traceback.extract_tb(e.__traceback__)) for e in raised}, {2})
        self.assertIsNone(exchange._check_failed.__traceback__)  # type: ignore[union-attr]

    def test_an_h11_that_raises_stops_every_call(self) -> None:
        self.reset()
        with patch.object(exchange, "read_whole", side_effect=KeyError("gone")):
            with self.assertRaises(exchange.SelfCheckFailed) as failed:
                exchange.self_check()
        self.assertIn("KeyError", str(failed.exception))

    def test_the_gate_runs_the_release_it_pins(self) -> None:
        locked = os.environ.get("PLIMSOLL_H11_LOCKED", "")
        print(f"\nh11 {h11.__version__}; the gate pins {locked or 'nothing here (run outside the gate)'}; the client is tested with {exchange.TESTED_H11}")
        self.assertEqual(exchange.H11_VERSION, h11.__version__)
        if locked and locked != "newest":
            self.assertEqual(h11.__version__, locked, "the environment holds another h11 than gate-requirements.txt pins")
            self.assertEqual(exchange.TESTED_H11, locked, "TESTED_H11 names another release than gate-requirements.txt pins")

    def test_how_long_it_takes(self) -> None:
        self.reset()
        start = time.perf_counter()
        exchange.self_check()
        first = time.perf_counter() - start
        start = time.perf_counter()
        exchange.self_check()
        print(f"\nself-check: {first * 1000:.2f} ms the first time, {(time.perf_counter() - start) * 1e6:.1f} microseconds after")


class H11Facts(unittest.TestCase):
    """What the reader and the request writer rest on in h11, each run on the installed
    release: if one stops being true, this says which, before a refusal goes missing."""

    def conn(self, limit: int = 16384) -> h11.Connection:
        c = h11.Connection(h11.CLIENT, max_incomplete_event_size=limit)
        c.send(h11.Request(method="POST", target="/", headers=[("Host", "x"), ("Content-Length", "0")]))
        c.send(h11.EndOfMessage())
        return c

    def test_events_show_what_the_profile_checks(self) -> None:
        c = self.conn()
        c.receive_data(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: Chunked\r\nContent-Encoding: gzip\r\n\r\n")
        head = c.next_event()
        assert isinstance(head, h11.Response)
        self.assertEqual((head.http_version, head.status_code), (b"1.0", 200))
        self.assertEqual(list(head.headers), [(b"content-length", b"2"), (b"transfer-encoding", b"chunked"), (b"content-encoding", b"gzip")])
        c = self.conn()
        c.receive_data(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-After: 1\r\n\r\nNEXT")
        self.assertIsInstance(c.next_event(), h11.InformationalResponse)
        self.assertIsInstance(c.next_event(), h11.Response)
        data = c.next_event()
        assert isinstance(data, h11.Data)
        self.assertEqual(bytes(data.data), b"{}")
        end = c.next_event()
        assert isinstance(end, h11.EndOfMessage)
        self.assertEqual(list(end.headers), [(b"x-after", b"1")])
        self.assertEqual(c.trailing_data, (b"NEXT", False))

    def test_equal_lengths_arrive_as_one(self) -> None:
        for lengths in (b"Content-Length: 2\r\nContent-Length: 2\r\n", b"Content-Length: 2, 2\r\n"):
            c = self.conn()
            c.receive_data(b"HTTP/1.1 200 OK\r\n" + lengths + b"\r\n{}")
            head = c.next_event()
            assert isinstance(head, h11.Response)
            self.assertEqual(list(head.headers), [(b"content-length", b"2")])

    def test_the_unparsed_bytes_are_told_mid_message(self) -> None:
        # The reader's P2 rests on this: h11 says what it still holds of an unfinished
        # line, and holds nothing of a body it has handed over.
        c = self.conn()
        c.receive_data(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n5;ext")
        self.assertIsInstance(c.next_event(), h11.Response)
        self.assertIsInstance(c.next_event(), h11.Data)
        self.assertIs(c.next_event(), h11.NEED_DATA)
        self.assertEqual(c.trailing_data, (b"5;ext", False))
        c.receive_data(b"\r\nab")
        self.assertIsInstance(c.next_event(), h11.Data)
        self.assertIs(c.next_event(), h11.NEED_DATA)
        self.assertEqual(c.trailing_data, (b"", False))

    def test_an_unfinished_event_over_the_limit_is_refused(self) -> None:
        for sent in (b"HTTP/1.1 200 OK\r\nX: " + b"a" * 200, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=" + b"a" * 200, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: " + b"a" * 200):
            c = self.conn(limit=100)
            c.receive_data(sent)
            with self.assertRaises(h11.RemoteProtocolError):
                while c.next_event() is not h11.NEED_DATA:
                    pass

    def test_the_writer_refuses_what_would_split_a_request(self) -> None:
        for bad in ("a\r\nb", "a\nb", "a\rb", "a\x00b"):
            with self.subTest(value=bad):
                with self.assertRaises(h11.LocalProtocolError):
                    h11.Request(method="POST", target="/", headers=[("Host", "x"), ("X-Value", bad)])
                with self.assertRaises(h11.LocalProtocolError):
                    h11.Request(method="POST", target="/" + bad, headers=[("Host", "x")])
                with self.assertRaises(h11.LocalProtocolError):
                    h11.Request(method="POST", target="/", headers=[("Host", "x"), ("X-" + bad, "v")])
        with self.assertRaises(UnicodeEncodeError):
            h11.Request(method="POST", target="/", headers=[("Host", "x"), ("X-Value", "café")])
        with self.assertRaises(h11.LocalProtocolError):
            h11.Request(method="POST", target="/", headers=[("X-No-Host", "x")])
        c = h11.Connection(h11.CLIENT)
        c.send(h11.Request(method="POST", target="/", headers=[("Host", "x"), ("Content-Length", "1")]))
        with self.assertRaises(h11.LocalProtocolError):
            c.send(h11.Data(data=b"two"))


# --- generated answers ---------------------------------------------------------------

ATOMS: Sequence[bytes] = (
    b"\r\n", b"\n", b"\r", b" ", b"\t", b":", b";", b",", b"0", b"1", b"2", b"a", b"F", b"\x00", b"\x01", b"\x0b", b"\x7f", b"\xff", b"=", b'"', b"\\",
    b"Content-Length: 2\r\n", b"Content-Length: 3\r\n", b"Transfer-Encoding: chunked\r\n", b"0\r\n\r\n", b"2\r\n{}\r\n", b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\n", b"Content-Encoding: gzip\r\n", b"Content-Encoding: identity\r\n", b" 2", b";x", b"; x = y", b';x="q"', b"X: y\r\n",
    b"\r\n\r\n", b"chunked", b"HTTP/1.0", b"204", b"304", b"99999999999999999999", b"000000000000000000002",
)  # fmt: skip
CAPS: Sequence[Tuple[int, int, int]] = ((64, 512, 16384), (64, 512, 160), (4096, 4096, 16384), (2, 300, 200), (300, 400, 130), (64, 200, 16384), (40, 150, 16384))


def mutate(rng: random.Random, seeds: Sequence[bytes], data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 2, 3, 5))):
        op = rng.randrange(8)
        at = rng.randrange(len(out) + 1)
        if op == 0 and out:
            del out[rng.randrange(len(out))]
        elif op == 1:
            out[at:at] = rng.choice(ATOMS)
        elif op == 2 and out:
            out[rng.randrange(len(out))] = rng.randrange(256)
        elif op == 3:
            del out[at:]
        elif op == 4:
            other = rng.choice(seeds)
            a = rng.randrange(len(other) + 1)
            out[at:at] = other[a : rng.randrange(a, len(other) + 1)]
        elif op == 5 and out:
            a = rng.randrange(len(out))
            out[at:at] = out[a : a + rng.randrange(1, 40)]
        elif op == 6 and out:
            a = rng.randrange(len(out))
            del out[a : a + rng.randrange(1, 12)]
        elif op == 7:
            out[at:at] = rng.choice((b"a", b"1", b" ", b"\r\n")) * rng.choice((1, 7, 30, 64, 65, 130, 300))
    return bytes(out)


def compose(rng: random.Random) -> bytes:
    """An answer put together from the grammar's parts, most of them right and any of
    them, now and then, a near miss: a version, a status, line ends, the framing fields
    in every combination, chunks with their sizes, extensions and ends written many
    ways, and what follows the message."""
    eol = lambda: rng.choice((b"\r\n",) * 40 + (b"\n", b"\n", b"\r", b"\r\r\n"))  # noqa: E731
    version = rng.choice((b"HTTP/1.1",) * 25 + (b"HTTP/1.0", b"HTTP/2.0", b"http/1.1", b"HTTP/1.10", b"HTTP/1.1 "))
    status = rng.choice((b"200",) * 20 + (b"503", b"204", b"205", b"304", b"100", b"103", b"099", b"600", b"20", b"2000"))
    reason = rng.choice((b" OK",) * 10 + (b"", b" ", b" Not\tQuite", b" \x01", b" caf\xe9"))
    body = rng.choice((b"{}", b"{}", b"", b'{"a":1}', b"x" * 70, b"\r\n", b"0\r\n\r\n"))
    framing = rng.choice(("length",) * 5 + ("chunked",) * 7 + ("both", "neither", "length-twice", "coding-twice"))
    fields = [b"Content-Type: application/json", b"X-Note: a" + rng.choice((b"",) * 8 + (eol() + b" b", b" \t", b"\x7f", b"\x0b", b" :"))]
    if framing in ("length", "both", "length-twice"):
        n = len(body) + rng.choice((0,) * 16 + (1, -1, 60))
        text = rng.choice((b"%d",) * 12 + (b"+%d", b"0%d", b" %d ", b"%d, %d", b"%d,", b"%dx", b"00000000000000000000%d")).replace(b"%d", b"%d" % n)
        fields.append(rng.choice((b"Content-Length",) * 6 + (b"content-length", b"Content-Length ")) + b": " + text)
        if framing == "length-twice":
            fields.append(b"Content-Length: %d" % (n + rng.choice((0, 0, 1))))
    if framing in ("chunked", "both", "coding-twice"):
        coding = rng.choice((b"chunked",) * 16 + (b"Chunked", b"chunked ", b"gzip, chunked", b"chunked, chunked", b"identity", b"gzip"))
        fields.append(b"Transfer-Encoding: " + coding)
        if framing == "coding-twice":
            fields.append(b"Transfer-Encoding: chunked")
    if rng.random() < 0.1:
        fields.append(rng.choice((b"Content-Encoding: gzip", b"Content-Encoding: identity", b"Content-Encoding: identity, gzip", b"NoColon", b": empty", b"X-Long: " + b"a" * 150)))
    rng.shuffle(fields)
    out = bytearray(version + b" " + status + reason + eol())
    for field in fields:
        out += field + eol()
    out += eol()
    if framing in ("chunked", "both", "coding-twice"):
        at = 0
        while at < len(body):
            size = rng.randrange(1, len(body) - at + 1)
            digits = rng.choice((b"%x",) * 8 + (b"%X", b"0%x", b"000000000000000000000%x", b" %x", b"0x%x")) % size
            ext = rng.choice((b"",) * 16 + (b";x", b";x=y", b' ;x="q r"', b" ", b";", b";\x01=", b"; x = y", b";x\ny"))
            end = rng.choice((b"\r\n",) * 30 + (b"\n", b"ab", b"\r", b""))
            out += digits + ext + rng.choice((b"\r\n",) * 30 + (b"\n",)) + body[at : at + size] + end
            at += size
        out += rng.choice((b"0",) * 8 + (b"00", b"0;x", b"0 "))
        out += rng.choice((b"\r\n\r\n",) * 14 + (b"\r\n\n", b"\r\n", b"\r\nX-After: 1\r\n\r\n", b"\n\n", b"\r\n\r", b""))
    else:
        out += body
    out += rng.choice((b"",) * 14 + (b"JUNK", b"\r\n", b"HTTP/1.1 200 OK\r\n"))
    return bytes(out)


class Generated(unittest.TestCase):
    """Answers made from the grammar's parts or by damaging the cases, at random, each
    read three ways. What must
hold of every one: the reader and the second reading agree; an accepted answer is
    never one the grammar reads as a different answer; the limits hold; a refusal
    names its rule and is final; and how the bytes arrive changes nothing but P9."""

    ROUNDS = int(os.environ.get("PLIMSOLL_EXCHANGE_ROUNDS", "3000"))
    SEED = int(os.environ.get("PLIMSOLL_EXCHANGE_SEED", "20261202"))

    def through(self, raw: bytes, closes: bool, caps: Tuple[int, int, int], reads: Sequence[bytes]) -> Tuple[strict.Verdict, Optional[str]]:
        reader = AnswerReader(max_body=caps[0], raw_margin=caps[1], max_incomplete_event=caps[2])
        try:
            answer = None
            for piece in reads:
                answer = reader.feed(piece)
                if answer is not None:
                    break
            if answer is None and closes:
                reader.end_of_input()
        except AnswerRefused as refused:
            self.assertIn(refused.rule, RULES)
            self.assertIn(refused.verdict, REFUSALS)
            self.assertLessEqual(reader.raw_bytes, caps[0] + caps[1])
            for again in (lambda: reader.feed(b"x"), reader.end_of_input):
                with self.assertRaises(AnswerRefused) as later:
                    again()
                self.assertIs(later.exception, refused)
            return (refused.verdict, 0, b""), refused.rule
        self.assertLessEqual(reader.raw_bytes, caps[0] + caps[1])
        if answer is None:
            return ("waits", 0, b""), None
        self.assertLessEqual(len(answer.body), caps[0])
        with self.assertRaises(RuntimeError):
            reader.feed(b"x")
        return ("answer", answer.status, answer.body), None

    def test_generated_answers(self) -> None:
        rng = random.Random(self.SEED)
        seeds = [b"".join(c.raw()) + c.late_bytes() for c in raw_answers.load() if sum(len(p) for p in c.raw()) < 2000]
        counts: Dict[str, int] = {}
        slowest = 0.0
        for n in range(self.ROUNDS):
            # A third each: a case damaged, an answer composed, a composed answer damaged.
            raw = rng.choice(seeds) if n % 3 == 0 else compose(rng)
            if n % 3 != 1:
                raw = mutate(rng, seeds, raw)
            closes = rng.random() < 0.5
            caps = rng.choice(CAPS)
            limits = {"max_body": caps[0], "margin": caps[1], "event_cap": caps[2]}
            where = f"round {n} of seed {self.SEED}: {raw!r} closes={closes} caps={caps}"
            start = time.perf_counter()
            got, rule = self.through(raw, closes, caps, [raw] if raw else [])
            slowest = max(slowest, time.perf_counter() - start)
            counts[got[0]] = counts.get(got[0], 0) + 1
            self.assertEqual(got, strict.read(raw, closes, tolerances=strict.ALL, **limits), where)
            if got[0] == "answer":
                by_grammar = strict.read(raw, closes, **limits)
                self.assertIn(by_grammar, (got, strict.MALFORMED), "an accepted answer the grammar reads as another: " + where)
            cuts = sorted(rng.sample(range(len(raw) + 1), min(len(raw) + 1, rng.randrange(1, 6))))
            for reads in ([raw[i : i + 1] for i in range(len(raw))], [raw[a:b] for a, b in zip([0] + cuts, cuts + [len(raw)]) if a != b]):
                other, other_rule = self.through(raw, closes, caps, reads)
                if rule == "P9" and other[0] == "answer":
                    continue  # the bytes after the end came in a later read, which is never made
                self.assertEqual((other, other_rule), (got, rule), f"{len(reads)} reads: " + where)
        print(f"\ngenerated answers: {self.ROUNDS} of seed {self.SEED}, each read three ways: {counts}; slowest whole read {slowest * 1000:.2f} ms")
        self.assertGreater(counts.get("answer", 0), self.ROUNDS // 100, "the generator makes too few answers to say anything of acceptance")

    def test_each_departure_from_the_grammar_is_a_recorded_case(self) -> None:
        by = raw_answers.by_name(raw_answers.load())
        limits = {"max_body": MAX_RESPONSE_BYTES, "margin": exchange.RAW_MARGIN, "event_cap": exchange.MAX_INCOMPLETE_EVENT}
        for tolerance, (name, way) in strict.TOLERANCES.items():
            with self.subTest(tolerance=tolerance):
                case = by[name]
                raw = b"".join(case.raw())
                for end in case.ends():
                    closes = end == "eof"
                    clause, reader = case.expected(end), case.expected(end, reader=True)
                    self.assertEqual(strict.read(raw, closes, **limits)[0], clause.verdict, "the grammar's reading is the clause's")
                    self.assertEqual(strict.read(raw, closes, tolerances=frozenset({tolerance}), **limits)[0], reader.verdict, "this departure alone is the reader's")
                self.assertEqual(way, "accepts" if case.expected("eof", reader=True).verdict == "answer" else "refuses")


if __name__ == "__main__":
    unittest.main()
