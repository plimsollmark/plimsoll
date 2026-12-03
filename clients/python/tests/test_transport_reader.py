"""The transport around the exchange's reader (plimsoll_client/_exchange.py), against
raw loopback sockets: what is refused before anything is sent and how it is marked,
what the deadline and a cancel do to a read, what a daemon that refuses a large request
before it has read it leaves the caller with, and the 32 MiB limit at its edge.

Every raw-answer case through the transport is test_raw_answers_transport.py's; the
cancel handle at each stage of an exchange is test_cancel.py's.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from plimsoll_client import MAX_RESPONSE_BYTES, _transport
from plimsoll_client import _exchange as exchange
from plimsoll_client._exchange import AnswerReader
from plimsoll_client._transport import CancelHandle, Transport, _Exchange
from plimsoll_client.errors import (
    PlimsollError,
    RequestCanceledError,
    RequestTimeoutError,
    ResponseTooLargeError,
    TransportError,
)

SRC = Path(_transport.__file__).resolve().parent.parent
"""The source tree the package under test was imported from, for the tests that start a
fresh interpreter."""

PROMPT = 1.5
"""Seconds an exchange that is cut may take to return. The cut is a socket shutdown and
a thread waking, milliseconds; an exchange that waited for its peer instead would wait
for the peer's own end, which every peer here puts far later."""

TIMES = 20


class Peer:
    """A loopback peer for one or more requests. ``serve(conn, head, request_id)`` is
    given each connection once the request's head has arrived; it reads the rest of
    the request or not, as the test needs."""

    def __init__(self, serve: Callable[[socket.socket, bytes, bytes], None]) -> None:
        self.serve = serve
        self.connections = 0
        self.received = 0  # bytes of requests' heads read, over every connection
        self.failures: List[BaseException] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._listener.getsockname()[1]}"
        self._threads: List[threading.Thread] = []
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def close(self) -> None:
        """Stops accepting and waits for every connection's thread, so what a test
        reads of the peer afterwards is final."""
        try:
            self._listener.shutdown(socket.SHUT_RDWR)  # wakes the accept; closing alone does not
        except OSError:
            pass
        self._listener.close()
        self._acceptor.join(30)
        for t in self._threads:
            t.join(30)

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            t = threading.Thread(target=self._one, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    def _one(self, conn: socket.socket) -> None:
        try:
            with conn:
                conn.settimeout(30)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                head = b""
                while b"\r\n\r\n" not in head:
                    more = conn.recv(65536)
                    if not more:
                        return
                    self.received += len(more)
                    head += more
                found = re.search(rb"(?i)\r\nplimsoll-request-id: ([0-9a-f]{32})\r\n", head)
                self.serve(conn, head, found.group(1) if found else b"")
        except OSError:
            pass  # the caller left; what it was given is the test's to judge
        except BaseException as e:
            self.failures.append(e)


def read_request(conn: socket.socket, head: bytes) -> None:
    """The rest of the request's body, by its stated length."""
    top, _, body = head.partition(b"\r\n\r\n")
    length = int(re.search(rb"(?i)\r\ncontent-length: ([0-9]+)", top).group(1))  # type: ignore[union-attr]
    while len(body) < length:
        body += conn.recv(1 << 20)


def ok(request_id: bytes, framing: bytes) -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: " + request_id + b"\r\n" + framing + b"\r\n\r\n"


def until_the_caller_leaves(conn: socket.socket) -> None:
    try:
        while conn.recv(65536):
            pass
    except OSError:
        pass


def outcome(call: Callable[[], Any]) -> Tuple[str, Optional[str], str]:
    """The class of what a call raised (``result`` for none), its mark, its words."""
    try:
        call()
    except PlimsollError as e:
        return type(e).__name__, e.not_dispatched, str(e)
    return "result", None, ""


class BeforeAnythingIsSent(unittest.TestCase):
    """A call that fails before a socket exists is marked not dispatched, and the peer
    sees no connection."""

    def setUp(self) -> None:
        self.peer = Peer(lambda conn, head, rid: None)
        self.addCleanup(self.peer.close)
        self.addCleanup(self.assert_nothing_arrived)

    def assert_nothing_arrived(self) -> None:
        self.assertEqual(self.peer.connections, 0, "a call refused before it was sent connected to the daemon")

    def test_an_installed_h11_that_fails_the_self_check_stops_the_call_marked(self) -> None:
        self.addCleanup(lambda done=exchange._check_done, failed=exchange._check_failed: setattr(exchange, "_check_done", done) or setattr(exchange, "_check_failed", failed))

        class Lenient(AnswerReader):
            """A reader over an h11 that lets Transfer-Encoding win over Content-Length."""

            def _check_head(self, head: Any) -> None:
                pass

        exchange._check_done, exchange._check_failed = False, None
        transport = Transport(self.peer.url, "secret-token", 30, None)
        with patch.object(exchange, "AnswerReader", Lenient):
            first = outcome(lambda: transport.call("Run", {}, "RunResponse"))
        # It stays failed for the life of the process, with the true reader back.
        second = outcome(lambda: transport.call("Describe", {}, "DescribeResponse"))
        for kind, mark, words in (first, second):
            self.assertEqual((kind, mark), ("TransportError", "environment"))
            self.assertIn(f"the installed h11 ({exchange.H11_VERSION})", words)
            self.assertIn("both-length-and-chunked", words)
            self.assertIn("nothing was sent", words)
            self.assertNotIn("secret-token", words)

    def test_a_cancelled_handle_is_still_a_cancel(self) -> None:
        handle = CancelHandle()
        handle.cancel()
        with self.assertRaises(RequestCanceledError) as cm:
            Transport(self.peer.url, None, 30, None).call("Run", {}, "RunResponse", handle)
        self.assertEqual(cm.exception.not_dispatched, "request")

    def test_a_request_that_cannot_be_written_is_marked_and_nothing_is_looked_up(self) -> None:
        port = self.peer.url.rsplit(":", 1)[1]
        looked_up: List[Any] = []
        real = socket.getaddrinfo

        def lookup(*args: Any, **kwargs: Any) -> Any:
            looked_up.append(args)
            return real(*args, **kwargs)

        with patch("socket.getaddrinfo", lookup):
            for url, token, names in (
                (f"http://ex(ample:{port}", "secret-token", "host"),  # a host no Host field is written for
                (self.peer.url, "secret token", "token"),  # a token with a space; Client refuses it at construction
                (self.peer.url, "secret\r\nX-Injected: 1", "token"),
                (self.peer.url + "/a b", "secret-token", "path"),
            ):
                with self.subTest(url=url, token=token):
                    kind, mark, words = outcome(lambda: Transport(url, token, 30, None).call("Run", {}, "RunResponse"))
                    self.assertEqual((kind, mark), ("TransportError", "environment"))
                    self.assertIn("nothing was sent", words)
                    self.assertIn(names, words)
                    self.assertNotIn("secret", words)
                    self.assertNotIn("X-Injected", words)
        self.assertEqual(looked_up, [], "a request that cannot be written reached the resolver")

    def in_a_python_without_h11(self, program: str) -> Dict[str, Any]:
        """Runs program in a fresh interpreter where importing h11 fails, as on a
        python3 with nothing installed; its last line of output, as JSON."""
        prelude = f"import sys, json; sys.path.insert(0, {str(SRC)!r}); sys.modules['h11'] = None\n"
        done = subprocess.run([sys.executable, "-I", "-c", prelude + program], capture_output=True, text=True, timeout=60, env={"PATH": os.environ.get("PATH", "")})
        self.assertEqual(done.returncode, 0, done.stderr)
        found: Dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
        return found

    def test_the_package_imports_without_h11_and_its_first_call_is_refused_marked(self) -> None:
        got = self.in_a_python_without_h11(
            "import plimsoll_client, plimsoll_client.tripwire, plimsoll_client.aio, plimsoll_client.workspace, plimsoll_client.execution\n"
            "from plimsoll_client import Client, PlimsollError\n"
            f"c = Client({self.peer.url!r}, token='secret-token')\n"
            "out = []\n"
            "for _ in range(2):\n"
            "    try:\n"
            "        c.describe()\n"
            "        out.append('result')\n"
            "    except PlimsollError as e:\n"
            "        out.append([type(e).__name__, e.not_dispatched, str(e)])\n"
            "print(json.dumps({'out': out}))\n"
        )
        for kind, mark, words in got["out"]:
            self.assertEqual((kind, mark), ("TransportError", "environment"))
            self.assertIn("h11>=0.16.0", words)
            self.assertIn("nothing was sent", words)
            self.assertNotIn("secret-token", words)

    def test_h11_is_loaded_at_the_first_call_and_not_with_the_package(self) -> None:
        program = (
            "import plimsoll_client, plimsoll_client.tripwire\n"
            "before = sorted(m for m in sys.modules if m == 'h11' or m.startswith('h11.') or m == 'plimsoll_client._exchange')\n"
            "print(json.dumps({'before': before}))\n"
        )
        prelude = f"import sys, json; sys.path.insert(0, {str(SRC)!r})\n"
        done = subprocess.run([sys.executable, "-c", prelude + program], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), {"before": []}, "importing the package loaded h11")


class BeforeTheFirstByte(unittest.TestCase):
    """An abort that comes once the connection is made and before the request's first
    byte: the daemon is connected to and sent nothing, and the error says so."""

    def call(self, after_open: Callable[[], None], timeout: float = 30.0, cancel: Optional[CancelHandle] = None) -> Tuple[Tuple[str, Optional[str], str], Peer]:
        peer = Peer(lambda conn, head, rid: None)
        self.addCleanup(peer.close)
        real = Transport._open

        def open_then(transport: Transport, ex: _Exchange, deadline: float) -> socket.socket:
            sock = real(transport, ex, deadline)
            # The peer's thread accepts the connection before the abort, so what it counts
            # afterwards is what reached it, not a connection it never took.
            until = time.monotonic() + 10
            while peer.connections < 1 and time.monotonic() < until:
                time.sleep(0.001)  # polling the peer's own counter; it moves in microseconds
            after_open()
            return sock

        with patch.object(Transport, "_open", open_then):
            got = outcome(lambda: Transport(peer.url, None, timeout, None).call("Run", {}, "RunResponse", cancel))
        peer.close()  # its thread has read whatever was sent
        self.assertEqual(peer.failures, [])
        return got, peer

    def test_a_cancel_between_the_connect_and_the_first_byte_sends_nothing_and_says_so(self) -> None:
        handle = CancelHandle()
        (kind, mark, _), peer = self.call(handle.cancel, cancel=handle)
        self.assertEqual((kind, mark), ("RequestCanceledError", "request"))
        self.assertEqual((peer.connections, peer.received), (1, 0))

    def test_the_deadline_between_the_connect_and_the_first_byte_sends_nothing_and_says_so(self) -> None:
        def outlast_the_deadline() -> None:
            # The wait is the thing under test: an open that takes longer than the request timeout.
            time.sleep(0.6)

        (kind, mark, words), peer = self.call(outlast_the_deadline, timeout=0.2)
        self.assertEqual((kind, mark), ("RequestTimeoutError", "environment"))
        self.assertIn("nothing was sent", words)
        self.assertEqual((peer.connections, peer.received), (1, 0))


class ReadUnderAnAbort(unittest.TestCase):
    """``_read`` on a socket pair: what an abort (the deadline's or a cancel's) makes of
    the bytes that had and had not arrived."""

    ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"

    def pair(self) -> Tuple[socket.socket, socket.socket, _Exchange]:
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        ex = _Exchange()
        self.assertTrue(ex.bind(ours))
        return ours, theirs, ex

    def test_a_whole_answer_that_had_arrived_is_the_answer_after_an_abort(self) -> None:
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER)
        ex.abort()  # shuts the socket down: the next read sees what had arrived, then the end
        answer = _transport._read(ours, ex, time.monotonic() + 30)
        self.assertEqual((answer.status, answer.body), (200, b"{}"))

    def test_an_answer_cut_by_an_abort_is_the_aborts_and_not_the_daemons_cutting_it_short(self) -> None:
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER[:-1])
        ex.abort()
        with self.assertRaises(TimeoutError):
            _transport._read(ours, ex, time.monotonic() + 30)

    def test_the_peer_closing_before_the_end_is_refused_as_cut_short(self) -> None:
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER[:-1])
        theirs.shutdown(socket.SHUT_WR)
        with self.assertRaises(exchange.AnswerRefused) as cm:
            _transport._read(ours, ex, time.monotonic() + 30)
        self.assertEqual((cm.exception.rule, cm.exception.verdict), ("P11", "cut-short"))

    def test_a_deadline_already_passed_reads_nothing(self) -> None:
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER)
        with self.assertRaises(TimeoutError):
            _transport._read(ours, ex, time.monotonic() - 1)

    def test_nothing_after_the_answer_is_read(self) -> None:
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER)
        answer = _transport._read(ours, ex, time.monotonic() + 30)
        theirs.sendall(b"LATER")
        self.assertEqual(answer.body, b"{}")
        self.assertEqual(ours.recv(16), b"LATER", "the transport read past the end of the answer")

    def test_bytes_that_follow_the_answer_soon_after_are_left_unread(self) -> None:
        # The peer sends more 20 ms after the answer, while _read could still be reading:
        # a transport that took one more read after the whole answer would take them.
        ours, theirs, ex = self.pair()
        theirs.sendall(self.ANSWER)

        def later() -> None:
            time.sleep(0.02)  # the gap after the answer is the thing under test
            theirs.sendall(b"LATER")

        sender = threading.Thread(target=later, daemon=True)
        sender.start()
        answer = _transport._read(ours, ex, time.monotonic() + 30)
        sender.join(30)
        self.assertEqual(answer.body, b"{}")
        ours.settimeout(5)
        self.assertEqual(ours.recv(16), b"LATER", "the transport read past the end of the answer")


class Deadline(unittest.TestCase):
    """The request timeout bounds the whole exchange through the reader, whatever the
    peer does with its bytes."""

    def call(self, serve: Callable[[socket.socket, bytes, bytes], None], timeout: float, cancel: Optional[CancelHandle] = None) -> Tuple[Tuple[str, Optional[str], str], float]:
        peer = Peer(serve)
        self.addCleanup(peer.close)
        self.addCleanup(lambda: self.assertEqual(peer.failures, []))
        start = time.monotonic()
        got = outcome(lambda: Transport(peer.url, None, timeout, None).call("Run", {}, "RunResponse", cancel))
        return got, time.monotonic() - start

    @staticmethod
    def drip(pieces: Callable[[bytes], Any], every: float) -> Callable[[socket.socket, bytes, bytes], None]:
        """A peer that sends one piece, waits, sends the next, for as long as the caller stays."""

        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            for piece in pieces(request_id):
                conn.sendall(piece)
                # Paced on purpose: the peer under test is one that is slow, and the wait is its slowness.
                time.sleep(every)

        return serve

    def test_one_byte_chunks_forever_end_at_the_deadline(self) -> None:
        def pieces(request_id: bytes) -> Any:
            yield ok(request_id, b"Transfer-Encoding: chunked")
            while True:
                yield b"1\r\n \r\n"

        (kind, mark, _), took = self.call(self.drip(pieces, 0.02), 0.5)
        self.assertEqual((kind, mark), ("RequestTimeoutError", None))
        self.assertLess(took, 0.5 + PROMPT)

    def test_a_header_block_that_never_ends_ends_at_the_deadline(self) -> None:
        def pieces(request_id: bytes) -> Any:
            yield b"HTTP/1.1 200 OK\r\n"
            while True:
                yield b"X-Pad: a\r\n"

        (kind, mark, _), took = self.call(self.drip(pieces, 0.02), 0.5)
        self.assertEqual((kind, mark), ("RequestTimeoutError", None))
        self.assertLess(took, 0.5 + PROMPT)

    def test_a_peer_that_answers_whole_and_never_closes_is_answered_at_once(self) -> None:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            conn.sendall(ok(request_id, b"Content-Length: 2") + b"{}")
            until_the_caller_leaves(conn)

        (kind, _, _), took = self.call(serve, 30)
        self.assertEqual(kind, "result")
        self.assertLess(took, PROMPT)

    def test_a_failed_call_leaves_no_connection_open_while_its_error_is_kept(self) -> None:
        # A caller keeps the error it got, and the error's traceback keeps the call's
        # frames: the transport closes the socket itself, so the daemon sees the
        # connection end when the call returns, not when the error is let go.
        left = threading.Event()

        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbusy")
            until_the_caller_leaves(conn)
            left.set()

        peer = Peer(serve)
        self.addCleanup(peer.close)
        kept: List[BaseException] = []
        try:
            Transport(peer.url, None, 30, None).call("Run", {}, "RunResponse")
        except PlimsollError as e:
            kept.append(e)
        self.assertEqual(len(kept), 1)
        self.assertTrue(left.wait(PROMPT), "the connection stayed open while the caller held the call's error")
        self.assertIsNotNone(kept[0].__traceback__)

    def test_a_peer_that_stops_mid_body_and_never_closes_ends_at_the_deadline(self) -> None:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            conn.sendall(ok(request_id, b"Content-Length: 10") + b"{}")
            until_the_caller_leaves(conn)

        (kind, mark, _), took = self.call(serve, 0.5)
        self.assertEqual((kind, mark), ("RequestTimeoutError", None))
        self.assertLess(took, 0.5 + PROMPT)

    def test_the_deadline_counts_from_the_calls_start_through_a_blocked_write(self) -> None:
        # The connect takes 0.8 s of a 1 s timeout, and then the peer reads none of a
        # 16 MiB body, so the write blocks. The deadline's timer cuts the write at 1 s; a
        # socket timeout alone would give the write a whole second of its own.
        over = threading.Event()

        def never_read(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            over.wait(30)

        peer = Peer(never_read)
        self.addCleanup(peer.close)
        self.addCleanup(over.set)  # cleanups run last first: the peer lets go, then is closed
        real = Transport._open

        def slow_open(transport: Transport, ex: _Exchange, deadline: float) -> socket.socket:
            sock = real(transport, ex, deadline)
            time.sleep(0.8)  # a slow connect, as the test states
            return sock

        start = time.monotonic()
        with patch.object(Transport, "_open", slow_open):
            kind, mark, _ = outcome(lambda: Transport(peer.url, None, 1.0, None).call("Run", {"pad": "x" * (16 << 20)}, "RunResponse"))
        took = time.monotonic() - start
        self.assertEqual((kind, mark), ("RequestTimeoutError", None))
        self.assertLess(took, 1.5)

    def test_a_cancel_cuts_a_dripped_answer_at_once_unmarked(self) -> None:
        handle = CancelHandle()
        dripping = threading.Event()

        def pieces(request_id: bytes) -> Any:
            yield ok(request_id, b"Transfer-Encoding: chunked")
            while True:
                dripping.set()
                yield b"1\r\n \r\n"

        def cancel_once_dripping() -> None:
            dripping.wait(30)
            handle.cancel()

        threading.Thread(target=cancel_once_dripping, daemon=True).start()
        (kind, mark, words), took = self.call(self.drip(pieces, 0.02), 30, handle)
        self.assertEqual((kind, mark), ("RequestCanceledError", None))
        self.assertIn("may have received it", words)
        self.assertLess(took, PROMPT)


class EarlyRefusal(unittest.TestCase):
    """A daemon that refuses a request before it has read its body (a size limit needs
    no payload) answers while the client is still writing. The refusal, with its mark,
    reaches the caller when the daemon then closes; a peer that answers and then
    neither reads nor closes holds the call to its deadline, unmarked."""

    BODY = {"pad": "x" * (16 << 20)}  # far more than a loopback socket's buffers hold
    REFUSAL = json.dumps({"code": "resource_exhausted", "message": "the message is too large"}).encode()

    def refuse_then(self, then: Callable[[socket.socket], None], bound: bool = True) -> Callable[[socket.socket, bytes, bytes], None]:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            rid = request_id if bound else b"0" * 32
            conn.sendall(
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: " + rid
                + b"\r\nPlimsoll-Not-Dispatched: request\r\nContent-Length: %d\r\n\r\n" % len(self.REFUSAL) + self.REFUSAL
            )
            then(conn)

        return serve

    def every_time(self, serve: Callable[[socket.socket, bytes, bytes], None], timeout: float = 60, times: int = TIMES) -> List[Tuple[str, Optional[str], Optional[int]]]:
        peer = Peer(serve)
        self.addCleanup(peer.close)
        self.addCleanup(lambda: self.assertEqual(peer.failures, []))

        def one(_: int) -> Tuple[str, Optional[str], Optional[int]]:
            try:
                Transport(peer.url, None, timeout, None).call("Run", self.BODY, "RunResponse")
            except PlimsollError as e:
                return type(e).__name__, e.not_dispatched, e.http_status
            return "result", None, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(one, range(times)))

    @staticmethod
    def half_close_wait_close(conn: socket.socket) -> None:
        # What Go's HTTP server does after answering a request whose body it did not
        # read: it closes its write side, waits 500 ms, then closes (go1.26.11
        # net/http/server.go, rstAvoidanceDelay). The wait is that server's, stated here.
        conn.shutdown(socket.SHUT_WR)
        time.sleep(0.5)

    def test_a_refusal_then_a_half_close_and_a_close_reaches_the_caller_with_its_mark(self) -> None:
        self.assertEqual(self.every_time(self.refuse_then(self.half_close_wait_close)), [("InvalidRequestError", "request", 429)] * TIMES)

    def test_a_refusal_then_a_reset_at_once_reaches_the_caller_with_its_mark(self) -> None:
        # Closing with the request unread resets the connection. On Linux the answer that
        # arrived before the reset is still read; the outside-facts row
        # linux-reset-keeps-received-bytes says what that rests on.
        self.assertEqual(self.every_time(self.refuse_then(lambda conn: None)), [("InvalidRequestError", "request", 429)] * TIMES)

    def test_an_early_refusal_bound_to_another_request_keeps_no_mark(self) -> None:
        got = self.every_time(self.refuse_then(self.half_close_wait_close, bound=False), times=4)
        self.assertEqual({(kind, mark) for kind, mark, _ in got}, {("PlimsollError", None)})

    def test_a_cancel_during_the_write_is_a_cancel_whatever_answer_had_arrived(self) -> None:
        # The peer has answered and reads nothing, so the write is blocked when the cancel
        # comes. A write cut by a cancel is not read past: the caller asked to stop, and is
        # told the call may have run (no mark), as before the transport read with the reader.
        handle = CancelHandle()
        answered, over = threading.Event(), threading.Event()
        self.addCleanup(over.set)

        def then(conn: socket.socket) -> None:
            answered.set()
            over.wait(30)

        def cancel_once_answered() -> None:
            answered.wait(30)
            handle.cancel()

        peer = Peer(self.refuse_then(then))
        self.addCleanup(peer.close)
        threading.Thread(target=cancel_once_answered, daemon=True).start()
        start = time.monotonic()
        kind, mark, words = outcome(lambda: Transport(peer.url, None, 60, None).call("Run", self.BODY, "RunResponse", handle))
        over.set()
        self.assertEqual((kind, mark), ("RequestCanceledError", None))
        self.assertIn("may have received it", words)
        self.assertLess(time.monotonic() - start, PROMPT)

    def test_a_peer_that_answers_early_and_then_neither_reads_nor_closes_holds_the_call_to_its_deadline(self) -> None:
        # The sync transport reads only once its write has returned or failed. Here the
        # write never does either, so the refusal is not heard: a timeout with no mark,
        # which is the safe side (the caller is told the call may have run).
        over = threading.Event()
        self.addCleanup(over.set)
        start = time.monotonic()
        got = self.every_time(self.refuse_then(lambda conn: over.wait(30)), timeout=0.7, times=2)
        over.set()
        self.assertEqual(got, [("RequestTimeoutError", None, None)] * 2)
        self.assertLess(time.monotonic() - start, 0.7 + PROMPT)


class CutShortHuntQuality119(unittest.TestCase):
    """hunt-quality-119 beyond the raw-answer cases (test_raw_answers_transport.py's
    CutShort holds the two shapes the finding names): an answer that ends before its
    framing says it does is refused as cut short with no mark, whatever the answer says
    it will do with the connection, and an error answer cut short keeps no mark that its
    header or its details would have stated whole. Each run 20 times."""

    MARKED = json.dumps({"code": "unimplemented", "message": "protocol 8", "details": [{"type": "plimsoll.v1.NotDispatched", "value": "CAM"}]}).encode()

    @staticmethod
    def answer(request_id: bytes, framing: bytes, body: bytes, status: bytes = b"200 OK", more: bytes = b"") -> bytes:
        return b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: " + request_id + b"\r\n" + more + framing + b"\r\n\r\n" + body

    def every_time(self, framing: bytes, body: bytes, status: bytes = b"200 OK", more: bytes = b"") -> List[Tuple[str, Optional[str], str]]:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            conn.sendall(self.answer(request_id, framing, body, status, more))
            conn.shutdown(socket.SHUT_WR)  # a clean close: the caller's read ends, it does not fail
            until_the_caller_leaves(conn)

        peer = Peer(serve)
        self.addCleanup(peer.close)
        self.addCleanup(lambda: self.assertEqual(peer.failures, []))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(lambda _: outcome(lambda: Transport(peer.url, None, 30, None).call("Describe", {}, "DescribeResponse")), range(TIMES)))

    def assert_cut_short(self, got: List[Tuple[str, Optional[str], str]]) -> None:
        self.assertEqual({(kind, mark) for kind, mark, _ in got}, {("TransportError", None)})
        for _, _, words in got:
            self.assertIn("cut short", words)

    def test_an_answer_that_says_it_will_close_is_still_refused_when_cut_short(self) -> None:
        for name, framing, body in (
            ("stated length", b"Content-Length: 10", b"{}"),
            ("chunked, no final line", b"Transfer-Encoding: chunked", b"2\r\n{}\r\n0\r\n"),
        ):
            with self.subTest(name):
                self.assert_cut_short(self.every_time(framing, body, more=b"Connection: close\r\n"))

    def test_an_error_answer_cut_short_states_no_mark(self) -> None:
        for name, framing, body, status, more in (
            ("cut inside the JSON", b"Content-Length: %d" % len(self.MARKED), self.MARKED[:-20], b"501 Not Implemented", b""),
            ("a whole JSON error, short of its stated length", b"Content-Length: %d" % (len(self.MARKED) + 8), self.MARKED, b"501 Not Implemented", b""),
            ("marked by its header", b"Content-Length: 40", b"404 page", b"404 Not Found", b"Plimsoll-Not-Dispatched: unsupported\r\n"),
            ("chunked, marked by its header", b"Transfer-Encoding: chunked", b"8\r\n404 page\r\n0\r\n", b"404 Not Found", b"Plimsoll-Not-Dispatched: unsupported\r\n"),
        ):
            with self.subTest(name):
                self.assert_cut_short(self.every_time(framing, body, status, more))

    def test_the_same_error_answers_whole_keep_their_mark(self) -> None:
        # So the cut is what takes the mark away, not the stand-in.
        for framing, body, status, more, mark in (
            (b"Content-Length: %d" % len(self.MARKED), self.MARKED, b"501 Not Implemented", b"", "protocol"),
            (b"Content-Length: 8", b"404 page", b"404 Not Found", b"Plimsoll-Not-Dispatched: unsupported\r\n", "unsupported"),
            (b"Transfer-Encoding: chunked", b"8\r\n404 page\r\n0\r\n\r\n", b"404 Not Found", b"Plimsoll-Not-Dispatched: unsupported\r\n", "unsupported"),
        ):
            with self.subTest(mark=mark, framing=framing):
                self.assertEqual({got[1] for got in self.every_time(framing, body, status, more)}, {mark})


class AtTheLimit(unittest.TestCase):
    """The 32 MiB body limit through the transport, at its edge."""

    @staticmethod
    def body(size: int) -> bytes:
        return b'{"sandbox":"' + b"x" * (size - 14) + b'"}'

    def call(self, serve: Callable[[socket.socket, bytes, bytes], None]) -> Any:
        peer = Peer(serve)
        self.addCleanup(peer.close)
        self.addCleanup(lambda: self.assertEqual(peer.failures, []))
        return Transport(peer.url, None, 120, None).call("Describe", {}, "DescribeResponse")

    def stated(self, size: int) -> Callable[[socket.socket, bytes, bytes], None]:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            conn.sendall(ok(request_id, b"Content-Length: %d" % size) + self.body(size))

        return serve

    def chunked(self, size: int) -> Callable[[socket.socket, bytes, bytes], None]:
        def serve(conn: socket.socket, head: bytes, request_id: bytes) -> None:
            read_request(conn, head)
            body, step = self.body(size), 1 << 20
            framed = b"".join(b"%x\r\n" % len(body[i : i + step]) + body[i : i + step] + b"\r\n" for i in range(0, size, step))
            conn.sendall(ok(request_id, b"Transfer-Encoding: chunked") + framed + b"0\r\n\r\n")

        return serve

    def test_a_body_of_exactly_the_limit_is_read(self) -> None:
        self.assertEqual(len(self.body(MAX_RESPONSE_BYTES)), MAX_RESPONSE_BYTES)
        for name, serve in (("stated", self.stated(MAX_RESPONSE_BYTES)), ("chunked", self.chunked(MAX_RESPONSE_BYTES))):
            with self.subTest(name):
                self.assertEqual(len(self.call(serve).get_str("sandbox")), MAX_RESPONSE_BYTES - 14)

    def test_one_byte_over_the_limit_is_refused_unmarked(self) -> None:
        for name, serve in (("stated", self.stated(MAX_RESPONSE_BYTES + 1)), ("chunked", self.chunked(MAX_RESPONSE_BYTES + 1))):
            with self.subTest(name), self.assertRaises(ResponseTooLargeError) as cm:
                self.call(serve)
            self.assertIsNone(cm.exception.not_dispatched)

    def test_the_limit_is_the_one_the_package_states(self) -> None:
        reader = _transport._reader()
        self.assertEqual((MAX_RESPONSE_BYTES, reader._max_body, reader._raw_cap), (32 << 20, 32 << 20, (32 << 20) + (1 << 20)))


if __name__ == "__main__":
    unittest.main()
