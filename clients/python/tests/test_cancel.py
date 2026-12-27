"""CancelHandle against loopback servers: a request it stops before sending is marked
not dispatched and never arrives; one it cuts in flight (connecting, in the TLS
handshake, waiting for the answer) returns at once, marked only when no byte of the
request can have left; and the asyncio face cancels the request with the await.

The framework suites (frameworks/agno, frameworks/crewai) prove the same through each
framework's own async tool path against the real RPC handler."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
import select
import signal
import socket
import sys
import threading
import time
import unittest
from typing import Any, AsyncIterator, Callable, Dict, Iterator, List, Optional, Set, Tuple
from unittest.mock import patch

from plimsoll_client import (
    AsyncClient,
    AtCapacityError,
    CancelHandle,
    ChainError,
    Client,
    PlimsollError,
    RequestCanceledError,
    RequestTimeoutError,
    TransportError,
    Workspace,
    aio,
)
from plimsoll_client import _transport
from plimsoll_client._record import session_fingerprint

# Seconds a cut request may take to return. The work it stands for is a socket
# shutdown and a thread waking, so a real cut takes milliseconds; one that waits for
# its answer instead waits for the test's release or the request timeout, far longer.
PROMPT = 1.0


def wait_for(pred: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


async def reached(server: "Server", call: "asyncio.Future[Any]") -> None:
    """Waits until ``call`` is held at ``server``. One that ended first raises its error here, so
    a call refused before it is sent fails the test instead of holding it for ever."""
    while server.waiting == 0:
        if call.done():
            raise AssertionError(f"the call ended before it reached the server: {call.exception()!r}")
        await asyncio.sleep(0.005)


class Call(threading.Thread):
    """Runs fn in a thread and keeps what it returned or raised."""

    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__(daemon=True)
        self.fn = fn
        self.error: Optional[BaseException] = None
        self.result: Any = None

    def run(self) -> None:
        try:
            self.result = self.fn()
        except BaseException as e:  # kept for the test to assert on
            self.error = e


class Server:
    """A loopback HTTP/1.1 server. It answers each procedure with what the test set
    (``answers``, by procedure name), or, for a procedure in ``held``, reads the whole
    request and then waits until ``release`` is set, noting a client that hangs up."""

    def __init__(self) -> None:
        self.answers: Dict[str, Tuple[int, bytes]] = {}
        self.held: Set[str] = set()
        self.release = threading.Event()
        self._lock = threading.Lock()
        self.connections = 0
        self.requests: List[str] = []
        self.waiting = 0
        self.hung_up: List[str] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self.release.set()
        self.sock.close()

    def count(self, name: str) -> int:
        with self._lock:
            return self.requests.count(name)

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            f = conn.makefile("rb")
            line = f.readline()
            if not line:
                return
            name = line.split()[1].decode().rsplit("/", 1)[-1]
            length = 0
            rid = ""
            while True:
                header = f.readline()
                if header in (b"\r\n", b""):
                    break
                key, _, value = header.decode().partition(":")
                if key.strip().lower() == "content-length":
                    length = int(value)
                elif key.strip().lower() == "plimsoll-request-id":
                    rid = value.strip()
            f.read(length)
            with self._lock:
                self.requests.append(name)
            if name in self.held:
                with self._lock:
                    self.waiting += 1
                hung_up = self._hold(conn)
                with self._lock:
                    self.waiting -= 1
                    if hung_up:
                        self.hung_up.append(name)
                if hung_up:
                    return
            status, body = self.answers.get(name, (200, b"{}"))
            # Echoes the request ID, as the daemon does.
            head = (f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                    f"Plimsoll-Request-Id: {rid}\r\nConnection: close\r\n\r\n")
            try:
                conn.sendall(head.encode() + body)
            except OSError:
                pass

    def _hold(self, conn: socket.socket) -> bool:
        """Waits for the release; True when the client hung up first. The client
        sends nothing after its request, so readable means it closed its end."""
        while not self.release.is_set():
            readable, _, _ = select.select([conn], [], [], 0.01)
            if readable:
                try:
                    if not conn.recv(1):
                        return True
                except OSError:
                    return True
        return False


def describe_answer() -> Tuple[int, bytes]:
    from plimsoll_client import PROTOCOL

    return 200, json.dumps({"sandbox": "stub", "isolation": "process", "protocol": PROTOCOL}).encode()


def capacity_refusal() -> Tuple[int, bytes]:
    # A refusal the daemon marks not dispatched (reason capacity): the session goes on.
    detail = base64.b64encode(bytes([0x08, 6])).decode().rstrip("=")
    body = {"code": "resource_exhausted", "message": "busy", "details": [{"type": "plimsoll.v1.NotDispatched", "value": detail}]}
    return 429, json.dumps(body).encode()


def full_backlog() -> Tuple[socket.socket, List[socket.socket], int]:
    """A listening socket whose accept queue is full, so the next connect to it waits:
    Linux drops a SYN to a full queue and the client keeps retrying it."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(0)
    port = srv.getsockname()[1]
    queued: List[socket.socket] = []
    for _ in range(8):
        s = socket.socket()
        s.settimeout(0.3)
        try:
            s.connect(("127.0.0.1", port))
        except (TimeoutError, OSError):
            s.close()
            return srv, queued, port
        queued.append(s)
    raise AssertionError("the accept queue never filled, so a connect cannot be made to wait")


class DescribeQualification(unittest.TestCase):
    """Describe's isolation_qualification is read whole, and its absence reads as empty."""

    SENTENCE = "Hyper-V VM per run. Microsoft states that WSL is not a security sandbox for running untrusted code; the VM wall is Hyper-V's."

    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)

    def describe(self, extra: Dict[str, Any]) -> Any:
        from plimsoll_client import PROTOCOL

        body = {"sandbox": "stub", "isolation": "vm", "protocol": PROTOCOL, **extra}
        self.server.answers["Describe"] = (200, json.dumps(body).encode())
        return Client(self.server.url).describe()

    def test_an_answer_carrying_the_sentence_is_read_back_whole(self) -> None:
        self.assertEqual(self.describe({"isolationQualification": self.SENTENCE}).isolation_qualification, self.SENTENCE)

    def test_an_answer_without_it_reads_as_empty(self) -> None:
        self.assertEqual(self.describe({}).isolation_qualification, "")


class Handle(unittest.TestCase):
    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)

    def test_a_cancelled_handle_sends_nothing_and_says_so(self) -> None:
        h = CancelHandle()
        h.cancel()
        self.assertTrue(h.cancelled)
        c = Client(self.server.url)
        for name, call in (
            ("Describe", lambda: c.describe(cancel=h)),
            ("Run", lambda: c.run_javascript("1", cancel=h)),
            ("Run", lambda: c.run_project({"a": "1"}, ["true"], cancel=h)),
            ("Run", lambda: c.run_module("m", [[1]], end_time=1, step=0.1, cancel=h)),
        ):
            with self.subTest(name), self.assertRaises(RequestCanceledError) as cm:
                call()
            self.assertEqual((cm.exception.not_dispatched, cm.exception.code), ("request", "canceled"))
            self.assertIn(f"{name} was canceled before it was sent", cm.exception.message)
        self.assertEqual(self.server.connections, 0, "a cancelled handle opened a connection")

    def test_a_request_in_flight_is_cut_at_once_and_left_unmarked(self) -> None:
        self.server.held = {"Describe"}
        h = CancelHandle()
        call = Call(lambda: Client(self.server.url).describe(cancel=h))
        call.start()
        self.assertTrue(wait_for(lambda: self.server.waiting == 1), "the request never reached the server")
        start = time.monotonic()
        h.cancel()
        call.join(PROMPT)
        self.assertFalse(call.is_alive(), "the cut request kept its thread waiting for an answer")
        self.assertLess(time.monotonic() - start, PROMPT)
        self.assertIsInstance(call.error, RequestCanceledError)
        assert isinstance(call.error, PlimsollError)
        # The daemon had the whole request: it may have run it.
        self.assertIsNone(call.error.not_dispatched)
        self.assertIn("may have received it", call.error.message)
        self.assertTrue(wait_for(lambda: self.server.hung_up == ["Describe"], PROMPT), "the server never saw the client hang up")
        # A cancelled handle refuses what comes after, with nothing sent.
        with self.assertRaises(RequestCanceledError) as cm:
            Client(self.server.url).describe(cancel=h)
        self.assertEqual(cm.exception.not_dispatched, "request")
        self.assertEqual(self.server.count("Describe"), 1)

    def test_an_answer_that_arrived_before_the_cancel_is_returned(self) -> None:
        self.server.answers["Describe"] = describe_answer()
        h = CancelHandle()
        self.assertEqual(Client(self.server.url).describe(cancel=h).provider, "stub")
        h.cancel()  # after the fact: nothing to cut

    def test_a_connect_that_waits_is_cut_with_nothing_sent(self) -> None:
        srv, queued, port = full_backlog()
        self.addCleanup(srv.close)
        for s in queued:
            self.addCleanup(s.close)
        h = CancelHandle()
        call = Call(lambda: Client(f"http://127.0.0.1:{port}").describe(cancel=h))
        call.start()
        time.sleep(0.3)
        self.assertTrue(call.is_alive(), "the connect did not wait, so this case tests nothing")
        h.cancel()
        call.join(PROMPT)
        self.assertFalse(call.is_alive(), "the cancel did not reach the connecting socket")
        self.assertIsInstance(call.error, RequestCanceledError)
        assert isinstance(call.error, PlimsollError)
        self.assertEqual(call.error.not_dispatched, "request")

    def test_the_deadline_covers_a_connect_that_waits(self) -> None:
        srv, queued, port = full_backlog()
        self.addCleanup(srv.close)
        for s in queued:
            self.addCleanup(s.close)
        start = time.monotonic()
        with self.assertRaises(RequestTimeoutError) as cm:
            Client(f"http://127.0.0.1:{port}", request_timeout=0.5).describe()
        self.assertLess(time.monotonic() - start, 0.5 + PROMPT)
        self.assertEqual(cm.exception.not_dispatched, "environment")  # nothing was sent before the deadline

    def test_a_tls_handshake_is_cut_with_nothing_sent(self) -> None:
        # A server that accepts and never answers the ClientHello: the client waits in
        # the handshake, before any byte of the request exists on the wire.
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        got = bytearray()
        closed = threading.Event()

        def serve() -> None:
            conn, _ = srv.accept()
            with conn:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        closed.set()
                        return
                    got.extend(chunk)

        threading.Thread(target=serve, daemon=True).start()
        h = CancelHandle()
        call = Call(lambda: Client(f"https://127.0.0.1:{srv.getsockname()[1]}").describe(cancel=h))
        call.start()
        self.assertTrue(wait_for(lambda: len(got) > 0), "the client never started its handshake")
        h.cancel()
        call.join(PROMPT)
        self.assertFalse(call.is_alive(), "the cancel did not reach the handshake")
        self.assertIsInstance(call.error, RequestCanceledError)
        assert isinstance(call.error, PlimsollError)
        self.assertEqual(call.error.not_dispatched, "request")
        self.assertTrue(closed.wait(PROMPT))
        self.assertEqual(got[0], 0x16, "the bytes sent were not a TLS handshake record")
        self.assertNotIn(b"POST", bytes(got))


class NameResolution(unittest.TestCase):
    """The daemon's name is looked up in a thread of its own, so the deadline and a
    cancel stop waiting for a resolver that does not answer (failure-injection review,
    finding 5); the request is then marked not dispatched, since it had no socket."""

    NAME = "daemon.plimsoll.test"
    # The longest a lookup of NAME waits for release: far past every deadline here, so
    # a client that waits for the resolver fails its test instead of hanging the suite.
    STUCK = 10.0

    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)
        self.server.answers["Describe"] = describe_answer()
        self.url = self.server.url.replace("127.0.0.1", self.NAME)
        self.release = threading.Event()  # a lookup of NAME waits for it
        self.entered = threading.Event()  # set once a lookup of NAME is waiting
        self.lookup_error: Optional[OSError] = None
        real = socket.getaddrinfo

        def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
            if host != self.NAME:
                return real(host, *args, **kwargs)
            self.entered.set()
            self.release.wait(self.STUCK)
            if self.lookup_error is not None:
                raise self.lookup_error
            return real("127.0.0.1", *args, **kwargs)

        patcher = patch("socket.getaddrinfo", lookup)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Cleanups run last first: release every lookup left waiting, then wait for
        # their threads to finish, so no test leaves one counted for the next.
        self.addCleanup(lambda: self.assertTrue(wait_for(lambda: _transport._abandoned == 0)))
        self.addCleanup(self.release.set)

    def client(self, **kwargs: Any) -> Client:
        return Client(self.url, insecure_http=True, **kwargs)

    def test_the_deadline_covers_a_name_lookup(self) -> None:
        start = time.monotonic()
        with self.assertRaises(RequestTimeoutError) as cm:
            self.client(request_timeout=0.5).describe()
        self.assertLess(time.monotonic() - start, 0.5 + PROMPT)
        self.assertTrue(self.entered.is_set(), "the lookup never started, so this case tests nothing")
        self.assertEqual(cm.exception.not_dispatched, "environment")
        self.assertEqual(self.server.count("Describe"), 0)

    def test_a_cancel_ends_a_name_lookup(self) -> None:
        h = CancelHandle()
        call = Call(lambda: self.client().describe(cancel=h))
        call.start()
        self.assertTrue(self.entered.wait(PROMPT), "the lookup never started")
        h.cancel()
        call.join(PROMPT)
        self.assertFalse(call.is_alive(), "the cancel did not end the wait for the resolver")
        self.assertIsInstance(call.error, RequestCanceledError)
        assert isinstance(call.error, PlimsollError)
        self.assertEqual(call.error.not_dispatched, "request")
        self.assertEqual(self.server.count("Describe"), 0)

    def test_a_lookup_that_answers_in_time_is_used(self) -> None:
        self.release.set()
        self.assertEqual(self.client().describe().provider, "stub")
        self.assertTrue(self.entered.is_set())

    def test_a_resolver_failure_is_marked_not_dispatched(self) -> None:
        self.lookup_error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        self.release.set()
        with self.assertRaises(TransportError) as cm:
            self.client().describe()
        self.assertNotIsInstance(cm.exception, RequestTimeoutError)
        self.assertEqual(cm.exception.not_dispatched, "environment")
        self.assertIn("Name or service not known", str(cm.exception))

    def test_lookups_left_waiting_are_capped(self) -> None:
        with patch.object(_transport, "_MAX_ABANDONED_LOOKUPS", 1):
            with self.assertRaises(RequestTimeoutError):
                self.client(request_timeout=0.3).describe()
            self.assertEqual(_transport._abandoned, 1)
            start = time.monotonic()
            with self.assertRaises(TransportError) as cm:
                self.client(request_timeout=30).describe()
            self.assertLess(time.monotonic() - start, PROMPT, "the refusal waited for the resolver")
            self.assertNotIsInstance(cm.exception, RequestTimeoutError)
            self.assertEqual(cm.exception.not_dispatched, "environment")
            self.assertIn("still waiting on the resolver", str(cm.exception))
            self.release.set()
            self.assertTrue(wait_for(lambda: _transport._abandoned == 0))
            self.assertEqual(self.client().describe().provider, "stub")

    def test_an_ip_literal_is_not_looked_up_in_a_thread(self) -> None:
        threads: List[threading.Thread] = []
        patched = socket.getaddrinfo

        def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
            threads.append(threading.current_thread())
            return patched(host, *args, **kwargs)

        with patch("socket.getaddrinfo", lookup):
            self.assertEqual(Client(self.server.url).describe().provider, "stub")
        self.assertEqual(threads, [threading.current_thread()])


class Async(unittest.TestCase):
    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)

    def test_cancelling_an_awaited_call_cuts_its_request(self) -> None:
        self.server.held = {"Describe"}

        async def main() -> float:
            task = asyncio.ensure_future(AsyncClient(self.server.url).describe())
            try:
                await reached(self.server, task)
                start = time.monotonic()
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                # The thread's request is cut, not left waiting for its answer.
                self.assertTrue(
                    await asyncio.to_thread(wait_for, lambda: self.server.hung_up == ["Describe"], PROMPT),
                    "the awaited request kept its connection after the cancel",
                )
                return time.monotonic() - start
            finally:
                self.server.release.set()  # so asyncio.run's executor shutdown never waits on a thread

        self.assertLess(asyncio.run(main()), PROMPT)

    def session_server(self) -> None:
        sid = "ab" * 16
        self.server.answers["OpenSession"] = (200, json.dumps(
            {"generation": "1", "sessionId": sid, "session": session_fingerprint(sid), "sandbox": "stub", "isolation": "container"}).encode())
        # A call is held, then refused as the daemon refuses a call it never
        # dispatched: the session goes on, so a call queued behind it is sent next.
        self.server.answers["SessionRun"] = capacity_refusal()
        self.server.held = {"SessionRun"}

    def test_a_session_call_waiting_its_turn_is_never_sent(self) -> None:
        self.session_server()

        async def main() -> None:
            s = await AsyncClient(self.server.url).open_session()
            first = asyncio.ensure_future(s.run_javascript("1"))
            try:
                await reached(self.server, first)
                second = asyncio.ensure_future(s.run_javascript("2"))
                await asyncio.sleep(0.2)  # its thread is now waiting for the session's turn
                second.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await second
            finally:
                self.server.release.set()
            with self.assertRaises(AtCapacityError):
                await first
            # The cancelled call took its turn and sent nothing; the session goes on.
            with self.assertRaises(AtCapacityError):
                await s.run_javascript("3")

        asyncio.run(main())  # returns once every worker thread has finished
        self.assertEqual(self.server.count("SessionRun"), 2, "the cancelled call was sent when its turn came")
        self.assertEqual(self.server.hung_up, [])

    def test_a_session_call_cut_in_flight_ends_the_session_for_this_client(self) -> None:
        self.session_server()

        async def main() -> None:
            s = await AsyncClient(self.server.url).open_session()
            first = asyncio.ensure_future(s.run_javascript("1"))
            try:
                await reached(self.server, first)
                first.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await first
                self.assertTrue(
                    await asyncio.to_thread(wait_for, lambda: self.server.hung_up == ["SessionRun"], PROMPT),
                    "the cancelled session call kept its connection",
                )
                # The cut call may have run and moved the daemon's chain on: this client
                # sends nothing more on the session.
                with self.assertRaises(PlimsollError) as cm:
                    await s.run_javascript("2")
                self.assertEqual(cm.exception.not_dispatched, "request")
                self.assertIn("ended without an answer", cm.exception.message)
            finally:
                self.server.release.set()

        asyncio.run(main())
        self.assertEqual(self.server.count("SessionRun"), 1)


@dataclasses.dataclass(frozen=True)
class Frozen(Exception):
    code: int


class AsyncExit(unittest.TestCase):
    """What leaves ``async with`` a session is what ended its body, as asyncio documents it, though the
    close fails too: the call that was cut ran, so the daemon counts one more than this client saw."""

    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)
        sid = "ab" * 16
        self.server.answers["OpenSession"] = (200, json.dumps(
            {"generation": "1", "sessionId": sid, "session": session_fingerprint(sid), "sandbox": "stub", "isolation": "container"}).encode())
        self.server.answers["CloseSession"] = (200, json.dumps(
            {"session": session_fingerprint(sid), "calls": "1", "lastRecordSha256": "cd" * 32, "ended": "SESSION_END_CLOSED"}).encode())
        self.server.held = {"SessionRun"}

    async def body(self, sent: Optional[Callable[[], None]] = None) -> None:
        async with await AsyncClient(self.server.url).open_session() as s:
            call = asyncio.ensure_future(s.run_javascript("1"))
            await reached(self.server, call)
            if sent is not None:
                sent()
            await call

    def closed(self, error: BaseException) -> None:
        """The session was closed, once, and the error the caller sees says what the close found."""
        self.assertEqual(self.server.count("CloseSession"), 1)
        notes: List[str] = []
        at: Optional[BaseException] = error
        while at is not None:
            notes += getattr(at, "__notes__", [])
            at = at.__cause__ or at.__context__
        if hasattr(error, "add_note"):  # Python 3.11
            self.assertEqual(len(notes), 1)
            self.assertIn("closing the session also failed: plimsoll: the daemon counts 1 calls", notes[0])

    def test_a_timeout_is_a_timeout(self) -> None:
        async def wait_for_it() -> None:
            await asyncio.wait_for(self.body(), 0.3)

        async def in_a_timeout_block() -> None:
            async with asyncio.timeout(0.3):
                await self.body()

        # asyncio.timeout is Python 3.11's.
        for main in [wait_for_it] + ([in_a_timeout_block] if hasattr(asyncio, "timeout") else []):
            with self.subTest(main.__name__):
                self.server.requests.clear()
                with self.assertRaises(asyncio.TimeoutError) as cm:
                    asyncio.run(main())
                self.closed(cm.exception)

    def test_a_cancelled_task_is_cancelled(self) -> None:
        async def main() -> BaseException:
            task = asyncio.ensure_future(self.body(lambda: task.cancel()))
            with self.assertRaises(asyncio.CancelledError) as cm:
                await task
            self.assertTrue(task.cancelled())
            return cm.exception

        self.closed(asyncio.run(main()))

    def test_the_bodys_own_error_is_raised(self) -> None:
        own = ValueError("the caller's own")

        async def main() -> None:
            async with await AsyncClient(self.server.url).open_session():
                raise own

        with self.assertRaises(ValueError) as cm:
            asyncio.run(main())
        self.assertIs(cm.exception, own)
        self.closed(own)

    def test_an_error_that_takes_no_note_is_raised_itself(self) -> None:
        own = Frozen(3)

        async def main() -> None:
            async with await AsyncClient(self.server.url).open_session():
                raise own

        def sync() -> None:
            with Client(self.server.url).open_session():
                raise own

        for body in (lambda: asyncio.run(main()), sync):
            self.server.requests.clear()
            raised: Optional[Exception] = None
            try:
                body()
            except Exception as e:  # compared outside the block: unittest cannot report an error chained to a frozen one
                raised = e
            self.assertIs(raised, own)
            self.assertEqual(self.server.count("CloseSession"), 1)

    def test_a_workspace_raises_the_bodys_own_error_and_a_broken_chain_still_shows(self) -> None:
        own = ValueError("the caller's own")
        w = Workspace(Client(self.server.url).open_session())
        with self.assertRaises(ValueError) as cm:
            with w:
                raise own
        self.assertIs(cm.exception, own)
        self.closed(own)
        with self.assertRaises(ChainError):
            w.close()  # asked again, it says so again
        with self.assertRaises(ChainError):
            with Workspace(Client(self.server.url).open_session()):
                pass

    def test_a_broken_chain_shows_after_sys_exit_and_a_generator_left_early(self) -> None:
        # Python prints neither SystemExit nor GeneratorExit, so a note on one is seen by nobody.
        def opened() -> Any:
            return Client(self.server.url).open_session()

        async def aopened() -> Any:
            return await AsyncClient(self.server.url).open_session()

        def exits(open_: Callable[[], Any]) -> None:
            with open_():
                sys.exit(0)

        def left_early(open_: Callable[[], Any]) -> None:
            def lines() -> Iterator[int]:
                with open_():
                    yield 1

            it = lines()
            next(it)
            it.close()

        async def async_exits() -> None:
            async with await aopened():
                sys.exit(0)

        async def async_left_early() -> None:
            async def lines() -> AsyncIterator[int]:
                async with await aopened():
                    yield 1

            it = lines()
            await it.__anext__()
            await it.aclose()

        def run_async(main: Callable[[], Any]) -> None:
            async def outer() -> None:  # a SystemExit is kept from the event loop, which ends at one
                try:
                    await main()
                except SystemExit as e:
                    self.fail(f"SystemExit left the block: {e!r}")

            asyncio.run(outer())

        for name, body in (("session, sys.exit", lambda: exits(opened)),
                           ("workspace, sys.exit", lambda: exits(lambda: Workspace(opened()))),
                           ("session, generator", lambda: left_early(opened)),
                           ("workspace, generator", lambda: left_early(lambda: Workspace(opened()))),
                           ("async session, sys.exit", lambda: run_async(async_exits)),
                           ("async session, generator", lambda: run_async(async_left_early))):
            with self.subTest(name):
                self.server.requests.clear()
                with self.assertRaises(ChainError):
                    try:
                        body()
                    except SystemExit as e:
                        self.fail(f"SystemExit left the block: {e!r}")
                self.assertEqual(self.server.count("CloseSession"), 1)

    def test_a_cancel_during_the_close_gets_out(self) -> None:
        self.server.held = {"CloseSession"}

        async def body() -> None:
            async with await AsyncClient(self.server.url).open_session():
                raise ValueError("the caller's own")

        async def main() -> None:
            task = asyncio.ensure_future(body())
            await reached(self.server, task)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(task.cancelled())

        asyncio.run(main())

    def test_ctrl_c_is_a_keyboard_interrupt(self) -> None:
        def sent() -> None:  # raised from the event loop, which is where a program that awaits an answer is
            asyncio.get_running_loop().call_soon(signal.raise_signal, signal.SIGINT)

        with self.assertRaises(KeyboardInterrupt):
            asyncio.run(self.body(sent))
        self.assertEqual(self.server.count("CloseSession"), 1)

    def test_a_close_that_fails_after_a_body_that_did_not_is_raised(self) -> None:
        async def main() -> None:
            async with await AsyncClient(self.server.url).open_session():
                pass

        with self.assertRaises(ChainError):
            asyncio.run(main())


class NoThread(unittest.TestCase):
    """A call that finds no thread to be had (a process at its limit): the client's own error, marked not
    sent, and the session goes on."""

    def setUp(self) -> None:
        self.server = Server()
        self.addCleanup(self.server.close)
        sid = "ab" * 16
        self.server.answers["OpenSession"] = (200, json.dumps(
            {"generation": "1", "sessionId": sid, "session": session_fingerprint(sid), "sandbox": "stub", "isolation": "container"}).encode())
        self.server.answers["SessionRun"] = capacity_refusal()  # shows that a call was sent, and the session goes on
        self.server.answers["Describe"] = describe_answer()
        aio.shutdown_threads()  # no idle thread of an earlier test's

    @staticmethod
    def refusing(name: str) -> Any:
        """No thread of this name (or class) starts, as CPython refuses one: the server's own still do."""
        real = threading.Thread.start

        def start(thread: threading.Thread) -> None:
            if thread.name.startswith(name) or type(thread).__name__ == name:
                raise RuntimeError("can't start new thread")
            real(thread)

        return patch.object(threading.Thread, "start", start)

    def refused(self, e: BaseException) -> None:
        self.assertIsInstance(e, TransportError)
        assert isinstance(e, TransportError)
        self.assertEqual((e.not_dispatched, e.code), ("environment", "unavailable"))
        self.assertIn("can't start new thread", e.message)
        self.assertIn("nothing was sent", e.message)

    def test_the_deadlines_thread(self) -> None:
        s = Client(self.server.url).open_session()
        before = self.server.connections
        with self.refusing("Timer"):
            for call in (lambda: s.run_javascript("1"), s.close, Client(self.server.url).describe):
                with self.assertRaises(PlimsollError) as cm:
                    call()
                self.refused(cm.exception)
        self.assertEqual(self.server.connections, before, "a refused call connected")
        self.assertIsNone(s.stopped)
        with self.assertRaises(AtCapacityError):
            s.run_javascript("1")

    def test_the_pools_thread(self) -> None:
        async def main() -> None:
            client = AsyncClient(self.server.url)
            s = await client.open_session()
            await asyncio.to_thread(aio.shutdown_threads)
            before = self.server.connections
            with self.refusing("plimsoll-client"):
                for call in (lambda: s.run_javascript("1"), s.close, client.describe, client.open_session):
                    with self.assertRaises(PlimsollError) as cm:
                        await call()
                    self.refused(cm.exception)
                with self.assertRaisesRegex(ValueError, "the caller's own"):
                    async with s:
                        raise ValueError("the caller's own")
            self.assertEqual(self.server.connections, before, "a refused call connected")
            self.assertIsNone(s.stopped)
            with self.assertRaises(AtCapacityError):
                await s.run_javascript("1")

        asyncio.run(main())

    def test_a_call_refused_a_thread_is_not_run_by_one_the_pool_has(self) -> None:
        # The executor queues a call before it starts a thread for it, so a refused one is still queued.
        self.server.held = {"Describe"}

        async def main() -> None:
            client = AsyncClient(self.server.url)
            first = asyncio.ensure_future(client.describe())
            await reached(self.server, first)
            with self.refusing("plimsoll-client"), self.assertRaises(PlimsollError) as cm:
                await client.describe()
            self.refused(cm.exception)
            self.server.release.set()
            await first

        asyncio.run(main())
        aio.shutdown_threads()  # returns once the pool's queue is empty
        self.assertEqual(self.server.count("Describe"), 1, "the call reported as not sent was sent")

    def test_calls_run_side_by_side_again_after_a_shortage(self) -> None:
        # Before Python 3.12 every refused call left the pool counting one idle thread too many. The second
        # round gives the pool up on the later Pythons too, so that every run of this suite takes that path.
        self.server.held = {"Describe"}
        go = threading.Event()
        self.addCleanup(go.set)
        running: List[int] = []

        def work(n: int) -> None:
            running.append(n)
            go.wait(10)

        async def main() -> None:
            client = AsyncClient(self.server.url)
            in_flight = asyncio.ensure_future(client.describe())
            await reached(self.server, in_flight)
            with self.refusing("plimsoll-client"):
                for _ in range(30):
                    with self.assertRaises(PlimsollError) as cm:
                        await client.describe()
                    self.refused(cm.exception)
            self.server.release.set()
            await in_flight  # the call in the pool when the thread was refused has its answer
            await _transport.to_thread(int)
            calls = [asyncio.ensure_future(_transport.to_thread(work, n)) for n in range(20)]
            deadline = time.monotonic() + 5
            while len(running) < 20 and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            self.assertEqual(len(running), 20, "calls running at once, of 20 made together")
            go.set()
            await asyncio.gather(*calls)

        for spoils in (_transport._REFUSAL_SPOILS_POOL, True):
            with self.subTest(gives_the_pool_up=spoils), patch.object(_transport, "_REFUSAL_SPOILS_POOL", spoils):
                self.server.release.clear()
                self.server.requests.clear()
                go.clear()
                running.clear()
                aio.shutdown_threads()
                asyncio.run(main())
                self.assertEqual(self.server.count("Describe"), 1)

    def test_a_cancelled_open_is_cancelled_with_no_thread_to_close_its_session(self) -> None:
        aio.set_max_threads(1)
        self.addCleanup(lambda: (aio.shutdown_threads(), aio.set_max_threads(aio.DEFAULT_MAX_THREADS)))

        async def main() -> None:
            task = asyncio.ensure_future(AsyncClient(self.server.url).open_session())
            await asyncio.sleep(0)
            assert _transport._pool is not None
            _transport._pool.submit(int).result(5)  # the one thread is past the open, and the loop has not heard
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(task.cancelled())

        with self.refusing("plimsoll-close-abandoned-session"):
            asyncio.run(main())
        self.assertEqual((self.server.count("OpenSession"), self.server.count("CloseSession")), (1, 0))


if __name__ == "__main__":
    unittest.main()
