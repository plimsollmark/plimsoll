"""One exchange's bytes, with no socket: the request written whole, the answer read
under a narrow profile, and what a whole answer says about the call.

Three things a transport calls, whatever it does its I/O with:

- :func:`build_request` writes the whole request, head and body, before anything is
  connected, so a request that cannot be written is refused with nothing sent.
- :class:`AnswerReader` is given the bytes of the answer as they arrive and returns
  nothing yet, the whole answer, or a refusal that names the rule that refused.
- :func:`judge` decides what a whole answer says: whether it is bound to the request,
  the error it carries, or the message.

HTTP/1.1's grammar and framing are read by h11, a library that is given bytes and
returns events and never touches a socket. This module adds the profile below, which
is narrower than HTTP: a plimsoll daemon answers one request per connection, in
HTTP/1.1, with a body whose length is stated or chunked, and nothing else is an
answer. Every refusal is of an answer to a request that may have been sent, so none
says that nothing ran.

The answer profile
------------------

====  ==========================================================================  ==========
Rule  What is refused                                                             Refusal
====  ==========================================================================  ==========
P1    more raw bytes than the body limit plus RAW_MARGIN, whatever they decode to  too-large
P2    a header block, a chunk-size line or a trailer block longer than             malformed
      MAX_INCOMPLETE_EVENT bytes
P3    any 1xx answer: no request here asks for one                                 malformed
P4    a version other than HTTP/1.1                                                malformed
P5    a final answer that does not carry exactly one of Content-Length and         malformed
      Transfer-Encoding: chunked; so no answer ends by the peer closing
P6    a stated length over the body limit, before any of the body is read          too-large
P7    a decoded body over the body limit                                           too-large
P8    trailers after the last chunk                                                malformed
P9    bytes after the end of the message that arrived with its last byte           malformed
P10   status 204, 205 or 304: a daemon's answer always has a body                  malformed
P11   the end of input before the end of the message                               cut-short
P12   a Content-Encoding other than identity: the request asks for identity        malformed
h11   whatever h11 itself refuses as not HTTP/1.1                                  malformed
====  ==========================================================================  ==========

What h11 normalizes before this module sees it is accepted as h11 reads it: two equal
Content-Length values, a folded header line, line ends without the carriage return in
the header block. One connection carries one message and one reader reads it, so no
second reading exists to disagree with.

h11 checks its own size limit only on an event that is still incomplete when a read
ends, so a whole oversized header block handed over in one read would pass it. The
reader therefore hands h11 at most the bytes its limit still allows, and asks h11
what it left unparsed after each piece: P2 is one rule however the bytes arrive.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from typing import List, NamedTuple, NoReturn, Optional, Sequence, Tuple

import h11

from ._tables import MAX_RESPONSE_BYTES, NOT_DISPATCHED_HEADER, REQUEST_ID_HEADER
from ._version import __version__
from ._wire import NOT_BOUND, Msg, error_from_wire, parse_response
from .errors import AnswerNotBoundError, MalformedResponseError, ResponseTooLargeError, TransportError

SERVICE = "plimsoll.v1.SandboxService"

MAX_INCOMPLETE_EVENT = 16 * 1024
"""The longest header block, chunk-size line or trailer block read (P2). It is h11's
own default, stated here so that a changed default cannot move it; a daemon's header
block is under 1 KiB."""

RAW_MARGIN = 1 << 20
"""Raw bytes allowed over the body limit (P1): the header block and the chunk framing.
A daemon writes one chunk per write of its handler, a few bytes of framing for each;
1 MiB is 3% of the 32 MiB body limit."""

MALFORMED = "malformed"
TOO_LARGE = "too-large"
CUT_SHORT = "cut-short"

H11_VERSION: str = h11.__version__

TESTED_H11 = "0.16.0"
"""The h11 release the client's suite runs on, pinned with hashes in gate-requirements.txt."""


class RequestRefused(ValueError):
    """The request cannot be written as HTTP/1.1; raised before anything is sent. Its
    text never repeats the bearer token."""


class AnswerRefused(Exception):
    """The reader's refusal of an answer. ``rule`` names the rule that refused (P1 to
    P12, or ``h11`` for what h11 itself refuses), ``verdict`` is ``malformed``,
    ``too-large`` or ``cut-short``, and ``detail`` says what was seen."""

    def __init__(self, rule: str, verdict: str, detail: str) -> None:
        super().__init__(f"{rule}: {detail}")
        self.rule = rule
        self.verdict = verdict
        self.detail = detail

    def error(self, method: str) -> TransportError:
        """The client's error for this refusal. It carries no mark: the request may
        have been sent, so the daemon may have run it."""
        if self.verdict == TOO_LARGE:
            return ResponseTooLargeError(f"plimsoll: {method}: the daemon's answer is too large ({self.rule}: {self.detail})")
        if self.verdict == CUT_SHORT:
            return TransportError(f"plimsoll: {method}: the daemon's answer was cut short ({self.rule}: {self.detail})")
        return MalformedResponseError(f"plimsoll: {method}: the daemon's answer is not one this client reads ({self.rule}: {self.detail})")


class Answer(NamedTuple):
    """A whole answer: its status, its header fields in order (names in lower case,
    values without the whitespace around them) and its decoded body."""

    status: int
    headers: Tuple[Tuple[bytes, bytes], ...]
    body: bytes

    def values(self, name: str) -> List[str]:
        """Every value of the header field ``name``, in the order received."""
        key = name.lower().encode("ascii")
        return [v.decode("iso-8859-1") for n, v in self.headers if n == key]


# --- the request ---------------------------------------------------------------

_HOST = re.compile(r"[A-Za-z0-9._~:-]+")
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_VISIBLE = re.compile(r"[\x21-\x7e]+")
_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")


def host_field(host: str, port: Optional[int], https: bool) -> str:
    """The Host field for a daemon at host and port: an IPv6 address in brackets and
    without its zone, and the port only when it is not the scheme's own (80, or 443
    for https). ``host`` may come with its brackets already."""
    if not isinstance(host, str):
        raise RequestRefused("plimsoll: the daemon's host must be a str")
    name = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    literal = ":" in name
    if literal:
        name = name.partition("%")[0]
    if not _HOST.fullmatch(name):
        raise RequestRefused("plimsoll: the daemon's host is not a name or address this client writes in a Host field")
    text = f"[{name}]" if literal else name
    if port is None or port == (443 if https else 80):
        return text
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise RequestRefused("plimsoll: the daemon's port is not a port number")
    return f"{text}:{port}"


def request_target(prefix: str, method: str) -> str:
    """The request target of a procedure: the base URL's path, the service, the method."""
    if not isinstance(method, str) or not _METHOD.fullmatch(method):
        raise RequestRefused("plimsoll: the procedure's name is not letters and digits")
    if not isinstance(prefix, str) or (prefix and not prefix.startswith("/")) or (prefix and not _VISIBLE.fullmatch(prefix)):
        raise RequestRefused("plimsoll: the base URL's path is not visible ASCII (percent-encode the rest)")
    return f"{prefix.rstrip('/')}/{SERVICE}/{method}"


def build_request(host: str, target: str, token: Optional[str], request_id: str, body: bytes) -> bytes:
    """The whole request: the head h11 writes, then the body. ``host`` is the Host
    field (:func:`host_field`) and ``target`` the request target
    (:func:`request_target`). ``token`` is the bearer token, or None for a request
    without one. The body's length is stated, never chunked.

    Every part is checked here before h11 sees it, and h11 checks again as it writes:
    a carriage return, a line feed, a NUL or a character outside visible ASCII in the
    target, the host, the token or the request ID raises :class:`RequestRefused`."""
    if not isinstance(body, (bytes, bytearray)):
        raise RequestRefused("plimsoll: the request body must be bytes")
    if not isinstance(target, str) or not target.startswith("/") or not _VISIBLE.fullmatch(target):
        raise RequestRefused("plimsoll: the request target is not visible ASCII")
    if not isinstance(host, str) or not _VISIBLE.fullmatch(host):
        raise RequestRefused("plimsoll: the Host field is not visible ASCII")
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise RequestRefused("plimsoll: the request ID is not 1 to 128 of [A-Za-z0-9._-]")
    if token is not None and (not isinstance(token, str) or not _VISIBLE.fullmatch(token)):
        raise RequestRefused("plimsoll: the token must be a str of visible ASCII characters")
    headers = [
        ("Host", host),
        ("Content-Length", str(len(body))),
        ("Content-Type", "application/json"),
        ("Connect-Protocol-Version", "1"),
        ("Accept-Encoding", "identity"),
        ("User-Agent", f"plimsoll-client-python/{__version__}"),
        (REQUEST_ID_HEADER, request_id),
    ]
    if token is not None:
        headers.append(("Authorization", f"Bearer {token}"))
    head = rest = end = None
    try:
        conn = h11.Connection(h11.CLIENT)
        head = conn.send(h11.Request(method="POST", target=target, headers=headers))
        rest = conn.send_with_data_passthrough(h11.Data(data=bytes(body))) if body else []
        end = conn.send(h11.EndOfMessage())
    except Exception:
        # h11's own text quotes the value it refuses, which may be the token: the refusal
        # is raised below, outside this handler, so that it carries no trace of h11's.
        head = None
    if head is None or rest is None or end is None:  # h11 answers None only for a closed connection
        raise RequestRefused("plimsoll: the request cannot be written as HTTP/1.1")
    return b"".join([head, *rest, end])


# --- the answer ----------------------------------------------------------------

_BODILESS = (204, 205, 304)


_H11_QUOTE = re.compile(r"""[:\s]*(?:bytearray\(|(?<![A-Za-z])b?['"])""")
_H11_PLAIN = re.compile(r"[A-Za-z][A-Za-z0-9 :,.'()-]*")


def _h11_words(e: Exception) -> str:
    """h11's words for what it refused (``illegal header line``), without the bytes it
    quotes after them: h11 writes the refused line with repr, and a responder can fill that
    line with anything it was sent, the bearer token included. Text that is not plain words
    once the quote is cut is replaced by the exception's type."""
    text = str(e)
    quote = _H11_QUOTE.search(text)
    if quote:
        text = text[: quote.start()]
    return text if _H11_PLAIN.fullmatch(text) else f"h11 raised {type(e).__name__}"


class AnswerReader:
    """Reads one answer under the profile at the top of this module.

    :meth:`feed` takes the bytes of one read and returns ``None`` (more are needed) or
    the whole :class:`Answer`; :meth:`end_of_input` says the peer closed and always
    raises. A refusal is an :class:`AnswerRefused` naming its rule, and it is final:
    every later call raises it again, so no later byte can turn a refused answer into
    an accepted one. After the answer is returned the reader is finished and reads
    nothing more, which is what makes bytes that arrive later no part of it.

    It touches no socket and is used by one thread at a time."""

    def __init__(self, max_body: int = MAX_RESPONSE_BYTES, raw_margin: int = RAW_MARGIN, max_incomplete_event: int = MAX_INCOMPLETE_EVENT) -> None:
        self._max_body = max_body
        self._raw_cap = max_body + raw_margin
        self._event_cap = max_incomplete_event
        self._conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=max_incomplete_event)
        # h11 frames an answer by the request it answers; every request here is a POST
        # that has been written whole before the reader is given a byte.
        self._conn.send(h11.Request(method="POST", target="/", headers=[("Host", "plimsoll"), ("Content-Length", "0")]))
        self._conn.send(h11.EndOfMessage())
        self._raw = 0  # raw bytes handed to h11
        self._pending = 0  # bytes h11 holds of an event it has not finished
        self._head: Optional[h11.Response] = None
        # One buffer, not a list of the pieces h11 reports: a peer that sends a body a byte
        # at a time, or in one-byte chunks, would otherwise cost an object for each byte.
        self._body = bytearray()
        self._size = 0
        self._answered = False
        self._refusal: Optional[AnswerRefused] = None

    @property
    def raw_bytes(self) -> int:
        """Raw bytes read so far."""
        return self._raw

    def feed(self, data: bytes) -> Optional[Answer]:
        """The bytes of one read. An empty read is nothing: the end of input is
        :meth:`end_of_input`'s to say."""
        self._usable()
        view = memoryview(data).cast("B")
        at = 0
        while at < len(view):
            if self._raw >= self._raw_cap:
                self._refuse("P1", TOO_LARGE, f"more than {self._raw_cap} raw bytes")
            room = self._event_cap - self._pending
            if room <= 0:
                what = "the header block" if self._head is None else "a chunk-size line or the trailers"
                self._refuse("P2", MALFORMED, f"{what} is longer than {self._event_cap} bytes")
            n = min(room, len(view) - at, self._raw_cap - self._raw)
            piece = bytes(view[at : at + n])
            at += n
            self._raw += n
            self._conn.receive_data(piece)
            answer = self._events()
            unparsed = self._unparsed()
            if answer is not None:
                if at < len(view) or unparsed:
                    self._refuse("P9", MALFORMED, "bytes follow the end of the message")
                self._answered = True
                return answer
            self._pending = unparsed
        return None

    def end_of_input(self) -> NoReturn:
        """The peer closed before the end of the message. No answer ends this way."""
        self._usable()
        where = "before any byte of an answer" if self._raw == 0 else "in the header block" if self._head is None else "in the body"
        self._refuse("P11", CUT_SHORT, f"the connection ended {where}")

    def _usable(self) -> None:
        if self._refusal is not None:
            raise self._refusal
        if self._answered:
            raise RuntimeError("AnswerReader: the answer was returned already; a reader reads one answer")

    def _refuse(self, rule: str, verdict: str, detail: str) -> NoReturn:
        self._refusal = AnswerRefused(rule, verdict, detail[:200])
        self._body = bytearray()
        raise self._refusal

    def _unparsed(self) -> int:
        try:
            return len(self._conn.trailing_data[0])
        except Exception as e:
            self._refuse("h11", MALFORMED, f"h11 raised {type(e).__name__}")

    def _events(self) -> Optional[Answer]:
        """h11's events for what it holds: None when it needs more bytes."""
        while True:
            try:
                event = self._conn.next_event()
            except h11.RemoteProtocolError as e:
                self._refuse("h11", MALFORMED, _h11_words(e))
            except Exception as e:  # whatever else h11 raises, it has read no answer
                self._refuse("h11", MALFORMED, f"h11 raised {type(e).__name__}")
            if event is h11.NEED_DATA:
                return None
            if isinstance(event, h11.Data):
                if self._head is None:
                    self._refuse("h11", MALFORMED, "body bytes before the status line")
                self._size += len(event.data)
                if self._size > self._max_body:
                    self._refuse("P7", TOO_LARGE, f"the body is over {self._max_body} bytes")
                self._body += event.data
            elif isinstance(event, h11.EndOfMessage):
                if self._head is None:
                    self._refuse("h11", MALFORMED, "the end of a message before its status line")
                if len(event.headers):
                    self._refuse("P8", MALFORMED, "trailers follow the last chunk")
                headers = tuple((bytes(n), bytes(v)) for n, v in self._head.headers)
                body, self._body = bytes(self._body), bytearray()
                return Answer(self._head.status_code, headers, body)
            elif isinstance(event, h11.InformationalResponse):
                self._refuse("P3", MALFORMED, f"a {event.status_code} answer, which no request here asks for")
            elif isinstance(event, h11.Response):
                if self._head is not None:
                    self._refuse("h11", MALFORMED, "a second status line")
                self._check_head(event)
                self._head = event
            else:
                self._refuse("h11", MALFORMED, f"h11 reported {type(event).__name__ if not isinstance(event, type) else event.__name__}")

    def _check_head(self, head: h11.Response) -> None:
        if head.http_version != b"1.1":
            self._refuse("P4", MALFORMED, f"the answer is HTTP/{head.http_version.decode('ascii', 'replace')}, not HTTP/1.1")
        if head.status_code in _BODILESS:
            self._refuse("P10", MALFORMED, f"status {head.status_code}, which has no body")
        lengths = [v for n, v in head.headers if n == b"content-length"]
        codings = [v for n, v in head.headers if n == b"transfer-encoding"]
        if len(lengths) + len(codings) != 1:
            said = "both Content-Length and Transfer-Encoding" if lengths and codings else "neither Content-Length nor Transfer-Encoding" if not lengths and not codings else "one framing field twice"
            self._refuse("P5", MALFORMED, f"the answer carries {said}")
        # h11 reports one Content-Length of digits, or Transfer-Encoding as "chunked" and
        # nothing else; an h11 that reports another is not the one this reader was tested on.
        if codings and bytes(codings[0]) != b"chunked":
            self._refuse("h11", MALFORMED, "h11 reported a Transfer-Encoding other than chunked")
        if lengths:
            stated = bytes(lengths[0])
            if not stated.isdigit():
                self._refuse("h11", MALFORMED, "h11 reported a Content-Length that is not a number")
            if int(stated) > self._max_body:
                self._refuse("P6", TOO_LARGE, f"a stated length of {stated.decode('ascii')} bytes, over {self._max_body}")
        for n, v in head.headers:
            if n == b"content-encoding" and any(c.strip(b" \t").lower() != b"identity" for c in bytes(v).split(b",")):
                self._refuse("P12", MALFORMED, "a Content-Encoding other than identity")


# --- what a whole answer says ------------------------------------------------------


# The Content-Type values connect-go v1.20.0 reads an error answer's body under, exactly.
_JSON_ERROR_TYPES = (["application/json"], ["application/json; charset=utf-8"])


def judge(answer: Answer, request_id: str, method: str, path: str) -> Msg:
    """The message a whole answer carries, or the error it states.

    What an answer says about the call holds only for the request it answers: one
    without exactly this request's ID (an intermediary that served another request's
    answer or dropped the header) is believed in nothing, so a success may have run
    and an error states no mark."""
    bound = answer.values(REQUEST_ID_HEADER) == [request_id]
    if answer.status != 200:
        marks = answer.values(NOT_DISPATCHED_HEADER)
        # connect-go reads an error's body only when its one content type is exactly one
        # of these; of any other the code is the HTTP status's and no detail is read
        # (status-answers.json in internal/clientsuite/testdata, finding rust-client-5).
        body = answer.body if answer.values("Content-Type") in _JSON_ERROR_TYPES else b""
        raise error_from_wire(answer.status, body, bound=bound, mark=", ".join(marks) if marks else None)
    if not bound:
        raise AnswerNotBoundError(f"plimsoll: {method}: {NOT_BOUND}; the call may have run")
    ctype = ", ".join(answer.values("Content-Type")).split(";", 1)[0].strip()  # quoted as it came
    if ctype.lower() != "application/json":
        # data_loss, as the Go client reads it: an answer this client could not read, sent
        # after the request, so the call may have run (status-answers.json in
        # internal/clientsuite/testdata, finding hunt-quality-96).
        raise MalformedResponseError(f"plimsoll: {method} answered with content type {ctype or 'none'!r}, not application/json", code="data_loss")
    return parse_response(answer.body, path)


# --- the installed h11, checked before it is trusted --------------------------------


class SelfCheckFailed(RuntimeError):
    """The installed h11 does not read the answers of :data:`SELF_CHECK` as this
    client was tested to read them; raised before anything is sent."""


_OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: 0123456789abcdef0123456789abcdef\r\n"
_EMPTY = hashlib.sha256(b"{}").hexdigest()

# (name, the raw answer, whether the peer then closes, the verdict, and for an answer
# its status and the SHA-256 of its body). Each is a case of the client's raw-answer
# suite by that name, and the suite's test holds these copies to it byte for byte.
SELF_CHECK: Sequence[Tuple[str, bytes, bool, str, int, str]] = (
    ("length-plain", _OK + b"Content-Length: 2\r\n\r\n{}", False, "answer", 200, _EMPTY),
    ("chunked-plain", _OK + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", False, "answer", 200, _EMPTY),
    ("length-twice-equal", _OK + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}", False, "answer", 200, _EMPTY),
    ("length-twice-conflict", _OK + b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{} ", False, MALFORMED, 0, ""),
    ("length-plus-sign", _OK + b"Content-Length: +2\r\n\r\n{}", False, MALFORMED, 0, ""),
    ("both-length-and-chunked", _OK + b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", False, MALFORMED, 0, ""),
    ("coding-gzip-chunked", _OK + b"Transfer-Encoding: gzip, chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", False, MALFORMED, 0, ""),
    ("chunk-bad-end", _OK + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}ab0\r\n\r\n", False, MALFORMED, 0, ""),
    ("chunked-with-trailers", _OK + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-After: 1\r\n\r\n", False, MALFORMED, 0, ""),
    ("neither-then-close", _OK + b"\r\n{}", True, MALFORMED, 0, ""),
    ("http10-with-length", _OK.replace(b"HTTP/1.1", b"HTTP/1.0") + b"Content-Length: 2\r\n\r\n{}", False, MALFORMED, 0, ""),
    ("100-then-200", b"HTTP/1.1 100 Continue\r\n\r\n" + _OK + b"Content-Length: 2\r\n\r\n{}", False, MALFORMED, 0, ""),
    ("headers-over-16k", _OK + b"X-Pad: " + b"a" * 20000 + b"\r\nContent-Length: 2\r\n\r\n{}", False, MALFORMED, 0, ""),
    ("chunk-line-over-16k", _OK + b"Transfer-Encoding: chunked\r\n\r\n2;x=" + b"a" * 20000 + b"\r\n{}\r\n0\r\n\r\n", False, MALFORMED, 0, ""),
    ("trailing-bytes-whole", _OK + b"Content-Length: 2\r\n\r\n{}JUNK", False, MALFORMED, 0, ""),
    ("length-cut-short", _OK + b"Content-Length: 10\r\n\r\n{}", True, CUT_SHORT, 0, ""),
    ("length-over-cap", _OK + b"Content-Length: 33554433\r\n\r\n", False, TOO_LARGE, 0, ""),
)

_check_lock = threading.Lock()
_check_done = False
_check_failed: Optional[SelfCheckFailed] = None
"""The first failure, kept for its words: each later call raises a fresh copy, since
raising the kept one again would add the caller's frames to its traceback, and with
them each failed call's request, for the life of the process."""


def _new_check_lock() -> None:
    # A forked child holds this lock as it was at the fork: held, when another thread was
    # in self_check then, by a thread the child does not have, so every call there would
    # wait for it forever, before its deadline exists.
    global _check_lock
    _check_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_new_check_lock)


def read_whole(raw: bytes, closes: bool) -> Tuple[str, int, str]:
    """A raw answer handed to a fresh reader in one read, then the end of input when
    the peer closes: the verdict, and for an answer its status and its body's
    SHA-256. ``waits`` is an answer still incomplete with the connection open."""
    reader = AnswerReader()
    try:
        answer = reader.feed(raw)
        if answer is None and closes:
            reader.end_of_input()
    except AnswerRefused as refusal:
        return refusal.verdict, 0, ""
    if answer is None:
        return "waits", 0, ""
    return "answer", answer.status, hashlib.sha256(answer.body).hexdigest()


def self_check() -> None:
    """Runs :data:`SELF_CHECK` through the installed h11, once per process, and raises
    :class:`SelfCheckFailed` naming the h11 version and the first answer read
    otherwise; every later call raises the same failure. A transport calls this before its
    first request, so an h11 this client was never tested with fails closed on the
    answers that define what is accepted."""
    global _check_done, _check_failed
    with _check_lock:
        if not _check_done:
            for name, raw, closes, verdict, status, digest in SELF_CHECK:
                try:
                    got = read_whole(raw, closes)
                except Exception as e:
                    got = (f"{type(e).__name__} raised", 0, "")
                if got != (verdict, status, digest):
                    _check_failed = SelfCheckFailed(
                        f"plimsoll: the installed h11 ({H11_VERSION}) reads the answer {name!r} as {got[0]}, and this client was "
                        f"tested with h11 {TESTED_H11}, which reads it as {verdict}; no request is sent"
                    )
                    break
            _check_done = True
        failed = _check_failed
    if failed is not None:
        raise SelfCheckFailed(*failed.args)
