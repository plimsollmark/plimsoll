"""Record every request a model SDK sends, exactly as sent, for the answer-key tripwire.

A harness turns it on where it builds its model client, in one line::

    from plimsoll_client.recorder import Recorder

    rec = Recorder("runs/run-7/requests.jsonl")
    client = anthropic.Anthropic(http_client=rec.install(anthropic.DefaultHttpxClient()))
    client = openai.OpenAI(http_client=rec.install(openai.DefaultHttpx2Client(proxy="http://proxy.internal:3128")))

and then runs ``python -m plimsoll_client.tripwire --sealed sealed.json runs/run-7`` over what it wrote.
:meth:`Recorder.install` wraps every transport the client sends through: the one it built and each one mounted on it,
a proxy's (``proxy=`` or the proxy environment variables) and each ``mounts=`` entry's, as OpenTelemetry's httpx
instrumentation does. So every request the client sends, each retry and redirect included, is written before it goes
out, and the client keeps its own timeouts, connection limits, TLS settings, HTTP/2 and proxies. A client it cannot
cover in full is refused. (Do not build the client with your own ``transport=``: httpx and httpx2 then turn off the
proxy environment variables, ``HTTPS_PROXY`` and the rest, so the run would take another network path.) A request that
cannot be written is not sent: :class:`RecordingError` is raised instead, and nothing of its line stays in the file.

The file is UTF-8 JSON Lines in one format, ``plimsoll.requests`` version 1, which the tripwire reads field by field
instead of guessing (``docs/answer-key-tripwire.md`` in the plimsoll repository describes it):

- the first line names the format: ``{"format":"plimsoll.requests","version":1}``;
- each later line is one request, numbered from 1: its method, its URL (with no user name or password, and with the
  value of every query parameter whose name is a credential's removed), the content headers (``content-type``,
  ``content-encoding``, ``content-disposition``, and any named in ``keep_headers``), the names of the other headers,
  and its body with the SHA-256 of the bytes sent;
- a body is kept as its exact text when it is UTF-8 and not compressed or multipart, as its parts when it is a
  multipart form whose parts rebuild it byte for byte, and as base64 otherwise; the tripwire reads each the same way,
  as the bytes sent under the declared content type;
- each part of a multipart form that carries a file name (an upload) is written as a file of its own, under the file
  name it was sent with (made safe for a file system), in ``<name>.uploads/<request>.<part>/`` beside the recording.

The recording is made readable by its owner only (0o600), and the uploads folder (0o700) when the recorder is made.

No credential header or query value is written: header values are kept only for the content headers and the names a
caller lists, and a name holding a credential's word (``authorization``, ``key``, ``token``, ``secret``, ``cookie``,
``session``, ``signature``, ``sig``, ``credential``, ``password``, ``pwd``, ``jwt`` and the like, matched as whole
words, so ``max_tokens``, ``keywords`` and ``author`` are kept) can never be listed. The URL's path and the body are
recorded as they are: a credential a harness puts there is written.

httpx2 or httpx is never imported here: the client handed to :meth:`Recorder.install` is the caller's, and the client's
own dependency stays h11 alone.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import sys
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

from .tripwire import RECORDING_FORMAT, RECORDING_VERSION, recording_multipart

__all__ = ["Recorder", "RecordingError", "CONTENT_HEADERS"]

# The headers whose values are kept: what describes the body, the file name of an upload included.
CONTENT_HEADERS = ("content-type", "content-encoding", "content-disposition")

# A header or query parameter whose name holds one of these words is never kept: the name split into words at every
# character that is not a letter (password1 is password) and where a lowercase letter meets a capital (apiKey, AWSAccessKeyId),
# matched whole and case-insensitively, so max_tokens, keywords and author are kept. "sig" is an Azure shared access
# signature's query parameter; the compounds are names written as one word.
_CREDENTIAL_WORDS = frozenset((
    "auth", "authorization", "authentication", "bearer", "key", "apikey", "accesskey", "secretkey", "privatekey",
    "token", "accesstoken", "authtoken", "apitoken", "idtoken", "refreshtoken", "sessiontoken", "secret", "cookie",
    "session", "sessionid", "signature", "sig", "credential", "credentials", "password", "passwd", "passphrase", "pass",
    "pwd", "jwt"))

_FILENAME = re.compile(r'(?:^|;)\s*filename="((?:[^"\\]|\\.)*)"', re.I)
# Windows refuses these in a name, and reads a ':' as a drive or a stream.
_UNSAFE_NAME = re.compile(r'[/\\\x00-\x1f\x7f:*?"<>|]')
# A device name on Windows, with or without an extension: CON.txt still opens the console. Windows reads the
# superscript digits as digits here too (COM¹ is a device; Microsoft's "Naming Files, Paths, and Namespaces").
_RESERVED_NAME = re.compile(r"(?i)(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)")
_MAX_NAME_BYTES = 200


class RecordingError(RuntimeError):
    """A request could not be recorded, so it was not sent."""


def is_credential_name(name: str) -> bool:
    """Whether a header or query parameter named ``name`` may carry a credential, and so is never recorded."""
    words = re.split(r"[^a-z]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).lower())
    return not _CREDENTIAL_WORDS.isdisjoint(words)


def _safe_name(name: str) -> str:
    """``name`` as one file name on any system: no separator, control character, character Windows refuses, dot name
    or trailing dot or space (Windows drops them), no Windows device name, at most 200 bytes of UTF-8."""
    def cut(n: str) -> str:
        return n.encode("utf-8")[:_MAX_NAME_BYTES].decode("utf-8", "ignore").rstrip(". ")

    name = cut(_UNSAFE_NAME.sub("_", name).strip())
    if _RESERVED_NAME.match(name):  # on the final name: "aux ." is "aux" once its trailing dot goes (hunt-security-99)
        name = cut("_" + name)
    return name or "upload"


def _upload_name(head: str) -> Optional[str]:
    """The file name a multipart part's head gives, decoded from the HTML form encoding httpx writes (``"`` as
    ``%22``, a backslash doubled, a control character as ``%XX``), or None when the part carries none."""
    for line in head.split("\r\n"):
        name, _, value = line.partition(":")
        if name.strip().lower() != "content-disposition":
            continue
        m = _FILENAME.search(value)
        if m is None:
            return None
        return re.sub(r"%([01][0-9A-Fa-f]|22)", lambda c: chr(int(c.group(1), 16)), m.group(1).replace("\\\\", "\\"))
    return None


def _split_multipart(body: bytes, boundary: bytes) -> Optional[List[Tuple[bytes, bytes]]]:
    """The (head, content) of each part of ``body`` in httpx's layout, or None when the parts do not rebuild ``body``
    exactly (:func:`recording_multipart` is the one statement of the layout)."""
    end = b"--" + boundary + b"--\r\n"
    if body == end:
        parts: List[Tuple[bytes, bytes]] = []
    else:
        start, close = b"--" + boundary + b"\r\n", b"\r\n" + end
        if not (body.startswith(start) and body.endswith(close)) or len(body) < len(start) + len(close):
            return None
        parts = []
        for piece in body[len(start):-len(close)].split(b"\r\n--" + boundary + b"\r\n"):
            head, sep, content = piece.partition(b"\r\n\r\n")
            if not sep:
                return None
            parts.append((head, content))
    return parts if recording_multipart(boundary, parts) == body else None


def _boundary(content_type: Optional[str]) -> Optional[bytes]:
    if not content_type or not content_type.lower().startswith("multipart/form-data"):
        return None
    for param in content_type.split(";")[1:]:
        k, _, v = param.strip().partition("=")
        if k.lower() == "boundary" and v:
            return v.strip('"').encode("ascii", "strict") if v.isascii() else None
    return None


def _redact_url(url: str) -> Tuple[str, List[str]]:
    """``url`` without its user name and password, and without the value of each query parameter whose name looks
    like a credential: (the URL, the names of the parameters whose value was removed)."""
    parts = urlsplit(url)
    netloc = parts.netloc.rpartition("@")[2]
    dropped: List[str] = []
    query = parts.query
    if query:
        kept = []
        for item in query.split("&"):
            name, eq, _ = item.partition("=")
            if is_credential_name(unquote(name)):
                dropped.append(unquote(name))
                kept.append(name + eq)
            else:
                kept.append(item)
        query = "&".join(kept)
    out = f"{parts.scheme}://{netloc}{parts.path}" + (f"?{query}" if parts.query else "")
    return out, dropped


class Recorder:
    """Writes each request given to :meth:`record` (or sent by a client given to :meth:`install`) to the
    ``plimsoll.requests`` JSON Lines file at ``path``. ``path`` must not exist yet, and neither may its uploads folder
    (``<path without its extension>.uploads``): a recording holds one run, and is never appended to. ``keep_headers``
    names more headers whose values to keep (a harness's own header that carries text the model sees); a name that
    looks like a credential is refused. The uploads folder is made with the recorder, so nothing can stand in its
    place. Safe to share between threads; the file is written under a lock, unbuffered, one whole line at a time
    before the request is sent, and a line whose write fails is cut back off the file (if that fails too, every later
    request is refused)."""

    def __init__(self, path: Any, *, keep_headers: Iterable[str] = ()) -> None:
        self.path = os.fspath(path)
        keep = tuple(h.lower() for h in keep_headers)
        bad = [h for h in keep if is_credential_name(h)]
        if bad:
            raise ValueError(f"keep_headers names a header that may carry a credential, which is never recorded: {bad}")
        self._keep = frozenset(CONTENT_HEADERS + keep)
        folder, name = os.path.split(os.path.abspath(self.path))
        self._uploads_name = os.path.splitext(name)[0] + ".uploads"
        self._uploads = os.path.join(folder, self._uploads_name)
        try:
            os.mkdir(self._uploads, 0o700)  # exclusive: a folder, file or link already there is refused
        except FileExistsError:
            raise FileExistsError(f"{self._uploads} already exists: a recording holds one run; choose a new path") from None
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            os.rmdir(self._uploads)
            raise FileExistsError(f"{self.path} already exists: a recording holds one run; choose a new path") from None
        self._file = os.fdopen(fd, "wb", buffering=0)
        st = os.lstat(self._uploads)
        self._uploads_id = (st.st_dev, st.st_ino)
        self._dir = os.open(self._uploads, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW) if _DIR_FD else None
        self._lock = threading.Lock()
        self._count = 0
        self._next = 1  # a request that failed to record keeps its number, so no later one reuses its uploads folder
        self._closed = False
        self._size = 0
        self._broken: Optional[str] = None
        self._write({"format": RECORDING_FORMAT, "version": RECORDING_VERSION})

    @property
    def count(self) -> int:
        """How many requests were recorded."""
        return self._count

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._file.close()
                if self._dir is not None:
                    os.close(self._dir)

    def __enter__(self) -> "Recorder":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _write(self, doc: Dict[str, Any]) -> None:
        """Writes one whole line, or nothing: a write that fails is cut back off the file, so a later line cannot carry
        it out (a buffered file keeps the bytes of a failed write and writes them with the next)."""
        line = memoryview((json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        try:
            while line:
                line = line[self._file.write(line) or _no_progress():]
        except BaseException as e:
            try:
                os.ftruncate(self._file.fileno(), self._size)
                self._file.seek(self._size)
            except OSError as undo:
                self._broken = f"a failed write could not be cut back off the file ({undo}), after {type(e).__name__}"
            raise
        self._size = self._file.tell()

    def record(self, method: str, url: str, headers: Sequence[Tuple[str, str]], body: bytes) -> int:
        """Writes one request: ``headers`` as (name, value) pairs in the order sent, ``body`` the bytes sent. Returns
        its number. Raises :class:`RecordingError` when it could not be written in full."""
        try:
            with self._lock:
                if self._closed:
                    raise RecordingError(f"the recorder for {self.path} is closed")
                if self._broken:
                    raise RecordingError(f"request not recorded, so not sent: {self._broken}")
                n, self._next = self._next, self._next + 1
                self._write(self._doc(n, method, url, headers, body))
                self._count += 1
                return n
        except RecordingError:
            raise
        except Exception as e:  # a full disk, a name the file system refuses: the request is not sent
            raise RecordingError(f"request not recorded, so not sent: {type(e).__name__}: {e}") from e

    def _doc(self, n: int, method: str, url: str, headers: Sequence[Tuple[str, str]], body: bytes) -> Dict[str, Any]:
        kept: Dict[str, str] = {}
        dropped: List[str] = []
        for name, value in headers:
            low = name.lower()
            if low in self._keep and not is_credential_name(low):
                kept[low] = f"{kept[low]}, {value}" if low in kept else value
            elif low not in dropped:
                dropped.append(low)
        clean_url, dropped_query = _redact_url(url)
        return {"request": n, "method": method, "url": clean_url, "headers": kept, "dropped_headers": dropped,
                "dropped_query": dropped_query, "body": self._body(n, kept, body)}

    def _body(self, n: int, headers: Dict[str, str], body: bytes) -> Optional[Dict[str, Any]]:
        if not body:
            return None
        ctype = headers.get("content-type")
        out: Dict[str, Any] = {"content_type": ctype, "sha256": hashlib.sha256(body).hexdigest()}
        encoded = headers.get("content-encoding", "identity").strip().lower() not in ("", "identity")
        boundary = None if encoded else _boundary(ctype)
        parts = _split_multipart(body, boundary) if boundary else None
        if parts is not None and boundary is not None:
            written = self._parts(n, parts)
            if written is not None:
                out["boundary"] = boundary.decode("ascii")
                out["multipart"] = written
                return out
        if not encoded and boundary is None:
            try:
                out["text"] = body.decode("utf-8")
                return out
            except UnicodeDecodeError:
                pass
        out["base64"] = base64.b64encode(body).decode("ascii")
        return out

    def _parts(self, n: int, parts: List[Tuple[bytes, bytes]]) -> Optional[List[Dict[str, Any]]]:
        """Each part as a record: its head as text, and its content as text, or, for an upload or content that is not
        UTF-8, as a file under the uploads folder. None (the body is kept as base64) when a head is not UTF-8."""
        heads: List[str] = []
        for head, _ in parts:
            try:
                heads.append(head.decode("utf-8"))
            except UnicodeDecodeError:
                return None
        out: List[Dict[str, Any]] = []
        for i, ((_, content), head) in enumerate(zip(parts, heads), 1):
            name = _upload_name(head)
            if name is None:
                try:
                    out.append({"head": head, "text": content.decode("utf-8")})
                    continue
                except UnicodeDecodeError:
                    name = "part"
            out.append({"head": head, **self._upload(n, i, _safe_name(name), content)})
        return out

    def _upload(self, n: int, i: int, name: str, content: bytes) -> Dict[str, Any]:
        """Writes one upload under the folder made with the recorder, through its open descriptor where the system has
        them, and only while the path still names that folder: one put in its place (a link) is refused, not followed."""
        st = os.lstat(self._uploads)
        if stat.S_ISLNK(st.st_mode) or (st.st_dev, st.st_ino) != self._uploads_id:
            raise RecordingError(f"request not recorded, so not sent: {self._uploads} is no longer the folder the "
                                 "recorder made")
        sub, flags = f"{n}.{i}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
        if self._dir is not None:
            os.mkdir(sub, 0o700, dir_fd=self._dir)
            folder = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW, dir_fd=self._dir)
            try:
                fd = os.open(name, flags, 0o600, dir_fd=folder)
            finally:
                os.close(folder)
        else:
            os.mkdir(os.path.join(self._uploads, sub), 0o700)
            fd = os.open(os.path.join(self._uploads, sub, name), flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        return {"file": f"{self._uploads_name}/{n}.{i}/{name}", "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest()}

    # --- the httpx2 / httpx clients ------------------------------------------------------------------

    def install(self, client: Any) -> Any:
        """Records every request ``client`` sends, and returns it. ``client`` is an httpx2 or httpx ``Client`` or
        ``AsyncClient`` (an SDK's ``DefaultHttpx2Client``, ``DefaultHttpxClient`` and their async forms are). Every
        transport it can send through is wrapped: the one it built and each one mounted on it, a proxy's from
        ``proxy=`` or the environment and every ``mounts=`` entry's (the form of OpenTelemetry's httpx instrumentation,
        which wraps ``_transport`` and every ``_mounts`` entry). A client whose class picks its transport its own way
        (it overrides ``_transport_for_url``), or a transport not of its library, is refused with TypeError, since its
        requests could go past the recording; a client already installed, with ValueError. An async client's file is
        written on the event loop's thread, one line per request."""
        mod, is_async = _client_library(client)
        own = getattr(mod, "AsyncClient" if is_async else "Client")
        mounts = getattr(client, "_mounts", None)
        if type(client)._transport_for_url is not own._transport_for_url or not isinstance(mounts, dict):
            raise TypeError(f"{type(client).__qualname__} chooses the transport of a request its own way, so the "
                            "recorder cannot cover every request it sends")
        wrapper = _transport_class(mod, is_async)
        every = [client._transport] + [t for t in mounts.values() if t is not None]
        if any(isinstance(t, wrapper) for t in every):
            raise ValueError("this client is already recorded")
        base = mod.AsyncBaseTransport if is_async else mod.BaseTransport
        odd = [type(t).__qualname__ for t in every if not isinstance(t, base)]
        if odd:
            raise TypeError(f"the client holds a transport that is not {mod.__name__}'s ({odd}): not recorded")
        client._transport = wrapper(self, client._transport)
        client._mounts = {pattern: None if t is None else wrapper(self, t) for pattern, t in mounts.items()}
        return client

    def _record_request(self, request: Any, body: bytes) -> None:
        headers = [(_header_text(k), _header_text(v)) for k, v in request.headers.raw]
        self.record(request.method, str(request.url), headers, body)


def _header_text(raw: bytes) -> str:
    """A header's bytes as text: UTF-8 when they are (httpx writes a value that is not ASCII as UTF-8), else Latin-1,
    which keeps every byte as one character."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


_LIBRARIES = ("httpx2", "httpx")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIR_FD = hasattr(os, "O_DIRECTORY") and {os.open, os.mkdir} <= os.supports_dir_fd


def _no_progress() -> int:
    raise OSError("the file took no byte of the line")


def _client_library(client: Any) -> Tuple[Any, bool]:
    """(httpx2 or httpx, whether async) for a client of one of them: a library already imported, since the client is."""
    for name in _LIBRARIES:
        mod = sys.modules.get(name)
        if mod is not None and isinstance(client, mod.AsyncClient):
            return mod, True
        if mod is not None and isinstance(client, mod.Client):
            return mod, False
    raise TypeError(f"the recorder covers a client of httpx2 or httpx, the HTTP libraries the OpenAI and Anthropic SDKs "
                    f"send through; a {type(client).__module__}.{type(client).__qualname__} is neither")


_CLASSES: Dict[Tuple[str, bool], Any] = {}


def _transport_class(mod: Any, is_async: bool) -> Any:
    key = (mod.__name__, is_async)
    if key in _CLASSES:
        return _CLASSES[key]

    def check(request: Any) -> None:
        if not isinstance(request, mod.Request):
            raise TypeError(f"a {mod.__name__} recording transport was given a {type(request).__module__} request")

    if is_async:
        class AsyncRecordingTransport(mod.AsyncBaseTransport):  # type: ignore[name-defined, misc]
            """Records each request, then sends it through the wrapped transport."""

            def __init__(self, recorder: Recorder, inner: Any) -> None:
                self.recorder, self.inner = recorder, inner

            async def handle_async_request(self, request: Any) -> Any:
                check(request)
                self.recorder._record_request(request, await request.aread())
                return await self.inner.handle_async_request(request)

            async def aclose(self) -> None:
                await self.inner.aclose()

            async def __aenter__(self) -> Any:
                await self.inner.__aenter__()
                return self

            async def __aexit__(self, *exc: Any) -> None:
                await self.inner.__aexit__(*exc)

        cls: Any = AsyncRecordingTransport
    else:
        class RecordingTransport(mod.BaseTransport):  # type: ignore[name-defined, misc]
            """Records each request, then sends it through the wrapped transport."""

            def __init__(self, recorder: Recorder, inner: Any) -> None:
                self.recorder, self.inner = recorder, inner

            def handle_request(self, request: Any) -> Any:
                check(request)
                self.recorder._record_request(request, request.read())
                return self.inner.handle_request(request)

            def close(self) -> None:
                self.inner.close()

            def __enter__(self) -> Any:
                self.inner.__enter__()
                return self

            def __exit__(self, *exc: Any) -> None:
                self.inner.__exit__(*exc)

        cls = RecordingTransport
    _CLASSES[key] = cls
    return cls
