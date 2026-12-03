"""How a real daemon frames a large answer, measured on the wire.

The exchange's reader (plimsoll_client/_exchange.py) refuses an answer whose raw bytes
exceed the body limit by more than a margin of 1 MiB, whatever they decode to. That
margin is right only if a daemon's own framing is small beside its body: Go's HTTP
server chunks an answer whose length the handler did not state, one chunk for each
write the handler makes, so the framing depends on how the handler writes. This test
asks the real handler for an answer as large as the wasm provider gives (about 88 KB),
reads the raw bytes off a socket, and checks that framing in the same proportion on an
answer of the whole body limit would stay far inside the margin. It does not measure an
answer of many megabytes; it assumes one is chunked no finer than this one.

It needs nothing but the standard library and the wasm daemon the Go test serves.
"""

from __future__ import annotations

import re
import socket
import unittest
from typing import Any, Dict, Tuple
from unittest.mock import patch
from urllib.parse import urlsplit

from plimsoll_client import MAX_RESPONSE_BYTES, Client
from plimsoll_client._exchange import SERVICE
from plimsoll_client._transport import Transport
from plimsoll_client._wire import dumps, loads

from ._env import setting

RAW_MARGIN = 1 << 20  # the reader's; tests/test_exchange.py holds the reader to this number


class _Taken(Exception):
    pass


def unchunk(rest: bytes) -> Tuple[bytes, int]:
    """A chunked body's data and its number of chunks, read strictly."""
    body, chunks, at = bytearray(), 0, 0
    while True:
        end = rest.index(b"\r\n", at)
        size = int(re.fullmatch(rb"[0-9A-Fa-f]+", rest[at:end]).group(), 16)  # type: ignore[union-attr]
        at = end + 2
        if size == 0:
            if rest[at:] != b"\r\n":
                raise AssertionError(f"after the last chunk: {rest[at : at + 40]!r}")
            return bytes(body), chunks
        body += rest[at : at + size]
        if rest[at + size : at + size + 2] != b"\r\n":
            raise AssertionError("a chunk's data does not end in CRLF")
        at += size + 2
        chunks += 1


class Framing(unittest.TestCase):
    def test_a_large_answers_framing_is_far_inside_the_readers_margin(self) -> None:
        url = setting("PLIMSOLL_WASM_URL")
        # The request is the client's own, taken from it before it is sent.
        taken: Dict[str, Any] = {}

        def take(self: Transport, method: str, body: Dict[str, Any], path: str, cancel: Any = None) -> Any:
            taken.update(method=method, body=body)
            raise _Taken()

        with patch.object(Transport, "call", take), self.assertRaises(_Taken):
            Client(url).run_javascript("console.log('x'.repeat(4 << 20))", timeout=60)
        data = dumps(taken["body"])
        u = urlsplit(url)
        request = (
            f"POST {u.path.rstrip('/')}/{SERVICE}/{taken['method']} HTTP/1.1\r\nHost: {u.netloc}\r\nContent-Type: application/json\r\n"
            f"Connect-Protocol-Version: 1\r\nAccept-Encoding: identity\r\nConnection: close\r\nPlimsoll-Request-Id: {'0' * 32}\r\n"
            f"Content-Length: {len(data)}\r\n\r\n"
        ).encode("ascii") + data
        with socket.create_connection((u.hostname, u.port), timeout=120) as s:
            s.sendall(request)
            raw = b"".join(iter(lambda: s.recv(1 << 16), b""))
        head, _, rest = raw.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 "), head[:80])
        fields = head.lower()
        if b"\r\ntransfer-encoding: chunked" in fields:
            self.assertNotIn(b"\r\ncontent-length:", fields)
            body, chunks = unchunk(rest)
            framing = "chunked"
        else:
            self.assertIn(b"\r\ncontent-length: %d" % len(rest), fields)
            body, chunks = rest, 0
            framing = "a stated length"
        answer = loads(body)
        self.assertIsInstance(answer, dict)
        # The wasm provider keeps 64 KiB of a snippet's output, which base64 makes about 88 KB of answer.
        self.assertGreater(len(body), 64 << 10, "the answer is too small to say how a large one is framed")
        overhead = len(raw) - len(body)
        # The same handler writing an answer of the whole limit: the header block once, and
        # the chunk framing in proportion to the body.
        at_the_limit = len(head) + 4 + (overhead - len(head) - 4) * MAX_RESPONSE_BYTES // len(body) + 16
        print(
            f"\na {len(body)}-byte answer from the real handler: {framing}, {chunks} chunks, {len(raw)} raw bytes, {overhead} of them framing "
            f"({len(head) + 4} the header block); the same framing at the {MAX_RESPONSE_BYTES}-byte limit: about {at_the_limit} bytes of the {RAW_MARGIN} allowed"
        )
        self.assertLess(at_the_limit, RAW_MARGIN // 16, "the daemon's framing has grown to within a sixteenth of the reader's raw-byte margin")


if __name__ == "__main__":
    unittest.main()
