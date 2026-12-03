"""A second reading of a raw answer, for the tests alone: written from RFC 9112's
grammar and the answer profile's rules, sharing no code with the client's reader or
with h11. The suite runs generated answers through both and fails on any answer the
two read differently, so the list of places where the client's reader departs from
the grammar is this file's TOLERANCES and nothing else that the generator can reach.

It reads a whole buffer at once, as a reader does that is handed everything in one
read, and it decides a line when the line's end has arrived, as any streaming reader
does: a line that never ends is waited for, not refused, until it is longer than the
limit on one line.

Two things it takes as h11 reads them, and says so here instead of in TOLERANCES,
because RFC 9110 and 9112 leave both to the recipient: a control character other
than NUL, CR, LF, VT and FF in a field value is kept (RFC 9110 5.5: a recipient MAY
retain such characters), and the reason phrase is not checked beyond being one line
(RFC 9112 4: a client SHOULD ignore the reason-phrase content).
"""

from __future__ import annotations

import re
from typing import FrozenSet, List, Tuple

# Where the client's reader gives another verdict than the grammar: the name, the raw-answer
# case that records it, and which way it differs. "accepts": the reader reads an answer the
# grammar refuses; in each of these the status and the body are the same under both readings.
# "refuses": the reader refuses an answer the grammar allows.
TOLERANCES = {
    "status-no-space": ("status-no-space-after-code", "accepts"),
    "chunk-size-trailing-space": ("chunk-size-trailing-space", "accepts"),
    "chunk-extension-unchecked": ("chunk-extension-not-grammar", "accepts"),
    "last-line-bare-lf": ("chunked-final-line-bare-lf", "accepts"),
    "chunk-extension-space-before": ("chunk-extension-space-before", "refuses"),
    "length-over-20-digits": ("length-21-digits", "refuses"),
    "chunk-size-over-20-digits": ("chunk-size-21-hex-digits", "refuses"),
}
ALL: FrozenSet[str] = frozenset(TOLERANCES)
NONE: FrozenSet[str] = frozenset()

_TOKEN = rb"[-!#$%&'*+.^_`|~0-9A-Za-z]+"
_VCHAR = rb"[^\x00\x09\x0a\x0b\x0c\x0d\x20]"  # field-vchar as kept: all but NUL and whitespace
_FIELD = re.compile(rb"(" + _TOKEN + rb"):[ \t]*((?:" + _VCHAR + rb"+(?:[ \t]+" + _VCHAR + rb"+)*)?)[ \t]*")
_REASON = rb"(?:[ \t]|" + _VCHAR + rb")*"
_STATUS_STRICT = re.compile(rb"HTTP/([0-9]\.[0-9]) ([0-9]{3}) " + _REASON)
_STATUS_TOLERANT = re.compile(rb"HTTP/([0-9]\.[0-9]) ([0-9]{3})(?: " + _REASON + rb")?")
_BLANK = re.compile(rb"\n\r?\n")
_QUOTED = rb'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*"'
_EXT_STRICT = rb"(?:[ \t]*;[ \t]*" + _TOKEN + rb"(?:[ \t]*=[ \t]*(?:" + _TOKEN + rb"|" + _QUOTED + rb"))?)*"

Verdict = Tuple[str, int, bytes]
MALFORMED: Verdict = ("malformed", 0, b"")
TOO_LARGE: Verdict = ("too-large", 0, b"")


class _Incomplete(Exception):
    pass


class _Refused(Exception):
    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict


def read(raw: bytes, closes: bool, *, max_body: int, margin: int, event_cap: int, tolerances: FrozenSet[str] = NONE) -> Verdict:
    """The verdict on raw handed over in one read, the peer then closing or staying
    silent: ("answer", status, body), or "malformed", "too-large", "cut-short" or
    "waits" with nothing. ``tolerances`` names the departures of TOLERANCES to make."""
    raw_cap = max_body + margin
    try:
        status, body, consumed = _message(raw[:raw_cap], max_body, event_cap, tolerances)
    except _Refused as r:
        return r.verdict
    except _Incomplete:
        if len(raw) > raw_cap:  # P1
            return TOO_LARGE
        return ("cut-short", 0, b"") if closes else ("waits", 0, b"")
    if len(raw) > consumed:  # P9
        return MALFORMED
    return ("answer", status, body)


def _event(seen: bytes, pos: int, end: int, event_cap: int) -> None:
    """P2 for the header block, chunk-size line or trailer block from pos: end is where
    it ends, or -1 while its end has not arrived."""
    length = (end if end >= 0 else len(seen)) - pos
    if length > event_cap:
        raise _Refused(MALFORMED)
    if end < 0:
        raise _Incomplete()


def _lines(block: bytes) -> List[bytes]:
    """The lines of a block that ends in its empty line: split at LF, one CR before it dropped."""
    lines = [line[:-1] if line.endswith(b"\r") else line for line in block.split(b"\n")]
    return lines[:-2]


def _fields(lines: List[bytes]) -> List[Tuple[bytes, bytes]]:
    joined: List[bytes] = []
    for line in lines:
        fold = re.match(rb"[ \t]+", line)
        if fold:
            if not joined:
                raise _Refused(MALFORMED)
            joined[-1] += b" " + line[fold.end() :]  # RFC 9112 5.2
        else:
            joined.append(line)
    fields = []
    for line in joined:
        m = _FIELD.fullmatch(line)
        if not m:
            raise _Refused(MALFORMED)
        fields.append((m.group(1).lower(), m.group(2)))
    return fields


def _message(seen: bytes, max_body: int, event_cap: int, tolerances: FrozenSet[str]) -> Tuple[int, bytes, int]:
    if seen[:1] and seen[0] < 0x21:
        raise _Refused(MALFORMED)  # RFC 9112 2.1 and 4: an answer begins with its status line, whose first byte is a letter
    m = _BLANK.search(seen)
    _event(seen, 0, m.end() if m else -1, event_cap)
    assert m is not None
    lines = _lines(seen[: m.end()])
    status_line = (_STATUS_TOLERANT if "status-no-space" in tolerances else _STATUS_STRICT).fullmatch(lines[0])
    if not status_line:
        raise _Refused(MALFORMED)
    fields = _fields(lines[1:])
    lengths = set()
    for name, value in fields:  # RFC 9112 6.3 rule 5
        if name == b"content-length":
            values = {v.strip(b" \t") for v in value.split(b",")}
            if len(values) != 1:
                raise _Refused(MALFORMED)
            lengths |= values
    if len(lengths) > 1 or any(not re.fullmatch(rb"[0-9]+", v) for v in lengths):
        raise _Refused(MALFORMED)
    if "length-over-20-digits" in tolerances and any(len(v) > 20 for v in lengths):
        raise _Refused(MALFORMED)
    codings = [value for name, value in fields if name == b"transfer-encoding"]
    if len(codings) > 1 or any(c.lower() != b"chunked" for c in codings):
        raise _Refused(MALFORMED)  # RFC 9112 6.1, 7.4
    status = int(status_line.group(2))
    if status < 200:  # below 100 is no status code; 1xx is P3
        raise _Refused(MALFORMED)
    if status_line.group(1) != b"1.1":  # P4
        raise _Refused(MALFORMED)
    if status in (204, 205, 304):  # P10
        raise _Refused(MALFORMED)
    if len(lengths) + len(codings) != 1:  # P5
        raise _Refused(MALFORMED)
    if lengths and int(next(iter(lengths))) > max_body:  # P6
        raise _Refused(TOO_LARGE)
    for name, value in fields:  # P12
        if name == b"content-encoding" and any(c.strip(b" \t").lower() != b"identity" for c in value.split(b",")):
            raise _Refused(MALFORMED)
    pos = m.end()
    if lengths:
        n = int(next(iter(lengths)))
        if len(seen) - pos < n:
            raise _Incomplete()
        return status, seen[pos : pos + n], pos + n
    body = bytearray()
    while True:
        end = seen.find(b"\r\n", pos)
        _event(seen, pos, end + 2 if end >= 0 else -1, event_cap)
        line = seen[pos:end]
        pos = end + 2
        size = re.match(rb"[0-9A-Fa-f]+", line)
        if not size:
            raise _Refused(MALFORMED)
        if "chunk-size-over-20-digits" in tolerances and len(size.group()) > 20:
            raise _Refused(MALFORMED)
        rest = line[size.end() :]
        if b"\n" in rest:
            raise _Refused(MALFORMED)
        if "chunk-size-trailing-space" in tolerances and not rest.strip(b" \t"):
            rest = b""
        if "chunk-extension-unchecked" in tolerances and rest.startswith(b";"):
            rest = b""
        if "chunk-extension-space-before" in tolerances and rest[:1] in (b" ", b"\t"):
            raise _Refused(MALFORMED)
        if not re.fullmatch(_EXT_STRICT, rest):
            raise _Refused(MALFORMED)
        n = int(size.group(), 16)
        if n == 0:
            break
        body += seen[pos : pos + n]
        if len(body) > max_body:  # P7
            raise _Refused(TOO_LARGE)
        if len(seen) - pos < n:
            raise _Incomplete()
        pos += n
        footer = seen[pos : pos + 2]
        if footer != b"\r\n"[: len(footer)]:
            raise _Refused(MALFORMED)
        if len(footer) < 2:
            raise _Incomplete()
        pos += 2
    # After the last chunk: the empty line, or a trailer block that ends in one.
    if seen[pos : pos + 2] == b"\r\n":
        return status, bytes(body), pos + 2
    if seen[pos : pos + 1] == b"\n":
        if "last-line-bare-lf" in tolerances:
            return status, bytes(body), pos + 1
        raise _Refused(MALFORMED)
    m = _BLANK.search(seen, pos)
    _event(seen, pos, m.end() if m else -1, event_cap)
    raise _Refused(MALFORMED)  # P8, or lines that are no fields
