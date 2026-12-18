"""The answer-key tripwire: find sealed values in what a model under test was sent.

A harness (the program that runs an evaluation) records every request it sends to the model
under test, and lists in a *sealed-values file* what must never be in one: truth labels,
hidden fields, the reference's numbers, the names of planted test files. :func:`scan` walks
every string, object key and number of every recorded request, and the name of every file
and directory recorded, and reports each sealed value it finds by file, place in the request
and the value's id. A report never repeats a sealed value, a name that holds one included,
so it can be published beside the evidence. :func:`find_sealed` checks one request object
before it is sent.

The canary run (:func:`make_canary`, :func:`check_canary`) tests the harness instead of one
run's data: the harness plants generated marker values in every hidden place for one run,
and the check fails when a marker reaches a request, or when a place's marker is in none of
the hidden files (a canary that was never planted proves nothing).

``python -m plimsoll_client.tripwire`` runs both from the command line (:func:`main`): exit 0
when nothing is found and every entry was read, 1 on a finding (a sealed value in a request, an
unplanted canary place), 2 on a usage error, an input that does not load, or any other error, 3
when nothing is found but some entry was not read, or nothing at all was (:func:`verdict`): a
clean result over what was not read is not an all-clear, so it is never given one.

The scan fails closed: every blob it meets (a file, what a compressed layer of it unpacks to, a base64 payload in
it) is recorded when met, and counts as read only when :func:`_blob` reaches its end and marks it covered. A path that
forgets part of the work leaves a blob uncovered, and the file unread.

Standard library only, no plimsoll server. ``docs/answer-key-tripwire.md`` in the plimsoll
repository describes the file formats, the matching rules and what the tripwire cannot find.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import hashlib
import io
import json
import os
import re
import secrets
import stat
import string
import sys
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal, InvalidOperation
from typing import Any, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, TextIO, Tuple
from urllib.parse import unquote

SEALED_VERSION = 1

# The most of a file that is searched as text, and the most one file's compressed layers and base64 payloads unpack
# to, together. Every byte of every file is searched for the strong values, whatever its size; a file past this size,
# or what unpacks past it, is unread (over_limit).
MAX_TEXT_BYTES = 64 << 20
# How many layers are opened one inside another: a gzip of a gzip of a file is two, a base64 payload is one.
MAX_DEPTH = 3
# A run of base64 characters this long is a payload, not prose: it is decoded and searched as a blob, and its
# characters as written are searched only for text values of MIN_PAYLOAD_TEXT characters or more, since a shorter one
# turns up in base64 by chance. 256 characters hold 192 bytes; a SHA-256 in hex (64) or base64 (44) stays text.
MIN_BASE64_RUN = 256
# The shortest whole string that is decoded as base64 when no payload was found in it: an API that takes a file as a
# bare base64 field sends it so, with no data: prefix. The string is still searched as written, so this only adds.
MIN_WHOLE_BASE64 = 8
# The shortest text value that is strong (_strong): searched in every byte, and in a payload's characters as written.
# A value of 8 characters turns up in random base64 at a given place about once in 32^8 (10^12).
MIN_PAYLOAD_TEXT = 8
# The fewest significant digits a number value must need, however it is written within its tolerance, to be strong.
MIN_NUMBER_DIGITS = 5
# How many times over a string's JSON escapes are decoded (JSON text inside a JSON string inside a file not read as
# JSON is twice).
JSON_ESCAPE_PASSES = 3
_HEX64 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_WORD_CHAR = re.compile(r"[^\W_]")  # a letter or digit, in any script
_NUMBER = re.compile(r"(?<![^\W_])(?<![.])([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?(?![0-9])(?!\.[0-9])")
# Digits grouped in threes by commas or underscores (4,127.46 as Python's f"{x:,}" writes it, 4_127.46 as a Python
# literal), read once more without the separators: _NUMBER alone reads 4,127.46 as 4 and 127.46.
# A match starts only at a run's first group: no start after a comma, and none after a digit and an underscore.
# Without (?<![0-9]_), every group of "123_" * k + "1" was a start that read the rest of the run and gave it back, so
# 80,000 characters took 9 s and a megabyte of model output would take about half an hour.
_GROUPED = re.compile(r"(?<![^\W_])(?<![.,])(?<![0-9]_)[0-9]{1,3}([,_])[0-9]{3}(?:\1[0-9]{3})*(?:\.[0-9]+)?(?![0-9])(?!\.[0-9])(?![,_][0-9])")
_TIMECODE = re.compile(r"(?<![0-9:.])(?:([0-9]{1,3}):)?([0-9]{1,2}):([0-9]{2})(\.[0-9]+)?(?![0-9:])")
_DATA_URL = re.compile(r"data:([A-Za-z0-9!#$&^_.+-]*/[A-Za-z0-9!#$&^_.+-]*)?((?:;[^;,\s]*)*?);base64,([A-Za-z0-9+/_-]+=*)", re.I)
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}=*" % MIN_BASE64_RUN)
_BASE64_LINE = re.compile(r"\A[A-Za-z0-9+/_-]+=*\Z")
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_PLACE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")

# The command's exit statuses, decided by verdict() alone.
EXIT_CLEAN, EXIT_FOUND, EXIT_USAGE, EXIT_UNREAD = 0, 1, 2, 3

# Every reason an entry under the paths given is not read, or not read in full, and the words a report says it in; a
# report adds what exactly (a format's name, a size, the system's error). An entry with one of these takes the
# all-clear away (verdict()).
UNREAD_REASONS: Dict[str, str] = {
    "not_a_file": "not a regular file, so not read",
    "link_not_followed": "a symbolic link, which is not followed",
    "cannot_read": "not readable: it could not be opened, listed or read to its end",
    "over_limit": "past a limit, so not searched in full",
    "container_not_opened": "compressed or packed data that was not opened in full",
    "not_text": "not all text, so its short values and small numbers were not searched in all of it",
}


def _lzma_alone() -> bytes:
    """The first 14 bytes of a legacy .lzma file written with the usual settings, as a pattern: the properties byte
    0x5D, a dictionary size of 4 KiB or more that is 2^n or 2^n + 2^(n-1) (or all ones), a size that is unknown (all
    ones) or under 2^38, and the zero byte every LZMA stream starts with."""
    sizes = {1 << n for n in range(12, 32)} | {3 << (n - 1) for n in range(12, 32)} | {0xFFFFFFFF}
    dicts = b"|".join(re.escape(d.to_bytes(4, "little")) for d in sorted(sizes))
    return rb"\x5d(?=.{4}(?:\xff{8}|.{4}[\x00-\x3f]\x00\x00\x00)\x00)(?:" + dicts + rb")"




# Compressed and packed data, by its bytes, never by the file's name: (kind, the name suffix it usually carries, its
# first bytes, where it is looked for). Every kind is looked for at the start of a blob. "anywhere": also at every other
# place in it. "member": also at the start of each member of a tar. "start": nowhere else. A blob that starts as a kind
# in _OPENED is opened by the standard library's own reader, all or nothing (_unpack); any other packed data found
# makes the blob unread. bzip2's first bytes include its first block's (or its end of stream's) 48-bit mark, and
# gzip's the flag byte, whose top three bits are never set. zlib and compress (.Z) data have no reader here: unread.
_PACKED: Tuple[Tuple[str, str, bytes, str], ...] = (
    ("gzip", ".gz", rb"\x1f\x8b\x08[\x00-\x1f]", "anywhere"),
    ("bzip2", ".bz2", rb"BZh[1-9](?:\x31\x41\x59\x26\x53\x59|\x17\x72\x45\x38\x50\x90)", "anywhere"),
    ("xz", ".xz", rb"\xfd7zXZ\x00", "anywhere"),
    ("zip", ".zip", rb"PK(?:\x03\x04|\x05\x06|\x07\x08)", "anywhere"),
    ("7z", ".7z", rb"7z\xbc\xaf\x27\x1c", "anywhere"),
    ("rar", ".rar", rb"Rar!\x1a\x07", "anywhere"),
    ("lzip", ".lz", rb"LZIP[\x00\x01]", "anywhere"),
    ("lzma", ".lzma", _lzma_alone(), "anywhere"),
    ("zstd", ".zst", rb"(?:\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18)", "member"),  # a frame, or a skippable one
    ("lz4", ".lz4", rb"\x04\x22\x4d\x18", "member"),
    ("zlib", ".zz", rb"x[\x01\x5e\x9c\xda]", "start"),
    ("compress", ".Z", rb"\x1f\x9d[\x09-\x10\x89-\x90]", "start"),  # the most bits a code takes, and block mode
)
# Away from the start, two kinds are known by more than their first bytes: a gzip member by its whole 10-byte header
# (the extra flags 0, 2 or 4, an operating system under 14 or 255), a zip by an entry's header with a version and a
# method a zip can carry, or by the record that ends an empty zip.
_INSIDE = {"gzip": rb"\x1f\x8b\x08[\x00-\x1f].{4}[\x00\x02\x04][\x00-\x0d\xff]",
           "zip": rb"PK(?:\x03\x04[\x00-\x7f]\x00..[\x00-\x63]\x00|\x05\x06\x00\x00\x00\x00)"}
_OPENED = {"gzip": ("gzip", "GzipFile"), "bzip2": ("bz2", "BZ2File"), "xz": ("lzma", "LZMAFile")}
_SUFFIX = {kind: suffix for kind, suffix, _, _ in _PACKED}

_MAGIC = re.compile(b"|".join(b"(" + magic + b")" for _, _, magic, _ in _PACKED), re.S)
# One pattern a kind for each place past the start: a search for one kind is a search for its first byte.
_ANYWHERE = [(kind, re.compile(_INSIDE.get(kind, magic), re.S)) for kind, _, magic, where in _PACKED
             if where == "anywhere"]
_AT_MEMBER = [(kind, re.compile(magic, re.S)) for kind, _, magic, where in _PACKED if where == "member"]
_GZIP_MEMBER = re.compile(_INSIDE["gzip"], re.S)

_TEXT_OPTIONS = {"case_sensitive", "whole_word"}
_NUMBER_OPTIONS = {"tolerance", "timecode"}
_COMMON = {"id", "place"}
_KINDS = ("text", "number", "sha256")


class SealedFileError(ValueError):
    """A sealed-values file that does not load. It is refused whole: a file that loads with a
    typo checks for less than its author believes."""


@dataclass(frozen=True)
class SealedValue:
    """One value that must not reach the model under test. Exactly one of ``text``,
    ``number`` and ``sha256`` is set."""

    id: str
    place: str = ""
    text: Optional[str] = None
    case_sensitive: bool = False
    whole_word: bool = True
    number: Optional[Decimal] = None
    tolerance: Decimal = Decimal(0)
    timecode: bool = False
    sha256: Optional[str] = None

    @property
    def kind(self) -> str:
        return "text" if self.text is not None else "number" if self.number is not None else "sha256"

    @property
    def weak(self) -> bool:
        """Short enough to turn up in unrelated text: a hit on it needs a look before it is
        called a leak. A canary run has no weak values."""
        if self.text is not None:
            return len(self.text.strip()) < 4
        if self.number is not None:
            digits = format(abs(self.number).normalize(), "f").replace(".", "").lstrip("0")
            return len(digits) < 3 and self.tolerance == 0
        return False


@dataclass(frozen=True)
class Sealed:
    """A loaded sealed-values file. ``sha256`` is the digest of the file as read, so a report
    can name exactly which set it checked for without repeating it."""

    values: Tuple[SealedValue, ...]
    sha256: str = ""
    path: str = ""
    _patterns: Dict[str, "re.Pattern[str]"] = field(default_factory=dict, repr=False, compare=False)
    _derived: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def first_word(self, v: SealedValue) -> Optional[str]:
        """The value's first word as a substring test (lowercased unless case matters), or
        None when the value is not ASCII."""
        assert v.text is not None
        if not v.text.isascii():
            return None
        w = v.text.split()[0]
        return w if v.case_sensitive else w.lower()

    def pattern(self, v: SealedValue) -> "re.Pattern[str]":
        p = self._patterns.get(v.id)
        if p is None:
            p = _text_pattern(v)
            self._patterns[v.id] = p
        return p


@dataclass(frozen=True)
class Hit:
    """One sealed value found. ``location`` is a JSON path (``$.messages[1].content``),
    prefixed with ``line N`` in a JSON Lines file, or ``line N, column C`` in plain text;
    ``how`` says what matched: ``text``, ``number``, ``timecode``, ``key`` (an object key, named
    in the path by its position, ``<key 2>``, so the path does not repeat the value),
    ``digest`` (a string, payload or file whose SHA-256 is sealed), with ``, base64`` or
    ``, percent-decoded`` when it was found only after decoding. ``count`` is how many times
    it was found there. ``pointer`` is ``location`` with every object key named by its
    position (``$.<key 0>[1].<key 2>``), for a report that must carry no text the recorded
    requests hold (one uploaded to another service); a location outside a JSON document is
    its own pointer."""

    file: str
    location: str
    sealed_id: str
    how: str
    count: int = 1
    pointer: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "location": self.location, "sealed_id": self.sealed_id,
                "how": self.how, "count": self.count}


class Unread(NamedTuple):
    """An entry under the paths given that was not read, or not read in full: the name the report shows it by, why (a
    key of :data:`UNREAD_REASONS`), and what exactly (a format's name, a size, the system's error)."""

    file: str
    reason: str
    detail: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {"file": self.file, "reason": self.reason, "detail": self.detail}


@dataclass
class Report:
    """What :func:`scan` found. ``unread`` names each entry under the paths given that was not read, or not read in
    full (:class:`Unread`); any one of them takes the all-clear away (:func:`verdict`). ``files`` counts the files
    whose every byte was searched and that hold something other than white space and NUL bytes; no file counted is
    no all-clear either. ``notes`` say what was read in another way (a file that is not UTF-8, a ``.json`` file that
    did not parse, a file with nothing in it, a link whose target is read under its own name). ``digests`` is each
    file's SHA-256 as stored, by its shown name, for a record that must name exactly what a scan saw. ``to_dict``
    states the verdict (``clean``, ``found``, ``unread``)."""

    sealed: Sealed
    hits: List[Hit] = field(default_factory=list)
    files: int = 0
    notes: List[str] = field(default_factory=list)
    unread: List[Unread] = field(default_factory=list)
    digests: Dict[str, str] = field(default_factory=dict)

    @property
    def weak(self) -> List[str]:
        return [v.id for v in self.sealed.values if v.weak]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check": "answer-key tripwire",
            "verdict": VERDICT_WORDS[verdict(self)],
            "sealed_file": self.sealed.path,
            "sealed_sha256": self.sealed.sha256,
            "sealed_values": len(self.sealed.values),
            "weak_values": self.weak,
            "files": self.files,
            "hits": [h.to_dict() for h in self.hits],
            "unread": [u.to_dict() for u in self.unread],
            "notes": list(self.notes),
        }


# The verdict as a JSON report states it.
VERDICT_WORDS = {EXIT_CLEAN: "clean", EXIT_FOUND: "found", EXIT_UNREAD: "unread"}


def _verdict(found: bool, unread: Sequence[Unread], read: int) -> int:
    """The one rule for both checks: a finding is a finding whatever was left unread; with none, an entry not read
    takes the all-clear away, and so does reading no file at all (an empty or mistyped folder, a harness that recorded
    nothing)."""
    if found:
        return EXIT_FOUND
    return EXIT_UNREAD if unread or not read else EXIT_CLEAN


def verdict(report: "Report") -> int:
    """The tripwire's verdict on a scan, as the command's exit status: :data:`EXIT_FOUND` on any hit,
    :data:`EXIT_UNREAD` when there is none but an entry was not read (``report.unread``) or no file was read,
    :data:`EXIT_CLEAN` otherwise. Only EXIT_CLEAN is an all-clear: an empty ``report.hits`` is not one."""
    return _verdict(bool(report.hits), report.unread, report.files)


# What a printed line must not carry raw: control characters, the line and paragraph separators, the marks that
# reverse the order text is shown in, and surrogates (a file name's bytes that are not UTF-8, as Python reads them).
_UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069"
                          "\ud800-\udfff]")
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(m: "re.Match[str]") -> str:
    c = m.group(0)
    o = ord(c)
    if c in _NAMED_ESCAPES:
        return _NAMED_ESCAPES[c]
    if 0xDC80 <= o <= 0xDCFF:  # a byte of a name that is not UTF-8, read with surrogateescape: shown as that byte
        return f"\\x{o - 0xDC00:02x}"
    return f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}"


def printable(text: str) -> str:
    """``text`` safe to print on one line: every character :data:`_UNPRINTABLE` names escaped as Python writes it
    (``\\n``, ``\\x1b``, ``\\u202e``; a name's byte that is not UTF-8 as ``\\xff``). A backslash is left as it is.
    Every text line the command prints goes through this; the JSON report escapes by itself."""
    return _UNPRINTABLE.sub(_escape, text)


def unread_lines(unread: Iterable[Unread], prefix: str = "unread") -> List[str]:
    """One line per entry not read: its shown name, the reason in words and what exactly. No line holds a sealed
    value (a name that holds one is already shown as ``<name N>``), and none a character that could start or erase a
    line."""
    return [printable(f"{prefix}: {u.file}: {UNREAD_REASONS[u.reason]}" + (f": {u.detail}" if u.detail else ""))
            for u in unread]


def unread_clause(report: "Report") -> str:
    """What the last line of a report adds when an entry was not read, or no file was: empty when every entry under
    the paths given was read."""
    n = len(report.unread)
    if n:
        return f", but {n} {'entry was' if n == 1 else 'entries were'} not read: not an all-clear"
    return ": no file with anything in it was read, not an all-clear" if not report.files else ""


# --- the sealed-values file ---------------------------------------------------------------


def load_sealed(path: str) -> Sealed:
    """Reads and checks a sealed-values file (:data:`SEALED_VERSION`); raises
    :class:`SealedFileError` on anything malformed."""
    with open(path, "rb") as f:
        raw = f.read()
    try:
        doc = json.loads(raw.decode("utf-8"), parse_float=Decimal)
    except (UnicodeDecodeError, ValueError) as e:
        raise SealedFileError(f"{path}: not a JSON document: {e}") from None
    s = parse_sealed(doc, where=path)
    return Sealed(values=s.values, sha256=hashlib.sha256(raw).hexdigest(), path=path)


def parse_sealed(doc: Any, where: str = "sealed values") -> Sealed:
    """Checks a sealed-values document already parsed from JSON (numbers may be ``Decimal``,
    ``int`` or ``float``; a ``float`` is read through its shortest decimal form)."""
    if not isinstance(doc, Mapping):
        raise SealedFileError(f"{where}: the document must be a JSON object")
    extra = set(doc) - {"version", "values"}
    if extra:
        raise SealedFileError(f"{where}: unknown field(s) {sorted(extra)}")
    if doc.get("version") != SEALED_VERSION or isinstance(doc.get("version"), bool):
        raise SealedFileError(f"{where}: version must be {SEALED_VERSION}")
    entries = doc.get("values")
    if not isinstance(entries, list) or not entries:
        raise SealedFileError(f"{where}: values must be a non-empty list")
    out: List[SealedValue] = []
    seen = set()
    for i, e in enumerate(entries):
        at = f"{where}: values[{i}]"
        if not isinstance(e, Mapping):
            raise SealedFileError(f"{at}: must be an object")
        vid = e.get("id")
        if not isinstance(vid, str) or not vid.strip() or vid != vid.strip():
            raise SealedFileError(f"{at}: id must be a non-empty string without surrounding spaces")
        if vid in seen:
            raise SealedFileError(f"{at}: id {vid!r} is used twice")
        seen.add(vid)
        at = f"{where}: value {vid!r}"
        kinds = [k for k in _KINDS if k in e]
        if len(kinds) != 1:
            raise SealedFileError(f"{at}: must hold exactly one of text, number or sha256")
        kind = kinds[0]
        allowed = _COMMON | {kind} | (_TEXT_OPTIONS if kind == "text" else _NUMBER_OPTIONS if kind == "number" else set())
        extra = set(e) - allowed
        if extra:
            raise SealedFileError(f"{at}: field(s) {sorted(extra)} do not apply to a {kind} value")
        place = e.get("place", "")
        if not isinstance(place, str) or (place and not _PLACE.match(place)):
            raise SealedFileError(f"{at}: place must be letters, digits and . _ : / - (at most 128)")
        if kind == "text":
            text = e["text"]
            if not isinstance(text, str) or not text.strip():
                raise SealedFileError(f"{at}: text must be a non-empty string")
            out.append(SealedValue(id=vid, place=place, text=text,
                                   case_sensitive=_bool(e, "case_sensitive", False, at),
                                   whole_word=_bool(e, "whole_word", True, at)))
        elif kind == "number":
            num = _decimal(e["number"], f"{at}: number")
            tol = _decimal(e.get("tolerance", 0), f"{at}: tolerance")
            if tol < 0:
                raise SealedFileError(f"{at}: tolerance must not be negative")
            out.append(SealedValue(id=vid, place=place, number=num, tolerance=tol,
                                   timecode=_bool(e, "timecode", False, at)))
        else:
            digest = e["sha256"]
            if not isinstance(digest, str) or not _HEX64.match(digest):
                raise SealedFileError(f"{at}: sha256 must be 64 hex characters")
            out.append(SealedValue(id=vid, place=place, sha256=digest.lower()))
    return Sealed(values=tuple(out))


def _bool(e: Mapping[str, Any], key: str, default: bool, at: str) -> bool:
    v = e.get(key, default)
    if not isinstance(v, bool):
        raise SealedFileError(f"{at}: {key} must be true or false")
    return v


def _decimal(v: Any, at: str) -> Decimal:
    if isinstance(v, bool):
        raise SealedFileError(f"{at} must be a number, not true or false")
    try:
        if isinstance(v, float):
            d = Decimal(repr(v))
        elif isinstance(v, (int, Decimal)):
            d = Decimal(v)
        elif isinstance(v, str) and v.strip() == v and v:
            d = Decimal(v)
        else:
            raise InvalidOperation
    except (InvalidOperation, ValueError):
        raise SealedFileError(f"{at} must be a number or a decimal string") from None
    if not d.is_finite():
        raise SealedFileError(f"{at} must be finite")
    return d


def _text_pattern(v: SealedValue) -> "re.Pattern[str]":
    assert v.text is not None
    words = v.text.split()
    body = r"\s+".join(re.escape(w) for w in words)
    if v.whole_word:
        if _WORD_CHAR.match(words[0][0]):
            body = r"(?<![^\W_])" + body
        if _WORD_CHAR.match(words[-1][-1]):
            body += r"(?![^\W_])"
    return re.compile(body, 0 if v.case_sensitive else re.IGNORECASE)


# --- matching --------------------------------------------------------------------------------


class _Collector:
    def __init__(self, file: str, suffix: str = "") -> None:
        self.file = file
        # Added to every hit's how: ", gzip" for what was found only after decompressing the file.
        self.suffix = suffix
        self.found: Dict[Tuple[str, str, str], int] = {}
        # A JSON location's pointer (Hit.pointer), registered by _walk. Locations are unique
        # within a file: an object's keys are, and a masked key's <key N> is written apart.
        self.pointers: Dict[str, str] = {}
        # The file being searched, how many layers deep this text lies and the blob's where, for a base64 payload met
        # in it (_payload); None where there is no file (a file's name).
        self.layer: Optional[Tuple["_File", int, str]] = None

    def child(self, suffix: str) -> "_Collector":
        """A collector for another reading of the same text: same file and layer, its own suffix."""
        c = _Collector(self.file, suffix)
        c.layer = self.layer
        return c

    def add(self, location: str, vid: str, how: str, n: int = 1) -> None:
        key = (location, vid, how + self.suffix)
        self.found[key] = self.found.get(key, 0) + n

    def hits(self) -> List[Hit]:
        return [Hit(self.file, loc, vid, how, n, self.pointers.get(loc, loc)) for (loc, vid, how), n in self.found.items()]

    def ids(self) -> set:
        return {vid for _, vid, _ in self.found}

    def add_new(self, other: "_Collector", known: Optional[set] = None) -> None:
        """Takes ``other``'s hits on every sealed value not in ``known`` (by default, the values this collector has
        found): a second way of reading the same bytes adds what the first missed, never a second line for what it
        found."""
        known = self.ids() if known is None else known
        for key, n in other.found.items():
            if key[1] not in known:
                self.found[key] = self.found.get(key, 0) + n
        for location, pointer in other.pointers.items():
            self.pointers.setdefault(location, pointer)


def _number_matches(v: SealedValue, x: Decimal) -> bool:
    assert v.number is not None
    try:
        return abs(abs(x) - abs(v.number)) <= v.tolerance
    except ArithmeticError:
        # A token like 1e999999 in a recorded request is past Decimal's range. It is not a
        # sealed value, and one such token must not end the scan of everything after it.
        return False


def _digests(raw: bytes) -> Iterator[str]:
    yield hashlib.sha256(raw).hexdigest()
    stripped = raw.rstrip(b"\r\n")
    if stripped != raw:
        yield hashlib.sha256(stripped).hexdigest()
    yield hashlib.sha256(stripped + b"\n").hexdigest()


def _utf8(s: str) -> bytes:
    """``s`` as bytes for its digest. A file name that is not UTF-8 holds its bytes as surrogates, and gets them back;
    a JSON string can hold a lone surrogate (``"\\ud800"``), which is kept as UTF-8 writes it without the check. Either
    way one odd string never ends the scan."""
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:
        pass
    try:
        return s.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return s.encode("utf-8", "surrogatepass")


def _check_digest(raw: bytes, sealed: Sealed, out: _Collector, location: str, how: str) -> None:
    digests = set(_digests(raw))
    for v in sealed.values:
        if v.sha256 is not None and v.sha256 in digests:
            out.add(location, v.id, how)


def _b64decode(run: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", run)
    alt = b"-_" if ("-" in compact or "_" in compact) else None
    padded = compact.rstrip("=")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded, altchars=alt, validate=True)
    except (binascii.Error, ValueError):
        return None



def _printable(text: str) -> bool:
    """Whether decoded text reads as text: nine in ten of its characters printable or a line break or tab. A payload's
    bytes that decode but read otherwise are searched for the strong values alone (random letters decode so by chance)."""
    return bool(text) and sum(1 for c in text if c.isprintable() or c in "\n\r\t") >= 0.9 * len(text)



def _mixed(run: str) -> bool:
    # Base64 of anything but a few repeated bytes holds capitals, small letters and digits; a
    # long identifier or path segment of one case does not, and stays text.
    return bool(re.search(r"[A-Z]", run) and re.search(r"[a-z]", run) and re.search(r"[0-9]", run))


def _wrapped_base64(s: str) -> bool:
    """A whole string that is base64 wrapped over lines (the ``base64`` command's 76 columns,
    PEM's 64): every line but the last the same length, a multiple of 4, at least 40."""
    lines = s.strip().splitlines()
    if len(lines) < 2 or not all(_BASE64_LINE.match(ln.strip()) for ln in lines):
        return False
    width = len(lines[0].strip())
    return (width >= 40 and width % 4 == 0 and all(len(ln.strip()) == width for ln in lines[:-1])
            and len(lines[-1].strip()) <= width and _mixed(s))


_DATA_START = re.compile(r"data:", re.I)
_PARAMS_END = re.compile(r"[,\s]")
_BASE64_TAIL = re.compile(r";base64", re.I)  # as _DATA_URL reads it, case folding included (";baſe64" is one)
# _DATA_URL's media type and its first payload character, compiled with re.I as it is, so the same characters match
# (under re.I, [A-Za-z] also matches the long s and the Kelvin sign).
_DATA_MIME = re.compile(r"[A-Za-z0-9!#$&^_.+-]*/[A-Za-z0-9!#$&^_.+-]*", re.I)
_PAYLOAD_START = re.compile(r"[A-Za-z0-9+/_-]", re.I)


def _data_head_ok(s: str, a: int, b: int) -> bool:
    """Whether s[a:b], the text between a "data:" and its ";base64", is what _DATA_URL accepts there: an optional
    media type, then ;-parameters. The parameters can hold anything but ";", "," and white space, and the comma that
    closes the span is the first one, so only the media type, up to the first ";", can fail. The media type's
    characters exclude ":", so the match stops by the next "data:" at the latest."""
    if a == b or s[a] == ";":
        return True
    m = _DATA_MIME.match(s, a, b)
    return m is not None and (m.end() == b or s[m.end()] == ";")


def _data_urls(s: str) -> Iterator["re.Match[str]"]:
    """_DATA_URL.finditer(s), the same matches, in one pass over s.

    A data URL's media type and parameters hold no comma and no white space, so its ";base64," is the first comma
    after its "data:". Every "data:" before that comma shares it, so the comma, the ";base64" before it and the
    payload character after it are read once for all of them; each start then needs only its media type checked
    (_data_head_ok), and the first that passes is the match finditer finds. Before, each start read its parameters to
    that comma again: "data:;" * k cost k * k / 2 (120,000 characters took 20 s), and so did "data:;" * k + "base64,"
    and "data:" * k + ";base64," (300,000 characters took 133 s; security scan of 2026-11-25, F3)."""
    pos = 0
    while True:
        start = _DATA_START.search(s, pos)
        if start is None:
            return
        end = _PARAMS_END.search(s, start.end())
        if end is None:
            return  # no comma after it, so no data URL
        comma = end.start()
        if (s[comma] != "," or comma < 7 or not _BASE64_TAIL.fullmatch(s, comma - 7, comma)
                or not _PAYLOAD_START.match(s, comma + 1)):
            pos = comma
            continue
        m = None
        st: Optional["re.Match[str]"] = start
        while st is not None and st.end() <= comma - 7:
            if _data_head_ok(s, st.end(), comma - 7):
                m = _DATA_URL.match(s, st.start())
                break
            st = _DATA_START.search(s, st.start() + 1, comma)
        if m is None:
            pos = comma
            continue
        yield m
        pos = m.end()


def _payloads(s: str) -> Iterator[Tuple[int, int, str, bool]]:
    """Base64 payloads inside a string: (start, end, the base64 text, whether it is cut out of the string as written).
    A data URL's payload is one as declared, whether or not it decodes; a long run of base64 characters, a whole string
    wrapped over lines, and a whole string of base64 characters are one when they decode. Everything this yields is a
    payload met, which :func:`_payload` reads in full or names unread. A whole string is not cut: it is searched as
    written for every value, as before it was found to decode."""
    taken: List[Tuple[int, int]] = []
    for m in _data_urls(s):
        taken.append((m.start(), m.end()))
        yield m.start(), m.end(), m.group(3), True
    for m in _BASE64_RUN.finditer(s):
        if any(a <= m.start() < b for a, b in taken):
            continue
        run = m.group(0)
        if _mixed(run) and _b64decode(run) is not None:
            taken.append((m.start(), m.end()))
            yield m.start(), m.end(), run, True
    if taken:
        return
    if _wrapped_base64(s) and _b64decode(s) is not None:  # any length: a label file of 58 bytes is two lines
        yield 0, len(s), s, True
        return
    whole = s.strip()
    if len(whole) >= MIN_WHOLE_BASE64 and _BASE64_LINE.match(whole) and _b64decode(whole) is not None:
        yield 0, len(s), whole, False


# A JSON string escape: \uXXXX (with a low surrogate after a high one) or a one-letter escape.
_JSON_ESCAPE = re.compile(r'\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\(["\\/bfnrt])')
_ONE_LETTER = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _json_unescape(text: str) -> str:
    """``text`` with every JSON string escape replaced by the character it stands for."""
    def one(m: "re.Match[str]") -> str:
        hi, lo, u, letter = m.groups()
        if hi:
            return chr(0x10000 + ((int(hi, 16) - 0xD800) << 10) + int(lo, 16) - 0xDC00)
        if u:
            return chr(int(u, 16))
        return _ONE_LETTER[letter]
    return _JSON_ESCAPE.sub(one, text)



def _scan_string(s: str, sealed: Sealed, out: _Collector, location: str, *, key: bool = False,
                 position: Optional[Any] = None) -> None:
    """Every check on one string (:func:`_scan_written`). A string that holds JSON string escapes (``\\u0063``,
    ``\\n``, ``\\/``: JSON text inside a string, or a file of JSON that was not read as JSON) is checked again with
    them decoded, up to JSON_ESCAPE_PASSES times over, for the sealed values not found in it before."""
    if "\\" not in s:
        _scan_written(s, sealed, out, location, key=key, position=position)
        return
    written = out.child(out.suffix)
    _scan_written(s, sealed, written, location, key=key, position=position)
    known = written.ids()
    out.add_new(written, set())
    for _ in range(JSON_ESCAPE_PASSES):
        if not _JSON_ESCAPE.search(s):
            return
        s = _json_unescape(s)
        again = out.child(", JSON escapes decoded" + out.suffix)
        _scan_written(s, sealed, again, location, key=key)
        out.add_new(again, known)
        known |= again.ids()


def _scan_written(s: str, sealed: Sealed, out: _Collector, location: str, *, key: bool = False,
                  position: Optional[Any] = None) -> None:
    """Every check on one string as it is written. ``position`` maps an offset to a location (plain text files)."""
    if position is None:  # a whole file's digest is checked by _scan_file
        _check_digest(_utf8(s), sealed, out, location, "digest")
    text = s
    cut: List[Tuple[int, int]] = []
    for start, end, payload, cut_out in _payloads(s):
        where = position(start) if position else location
        _payload(payload, sealed, out, where, guessed=not cut_out)
        if not cut_out:
            continue
        cut.append((start, end))
        # Its characters as written, for values long enough that chance does not find them.
        at = (lambda offset, a=start: position(a + offset)) if position else None
        _scan_text(s[start:end], sealed, out, location, "key" if key else None, "", at,
                   numbers=False, min_text=MIN_PAYLOAD_TEXT)
    if cut:
        # Each payload becomes one space (a payload holds no line break, so line numbers
        # hold), and offsets in what is left map back to the string's.
        pieces: List[str] = []
        starts: List[Tuple[int, int]] = []  # (offset in text, offset in s)
        at, new = 0, 0
        for a, b in sorted(cut):
            starts.append((new, at))
            pieces.append(s[at:a] + " ")
            new += a - at + 1
            at = b
        starts.append((new, at))
        pieces.append(s[at:])
        text = "".join(pieces)
        if position is not None:
            outer, keys = position, [n for n, _ in starts]

            def position(offset: int) -> str:
                i = bisect.bisect_right(keys, offset) - 1
                return outer(starts[i][1] + offset - starts[i][0])
    how = "key" if key else None
    _scan_text(text, sealed, out, location, how, "", position)
    if not _PERCENT.search(text):
        return
    # Percent escapes decoded once: a value with a space or a slash in a URL. In a plain text
    # file each line is decoded on its own, so a hit keeps its line number.
    if position is None:
        _scan_text(unquote(text), sealed, out, location, how, ", percent-decoded", None)
        return
    for n, line in enumerate(text.split("\n"), 1):
        if _PERCENT.search(line):
            _scan_text(unquote(line), sealed, out, f"line {n}", how, ", percent-decoded", None)


def _payload(text: str, sealed: Sealed, out: _Collector, where: str, guessed: bool = False) -> None:
    """One base64 payload met at ``where``: decoded and read as a blob of the file it is in (:func:`_blob`: every byte,
    then as what it is), each hit placed at ``where`` with ``base64`` after its first word. A payload that does not
    decode, or lies inside MAX_DEPTH other payloads, is a blob met and not covered. A payload is no compressed layer:
    what it holds opens as many layers as the text it is in could."""
    f, depth, prefix = out.layer or (_File("", sealed, out, out), 0, "")
    here = f"{prefix}base64 at {where}: "
    raw, nest = _b64decode(text), prefix.count("base64 at ")
    if raw is None or nest >= MAX_DEPTH:
        f.met += 1
        f.uncovered((("cannot_read", f"{here}base64 that does not decode") if raw is None else
                     ("container_not_opened", f"{here}base64 inside {nest} other payloads")))
        return
    digest = hashlib.sha256(raw).digest()
    got = f.seen.get(digest)
    if got is not None and got[0] <= (depth, nest) and got[0][1] <= nest:  # a copy, met no nearer the top
        f.met += 1
        for reason, n in got[3] if got[1] != here[:-2] else ():  # met again at its own place: its lines are there
            f.uncovered((reason, f"{here}the same payload as the {got[1]}, where its {n} "
                                 f"{'entry' if n == 1 else 'entries'} of this kind {'is' if n == 1 else 'are'} listed"))
    else:
        counts = dict(f.counts)
        sub, sub_bytes = _Collector(f.shown), _Collector(f.shown)
        _blob(raw, "", depth, f, here, sub, sub_bytes, payload=2 if guessed else 1)
        sub.add_new(sub_bytes)
        hits = [(vid, how, n) for (_, vid, how), n in sub.found.items()]
        got = ((depth, nest), here[:-2], hits, [(r, n - counts.get(r, 0)) for r, n in f.counts.items()
                                                if n > counts.get(r, 0)])
        if len(f.seen) < PAYLOADS_KEPT:
            f.seen[digest] = got
    for vid, how, n in got[2]:
        head, sep, rest = how.partition(", ")
        out.add(where, vid, head + ", base64" + sep + rest, n)



def _scan_text(text: str, sealed: Sealed, out: _Collector, location: str, how: Optional[str],
               suffix: str, position: Optional[Any], numbers: bool = True, min_text: int = 0) -> None:
    def where(offset: int) -> str:
        return position(offset) if position else location

    folded = text.lower() if text.isascii() else None
    for v in sealed.values:
        if v.text is None or len(v.text) < min_text:
            continue
        # A cheap test first: in ASCII text, a value whose first word is ASCII matches only
        # where that word occurs (lowercased, unless case matters). Other text gets the
        # pattern alone, since its case folding is not str.lower's.
        needle = sealed.first_word(v)
        if folded is not None and needle is not None and needle not in (text if v.case_sensitive else folded):
            continue
        for m in sealed.pattern(v).finditer(text):
            out.add(where(m.start()), v.id, (how or "text") + suffix)
    if not numbers:
        return
    numbers_sealed = [v for v in sealed.values if v.number is not None]
    if not numbers_sealed:
        return
    for m in _NUMBER.finditer(text):
        try:
            x = Decimal(m.group(0))
        except InvalidOperation:
            continue
        for v in numbers_sealed:
            if _number_matches(v, x):
                out.add(where(m.start()), v.id, (how or "number") + suffix)
    for m in _GROUPED.finditer(text):
        x = Decimal(m.group(0).replace(m.group(1), ""))
        for v in numbers_sealed:
            if _number_matches(v, x):
                out.add(where(m.start()), v.id, (how or "number") + suffix)
    timed = [v for v in numbers_sealed if v.timecode]
    for m in _TIMECODE.finditer(text) if timed else ():
        h, mnt, sec, frac = m.groups()
        if not int(h or 0) and not int(mnt):
            continue  # 0:31.5 is 31.5, which the number rule has already read
        x = Decimal(int(h or 0) * 3600 + int(mnt) * 60 + int(sec)) + (Decimal(frac) if frac else 0)
        for v in timed:
            if _number_matches(v, x):
                out.add(where(m.start()), v.id, (how or "timecode") + suffix)


def _key_path(path: str, key: str) -> str:
    if re.match(r"\A[A-Za-z_][A-Za-z0-9_]*\Z", key):
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key, ensure_ascii=False)}]"


class _Pairs(list):
    """A JSON object as the list of its (key, value) pairs, in order, a repeated key's every pair kept."""


def _json(text: str) -> Any:
    return json.loads(text, parse_float=Decimal, object_pairs_hook=_Pairs)


def _walk(obj: Any, sealed: Sealed, out: _Collector, path: str, pos: Optional[str] = None) -> None:
    # pos is path with every key named by its position: the hit's pointer.
    pos = path if pos is None else pos
    out.pointers.setdefault(path, pos)
    if isinstance(obj, (Mapping, _Pairs)):
        for i, (k, v) in enumerate(obj if isinstance(obj, _Pairs) else obj.items()):
            # A key holding a sealed value is named by its position, never its text, so the
            # report does not repeat the value in this path or in any path below it.
            before = len(out.found), sum(out.found.values())
            masked, kpos = f"{path}.<key {i}>", f"{pos}.<key {i}>"
            out.pointers.setdefault(masked, kpos)
            _scan_string(str(k), sealed, out, masked, key=True)
            kp = masked if (len(out.found), sum(out.found.values())) != before else _key_path(path, str(k))
            _walk(v, sealed, out, kp, kpos)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _walk(v, sealed, out, f"{path}[{i}]", f"{pos}[{i}]")
    elif isinstance(obj, str):
        _scan_string(obj, sealed, out, path)
    elif isinstance(obj, bool) or obj is None:
        return
    elif isinstance(obj, (int, float, Decimal)):
        x = Decimal(repr(obj)) if isinstance(obj, float) else Decimal(obj)
        if not x.is_finite():
            return
        for v in sealed.values:
            if v.number is not None and _number_matches(v, x):
                out.add(path, v.id, "number")
        # A number is also text: a sealed seed listed as text is found in {"seed": 731904}.
        _scan_text(str(obj), sealed, out, path, None, "", None, numbers=False)


def find_sealed(request: Any, sealed: Sealed, source: str = "request") -> List[Hit]:
    """Checks one request object (as it is about to be sent: dicts, lists, strings, numbers)
    and returns every hit, with ``source`` as the hits' file name. A harness calls it before
    each send and refuses to send on any hit. It returns hits only: a payload it cannot read (a zip in base64), which
    makes a recorded file unread in :func:`scan`, is not reported here."""
    out = _Collector(source)
    out.layer = (_File(source, sealed, out, out), 0, "")
    _walk(request, sealed, out, "$")
    return out.hits()


def _line_col(text: str) -> Any:
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def position(offset: int) -> str:
        line = bisect.bisect_right(starts, offset)
        return f"line {line}, column {offset - starts[line - 1] + 1}"

    return position


class _NotRegular(Exception):
    """An entry that is not a regular file once opened; its text says what it is."""


def _kind(mode: int) -> str:
    """What an entry that is not a regular file is, in words."""
    if stat.S_ISFIFO(mode):
        return "a named pipe (FIFO)"
    if stat.S_ISSOCK(mode):
        return "a socket"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "a device file"
    if stat.S_ISDIR(mode):
        return "a directory"
    return "not a file, a directory or a link"


def _open_regular(path: str) -> Any:
    """Opens ``path`` for reading, and only if it is a regular file once open (an entry swapped for a FIFO after the
    walk saw a file is refused). The open is non-blocking, so it never waits on a FIFO; once the file is known to be
    regular the descriptor is made blocking again."""
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, os.O_RDONLY | nonblock | getattr(os, "O_NOCTTY", 0))
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise _NotRegular(_kind(mode))
        if nonblock:
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _compression(head: bytes) -> Optional[Tuple[str, str]]:
    """The kind of compressed or packed data that starts with ``head``, and the suffix its name usually carries."""
    m = _MAGIC.match(head)
    return _PACKED[m.lastindex - 1][:2] if m and m.lastindex else None



def _packed(raw: bytes) -> Optional[str]:
    """What compressed or packed data ``raw`` is (a kind of :data:`_PACKED`, by its first bytes), or holds without
    being it (a kind looked for anywhere; in a tar, a kind looked for at each member's start); None when it is and
    holds none."""
    kind = _compression(raw[:16])
    if kind is not None:
        return kind[0]
    for kind, pattern in _ANYWHERE:
        if pattern.search(raw):
            return f"{kind} data inside it"
    if raw[257:262] == b"ustar":  # a tar: a member's bytes start at a multiple of 512
        for at in range(512, len(raw), 512):
            for kind, pattern in _AT_MEMBER:
                if pattern.match(raw, at):
                    return f"a {kind} member of a tar"
    return None



# A random mark, fresh in each process, packed by each reader's own module and put after the bytes to unpack: the
# readers of bzip2 and xz stop without a word at bytes after a stream that do not start another one, so what they give
# ends with the mark only when every byte before it was a stream they read to its end (_unpack).
_MARK = secrets.token_bytes(24)
_MARKED: Dict[str, bytes] = {}


def _unpack(kind: str, raw: bytes, limit: int) -> Tuple[bytes, Optional[Tuple[str, str]]]:
    """``raw``, a gzip, bzip2 or xz blob, unpacked by the standard library's own reader (``gzip.GzipFile``,
    ``bz2.BZ2File``, ``lzma.LZMAFile``), all or nothing: (what it gave, None), or (what it gave before it stopped, why
    the blob is not read). Any error the reader raises, bytes it does not read to the end of a stream, and output past
    ``limit`` bytes each make it unread; every stream in it is read, as the reader reads streams one after another."""
    module, reader = _OPENED[kind]
    try:
        lib = __import__(module)
        import zlib
        errors: Tuple[type, ...] = (OSError, EOFError, ValueError, MemoryError, zlib.error)
        if kind == "xz":
            errors += (lib.LZMAError,)
    except ImportError as e:  # bz2 and lzma are optional parts of a Python build
        return b"", ("container_not_opened", f"{kind}: this Python has no {e.name} module")
    end = _MARKED.get(kind) or _MARKED.setdefault(kind, lib.compress(_MARK))
    want, got, pieces = limit + len(_MARK) + 1, 0, []
    try:
        src = io.BytesIO(raw + end)
        opened = (lib.GzipFile(fileobj=src, mode="rb") if kind == "gzip" else
                  lib.LZMAFile(src, "rb", format=lib.FORMAT_XZ) if kind == "xz" else getattr(lib, reader)(src, "rb"))
        with opened as r:
            while got < want:
                piece = r.read1(min(want - got, 1 << 20))  # what came before an error is kept
                if not piece:
                    break
                pieces.append(piece)
                got += len(piece)
    except errors as e:
        return b"".join(pieces)[:limit], ("container_not_opened", f"{kind}: damaged, cut short or followed by other "
                                                                  f"bytes ({e or type(e).__name__})")
    out = b"".join(pieces)
    if len(out) > limit + len(_MARK):
        return out[:limit + 1], ("over_limit", f"{kind}: {len(raw)} bytes that unpack to more than the {limit} bytes "
                                               f"left of the {MAX_TEXT_BYTES} that one file's layers and payloads "
                                               f"may unpack to together ({MAX_TEXT_BYTES - limit} were unpacked "
                                               "before it)")
    if not out.endswith(_MARK):
        return out, ("container_not_opened", f"{kind}: bytes after its last stream that are not another {kind} stream")
    return out[:-len(_MARK)], None



def _gzip_names(data: bytes, start: int) -> List[Tuple[str, str]]:
    """The extra field, the original file name and the comment the header of the gzip member at ``data[start:]`` may
    carry (RFC 1952: ten fixed bytes, then an optional extra field with a two-byte length, then the name and the
    comment, each ended by a zero byte), as text, each with where a hit on it is placed. A header cut short gives what
    it holds."""
    if len(data) - start < 10:
        return []
    flags, at, out = data[start + 3], start + 10, []
    if flags & 4:  # FEXTRA
        n = int.from_bytes(data[at:at + 2], "little")
        out.append((_header_text(data[at + 2:at + 2 + n]), "(gzip extra field)"))
        at += 2 + n
    for bit, where in ((8, "(gzip file name)"), (16, "(gzip comment)")):
        if not flags & bit:
            continue
        end = data.find(b"\0", at)
        out.append((_header_text(data[at:] if end < 0 else data[at:end]), where))
        if end < 0:
            break
        at = end + 1
    return out


def _header_text(raw: bytes) -> str:
    """A name, comment or extra field from a gzip header, as text: UTF-8 when it is, else Latin-1 (the standard's)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


# White space and NUL: a file of nothing else holds nothing.
_BLANK = b" \t\n\r\f\v\0"

# --- the byte layer: every byte of every file, for the strong text values --------------------------------------------

# How far a value's bytes may reach back across the end of one slice of a large file into the next.
_CARRY = 1 << 16
_ALNUM = re.compile(rb"[A-Za-z0-9]")


@dataclass(frozen=True)
class _Needle:
    """One strong text value in bytes: its first word in UTF-8 (ASCII letters lowered unless case matters), the
    pattern of the whole value from there (None for one word), and whether a letter or digit may not stand before or
    after it (a whole-word value)."""

    id: str
    first: bytes
    whole: Optional["re.Pattern[bytes]"]
    folded: bool
    before: bool
    after: bool


def _digits(v: SealedValue) -> int:
    """The fewest significant digits a number within ``v``'s tolerance is written with, counted up to
    MIN_NUMBER_DIGITS."""
    assert v.number is not None
    try:
        lo, hi = abs(v.number) - v.tolerance, abs(v.number) + v.tolerance
        if lo <= 0:
            return 0
        for n in range(1, MIN_NUMBER_DIGITS):
            step = Decimal(1).scaleb(lo.adjusted() - n + 1)
            if (lo / step).to_integral_value(rounding=ROUND_CEILING) * step <= hi:
                return n
    except ArithmeticError:
        return 0
    return MIN_NUMBER_DIGITS


def _strong(v: SealedValue) -> bool:
    """A strong value: a digest, a text value of MIN_PAYLOAD_TEXT characters or more, or a number that cannot be
    written within its tolerance in fewer than MIN_NUMBER_DIGITS significant digits. Bytes that are not UTF-8 are
    searched for these alone; any other value is searched only in text."""
    if v.text is not None:
        return len(v.text) >= MIN_PAYLOAD_TEXT
    return v.number is None or _digits(v) >= MIN_NUMBER_DIGITS


def _strong_set(sealed: Sealed) -> Sealed:
    """``sealed`` with its strong values only."""
    got = sealed._derived.get("strong")
    if got is None:
        got = Sealed(values=tuple(v for v in sealed.values if _strong(v)))
        sealed._derived["strong"] = got
    return got


def _needles(sealed: Sealed) -> List[_Needle]:
    got = sealed._derived.get("needles")
    if got is not None:
        return got
    got = []
    for v in sealed.values:
        if v.text is None or not _strong(v):
            continue
        words = v.text.split()
        parts = [w.encode("utf-8") for w in words]
        if not v.case_sensitive:
            parts = [p.lower() for p in parts]  # ASCII letters only, as bytes.lower() lowers the file
        whole = re.compile(rb"[\t\n\v\f\r ]+".join(re.escape(p) for p in parts)) if len(parts) > 1 else None
        got.append(_Needle(v.id, parts[0], whole, not v.case_sensitive,
                           v.whole_word and bool(_WORD_CHAR.match(words[0][0])),
                           v.whole_word and bool(_WORD_CHAR.match(words[-1][-1]))))
    sealed._derived["needles"] = got
    return got



def _weak_set(sealed: Sealed) -> Sealed:
    """``sealed`` without its strong values: the short text values and small numbers, searched only in text."""
    got = sealed._derived.get("weak")
    if got is None:
        got = Sealed(values=tuple(v for v in sealed.values if not _strong(v)))
        sealed._derived["weak"] = got
    return got


def _strong_numbers(sealed: Sealed) -> Sealed:
    """``sealed`` with its strong number values only: the byte layer's numbers."""
    got = sealed._derived.get("numbers")
    if got is None:
        got = Sealed(values=tuple(v for v in sealed.values if v.number is not None and _strong(v)))
        sealed._derived["numbers"] = got
    return got


# Where a strong number may be written in bytes: a run of digits and what a number, a grouped number or a time code
# holds, at least MIN_NUMBER_DIGITS long (no strong number is written in fewer characters).
_NUMBERISH = re.compile(rb"[0-9.][0-9.,_:eE+-]{%d,}" % (MIN_NUMBER_DIGITS - 1))


def _utf16_at(data: bytes, first: int, last: int) -> bool:
    """Whether data[first:last], read from every second byte, is ASCII in UTF-16: a NUL between each two of its bytes
    and on one side."""
    return (not data[first + 1:last:2].strip(b"\0")
            and ((first > 0 and data[first - 1] == 0) or data[last:last + 1] == b"\0"))


def _byte_hits(data: bytes, sealed: Sealed, out: _Collector, lo: int = -1, hi: Optional[int] = None,
               location: str = "(bytes)", suffix: str = "") -> int:
    """The byte layer: every strong value of ``sealed`` in ``data``, whatever the bytes are. Each text value in UTF-8
    and in UTF-16 of ASCII text either way round (searched in the even and the odd bytes, with a NUL byte between each
    two and on one side), letter case ignored in ASCII unless it matters; each number value in ASCII digits, the same
    ways. A hit is counted when its last byte ends after ``lo`` and no later than ``hi`` (the end of ``data`` by
    default), so slices of one large file that overlap count each hit once. Each hit is added at ``location``, its how
    followed by ``suffix``. Returns how many bytes it searched: all of ``data``, which :func:`_blob` checks."""
    needles, numbers = _needles(sealed), _strong_numbers(sealed)
    hi = len(data) if hi is None else hi
    views = [(data, 0, 1)]
    if b"\0" in data:
        views += [(data[0::2], 0, 2), (data[1::2], 1, 2)]
    for view, offset, step in views:
        lowered: Optional[bytes] = None
        utf16 = "" if step == 1 else ", UTF-16"
        for n in needles:
            if n.folded:
                if lowered is None:
                    lowered = view.lower()
                hay = lowered
            else:
                hay = view
            pos = hay.find(n.first)
            while pos >= 0:
                end = pos + len(n.first)
                if n.whole is not None:
                    m = n.whole.match(hay, pos)
                    end = m.end() if m else -1
                first, last = offset + step * pos, offset + step * (end - 1) + 1  # its bytes in data
                if (end > 0 and lo < last <= hi
                        and not (n.before and pos > 0 and _ALNUM.match(hay, pos - 1))
                        and not (n.after and _ALNUM.match(hay, end))
                        and (step == 1 or _utf16_at(data, first, last))):
                    out.add(location, n.id, "text" + utf16 + suffix)
                pos = hay.find(n.first, pos + 1)
        for m in _NUMBERISH.finditer(view) if numbers.values else ():
            first, last = offset + step * m.start(), offset + step * (m.end() - 1) + 1
            if not lo < last <= hi or (step == 2 and not _utf16_at(data, first, last)):
                continue
            got = _Collector("")  # the run with one byte each side, so a letter next to it is seen
            _scan_text(view[max(m.start() - 1, 0):m.end() + 1].decode("latin-1"), numbers, got, location, None, "", None)
            for (_, vid, how), count in got.found.items():
                out.add(location, vid, how + utf16 + suffix, count)
    return len(data)



# --- one file -------------------------------------------------------------------------------------------------------


# How many unread lines one file lists; past them, a count a reason (a file of many payloads stays linear).
MAX_UNREAD_LINES = 1000
# How many distinct payloads of one file have what they gave kept, so a copy sent again is not read again.
PAYLOADS_KEPT = 1 << 16


@dataclass
class _Blob:
    """One run of bytes the scan met: a file as stored, what a compressed layer unpacked to, a base64 payload. ``where``
    names it in an unread line ("base64 at $.file: "; empty for a file and its layers), ``why`` is a reason it is not
    read when one was named, and ``covered`` is set by :func:`_blob` alone, at its end."""

    where: str
    why: Optional[Tuple[str, str]] = None
    covered: bool = False


@dataclass
class _File:
    """One file's scan: the text layer's and the byte layer's hits, how many blobs were met in it and each one not
    covered (:meth:`uncovered`), its notes, whether it holds anything but white space and NUL bytes, what its compressed
    layers and payloads may still unpack to, and what each payload gave (``seen``, by its SHA-256: (its compressed
    layers and payloads around it, where it was first met, its hits, the reasons it left unread))."""

    shown: str
    sealed: Sealed
    out: _Collector
    in_bytes: _Collector
    met: int = 0
    lines: Dict[Tuple[str, str], None] = field(default_factory=dict)
    more: Dict[str, int] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    content: bool = False
    left: int = field(default_factory=lambda: MAX_TEXT_BYTES)
    seen: Dict[bytes, Tuple[Tuple[int, int], str, List[Tuple[str, str, int]], List[Tuple[str, int]]]] = field(default_factory=dict)

    def uncovered(self, why: Tuple[str, str]) -> None:
        """A blob met and not covered, with why: every one of them takes the all-clear away (:func:`_unread`)."""
        self.counts[why[0]] = self.counts.get(why[0], 0) + 1
        if why in self.lines:
            return
        if len(self.lines) < MAX_UNREAD_LINES:
            self.lines[why] = None
        else:
            self.more[why[0]] = self.more.get(why[0], 0) + 1

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


def _blob(raw: bytes, name: str, depth: int, f: _File, where: str = "", out: Optional[_Collector] = None,
          in_bytes: Optional[_Collector] = None, payload: int = 0) -> None:
    """Searches one blob, met ``depth`` layers into the file and read as the lowercased name ``name`` says, and is the
    one place a blob is marked covered. First every byte, for the strong values (:func:`_byte_hits`), whatever the
    bytes are. Then as what it is: gzip, bzip2 and xz data is unpacked (:func:`_unpack`), at most MAX_DEPTH layers
    deep, and what it unpacked to is a blob searched the same way; other compressed or packed data, at the start or
    inside (:func:`_packed`), is unread; anything else goes through the text layer (:func:`_text`). The blob is covered
    only when each step reached its end and named no reason it is not read. ``payload``: 0 for a file, 1 for a base64
    payload, 2 for a whole string guessed to be one (its decoded bytes are noted nowhere: the string was searched as
    written for every value)."""
    b = _Blob(where)
    f.met += 1
    try:
        _blob_steps(raw, name, depth, f, b, f.out if out is None else out, f.in_bytes if in_bytes is None else in_bytes,
                    payload)
    finally:  # every way out of the steps that did not end in covered, an error's included, is recorded here
        if not b.covered:
            f.uncovered(b.why or ("cannot_read", f"{where}the scan ended without searching it in full"))


def _blob_steps(raw: bytes, name: str, depth: int, f: _File, b: _Blob, out: _Collector, in_bytes: _Collector,
                payload: int) -> None:
    where = b.where
    if _byte_hits(raw, f.sealed, in_bytes, suffix=out.suffix) != len(raw):
        return
    if depth or where:  # a file's own digest is checked by _scan_file
        _check_digest(raw, f.sealed, out, "(whole file)", "digest")
    kind = _packed(raw)
    if kind is None:
        out.layer = (f, depth, where)
        if _text(raw, name, f, b, out, payload) is not True:
            return
    elif kind not in _OPENED or depth >= MAX_DEPTH:
        b.why = ("container_not_opened", f"{where}{kind}" + (f", inside {depth} compressed layers" if kind in _OPENED else ""))
    else:
        inner, why = _unpack(kind, raw, max(f.left, 0))
        f.left -= len(inner)
        b.why = why and (why[0], where + why[1])
        if kind == "gzip":  # a member's stored name, comment and extra field are text the harness wrote
            out.layer = (f, depth + 1, where)
            outer, out.suffix = out.suffix, out.suffix + ", gzip"
            for m in _GZIP_MEMBER.finditer(raw):
                for text, at in _gzip_names(raw, m.start()):
                    _scan_string(text, f.sealed, out, at)
            out.suffix = outer
        if inner or why is None:
            suffix, outer = _SUFFIX[kind], out.suffix
            out.suffix = outer + f", {kind}"
            _blob(inner, name[:-len(suffix)] if name.endswith(suffix.lower()) else name, depth + 1, f, where, out,
                  in_bytes, payload)
            out.suffix = outer
    b.covered = b.why is None


def _text(raw: bytes, name: str, f: _File, b: _Blob, out: _Collector, payload: int) -> bool:
    """The text layer over a blob that is not compressed: read as UTF-8, and as UTF-16 too when it starts with its
    byte-order mark. A reading in which every byte decodes (and, for a payload, which reads as text, :func:`_printable`)
    is searched for every sealed value; any other, with each byte that does not decode replaced by U+FFFD, for the
    strong values (:func:`_strong`). When no reading was searched for every value, the short values and small numbers
    are searched too, in each line that reads as text and in the runs of text of each other line (:func:`_weak_lines`),
    and when such a line exists the blob is not covered (``not_text``): a value in what was left out was never searched
    for. A whole string guessed to be a payload (``payload`` 2) is the exception: it was searched as written for every
    value, and what it decodes to is an extra reading, so it names nothing unread. Returns True when every reading
    reached its end."""
    if not raw.translate(None, _BLANK):
        return True
    f.content = True
    every = False
    reading = ("utf-8-sig", "", False)
    for codec in ["utf-8-sig"] + (["utf-16"] if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else []):
        try:
            text, replaced = raw.decode(codec), False
        except UnicodeDecodeError:
            text, replaced = raw.decode(codec, errors="replace"), True
        reading = (codec, text, replaced)
        sealed = f.sealed if not replaced and (not payload or _printable(text)) else _strong_set(f.sealed)
        every = every or sealed is f.sealed
        if not sealed.values:
            continue
        found = out.child(", UTF-16" + out.suffix) if codec == "utf-16" else out  # a second reading only adds
        if _search_text(text, name, sealed, found, f, b, replaced) is not True:
            return False
        if found is not out:
            out.add_new(found)
    if every:
        return True
    searched = (f"searched for the text values of {MIN_PAYLOAD_TEXT} characters or more and the numbers of "
                f"{MIN_NUMBER_DIGITS} digits or more")
    if not _weak_set(f.sealed).values:  # every sealed value was searched: nothing is missing, so a note says how
        if not payload:
            f.note(f"{b.where}" + ("not UTF-8 in places; searched with each such byte replaced" if replaced else
                                   "not read as text; searched") + ", " + searched)
        return True
    codec, text, replaced = reading  # the last reading: UTF-16 when the blob starts with its byte-order mark
    found = out.child(", UTF-16" + out.suffix) if codec == "utf-16" else out
    bad = _weak_lines(text, "" if payload else name, f, b, found)
    if found is not out:
        out.add_new(found)
    if not bad or payload == 2:
        return True
    shown = ", ".join(str(n) for n in bad[:5]) + (f" and {len(bad) - 5} more" if len(bad) > 5 else "")
    why = f"{b.where}" + (f"line {shown} does not read as UTF-8 text and was" if len(bad) == 1 else
                          f"lines {shown} do not read as UTF-8 text and were") + (
        f" {searched}, and for the shorter ones and the smaller numbers only in "
        f"{'its' if len(bad) == 1 else 'their'} runs of {MIN_PAYLOAD_TEXT} or more characters of text")
    if b.why is None:
        b.why = ("not_text", why)
    else:  # the blob is unread already; this reason is named too
        f.uncovered(("not_text", why))
    return True


def _text_line(line: str) -> bool:
    """Whether one line of a reading reads as text: blank, or holding no byte that did not decode and printable
    (:func:`_printable`). A U+FFFD written in the file counts as one that did not decode."""
    return not line.strip() or ("\ufffd" not in line and _printable(line))


# In a line that does not read as text, a run of MIN_PAYLOAD_TEXT characters or more with no byte that did not decode
# (U+FFFD) and no control character but a tab: the text a harness wrote beside a damaged byte. Shorter runs are left
# out, since in bytes that are not text a short value turns up by chance in them.
_TEXT_RUN = re.compile("[^\ufffd\x00-\x08\x0a-\x1f\x7f-\x9f]{%d,}" % MIN_PAYLOAD_TEXT)


def _weak_lines(text: str, name: str, f: _File, b: _Blob, out: _Collector) -> List[int]:
    """Searches ``text``, a reading in which some bytes did not decode, for the short values and small numbers: each
    line that reads as text (:func:`_text_line`; a line ends at ``\\n``) in full, and each other line in its runs of
    text only (:data:`_TEXT_RUN`), joined by a U+FFFD (which no value matches across). Lines keep their numbers and a
    hit its column. A ``.jsonl`` or ``.ndjson`` file is read one JSON document a line, any other as plain text.
    Returns the numbers of the lines searched in their runs only."""
    bad: List[int] = []
    kept: List[str] = []
    starts: List[int] = []  # each kept piece's offset in what is searched
    at: List[int] = []  # and in text
    n, line_start = 0, 0
    for number, line in enumerate(text.split("\n"), 1):
        if _text_line(line):
            pieces = [(0, line)]
        else:
            bad.append(number)
            pieces = [(m.start(), m.group()) for m in _TEXT_RUN.finditer(line)]
        for i, (offset, piece) in enumerate(pieces):
            if i:
                n += 1  # the U+FFFD between two runs
            starts.append(n)
            at.append(line_start + offset)
            n += len(piece)
        kept.append("\ufffd".join(piece for _, piece in pieces))
        n += 1  # the line's end
        line_start += len(line) + 1
    searched = "\n".join(kept)
    if not searched.strip():
        return bad
    weak = _weak_set(f.sealed)
    if name.endswith((".jsonl", ".ndjson")):
        _search_text(searched, name, weak, out, f, b)
        return bad
    original = _line_col(text)

    def position(offset: int) -> str:
        i = max(bisect.bisect_right(starts, offset) - 1, 0)
        return original(at[i] + offset - starts[i]) if at else original(offset)

    _scan_string(searched, weak, out, "(text)", position=position)
    return bad



_STRETCH = re.compile("[^\ufffd]{%d,}" % MIN_NUMBER_DIGITS)


def _stretches(text: str, position: Any) -> Tuple[str, Any]:
    """``text``, read with each byte that did not decode replaced by U+FFFD, cut down to its stretches of
    MIN_NUMBER_DIGITS characters or more between two such bytes, with one U+FFFD between each two: no strong value
    is written in fewer characters, or across a byte that does not decode. Also ``position`` for an offset in what
    is returned."""
    parts: List[str] = []
    starts: List[int] = []  # each stretch's offset in what is returned
    at: List[int] = []  # and in text
    n = 0
    for m in _STRETCH.finditer(text):
        parts.append(m.group())
        starts.append(n)
        at.append(m.start())
        n += len(parts[-1]) + 1

    def moved(offset: int) -> str:
        i = max(bisect.bisect_right(starts, offset) - 1, 0)
        return position(at[i] + offset - starts[i]) if at else position(offset)

    return "\ufffd".join(parts), moved



def _search_text(text: str, name: str, sealed: Sealed, out: _Collector, f: _File, b: _Blob,
                 replaced: bool = False) -> bool:
    """Searches ``text``: a ``.jsonl`` or ``.ndjson`` file a JSON document a line (a line ends at ``\\n`` only), a
    ``.json`` file, or any text that starts with ``{`` or ``[``, one JSON document when it parses (every value of a
    repeated key kept), and plain text otherwise. JSON nested too deeply to walk is searched as plain text, and its
    blob is unread. ``replaced`` says some bytes did not decode: such plain text is searched in its stretches between
    them (:func:`_stretches`). Returns True at its end."""
    deep = ("over_limit", f"{b.where}JSON nested too deeply to read as JSON; searched as plain text")
    if name.endswith((".jsonl", ".ndjson")):
        for n, line in enumerate(text.split("\n"), 1):
            if not line.strip():
                continue
            saved = dict(out.found)
            try:
                _walk(_json(line), sealed, out, f"line {n} $")
                continue
            except RecursionError:  # its hits so far are dropped, and the line is searched as text
                out.found = saved
                b.why = deep
            except ValueError:
                pass
            _scan_string(line, sealed, out, f"line {n}")
        return True
    if name.endswith(".json") or text.lstrip()[:1] in ("{", "["):
        saved = dict(out.found)
        try:
            _walk(_json(text), sealed, out, "$")
            return True
        except RecursionError:  # its hits so far are dropped, and the text is searched as text
            out.found = saved
            b.why = deep
        except ValueError:
            if name.endswith(".json"):
                f.note(f"{b.where}not valid JSON; searched as plain text")
    position = _line_col(text)
    if replaced:
        text, position = _stretches(text, position)
    _scan_string(text, sealed, out, "(text)", position=position)
    return True



def _whole_characters(raw: bytes) -> bytes:
    """``raw`` without a UTF-8 character cut short at its end."""
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start >= len(raw) - 3 and e.end == len(raw):
            return raw[:e.start]
    return raw



def _large(src: Any, head: bytes, digest: Any, name: str, f: _File) -> int:
    """A file over MAX_TEXT_BYTES, of which ``head`` is the first MAX_TEXT_BYTES + 1 bytes: every byte of it goes
    through the byte layer, in slices that overlap; its first MAX_TEXT_BYTES go through the text layer when they are
    not compressed or packed; and its blob is unread, whatever it holds. Returns its size."""
    f.met += 1
    b = _Blob("")
    window, lo, size = head, -1, len(head)
    while window:
        more = src.read(1 << 20)
        # A hit ending in the last two bytes waits for the next slice, which can show a letter after it.
        _byte_hits(window, f.sealed, f.in_bytes, lo, len(window) - (2 if more else 0))
        f.content = f.content or bool(window.translate(None, _BLANK))
        digest.update(more)
        size += len(more)
        carry = window[-_CARRY:]
        window, lo = (carry + more, len(carry) - 2) if more else (b"", 0)
    f.uncovered(("over_limit", f"{size} bytes, and searched as text in its first {MAX_TEXT_BYTES} only"))
    if _packed(head) is None:
        f.out.layer = (f, 0, "")
        _text(_whole_characters(head[:MAX_TEXT_BYTES]), name, f, b, f.out, 0)
    if b.why is not None:  # JSON too deep in its first part
        f.uncovered(b.why)
    return size


def _unread(f: _File) -> List[Tuple[str, str]]:
    """Every blob of ``f`` not covered, as (reason, what exactly), each line once, MAX_UNREAD_LINES at most and then a
    count a reason: the one rule a file's verdict comes from. A file in which no blob was met is not read either."""
    if not f.met:
        return [("cannot_read", "the scan ended without searching it")]
    return list(f.lines) + [(r, f"{n} more {'entry' if n == 1 else 'entries'} of this kind, not listed")
                            for r, n in f.more.items()]


def _scan_file(path: str, shown: str, sealed: Sealed, report: Report) -> bool:
    """Scans one file into ``report``. Returns True only when it was read in full: every blob met in it covered
    (:func:`_unread`). Otherwise it is in ``report.unread`` with each reason. It counts as a file read
    (``report.files``) when it was read and something in it is other than white space and NUL bytes."""
    f = _File(shown, sealed, _Collector(shown), _Collector(shown))
    digest = hashlib.sha256()
    name = path.lower()
    try:
        with _open_regular(path) as src:
            # One read: the digest is of the bytes searched, and a compressed file is unpacked from these bytes.
            head = src.read(MAX_TEXT_BYTES + 1)
            digest.update(head)
            if len(head) > MAX_TEXT_BYTES:
                _large(src, head, digest, name, f)
            else:
                _blob(head, name, 0, f)
    except _NotRegular as e:
        problems, read = [("not_a_file", str(e))], False
    except OSError as e:
        problems, read = [("cannot_read", e.strerror or str(e))], False
    else:
        problems, read = _unread(f), True
        report.digests[shown] = digest.hexdigest()
        for v in sealed.values:
            if v.sha256 == report.digests[shown]:
                f.out.add("(whole file)", v.id, "digest")
    f.out.add_new(f.in_bytes)
    report.hits.extend(f.out.hits())
    report.notes.extend(f"{shown}: {note}" for note in f.notes)
    report.unread.extend(Unread(shown, reason, detail) for reason, detail in problems)
    if read and f.content:
        report.files += 1
    elif not problems:
        report.notes.append(f"{shown}: nothing but white space and NUL bytes; not counted as a file read")
    return not problems



def _entries(paths: Iterable[str], sealed: Sealed, report: Report) -> Iterator[Tuple[str, str, Optional[str]]]:
    """Every entry under ``paths`` that is not a directory walked into: ``(its path, the name the report shows it
    by, the real path of the directory given that it was found in, or None for a path given itself)``. A recorded
    file's name is part of what was sent (an upload goes up under it), so every entry's name, and every directory's
    below a directory given, is searched as text too: a name holding a sealed value is a hit at ``(file name)`` or
    ``(directory name)``, and is shown as ``<name N>`` from then on, so no line of the report repeats it. The names
    given on the command line, a directory's own or a file's directories, are the caller's and are not searched. A
    directory that cannot be listed goes into ``report.unread``."""
    aliases = 0

    def name(n: str, parent: str, kind: str) -> str:
        nonlocal aliases
        out = _Collector("")
        _scan_string(n, sealed, out, f"({kind} name)")
        if not out.found:
            return n
        aliases += 1
        alias = f"<name {aliases}>"
        shown = os.path.join(parent, alias) if parent else alias
        report.hits.extend(Hit(shown, loc, vid, how, c, loc) for (loc, vid, how), c in out.found.items())
        return alias

    for p in paths:
        try:
            mode = os.stat(p).st_mode
        except FileNotFoundError:
            raise FileNotFoundError(p) from None
        if not stat.S_ISDIR(mode):
            parent, n = os.path.split(p)
            yield p, os.path.join(parent, name(n, parent, "file")), None
            continue
        top = os.path.abspath(p)
        real_top = os.path.realpath(p)
        shown_as = {top: os.path.basename(top)}

        def cannot_list(e: OSError) -> None:
            where = os.path.abspath(e.filename) if e.filename else top
            report.unread.append(Unread(shown_as.get(where, os.path.basename(where)), "cannot_read",
                                        e.strerror or str(e)))

        for root, dirs, names in os.walk(p, onerror=cannot_list):
            dirs.sort()
            here = shown_as[os.path.abspath(root)]
            for d in list(dirs):
                full = os.path.join(root, d)
                shown_as[os.path.abspath(full)] = os.path.join(here, name(d, here, "directory"))
                if os.path.islink(full):  # os.walk does not enter it
                    yield full, shown_as[os.path.abspath(full)], real_top
            for n in sorted(names):
                yield os.path.join(root, n), os.path.join(here, name(n, here, "file")), real_top


def _entry(full: str, shown: str, top: Optional[str], sealed: Sealed, report: Report) -> bool:
    """Scans one entry (:func:`_entries`). Returns True only when nothing of it is left unread: a regular file
    searched in full (:func:`_scan_file`), or a symbolic link whose target is inside the directory given, which is
    met under its own name. A path given on the command line is followed wherever it leads; a link found inside a
    directory given is never followed. Every other entry goes into ``report.unread`` with its reason."""
    try:
        mode = (os.stat(full) if top is None else os.lstat(full)).st_mode
        if stat.S_ISLNK(mode):
            try:
                real = os.path.realpath(full, strict=True)
            except OSError:  # missing, a loop, or not reachable
                report.unread.append(Unread(shown, "link_not_followed", "it leads nowhere"))
                return False
            try:
                inside = os.path.commonpath([top, real]) == top
            except ValueError:  # on another drive
                inside = False
            if inside:
                report.notes.append(f"{shown}: a symbolic link to an entry inside the folder given, which is read "
                                    "under its own name")
                return True
            report.unread.append(Unread(shown, "link_not_followed", "it leads out of the folder given"))
            return False
    except OSError as e:
        report.unread.append(Unread(shown, "cannot_read", e.strerror or str(e)))
        return False
    if stat.S_ISREG(mode):
        return _scan_file(full, shown, sealed, report)
    report.unread.append(Unread(shown, "not_a_file", _kind(mode)))
    return False


def scan(paths: Iterable[str], sealed: Sealed) -> Report:
    """Walks every file under ``paths`` (files or directories, recursively) and returns every sealed value found, in
    the files and in their names, and every entry it did not read in full, with why (``Report.unread``;
    :func:`verdict` gives no all-clear while there is one). An entry counts as read only when its scan says so: any
    other end of it is unread.

    Every blob the scan meets (a file as stored, what a compressed layer unpacks to, a base64 payload) is counted, and
    the file counts as read only when each one it met was recorded covered, in one place (:func:`_blob`): a blob left
    by any other way, an error's included, is unread. It fails closed, so data of a kind no code here names is unread.

    Every byte of every blob is searched for the strong values (:func:`_strong`: text values of
    :data:`MIN_PAYLOAD_TEXT` characters or more, and numbers that need :data:`MIN_NUMBER_DIGITS` significant digits or
    more), in UTF-8 and in UTF-16 of ASCII text either way round, ASCII letter case ignored unless it matters (the byte
    layer, :func:`_byte_hits`). Gzip, bzip2 and xz data that starts the bytes is unpacked by the standard library's own
    reader (:func:`_unpack`), all or nothing: a damaged stream, bytes after the last stream, or more than is left of
    :data:`MAX_TEXT_BYTES` leaves it unread, as does every other packed kind (zlib, compress, zip, 7z and the rest;
    :data:`_PACKED` says where each is looked for). What a layer unpacks to is read the same way, up to
    :data:`MAX_DEPTH` layers deep, named without its ``.gz``, ``.bz2`` or ``.xz``; a gzip member's stored name, comment
    and extra field are searched as text. Anything else is also searched as text (the text layer, which can only add
    hits): a ``.json`` file as one JSON document, a ``.jsonl`` or ``.ndjson`` file one per line, any other file a JSON
    document when it parses as one and plain text otherwise; JSON nested deeper than Python can walk as plain text, and
    unread. Text that is UTF-8, or UTF-16 with its byte-order mark, is searched for every sealed value; other bytes
    with each byte that is not UTF-8 replaced, and a note. A file over MAX_TEXT_BYTES is searched as text in its first
    MAX_TEXT_BYTES, and is unread. A file of nothing but white space and NUL bytes does not count as a file read. A
    symbolic link found inside a directory is not followed (:func:`_entry`). One file lists at most
    :data:`MAX_UNREAD_LINES` unread lines and counts the rest by reason.

    Inside each string: base64 payloads (a data URL whatever it declares; a long base64 run, a whole string wrapped
    over lines, or a whole string, when it decodes) are decoded and read as blobs of the file (:func:`_payload`); a
    data URL that does not decode is unread. A payload cut out of its string is also searched as written for text
    values of MIN_PAYLOAD_TEXT characters or more. The rest is searched as written and, when it holds percent
    escapes, decoded once. A string that holds JSON string escapes is searched once more with them decoded
    (:func:`_scan_string`). Numbers are read as written and,
    where their digits are grouped in threes by commas or underscores, without the separators."""
    report = Report(sealed=sealed)
    for full, shown, top in _entries(paths, sealed, report):
        named = len(report.unread)
        if _entry(full, shown, top, sealed, report) is not True and len(report.unread) == named:
            report.unread.append(Unread(shown, "cannot_read", "the scan ended without searching it"))
    report.hits.sort(key=lambda h: (h.file, h.location, h.sealed_id, h.how))
    return report


# --- the canary run ----------------------------------------------------------------------------


def make_canary(places: Sequence[str], *, rand: Optional[Any] = None) -> Dict[str, Any]:
    """A sealed-values document of fresh marker values, two for each hidden place: a text
    marker (letters and digits, safe in a file name, a label or a JSON field) with id
    ``<place>/text``, and a number marker with id ``<place>/number``.

    Text markers are found anywhere (``whole_word`` false), so a copy run into a longer name
    (``clip`` + marker + ``.mp4``) still counts: 12 random letters and digits do not turn up
    by chance, so they need no word boundary to tell them from other text. Number markers lie between 1000 and 10000, never within 0.3 of a whole number, and are
    found within 0.25 (and as a time code), so a copy rounded to one decimal still counts
    while no whole number (a token limit, an image size, a year) can match one. ``rand`` is a
    ``random.Random`` for reproducible markers in tests; by default they come from
    :mod:`secrets`."""
    if not places:
        raise ValueError("make_canary needs at least one place")
    if len(set(places)) != len(places):
        raise ValueError("make_canary: a place is listed twice")
    alphabet = string.ascii_lowercase + string.digits
    choice = rand.choice if rand is not None else secrets.choice
    randbelow = (lambda n: rand.randrange(n)) if rand is not None else secrets.randbelow
    values: List[Dict[str, Any]] = []
    used: List[Decimal] = []
    for place in places:
        if not _PLACE.match(place):
            raise ValueError(f"make_canary: place {place!r} must be letters, digits and . _ : / - (at most 128)")
        marker = "cnry" + "".join(choice(alphabet) for _ in range(12))
        while True:
            n = Decimal(1000 + randbelow(9000)) + Decimal(30 + randbelow(40)) / 100
            if all(abs(n - u) > 1 for u in used):
                break
        used.append(n)
        values.append({"id": f"{place}/text", "place": place, "text": marker, "whole_word": False})
        values.append({"id": f"{place}/number", "place": place, "number": str(n),
                       "tolerance": "0.25", "timecode": True})
    return {"version": SEALED_VERSION, "values": values}


@dataclass
class CanaryReport:
    """What :func:`check_canary` found. ``ok`` is true only when every place's marker was
    planted, none reached a request, and every request entry was read, at least one file of
    them (``verdict`` is :data:`EXIT_CLEAN`). A hidden entry not read changes nothing by itself: a place planted
    only there counts as not planted, which fails the check already."""

    planted: Report
    requests: Report
    places: List[str]
    unplanted: List[str]

    @property
    def verdict(self) -> int:
        return _verdict(bool(self.unplanted or self.requests.hits), self.requests.unread, self.requests.files)

    @property
    def ok(self) -> bool:
        return self.verdict == EXIT_CLEAN

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check": "canary run",
            "ok": self.ok,
            "verdict": VERDICT_WORDS[self.verdict],
            "places": self.places,
            "unplanted_places": self.unplanted,
            "leaks": [h.to_dict() for h in self.requests.hits],
            "unread_requests": [u.to_dict() for u in self.requests.unread],
            "unread_planted": [u.to_dict() for u in self.planted.unread],
            "request_files": self.requests.files,
            "planted_files": self.planted.files,
            "notes": self.planted.notes + self.requests.notes,
        }


def check_canary(sealed: Sealed, planted: Iterable[str], requests: Iterable[str]) -> CanaryReport:
    """Checks one canary run: each place's marker must be in at least one of the hidden files
    ``planted`` (else that place was never tested), and no marker may be in ``requests``."""
    places: List[str] = []
    for v in sealed.values:
        p = v.place or v.id
        if p not in places:
            places.append(p)
    planted_report = scan(planted, sealed)
    place_of = {v.id: v.place or v.id for v in sealed.values}
    found = {place_of[h.sealed_id] for h in planted_report.hits}
    unplanted = [p for p in places if p not in found]
    return CanaryReport(planted=planted_report, requests=scan(requests, sealed), places=places, unplanted=unplanted)


# --- the command line ----------------------------------------------------------------------------


def _print_json(obj: object, out: TextIO) -> None:
    json.dump(obj, out, indent=2, default=str)
    out.write("\n")


def report_lines(report: Report) -> List[str]:
    """A report as the command prints it: a line a hit (the file, the place, the sealed id, how it matched and, past
    one, how many times), a line an entry not read (:func:`unread_lines`), a warning naming the weak values, then each
    note. No line holds a sealed value, and none a character that could start or erase a line (:func:`printable`)."""
    lines = [printable(f"{h.file}: {h.location}: sealed value {h.sealed_id} ({h.how}"
                       + (f", {h.count} times" if h.count > 1 else "") + ")") for h in report.hits]
    lines += unread_lines(report.unread)
    if report.weak:
        lines.append("warning: short values that can turn up by chance; look at each hit on them: "
                     + ", ".join(report.weak))
    lines += [printable(f"note: {n}") for n in report.notes]
    return lines


def _cmd_tripwire(a: argparse.Namespace, out: TextIO) -> int:
    sealed = load_sealed(a.sealed)
    report = scan(a.paths, sealed)
    if a.json:
        _print_json(report.to_dict(), out)
    else:
        for line in report_lines(report):
            print(line, file=out)
        if report.hits:
            files = len({h.file for h in report.hits})
            print(f"tripwire: {len(report.hits)} hit{'s' if len(report.hits) != 1 else ''} in {files} of "
                  f"{report.files} files{unread_clause(report)}", file=out)
        else:
            print(f"tripwire: no sealed value found in {report.files} files{unread_clause(report)}", file=out)
    return verdict(report)


def _cmd_canary_make(a: argparse.Namespace, out: TextIO) -> int:
    doc = make_canary(a.places)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            _print_json(doc, f)
    else:
        _print_json(doc, out)
    return 0


def _cmd_canary_check(a: argparse.Namespace, out: TextIO) -> int:
    sealed = load_sealed(a.sealed)
    report = check_canary(sealed, a.planted, a.requests)
    if a.json:
        _print_json(report.to_dict(), out)
    else:
        for p in report.unplanted:
            print(f"not planted: no marker of place {p} is in any hidden file, so that place was not tested", file=out)
        for line in report_lines(report.requests):
            print(line, file=out)
        for line in unread_lines(report.planted.unread, "unread hidden entry"):
            print(line, file=out)
        v = report.verdict
        if v == EXIT_CLEAN:
            print("canary: OK, every place planted and no marker reached a request", file=out)
        elif v == EXIT_UNREAD and not report.requests.unread:
            print("canary: INCOMPLETE, no request with anything in it was read: not an all-clear", file=out)
        elif v == EXIT_UNREAD:
            n = len(report.requests.unread)
            print(f"canary: INCOMPLETE, every place planted and no marker in what was read, but {n} request "
                  f"{'entry was' if n == 1 else 'entries were'} not read: not an all-clear", file=out)
        else:
            print("canary: FAILED", file=out)
    return report.verdict


def add_tripwire_command(sub: Any) -> Tuple[argparse.ArgumentParser, Any]:
    """Adds the ``tripwire`` command to a command line's subcommands (``sub``, from ``add_subparsers``). Returns its
    parser and its group of output formats, so a command line that offers another report format adds it there."""
    t = sub.add_parser("tripwire", help="find sealed values in recorded model requests")
    t.add_argument("--sealed", required=True, help="the sealed-values file")
    formats = t.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true", help="print the report as JSON")
    t.add_argument("paths", nargs="+", help="recorded requests: files or directories")
    t.set_defaults(run=_cmd_tripwire)
    return t, formats


def add_canary_command(sub: Any) -> argparse.ArgumentParser:
    """Adds the ``canary`` command (``canary make``, ``canary check``) to a command line's subcommands."""
    c = sub.add_parser("canary", help="plant marker values for one run, then check none reached a request")
    csub = c.add_subparsers(dest="canary_command", required=True)
    cm = csub.add_parser("make", help="write a sealed-values file of fresh markers, two per hidden place")
    cm.add_argument("places", nargs="+", help="names of the hidden places (truth, reference-times, plan-names, ...)")
    cm.add_argument("-o", "--output", help="write here instead of stdout")
    cm.set_defaults(run=_cmd_canary_make)
    cc = csub.add_parser("check", help="every place planted, no marker in any request")
    cc.add_argument("--sealed", required=True, help="the file canary make wrote")
    cc.add_argument("--planted", action="append", required=True, help="a hidden file or directory the markers were planted in")
    cc.add_argument("--requests", action="append", required=True, help="the run's recorded requests: a file or directory")
    cc.add_argument("--json", action="store_true")
    cc.set_defaults(run=_cmd_canary_check)
    return c


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m plimsoll_client.tripwire",
        description="The answer-key tripwire: find sealed values (what the model under test must never be sent) in the "
                    "requests a harness recorded; and the canary run, which tests the harness itself for that leak.")
    sub = p.add_subparsers(dest="command", required=True)
    add_tripwire_command(sub)
    add_canary_command(sub)
    return p


def run_command(prog: str, run: Any) -> int:
    """``run()``, a command's body, with every failure an error (:data:`EXIT_USAGE`, 2), never a finding (exit 1). An
    input that does not load, a path that cannot be reached and a file nested or sized past what this machine can take
    get one line; anything else gets its traceback too."""
    try:
        return int(run())
    except (ValueError, OSError) as e:  # SealedFileError is a ValueError; a missing path or a link loop an OSError
        print(printable(f"{prog}: {e}"), file=sys.stderr)
    except (RecursionError, MemoryError) as e:
        print(printable(f"{prog}: an input too deep or too large to read: {type(e).__name__}"), file=sys.stderr)
    except Exception as e:  # noqa: BLE001 - every other failure is an error too, never exit 1
        import traceback
        traceback.print_exc()
        print(printable(f"{prog}: internal error: {type(e).__name__}: {e}"), file=sys.stderr)
    return EXIT_USAGE


def main(argv: Optional[Sequence[str]] = None, out: Optional[TextIO] = None) -> int:
    """The command line: exit 0 when nothing is found and every entry was read, 1 on a finding, 2 on a usage error,
    an input that does not load (a sealed-values file is refused whole, since one that loads with a typo checks for
    less than its author believes) or any other error (:func:`run_command`), 3 when nothing is found but an entry was
    not read or no file was (:func:`verdict`)."""
    out = out or sys.stdout
    p = parser()
    args = p.parse_args(argv)
    return run_command(p.prog, lambda: args.run(args, out))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
