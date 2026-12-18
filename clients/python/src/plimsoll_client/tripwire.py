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
forgets part of the work leaves a blob uncovered, and the file unread. Each reading is a row of one table
(:data:`READINGS`), exact or guessed: whether a blob was read is decided from its exact reading alone
(:func:`_coverage`), and every guess runs on the file's shadow (:func:`_guess`), so it can add hits and nothing else.

A file whose first line names the request recorder's format (``plimsoll.requests``, written by
:mod:`plimsoll_client.recorder`) is read exactly instead, field by field (:func:`_scan_recording`, the
``recording`` reading); a line of it that does not match the format is unread (``not_as_declared``).

Standard library only, no plimsoll server. ``docs/answer-key-tripwire.md`` in the plimsoll
repository describes the file formats, the matching rules and what the tripwire cannot find.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import codecs
import hashlib
import io
import json
import mimetypes
import os
import re
import secrets
import stat
import string
import sys
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal, InvalidOperation
from typing import Any, Collection, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, TextIO, Tuple
from urllib.parse import unquote, unquote_to_bytes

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
# The shortest text value searched in the bytes a guessed base64 string decodes to when they are not text (queue 488):
# an answers dict pickled or sent as a protobuf in a tool message. A shorter one is searched
# only in text. In random bytes a given 6-letter value, letter case ignored (2 of 256 byte values match each letter) and
# a word end on each side, turns up about once in 8 * 10^12 bytes; a 5-letter one 128 times as often.
MIN_SHORT_BYTES = 6
# The fewest significant digits a number value must need, however it is written within its tolerance, to be strong.
MIN_NUMBER_DIGITS = 5
# How many times over a string's JSON escapes are decoded (JSON text inside a JSON string inside a file not read as
# JSON is twice).
JSON_ESCAPE_PASSES = 3
_HEX64 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_WORD_CHAR = re.compile(r"[^\W_]")  # a letter or digit, in any script


def _class_of(ranges: Sequence[Tuple[int, int]]) -> str:
    """The letters and digits in ``ranges`` (first and last code point) as the inside of a character class."""
    out: List[str] = []
    run: List[int] = []
    for lo, hi in ranges:
        for cp in range(lo, hi + 1):
            if _WORD_CHAR.match(chr(cp)) and run and run[-1] == cp - 1:
                run.append(cp)
                continue
            if run:
                out.append(re.escape(chr(run[0])) + ("-" + re.escape(chr(run[-1])) if len(run) > 1 else ""))
            run = [cp] if _WORD_CHAR.match(chr(cp)) else []
    if run:
        out.append(re.escape(chr(run[0])) + ("-" + re.escape(chr(run[-1])) if len(run) > 1 else ""))
    return "".join(out)


# Word ends (hunt-quality-229). Latin letters and every decimal digit end a Latin or digit value: t3075 and x1729 are not
# the number, and malignant is not the label. A letter of another script does not: Chinese and Japanese write no space
# between words (答案是1729), Korean glues its particles on (답은1729입니다), and a Cyrillic word glued to a number
# (ответ1729) is two words. A value whose edge is in a script written without spaces between words (Chinese, Japanese,
# Korean, Thai, Lao, Khmer, Myanmar) has no word end there to test, so it is matched as written; a value whose edge is
# in another script (Cyrillic, Greek, Arabic and the rest) is ended by a letter of any script but those two kinds.
# Latin also takes its phonetic letters and modifier letters (U+1D00 to U+1DBF: the ᵀ of Bᵀ) and the superscript and
# subscript letters and digits (U+2070 to U+209F: x² and xᵢ), which are written inside Latin words.
_LATIN = _class_of(((0x0000, 0x036F), (0x1D00, 0x1DBF), (0x1E00, 0x1EFF), (0x2070, 0x209F), (0x2C60, 0x2C7F), (0xA720, 0xA7FF), (0xAB30, 0xAB6F),
                    (0xFB00, 0xFB06), (0xFF10, 0xFF19), (0xFF21, 0xFF3A), (0xFF41, 0xFF5A))) + r"\d"
_UNSPACED = _class_of(((0x0E00, 0x0EFF), (0x1000, 0x109F), (0x1100, 0x11FF), (0x1780, 0x17FF), (0x19E0, 0x19FF),
                       (0x2E80, 0x2FDF), (0x3005, 0x3007), (0x3021, 0x3029), (0x3031, 0x303C), (0x3040, 0x30FF),
                       (0x3130, 0x318F), (0x31A0, 0x31FF), (0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xA960, 0xA97F),
                       (0xAA60, 0xAA7F), (0xAC00, 0xD7FF), (0xF900, 0xFAFF), (0xFF66, 0xFFDC), (0x20000, 0x3134F)))
_LATIN_WORD = re.compile(f"[{_LATIN}]")
_UNSPACED_WORD = re.compile(f"[{_UNSPACED}]")
_ENDS_LATIN = f"[{_LATIN}]"  # what ends a value whose edge is a Latin letter or a digit
_ENDS_OTHER = f"[^\\W_{_LATIN}{_UNSPACED}]"  # what ends a value whose edge is a letter of another spaced script


def _ends(c: str) -> Optional[str]:
    """The character class whose letters end a whole-word value at its edge character ``c``; None when nothing does
    (``c`` is no letter or digit, or is in a script written without spaces between words)."""
    if not _WORD_CHAR.match(c) or _UNSPACED_WORD.match(c):
        return None
    return _ENDS_LATIN if _LATIN_WORD.match(c) else _ENDS_OTHER


_NUMBER = re.compile("(?<!" + _ENDS_LATIN + r")(?<![.])([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?(?![0-9])(?!\.[0-9])")
# Digits grouped in threes by commas or underscores (4,127.46 as Python's f"{x:,}" writes it, 4_127.46 as a Python
# literal), read once more without the separators: _NUMBER alone reads 4,127.46 as 4 and 127.46.
# A match starts only at a run's first group: no start after a comma, and none after a digit and an underscore.
# Without (?<![0-9]_), every group of "123_" * k + "1" was a start that read the rest of the run and gave it back, so
# 80,000 characters took 9 s and a megabyte of model output would take about half an hour.
_GROUPED = re.compile("(?<!" + _ENDS_LATIN + r")(?<![.,])(?<![0-9]_)[0-9]{1,3}([,_])[0-9]{3}(?:\1[0-9]{3})*(?:\.[0-9]+)?(?![0-9])(?!\.[0-9])(?![,_][0-9])")
# The same two with a letter or digit of any script before the number ending it (_text_pattern's ``strict``).
_NUMBER_STRICT = re.compile(_NUMBER.pattern.replace("(?<!" + _ENDS_LATIN + ")", r"(?<![^\W_])", 1))
_GROUPED_STRICT = re.compile(_GROUPED.pattern.replace("(?<!" + _ENDS_LATIN + ")", r"(?<![^\W_])", 1))
_TIMECODE = re.compile(r"(?<![0-9:.])(?:([0-9]{1,3}):)?([0-9]{1,2}):([0-9]{2})(\.[0-9]+)?(?![0-9:])")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}=*" % MIN_BASE64_RUN)
_BASE64_LINE = re.compile(r"\A[A-Za-z0-9+/_-]+=*\Z")
# A run of base64 characters with the same quote on each side, as a whole string between quotes is written (the form
# detect-secrets reads its candidates in). The lookahead takes the run whole before the closing quote is looked for,
# so a run with none is read once.
# A quoted run of hex digits in one case (a digest, a fingerprint, an ID) is not decoded: base64 of text has letters
# past f, and a digest decodes to random bytes, where a short value turns up by chance.
_HEX_RUN = re.compile(r"\A(?:[0-9a-f]+|[0-9A-F]+)\Z")
_QUOTED_BASE64 = re.compile(r"""(["'])(?=([A-Za-z0-9+/_-]{%d,}=*))\2\1""" % MIN_WHOLE_BASE64)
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
    "not_as_declared": "not as declared: a request recording that does not match its format, or an attachment that does "
                       "not decode as its format or media type says",
}


def _lzma_alone() -> bytes:
    """The first 14 bytes of a legacy .lzma file written with the usual settings, as a pattern: the properties byte
    0x5D, a dictionary size of 4 KiB or more that is 2^n or 2^n + 2^(n-1) (or all ones), a size that is unknown (all
    ones) or under 2^38, and the zero byte every LZMA stream starts with."""
    sizes = {1 << n for n in range(12, 32)} | {3 << (n - 1) for n in range(12, 32)} | {0xFFFFFFFF}
    dicts = b"|".join(re.escape(d.to_bytes(4, "little")) for d in sorted(sizes))
    return rb"\x5d(?=.{4}(?:\xff{8}|.{4}[\x00-\x3f]\x00\x00\x00)\x00)(?:" + dicts + rb")"




def _pickle_start() -> bytes:
    """The first bytes of a Python pickle of protocol 2 to 5, as a pattern (CPython's Lib/pickle.py, Pickler.dump and
    _Framer, and Lib/pickletools.py's opcode table, read on main 2026-12-18): PROTO (0x80) and the protocol byte; for
    protocol 4 and 5 a FRAME opcode (0x95) and its 8-byte little-endian length may follow, which the pickler writes
    when the first frame holds 4 bytes or more and a frame never nears 2^32 bytes (it is closed past 64 KiB, and a
    larger object is written outside any frame), so its top four bytes are zero; then the first opcode, one that needs
    nothing on the stack and exists at that protocol, less the memo's GET and PUT, which fail on the empty memo and
    stack a pickle starts with. A pickle also ends with STOP (``.``), which :func:`_compression` checks."""
    p2 = rb"()FGIJKLMNPSTUVX\]c}\x82-\x84\x88-\x8b"  # numbers, strings, empty containers, MARK, GLOBAL, PERSID, EXT
    p3, frame = p2 + rb"BC", rb"(?:\x95.{4}\x00{4})?"  # 3: bytes
    p4 = p3 + rb"\x8c-\x8f"  # 4: short str, 8-byte str and bytes, empty set
    p5 = p4 + rb"\x96\x97"  # 5: bytearray, out-of-band buffer
    return (rb"\x80(?:\x02[" + p2 + rb"]|\x03[" + p3 + rb"]|\x04" + frame + rb"[" + p4 + rb"]|\x05" + frame + rb"["
            + p5 + rb"])")


# Compressed and packed data, by its bytes, never by the file's name: (kind, the name suffix it usually carries, its
# first bytes, where it is looked for). Every kind is looked for at the start of a blob. "anywhere": also at every other
# place in it. "member": also at the start of each member of a tar. "start": nowhere else. A blob that starts as a kind
# in _OPENED is opened by the standard library's own reader, all or nothing (_unpack); any other packed data found
# makes the blob unread. bzip2's first bytes include its first block's (or its end of stream's) 48-bit mark, and
# gzip's the flag byte, whose top three bits are never set. zlib and compress (.Z) data have no reader here: unread, and
# so is a pickle, which may hold its numbers in binary.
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
    ("pickle", ".pkl", _pickle_start(), "start"),  # never unpickled: unpickling runs code (Python's own warning)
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

    def pattern(self, v: SealedValue, strict: bool = False) -> "re.Pattern[str]":
        key = v.id + ("\0strict" if strict else "")
        p = self._patterns.get(key)
        if p is None:
            p = _text_pattern(v, strict)
            self._patterns[key] = p
        return p


@dataclass(frozen=True)
class Hit:
    """One sealed value found. ``location`` is a JSON path (``$.messages[1].content``),
    prefixed with ``line N`` in a JSON Lines file, or ``line N, column C`` in plain text;
    ``how`` says what matched: ``text``, ``number``, ``timecode``, ``key`` (an object key, named
    in the path by its position, ``<key 2>``, so the path does not repeat the value),
    ``digest`` (a string, payload or file whose SHA-256 is sealed), with ``, base64`` or
    ``, percent-decoded`` when it was found only after decoding. ``count`` is how many times
    it was found there. ``reading`` is the key of :data:`READINGS` it was found in, and ``declared``
    says every reading on the way to it was exact: a hit in a guess (UTF-16 with no byte-order mark,
    a string that only decodes as base64) is real bytes in the request, but shows nothing about what
    the harness meant, so it is no evidence a canary marker was planted. ``pointer`` is ``location``
    with every object key named by its position (``$.<key 0>[1].<key 2>``), for a report that must
    carry no text the recorded requests hold (one uploaded to another service); a location outside a
    JSON document is its own pointer."""

    file: str
    location: str
    sealed_id: str
    how: str
    count: int = 1
    pointer: str = ""
    reading: str = "utf-8"
    declared: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "location": self.location, "sealed_id": self.sealed_id,
                "how": self.how, "count": self.count, "reading": self.reading, "declared": self.declared}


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
    file's SHA-256 as stored, by its shown name, for a record that must name exactly what a scan saw. ``bytes_only``
    counts, by kind, what was searched in its bytes only (a declared image, audio, video or PDF; bytes that are not
    text): what it shows, plays or embeds is not checked, and every report says so. ``to_dict`` states the verdict
    (``clean``, ``found``, ``unread``)."""

    sealed: Sealed
    hits: List[Hit] = field(default_factory=list)
    files: int = 0
    notes: List[str] = field(default_factory=list)
    unread: List[Unread] = field(default_factory=list)
    digests: Dict[str, str] = field(default_factory=dict)
    bytes_only: Dict[str, int] = field(default_factory=dict)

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
            "content_not_checked": dict(self.bytes_only),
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
    n, media = len(report.unread), sum(report.bytes_only.values())
    if n:
        return f", but {n} {'entry was' if n == 1 else 'entries were'} not read: not an all-clear"
    if not report.files:
        return ": no file with anything in it was read, not an all-clear"
    return f"; {media} searched in {'its' if media == 1 else 'their'} bytes only, what they show or embed not checked" \
        if media else ""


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


def _text_pattern(v: SealedValue, strict: bool = False) -> "re.Pattern[str]":
    """The value's pattern. ``strict``: a letter or digit of any script ends a whole word, for the runs of text in a line
    that does not read as text (:func:`_weak_lines`), where the characters around a run are what bytes that are not
    text decode to, letters of every script among them, and a short value beside one is chance."""
    assert v.text is not None
    words = v.text.split()
    body = r"\s+".join(re.escape(w) for w in words)
    if v.whole_word:
        before, after = (_ends(words[0][0]), _ends(words[-1][-1])) if not strict else (
            r"[^\W_]" if _WORD_CHAR.match(words[0][0]) else None, r"[^\W_]" if _WORD_CHAR.match(words[-1][-1]) else None)
        if before:
            body = f"(?<!{before})" + body
        if after:
            body += f"(?!{after})"
    return re.compile(body, 0 if v.case_sensitive else re.IGNORECASE)


# --- matching --------------------------------------------------------------------------------


class Reading(NamedTuple):
    """One way the tripwire reads bytes or a string (:data:`READINGS`): the words it adds to a hit's how, whether it is
    exact, and what it is. An exact reading is one the bytes or the request's format declare: only it can make a blob
    count as read, and only a hit in it shows a canary marker planted. A guess adds hits and nothing else."""

    how: str
    exact: bool
    what: str


# Every reading, by the key a hit carries (Hit.reading). Coverage is decided from the exact readings alone
# (:func:`_coverage`); a guess only adds hits: the text layer's run through :func:`_guess`, on the file's shadow, which
# has no hold on its coverage, and the byte layer's UTF-16 and UTF-32 searches (:func:`_byte_hits`) add hits alone.
READINGS: Dict[str, Reading] = {
    "utf-8": Reading("", True, "text as recorded, UTF-8 (a UTF-8 byte-order mark is dropped)"),
    "utf-16": Reading(", UTF-16", True, "UTF-16 that starts with its byte-order mark (two bytes of one before UTF-8 "
                                       "text are a damaged start, not a mark)"),
    "utf-32": Reading(", UTF-32", True, "UTF-32 that starts with its byte-order mark, looked for before UTF-16's"),
    "bytes": Reading("", True, "every byte of a blob, for the strong values as UTF-8 writes them"),
    "base64": Reading(", base64", True, "a base64 payload its format declares, decoded in full at any length: a data "
                                        "URL (as the Fetch standard reads it), Anthropic's base64 source, Gemini's "
                                        "inline data, OpenAI's input audio; then read as its media type says"),
    "recording": Reading("", True, "a request recording (the recorder's format), field by field"),
    "guessed utf-16": Reading(", guessed UTF-16", False, "UTF-16 with no byte-order mark, either byte order: a blob "
                                                         "whose NUL bytes point to it, and every second byte"),
    "guessed utf-32": Reading(", guessed UTF-32", False, "a strong text value in UTF-32 with no byte-order mark"),
    "guessed base64": Reading(", guessed base64", False, "a string that decodes as base64 with no declaration: a long "
                                                         "run, a wrapped or whole string, a quoted run in text"),
}
# The guesses that run; a test turns them off to show they decide nothing.
GUESSES = frozenset(k for k, r in READINGS.items() if not r.exact)


class _Collector:
    def __init__(self, file: str, suffix: str = "", reading: str = "utf-8", declared: bool = True) -> None:
        self.file = file
        # Added to every hit's how: ", gzip" for what was found only after decompressing the file.
        self.suffix = suffix
        # The reading this text is in, and whether every reading on the way to it is exact.
        self.reading, self.declared = reading, declared
        # (location, sealed id, how, reading, declared): count.
        self.found: Dict[Tuple[str, str, str, str, bool], int] = {}
        # The file being searched, how many layers deep this text lies and the blob's where, for a base64 payload met
        # in it (_payload); None where there is no file (a file's name).
        self.layer: Optional[Tuple["_File", int, str]] = None

    def child(self, suffix: str, reading: Optional[str] = None) -> "_Collector":
        """A collector for another reading of the same text: same file and layer, its own suffix, and ``reading`` (a
        key of READINGS) when it is another one; a reading inside a guess is never declared."""
        c = _Collector(self.file, suffix, reading or self.reading, self.declared and READINGS[reading or "utf-8"].exact)
        c.layer = self.layer
        return c

    def add(self, location: str, vid: str, how: str, n: int = 1, reading: Optional[str] = None,
            declared: bool = True) -> None:
        r = reading or self.reading
        if not self.declared and READINGS[r].exact:  # an exact reading inside a guess is named by the guess
            r = self.reading
        key = (location, vid, how + self.suffix, r, self.declared and declared and READINGS[r].exact)
        self.found[key] = self.found.get(key, 0) + n

    def ids(self) -> set:
        return {key[1] for key in self.found}

    def add_new(self, other: "_Collector", known: Optional[set] = None) -> None:
        """Takes ``other``'s hits that add something: a declared one on a value with no declared hit here, any other on a
        value with no hit here (``known``: the values counted as found already, whatever their reading). A second way
        of reading the same bytes adds what the first missed, never a second line for what it found."""
        sure = {k[1] for k in self.found if k[4]} if known is None else known
        seen = self.ids() if known is None else known
        for key, n in other.found.items():
            if key[1] not in (sure if key[4] else seen):
                self.found[key] = self.found.get(key, 0) + n


def _guess(out: _Collector, reading: str, search: Any, suffix: Optional[str] = None) -> _Collector:
    """Runs ``search`` (a guessed reading, given a collector) on the shadow of the file ``out`` searches, and returns
    what it found, every hit marked with ``reading``. The shadow is a scan of the same file whose blobs, unread entries,
    notes and budget are its own and never read, so a guess cannot make a blob count as read, name one unread, or take an
    unread entry away; a guess turned off (not in :data:`GUESSES`) finds nothing."""
    f, depth, prefix = out.layer
    got = out.child(out.suffix if suffix is None else suffix, reading)
    got.layer = (f.shadow(), depth, prefix)
    if reading in GUESSES:
        search(got)
    return got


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
_PARAMS_END = re.compile(",")
_BASE64_PARAM = re.compile(r";[ ]*base64\Z", re.ASCII | re.IGNORECASE)
_DATA_BODY = re.compile(r"[A-Za-z0-9+/=_%-]*")


def _data_urls(s: str, whole: bool) -> Iterator[Tuple[int, int, str, str]]:
    """Each data URL in ``s`` whose header ends in ``;base64``: (start, end, its media type with its parameters, its
    body). The header is what lies between "data:" and the first comma; as the Fetch standard reads it, its ``;base64``
    is matched ASCII case-insensitively after any spaces, and white space around it is dropped. When ``whole`` and
    the string is the data URL (a field holding one), its body is the rest of the string, white space and percent
    escapes included, as the Fetch standard reads it; inside other text it is the run of base64 characters and percent
    escapes after the comma. The search goes on after each header's end, so each character is read a bounded number of
    times ("data:" * k with no comma once took k * k / 2 steps; security scan of 2026-11-25, F3)."""
    pos, lead = 0, len(s) - len(s.lstrip())
    while True:
        start = _DATA_START.search(s, pos)
        if start is None:
            return
        end = _PARAMS_END.search(s, start.end())
        if end is None:
            return  # no comma after it, so no data URL
        comma, head = end.start(), s[start.end():end.start()].rstrip(" \t\n\f\r")
        pos = comma + 1
        param = _BASE64_PARAM.search(head[-64:])
        if param is None:
            continue
        media = head[:len(head) - len(param.group())].strip(" \t\n\f\r")
        if whole and start.start() == lead:
            yield start.start(), len(s), media, s[comma + 1:]
            return
        body = _DATA_BODY.match(s, comma + 1)
        pos = body.end()
        yield start.start(), body.end(), media, body.group()


def _payloads(s: str, whole: bool = True) -> Iterator[Tuple[int, int, str, Optional[str], bool]]:
    """Base64 payloads inside a string: (start, end, the base64 text, its declared media type or None for a guess,
    whether its characters are cut out of the string as written). A data URL is declared, its media type as its header
    names it ("" for none), whether or not it decodes (:func:`_payload` names it unread when it does not). Guesses, each
    yielded only when it decodes: a long run of base64 characters, a whole string wrapped over lines, a whole string of
    base64 characters, and a quoted run in text (a JSON string inside text that is not read as JSON: a log line with a
    date before the object, a Python repr, JSON inside a JSON string). Cut: its characters are searched as written only
    for long values (:func:`_scan_written`); a whole string and a quoted run are not cut, so they are searched as
    written for every value. ``whole``: ``s`` is one value (a field, a key), not a file of text."""
    taken: List[Tuple[int, int]] = []
    for a, b, media, body in _data_urls(s, whole):
        taken.append((a, b))
        yield b - len(body), b, body, media, True
    for m in _BASE64_RUN.finditer(s):
        if any(a <= m.start() < b for a, b in taken):
            continue
        run = m.group(0)
        if _mixed(run) and _b64decode(run) is not None:
            taken.append((m.start(), m.end()))
            yield m.start(), m.end(), run, None, True
    for m in _QUOTED_BASE64.finditer(s):
        run = m.group(2)
        if not _HEX_RUN.match(run) and not any(a <= m.start(2) < b for a, b in taken) and _b64decode(run) is not None:
            yield m.start(2), m.end(2), run, None, False
    if taken:
        return
    if _wrapped_base64(s) and _b64decode(s) is not None:  # any length: a label file of 58 bytes is two lines
        yield 0, len(s), s, None, True
        return
    stripped = s.strip()
    if len(stripped) >= MIN_WHOLE_BASE64 and _BASE64_LINE.match(stripped) and _b64decode(stripped) is not None:
        yield 0, len(s), stripped, None, False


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
                 position: Optional[Any] = None, strict: bool = False) -> None:
    """Every check on one string (:func:`_scan_written`). A string that holds JSON string escapes (``\\u0063``,
    ``\\n``, ``\\/``: JSON text inside a string, or a file of JSON that was not read as JSON) is checked again with
    them decoded, up to JSON_ESCAPE_PASSES times over, for the sealed values not found in it before."""
    if "\\" not in s:
        _scan_written(s, sealed, out, location, key=key, position=position, strict=strict)
        return
    written = out.child(out.suffix)
    _scan_written(s, sealed, written, location, key=key, position=position, strict=strict)
    known = written.ids()
    out.add_new(written, set())
    for _ in range(JSON_ESCAPE_PASSES):
        if not _JSON_ESCAPE.search(s):
            return
        s = _json_unescape(s)
        again = out.child(", JSON escapes decoded" + out.suffix)
        _scan_written(s, sealed, again, location, key=key, strict=strict)
        out.add_new(again, known)
        known |= again.ids()


def _scan_written(s: str, sealed: Sealed, out: _Collector, location: str, *, key: bool = False,
                  position: Optional[Any] = None, strict: bool = False) -> None:
    """Every check on one string as it is written. ``position`` maps an offset to a location (plain text files)."""
    if position is None:  # a whole file's digest is checked by _scan_file
        _check_digest(_utf8(s), sealed, out, location, "digest")
    text = s
    cut: List[Tuple[int, int]] = []
    for start, end, payload, media, cut_out in _payloads(s, position is None):
        where = position(start) if position else location
        _payload(payload, sealed, out, where, media)
        if not cut_out:
            continue
        cut.append((start, end))
        # Its characters as written, for values long enough that chance does not find them.
        at = (lambda offset, a=start: position(a + offset)) if position else None
        _scan_text(s[start:end], sealed, out, location, "key" if key else None, "", at,
                   numbers=False, min_text=MIN_PAYLOAD_TEXT)
    if cut:
        # Each payload becomes one space, and offsets in what is left map back to the string's. A data URL's body that
        # runs to the end of its field may hold a line break, but such a field is no text with lines.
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
    _scan_text(text, sealed, out, location, how, "", position, strict=strict)
    if not _PERCENT.search(text):
        return
    # Percent escapes decoded once: a value with a space or a slash in a URL. In a plain text
    # file each line is decoded on its own, so a hit keeps its line number.
    if position is None:
        _scan_text(unquote(text), sealed, out, location, how, ", percent-decoded", None, strict=strict)
        return
    for n, line in enumerate(text.split("\n"), 1):
        if _PERCENT.search(line):
            _scan_text(unquote(line), sealed, out, f"line {n}", how, ", percent-decoded", None, strict=strict)


def _payload(text: str, sealed: Sealed, out: _Collector, where: str, media: Optional[str] = None,
             how: str = ", base64") -> None:
    """One base64 payload met at ``where``. ``media`` None: a guess (a string that only decodes), read on the file's
    shadow (:func:`_guess`), so it only adds hits, marked ``guessed base64``. Otherwise declared, ``media`` its declared
    media type: a data URL's body is percent-decoded first, as the Fetch standard does, and the payload is decoded in
    full, white space removed, at any length; one that does not decode, or lies inside MAX_DEPTH other payloads, is a
    blob met and not covered (``not_as_declared``, ``container_not_opened``). What it decodes to is read as a blob of the
    file it is in (:func:`_blob`: every byte, then as its media type says), each hit placed at ``where`` with ``how``
    after its first word. A payload is no compressed layer: what it holds opens as many layers as the text it is in
    could. What a payload gave serves only a later copy read the same way: the same bytes and media type, as many
    layers and payloads deep, on the file or on its shadow."""
    if out.layer is None:  # a file's name, or a key's own check: read on its own, outside any file's accounting
        out.layer = (_File(out.file, sealed), 0, "")
    if media is None:
        # Compressed or packed data names itself: a string that decodes as base64 to bytes whose first bytes (or
        # members) a container's format names is read as declared, so a container it cannot open is unread, never a
        # clean verdict (claim less: it could hold the answer, and such bytes rarely turn up in an ordinary ID).
        raw = _b64decode(text)
        packed = raw is not None and _packed(raw) is not None

        def search(g: _Collector) -> None:
            if not packed:
                _payload(text, sealed, g, where, "", ", guessed base64")
            if raw is not None:
                _short_bytes(raw, sealed, g, where)
        for k, n in _guess(out, "guessed base64", search).found.items():
            out.found[k] = out.found.get(k, 0) + n
        if not packed:
            return
        media = ""
    f, depth, prefix = out.layer
    here = f"{prefix}base64 at {where}: "
    raw, nest = _b64decode(unquote_to_bytes(text).decode("latin-1")), prefix.count("base64 at ")
    if raw is None or nest >= MAX_DEPTH:
        f.met += 1
        f.uncovered((("not_as_declared", f"{here}declared base64 that does not decode") if raw is None else
                     ("container_not_opened", f"{here}base64 inside {nest} other payloads")))
        return
    key = (hashlib.sha256(raw).digest(), depth, nest, media, f.guess)
    got = f.seen.get(key)
    if got is not None:  # the same search under the same conditions: its result, and its unread entries named here
        f.met += 1
        for reason, n in got[2] if got[0] != here[:-2] else ():  # met again at its own place, its lines are there
            f.uncovered((reason, f"{here}the same payload as the {got[0]}, where its {n} "
                                 f"{'entry' if n == 1 else 'entries'} of this kind {'is' if n == 1 else 'are'} listed"))
    else:
        counts = dict(f.counts)
        sub, sub_bytes = _Collector(f.shown, reading="base64"), _Collector(f.shown, reading="base64")
        _blob(raw, "", depth, f, here, sub, sub_bytes, payload=True, media=media)
        sub.add_new(sub_bytes)
        hits = [(vid, h, n, r, d) for (_, vid, h, r, d), n in sub.found.items()]
        got = (here[:-2], hits, [(r, n - counts.get(r, 0)) for r, n in f.counts.items() if n > counts.get(r, 0)])
        if len(f.seen) < PAYLOADS_KEPT:
            f.seen[key] = got
    for vid, h, n, r, d in got[1]:
        head, sep, rest = h.partition(", ")
        out.add(where, vid, head + how + sep + rest, n, r, d)


def _short_bytes(raw: bytes, sealed: Sealed, g: _Collector, where: str) -> None:
    """The bytes ``raw`` a guessed base64 string decodes to, searched for the short text values of MIN_SHORT_BYTES
    characters or more in UTF-8 (:func:`_byte_hits`, ``short``), each hit added to ``g`` (a guess's collector) at
    ``where`` for a value it holds no hit on (queue 488: an answers dict pickled, or sent as a protobuf, in a tool
    message). Letter case is ignored in ASCII unless it matters, and a whole-word value takes no ASCII letter or digit
    byte beside it. Bytes that are UTF-8 text are left to the text layer, which read them in full with word ends of
    every script."""
    if not _needles(sealed, short=True):
        return
    if _utf8_text(raw):
        try:
            raw.decode("utf-8")
            return
        except UnicodeDecodeError:
            pass
    got = g.child(g.suffix)
    _byte_hits(raw, sealed, got, location=where, suffix=", guessed base64", short=True)
    g.add_new(got, g.ids())


def _scan_text(text: str, sealed: Sealed, out: _Collector, location: str, how: Optional[str],
               suffix: str, position: Optional[Any], numbers: bool = True, min_text: int = 0,
               strict: bool = False) -> None:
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
        for m in sealed.pattern(v, strict).finditer(text):
            out.add(where(m.start()), v.id, (how or "text") + suffix)
    if not numbers:
        return
    numbers_sealed = [v for v in sealed.values if v.number is not None]
    if not numbers_sealed:
        return
    for m in (_NUMBER_STRICT if strict else _NUMBER).finditer(text):
        try:
            x = Decimal(m.group(0))
        except InvalidOperation:
            continue
        for v in numbers_sealed:
            if _number_matches(v, x):
                out.add(where(m.start()), v.id, (how or "number") + suffix)
    for m in (_GROUPED_STRICT if strict else _GROUPED).finditer(text):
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


def _key_path(key: str) -> str:
    if re.match(r"\A[A-Za-z_][A-Za-z0-9_]*\Z", key):
        return f".{key}"
    return f"[{json.dumps(key, ensure_ascii=False)}]"


class _Pairs(list):
    """A JSON object as the list of its (key, value) pairs, in order, a repeated key's every pair kept."""


def _json(text: str) -> Any:
    return json.loads(text, parse_float=Decimal, object_pairs_hook=_Pairs)


# Fields a model API declares as base64, by the object that holds them: (the key the object sits under, or None for
# any; a field and the value it must hold, or None; the base64 field; the field naming its media type; what is put
# before that name). Anthropic's base64 source, Gemini's inline data, OpenAI's input audio (its format a file type).
_DECLARED = ((None, ("type", "base64"), "data", "media_type", ""), ("inlineData", None, "data", "mimeType", ""),
             ("inline_data", None, "data", "mime_type", ""), ("input_audio", None, "data", "format", "audio/"))


def _declared_field(pairs: Sequence[Tuple[Any, Any]], under: str) -> Tuple[str, str]:
    """The field of a request object (its ``pairs``, under the key ``under``) that its format declares as base64, and
    the media type it declares ("" when none is named); ("", "") when it has none."""
    d = {str(k): v for k, v in pairs}
    for key, marker, data, mtype, before in _DECLARED:
        if (key is None or key == under) and (marker is None or d.get(marker[0]) == marker[1]) \
                and isinstance(d.get(data), str):
            return data, before + d[mtype] if isinstance(d.get(mtype), str) else ""
    return "", ""


def _walk(obj: Any, sealed: Sealed, out: _Collector, path: str, under: str = "") -> None:
    if isinstance(obj, (Mapping, _Pairs)):
        pairs = list(obj if isinstance(obj, _Pairs) else obj.items())
        declared, media = _declared_field(pairs, under)
        for i, (k, v) in enumerate(pairs):
            # A key is written in the path as a token the report turns into its text, or into its position when it
            # holds a sealed value (_File.render), so no report repeats a value in this path or any path below it.
            kp = path + out.layer[0].key(str(k), i)
            _scan_string(str(k), sealed, out, kp, key=True)
            if str(k) == declared and isinstance(v, str):  # an attachment: its characters as written for long values
                _scan_text(v, sealed, out, kp, None, "", None, numbers=False, min_text=MIN_PAYLOAD_TEXT)
                _payload(v, sealed, out, kp, media)
            else:
                _walk(v, sealed, out, kp, str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _walk(v, sealed, out, f"{path}[{i}]")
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


KEYS_KEPT = 100_000  # object keys whose answer _masked keeps


def _masked(key: str, sealed: Sealed) -> bool:
    """Whether an object key holds any value of ``sealed``, the whole set a scan was given, in any reading: it is then
    named by its position in every path, whatever reading found the hit the path is printed for."""
    known = sealed._derived.setdefault("keys", {})  # the answer per key: a request repeats its keys on every line
    if key not in known:
        got = _Collector("")  # no layer: a payload in the key is read on its own, outside the file's accounting
        _scan_string(key, sealed, got, "$", key=True)
        if len(known) >= KEYS_KEPT:
            return bool(got.found)
        known[key] = bool(got.found)
    return known[key]


def find_sealed(request: Any, sealed: Sealed, source: str = "request") -> List[Hit]:
    """Checks one request object (as it is about to be sent: dicts, lists, strings, numbers)
    and returns every hit, with ``source`` as the hits' file name. A harness calls it before
    each send and refuses to send on any hit. It returns hits only: a payload it cannot read (a zip in base64), which
    makes a recorded file unread in :func:`scan`, is not reported here."""
    f = _File(source, sealed)
    f.out.layer = (f, 0, "")
    _walk(request, sealed, f.out, "$")
    return f.hits()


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
    """The kind of compressed or packed data that starts with ``head``, and the suffix its name usually carries. A pickle
    is one only when ``head`` also ends with its STOP, so it is given whole."""
    m = _MAGIC.match(head)
    kind = _PACKED[m.lastindex - 1][:2] if m and m.lastindex else None
    return None if kind is not None and kind[0] == "pickle" and not head.endswith(b".") else kind



def _packed(raw: bytes) -> Optional[str]:
    """What compressed or packed data ``raw`` is (a kind of :data:`_PACKED`, by its first bytes), or holds without
    being it (a kind looked for anywhere; in a tar, a kind looked for at each member's start); None when it is and
    holds none."""
    kind = _compression(raw)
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
    after it (a whole-word value). ``wide`` names a needle that is the whole value written in UTF-16 or UTF-32 (its
    reading, a guess: ``guessed utf-16``, ``guessed utf-32``), searched in the bytes as they are only."""

    id: str
    first: bytes
    whole: Optional["re.Pattern[bytes]"]
    folded: bool
    before: bool
    after: bool
    wide: str = ""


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
    written within its tolerance in fewer than MIN_NUMBER_DIGITS significant digits. Bytes that no reading of the text
    layer reads as text (:func:`_text`) are searched for these alone; any other value is searched only in text."""
    if v.text is not None:
        return len(v.text) >= MIN_PAYLOAD_TEXT
    return v.number is None or _digits(v) >= MIN_NUMBER_DIGITS


def _strong_set(sealed: Sealed) -> Sealed:
    """``sealed`` with its strong values only."""
    got = sealed._derived.get("strong")
    if got is None:
        got = Sealed(tuple(v for v in sealed.values if _strong(v)))
        sealed._derived["strong"] = got
    return got


def _short_text(v: SealedValue) -> bool:
    """A text value too short to be strong and long enough for the byte search in a guessed base64 string's bytes
    (MIN_SHORT_BYTES to MIN_PAYLOAD_TEXT - 1 characters, counted as sealed)."""
    return v.text is not None and MIN_SHORT_BYTES <= len(v.text) < MIN_PAYLOAD_TEXT


def _needles(sealed: Sealed, short: bool = False) -> List[_Needle]:
    """The byte layer's needles: each strong text value in UTF-8, then in UTF-16 and UTF-32. ``short``: each short text
    value of MIN_SHORT_BYTES characters or more (:func:`_short_text`), in UTF-8 only, with its word ends."""
    got = sealed._derived.get("short needles" if short else "needles")
    if got is not None:
        return got
    got = []
    for v in sealed.values:
        if v.text is None or not (_short_text(v) if short else _strong(v)):
            continue
        words = v.text.split()
        parts = [w.encode("utf-8") for w in words]
        if not v.case_sensitive:
            parts = [p.lower() for p in parts]  # ASCII letters only, as bytes.lower() lowers the file
        whole = re.compile(rb"[\t\n\v\f\r ]+".join(re.escape(p) for p in parts)) if len(parts) > 1 else None
        got.append(_Needle(v.id, parts[0], whole, not v.case_sensitive,
                           v.whole_word and bool(_WORD_CHAR.match(words[0][0])),
                           v.whole_word and bool(_WORD_CHAR.match(words[-1][-1]))))
        if short:
            continue
        # The whole value in UTF-16 when it is not ASCII (ASCII in UTF-16 is the even and odd bytes' search), and in
        # UTF-32, each byte order (hunt-quality-250: Chinese in UTF-16 with no byte-order mark, ASCII in UTF-32, were
        # searched nowhere). Exact bytes: in ASCII letter case lowered as the file is; otherwise as sealed, all small
        # and all capital letters. A value of 8 or more characters does not turn up by chance, so no word end is
        # tested.
        ascii_ = v.text.isascii()
        spellings = {v.text.lower() if ascii_ and not v.case_sensitive else v.text}
        if not ascii_ and not v.case_sensitive:
            spellings |= {v.text.lower(), v.text.upper()}
        for label, codecs in (("guessed utf-16", () if ascii_ else ("utf-16-le", "utf-16-be")),
                              ("guessed utf-32", ("utf-32-le", "utf-32-be"))):
            for codec in codecs:
                for text in sorted(spellings):
                    got.append(_Needle(v.id, text.encode(codec), None, ascii_ and not v.case_sensitive, False, False,
                                       label))
    sealed._derived["short needles" if short else "needles"] = got
    return got



def _weak_set(sealed: Sealed) -> Sealed:
    """``sealed`` without its strong values: the short text values and small numbers, searched only in text."""
    got = sealed._derived.get("weak")
    if got is None:
        got = Sealed(tuple(v for v in sealed.values if not _strong(v)))
        sealed._derived["weak"] = got
    return got


def _strong_numbers(sealed: Sealed) -> Sealed:
    """``sealed`` with its strong number values only: the byte layer's numbers."""
    got = sealed._derived.get("numbers")
    if got is None:
        got = Sealed(tuple(v for v in sealed.values if v.number is not None and _strong(v)))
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


def _utf16_neighbors(data: bytes, first: int, last: int) -> Tuple[bool, bool]:
    """For a run of UTF-16 ASCII at data[first:last] (:func:`_utf16_at`), whether the character before it and the one
    after it, read from every second byte, are UTF-16 units of the same byte order: only such a neighbor can end a
    whole word (hunt-quality-249: a UTF-8 line ending in a letter, then UTF-16 text, hid the value at its start)."""
    if data[last:last + 1] == b"\0":  # little-endian: each character then its NUL
        return first >= 2 and data[first - 1] == 0, last + 2 < len(data) and data[last + 2] == 0
    return first >= 3 and data[first - 3] == 0, data[last:last + 1] == b"\0"


def _byte_hits(data: bytes, sealed: Sealed, out: _Collector, lo: int = -1, hi: Optional[int] = None,
               location: str = "(bytes)", suffix: str = "", short: bool = False) -> int:
    """The byte layer: every strong value of ``sealed`` in ``data``, whatever the bytes are. Each text value in UTF-8
    and in UTF-16 of ASCII text either way round (searched in the even and the odd bytes, with a NUL byte between each
    two and on one side), letter case ignored in ASCII unless it matters; each number value in ASCII digits, the same
    ways. A hit is counted when its last byte ends after ``lo`` and no later than ``hi`` (the end of ``data`` by
    default), so slices of one large file that overlap count each hit once. Each hit is added at ``location``, its how
    followed by ``suffix``. Returns how many bytes it searched: all of ``data``, which :func:`_blob` checks. ``short``:
    instead the short text values of MIN_SHORT_BYTES characters or more, in UTF-8 alone (:func:`_short_bytes`)."""
    needles, numbers = _needles(sealed, short), _strong_numbers(sealed) if not short else Sealed(())
    hi = len(data) if hi is None else hi
    views = [(data, 0, 1)]
    if b"\0" in data and "guessed utf-16" in GUESSES and not short:
        views += [(data[0::2], 0, 2), (data[1::2], 1, 2)]
    for view, offset, step in views:
        lowered: Optional[bytes] = None
        utf16 = "bytes" if step == 1 else "guessed utf-16"
        for n in needles:
            if (n.wide and step != 1) or (n.wide or utf16) not in ("bytes", *GUESSES):
                continue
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
                if end > 0 and lo < last <= hi and (step == 1 or _utf16_at(data, first, last)):
                    before, after = (True, True) if step == 1 else _utf16_neighbors(data, first, last)
                    if (not (n.before and before and pos > 0 and _ALNUM.match(hay, pos - 1))
                            and not (n.after and after and _ALNUM.match(hay, end))):
                        r = n.wide or utf16
                        out.add(location, n.id, "text" + READINGS[r].how + suffix, reading=None if r == "bytes" else r)
                pos = hay.find(n.first, pos + 1)
        for m in _NUMBERISH.finditer(view) if numbers.values else ():
            first, last = offset + step * m.start(), offset + step * (m.end() - 1) + 1
            if not lo < last <= hi:
                continue
            got = _Collector("")  # the run with one byte each side, so a letter next to it is seen
            k0, k1 = max(m.start() - 1, 0), min(m.end() + 1, len(view))
            if step == 1:
                run = view[k0:k1].decode("latin-1")
            else:
                # Only what is a UTF-16 unit of the byte order its last character has is read; any other byte is no
                # character beside the number (hunt-quality-249: "count 12" on a UTF-8 line, then UTF-16 digits).
                le = data[last:last + 1] == b"\0"
                unit = [(data[i + 1:i + 2] == b"\0") if le else (i >= 1 and data[i - 1] == 0)
                        for i in range(offset + step * k0, offset + step * k1, step)]
                if not unit[m.end() - 1 - k0]:
                    continue
                run = "".join(chr(c) if u else " " for c, u in zip(view[k0:k1], unit))
            _scan_text(run, numbers, got, location, None, "", None)
            for (_, vid, how, _, _), count in got.found.items():
                out.add(location, vid, how + READINGS[utf16].how + suffix, count, None if utf16 == "bytes" else utf16)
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


_KEY_TOKEN = re.compile("\0([kq])([0-9]+)\0")


@dataclass
class _File:
    """One file's scan: the text layer's and the byte layer's hits, how many blobs were met in it and each one not
    covered (:meth:`uncovered`), its notes, whether it holds anything but white space and NUL bytes, what its compressed
    layers and payloads may still unpack to, what was searched in its bytes only (``bytes_only``, by kind), the object
    keys its paths name (``keys``, :meth:`render`), and what each payload gave (``seen``, by (its SHA-256, the
    compressed layers and the payloads around it, its media type, whether on the shadow): (where it was first met, its
    hits, the reasons it left unread)), so a search is reused only under the same conditions. ``guess``: this is a
    file's shadow (:meth:`shadow`), where guesses run."""

    shown: str
    sealed: Sealed
    out: _Collector = None  # type: ignore[assignment]
    in_bytes: _Collector = None  # type: ignore[assignment]
    met: int = 0
    lines: Dict[Tuple[str, str], None] = field(default_factory=dict)
    more: Dict[str, int] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    content: bool = False
    left: int = field(default_factory=lambda: MAX_TEXT_BYTES)
    bytes_only: Dict[str, int] = field(default_factory=dict)
    keys: List[Tuple[str, int]] = field(default_factory=list)
    seen: Dict[Tuple[bytes, int, int, str, bool], Tuple[str, List[Tuple[str, str, int, str, bool]],
                                                       List[Tuple[str, int]]]] = field(default_factory=dict)
    guess: bool = False
    _shadow: Optional["_File"] = None

    def __post_init__(self) -> None:
        self.out = self.out or _Collector(self.shown)
        self.in_bytes = self.in_bytes or _Collector(self.shown, reading="bytes")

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

    def shadow(self) -> "_File":
        """The scan the guesses run on: the same file, sealed values, keys and payload results (each kept under its own
        mode), with its own blobs, unread entries, notes and one budget for every guess; nothing reads them back."""
        if self.guess:
            return self
        if self._shadow is None:
            self._shadow = _File(self.shown, self.sealed, keys=self.keys, seen=self.seen, guess=True)
        return self._shadow

    def key(self, text: str, position: int) -> str:
        """A token for an object key in a path, which :meth:`render` turns into the key or its position."""
        self.keys.append((text, position))
        return f"\0k{len(self.keys) - 1}\0"

    def said(self, text: str) -> str:
        """The one way a string read from a file (an upload's name, a field name, a charset) goes into an unread line, a
        note or a location: a token :meth:`render` turns into ``text``, or into ``<recorded text>`` when it holds any
        sealed value (:func:`_masked`), so no report repeats one."""
        self.keys.append((text, -1))
        return f"\0q{len(self.keys) - 1}\0"

    def render(self, text: str, pointer: bool = False) -> str:
        """``text`` (a location, an unread line, a note) with each key token as the key, or as ``<key N>`` when it holds
        any sealed value of the whole set (:func:`_masked`) or for a ``pointer``, and each :meth:`said` token so."""
        def one(m: "re.Match[str]") -> str:
            key, i = self.keys[int(m.group(2))]
            if m.group(1) == "q":
                return "<recorded text>" if pointer or _masked(key, self.sealed) else key
            return f".<key {i}>" if pointer or _masked(key, self.sealed) else _key_path(key)
        return _KEY_TOKEN.sub(one, text) if "\0" in text else text

    def hits(self) -> List[Hit]:
        return [Hit(self.shown, self.render(loc), vid, how, n, self.render(loc, True), r, d)
                for (loc, vid, how, r, d), n in self.out.found.items()]


def _blob(raw: bytes, name: str, depth: int, f: _File, where: str = "", out: Optional[_Collector] = None,
          in_bytes: Optional[_Collector] = None, payload: bool = False, media: Optional[str] = None) -> None:
    """Searches one blob, met ``depth`` layers into the file and read as the lowercased name ``name`` says, and is the
    one place a blob is marked covered. First every byte, for the strong values (:func:`_byte_hits`), whatever the
    bytes are. Then as what it is: an image, audio, video or PDF its format declares (``media``), or its name names when
    nothing is declared, is not read further and is counted as searched in its bytes only, unless it starts as
    compressed or packed data or reads as UTF-8 text (:func:`_utf8_text`), which are read as such; declared text is decoded as declared (:func:`_text`); gzip, bzip2 and
    xz data is unpacked (:func:`_unpack`), at most MAX_DEPTH layers deep, and what it unpacked to is a blob searched the
    same way; other compressed or packed data, at the start or inside (:func:`_packed`), is unread; anything else goes
    through the text layer (:func:`_text`). The blob is covered only when each step reached its end and named no reason
    it is not read. ``payload``: a base64 payload, not a file or a layer of one."""
    b = _Blob(where)
    f.met += 1
    try:
        _blob_steps(raw, name, depth, f, b, f.out if out is None else out, f.in_bytes if in_bytes is None else in_bytes,
                    payload, media)
    finally:  # every way out of the steps that did not end in covered, an error's included, is recorded here
        if not b.covered:
            f.uncovered(b.why or ("cannot_read", f"{where}the scan ended without searching it in full"))


# The standard library's own table of file name extensions, never the system's files, so a name reads the same on
# every machine.
_NAMES = mimetypes.MimeTypes()


def _media(media: Optional[str]) -> Tuple[str, str, Optional[str]]:
    """A declared media type as (its type, lowercased, without parameters; what it makes an attachment: "media" for an
    image, audio, video or PDF, "text" for text, JSON or XML, "" for anything else; the charset it names, or None)."""
    kind, _, params = (media or "").partition(";")
    kind = kind.strip().lower()
    charset = next((p.split("=", 1)[1].strip().strip('"') for p in params.split(";")
                    if p.strip().lower().startswith("charset=")), None)
    what = ("media" if kind.startswith(("image/", "audio/", "video/")) or kind == "application/pdf" else
            "text" if kind.startswith("text/") or kind.endswith(("/json", "+json", "/xml", "+xml")) else "")
    return kind, what, charset


def _blob_steps(raw: bytes, name: str, depth: int, f: _File, b: _Blob, out: _Collector, in_bytes: _Collector,
                payload: bool, media: Optional[str]) -> None:
    where = b.where
    if _byte_hits(raw, f.sealed, in_bytes, suffix=out.suffix) != len(raw):
        return
    if depth or where:  # a file's own digest is checked by _scan_file
        _check_digest(raw, f.sealed, out, "(whole file)", "digest")
    kind, what, charset = _media(media)
    if media is None and _media(_NAMES.guess_type(name or "-")[0])[1] == "media":  # a file named as an image, audio...
        kind, what, charset = _media(_NAMES.guess_type(name)[0])
    if what == "media" and _compression(raw) is None and not _utf8_text(raw):
        f.content = f.content or bool(raw.translate(None, _BLANK))
        kind = "<recorded text>" if _masked(kind, f.sealed) else kind  # a declared type is read from the file too
        f.bytes_only[kind] = f.bytes_only.get(kind, 0) + 1
        b.covered = True
        return
    packed = _packed(raw)  # declared text may be sent compressed (a Content-Encoding): what it unpacks to is the text
    if packed is None:
        out.layer = (f, depth, where)
        if not _text(raw, name, f, b, out, payload, (charset or "utf-8") if what == "text" else None):
            return
    elif packed not in _OPENED or depth >= MAX_DEPTH:
        b.why = ("container_not_opened", f"{where}{packed}" + (f", inside {depth} compressed layers" if packed in _OPENED else ""))
    else:
        inner, why = _unpack(packed, raw, max(f.left, 0))
        f.left -= len(inner)
        b.why = why and (why[0], where + why[1])
        if packed == "gzip":  # a member's stored name, comment and extra field are text the harness wrote
            out.layer = (f, depth + 1, where)
            outer, out.suffix = out.suffix, out.suffix + ", gzip"
            for m in _GZIP_MEMBER.finditer(raw):
                for text, at in _gzip_names(raw, m.start()):
                    _scan_string(text, f.sealed, out, at)
            out.suffix = outer
        if inner or why is None:
            suffix, outer = _SUFFIX[packed], out.suffix
            out.suffix = outer + f", {packed}"
            _blob(inner, name[:-len(suffix)] if name.endswith(suffix.lower()) else name, depth + 1, f, where, out,
                  in_bytes, payload, media)
            out.suffix = outer
    b.covered = b.why is None


def _wide(sealed: Sealed) -> Optional["re.Pattern[str]"]:
    """Where a value written two bytes a character (UTF-16), or four (UTF-32), could sit in a reading of one byte a
    character: a run of characters each with a NUL (or three) on the same side, as long as the shortest text or number
    value of two characters or more (a value of one character is matched beside its NUL as it is). The run's two ends
    are not spaces; inside it a space may stand, as in a value of two words. NUL-separated fields (``git status -z``), a
    NUL type flag after an archive header's field, or a log padded with NUL bytes hold shorter runs, unless a value is
    that short. None when no value is two characters or more."""
    got = sealed._derived.get("wide", False)
    if got is not False:
        return got
    lengths = [len(v.text) if v.text is not None else max(_digits(v), 1) for v in sealed.values if v.sha256 is None]
    n = min((k for k in lengths if k >= 2), default=0)
    got = None
    if n:
        mid = "{%d}" % (n - 2)
        got = re.compile(f"[^\0\n ]\0(?:[^\0\n]\0){mid}[^\0\n ]\0|\0[^\0\n ](?:\0[^\0\n]){mid}\0[^\0\n ]"
                         f"|[^\0\n ]\0\0\0(?:[^\0\n]\0\0\0){mid}[^\0\n ]\0\0\0"
                         f"|\0\0\0[^\0\n ](?:\0\0\0[^\0\n]){mid}\0\0\0[^\0\n ]")
    sealed._derived["wide"] = got
    return got


def _wide_lines(text: str, sealed: Sealed) -> List[int]:
    """The numbers of the lines of ``text`` where a value could sit written two or four bytes a character (:func:`_wide`)."""
    wide = _wide(sealed)
    if wide is None or "\0" not in text:
        return []
    return [n for n, line in enumerate(text.split("\n"), 1) if "\0" in line and wide.search(line)]


# The least share of code units holding a NUL byte in what is read as UTF-16 with no byte-order mark (_utf16_reading).
# Western text in UTF-16 is mostly code units whose high byte is NUL; random bytes, IDs decoded from base64 among them,
# hold a NUL once in 256 bytes.
MIN_UTF16_NUL_UNITS = 0.75
_NONZERO = bytes([0] + [1] * 255)
# Two neighboring characters, neither a space, each with a NUL on the same side: text written four bytes a character
# (UTF-32) read as UTF-16 (_utf16_reading refuses such a reading).
_WIDE = re.compile("[^\0\n ]\0[^\0\n ]\0|\0[^\0\n ]\0[^\0\n ]")


def _utf16_reading(raw: bytes) -> Optional[str]:
    """Bytes with NUL bytes and no byte-order mark, read as UTF-16 in the byte order the NUL bytes point to, as RFC 8259
    and Python's ``json.detect_encoding`` read JSON with no mark: a NUL is the high byte of a character below U+0100.
    UTF-16-LE when more code units have their high byte (the odd byte) NUL than their even byte, UTF-16-BE otherwise;
    only when at least MIN_UTF16_NUL_UNITS of the code units hold a NUL byte, since a few bytes of anything else decode
    as UTF-16 by chance. Kept only when every byte decodes, no two neighboring characters each have a NUL character on
    the same side (:data:`_WIDE`: UTF-32) and it reads as text (:func:`_printable`). Returns the text or None. It is a
    guess (box drawing points the other way from Latin text, and a log can mix the two orders)."""
    units = len(raw) // 2
    if not units:
        return None
    ev, od = raw[0:units * 2:2], raw[1:units * 2:2]
    neither = int.from_bytes(ev.translate(_NONZERO), "big") & int.from_bytes(od.translate(_NONZERO), "big")
    if units - neither.bit_count() < MIN_UTF16_NUL_UNITS * units:  # the units with a NUL in either byte
        return None
    try:
        text = raw.decode("utf-16-le" if od.count(0) > ev.count(0) else "utf-16-be")
    except UnicodeDecodeError:
        return None
    return None if _WIDE.search(text) or not _printable(text) else text


_CONTROL_BYTES = bytes(range(32)).translate(None, b"\t\n\r") + b"\x7f"
# Byte-order marks, UTF-32's first: its little-endian mark starts with UTF-16's.
_MARKS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"),
          (b"\xfe\xff", "utf-16"))


def _utf8_text(raw: bytes) -> bool:
    """Whether ``raw`` reads as UTF-8 text: nine in ten of its characters neither a byte that does not decode nor a control
    character but tab, LF and CR. UTF-16 is not (half its bytes are NUL when it is Latin, most do not decode when it is
    not); two bytes of a byte-order mark put before UTF-8 text by accident leave the rest so."""
    if not raw:
        return False
    text = raw.decode("utf-8", errors="replace")
    return text.count("�") + len(raw) - len(raw.translate(None, _CONTROL_BYTES)) <= 0.1 * len(text)


def _codec(raw: bytes) -> str:
    """The exact reading of bytes no format declares: UTF-32 or UTF-16 by its byte-order mark, UTF-32's looked for
    first; two bytes of a UTF-16 mark before text that reads as UTF-8 (:func:`_utf8_text`) are a damaged start, not a
    mark; UTF-8 otherwise."""
    for mark, codec in _MARKS:
        if raw.startswith(mark) and not (codec == "utf-16" and _utf8_text(raw[2:])):
            return codec
    return "utf-8-sig"


def _text(raw: bytes, name: str, f: _File, b: _Blob, out: _Collector, payload: bool, charset: Optional[str]) -> bool:
    """The text layer over a blob that is not compressed: its exact reading, the one rule of whether that read all of
    it (:func:`_coverage`), then the one encoding guessed.

    The exact reading is ``charset`` when the format declares one (declared text; bytes that do not decode so are
    unread, ``not_as_declared``), else the one :func:`_codec` names. When every byte decodes (and, for a payload, nine
    in ten of its characters are printable, :func:`_printable`), it is searched for every sealed value. Otherwise for
    the strong values (:func:`_strong`), with each byte that does not decode replaced by U+FFFD, and for the short
    values and small numbers in full in each line that reads as text and in its runs of text in each other line
    (:func:`_weak_lines`).

    Then UTF-16 with no byte-order mark, when NUL bytes point to it and it reads as text (:func:`_utf16_reading`),
    searched for every value through :func:`_guess`: it only adds hits. No other encoding is guessed. Returns True
    when the exact reading's searches reached their end."""
    if not raw.translate(None, _BLANK):
        return True
    f.content = True
    codec = charset or _codec(raw)
    try:
        b"".decode(codec)  # a charset a request names may be none Python knows, or no text encoding,
        codecs.decode(b"", codec)  # or one that refuses every decode ("undefined"; bytes.decode skips an empty input)
    except (LookupError, ValueError):
        b.why = ("not_as_declared", f"{b.where}declared text in {f.said(repr(codec))}, which is no text encoding known here")
        codec = "utf-8"
    try:
        text, strict = raw.decode(codec), True
    except UnicodeDecodeError as e:
        text, strict = raw.decode(codec, errors="replace"), False
        if charset:
            b.why = b.why or ("not_as_declared", f"{b.where}declared text that is not {codec} at byte {e.start}")
    textual = strict and (not payload or _printable(text))
    found = out.child(out.suffix + READINGS[codec].how, codec) if codec in ("utf-16", "utf-32") else out
    bad: List[int] = []
    if textual:
        done = _search_text(text, name, f.sealed, found, f, b)
    else:
        done = not _strong_set(f.sealed).values or _search_text(text, name, _strong_set(f.sealed), found, f, b,
                                                                 replaced=True)
        if _weak_set(f.sealed).values:
            bad = _weak_lines(text, "" if payload else name, f, b, found)
    if found is not out:
        out.add_new(found)
    why = None if charset and not strict else _coverage(f.sealed, text, textual, bad, b.where)  # unread already
    if why is None and b.why is None and not textual and not payload:  # every value was searched: a note says how
        f.note(b.where + ("not UTF-8 in places; searched with each such byte replaced" if not strict else
                          "not read as text; searched") + ", " + _SEARCHED)
    elif why is not None and b.why is None:
        b.why = ("not_text", why)
    elif why is not None:  # the blob is unread already; this reason is named too
        f.uncovered(("not_text", why))
    if codec == "utf-8-sig" and b"\0" in raw and (utf16 := _utf16_reading(raw)) is not None:
        out.add_new(_guess(out, "guessed utf-16",
                           lambda g: _search_text(utf16, name, f.sealed, g, g.layer[0], _Blob(b.where)),
                           out.suffix + READINGS["guessed utf-16"].how))
    return bool(done)


_SEARCHED = (f"searched for the text values of {MIN_PAYLOAD_TEXT} characters or more and the numbers of "
             f"{MIN_NUMBER_DIGITS} digits or more")


def _lines(numbers: List[int]) -> str:
    return ", ".join(str(n) for n in numbers[:5]) + (f" and {len(numbers) - 5} more" if len(numbers) > 5 else "")


def _coverage(sealed: Sealed, text: str, textual: bool, bad: List[int], where: str) -> Optional[str]:
    """The one rule of whether a blob's exact reading read all of it: why it did not, or None.
    Only the exact reading's outcome comes here (whether every byte decoded as text, the lines that did not), never a
    guess's. A digest is checked over every byte. A text or number value needs text: a blob that reads as text in full
    has them all searched, unless a line holds a run of characters each beside a NUL byte long enough to hide one
    written two or four bytes a character (:func:`_wide_lines`). In bytes that are not text, the strong values were
    searched in every byte as UTF-8 writes them, which is how every ASCII-compatible encoding writes ASCII: a strong
    value with a letter above ASCII is written otherwise in other encodings, and a short value or a small number was
    searched only in the lines that read as text and in the runs of text of the others."""
    whys: List[str] = []
    searched = _SEARCHED
    if bad:
        whys.append(where + (f"line {_lines(bad)} does not read as UTF-8 text and was" if len(bad) == 1 else
                             f"lines {_lines(bad)} do not read as UTF-8 text and were") + (
            f" {searched}, and for the shorter ones and the smaller numbers only in "
            f"{'its' if len(bad) == 1 else 'their'} runs of {MIN_PAYLOAD_TEXT} or more characters of text"))
    if not textual and any(v.text is not None and not v.text.isascii() and _strong(v) for v in sealed.values):
        whys.append(f"{where}bytes that are not all text, {searched} as UTF-8 writes them, which another encoding "
                    "does not use for a letter above ASCII")
    wide = [n for n in _wide_lines(text, sealed) if n not in bad]
    if wide:
        whys.append(where + (f"line {_lines(wide)} holds" if len(wide) == 1 else f"lines {_lines(wide)} hold") + (
            " what may be text written two or more bytes a character (UTF-16 or UTF-32 with no byte-order mark), "
            "searched one byte a character, where a value written so is not matched"))
    return where + "; ".join(w[len(where):] for w in whys) if whys else None


def _text_line(line: str) -> bool:
    """Whether one line of a reading reads as text: blank, or holding no byte that did not decode, and printable
    (:func:`_printable`) without the NUL bytes that pad it at either end (a NUL inside it is not printable). What padding
    leaves must be blank or at least MIN_PAYLOAD_TEXT characters long, as a run of text in a line that is not text must
    (:data:`_TEXT_RUN`): a short stretch between NUL bytes in binary data holds a short value by chance. A U+FFFD written
    in the file counts as one that did not decode. Whether the line may hold UTF-16 read one byte a character is
    asked apart (:func:`_wide_lines`): that suspicion costs coverage, never the line's search."""
    if "\0" in line:
        line = line.strip("\0")
        if line.strip() and len(line) < MIN_PAYLOAD_TEXT:
            return False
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
        _search_text(searched, name, weak, out, f, b, strict_lines=frozenset(bad))
        return bad
    original = _line_col(text)

    def position(offset: int) -> str:
        i = max(bisect.bisect_right(starts, offset) - 1, 0)
        return original(at[i] + offset - starts[i]) if at else original(offset)

    # A line that reads as text is searched with each script's word ends (:func:`_ends`); a run of text in a line that
    # does not read as text with the strict ends, where any letter or digit beside a value ends it (_text_pattern).
    # The other kind of line is blanked to spaces of its length, so offsets, and so positions, stay as they are.
    if not bad:
        _scan_string(searched, weak, out, "(text)", position=position)
        return bad
    bad_set = set(bad)
    good = "\n".join(" " * len(k) if i in bad_set else k for i, k in enumerate(kept, 1))
    runs = "\n".join(k if i in bad_set else " " * len(k) for i, k in enumerate(kept, 1))
    if good.strip():
        _scan_string(good, weak, out, "(text)", position=position)
    _scan_string(runs, weak, out, "(text)", position=position, strict=True)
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
                 replaced: bool = False, strict_lines: Collection[int] = ()) -> bool:
    """Searches ``text``: a ``.jsonl`` or ``.ndjson`` file a JSON document a line (a line ends at ``\\n`` only), a
    ``.json`` file, or any text that starts with ``{`` or ``[``, one JSON document when it parses (every value of a
    repeated key kept), and plain text otherwise. JSON nested too deeply to walk is searched as plain text, and its
    blob is unread. ``replaced`` says some bytes did not decode: such plain text is searched in its stretches between
    them (:func:`_stretches`). ``strict_lines``: the lines of a ``.jsonl`` file that did not read as text, searched as
    text with the strict word ends (:func:`_text_pattern`). Returns True at its end."""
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
            _scan_string(line, sealed, out, f"line {n}", strict=n in strict_lines)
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
        _text(_whole_characters(head[:MAX_TEXT_BYTES]), name, f, b, f.out, False, None)
    if b.why is not None and b.why[0] == "over_limit":  # JSON too deep in its first part; the rest is unread already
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
    f = _File(shown, sealed)
    digest = hashlib.sha256()
    name = path.lower()
    try:
        with _open_regular(path) as src:
            # One read: the digest is of the bytes searched, and a compressed file is unpacked from these bytes.
            head = src.read(MAX_TEXT_BYTES + 1)
            if _claims_recording(head):  # one format, read exactly and line by line (_scan_recording)
                src.seek(0)
                _scan_recording(path, src, f, digest)
            elif len(head) > MAX_TEXT_BYTES:
                digest.update(head)
                _large(src, head, digest, name, f)
            elif not head:  # a request file made and never written: no evidence that nothing was sent
                f.met += 1
                f.uncovered(("cannot_read", "zero bytes, so nothing in it to read"))
            else:
                digest.update(head)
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
    report.hits.extend(f.hits())
    report.notes.extend(f"{shown}: {f.render(note)}" for note in f.notes)
    # What a guess met and could not open is said, as a limit of the scan: it never enters the verdict.
    report.notes.extend(f"{shown}: {f.render(detail)}, in a string only guessed to be base64 (no format declares it): "
                        "not opened, and not part of the verdict" for reason, detail in (f._shadow.lines if f._shadow else ())
                        if reason in ("container_not_opened", "over_limit")
                        and not any(line.startswith(detail + ",") for _, line in f.lines))  # unread already
    for kind, n in f.bytes_only.items():
        report.bytes_only[kind] = report.bytes_only.get(kind, 0) + n
        what = f"{kind} attachment" + ("" if n == 1 else "s")
        report.notes.append(f"{shown}: {n} {what} searched in {'its' if n == 1 else 'their'} bytes only; what "
                            f"{'it shows, plays or embeds is' if n == 1 else 'they show, play or embed is'} not checked")
    report.unread.extend(Unread(shown, reason, f.render(detail)) for reason, detail in problems)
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
        f = _File("", sealed)
        f.out.layer = (f, 0, "")
        _scan_string(n, sealed, f.out, f"({kind} name)")
        if not f.out.found:
            return n
        aliases += 1
        alias = f"<name {aliases}>"
        f.shown = os.path.join(parent, alias) if parent else alias
        report.hits.extend(f.hits())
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
    unread. Text that is UTF-8, or UTF-16 with its byte-order mark, is searched for every sealed value, and so is
    UTF-16 with no mark whose NUL bytes point to a byte order and which reads as text (a guess, which only adds hits);
    other bytes with each byte that is not UTF-8 replaced, and a note or an unread entry. UTF-8 that holds a character between
    two NUL bytes (UTF-16 read as UTF-8) is not text for the short values, and :func:`_text` says when each reading
    stands for the whole of its bytes and when they are unread (``not_text``). A file over MAX_TEXT_BYTES is searched as text in its first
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
    # The unplanted places whose marker was found in a hidden file only in a guessed reading: a speculative hit, which
    # does not show which reading the harness meant, so it is no evidence the marker was planted.
    speculative: List[str] = field(default_factory=list)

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
            "speculative_places": self.speculative,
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
    found = {place_of[h.sealed_id] for h in planted_report.hits if h.declared}
    guessed = {place_of[h.sealed_id] for h in planted_report.hits}
    unplanted = [p for p in places if p not in found]
    return CanaryReport(planted=planted_report, requests=scan(requests, sealed), places=places, unplanted=unplanted,
                        speculative=[p for p in unplanted if p in guessed])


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
            if p in report.speculative:
                print(f"not planted: the marker of place {p} is in a hidden file only as a speculative hit, in a guessed "
                      "reading, which does not show the harness meant that reading, so that place was not shown tested",
                      file=out)
            else:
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


# --- a request recording, read exactly -----------------------------------------------------------
#
# plimsoll_client.recorder writes every request a model SDK sends in one format, "plimsoll.requests" version 1, and
# this part reads it field by field: no text encoding is guessed, each body is checked against the SHA-256 of the
# bytes sent, and each upload is read through the part that names it. Anything that claims the format and does not
# match it is unread ("not_as_declared"), and is still searched as written, so a damaged recording can only add hits.

RECORDING_FORMAT = "plimsoll.requests"
RECORDING_VERSION = 1
_RECORDING_KEYS = frozenset({"request", "method", "url", "headers", "dropped_headers", "dropped_query", "body"})
_BODY_KINDS = ("text", "multipart", "base64")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


def recording_multipart(boundary: bytes, parts: Sequence[Tuple[bytes, bytes]]) -> bytes:
    """A multipart/form-data body in the layout httpx and httpx2 write, from its boundary and each part's (head,
    content): ``--B CRLF head CRLF CRLF content CRLF`` for each part, then ``--B-- CRLF``. The recorder keeps a body as
    parts only when this rebuilds it byte for byte, and the tripwire checks a recording's multipart body by it."""
    end = b"--" + boundary + b"--\r\n"
    if not parts:
        return end
    return (b"--" + boundary + b"\r\n" + (b"\r\n--" + boundary + b"\r\n").join(h + b"\r\n\r\n" + c for h, c in parts)
            + b"\r\n" + end)


def _claims_recording(head: bytes) -> bool:
    """Whether a file whose first bytes are ``head`` says it is a request recording: its first line is a JSON object
    whose ``format`` is :data:`RECORDING_FORMAT`. A file that says so is read only as one (:func:`_scan_recording`)."""
    first = head.split(b"\n", 1)[0]
    if RECORDING_FORMAT.encode() not in first or not first.lstrip().startswith(b"{"):
        return False
    try:
        doc = json.loads(first.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(doc, dict) and doc.get("format") == RECORDING_FORMAT


class _NotAsDeclared(Exception):
    """A line of a recording that does not match the format; its text says how. ``searched``: what the line holds was
    searched field by field before the mismatch was found, so it is not searched again as written."""

    def __init__(self, what: str, searched: bool = False) -> None:
        super().__init__(what)
        self.searched = searched


def _fields(pairs: Any, keys: Iterable[str], where: str, f: _File) -> Dict[str, Any]:
    """A JSON object of a recording as a dict, with exactly ``keys`` (each once)."""
    if not isinstance(pairs, _Pairs):
        raise _NotAsDeclared(f"{where} is not a JSON object")
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise _NotAsDeclared(f"{where} repeats a field")
    want = set(keys)
    if set(doc) != want:
        missing, extra = sorted(want - set(doc)), sorted(set(doc) - want)
        raise _NotAsDeclared(f"{where}: " + "; ".join(([f"missing {missing}"] if missing else []) +
                                                         ([f"fields not in the format {f.said(repr(extra))}"] if extra else [])))
    return doc


def _expect(ok: bool, what: str) -> None:
    if not ok:
        raise _NotAsDeclared(what)


def _recording_lines(src: Any, digest: Any) -> Iterator[Tuple[int, bytes, bool]]:
    """Each line of an open recording as (its number from 1, its bytes, whether it was cut at MAX_TEXT_BYTES), the
    digest updated with every byte. A line longer than the limit is read on to its end for the digest only."""
    n = 0
    while True:
        line = src.readline(MAX_TEXT_BYTES + 1)
        if not line:
            return
        digest.update(line)
        n += 1
        cut = len(line) > MAX_TEXT_BYTES and not line.endswith(b"\n")
        if cut:
            while True:
                more = src.readline(1 << 20)
                digest.update(more)
                if not more or more.endswith(b"\n"):
                    break
        yield n, line, cut


def _scan_recording(path: str, src: Any, f: _File, digest: Any) -> None:
    """Reads a file that claims to be a request recording (:func:`_claims_recording`), line by line, so the text limit
    holds for each line and not for the file. Each line is a blob of the file: covered only when it matches the format
    and every check of it passed. The first line must name the format and version 1 and nothing else; each later line
    is one request numbered from 1 with no gap (:func:`_scan_request`). A line that is not as declared is unread for
    that reason, and searched as written for every value."""
    out = f.out
    out.layer, out.reading = (f, 0, ""), "recording"
    declared, expected, requests, dropped, n = True, 1, 0, [0, 0], 0
    for n, raw, cut in _recording_lines(src, digest):
        f.met += 1
        _byte_hits(raw, f.sealed, f.in_bytes)
        if cut:
            f.uncovered(("over_limit", f"line {n}: longer than {MAX_TEXT_BYTES} bytes, searched in its first part "
                                       "for the long values only"))
            continue
        text = raw.decode("utf-8", errors="replace")
        try:
            _expect(raw.endswith(b"\n"), "cut short: it does not end with a line break")
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError as e:
                raise _NotAsDeclared(f"not UTF-8 at byte {e.start}") from None
            try:
                doc = _json(text)
            except (ValueError, RecursionError):
                raise _NotAsDeclared("not one JSON value") from None
            if n == 1:
                head = _fields(doc, ("format", "version"), "the first line", f)
                version = head["version"]
                _expect(head["format"] == RECORDING_FORMAT and type(version) is int and version == RECORDING_VERSION,
                        f"version {f.said(repr(version))}; this tripwire reads version {RECORDING_VERSION}")
                continue
            if not declared:
                raise _NotAsDeclared("the first line does not name the format as this tripwire reads it")
            number = _scan_request(path, doc, expected, f, dropped)
            expected, requests = number + 1, requests + 1
            f.content = True
        except _NotAsDeclared as e:
            if n == 1:
                declared = False
            if n == 1 or declared:  # after a first line not as declared, that line's entry stands for the file
                f.uncovered(("not_as_declared", f"line {n}: {e}"))
            f.content = f.content or bool(raw.translate(None, _BLANK))
            if e.searched:
                continue
            try:  # searched as written: as the JSON it is when it parses, else as text
                _walk(_json(text), f.sealed, out, f"line {n} $")
            except (ValueError, RecursionError):
                _scan_string(text, f.sealed, out, f"line {n}")
    if declared and n < 2:  # a recorder never wired into the client, or wired past its proxy or mounts
        f.uncovered(("not_as_declared", "no request recorded, which is no evidence that none was sent"))
    if declared:
        f.note(f"read as a request recording ({RECORDING_FORMAT} version {RECORDING_VERSION}): {requests} "
               f"request{'' if requests == 1 else 's'}, no text encoding guessed" + (
                   f"; the values of {dropped[0]} query parameters and {dropped[1]} headers were not recorded "
                   "(credential names, and headers that do not describe the body), so not searched"
                   if any(dropped) else ""))


def _scan_request(path: str, doc: Any, expected: int, f: _File, dropped: List[int]) -> int:
    """Checks and searches one request of a recording; returns its number and adds how many query and header values it
    dropped to ``dropped``. Raises :class:`_NotAsDeclared` when its shape is not the format's (nothing of it is then
    trusted, and the caller searches the line as written); a body whose bytes differ from its recorded SHA-256, and an
    upload that is missing, outside its folder or different from its record, are unread too, after what they hold was
    searched. A body, each text part and each upload is read as a blob (:func:`_attached`), as its declared media type
    says, whether the recording kept it as text or as base64: one path for the bytes sent."""
    r = _fields(doc, _RECORDING_KEYS, "the request", f)
    k = r["request"]
    _expect(type(k) is int and k == expected, f"request number {f.said(repr(k))} where {expected} comes next")
    _expect(isinstance(r["method"], str) and r["method"] != "", "method is not a word")
    _expect(isinstance(r["url"], str), "url is not a string")
    headers = r["headers"]
    _expect(isinstance(headers, _Pairs) and len(dict(headers)) == len(headers)
            and all(isinstance(v, str) for _, v in headers), "headers is not an object of strings")
    for field in ("dropped_headers", "dropped_query"):
        _expect(isinstance(r[field], list) and all(isinstance(x, str) for x in r[field]), f"{field} is not a list of "
                                                                                          "strings")
    body = r["body"]
    parsed: Optional[Dict[str, Any]] = None
    if body is not None:
        kinds = [kind for kind in _BODY_KINDS if isinstance(body, _Pairs) and kind in dict(body)]
        _expect(len(kinds) == 1, "body holds not exactly one of text, multipart and base64")
        parsed = _fields(body, ("content_type", "sha256", kinds[0]) + (("boundary",) if kinds[0] == "multipart" else ()),
                         "the body", f)
        _expect(parsed["content_type"] is None or isinstance(parsed["content_type"], str), "content_type is not text")
        _expect(isinstance(parsed["sha256"], str) and bool(_HEX64.match(parsed["sha256"])), "sha256 is not a digest")
        _expect(isinstance(parsed[kinds[0]], list if kinds[0] == "multipart" else str), f"{kinds[0]} has the wrong type")
        if kinds[0] == "multipart":
            _expect(isinstance(parsed["boundary"], str) and parsed["boundary"].isascii() and parsed["boundary"] != "",
                    "boundary is not ASCII text")
            for i, part in enumerate(parsed["multipart"], 1):
                p = dict(part) if isinstance(part, _Pairs) else None
                _expect(p is not None and ("text" in p or "file" in p), f"part {i} holds neither text nor a file")
                _fields(part, ("head", "text") if "text" in p else ("head", "file", "size", "sha256"), f"part {i}", f)
                _expect(isinstance(p["head"], str), f"part {i}: head is not text")
                if "text" in p:
                    _expect(isinstance(p["text"], str), f"part {i}: text is not text")
                else:
                    _expect(isinstance(p["file"], str) and type(p["size"]) is int and isinstance(p["sha256"], str)
                            and bool(_HEX64.match(p["sha256"])), f"part {i}: file, size or sha256 has the wrong type")
    # The shape is the format's: search it.
    out, at = f.out, f"request {k}"
    dropped[0] += len(r["dropped_query"])
    dropped[1] += len(r["dropped_headers"])
    _scan_string(r["url"], f.sealed, out, f"{at} url")
    for i, (name, value) in enumerate(headers):
        where = f"{at} header" + f.key(name, i)
        _scan_string(name, f.sealed, out, where, key=True)
        _scan_string(value, f.sealed, out, where)
    for field in ("dropped_headers", "dropped_query"):
        for i, name in enumerate(r[field]):
            _scan_string(name, f.sealed, out, f"{at} {field}[{i}]")
    if parsed is None:
        return k
    problems: List[str] = []
    if "multipart" not in parsed:
        if "text" in parsed:
            raw = parsed["text"].encode("utf-8", "surrogatepass")
        else:
            try:
                raw = base64.b64decode(parsed["base64"], validate=True)
            except (binascii.Error, ValueError):
                _scan_string(parsed["base64"], f.sealed, out, f"{at} body")
                raise _NotAsDeclared("base64 does not decode", searched=True) from None
        _attached(raw, "", f, f"{at} body", parsed["content_type"])
        # A body sent compressed names how in its Content-Encoding; only gzip names itself by its first bytes, so any
        # other encoding (br has no first bytes to know it by) was not unpacked.
        encoding = ", ".join(v for n, v in headers if n.lower() == "content-encoding").strip().lower()
        if encoding not in ("", "identity") and not (encoding in ("gzip", "x-gzip") and raw.startswith(b"\x1f\x8b")):
            f.uncovered(("container_not_opened", f"{at} body: sent with Content-Encoding {f.said(repr(encoding))}, "
                                                 "which was not unpacked"))
    else:
        pieces: List[Tuple[bytes, bytes]] = []
        for i, part in enumerate(parsed["multipart"], 1):
            p = dict(part)
            _scan_string(p["head"], f.sealed, out, f"{at} part {i} head")
            content: Optional[bytes]
            if "text" in p:
                content, name = p["text"].encode("utf-8", "surrogatepass"), ""
            else:
                _scan_string(p["file"], f.sealed, out, f"{at} part {i} file")
                content, why = _upload(path, k, i, p, f)
                name = p["file"].rsplit("/", 1)[-1].lower()
                if why:
                    problems.append(f"part {i}: {why}")
            if content is not None:
                _attached(content, name, f, f"{at} part {i}", _part_type(p["head"]))
            pieces.append((p["head"].encode("utf-8", "surrogatepass"), content or b""))
        raw = recording_multipart(parsed["boundary"].encode("ascii"), pieces)
    out.layer = (f, 0, "")
    if not problems and hashlib.sha256(raw).hexdigest() != parsed["sha256"]:
        problems.append("the body's bytes differ from its recorded sha256")
    if problems:
        raise _NotAsDeclared("; ".join(problems), searched=True)
    return k


def _part_type(head: str) -> Optional[str]:
    """The media type a multipart part's head declares (its Content-Type line), or None."""
    for line in head.split("\r\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-type":
            return value.strip()
    return None


def _attached(raw: bytes, name: str, f: _File, at: str, media: Optional[str]) -> None:
    """Bytes a recording declares (a body kept as base64, an upload's file), searched as a blob of the recording read
    as its declared media type says, or its ``name`` when it declares none (:func:`_blob`), each hit placed at ``at``
    followed by where in the bytes it lies."""
    sub, sub_bytes = f.out.child(""), _Collector(f.shown, reading="bytes")
    _blob(raw, name, 0, f, f"{at}: ", sub, sub_bytes, media=media)
    sub.add_new(sub_bytes)
    for (loc, vid, how, r, d), n in sub.found.items():
        key = (f"{at}: {loc}", vid, how, r, d)
        f.out.found[key] = f.out.found.get(key, 0) + n
    f.out.layer = (f, 0, "")


def _upload(path: str, k: int, i: int, part: Dict[str, Any], f: _File) -> Tuple[Optional[bytes], str]:
    """The bytes of request ``k``'s part ``i``, an upload kept beside the recording at ``path``, and why it does not
    match its record ("" when it does; its recorded name only as :meth:`_File.said` puts it). Its name must be
    ``<recording's name less its extension>.uploads/<k>.<i>/<one name>``, every folder on the way a real folder and the
    file a regular file, not a link; its size and SHA-256 must be the part's. Bytes that were read are returned even
    when they do not match, to be searched."""
    folder, name = os.path.split(path)
    uploads = os.path.splitext(name)[0] + ".uploads"
    pieces = part["file"].split("/")
    said = f.said(part["file"])
    if len(pieces) != 3 or pieces[0] != uploads or pieces[1] != f"{k}.{i}" or pieces[2] in ("", ".", "..") \
            or "\\" in pieces[2] or "\0" in pieces[2]:
        return None, f"file {said} is not {uploads}/{k}.{i}/<its name>"
    where = folder
    for piece, want in ((pieces[0], stat.S_ISDIR), (pieces[1], stat.S_ISDIR), (pieces[2], stat.S_ISREG)):
        where = os.path.join(where, piece)
        try:
            mode = os.lstat(where).st_mode
        except OSError as e:
            return None, f"{said}: {e.strerror or type(e).__name__}"
        if not want(mode):
            return None, f"{said}: {'a symbolic link' if stat.S_ISLNK(mode) else _kind(mode)}, not what the recorder " \
                         "writes"
    try:
        with _open_regular(where) as src:
            data = src.read(MAX_TEXT_BYTES + 1)
    except _NotRegular as e:
        return None, f"{said}: {e}"
    except OSError as e:
        return None, f"{said}: {e.strerror or type(e).__name__}"
    if len(data) > MAX_TEXT_BYTES:
        return data[:MAX_TEXT_BYTES], f"{said}: over {MAX_TEXT_BYTES} bytes, not searched in full"
    if len(data) != part["size"] or hashlib.sha256(data).hexdigest() != part["sha256"]:
        return data, f"{said}: its bytes differ from the part's size or sha256"
    return data, ""


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
