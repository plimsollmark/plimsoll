"""The answer-key tripwire: find sealed values in what a model under test was sent.

A harness (the program that runs an evaluation) records every request it sends to the model
under test, and lists in a *sealed-values file* what must never be in one: truth labels,
hidden fields, the reference's numbers, the names of planted test files. :func:`scan` reads
every recorded file and the name of every file and directory recorded, and reports each
sealed value it finds by file, line, column and the value's id. A report prints no text from
inside a checked file, so it can be published beside the evidence and pasted into a CI log.
:func:`find_sealed` checks one request object before it is sent.

The canary run (:func:`make_canary`, :func:`check_canary`) tests the harness instead of one
run's data: the harness plants generated marker values in every hidden place for one run,
and the check fails when a marker reaches a request, or when a place's marker is in none of
the hidden files (a canary that was never planted proves nothing).

``python -m plimsoll_client.tripwire`` runs both from the command line (:func:`main`): exit 0
when nothing is found and every entry was read (:data:`EXIT_0_MEANS`), 1 on a finding (a sealed
value in a request, an unplanted canary place), 2 on a usage error, an input that does not load,
or any other error, 3 when nothing is found but some entry was not read, or nothing at all was
(:func:`verdict`): a clean result over what was not read is not an all-clear.

How a file is read rests on one rule: **a search is never taken away, except together with an
unread mark for the same bytes**, so a mistake in any reading can cost a wrong 1 or a wrong 3,
never a wrong 0. It holds by structure: nothing is ever taken out of the search.

1. A file is read to its end, at most :data:`MAX_TEXT_BYTES`. Strict UTF-8 text with no control
   character but tab, the line ends, vertical tab, form feed and escape is searched; anything else
   (gzip and the other packed formats, a PDF, an image, UTF-16, a file past the limit) is unread,
   and nothing is unpacked.
2. The text is searched as written, and in its composed form (NFC) when that differs.
3. A file named ``.json``, ``.jsonl`` or ``.ndjson``, and each line of a request recording, is also
   read with Python's own JSON reader (:func:`_json_doc`): every string, names included, is searched
   as the reader returns it. Inside, only what those formats declare encoded is decoded: a data
   URL's body, an OTLP ``bytesValue`` or GenAI blob ``content``, a recording's base64 body; JSON
   kept as a string is read the same way, up to :data:`JSON_LEVELS` levels; a string that starts
   with the base64 of an image, a PDF or packed data is unread. A document or line of a listed
   format that does not parse is unread.
4. A request recording (``plimsoll.requests`` version 2, :mod:`plimsoll_client.recorder`) is also
   checked for completeness: every request numbered with no gap, each body's bytes against their
   recorded SHA-256, each upload beside it read and checked. A recording that fails the check is
   unread.
5. A field that hands the model content by pointer (a link to an image or a file, an uploaded
   file's id, a stored prompt, a cached or earlier conversation), under a listed name in a listed
   format, makes the file unread (:func:`_pointer`).

Nothing else is decoded: base64, percent codes, backslash codes and terminal color codes in any
other text are searched as written. Standard library only. ``docs/answer-key-tripwire.md`` in
the plimsoll repository describes the rules and lists what is not checked.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import hashlib
import json
import os
import re
import secrets
import stat
import string
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Set, TextIO, Tuple

SEALED_VERSION = 1

# The most of a file that is read; a file past it is unread (over_limit). A request recording is read line by line, each
# line within it, and its uploads come out of this amount together.
MAX_TEXT_BYTES = 64 << 20
# The most of one JSON document read with Python's reader, in characters: the reader holds up to 26 times a document's
# size on input such as [[],[],...] (1.68 GB at 64 MiB, measured 2026-12-19), and Python's docs advise limiting what it
# parses. A larger document or line of a listed format is unread.
MAX_JSON_CHARS = 16 << 20
# How many levels of JSON are read, JSON kept as a string inside JSON counting one more each (a tool call's arguments);
# a string at the last level that parses as JSON is unread.
JSON_LEVELS = 3
# One file lists at most this many unread lines, and counts the rest by reason.
MAX_UNREAD_LINES = 1000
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


def _not_after(cls: str) -> str:
    """A start no letter of ``cls`` comes right before."""
    return f"(?<!{cls})"


def _ends(c: str) -> Optional[str]:
    """The character class whose letters end a whole-word value at its edge character ``c``; None when nothing does
    (``c`` is no letter or digit, or is in a script written without spaces between words)."""
    if not _WORD_CHAR.match(c) or _UNSPACED_WORD.match(c):
        return None
    return _ENDS_LATIN if _LATIN_WORD.match(c) else _ENDS_OTHER


# A number starts after no Latin letter or digit, and after no single dot: in 0.3075 the 3075 is a fraction's digits.
# After two or more dots it does (total is...3075.38, hunt-quality-345).
_NUMBER = re.compile(_not_after(_ENDS_LATIN) + r"(?<!(?<!\.)\.)([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?(?![0-9])(?!\.[0-9])")
# Digits grouped in threes by commas or underscores (4,127.46 as Python's f"{x:,}" writes it, 4_127.46 as a Python
# literal), read once more without the separators: _NUMBER alone reads 4,127.46 as 4 and 127.46.
# A match starts only at a run's first group: no start after a comma, and none after a digit and an underscore.
# Without (?<![0-9]_), every group of "123_" * k + "1" was a start that read the rest of the run and gave it back, so
# 80,000 characters took 9 s and a megabyte of model output would take about half an hour.
_GROUPED = re.compile(_not_after(_ENDS_LATIN) + r"(?<![.,])(?<![0-9]_)[0-9]{1,3}([,_])[0-9]{3}(?:\1[0-9]{3})*(?:\.[0-9]+)?(?![0-9])(?!\.[0-9])(?![,_][0-9])")
_TIMECODE = re.compile(r"(?<![0-9:.])(?:([0-9]{1,3}):)?([0-9]{1,2}):([0-9]{2})(\.[0-9]+)?(?![0-9:])")
_PLACE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")

# The command's exit statuses, decided by verdict() alone, and what exit 0 promises.
EXIT_CLEAN, EXIT_FOUND, EXIT_USAGE, EXIT_UNREAD = 0, 1, 2, 3
EXIT_0_MEANS = ("Exit 0 means at least one nonempty input was read, every supplied entry was read in full as text, and "
                "no sealed value matched the text as written, its NFC form, or, in a listed format (.json, .jsonl, "
                ".ndjson, a request recording), a JSON string as read, a data URL's body or an OTLP blob that decodes to "
                "text. Nothing else is decoded. Content a request gives only by pointer is not in the files: a field of "
                "a listed name in a listed format makes the file unread, and a pointer elsewhere is not noticed.")

# Every reason an entry under the paths given is not read, or not read in full, and the words a report says it in; a
# report adds what exactly (where in the file, a byte's place, the system's error). An entry with one of these takes the
# all-clear away (verdict()).
UNREAD_REASONS: Dict[str, str] = {
    "not_a_file": "not a regular file, so not read",
    "link_not_followed": "a symbolic link, which is not followed",
    "cannot_read": "not readable: it could not be opened, listed or read to its end",
    "over_limit": "past a limit, so not searched in full",
    "container_not_opened": "compressed or packed data (gzip, zip and the like), which is not opened",
    "not_text": "not UTF-8 text, so not read",
    "not_as_declared": "a file of a listed format (JSON, a request recording) that does not match its format",
    "not_listed": "content the tripwire does not read (an image, a PDF, audio or packed data, sent inline)",
    "by_reference": "a request that gives the model content by pointer (a link or a file id), which is not in the files",
}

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
            p = self._patterns[v.id] = _text_pattern(v)
        return p


@dataclass(frozen=True)
class Hit:
    """One sealed value found. ``location`` says where, in fixed words and numbers only: ``line N, column C`` in the
    file, with ``(NFC)`` when it was found only in the composed form; ``line N (JSON string)`` (or ``(JSON string in a
    JSON string)``, ``(data URL)``, ``(base64 blob)``) for a string of a listed format's document starting on line N, as
    its reader returns it or as it decodes; after the request and part it is in for a recording (``request 3 body: ``,
    ``request 3 part 1 upload: ``); or ``(file name)``, ``(directory name)``, ``(whole file)`` (the file's SHA-256 is
    sealed), ``(whole content)`` (what a body or string decodes to). The column counts characters of the line. ``how``
    says what matched: ``text``, ``number``, ``timecode`` or ``digest``. ``count`` is how many times it was found
    there."""

    file: str
    location: str
    sealed_id: str
    how: str
    count: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "location": self.location, "sealed_id": self.sealed_id, "how": self.how,
                "count": self.count}


class Unread(NamedTuple):
    """An entry under the paths given that was not read, or not read in full: the name the report shows it by, why (a
    key of :data:`UNREAD_REASONS`), and what exactly (where in it, a byte's place, the system's error), in fixed words
    and numbers only."""

    file: str
    reason: str
    detail: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {"file": self.file, "reason": self.reason, "detail": self.detail}


@dataclass
class Report:
    """What :func:`scan` found. ``unread`` names each entry under the paths given that was not read, or not read in
    full (:class:`Unread`); any one of them takes the all-clear away (:func:`verdict`). ``files`` counts the files read
    in full that hold something other than white space; no file counted is no all-clear either. ``notes`` say how a
    file was read (a request recording), a file with nothing in it, a link whose target is read under its own name.
    ``digests`` is each file's SHA-256 as stored, by its shown name, for a record that must name exactly what a scan
    saw. ``to_dict`` states the verdict (``clean``, ``found``, ``unread``)."""

    sealed: Sealed
    hits: List[Hit] = field(default_factory=list)
    files: int = 0
    read_in_part: int = 0  # files searched with something of them unread; counted in the summary line only
    notes: List[str] = field(default_factory=list)
    unread: List[Unread] = field(default_factory=list)
    digests: Dict[str, str] = field(default_factory=dict)
    references: Dict[str, int] = field(default_factory=dict)  # reference fields marked, by name (:func:`_references`)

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
            "references": dict(sorted(self.references.items())),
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


# --- what a report prints ---------------------------------------------------------------------------------------------

# What a printed line must not carry raw: control characters, the line and paragraph separators, the marks that
# reverse the order text is shown in, surrogates, and the second mark of ## and ::, which CI systems read as commands
# in a log line (##vso[ and ##[ on Azure Pipelines, ::name:: on GitHub Actions).
_UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f؜‎‏  ‪-‮⁦-⁩"
                          "\ud800-\udfff]|(?<=#)#|(?<=:):")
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
    """``text`` safe to print on one line: every character :data:`_UNPRINTABLE` names escaped as Python writes it. A
    backstop for every line the command prints; the lines themselves hold no text from a checked file."""
    return _UNPRINTABLE.sub(_escape, text)


_NAME_KEPT = frozenset(string.ascii_letters + string.digits + " ._/@+=,()-")


def shown_name(name: str) -> str:
    """The one way a file or directory name (and a sealed id) reaches a report: ASCII letters, digits and
    `` ._/@+=,()-`` as they are, every other character as the ``\\xNN`` of each of its UTF-8 bytes (a name's byte that is
    not UTF-8 as that byte). So no name can hold ``##vso[``, ``##[`` or ``::``, which CI systems run as commands
    (Azure Pipelines reads the first, and GitHub Actions the second, anywhere in a log line; GitHub Actions reads ``::``
    only at a line's start), nor start or erase a line."""
    out: List[str] = []
    for c in name:
        if c in _NAME_KEPT:
            out.append(c)
            continue
        try:
            raw = c.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            raw = c.encode("utf-8", "surrogatepass")
        out.extend(f"\\x{b:02x}" for b in raw)
    return "".join(out)


def unread_lines(unread: Iterable[Unread], prefix: str = "tripwire: unread") -> List[str]:
    """One line per entry not read: a fixed word, its shown name, the reason in words and what exactly."""
    return [printable(f"{prefix}: {u.file}: {UNREAD_REASONS[u.reason]}" + (f": {u.detail}" if u.detail else ""))
            for u in unread]


def unread_clause(report: "Report") -> str:
    """What the last line of a report adds when an entry was not read, or no file was: empty when every entry under
    the paths given was read."""
    n = len(report.unread)
    if n:
        return f", but {n} {'entry was' if n == 1 else 'entries were'} not read: not an all-clear"
    if not report.files:
        return ": no file with anything in it was read, not an all-clear"
    return ""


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
            out.append(SealedValue(id=vid, place=place, text=_nfc(text),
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
    """The value's pattern: its words with any white space between them, ended as a whole word by the letters of its
    edge's script (:func:`_ends`) unless ``whole_word`` is false, in any letter case unless ``case_sensitive``."""
    assert v.text is not None
    words = v.text.split()
    body = r"\s+".join(re.escape(w) for w in words)
    if v.whole_word:
        before, after = _ends(words[0][0]), _ends(words[-1][-1])
        if before:
            body = _not_after(before) + body
        if after:
            body += f"(?!{after})"
    return re.compile(body, 0 if v.case_sensitive else re.IGNORECASE)


# --- matching ---------------------------------------------------------------------------------------------------------


def _number_matches(v: SealedValue, x: Decimal) -> bool:
    assert v.number is not None
    try:
        return abs(abs(x) - abs(v.number)) <= v.tolerance
    except ArithmeticError:
        return False


def _decimal_of(token: str) -> Optional[Decimal]:
    """A number token as a Decimal, or None past Decimal's range (``1e999999999999999999999``): one such token must not
    end the search of the rest (hunt-security-77, hunt-quality-344)."""
    try:
        return Decimal(token)
    except ArithmeticError:
        return None


def _integer_sizes(values: Sequence[SealedValue]) -> Set[int]:
    """How many digits the whole part of a number may have (leading zeros dropped, 0 for none) and still lie within a
    sealed number's tolerance: a quick test before a token is read as a Decimal."""
    out: Set[int] = set()
    for v in values:
        assert v.number is not None
        lo, hi = max(abs(v.number) - v.tolerance, Decimal(0)), abs(v.number) + v.tolerance
        small = len(str(int(lo))) if int(lo) else 0
        out.update(range(small, (len(str(int(hi))) if int(hi) else 0) + 1))
    return out


def _digests(raw: bytes) -> Iterator[str]:
    """The digests a decoded content or a file is checked by: of its bytes, and without and with one final line
    break."""
    yield hashlib.sha256(raw).hexdigest()
    stripped = raw.rstrip(b"\r\n")
    if stripped != raw:
        yield hashlib.sha256(stripped).hexdigest()
    yield hashlib.sha256(stripped + b"\n").hexdigest()


def _words_in(text: str, words: Set[str]) -> Set[str]:
    """Which of ``words`` (lowercase ASCII) are in ``text`` lowercased, with every letter that matches an ASCII letter
    under re.IGNORECASE written as that letter: U+0130 (whose lowercase is two characters) as i before ``str.lower``,
    then U+0131 and U+017F, which it leaves, as i and s; U+212A (the Kelvin sign) lowercases to k. These four are all
    the code points that are not ASCII and match an ASCII letter under re.IGNORECASE (measured over all of Unicode on
    Python 3.12), so a word is found here wherever its pattern can match, and one of them does not turn the quick test
    off (hunt-security-90). The text is lowered in pieces of 1 MiB that overlap by a word's length: ``str.lower`` sets
    aside 12 bytes a character for text outside the Basic Multilingual Plane, three times the text, and a whole lowered
    copy would be one more (hunt-security-92). Where a piece is cut changes no ASCII letter of the result: the only
    lowercase that depends on its neighbors is the Greek final sigma, which is not ASCII."""
    found: Set[str] = set()
    over = max(map(len, words), default=1) - 1
    for start in range(0, len(text), 1 << 20):
        piece = text[start:start + (1 << 20) + over]
        piece = piece.replace("\u0130", "i").lower().replace("\u0131", "i").replace("\u017f", "s")
        found.update(w for w in words - found if w in piece)
        if len(found) == len(words):
            break
    return found


def _matches(text: str, sealed: Sealed) -> Iterator[Tuple[int, str, str]]:
    """Every text and number value in ``text``, as it is: (offset, sealed id, how it matched). A value whose first word
    (lowercased unless case matters) is not in the text is not tried: the quick test."""
    texts = [v for v in sealed.values if v.text is not None]
    folded = _words_in(text, {w for w in (sealed.first_word(v) for v in texts if not v.case_sensitive) if w is not None})
    for v in texts:
        needle = sealed.first_word(v)
        if needle is not None and not (needle in text if v.case_sensitive else needle in folded):
            continue
        for m in sealed.pattern(v).finditer(text):
            yield m.start(), v.id, "text"
    numbers_sealed = [v for v in sealed.values if v.number is not None]
    if not numbers_sealed:
        return
    sizes = _integer_sizes(numbers_sealed)
    for m in _NUMBER.finditer(text):  # ASCII digits
        token = m.group(0)
        if "e" not in token and "E" not in token and len(token.split(".")[0].lstrip("0")) not in sizes:
            continue  # its whole part has a number of digits no sealed number within its tolerance has
        x = _decimal_of(token)
        if x is not None:
            yield from ((m.start(), v.id, "number") for v in numbers_sealed if _number_matches(v, x))
    for m in _GROUPED.finditer(text):
        x = _decimal_of(m.group(0).replace(m.group(1), ""))
        if x is not None:
            yield from ((m.start(), v.id, "number") for v in numbers_sealed if _number_matches(v, x))
    timed = [v for v in numbers_sealed if v.timecode]
    for m in _TIMECODE.finditer(text) if timed else ():
        h, mnt, sec, frac = m.groups()
        if not int(h or 0) and not int(mnt):
            continue  # 0:31.5 is 31.5, which the number rule has already read
        x = Decimal(int(h or 0) * 3600 + int(mnt) * 60 + int(sec)) + (Decimal(frac) if frac else 0)
        yield from ((m.start(), v.id, "timecode") for v in timed if _number_matches(v, x))


def _nfc(text: str) -> str:
    """``text`` in Unicode's composed form (NFC), as the sealed values are (hunt-quality-332). The same object when it is
    already so."""
    return text if text.isascii() or unicodedata.is_normalized("NFC", text) else unicodedata.normalize("NFC", text)


# --- one file's reading -----------------------------------------------------------------------------------------------


class _State:
    """What every reading of one file adds to: its hits by (location, sealed id, how), its unread entries (each once, at
    most MAX_UNREAD_LINES, the rest counted by reason), its notes, whether it holds anything but white space, whether
    some text of it was searched, what it may still read from beside it (a recording's uploads), and the pointer fields
    marked, by name."""

    def __init__(self, sealed: Sealed) -> None:
        self.sealed = sealed
        self.found: Dict[Tuple[str, str, str], int] = {}
        self.lines: Dict[Tuple[str, str], None] = {}
        self.more: Dict[str, int] = {}
        self.notes: List[str] = []
        self.content = False
        self.searched = False
        self.left = MAX_TEXT_BYTES
        self.references: Dict[str, int] = {}

    def unread(self, reason: str, detail: str) -> None:
        why = (reason, detail)
        if why in self.lines:
            return
        if len(self.lines) < MAX_UNREAD_LINES:
            self.lines[why] = None
        else:
            self.more[reason] = self.more.get(reason, 0) + 1

    def hit(self, location: str, vid: str, how: str) -> None:
        key = (location, vid, how)
        self.found[key] = self.found.get(key, 0) + 1

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def digest(self, raw: bytes, location: str) -> None:
        """Bytes read whole (a file, a decoded body or blob, an upload, a JSON string) against the ``sha256`` values."""
        wanted = [v for v in self.sealed.values if v.sha256 is not None]
        if wanted:
            got = set(_digests(raw))
            for v in wanted:
                if v.sha256 in got:
                    self.hit(location, v.id, "digest")

    def hits(self, shown: str) -> List[Hit]:
        return [Hit(shown, loc, vid, how, n) for (loc, vid, how), n in self.found.items()]

    def unread_entries(self) -> List[Tuple[str, str]]:
        return list(self.lines) + [(r, f"{n} more {'entry' if n == 1 else 'entries'} of this kind, not listed")
                                   for r, n in self.more.items()]


def _places(text: str, offsets: Iterable[int]) -> Dict[int, Tuple[int, int]]:
    """Each offset of ``text`` as (line from 0, column from 1), by counting line feeds up to each, in order, once: no
    list of line starts is built (hunt-security-91: one integer a line, 3 GB for a file of empty lines)."""
    out: Dict[int, Tuple[int, int]] = {}
    line, pos, start = 0, 0, 0
    for off in sorted(set(offsets)):
        nl = text.rfind("\n", pos, off)
        if nl >= 0:
            line += text.count("\n", pos, off)
            start = nl + 1
        out[off] = (line, off - start + 1)
        pos = off
    return out


def _search(text: str, st: _State, where: str, line0: int, found: Set[str]) -> None:
    """Searches ``text`` as written, then its NFC form when that differs. A value already in ``found`` (found earlier in
    the same unit) is not reported again; each new one is added. A hit is placed at ``line N, column C`` after
    ``where``, the line counted from ``line0``, with ``(NFC)`` when it was found in that form."""
    for label, view in (("", text), ("NFC", _nfc(text))):
        if label and view is text:
            break
        hits = [(off, vid, how) for off, vid, how in _matches(view, st.sealed) if vid not in found]
        places = _places(view, (off for off, _, _ in hits))
        for off, vid, how in hits:
            line, col = places[off]
            st.hit(f"{where}line {line0 + line}, column {col}" + (f" ({label})" if label else ""), vid, how)
        found.update(vid for _, vid, _ in hits)


# --- the unit function: a file or an upload ---------------------------------------------------------------------------

# A control byte that UTF-8 text does not hold: every one but tab, the line ends, vertical tab, form feed and escape
# (which colored logs use). UTF-16 and UTF-32 of ASCII text are valid UTF-8 with a NUL beside each letter, so this is
# what tells them, and most binary data, from text. No byte of a multibyte UTF-8 letter is in this range.
_CONTROL_BYTES = re.compile(b"[\x00-\x08\x0e-\x1a\x1c-\x1f]")
_CONTROL = re.compile("[\x00-\x08\x0e-\x1a\x1c-\x1f]")  # the same, in a string
_CONTROL_NAMES = {0: "NUL", 7: "BEL", 8: "backspace"}
_BOM = b"\xef\xbb\xbf"
_GZIP = b"\x1f\x8b"
_JSON_NAMES = (".json", ".jsonl", ".ndjson")
# OTLP JSON as the OpenTelemetry Collector's file exporter writes it, whatever the file is named: an object a line whose
# first key names a signal. Known by how it starts, as a request recording is by its first line.
_OTLP_START = re.compile(r'\s*\{\s*"resource(?:Spans|Logs|Metrics|Profiles)"')

# Formats known by their first bytes: bytes that are not text are named by them, and a JSON string that starts with the
# base64 of one of three bytes or more is unread (:func:`_inline_kind`).
_MAGIC = ((b"\x89PNG", "a PNG image"), (b"\xff\xd8\xff", "a JPEG image"), (b"GIF8", "a GIF image"),
          (b"RIFF", "RIFF audio, video or a WebP image"), (b"%PDF-", "a PDF"), (b"PK\x03\x04", "a zip or Office file"),
          (b"PK\x05\x06", "a zip file"), (b"ID3", "MP3 audio"), (b"OggS", "Ogg audio"), (b"fLaC", "FLAC audio"),
          (b"\x1f\x8b\x08", "gzip"), (b"BM", "a BMP image"), (b"\x00\x00\x00", "MP4 or other media"), (b"BZh", "bzip2"),
          (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"),
          (b"\x04\x22\x4d\x18", "lz4"), (b"\x1f\x9d", "compress (.Z)"), (b"x\x01", "zlib"), (b"x\x5e", "zlib"),
          (b"x\x9c", "zlib"), (b"x\xda", "zlib"), (b"\x80\x02", "a pickle"), (b"\x80\x03", "a pickle"),
          (b"\x80\x04", "a pickle"), (b"\x80\x05", "a pickle"))
_PACKED_NAMES = {"gzip", "bzip2", "xz", "zstd", "7z", "RAR", "lz4", "compress (.Z)", "zlib", "a zip or Office file",
                 "a zip file"}
# Text on the outside and another format inside (a PDF's compressed streams), which is not read.
_ARMORED = ("%PDF-", "{\\rtf")


def _magic(raw: bytes) -> Optional[str]:
    return next((name for head, name in _MAGIC if raw.startswith(head)), None)


def _text_of(raw: bytes) -> Tuple[Optional[str], Tuple[str, str]]:
    """``raw`` as UTF-8 text, a byte-order mark dropped; or None and why it is not text: (reason, what exactly)."""
    skip = len(_BOM) if raw.startswith(_BOM) else 0
    b = _CONTROL_BYTES.search(raw, skip)
    end = b.start() if b else len(raw)
    try:
        text = raw[skip:end].decode("utf-8")
    except UnicodeDecodeError as e:
        return _not_text(raw, f"byte {skip + e.start} is not UTF-8")
    if b:
        c = raw[b.start()]
        return _not_text(raw, f"byte {b.start()} is a control character ({_CONTROL_NAMES.get(c, f'0x{c:02x}')})")
    return text, ("", "")


def _not_text(raw: bytes, why: str) -> Tuple[None, Tuple[str, str]]:
    kind = _magic(raw)
    if kind in _PACKED_NAMES:
        return None, ("container_not_opened", f"{kind}, which is not opened (unpack it first)")
    return None, ("not_text", why + (f" ({kind})" if kind else ": a terminal capture, text in another encoding "
                                                                "(UTF-16, Windows-1252) or binary data"))


def _unit(raw: bytes, st: _State, where: str, name: str) -> None:
    """One unit of bytes, a file or an upload named ``name``: UTF-8 text searched (:func:`_text`), and read as JSON too
    when it is of a listed format (named ``.json``, ``.jsonl`` or ``.ndjson``, or OTLP JSON); anything else unread, gzip
    and the other packed formats included, never opened. Zero bytes are no evidence that nothing was sent: unread."""
    if not raw:
        st.unread("cannot_read", f"{where}zero bytes, so nothing in it to read")
        return
    text, why = _text_of(raw)
    if text is None:
        st.unread(why[0], f"{where}{why[1]}")
        return
    _text(text, st, where, "file" if name.lower().endswith(_JSON_NAMES) or _OTLP_START.match(text) else "")


def _text(text: str, st: _State, where: str, json_read: str, line0: int = 1, level: int = 1) -> None:
    """Text, searched as written and in NFC (:func:`_search`), then read as JSON when ``json_read`` says so: ``"file"``
    for a file of a listed name (:func:`_json_file`: what does not parse is unread), ``"if_json"`` for text that may be
    JSON (a request recording's line or body, a request checked before it is sent: read when it parses, searched as
    written otherwise). A PDF or RTF document written as text is unread."""
    if not text.strip():
        return
    st.content = st.searched = True
    if text.lstrip().startswith(_ARMORED):
        st.unread("not_listed", f"{where}a PDF or RTF document written as text, whose content is not read")
    found: Set[str] = set()
    _search(text, st, where, line0, found)
    if json_read == "file":
        _json_file(text, st, where, found)
    elif json_read == "if_json" and text.lstrip()[:1] in _JSON_STARTS:
        if len(text) > MAX_JSON_CHARS:
            st.unread("over_limit", f"{where}line {line0}: JSON past the {MAX_JSON_CHARS} characters read as one "
                                    "document, not read as JSON")
            return
        doc = _parse(text)
        if doc is _TOO_DEEP:
            st.unread("over_limit", f"{where}line {line0}: JSON nested too deeply to read, not read as JSON")
        elif doc is not _NOT_JSON:
            _json_doc(doc, st, where, line0, level, found)


# --- the listed formats: JSON as Python's reader returns it -----------------------------------------------------------

_JSON_STARTS = ("{", "[", '"')  # how JSON kept as text starts: an object, an array, or a string encoded once more
_NOT_JSON = object()  # text that is not one JSON value
_TOO_DEEP = object()  # JSON nested past what the reader can take: unread wherever it is met


def _number(_: str) -> int:
    """A JSON number is not kept: it is searched in the text as written, where it is the same digits."""
    return 0


def _parse(text: str) -> Any:
    """``text`` as one JSON value by Python's own reader, each object as :class:`_Pairs` so every pair of a repeated name
    is read (hunt-quality-322 and 340: ``json`` keeps only the last otherwise); :data:`_NOT_JSON` when it is not one,
    :data:`_TOO_DEEP` when it nests too deeply for the reader."""
    try:
        return json.loads(text, object_pairs_hook=_Pairs, parse_int=_number, parse_float=_number,
                          parse_constant=_number)
    except ValueError:
        return _NOT_JSON
    except RecursionError:
        return _TOO_DEEP


def _lines(text: str) -> Iterator[Tuple[int, str]]:
    """Each line of ``text`` with its number from 1, one copy at a time."""
    pos, n = 0, 1
    while pos < len(text):
        end = text.find("\n", pos)
        end = len(text) if end < 0 else end
        yield n, text[pos:end]
        pos, n = end + 1, n + 1


def _json_file(text: str, st: _State, where: str, found: Set[str]) -> None:
    """A file of a listed name read as JSON: one document, or else one document a line (blank lines skipped). A line
    that does not parse, nests too deeply or is past :data:`MAX_JSON_CHARS` is unread, one by one (hunt-quality-286:
    one odd line no longer switches the reading off for the rest); a file of which no line parses is one unread
    entry."""
    if len(text) <= MAX_JSON_CHARS:
        doc = _parse(text)
        if doc is not _NOT_JSON and doc is not _TOO_DEEP:
            _json_doc(doc, st, where, 1, 1, found)
            return
    bad: List[Tuple[int, str]] = []
    lines = 0
    for n, line in _lines(text):
        if not line.strip():
            continue
        lines += 1
        doc = _NOT_JSON if len(line) > MAX_JSON_CHARS else _parse(line)
        if doc is _NOT_JSON or doc is _TOO_DEEP:
            bad.append((n, f"past the {MAX_JSON_CHARS} characters read as one JSON document" if len(line) > MAX_JSON_CHARS
                        else "nested too deeply to read" if doc is _TOO_DEEP else ""))
        else:
            _json_doc(doc, st, where, n, 1, found)
    if lines > 1 and len(bad) == lines and not any(why for _, why in bad):
        st.unread("not_as_declared", f"{where}" + (f"a JSON document past the {MAX_JSON_CHARS} characters read as one, "
                                                   "not read as JSON" if len(text) > MAX_JSON_CHARS else
                                                   "not JSON: neither one JSON document nor one a line"))
        return
    for n, why in bad:
        st.unread("over_limit" if why else "not_as_declared", f"{where}line {n}: {why or 'not one JSON value'}")


def _json_doc(doc: Any, st: _State, where: str, line0: int, level: int, found: Set[str]) -> None:
    """One parsed JSON document, starting on line ``line0``: every string, names included, as the reader returns it, and
    what a string declares (:func:`_string`), searched together, once (:func:`_search_strings`; one search per string
    costs strings times sealed values, hunt-security-89), and each checked against the ``sha256`` values. Every pair of
    an object is read: an OTLP ``bytesValue``, or the ``content`` of an object whose ``type`` is ``blob`` (an
    OpenTelemetry GenAI blob part), is decoded as base64; a pointer field is unread (:func:`_pointer`). The walk keeps
    its own stack, so nesting costs no recursion."""
    at = f"{where}line {line0}"
    strings: List[Tuple[str, str]] = []
    stack: List[Tuple[Any, int]] = [(doc, level)]
    while stack:
        x, lv = stack.pop()
        label = "JSON string" if lv == level else "JSON string in a JSON string"
        if isinstance(x, _Pairs):
            blob = any(k == "type" and v == "blob" for k, v in x)
            for k, v in x:
                strings.append((label, k))
                name = _pointer(k, v, x)
                if name:
                    st.references[name] = st.references.get(name, 0) + 1
                    st.unread("by_reference", f"{at}: the field {name}")
                blobs = [v] if isinstance(v, str) and (k == "bytesValue" or (blob and k == "content")) else (
                    _otlp_blob(v) if k == "values" else [])
                for b in blobs:  # one that starts as an image or the like is unread as a JSON string (_string)
                    if not _inline_kind(b):
                        _declared(_unbase64(b), "base64 blob", st, at, strings)
            stack.extend((v, lv) for _, v in reversed(x))
        elif isinstance(x, list):
            stack.extend((v, lv) for v in reversed(x))
        elif isinstance(x, str):
            strings.append((label, x))
            nested = _string(x, lv, st, at, strings)
            if nested is not _NOT_JSON:
                stack.append((nested, lv + 1))
    if any(v.sha256 is not None for v in st.sealed.values):
        for label, s in strings:
            if label.startswith("JSON"):
                st.digest(s.encode("utf-8", "surrogatepass"), f"{at} ({label})")
    _search_strings(strings, st, at, found)


def _otlp_blob(values: Any) -> List[str]:
    """The ``content`` strings of a blob part written as OTLP JSON writes a map (a ``kvlistValue``'s ``values``: a list
    of entries, each one ``key`` and one ``value``), when an entry gives ``type`` as ``blob``. Every entry of the list is
    read, so each of several ``content`` entries is returned. Inside one entry a repeated name (two ``key``, two
    ``value`` or two ``stringValue``) counts by its last copy alone (the page's "Not checked", line 13)."""
    if not isinstance(values, list):
        return []
    kv = [(dict(e).get("key"), dict(dict(e).get("value") or [])) for e in values
          if isinstance(e, _Pairs) and isinstance(dict(e).get("value"), _Pairs)]
    if not any(k == "type" and v.get("stringValue") == "blob" for k, v in kv):
        return []
    return [v["stringValue"] for k, v in kv if k == "content" and isinstance(v.get("stringValue"), str)]


def _string(s: str, lv: int, st: _State, at: str, strings: List[Tuple[str, str]]) -> Any:
    """What one JSON string declares beyond its letters, which are searched as they are in any case. A string that
    starts with the base64 of an image, a PDF, audio or packed data (:func:`_inline_kind`), or with a PDF or RTF
    document written as text, is unread (nothing is decoded past its first 16 letters, and no field name is listed). A data URL, which is a string that starts with ``data:`` (any letter case) and holds a comma,
    has its body decoded in the order the Fetch standard gives (percent codes, then base64 when the part before the
    first comma ends in ``;base64``, :data:`_BASE64_HEAD`), not as Fetch does in three ways: only spaces may stand around
    ``base64`` (a browser drops tab, line feed and carriage return from the URL first; the page's "Not checked", line
    14), the body is all that follows the first comma (Fetch drops a ``#`` fragment first, so a base64 body with one does
    not decode here and is unread), and the base64 reader also takes the URL-safe alphabet; the body is then searched
    (:func:`_declared`). A string that starts with ``{``, ``[``
    or ``"`` and parses is returned, to be read as JSON one level down (a tool call's arguments); one that
    parses at the last of :data:`JSON_LEVELS` levels is unread instead. Returns :data:`_NOT_JSON` otherwise."""
    if s.startswith(_ARMORED):
        st.unread("not_listed", f"{at}: a JSON string holding a PDF or RTF document written as text, not read")
    if _CONTROL.search(s):  # the file rule (_text_of) for a string: UTF-16 text kept as text holds a NUL by each letter
        st.unread("not_text", f"{at}: a JSON string holding a control character (text in another encoding, such as "
                              "UTF-16, or binary data), not read")
    kind = _inline_kind(s)
    if kind:
        st.unread("not_listed", f"{at}: a JSON string holding {kind} in base64, not read")
    if s[:5].lower() == "data:" and "," in s:
        head, _, body = s.partition(",")
        # A JSON string can hold a lone surrogate, which UTF-8 cannot: kept as its three bytes, so it is not text.
        data: Optional[bytes] = urllib.parse.unquote_to_bytes(body.encode("utf-8", "surrogatepass"))
        if _BASE64_HEAD.search(head):
            data = _unbase64(data.decode("latin-1"))
        _declared(data, "data URL", st, at, strings)
    if s.lstrip()[:1] not in _JSON_STARTS:
        return _NOT_JSON
    nested = _parse(s)  # no longer than the document it is in, which was held to MAX_JSON_CHARS
    if nested is _TOO_DEEP:
        st.unread("over_limit", f"{at}: JSON kept as a string, nested too deeply to read, not read")
        return _NOT_JSON
    if nested is not _NOT_JSON and lv >= JSON_LEVELS:
        st.unread("over_limit", f"{at}: JSON kept as a string more than {JSON_LEVELS} levels deep, not read")
        return _NOT_JSON
    return nested


def _inline_kind(s: str) -> Optional[str]:
    """The kind of file whose base64 the string starts with, told by the first 12 bytes its first 16 letters decode to
    (standard or URL-safe alphabet), or None. Only signatures of three bytes or more count (and MP4's ``ftyp`` at byte 4),
    so a short id or a provider's signed state, whose first bytes name no format, draws no mark."""
    if len(s) < 16:
        return None
    try:
        head = base64.b64decode(s[:16].replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if head[4:8] == b"ftyp":
        return "MP4 or other media"
    return next((name for sig, name in _MAGIC if len(sig) >= 3 and sig != b"\x00\x00\x00" and head.startswith(sig)), None)


_SPACES = re.compile(r"[\t\n\f\r ]+")
# A data URL's body is base64 when the part before its first comma ends in ;base64, any letter case, spaces allowed
# after the semicolon and at the end; its percent codes are decoded first in either case. That is the order of the data:
# URL processor of the WHATWG Fetch standard (https://fetch.spec.whatwg.org/#data-url-processor, read 2026-12-19), with
# the differences named in _string's docstring (spaces only, no fragment dropped, the URL-safe alphabet taken); RFC 2397
# writes no spaces.
_BASE64_HEAD = re.compile(r";[ ]*base64[ ]*\Z", re.IGNORECASE)


def _unbase64(s: str) -> Optional[bytes]:
    """``s`` as base64, close to the forgiving decode Fetch gives a data URL's body: ASCII white space dropped and
    padding optional, as there; unlike there, any number of trailing ``=`` is dropped and the URL-safe alphabet is taken
    beside the standard one (so it reads more than a browser does); or None."""
    body = _SPACES.sub("", s).rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _declared(data: Optional[bytes], what: str, st: _State, at: str, strings: List[Tuple[str, str]]) -> None:
    """Bytes a listed format declares encoded (a data URL's body, an OTLP blob): checked against the ``sha256`` values;
    text kept to be searched with the document's strings; bytes that do not decode, or are not text, unread."""
    if data is None:
        st.unread("not_listed", f"{at}: a {what} that does not decode, not read")
        return
    st.digest(data, f"{at} ({what}, whole content)")
    text, why = _text_of(data)
    if text is None:
        kind = _magic(data)
        st.unread(*(("not_listed", f"{at}: a {what} holding {kind}, not read") if kind else
                    (why[0], f"{at}: a {what} that is not UTF-8 text ({why[1]}), not read")))
    elif text:
        if text.lstrip().startswith(_ARMORED):
            st.unread("not_listed", f"{at}: a {what} holding a PDF or RTF document written as text, not read")
        strings.append((what, text))


def _search_strings(strings: List[Tuple[str, str]], st: _State, at: str, found: Set[str]) -> None:
    """The strings of one document joined by NUL (no value's pattern crosses it) and searched once as read, then in NFC
    when any string differs there; a hit is placed at the document's line, with the kind of string it is in."""
    plain = [s for _, s in strings]
    for nfc in (False, True):
        texts = [_nfc(s) for s in plain] if nfc else plain
        if nfc and all(a is b for a, b in zip(texts, plain)):
            return
        starts, pos = [], 0
        for s in texts:
            starts.append(pos)
            pos += len(s) + 1
        new: Set[str] = set()
        for off, vid, how in _matches("\0".join(texts), st.sealed):
            if vid not in found:
                new.add(vid)
                label = strings[bisect.bisect_right(starts, off) - 1][0]
                st.hit(f"{at} ({label}" + (", NFC)" if nfc else ")"), vid, how)
        found |= new


# --- pointers: content a request gives by reference (the references rule of 2026-12-18) -------------------------------
#
# The tripwire searches only what is in the files. A request can hand the model content by pointer instead (a link to an
# image or a file, an uploaded file's id, a stored prompt, a cached or earlier conversation). A field of one of these
# names in a listed format makes the file unread; a pointer under a name not listed, or in a file of another format, is
# not noticed (the page says so). Each name and where each provider documents it: docs/answer-key-tripwire.md.

_POINTER_NAMES = frozenset({"file_id", "file_url", "document_url", "video_url", "audio_url", "fileUri", "file_uri",
                            "previous_response_id", "cachedContent", "cached_content"})
# OTLP JSON writes a map as a list of {"key": name, "value": {...}} pairs: these names in that form.
_KEY_NAMES = _POINTER_NAMES | {"file_ids", "vector_store_ids", "uri"}


def _values(x: Any, key: str) -> List[Any]:
    """Every value of ``key`` in an object (each pair of a repeated name), or none when ``x`` is not an object."""
    return [v for k, v in x if k == key] if isinstance(x, _Pairs) else []


def _pointer(k: str, v: Any, pairs: Any) -> Optional[str]:
    """The name a report gives the pointer field ``k`` with value ``v`` (a pair of the object ``pairs``), or None."""
    if k in _POINTER_NAMES:
        return k if isinstance(v, str) and v else None
    if k == "image_url":
        urls = [v] if isinstance(v, str) else _values(v, "url")
        return k if any(isinstance(u, str) and u and u[:5].lower() != "data:" for u in urls) else None
    if k == "source":
        return "source of type url" if "url" in _values(v, "type") else None
    if k in ("file_ids", "vector_store_ids"):
        return k if isinstance(v, list) and any(isinstance(x, str) for x in v) else None
    if k in ("prompt", "conversation"):
        ids = ([v] if isinstance(v, str) and k == "conversation" else []) + _values(v, "id")
        return k if any(isinstance(i, str) and i not in ("", "auto", "none") for i in ids) else None
    if k == "s3Location":
        return k if isinstance(v, _Pairs) else None
    if k == "type" and v == "uri":
        return "type uri"
    if k == "key" and isinstance(v, str) and v in _KEY_NAMES:
        return v
    return None


# --- a request object before it is sent -------------------------------------------------------------------------------


# The field names an error may print. Any other key could be a sealed value, so it is shown as [...].
_SHOWN_KEYS = frozenset(("content", "contents", "data", "file", "input", "messages", "parts", "source", "system", "text", "tools"))


def _not_json(v: Any, place: str) -> Optional[str]:
    """Where a request object holds something JSON does not write, and its type; None when it holds nothing such."""
    if isinstance(v, dict):
        odd = next((k for k in v if not (k is None or isinstance(k, (str, int, float)))), None)
        if odd is not None:
            return f"{place} has a key that is {type(odd).__name__}"
        return next((p for k, x in v.items() if (p := _not_json(x, f"{place}[{repr(k) if k in _SHOWN_KEYS else '...'}]"))), None)
    if isinstance(v, (list, tuple)):
        return next((p for i, x in enumerate(v) if (p := _not_json(x, f"{place}[{i}]"))), None)
    return None if v is None or isinstance(v, (str, int, float)) else f"{place} is {type(v).__name__}"


def _as_json(request: Any) -> str:
    """The request object as the JSON it serializes to; a TypeError naming the place of what JSON does not write. It is
    raised outside the except blocks, so json's own error, which names the key from Python 3.14 on, is not attached."""
    try:
        return json.dumps(request, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        pass
    try:
        place = _not_json(request, "request")
    except RecursionError:
        place = None
    place = place or "it holds itself, is nested too deeply or holds too long a number"
    raise TypeError(f"find_sealed cannot check this request: {place}, which JSON does not "
                    "write. Pass the body as it is sent (bytes or a str), an SDK's object as its dictionary (model_dump() on "
                    "the Anthropic SDK's), or a file's bytes on their own")


def find_sealed(request: Any, sealed: Sealed, source: str = "request") -> List[Hit]:
    """Checks one request (as it is about to be sent: a str, bytes, or dicts, lists, strings and numbers, read as the
    JSON they serialize to) and returns every hit, with ``source`` as the hits' file name. A dict or list holding
    anything JSON does not write (bytes, a file, an object, itself) raises TypeError. A harness calls it before each
    send and refuses to send on any hit. The text is searched as written; when it parses as JSON it is read as a listed
    format is (its strings as read, data URLs, blobs, JSON kept as a string). Unread content gives no sign here: see
    :func:`scan`."""
    st = _State(sealed)
    if isinstance(request, bytes):
        text = _text_of(request)[0]
    else:
        text = request if isinstance(request, str) else _as_json(request)
    if text is not None:
        _text(text, st, "", "if_json")
    return sorted(st.hits(source), key=lambda h: (h.location, h.sealed_id, h.how))


# --- files and folders ------------------------------------------------------------------------------------------------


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


def _read_up_to(src: Any, n: int) -> bytes:
    """At most ``n`` bytes of ``src``, read to its end in pieces of at most 1 MiB: never by the size the system states,
    which a /proc file gives as 0 (hunt-security-84), and never by asking for ``n`` at once, which sets aside ``n``
    bytes before reading any (hunt-security-74 and 75)."""
    out = bytearray()  # grows in place: a list of pieces joined at the end would hold the bytes twice
    while n > 0:
        chunk = src.read(min(n, 1 << 20))
        if not chunk:
            break
        out += chunk
        n -= len(chunk)
    return out  # type: ignore[return-value]  # a bytearray reads as bytes everywhere it is used


def _scan_file(path: str, shown: str, sealed: Sealed, report: Report) -> bool:
    """Scans one file into ``report``. Returns True only when it was read in full; otherwise it is in
    ``report.unread`` with each reason. It counts as a file read (``report.files``) when it was read in full and holds
    something other than white space. Any error while reading it leaves it unread, never clean, and what was searched
    before the error keeps its hits."""
    st = _State(sealed)
    digest = hashlib.sha256()
    try:
        with _open_regular(path) as src:
            head = _read_up_to(src, _FIRST_LINE)  # a recording is known by its first line, and read line by line
            if _claims_recording(head):
                src.seek(0)
                _scan_recording(path, src, st, digest, "")
            else:
                head += _read_up_to(src, MAX_TEXT_BYTES + 1 - len(head))
                digest.update(head)
                if len(head) > MAX_TEXT_BYTES:
                    size = len(head)
                    for more in iter(lambda: src.read(1 << 20), b""):
                        digest.update(more)
                        size += len(more)
                    st.content = True
                    st.unread("over_limit", f"{size} bytes, past the {MAX_TEXT_BYTES} the tripwire reads of a file; "
                                            "not searched (split a log that large)")
                else:
                    _unit(head, st, "", os.path.basename(path))
    except _NotRegular as e:
        problems, read = [("not_a_file", str(e))], False
    except OSError as e:
        problems, read = [("cannot_read", e.strerror or type(e).__name__)], False
    except RecursionError:
        problems, read = st.unread_entries() + [("over_limit", "nested too deeply to read")], False
    except Exception as e:  # noqa: BLE001 - an error inside the tripwire leaves the file unread, never clean
        problems, read = st.unread_entries() + [("cannot_read", f"the scan stopped with an error ({type(e).__name__})")], \
            False
    else:
        problems, read = st.unread_entries(), True
        report.digests[shown] = digest.hexdigest()
        if any(v.sha256 == report.digests[shown] for v in sealed.values):
            st.hit("(whole file)", next(v.id for v in sealed.values if v.sha256 == report.digests[shown]), "digest")
    report.hits.extend(st.hits(shown))
    for name, n in st.references.items():
        report.references[name] = report.references.get(name, 0) + n
    report.notes.extend(f"{shown}: {note}" for note in st.notes)
    report.unread.extend(Unread(shown, reason, detail) for reason, detail in problems)
    if read and not problems and st.content:
        report.files += 1
    elif st.searched:
        report.read_in_part += 1
    elif read and not problems:
        report.notes.append(f"{shown}: nothing but white space; not counted as a file read")
    return read and not problems


_UPLOAD_NAME = re.compile(r"[0-9]+\.[0-9]+")  # what the recorder names an upload in <name>.uploads: <request>.<part>


def _entries(paths: Iterable[str], sealed: Sealed, report: Report) -> Iterator[Tuple[str, str, Optional[str]]]:
    """Every entry under ``paths`` that is not a directory walked into: ``(its path, the name the report shows it by, the
    real path of the directory given that it was found in, or None for a path given itself)``. A recorded file's name is
    part of what was sent (an upload goes up under it), so every entry's name, and every directory's below a directory
    given, is searched too, as written and in NFC: a name holding a sealed value is a hit at ``(file name)`` or
    ``(directory name)``, and is shown as ``<name N>`` from then on, so no line of the report repeats it. The names
    given on the command line, a directory's own or a file's directories, are the caller's and are not searched. Every
    shown name goes through :func:`shown_name`. A directory that cannot be listed goes into ``report.unread``, and so does
    a recorder's uploads folder given without its recording: what an upload was sent as is known there alone."""
    aliases = 0
    paths = list(paths)

    def name(n: str, parent: str, kind: str) -> str:
        nonlocal aliases
        st = _State(sealed)
        found: Set[str] = set()
        for label, view in (("", n), ("NFC", _nfc(n))):
            if label and view is n:
                break
            new = [(vid, how) for _, vid, how in _matches(view, sealed) if vid not in found]
            for vid, how in new:
                st.hit(f"({kind} name" + (f", {label}" if label else "") + ")", vid, how)
            found.update(vid for vid, _ in new)
        if not st.found:
            return shown_name(n)
        aliases += 1
        alias = f"<name {aliases}>"
        report.hits.extend(st.hits(f"{parent}/{alias}" if parent else alias))
        return alias

    for p in paths:
        try:
            mode = os.stat(p).st_mode
        except FileNotFoundError:
            raise FileNotFoundError(p) from None
        if not stat.S_ISDIR(mode):
            parent, n = os.path.split(p)
            parent = shown_name(parent)
            yield p, (f"{parent}/" if parent else "") + name(n, parent, "file"), None
            continue
        top = os.path.abspath(p)
        real_top = os.path.realpath(p)
        shown_as = {top: shown_name(os.path.basename(top))}

        def cannot_list(e: OSError) -> None:
            where = os.path.abspath(e.filename) if e.filename else top
            report.unread.append(Unread(shown_as.get(where, shown_name(os.path.basename(where))), "cannot_read",
                                        e.strerror or type(e).__name__))

        for root, dirs, names in os.walk(p, onerror=cannot_list):
            dirs.sort()
            here = shown_as[os.path.abspath(root)]
            if os.path.abspath(root) == top and real_top.endswith(".uploads") and any(_UPLOAD_NAME.fullmatch(n) for n in names) \
                    and not any(os.path.splitext(os.path.realpath(q))[0] + ".uploads" == real_top for q in paths if not os.path.isdir(q)):
                report.unread.append(Unread(here, "not_as_declared", "a recorder's uploads given without their recording, which "
                                            "says under what name each was sent: scan the folder that holds both"))
            for d in list(dirs):
                full = os.path.join(root, d)
                shown_as[os.path.abspath(full)] = f"{here}/{name(d, here, 'directory')}"
                if os.path.islink(full):  # os.walk does not enter it
                    yield full, shown_as[os.path.abspath(full)], real_top
            for n in sorted(names):
                yield os.path.join(root, n), f"{here}/{name(n, here, 'file')}", real_top


def _entry(full: str, shown: str, top: Optional[str], sealed: Sealed, report: Report) -> bool:
    """Scans one entry (:func:`_entries`). Returns True only when nothing of it is left unread: a regular file
    read in full (:func:`_scan_file`), or a symbolic link whose target is inside the directory given, which is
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
        report.unread.append(Unread(shown, "cannot_read", e.strerror or type(e).__name__))
        return False
    if stat.S_ISREG(mode):
        return _scan_file(full, shown, sealed, report)
    report.unread.append(Unread(shown, "not_a_file", _kind(mode)))
    return False


def scan(paths: Iterable[str], sealed: Sealed) -> Report:
    """Walks every file under ``paths`` (files or directories, recursively) and returns every sealed value found, in
    the files and in their names, and every entry it did not read in full, with why (``Report.unread``;
    :func:`verdict` gives no all-clear while there is one). How a file is read: this module's docstring. A symbolic
    link found inside a directory is not followed (:func:`_entry`)."""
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
    by chance, so they need no word boundary to tell them from other text. Number markers lie between 1000 and 10000,
    never within 0.3 of a whole number, and are found within 0.25 (and as a time code), so a copy rounded to one decimal
    still counts while no whole number (a token limit, an image size, a year) can match one. ``rand`` is a
    ``random.Random`` for reproducible markers in tests; by default they come from :mod:`secrets`."""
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
    return CanaryReport(planted=planted_report, requests=scan(requests, sealed), places=places,
                        unplanted=[p for p in places if p not in found])


# --- the command line ----------------------------------------------------------------------------


def _print_json(obj: object, out: TextIO) -> None:
    """A JSON report, with every ``#`` written as ``\\u0023`` (the same JSON value), so no line of it holds ``##``."""
    out.write(json.dumps(obj, indent=2, default=str).replace("#", "\\u0023"))
    out.write("\n")


def report_lines(report: Report) -> List[str]:
    """A report as the command prints it, every line starting with a fixed word: a line a hit (the file, where, the
    sealed id, how it matched and, past one, how many times), a line an entry not read (:func:`unread_lines`), a
    warning naming the weak values, then each note. No line holds text from inside a checked file."""
    lines = [printable(f"tripwire: hit: {h.file}: {h.location}: sealed value {shown_name(h.sealed_id)} ({h.how}"
                       + (f", {h.count} times" if h.count > 1 else "") + ")") for h in report.hits]
    lines += unread_lines(report.unread)
    if report.weak:
        lines.append("tripwire: warning: short values that can turn up by chance; look at each hit on them: "
                     + ", ".join(shown_name(v) for v in report.weak))
    lines += [printable(f"tripwire: note: {n}") for n in report.notes]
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
            print(f"tripwire: {len(report.hits)} hit{'s' if len(report.hits) != 1 else ''} in {files} "
                  f"file{'s' if files != 1 else ''}{unread_clause(report)}", file=out)
        else:
            n = report.files + report.read_in_part
            print(f"tripwire: no sealed value found in {n} files" + (f" ({report.read_in_part} of them read in part)"
                  if report.read_in_part else "") + unread_clause(report), file=out)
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
            print(f"canary: not planted: no marker of place {shown_name(p)} is in any hidden file, so that place was "
                  "not tested", file=out)
        for line in report_lines(report.requests):
            print(line, file=out)
        for line in unread_lines(report.planted.unread, "canary: unread hidden entry"):
            print(line, file=out)
        v = report.verdict
        if v == EXIT_CLEAN:
            print("canary: OK. Every place planted. No marker detected in the recorded requests.", file=out)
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
    t = sub.add_parser("tripwire", help="find sealed values in recorded model requests", epilog=(
        "Exit 1: a sealed value found. 2: a usage error, or an input that does not load. 3: nothing found, but an entry "
        "was not read or no file was. " + EXIT_0_MEANS))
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
    cm.add_argument("-o", "--output", help="write here instead of stdout, as a shell's > does: a file there is overwritten, a link followed")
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


# --- a request recording: searched as text, and checked for completeness -----------------------------------------------
#
# plimsoll_client.recorder writes every request a model SDK sends in one format, "plimsoll.requests" version 2. Each line
# is searched as written and read as JSON (a body kept as text is a JSON string, read one level down when it parses). A
# body kept as base64 is decoded and read the same way when it is text, except that an image's base64 in it, outside a
# JSON string, is searched as written and not named unread; any other body (gzip, an image, another charset)
# is unread. The check here only adds unread marks: every request numbered from 1 with no gap and in the format's shape,
# each body's bytes against their recorded SHA-256, each upload beside the recording read (as a unit of its own) and
# held to its recorded size and SHA-256.

RECORDING_FORMAT = "plimsoll.requests"
RECORDING_VERSION = 2
_RECORDING_KEYS = frozenset({"request", "method", "url", "headers", "dropped_headers", "dropped_query", "body"})
_BODY_KINDS = ("text", "multipart", "base64")
_SHA = re.compile(r"\A[0-9a-f]{64}\Z")


def _multipart_chunks(boundary: bytes, parts: Iterable[Tuple[bytes, bytes]]) -> Iterator[bytes]:
    """The bytes of a multipart/form-data body in the layout httpx writes, piece by piece: ``--B CRLF head CRLF CRLF
    content`` for the first part, ``CRLF --B CRLF ...`` before each next, then ``CRLF --B-- CRLF`` (``--B-- CRLF`` alone
    when there is no part)."""
    first = True
    for head, content in parts:
        yield (b"--" if first else b"\r\n--") + boundary + b"\r\n" + head + b"\r\n\r\n"
        yield content
        first = False
    yield (b"--" if first else b"\r\n--") + boundary + b"--\r\n"


def recording_multipart(boundary: bytes, parts: Sequence[Tuple[bytes, bytes]]) -> bytes:
    """A multipart/form-data body in the layout httpx and httpx2 write, from its boundary and each part's (head,
    content). The recorder keeps a body as parts only when this rebuilds it byte for byte, and the tripwire checks a
    recording's multipart body by the same layout, one part at a time."""
    return b"".join(_multipart_chunks(boundary, parts))


_FILENAME = re.compile(r'(?:^|;)\s*filename="((?:[^"\\]|\\.)*)"', re.I)


def sent_file_name(head: str) -> Optional[str]:
    """The file name a multipart part's head gives, decoded from the HTML form encoding httpx writes (``"`` as
    ``%22``, a backslash doubled, a control character as ``%XX``), or None when the part carries none. The recorder
    keeps a part with one as an upload, and the tripwire reads the upload as a file of that name."""
    for line in head.split("\r\n"):
        name, _, value = line.partition(":")
        if name.strip().lower() != "content-disposition":
            continue
        m = _FILENAME.search(value)
        if m is None:
            return None
        return re.sub(r"%([01][0-9A-Fa-f]|22)", lambda c: chr(int(c.group(1), 16)), m.group(1).replace("\\\\", "\\"))
    return None


_FIRST_LINE = len(_BOM) + 65536  # how much of a file's start is read to tell a request recording by its first line


def _claims_recording(head: bytes) -> bool:
    """Whether a file whose first bytes are ``head`` says it is a request recording: its first line (after a UTF-8
    byte-order mark, hunt-quality-287) is a JSON object whose ``format`` is :data:`RECORDING_FORMAT`."""
    first = bytes(head[len(_BOM):] if head.startswith(_BOM) else head[:_FIRST_LINE])
    first = first[:first.find(b"\n") if b"\n" in first[:65536] else 65536]
    if RECORDING_FORMAT.encode() not in first or not first.lstrip().startswith(b"{"):
        return False
    try:
        doc = json.loads(first.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(doc, dict) and doc.get("format") == RECORDING_FORMAT


class _NotAsDeclared(Exception):
    """A line of a recording that does not match the format; its text says how, in fixed words."""


class _Pairs(list):
    """A JSON object as the list of its (key, value) pairs, in order, a repeated key's every pair kept."""


def _fields(pairs: Any, keys: Iterable[str], where: str) -> Dict[str, Any]:
    """A JSON object of a recording as a dict, with exactly ``keys``, each once."""
    if not isinstance(pairs, _Pairs):
        raise _NotAsDeclared(f"{where} is not a JSON object")
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise _NotAsDeclared(f"{where} repeats a field")
    want = set(keys)
    if set(doc) != want:
        raise _NotAsDeclared(f"{where}: {len(want - set(doc))} fields missing, {len(set(doc) - want)} not in the format")
    return doc


def _expect(ok: bool, what: str) -> None:
    if not ok:
        raise _NotAsDeclared(what)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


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


def _scan_recording(path: str, src: Any, st: _State, digest: Any, where: str) -> None:
    """Reads a file that claims to be a request recording (:func:`_claims_recording`), line by line: each line searched as
    written and as JSON (:func:`_text`; the line is level 0, so its body is level 1), then held to the format. The first
    line names the format and the version (:data:`RECORDING_VERSION`) and nothing else; each later line is one request
    numbered from 1 with no gap (:func:`_check_request`). A line not as declared, and a recording with no request, are
    unread (``not_as_declared``).
    The budget of what may be read from beside it (its uploads) is the file's, not each line's (hunt-security-76)."""
    declared, expected, requests, dropped, n = True, 1, 0, [0, 0], 0
    for n, raw, cut in _recording_lines(src, digest):
        if cut:
            st.unread("over_limit", f"{where}line {n}: longer than {MAX_TEXT_BYTES} bytes, not searched")
            continue
        text, why = _text_of(raw)
        if text is None:
            st.unread(why[0], f"{where}line {n}: {why[1]}")
        else:
            _text(text, st, where, "if_json", line0=n, level=0)
        try:
            _expect(raw.endswith(b"\n"), "cut short: it does not end with a line break")
            _expect(text is not None, "not UTF-8 text")
            assert text is not None
            try:
                doc = json.loads(text, parse_constant=_no_constant, object_pairs_hook=_Pairs)
            except (ValueError, RecursionError):
                raise _NotAsDeclared("not one JSON value") from None
            if n == 1:
                head = _fields(doc, ("format", "version"), "the first line")
                version = head["version"]
                _expect(head["format"] == RECORDING_FORMAT and type(version) is int and version == RECORDING_VERSION,
                        f"a version this tripwire does not read (it reads version {RECORDING_VERSION})")
                continue
            if not declared:
                raise _NotAsDeclared("the first line does not name the format as this tripwire reads it")
            number = _check_request(path, doc, expected, st, dropped, where)
            expected, requests = number + 1, requests + 1
        except _NotAsDeclared as e:
            if n == 1:
                declared = False
            if n == 1 or declared:  # after a first line not as declared, that line's entry stands for the file
                st.unread("not_as_declared", f"{where}line {n}: {e}")
    if declared and n < 2:  # a recorder never wired into the client, or wired past its proxy or mounts
        st.unread("not_as_declared", f"{where}no request recorded, which is no evidence that none was sent")
    if declared:
        st.note(f"read as a request recording ({RECORDING_FORMAT} version {RECORDING_VERSION}): {requests} "
                f"request{'' if requests == 1 else 's'}" + (
                    f"; the values of {dropped[0]} query parameters and {dropped[1]} headers were not recorded "
                    "(credential names, and headers that do not describe the body), so not searched"
                    if any(dropped) else ""))


def _check_request(path: str, doc: Any, expected: int, st: _State, dropped: List[int], where: str) -> int:
    """One request of a recording held to the format: its fields, its number, its body's bytes against the recorded
    SHA-256 and each upload against its recorded size and SHA-256 (a base64 body and each upload read on the way).
    Returns its number; raises :class:`_NotAsDeclared` on the first thing that is not as the format declares."""
    r = _fields(doc, _RECORDING_KEYS, "the request")
    k = r["request"]
    _expect(type(k) is int and k == expected, f"a request number out of order where {expected} comes next")
    _expect(isinstance(r["method"], str) and r["method"] != "", "method is not a word")
    _expect(isinstance(r["url"], str), "url is not a string")
    headers = r["headers"]
    _expect(isinstance(headers, _Pairs) and len(dict(headers)) == len(headers)
            and all(isinstance(v, str) for _, v in headers), "headers is not an object of strings, each once")
    for name in ("dropped_headers", "dropped_query"):
        _expect(isinstance(r[name], list) and all(isinstance(x, str) for x in r[name]), f"{name} is not a list of "
                                                                                        "strings")
    dropped[0] += len(r["dropped_query"])
    dropped[1] += len(r["dropped_headers"])
    body = r["body"]
    if body is None:
        return k
    at = f"{where}request {k}"
    kinds = [kind for kind in _BODY_KINDS if isinstance(body, _Pairs) and kind in dict(body)]
    _expect(len(kinds) == 1, "body holds not exactly one of text, multipart and base64")
    b = _fields(body, ("content_type", "sha256", kinds[0]) + (("boundary",) if kinds[0] == "multipart" else ()),
                "the body")
    _expect(b["content_type"] is None or isinstance(b["content_type"], str), "content_type is not text")
    _expect(isinstance(b["sha256"], str) and bool(_SHA.match(b["sha256"])), "sha256 is not a digest")
    _expect(isinstance(b[kinds[0]], list if kinds[0] == "multipart" else str), f"{kinds[0]} has the wrong type")
    encoding = ", ".join(v for n, v in headers if n.lower() == "content-encoding").strip().lower()
    if kinds[0] == "text":
        raw: Optional[bytes] = b["text"].encode("utf-8", "surrogatepass")
    elif kinds[0] == "base64":
        raw = _b64(b["base64"])
        _expect(raw is not None, "base64 does not decode")
        assert raw is not None
        st.digest(raw, f"{at} body (whole content)")
        text, why = _text_of(raw)
        if text is None:
            st.unread(why[0], f"{at} body: {why[1]}")
        else:
            _text(text, st, f"{at} body: ", "if_json")
    else:
        _expect(isinstance(b["boundary"], str) and b["boundary"].isascii() and b["boundary"] != "",
                "boundary is not ASCII text")
        h = hashlib.sha256()
        for chunk in _multipart_chunks(b["boundary"].encode("ascii"), _parts(path, k, b["multipart"], st, at)):
            h.update(chunk)
        _expect(h.hexdigest() == b["sha256"], "the body's bytes differ from its recorded sha256")
        return k
    if encoding in ("gzip", "x-gzip"):
        _expect(raw[:2] == _GZIP, "sent with Content-Encoding gzip, and the body is not gzip")
    elif encoding not in ("", "identity"):
        st.unread("container_not_opened", f"{at} body: sent with a Content-Encoding other than gzip, not opened")
    _expect(hashlib.sha256(raw).hexdigest() == b["sha256"], "the body's bytes differ from its recorded sha256")
    return k


def _parts(path: str, k: int, parts: List[Any], st: _State, at: str) -> Iterator[Tuple[bytes, bytes]]:
    """Each part of a multipart body as (head, content), one at a time: a text part's text, an upload's bytes read from
    beside the recording (:func:`_upload`) and read as a unit of its own; a part not in the format's shape, or an upload
    that does not match its record, raises :class:`_NotAsDeclared`."""
    for i, part in enumerate(parts, 1):
        p = dict(part) if isinstance(part, _Pairs) else None
        _expect(p is not None and ("text" in p or "file" in p), f"part {i} holds neither text nor a file")
        assert p is not None
        _fields(part, ("head", "text") if "text" in p else ("head", "file", "size", "sha256"), f"part {i}")
        _expect(isinstance(p["head"], str), f"part {i}: head is not text")
        if "text" in p:
            _expect(isinstance(p["text"], str), f"part {i}: text is not text")
            content = p["text"].encode("utf-8", "surrogatepass")
        else:
            _expect(isinstance(p["file"], str) and type(p["size"]) is int and isinstance(p["sha256"], str)
                    and bool(_SHA.match(p["sha256"])), f"part {i}: file, size or sha256 has the wrong type")
            data, why = _upload(path, k, i, p, st)
            if data is not None:
                where = f"{at} part {i} upload: "
                st.digest(data, where + "(whole content)")
                st.left -= len(data)
                _unit(data, st, where, sent_file_name(p["head"]) or "")
            _expect(not why, f"part {i}: {why}")
            assert data is not None
            content = data
        yield p["head"].encode("utf-8", "surrogatepass"), content


def _b64(s: str) -> Optional[bytes]:
    """``s`` in canonical base64 (the standard alphabet, padded, nothing else in it), or None."""
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _upload(path: str, k: int, i: int, part: Dict[str, Any], st: _State) -> Tuple[Optional[bytes], str]:
    """The bytes of request ``k``'s part ``i``, an upload kept beside the recording at ``path``, and why it does not
    match its record ("" when it does; never its recorded name). Its name must be ``<recording's name less its
    extension>.uploads/<k>.<i>``, the folder a real folder and the file a regular file, not a link; its size and
    SHA-256 must be the part's; its bytes come out of the file's budget. Bytes that were read are returned even when
    they do not match, to be searched."""
    folder, name = os.path.split(path)
    uploads = os.path.splitext(name)[0] + ".uploads"
    if part["file"] != f"{uploads}/{k}.{i}":
        return None, f"the upload's name is not <the recording's name>.uploads/{k}.{i}"
    where = folder
    for piece, want in ((uploads, stat.S_ISDIR), (f"{k}.{i}", stat.S_ISREG)):
        where = os.path.join(where, piece)
        try:
            mode = os.lstat(where).st_mode
        except OSError as e:
            return None, f"the upload: {e.strerror or type(e).__name__}"
        if not want(mode):
            return None, f"the upload: {'a symbolic link' if stat.S_ISLNK(mode) else _kind(mode)}, not what the " \
                         "recorder writes"
    limit = min(MAX_TEXT_BYTES, st.left)
    try:
        with _open_regular(where) as src:
            data = _read_up_to(src, limit + 1)
    except _NotRegular as e:
        return None, f"the upload: {e}"
    except OSError as e:
        return None, f"the upload: {e.strerror or type(e).__name__}"
    if len(data) > limit:
        st.unread("over_limit", f"request {k} part {i}: an upload past the {limit} bytes this file may still read, "
                                "not read")
        return None, "the upload was not read"
    if len(data) != part["size"] or hashlib.sha256(data).hexdigest() != part["sha256"]:
        return data, "the upload's bytes differ from the part's size or sha256"
    return data, ""


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
