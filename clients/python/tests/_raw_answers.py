"""The raw-answer cases: one file of hand-written HTTP answers, each with the verdict
its rule gives, read by every test that puts raw bytes in front of a reader or a
transport (data/raw_answers.json).

A case is the answer's bytes in named pieces, and what a client must make of them:

- ``verdict`` when the peer closes cleanly after the last byte: ``answer`` (with
  ``status``, ``body`` and whether it is ``bound`` to the request), ``malformed``,
  ``too-large`` or ``cut-short``. ``open`` is the verdict when the peer stays silent
  instead; it is given only where it differs, and then it is ``waits``: the bytes so
  far are no answer and no refusal, so only the deadline ends the call.
- ``source``: the clause the verdict follows, RFC 9112 or RFC 9110 by section, or a
  rule P1 to P12 of the answer profile (plimsoll_client/_exchange.py). A verdict is
  written from its clause, never recorded from what a reader did; a case with no
  source fails the suite.
- ``rule``: for a refusal, the rule the reader names when it refuses.
- ``reader``: only where the client's reader is known to give another verdict than
  the clause does: that verdict (with its status, body and binding when it is an
  answer) and why. These are kept, named differences, not the rule.

How the bytes arrive is the test's to vary: whole, a piece at a time, a byte at a
time. ``arrival`` restricts that for the cases whose verdict is about arrival (bytes
after the end of a message count only when they came with its last byte). ``end``
names another end than a clean close or silence: ``reset`` (the peer resets the
connection) and ``abort`` (the caller cancels), which only a transport can see.
``caps`` gives a case small limits of its own, so a case about a limit needs no
32 MiB of bytes. ``$ID`` in a piece stands for the request's ID.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

CASES_FILE = Path(__file__).parent / "data" / "raw_answers.json"

VERDICTS = ("answer", "malformed", "too-large", "cut-short", "waits", "canceled")
ARRIVALS = ("whole", "pieces", "bytes")
ENDS = ("eof", "open", "reset", "abort")
ID = "0123456789abcdef0123456789abcdef"  # the shape of a real request ID: 32 hex digits


class Expected(NamedTuple):
    """What a client must make of a case under one end."""

    verdict: str
    status: int = 0
    body: bytes = b""
    bound: bool = False

    def line(self) -> str:
        if self.verdict != "answer":
            return self.verdict
        return f"answer {self.status} {'bound' if self.bound else 'unbound'} sha256:{hashlib.sha256(self.body).hexdigest()}"


class Case(NamedTuple):
    name: str
    group: str
    source: str
    pieces: Tuple[Any, ...]
    late: Tuple[Any, ...]
    verdict: str
    open: Optional[str]
    rule: Optional[str]
    status: int
    body: Tuple[Any, ...]
    bound: bool
    reader: Optional[Dict[str, Any]]
    caps: Optional[Dict[str, int]]
    arrival: Tuple[str, ...]
    end: Optional[str]

    def raw(self, request_id: str = ID) -> List[bytes]:
        """The answer's pieces, with the request's ID in place."""
        return [_bytes(p, request_id) for p in self.pieces]

    def late_bytes(self, request_id: str = ID) -> bytes:
        return b"".join(_bytes(p, request_id) for p in self.late)

    def ends(self) -> List[str]:
        return [self.end] if self.end else ["eof", "open"]

    def expected(self, end: str, reader: bool = False) -> Expected:
        """The verdict under ``end``: the clause's, or with ``reader`` the one the
        client's reader gives where the case records that it differs."""
        verdict, open_ = self.verdict, self.open
        said: Dict[str, Any] = {"status": self.status, "body": self.body, "bound": self.bound}
        if reader and self.reader is not None:
            verdict, open_, said = self.reader["verdict"], self.reader.get("open"), self.reader
        if end == "open" and open_ is not None:
            verdict = open_
        if verdict != "answer":
            return Expected(verdict)
        return Expected("answer", said["status"], b"".join(_bytes(p, ID) for p in said["body"]), said["bound"])


def _bytes(piece: Any, request_id: str) -> bytes:
    if isinstance(piece, str):
        return piece.replace("$ID", request_id).encode("iso-8859-1")
    return piece["repeat"].encode("iso-8859-1") * piece["times"]


_KEYS = {"name", "group", "source", "raw", "late", "verdict", "open", "rule", "status", "body", "bound", "reader", "caps", "arrival", "end"}


def load() -> List[Case]:
    """Every case, checked for its form: a known verdict, a source, a rule on every
    refusal, an answer's status and body, no key this loader does not read."""
    doc = json.loads(CASES_FILE.read_text(encoding="utf-8"))
    cases: List[Case] = []
    seen = set()
    for c in doc["cases"]:
        name = c.get("name", "?")

        def bad(why: str) -> ValueError:
            return ValueError(f"raw_answers.json: case {name!r}: {why}")

        if set(c) - _KEYS:
            raise bad(f"unknown keys {sorted(set(c) - _KEYS)}")
        if name in seen:
            raise bad("named twice")
        seen.add(name)
        if not isinstance(c.get("source"), str) or not c["source"].strip():
            raise bad("no source: a verdict is written from a clause")
        for key in ("raw", "late", "body"):
            for p in c.get(key, []):
                if not (isinstance(p, str) or (isinstance(p, dict) and set(p) == {"repeat", "times"})):
                    raise bad(f"a piece of {key} is neither text nor a repeat")
        verdict = c.get("verdict")
        if verdict not in VERDICTS or verdict == "waits":
            raise bad(f"verdict {verdict!r}")
        if c.get("open") not in (None, "waits"):
            raise bad("open is given only where silence leaves the call waiting")
        if (verdict == "cut-short") != (c.get("open") == "waits") and c.get("end") is None:
            raise bad("an answer cut short by a close is one the client waits for when the peer stays silent, and no other is")
        if verdict == "answer":
            if not isinstance(c.get("status"), int) or "body" not in c or not isinstance(c.get("bound"), bool):
                raise bad("an answer states its status, its body and whether it is bound")
            if "rule" in c:
                raise bad("an answer names no refusing rule")
        elif verdict != "canceled" and not isinstance(c.get("rule"), str):
            raise bad("a refusal names the rule that refuses")
        reader = c.get("reader")
        if reader is not None:
            if reader.get("verdict") not in VERDICTS or not str(reader.get("why", "")).strip() or set(reader) - {"verdict", "open", "rule", "why", "status", "body", "bound"}:
                raise bad("a reader difference states its verdict and why")
            if (reader["verdict"] == "answer") != ({"status", "body", "bound"} <= set(reader)):
                raise bad("a reader difference that is an answer states its status, its body and whether it is bound, and no other does")
        arrival = tuple(c.get("arrival", ARRIVALS))
        if not arrival or set(arrival) - set(ARRIVALS):
            raise bad(f"arrival {arrival!r}")
        if c.get("end") not in (None, "reset", "abort"):
            raise bad(f"end {c.get('end')!r}")
        caps = c.get("caps")
        if caps is not None and set(caps) != {"body", "margin"}:
            raise bad("caps are body and margin")
        cases.append(
            Case(
                name=name,
                group=c.get("group", ""),
                source=c["source"],
                pieces=tuple(c.get("raw", [])),
                late=tuple(c.get("late", [])),
                verdict=verdict,
                open=c.get("open"),
                rule=c.get("rule"),
                status=c.get("status", 0),
                body=tuple(c.get("body", [])),
                bound=c.get("bound", False),
                reader=reader,
                caps=caps,
                arrival=arrival,
                end=c.get("end"),
            )
        )
    if not cases:
        raise ValueError("raw_answers.json: no cases")
    return cases


def reads(case: Case, arrival: str, request_id: str = ID) -> List[bytes]:
    """The reads a transport would make of the case's bytes under one arrival."""
    pieces = case.raw(request_id)
    whole = b"".join(pieces)
    if arrival == "whole":
        return [whole] if whole else []
    if arrival == "pieces":
        return [p for p in pieces if p]
    return [whole[i : i + 1] for i in range(len(whole))]


def by_name(cases: Sequence[Case]) -> Dict[str, Case]:
    return {c.name: c for c in cases}
