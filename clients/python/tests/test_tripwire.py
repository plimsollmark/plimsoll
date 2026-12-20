"""The answer-key tripwire and the canary run (plimsoll_client.tripwire): offline."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import os
import random
import re
import shutil
import stat
import tempfile
import threading
import time
import unittest
import unittest.mock
from decimal import Decimal
from typing import Any, Dict, Optional

from plimsoll_client import tripwire as t
from plimsoll_client import tripwire as cli  # its command line is the module's main()


def sealed(*values):
    return t.parse_sealed({"version": 1, "values": list(values)})


def found(request, s):
    return sorted((h.location, h.sealed_id, h.how) for h in t.find_sealed(request, s))


def ids(request, s):
    return sorted({h.sealed_id for h in t.find_sealed(request, s)})


def unread(report):
    """Each entry a report says was not read: (file, reason)."""
    return sorted((u.file, u.reason) for u in report.unread)


def lzw(data: bytes, block: bool = True) -> bytes:
    """``data`` as the ``compress`` command writes it (a .Z file: 1F 9D, then 16 as the most bits a code takes, with
    the block-mode bit), for inputs short enough that every code takes 9 bits. A test checks that gzip, which reads
    the format, unpacks it back."""
    table = {bytes([i]): i for i in range(256)}
    nxt, codes, w = (257 if block else 256), [], b""
    for c in data:
        wc = w + bytes([c])
        if wc in table:
            w = wc
            continue
        codes.append(table[w])
        table[wc], nxt, w = nxt, nxt + 1, bytes([c])
    if w:
        codes.append(table[w])
    assert nxt <= 511, "too long for 9-bit codes"
    bits = sum(code << (9 * k) for k, code in enumerate(codes))
    return bytes([0x1F, 0x9D, 0x90 if block else 0x10]) + bits.to_bytes((9 * len(codes) + 7) // 8, "little")


# Named pipes and user ids are POSIX; on Windows the tests that need them are skipped, and the module still imports.
HAS_FIFO = hasattr(os, "mkfifo")
AS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
needs_fifo = unittest.skipUnless(HAS_FIFO, "no named pipes here")
needs_non_root = unittest.skipIf(AS_ROOT or not hasattr(os, "geteuid"), "root reads every file and lists every directory")


class SealedFile(unittest.TestCase):
    def test_refuses_what_would_check_for_less(self) -> None:
        good = {"id": "a", "text": "omit3"}
        for doc in (
            [],
            {"values": [good]},
            {"version": 2, "values": [good]},
            {"version": 1, "values": []},
            {"version": 1, "values": [good], "extra": 1},
            {"version": 1, "values": [{"text": "x"}]},
            {"version": 1, "values": [{"id": " a", "text": "x"}]},
            {"version": 1, "values": [good, {"id": "a", "text": "y"}]},
            {"version": 1, "values": [{"id": "a"}]},
            {"version": 1, "values": [{"id": "a", "text": "x", "number": 1}]},
            {"version": 1, "values": [{"id": "a", "text": "  "}]},
            {"version": 1, "values": [{"id": "a", "text": "x", "tolerance": 1}]},
            {"version": 1, "values": [{"id": "a", "number": 1, "whole_word": False}]},
            {"version": 1, "values": [{"id": "a", "number": True}]},
            {"version": 1, "values": [{"id": "a", "number": "NaN"}]},
            {"version": 1, "values": [{"id": "a", "number": "12 "}]},
            {"version": 1, "values": [{"id": "a", "number": 1, "tolerance": -1}]},
            {"version": 1, "values": [{"id": "a", "sha256": "ab"}]},
            {"version": 1, "values": [{"id": "a", "text": "x", "case_sensitive": "yes"}]},
            {"version": 1, "values": [{"id": "a", "text": "x", "place": "has space"}]},
            {"version": 1, "values": [{"id": "a", "text": "x", "typo_option": True}]},
        ):
            with self.subTest(doc=doc), self.assertRaises(t.SealedFileError):
                t.parse_sealed(doc)

    def test_load_keeps_numbers_exact_and_states_the_file_digest(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sealed.json")
            raw = b'{"version": 1, "values": [{"id": "t", "number": 31.50}, {"id": "u", "text": "omit3"}]}'
            with open(p, "wb") as f:
                f.write(raw)
            s = t.load_sealed(p)
        self.assertEqual(s.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(s.values[0].number, Decimal("31.50"))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.json")
            with open(p, "w") as f:
                f.write("{not json")
            with self.assertRaises(t.SealedFileError):
                t.load_sealed(p)

    def test_weak_values_are_named(self) -> None:
        s = sealed({"id": "short", "text": "ab"}, {"id": "five", "number": 5}, {"id": "half", "number": 0.5},
                   {"id": "ok-text", "text": "omit3"}, {"id": "ok-number", "number": 31.5},
                   {"id": "ok-big", "number": 1200}, {"id": "ok-tol", "number": 5, "tolerance": 0.25})
        self.assertEqual(t.Report(sealed=s).weak, ["short", "five", "half"])


class HugeNumbers(unittest.TestCase):
    """Found on a real run's requests, 2026-10-31: a model's code held a number past Decimal's
    range, and the scan crashed with decimal.Overflow, so everything after it went unread."""

    def test_a_number_past_range_does_not_end_the_scan(self) -> None:
        s = sealed({"id": "gain", "number": 505.7})
        for huge in ("1e999999", "9e9999999", "-1e999999"):
            with self.subTest(huge=huge):
                request = {"messages": [{"content": f"{huge} then later 505.7"}]}
                self.assertEqual(ids(request, s), ["gain"])


class TextValues(unittest.TestCase):
    s = sealed({"id": "plan", "text": "omit3"}, {"id": "phrase", "text": "tighten the bolt"})

    def test_whole_word_any_case(self) -> None:
        for text in ("omit3", "OMIT3.mp4", "clip_omit3.mp4", "runs/omit3/x", "[omit3]", "file 'Omit3'"):
            with self.subTest(text=text):
                self.assertEqual(ids({"x": text}, self.s), ["plan"])
        for text in ("omit30", "xomit3", "omit3x", "om it3", "émit3omit3"):
            with self.subTest(text=text):
                self.assertEqual(ids({"x": text}, self.s), [])

    def test_text_that_is_not_ascii(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"}, {"id": "accent", "text": "café-42"})
        self.assertEqual(ids({"x": "naïve OMIT3"}, s), ["plan"])
        self.assertEqual(ids({"x": "CAFÉ-42 ok"}, s), ["accent"])
        self.assertEqual(ids({"x": "CAFE-42"}, s), [])

    def test_words_match_across_any_whitespace(self) -> None:
        self.assertEqual(ids({"x": "now TIGHTEN\n the\tbolt."}, self.s), ["phrase"])
        self.assertEqual(ids({"x": "tighten the bolts"}, self.s), [])

    def test_options(self) -> None:
        s = sealed({"id": "cs", "text": "Kestrel", "case_sensitive": True},
                   {"id": "sub", "text": "ret42", "whole_word": False})
        self.assertEqual(ids({"x": "kestrel"}, s), [])
        self.assertEqual(ids({"x": "Kestrel"}, s), ["cs"])
        self.assertEqual(ids({"x": "secret42x"}, s), ["sub"])

    def test_keys_are_checked_and_never_shown(self) -> None:
        # A key is text like any other: found at its line and column, and the report holds no text of the file.
        hits = t.find_sealed({"files": {"a.mp4": 1, "omit3.mp4": {"size": 9}}}, self.s)
        self.assertEqual([(h.location, h.how) for h in hits], [("line 1, column 25", "text")])
        report = json.dumps([h.to_dict() for h in hits])
        self.assertNotIn("omit3", report)

    def test_a_number_is_also_text(self) -> None:
        s = sealed({"id": "seed", "text": "731904"})
        self.assertEqual(found({"seed": 731904}, s), [("line 1, column 10", "seed", "text")])


    def test_paths(self) -> None:
        req = {"messages": [{"role": "user", "content": [{"type": "text", "text": "a"},
                                                         {"type": "text", "text": "see omit3"}]}],
               "odd key": "omit3"}
        # Placed by line and column in the text as written, never by a path made of the file's own keys.
        self.assertEqual(found(req, self.s), [("line 1, column 105", "plan", "text"),
                                              ("line 1, column 129", "plan", "text")])


class NumberValues(unittest.TestCase):
    s = sealed({"id": "t3", "number": 31.5})

    def test_formatting_variants(self) -> None:
        for v in ("31.5", "31.50", "t=31.5s", "31.5 sec", "at 0:31.5", "31.5000", "-31.5", "(31.5)", "3.15e1"):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, self.s), ["t3"])
        for v, column in ((31.5, 7), ("31.50", 8), (-31.5, 8)):
            with self.subTest(v=v):
                self.assertEqual(found({"x": v}, self.s), [(f"line 1, column {column}", "t3", "number")])

    def test_other_numbers_are_not_it(self) -> None:
        for v in ("131.5", "31.55", "31.5.2", "v31.5", "315", "31", 31, 32.0, True):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, self.s), [])

    def test_tolerance(self) -> None:
        s = sealed({"id": "near", "number": 31.47, "tolerance": 0.05})
        self.assertEqual(ids({"x": "31.5"}, s), ["near"])
        self.assertEqual(ids({"x": "31.6"}, s), [])

    def test_timecodes(self) -> None:
        s = sealed({"id": "tc", "number": "91.5", "timecode": True}, {"id": "plain", "number": "91.5"})
        for v in ("1:31.5", "00:01:31.500", "at 1:31.50 the"):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, s), ["tc"])
        self.assertEqual(ids({"x": "12:31:30"}, s), [])
        # A time code's seconds are read as a number too: 1:31.5 is a hit for 31.5.
        self.assertEqual(ids({"x": "1:31.5"}, self.s), ["t3"])


class Files(unittest.TestCase):
    def test_every_kind_of_file(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"}, {"id": "blob", "sha256": hashlib.sha256(b"\xff\x00\xfevideo").hexdigest()})
        with tempfile.TemporaryDirectory() as d:
            req = os.path.join(d, "requests")
            os.makedirs(os.path.join(req, "sub"))
            with open(os.path.join(req, "a.jsonl"), "w") as f:
                f.write('{"x": "fine"}\n\n{"y": ["fine", "omit3"]}\n')
            with open(os.path.join(req, "b.txt"), "w") as f:
                f.write("one\ntwo\nfour omit3\n")
            with open(os.path.join(req, "sub", "c.bin"), "wb") as f:
                f.write(b"\xff\x00\xfevideo")
            with open(os.path.join(req, "d.json"), "w") as f:
                f.write('{"x": "omit3", ')
            with open(os.path.join(req, "e.log"), "w") as f:
                f.write('{"m": "omit3"}')
            os.symlink(os.path.join(req, "b.txt"), os.path.join(req, "link.txt"))
            report = t.scan([req], s)
        self.assertEqual(report.files, 3)
        self.assertEqual([(h.file, h.location, h.sealed_id) for h in report.hits], [
            ("requests/a.jsonl", "line 3, column 17", "plan"),
            ("requests/b.txt", "line 3, column 6", "plan"),
            ("requests/d.json", "line 1, column 8", "plan"),
            ("requests/e.log", "line 1, column 8", "plan"),  # not named as JSON: text, searched as written
            ("requests/sub/c.bin", "(whole file)", "blob"),
        ])
        # c.bin is not text, so it is not read (its digest is still checked); d.json is named as JSON and does not
        # parse: its text was searched as written, and it is unread (his D1 A of 2026-12-19, hunt-quality-286).
        self.assertEqual(unread(report), [("requests/d.json", "not_as_declared"), ("requests/sub/c.bin", "not_text")])
        notes = "\n".join(report.notes)
        self.assertIn("requests/link.txt: a symbolic link to an entry inside the folder given", notes)
        self.assertNotIn("omit3", json.dumps(report.to_dict()))

    def test_names_are_searched_and_never_shown(self) -> None:
        # An upload recorded under the name it went up with, a directory a harness named
        # after a plan, and a file given on its own: each name is searched, a hit is placed at
        # the name, and the report shows <name N> in its place, never the value.
        s = sealed({"id": "plan", "text": "omit3"}, {"id": "step", "number": "31.5"})
        with tempfile.TemporaryDirectory() as d:
            req = os.path.join(d, "requests")
            os.makedirs(os.path.join(req, "runs-omit3"))
            with open(os.path.join(req, "upload-omit3.mp4"), "wb") as f:
                f.write(b"\x00\xffvideo")
            with open(os.path.join(req, "runs-omit3", "call.json"), "w") as f:
                f.write('{"say": "omit3"}')
            with open(os.path.join(req, "clip-31.5s.txt"), "w") as f:
                f.write("fine\n")
            alone = os.path.join(d, "omit3.json")
            with open(alone, "w") as f:
                f.write("{}")
            report = t.scan([req, alone], s)
        self.assertEqual([(h.file, h.location, h.sealed_id, h.how) for h in report.hits], [
            (os.path.join(d, "<name 4>"), "(file name)", "plan", "text"),
            ("requests/<name 1>", "(directory name)", "plan", "text"),
            ("requests/<name 1>/call.json", "line 1, column 10", "plan", "text"),
            ("requests/<name 2>", "(file name)", "step", "number"),
            ("requests/<name 3>", "(file name)", "plan", "text"),
        ])
        # The video's bytes are not text, so it is unread, under its alias.
        self.assertEqual(unread(report), [("requests/<name 3>", "not_text")])
        dumped = json.dumps(report.to_dict())
        self.assertNotIn("omit3", dumped)
        self.assertNotIn("31.5", dumped)


    def test_a_missing_path_is_an_error(self) -> None:
        with self.assertRaises(FileNotFoundError):
            t.scan(["/nonexistent/requests"], sealed({"id": "a", "text": "abcd"}))


class Canary(unittest.TestCase):
    places = ["truth", "reference-times", "plan-names"]

    def test_markers(self) -> None:
        doc = t.make_canary(self.places, rand=random.Random(7))
        s = t.parse_sealed(doc)
        self.assertEqual([v.id for v in s.values], [f"{p}/{k}" for p in self.places for k in ("text", "number")])
        self.assertEqual(t.Report(sealed=s).weak, [])
        texts = [v.text for v in s.values if v.text]
        self.assertEqual(len(set(texts)), 3)
        for v in s.values:
            if v.number is not None:
                frac = v.number % 1
                self.assertTrue(Decimal("0.3") <= frac < Decimal("0.7"), v.number)
                self.assertTrue(1000 <= v.number < 10000)
                self.assertEqual((v.tolerance, v.timecode), (Decimal("0.25"), True))
        # No whole number can match a number marker, and a copy rounded to one decimal does.
        for v in s.values:
            if v.number is not None:
                self.assertEqual(ids({"x": int(v.number)}, s), [])
                self.assertEqual(ids({"x": f"{v.number:.1f}"}, s), [v.id])
        with self.assertRaises(ValueError):
            t.make_canary(["a", "a"])
        with self.assertRaises(ValueError):
            t.make_canary([])

    def _harness(self, d: str, s: t.Sealed, leak: str = "") -> None:
        """A small harness: hidden files hold the answer key; the request is built from an
        allow-list of fields; ``leak`` re-adds one of the mistakes the check exists for."""
        marker = {v.id: v for v in s.values}
        hidden = os.path.join(d, "hidden")
        os.makedirs(hidden, exist_ok=True)
        truth = {"steps": ["pick up", marker["truth/text"].text]}
        times = {"step_seconds": [12.25, float(marker["reference-times/number"].number)]}
        plans = {"clip": marker["plan-names/text"].text + ".mp4", "removed_step": 3}
        for name, obj in (("truth.json", truth), ("times.json", times), ("plans.json", plans)):
            with open(os.path.join(hidden, name), "w") as f:
                json.dump(obj, f)
        request = {"model": "m", "messages": [{"role": "user", "content": "Check the clip against the procedure."}],
                   "upload": {"filename": "sha256-" + hashlib.sha256(b"clip").hexdigest()[:16] + ".mp4"}}
        if leak == "times":
            request["messages"][0]["content"] += f" The expert's step 2 took {times['step_seconds'][1]:.1f} s."
        if leak == "name":
            request["upload"]["filename"] = plans["clip"]
        req_dir = os.path.join(d, "requests")
        os.makedirs(req_dir, exist_ok=True)
        with open(os.path.join(req_dir, "call-1.json"), "w") as f:
            json.dump(request, f)

    def test_a_clean_harness_passes_and_each_leak_fails(self) -> None:
        s = t.parse_sealed(t.make_canary(self.places))
        for leak, place in (("", None), ("times", "reference-times/number"), ("name", "plan-names/text")):
            with self.subTest(leak=leak), tempfile.TemporaryDirectory() as d:
                self._harness(d, s, leak)
                r = t.check_canary(s, [os.path.join(d, "hidden")], [os.path.join(d, "requests")])
                self.assertEqual(r.unplanted, [])
                self.assertEqual(r.ok, not leak)
                self.assertEqual(sorted({h.sealed_id for h in r.requests.hits}), [place] if place else [])

    def test_a_marker_planted_as_a_clip_name(self) -> None:
        # The docs' procedure: the text marker planted as the planted clips' names, nowhere
        # else. The place counts as planted, and an upload recorded under that name is a leak.
        s = t.parse_sealed(t.make_canary(["plan-names"]))
        marker = s.values[0].text
        for leak in (False, True):
            with self.subTest(leak=leak), tempfile.TemporaryDirectory() as d:
                hidden, req = os.path.join(d, "hidden"), os.path.join(d, "requests")
                os.makedirs(hidden)
                os.makedirs(req)
                with open(os.path.join(hidden, f"clip-{marker}.mp4"), "wb") as f:
                    f.write(b"stand-in for a video\n")
                upload = f"upload-{marker}.mp4" if leak else "upload-3f2a91c0.mp4"
                with open(os.path.join(req, upload), "wb") as f:  # text bytes: a video's would be unread
                    f.write(b"stand-in for a video\n")
                r = t.check_canary(s, [hidden], [req])
                self.assertEqual(r.unplanted, [])
                self.assertEqual(r.ok, not leak)
                self.assertEqual([(h.file, h.location) for h in r.requests.hits], [("requests/<name 1>", "(file name)")] if leak else [])
                self.assertNotIn(marker, json.dumps(r.to_dict()))

    def test_a_place_never_planted_fails(self) -> None:
        s = t.parse_sealed(t.make_canary(self.places + ["self-check-marks"]))
        with tempfile.TemporaryDirectory() as d:
            self._harness(d, s)
            r = t.check_canary(s, [os.path.join(d, "hidden")], [os.path.join(d, "requests")])
        self.assertEqual(r.unplanted, ["self-check-marks"])
        self.assertFalse(r.ok)


class WaysAroundIt(unittest.TestCase):
    """Ways a harness can send a value that the tripwire missed, or skipped without a word, until an attack on it
    (2026-11-18) found them. The ways it still misses are listed in docs/answer-key-tripwire.md, "What the tripwire
    cannot catch"."""

    def test_a_canary_text_marker_run_into_a_longer_name(self) -> None:
        # A harness that names a clip "clip" + marker + ".mp4", with no separator, made a copy no whole-word rule sees.
        s = t.parse_sealed(t.make_canary(["plan-names"], rand=random.Random(5)))
        marker = s.values[0].text
        self.assertFalse(s.values[0].whole_word)
        for text in ("clip" + marker + ".mp4", marker + "clip", "x" + marker.upper() + "9"):
            with self.subTest(text=text):
                self.assertEqual(ids({"upload": text}, s), ["plan-names/text"])
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "clip" + marker + ".mp4"), "wb") as f:
                f.write(b"\x00\xff")
            self.assertEqual([(h.location, h.sealed_id) for h in t.scan([d], s).hits], [("(file name)", "plan-names/text")])

    def test_digits_grouped_by_commas_or_underscores(self) -> None:
        # Python's f"{x:,}" writes 3075.38 as 3,075.38, which the plain number rule reads as 3 and 75.38.
        s = sealed({"id": "t", "number": "3075.38"}, {"id": "big", "number": "12345678.5"})
        for v, want in (("3,075.38", "t"), ("3_075.38", "t"), ("at 3,075.38 s", "t"), ("12,345,678.5", "big"),
                        ("12_345_678.5", "big")):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, s), [want])
        for v in ("3 075.38", "3075,38", "3,07538", "3,075,38", "13,075.38", "3,075.381", "3,075_380"):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, s), [])
        # A canary's number markers lie where such grouping starts, between 1000 and 10000.
        c = t.parse_sealed(t.make_canary(["reference-times"], rand=random.Random(5)))
        n = [v for v in c.values if v.number is not None][0]
        self.assertEqual(ids({"x": f"{n.number:,}"}, c), [n.id])


    def test_a_linked_directory_is_named_as_unread(self) -> None:
        # A symbolic link to a directory outside the folder is not followed, and is unread.
        s = sealed({"id": "plan", "text": "omit3"})
        with tempfile.TemporaryDirectory() as d:
            real, req = os.path.join(d, "elsewhere"), os.path.join(d, "requests")
            os.makedirs(real)
            os.makedirs(req)
            with open(os.path.join(real, "call.json"), "w") as f:
                json.dump({"x": "omit3"}, f)
            os.symlink(real, os.path.join(req, "linked"))
            report = t.scan([req], s)
        self.assertEqual((report.files, report.hits), (0, []))
        self.assertEqual(report.unread, [("requests/linked", "link_not_followed", "it leads out of the folder given")])
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        self.assertIn("tripwire: unread: requests/linked: a symbolic link, which is not followed: it leads out of the "
                      "folder given", t.report_lines(report))

    def test_links_inside_the_folder_lose_nothing_and_count_once(self) -> None:
        # A "latest" link to a run folder inside the requests, and a link to a file inside: each target is read once,
        # under its own name, and the links get a note.
        s = sealed({"id": "plan", "text": "omit3"})
        with tempfile.TemporaryDirectory() as d:
            req = os.path.join(d, "requests")
            os.makedirs(os.path.join(req, "run-1"))
            with open(os.path.join(req, "run-1", "calls.jsonl"), "w") as f:
                f.write('{"x": "fine"}\n')
            os.symlink("run-1", os.path.join(req, "latest"))
            os.symlink(os.path.join("run-1", "calls.jsonl"), os.path.join(req, "calls.jsonl"))
            report = t.scan([req], s)
        self.assertEqual((report.files, report.unread, t.verdict(report)), (1, [], t.EXIT_CLEAN))
        note = "a symbolic link to an entry inside the folder given, which is read under its own name"
        self.assertEqual(sorted(report.notes), [f"requests/calls.jsonl: {note}", f"requests/latest: {note}"])


class HostileText(unittest.TestCase):
    """Text a model wrote is the tripwire's normal input. Two patterns once cost time growing with the square of the
    text's length on one shape of text; each test gives that shape, at a size where the old pattern took about a
    minute or more, a bound of 2 s, which a pass over the text meets with room on a loaded machine (each measured at a
    few milliseconds to a few tens of milliseconds, 2026-11-20). Each fix is also held to the old pattern's answers on
    many small random texts, where the old pattern is quick."""

    BOUND_S = 2.0
    # The grouped-number pattern as it was, for the comparison.
    OLD_GROUPED = re.compile(r"(?<![^\W_])(?<![.,])[0-9]{1,3}([,_])[0-9]{3}(?:\1[0-9]{3})*(?:\.[0-9]+)?(?![0-9])"
                             r"(?!\.[0-9])(?![,_][0-9])")

    def timed(self, what: str, f) -> None:
        t0 = time.perf_counter()
        f()
        took = time.perf_counter() - t0
        self.assertLess(took, self.BOUND_S, f"{what} took {took:.2f} s")

    @staticmethod
    def texts(tokens, n=3000, seed=36):
        rand = random.Random(seed)
        for _ in range(n):
            yield "".join(rand.choice(tokens) for _ in range(rand.randrange(1, 24)))

    def test_a_long_run_of_underscored_groups(self) -> None:
        # 80,000 characters of this took 9.1 s before; 200,004 would take about a minute.
        s = t.parse_sealed({"version": 1, "values": [{"id": "n", "number": "4127.46"}]})
        text = "123_" * 50_000 + "1"
        self.timed("the grouped-number rule", lambda: self.assertEqual(t.find_sealed({"x": text}, s), []))
        self.timed("the grouped-number rule, with commas",
                   lambda: self.assertEqual(t.find_sealed({"x": text.replace("_", ",")}, s), []))

    def test_time_grows_with_the_hits_not_their_square(self) -> None:
        # hunt-quality-186: 40,000 JSON Lines lines with a hit each took 13.1 s before the closed-list rebuild;
        # measured 0.32 s after it (2026-12-18).
        s = t.parse_sealed({"version": 1, "values": [{"id": "a", "text": "skipstep"}]})
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "r.jsonl"), "w", encoding="utf-8") as f:
                f.writelines(json.dumps({"content": f"the answer skipstep here {i}"}) + "\n" for i in range(40_000))
            got = []
            self.timed("40,000 hits", lambda: got.append(t.scan([d], s)))
        self.assertEqual(sum(h.count for h in got[0].hits), 40_000)

    def test_grouped_numbers_read_as_before(self) -> None:
        # A match now starts only at a run's first group. The one difference: a group after a digit and an
        # underscore is no start, so 1_2_345 is not read as 2,345 (Python reads that literal as 12345).
        seen = 0
        for text in self.texts(["1", "23", "123", "_", ",", ".", "4567", "a", " "]):
            new = {(m.start(), m.group(0)) for m in t._GROUPED.finditer(text)}
            old = {(m.start(), m.group(0)) for m in self.OLD_GROUPED.finditer(text)}
            seen += bool(new)
            self.assertLessEqual(new, old, text)
            for at, _ in old - new:
                self.assertRegex(text[:at], r"[0-9]_\Z", text)
        self.assertGreater(seen, 20)
        self.assertEqual([m.group(0) for m in self.OLD_GROUPED.finditer("1_2_345")], ["2_345"])
        self.assertEqual([m.group(0) for m in t._GROUPED.finditer("1_2_345")], [])


class CommandLine(unittest.TestCase):
    def run_cli(self, *argv: str) -> "tuple[int, str]":
        out = io.StringIO()
        err = io.StringIO()
        import contextlib

        with contextlib.redirect_stderr(err):
            code = cli.main(list(argv), out=out)
        return code, out.getvalue() + err.getvalue()

    def test_tripwire_and_canary(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "sealed.json")
            with open(sp, "w") as f:
                json.dump({"version": 1, "values": [{"id": "plan/3", "text": "omit3"}, {"id": "t", "number": 31.5}]}, f)
            req = os.path.join(d, "req.json")
            with open(req, "w") as f:
                json.dump({"messages": [{"content": "clip omit3.mp4 at 31.50"}]}, f)
            clean = os.path.join(d, "clean.json")
            with open(clean, "w") as f:
                json.dump({"messages": [{"content": "clip 9f2c.mp4"}]}, f)
            code, text = self.run_cli("tripwire", "--sealed", sp, req)
            self.assertEqual(code, 1)
            self.assertIn("req.json: line 1, column 33: sealed value plan/3 (text)", text)
            self.assertNotIn("omit3", text)
            code, text = self.run_cli("tripwire", "--sealed", sp, "--json", clean)
            self.assertEqual((code, json.loads(text)["hits"]), (0, []))
            with open(sp, "w") as f:
                f.write('{"version": 1, "values": [{"id": "x", "txt": "typo"}]}')
            code, text = self.run_cli("tripwire", "--sealed", sp, req)
            self.assertEqual(code, 2)
            self.assertIn("exactly one of text, number or sha256", text)

            self.assertEqual(self.run_cli("canary", "make", "truth", "truth")[0], 2)
            cp = os.path.join(d, "canary.json")
            self.assertEqual(self.run_cli("canary", "make", "truth", "-o", cp)[0], 0)
            marker = t.load_sealed(cp).values[0].text
            hidden = os.path.join(d, "truth.json")
            with open(hidden, "w") as f:
                json.dump({"label": marker}, f)
            code, text = self.run_cli("canary", "check", "--sealed", cp, "--planted", hidden, "--requests", clean)
            self.assertEqual(code, 0, text)
            code, text = self.run_cli("canary", "check", "--sealed", cp, "--planted", clean, "--requests", clean)
            self.assertEqual(code, 1)
            self.assertIn("not planted: no marker of place truth", text)


class UnreadEntries(unittest.TestCase):
    """An all-clear is given only over entries read in full. What can be read is read (every byte of every file for
    the strong values; a gzip, bzip2, xz or zlib stream unpacked up to MAX_TEXT_BYTES), and every entry that is not
    read in full is named on a line of its own, with its reason, and turns the all-clear into exit 3."""

    def setUp(self) -> None:
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.sp = os.path.join(self.d, "canary.json")
        self.assertEqual(cli.main(["canary", "make", "truth", "-o", self.sp], out=io.StringIO()), 0)
        self.marker = t.load_sealed(self.sp).values[0].text
        self.number = str(round(float(t.load_sealed(self.sp).values[1].number), 1))  # as a rounded copy is written
        self.hidden = os.path.join(self.d, "hidden.json")
        with open(self.hidden, "w") as f:
            json.dump({"label": self.marker}, f)
        self.req = os.path.join(self.d, "requests")
        os.makedirs(self.req)
        with open(os.path.join(self.req, "call-0001.json"), "w") as f:
            json.dump({"messages": [{"role": "user", "content": "check the clip"}]}, f)

    def run_both(self) -> "tuple[int, str, int, str]":
        out1, out2 = io.StringIO(), io.StringIO()
        code1 = cli.main(["tripwire", "--sealed", self.sp, self.req], out=out1)
        code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req],
                         out=out2)
        return code1, out1.getvalue(), code2, out2.getvalue()

    def leaky(self) -> bytes:
        return json.dumps({"messages": [{"role": "user", "content": "the answer is " + self.marker}]}).encode()

    def test_the_clean_case_is_an_all_clear(self) -> None:
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
        self.assertIn("tripwire: no sealed value found in 1 files", text1)
        self.assertIn("canary: OK", text2)
        self.assertNotIn("unread", text1 + text2)

    def test_a_gzipped_request_is_unread_never_opened(self) -> None:
        # His D1 A of 2026-12-19: gzip is not opened (unpack it first), so a marker inside it is not found and the file
        # takes the all-clear away.
        import gzip
        with open(os.path.join(self.req, "call-0002.jsonl.gz"), "wb") as f:
            f.write(gzip.compress(self.leaky() + b"\n"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertIn("tripwire: unread: requests/call-0002.jsonl.gz: compressed or packed data (gzip, zip and the like), which is not opened: gzip, which is not opened (unpack it first)", text1)
        self.assertIn("canary: INCOMPLETE", text2)
        self.assertNotIn(self.marker, text1 + text2)


    def test_a_link_to_a_file_with_the_marker_inside_the_folder(self) -> None:
        os.makedirs(os.path.join(self.req, "uploads"))
        inside = os.path.join(self.req, "uploads", "body.json")
        with open(inside, "wb") as f:
            f.write(self.leaky())
        os.symlink(inside, os.path.join(self.req, "call-0002.json"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("tripwire: hit: requests/uploads/body.json: line 1, column 58: sealed value truth/text (text)", text1)
        self.assertIn("note: requests/call-0002.json: a symbolic link to an entry inside the folder given, which is "
                      "read under its own name", text1)
        self.assertIn("canary: FAILED", text2)

    def test_a_link_that_leads_out_of_the_folder_is_not_followed(self) -> None:
        # As ripgrep, grep -r and gitleaks do by default: a link found inside the folder is not followed out of it. A
        # link to the hidden answers would otherwise make a finding in a request that was never sent.
        elsewhere = os.path.join(self.d, "elsewhere.json")
        with open(elsewhere, "wb") as f:
            f.write(self.leaky())
        os.symlink(elsewhere, os.path.join(self.req, "call-0002.json"))
        os.symlink(self.hidden, os.path.join(self.req, "call-0003.json"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertIn("unread: requests/call-0002.json: a symbolic link, which is not followed: it leads out of the "
                      "folder given", text1)
        self.assertIn("unread: requests/call-0003.json: a symbolic link, which is not followed", text1)
        self.assertIn("canary: INCOMPLETE", text2)

    @needs_fifo
    def test_a_fifo_refuses_the_all_clear(self) -> None:
        os.mkfifo(os.path.join(self.req, "call-0002.json"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertIn("unread: requests/call-0002.json: not a regular file, so not read: a named pipe (FIFO)", text1)
        self.assertIn("tripwire: no sealed value found in 1 files, but 1 entry was not read: not an all-clear", text1)
        self.assertIn("unread: requests/call-0002.json: not a regular file, so not read: a named pipe (FIFO)", text2)
        self.assertIn("canary: INCOMPLETE", text2)
        self.assertNotIn("canary: OK", text2)
        report = t.check_canary(t.load_sealed(self.sp), [self.hidden], [self.req])
        self.assertFalse(report.ok)
        doc = report.to_dict()
        self.assertEqual((doc["ok"], doc["unread_requests"]), (False, [{
            "file": "requests/call-0002.json", "reason": "not_a_file", "detail": "a named pipe (FIFO)"}]))

    @needs_fifo
    def test_a_fifo_named_on_the_command_line_refuses_the_all_clear(self) -> None:
        fifo = os.path.join(self.d, "pipe.json")
        os.mkfifo(fifo)
        out = io.StringIO()
        self.assertEqual(cli.main(["tripwire", "--sealed", self.sp, fifo], out=out), 3, out.getvalue())

    @needs_fifo
    def test_a_finding_outranks_an_unread_entry(self) -> None:
        os.mkfifo(os.path.join(self.req, "pipe"))
        with open(os.path.join(self.req, "call-0002.json"), "wb") as f:
            f.write(self.leaky())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("unread: requests/pipe: not a regular file, so not read: a named pipe (FIFO)", text1)

    def test_what_still_cannot_be_read_is_named(self) -> None:
        import gzip
        s = t.load_sealed(self.sp)
        os.symlink(self.d, os.path.join(self.req, "linked-dir"))
        os.symlink(os.path.join(self.d, "missing"), os.path.join(self.req, "dangling"))
        with open(os.path.join(self.req, "broken.json.gz"), "wb") as f:
            f.write(gzip.compress(self.leaky())[:10])  # a header and nothing after it
        import socket
        sock_path = os.path.join(self.req, "sock")
        want_socket = len(sock_path.encode()) < 100  # a Unix socket's path has a length limit of about 108 bytes
        if want_socket:
            sock = socket.socket(socket.AF_UNIX)
            self.addCleanup(sock.close)
            sock.bind(sock_path)
        report = t.scan([self.req], s)
        self.assertEqual(report.hits, [])
        self.assertEqual(sorted(report.unread), [
            ("requests/broken.json.gz", "container_not_opened", "gzip, which is not opened (unpack it first)"),
            ("requests/dangling", "link_not_followed", "it leads nowhere"),
            ("requests/linked-dir", "link_not_followed", "it leads out of the folder given"),
        ] + ([("requests/sock", "not_a_file", "a socket")] if want_socket else []))
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        self.assertEqual(set(u.reason for u in report.unread) - set(t.UNREAD_REASONS), set())

    def test_over_the_size_limit(self) -> None:
        import gzip
        from unittest import mock
        s = t.load_sealed(self.sp)
        with open(os.path.join(self.req, "big.jsonl"), "w") as f:
            f.write('{"x": "fine"}\n' * 200)
        with open(os.path.join(self.req, "big.bin"), "wb") as f:
            f.write(b"\x00\xff" * 2000)
        with open(os.path.join(self.req, "bomb.json.gz"), "wb") as f:
            f.write(gzip.compress(b" " * 5000 + self.leaky()))
        with mock.patch.object(t, "MAX_TEXT_BYTES", 1024):
            report = t.scan([self.req], s)
        # A file past the limit is unread whatever it holds, and not searched; gzip is never opened.
        past = "past the 1024 the tripwire reads of a file; not searched (split a log that large)"
        self.assertEqual(sorted((u.file, u.reason) for u in report.unread), [
            ("requests/big.bin", "over_limit"), ("requests/big.jsonl", "over_limit"),
            ("requests/bomb.json.gz", "container_not_opened")])
        self.assertEqual(sorted(u.detail for u in report.unread)[:2], ["2800 bytes, " + past, "4000 bytes, " + past])
        self.assertEqual(report.hits, [])

    @needs_fifo
    def test_an_entry_swapped_for_a_fifo_after_the_walk_is_refused_without_waiting(self) -> None:
        # The walk saw a file; by the time it is opened it is a FIFO. The open must not wait for a writer, and the
        # entry is unread, not read as empty. The call runs in a thread, so an open that waits fails this test
        # instead of hanging the suite.
        fifo = os.path.join(self.d, "swapped.json")
        os.mkfifo(fifo)
        report = t.Report(sealed=t.load_sealed(self.sp))
        got = {}
        th = threading.Thread(target=lambda: got.update(read=t._scan_file(fifo, "requests/swapped.json",
                                                                           report.sealed, report)), daemon=True)
        th.start()
        th.join(5)
        if th.is_alive():
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))  # a writer lets the waiting open return
            th.join(5)
            self.fail("opening an entry swapped for a FIFO waited for a writer")
        self.assertEqual(got, {"read": False})
        self.assertEqual(report.unread, [("requests/swapped.json", "not_a_file", "a named pipe (FIFO)")])

    def test_an_entry_swapped_for_a_directory_is_named_as_one(self) -> None:
        report = t.Report(sealed=t.load_sealed(self.sp))
        self.assertFalse(t._scan_file(self.req, "requests/swapped", report.sealed, report))
        self.assertEqual(report.unread, [("requests/swapped", "not_a_file", "a directory")])
        self.assertEqual(t.unread_lines(report.unread),
                         ["tripwire: unread: requests/swapped: not a regular file, so not read: a directory"])

    @needs_non_root
    def test_a_directory_that_cannot_be_listed_is_named(self) -> None:
        locked = os.path.join(self.req, "locked")
        os.makedirs(locked)
        with open(os.path.join(locked, "call.json"), "wb") as f:
            f.write(self.leaky())
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(report.unread, [("requests/locked", "cannot_read", "Permission denied")])
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)


    # --- what the command reports when not everything was read, and when it fails --------------------------------

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.req, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def tripwire(self, *paths: str, as_json: bool = False) -> "tuple[int, str]":
        out, err = io.StringIO(), io.StringIO()
        import contextlib
        with contextlib.redirect_stderr(err):
            code = cli.main(["tripwire", "--sealed", self.sp] + (["--json"] if as_json else [])
                            + list(paths or [self.req]), out=out)
        return code, out.getvalue() + err.getvalue()

    def test_gzip_in_any_form_is_unread_never_opened(self) -> None:
        # His D1 A of 2026-12-19: gzip is not opened, whole, in members, padded, damaged, or with a name or a comment in
        # its header; the file is unread (unpack it first), with nothing of it searched past its own bytes.
        import gzip
        clean = json.dumps({"messages": [{"content": "fine"}]}).encode()
        buf = io.BytesIO()
        with gzip.GzipFile(filename="clip-" + self.marker + ".json", mode="wb", fileobj=buf) as g:
            g.write(clean)
        for name, data in (("plain-after.json.gz", gzip.compress(clean) + self.leaky()),
                           ("two.jsonl.gz", gzip.compress(clean + b"\n") + gzip.compress(self.leaky() + b"\n")),
                           ("padded.json.gz", gzip.compress(clean) + b"\0" * 4096),
                           ("cut.jsonl.gz", gzip.compress(self.leaky() + b"\n" + b" " * 2000)[:-12]),
                           ("named.json.gz", buf.getvalue()), ("frames.gz", gzip.compress(random.Random(5).randbytes(4000)))):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, text = self.tripwire()
                code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests",
                                  self.req], out=io.StringIO())
                os.remove(path)
                self.assertEqual((code, code2), (3, 3), text)
                self.assertIn(f"unread: requests/{name}: compressed or packed data (gzip, zip and the like), which is not "
                              "opened: gzip, which is not opened (unpack it first)", text)
                self.assertNotIn(self.marker, text)

    def test_a_compressed_file_larger_than_the_limit_is_not_decompressed(self) -> None:
        import gzip
        from unittest import mock
        self.write("noise.bin.gz", gzip.compress(random.Random(3).randbytes(1020)))  # more bytes packed than unpacked
        with mock.patch.object(t, "MAX_TEXT_BYTES", 1024):
            report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(unread(report), [("requests/noise.bin.gz", "over_limit")])

    def test_a_sparse_hole_after_a_gzip_stream_costs_no_time(self) -> None:
        import gzip
        path = self.write("call.json.gz", gzip.compress(b'{"x": "fine"}'))
        with open(path, "r+b") as f:
            f.truncate(os.path.getsize(path) + (100 << 20))
        began = time.monotonic()
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(unread(report), [("requests/call.json.gz", "over_limit")])
        self.assertLess(time.monotonic() - began, 5.0)


    def test_formats_it_does_not_open_are_unread(self) -> None:
        # After each format's first bytes, the leak in plain or packed: neither is searched, and the file is unread.
        import gzip
        import zipfile
        for magic, name, kind in ((b"\x28\xb5\x2f\xfd", "calls.jsonl.zst", "zstd"),
                                  (b"7z\xbc\xaf\x27\x1c", "calls.7z", "7z"), (b"\x04\x22\x4d\x18", "calls.jsonl.lz4", "lz4"),
                                  (lzw(b"the start of a log, as the compress command writes it\n"), "calls.jsonl.Z",
                                   "compress (.Z)"), (b"", "calls.zip", "a zip or Office file")):
            for body, want in ((self.leaky(), 3), (gzip.compress(self.leaky()), 3)):
                if name == "calls.zip":  # a zip holds its members stored (the leak in plain) or deflated
                    body = self.zip_of({"call.json": self.leaky()}, zipfile.ZIP_STORED if body == self.leaky() else 8)
                with self.subTest(name=name, want=want):
                    path = self.write(name, magic + body)
                    code, text = self.tripwire()
                    os.remove(path)
                    self.assertEqual(code, want, text)
                    self.assertIn(f"unread: requests/{name}: compressed or packed data (gzip, zip and the like), which "
                                  f"is not opened: {kind}, which is not opened", text)

    def test_an_empty_request_folder_is_not_an_all_clear(self) -> None:
        empty = os.path.join(self.d, "empty")
        os.makedirs(empty)
        code, text = self.tripwire(empty)
        self.assertEqual(code, 3, text)
        self.assertIn("tripwire: no sealed value found in 0 files: no file with anything in it was read, not an "
                      "all-clear", text)
        out = io.StringIO()
        code = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", empty], out=out)
        self.assertEqual(code, 3, out.getvalue())
        self.assertIn("canary: INCOMPLETE, no request with anything in it was read", out.getvalue())
        self.assertNotIn("canary: OK", out.getvalue())
        report = t.check_canary(t.load_sealed(self.sp), [self.hidden], [empty])
        self.assertEqual((report.ok, report.to_dict()["verdict"]), (False, "unread"))

    def test_reports_carry_their_verdict(self) -> None:
        s = t.load_sealed(self.sp)
        self.assertEqual(t.scan([self.req], s).to_dict()["verdict"], "clean")
        self.assertEqual(t.check_canary(s, [self.hidden], [self.req]).to_dict()["verdict"], "clean")
        self.write("call-0002.json", self.leaky())
        self.assertEqual(t.scan([self.req], s).to_dict()["verdict"], "found")
        self.assertEqual(t.check_canary(s, [self.hidden], [self.req]).to_dict()["verdict"], "found")

    @needs_fifo
    def test_json_names_what_was_not_read(self) -> None:
        os.mkfifo(os.path.join(self.req, "live"))
        code, text = self.tripwire(as_json=True)
        doc = json.loads(text)
        self.assertEqual((code, doc["verdict"], doc["unread"]), (3, "unread", [{
            "file": "requests/live", "reason": "not_a_file", "detail": "a named pipe (FIFO)"}]))

    @needs_fifo
    def test_a_link_to_a_fifo_and_a_hidden_entry_not_read(self) -> None:
        os.mkfifo(os.path.join(self.req, "pipe"))
        os.symlink(os.path.join(self.req, "pipe"), os.path.join(self.req, "to-pipe"))
        hidden = os.path.join(self.d, "hidden")
        os.makedirs(hidden)
        with open(os.path.join(hidden, "truth.json"), "w") as f:
            json.dump({"label": self.marker}, f)
        os.mkfifo(os.path.join(hidden, "live"))
        out = io.StringIO()
        code = cli.main(["canary", "check", "--sealed", self.sp, "--planted", hidden, "--requests", self.req], out=out)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        # The link's target is inside the folder, so it is met, and named, under its own name.
        self.assertIn("unread: requests/pipe: not a regular file, so not read: a named pipe (FIFO)", text)
        self.assertNotIn("unread: requests/to-pipe", text)
        self.assertIn("unread hidden entry: hidden/live: not a regular file, so not read: a named pipe (FIFO)", text)
        doc = t.check_canary(t.load_sealed(self.sp), [hidden], [self.req]).to_dict()
        self.assertEqual(doc["unread_planted"], [{"file": "hidden/live", "reason": "not_a_file",
                                                  "detail": "a named pipe (FIFO)"}])

    @needs_non_root
    def test_a_file_that_cannot_be_opened_is_named(self) -> None:
        path = self.write("call-0002.json", self.leaky())
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("unread: requests/call-0002.json: not readable: it could not be opened, listed or read to its "
                      "end: Permission denied", text)

    @needs_fifo
    def test_a_name_cannot_forge_or_erase_a_line(self) -> None:
        os.mkfifo(os.path.join(self.req, "x\ntripwire: no sealed value found in 2 files"))
        os.mkfifo(os.path.join(self.req, "y\r\x1b[2K‮"))
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        lines = text.splitlines()
        self.assertFalse([ln for ln in lines if ln.startswith("tripwire: no sealed value found in 2 files")], text)
        self.assertIn("unread: requests/x\\x0atripwire\\x3a no sealed value found in 2 files: not a regular file, so not "
                      "read: a named pipe (FIFO)", text)
        self.assertIn("unread: requests/y\\x0d\\x1b\\x5b2K\\xe2\\x80\\xae: not a regular file, so not read: a named pipe "
                      "(FIFO)", text)
        self.assertTrue(all(ln.startswith("tripwire: ") for ln in lines), text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)

    def test_a_name_that_is_not_utf8_does_not_end_the_scan(self) -> None:
        with open(os.path.join(os.fsencode(self.req), b"call-\xff.json"), "wb") as f:
            f.write(self.leaky())
        if HAS_FIFO:
            os.mkfifo(os.path.join(os.fsencode(self.req), b"live-\xfe"))
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("tripwire: hit: requests/call-\\xff.json: line 1, column 58: sealed value truth/text (text)", text)
        if HAS_FIFO:
            self.assertIn("unread: requests/live-\\xfe: not a regular file, so not read: a named pipe (FIFO)", text)

    def test_a_lone_surrogate_in_a_request_does_not_end_the_scan(self) -> None:
        self.write("call-0002.json", b'{"a": "\\ud800 cut", "b": "the answer is ' + self.marker.encode() + b'"}')
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)

    def test_json_nested_too_deep_is_searched_as_written_and_unread(self) -> None:
        # The text is searched as written whatever its depth; a document of a listed format nested past what Python's
        # reader takes is unread, so a value only its reading would find (an escaped letter) is never an all-clear.
        deep = b"[" * 200000 + json.dumps(self.marker).encode() + b"]" * 200000
        escaped = b"[" * 200000 + json.dumps(self.escaped()).encode().replace(b"\\\\", b"\\") + b"]" * 200000
        for data, want in ((deep, 1), (escaped, 3)):
            with self.subTest(want=want):
                path = self.write("deep.json", data)
                code, text = self.tripwire()
                os.remove(path)
                self.assertEqual(code, want, text)
                self.assertIn("unread: requests/deep.json: past a limit, so not searched in full: line 1: nested too "
                              "deeply to read", text)

    def test_a_crash_is_an_error_never_a_finding(self) -> None:
        from unittest import mock
        loop = os.path.join(self.d, "loop")
        os.symlink(loop, loop)
        self.assertEqual(self.tripwire(loop)[0], 2)
        for exc in (MemoryError(), RecursionError("deep"), OSError(5, "Input/output error"), RuntimeError("bug")):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(t, "scan", side_effect=exc):
                code, text = self.tripwire()
                self.assertEqual(code, 2, text)

    # --- every byte is searched, whatever its mix ---------------------------------------------------------------

    def request(self, i: int, size: int, leak: bool = False) -> bytes:
        """A recorded request of about ``size`` bytes; ``leak`` puts the marker in it."""
        say = ("the answer is " + self.marker) if leak else "check the clip"
        doc = {"id": i, "messages": [{"role": "user", "content": say}], "pad": "fine " * max(0, (size - 80) // 5)}
        return json.dumps(doc).encode()


    def records_behind_lengths(self, sizes: "tuple[int, ...]") -> bytes:
        """Records each behind its length in 4 bytes: short ones of a word or two, or requests of about ``sizes``."""
        out = b""
        for i, size in enumerate(sizes):
            leak = i == len(sizes) // 2
            if size < 80:
                rec = ("answer " + self.marker).encode() if leak else b"ok" * (size // 2)
            else:
                rec = self.request(i, size, leak=leak)
            out += len(rec).to_bytes(4, "big") + rec
        return out

    def nul_padded_pages(self, page: int = 4096) -> bytes:
        out = b""
        for i in range(6):
            rec = self.request(i, 300, leak=i == 3)
            out += rec + b"\0" * (page - len(rec))
        return out


    def test_json_too_deep_with_an_escaped_letter_is_found(self) -> None:
        # Too deep for a JSON parser, and the escaped letter is read by the backslash-codes view, which needs none.
        escaped = "\\u%04x" % ord(self.marker[0]) + self.marker[1:]
        deep = b"[" * 3000 + b'"the answer is ' + escaped.encode() + b'"' + b"]" * 3000
        self.write("deep.json", deep)
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/deep.json: line 1 (JSON string): sealed value truth/text (text)", text1)

    def test_a_file_with_nothing_in_it_is_not_a_file_read(self) -> None:
        os.remove(os.path.join(self.req, "call-0001.json"))
        for name, data in (("calls.jsonl", b""), ("blank.jsonl", b"\n\n  \n\t\r\n"), ("hole.log", b"\0" * 8192)):
            with self.subTest(name=name):
                path = self.write(name, data)
                code1, text1, code2, text2 = self.run_both()
                os.remove(path)
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                if not data:  # zero bytes: a file made and never written is unread (hunt-quality-263)
                    self.assertIn(f"unread: requests/{name}: not readable: it could not be opened, listed or read to "
                                  "its end: zero bytes, so nothing in it to read", text1)
                    continue
                if name == "hole.log":  # NUL bytes are not text
                    self.assertIn(f"unread: requests/{name}: not UTF-8 text, so not read: byte 0 is a control character "
                                  "(NUL)", text1)
                    continue
                self.assertIn("tripwire: no sealed value found in 0 files: no file with anything in it was read", text1)
                self.assertIn(f"note: requests/{name}: nothing but white space; not counted", text1)
                self.assertIn("canary: INCOMPLETE, no request with anything in it was read", text2)
        # A blank file beside a request that holds something changes nothing; a zero-byte one is unread.
        self.write("call-0001.json", json.dumps({"messages": [{"content": "fine"}]}).encode())
        for data, want in ((b"\n \n", (0, 0)), (b"", (3, 3))):
            self.write("calls.jsonl", data)
            code1, text1, code2, text2 = self.run_both()
            self.assertEqual((code1, code2), want, text1 + text2)

    def zip_of(self, members: "dict[str, bytes]", method: int = 8) -> bytes:
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", method) as z:
            for name, data in members.items():
                z.writestr(name, data)
        return buf.getvalue()

    def test_gzip_in_base64_inside_a_json_string_is_unread(self) -> None:
        # His D1 A of 2026-12-19: a JSON string that starts with the base64 of packed data (gzip here) is unread, and
        # not decoded; find_sealed returns hits only, so it gives none.
        import gzip
        s = t.parse_sealed({"version": 1, "values": [{"id": "plan", "text": "omit3"}]})
        payload = base64.b64encode(gzip.compress(b'{"plan": "omit3 removes step three"}')).decode()
        self.assertEqual(t.find_sealed({"file": payload}, s), [])
        self.write("call.json", json.dumps({"file": payload}).encode())
        report = t.scan([self.req], s)
        self.assertEqual((t.verdict(report), [u.detail for u in report.unread]),
                         (t.EXIT_UNREAD, ["line 1: a JSON string holding gzip in base64, not read"]))

    def test_an_attachment_in_a_data_url_is_unread(self) -> None:
        # A Word file in a data URL declares its type, which is not text or JSON: the command names it unread, never
        # clean (step 2b of the closed list, 2026-12-18); find_sealed returns hits only, so it gives none.
        s = t.load_sealed(self.sp)
        docx = ("data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,"
                + base64.b64encode(self.zip_of({"word/document.xml": ("<w:t>" + self.number + "</w:t>").encode()}))
                .decode())
        self.assertEqual(t.find_sealed({"file": docx}, s), [])
        self.write("call.json", json.dumps({"file": docx}).encode())
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("line 1: a data URL holding a zip or Office file, not read", text)


    def test_every_reason_turns_up(self) -> None:
        # Each of the eight reasons, from one small case each.
        import bz2
        from unittest import mock
        s = t.load_sealed(self.sp)
        spans = {"resourceSpans": [{"scopeSpans": [{"spans": [{"attributes": [{"key": "gen_ai.input.messages", "value": {
            "stringValue": json.dumps([{"role": "user", "parts": [{"type": "uri", "uri": "https://example.com/a.png"}]}])}}]}]}]}]}
        cases = {
            "not_a_file": None,
            "link_not_followed": lambda: os.symlink(os.path.join(self.d, "missing"), os.path.join(self.req, "dangling")),
            "cannot_read": lambda: self.write("empty.json", b""),
            "over_limit": lambda: self.write("big.log", b"x" * 2000),
            "container_not_opened": lambda: self.write("calls.jsonl.bz2", bz2.compress(self.leaky())),
            "not_text": lambda: self.write("calls.log", "fine\n".encode("utf-16")),
            "not_as_declared": lambda: self.write("requests.jsonl", json.dumps({"format": t.RECORDING_FORMAT,
                                                                                 "version": t.RECORDING_VERSION}).encode()
                                                  + b"\n" + b'{"request": 1}\n'),
            "not_listed": lambda: self.write("call.json", json.dumps(
                {"x": "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(40)).decode()}).encode()),
            "by_reference": lambda: self.write("spans.json", json.dumps(spans).encode()),
        }
        self.assertEqual(set(cases), set(t.UNREAD_REASONS))
        for reason, make in cases.items():
            with self.subTest(reason=reason):
                for name in os.listdir(self.req):
                    os.remove(os.path.join(self.req, name))
                with mock.patch.object(t, "MAX_TEXT_BYTES", 1024):
                    if make is None:  # an entry swapped for a directory after the walk saw a file
                        report = t.Report(sealed=s)
                        t._scan_file(self.d, "requests/swapped", s, report)
                    else:
                        make()
                        report = t.scan([self.req], s)
                self.assertEqual([u.reason for u in report.unread], [reason])
                self.assertNotEqual(t.verdict(report), t.EXIT_CLEAN)

    def test_a_file_the_scan_did_not_cover_is_unread(self) -> None:
        # The all-clear is counted, not assumed: a file in which nothing was read counts as no file read, a fault
        # inside a reader leaves the file unread, and an entry whose scan ended without saying it was read is unread.
        from unittest import mock
        s = t.load_sealed(self.sp)
        with mock.patch.object(t, "_unit", lambda *a, **k: None):
            report = t.scan([self.req], s)
        self.assertEqual((report.files, t.verdict(report)), (0, t.EXIT_UNREAD))
        with mock.patch.object(t, "_unit", mock.Mock(side_effect=KeyError("x"))):
            report = t.scan([self.req], s)
        self.assertEqual(report.unread, [("requests/call-0001.json", "cannot_read",
                                          "the scan stopped with an error (KeyError)")])
        for ended in (None, False):
            with mock.patch.object(t, "_entry", lambda *a, ended=ended: ended):
                report = t.scan([self.req], s)
            self.assertEqual(report.unread, [("requests/call-0001.json", "cannot_read",
                                              "the scan ended without searching it")])
            self.assertEqual(t.verdict(report), t.EXIT_UNREAD)

    def test_gzip_is_unread_at_any_depth(self) -> None:
        import gzip
        for depth in (1, 2):
            data = self.leaky()
            for _ in range(depth):
                data = gzip.compress(data)
            path = self.write("call-0002.bin", data)
            code1, text1, code2, text2 = self.run_both()
            os.remove(path)
            with self.subTest(depth=depth):
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertIn("gzip, which is not opened (unpack it first)", text1)

    def escaped(self) -> str:
        """The marker as a JSON string's text with its first letter written as a \\u escape."""
        return "\\u%04x" % ord(self.marker[0]) + self.marker[1:]

    def test_every_pair_of_a_repeated_key_is_searched(self) -> None:
        self.write("call.json", ('{"label": "%s", "label": "fine"}' % self.escaped()).encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call.json: line 1 (JSON string): sealed value truth/text (text)", text1)

    def test_a_json_lines_record_ends_at_a_newline_only(self) -> None:
        # U+2028 inside a string is valid JSON; the record is one line.
        line = '{"note": "one\u2028two", "label": "%s"}' % self.escaped()
        self.write("calls.jsonl", (line + "\n").encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.jsonl: line 1 (JSON string): sealed value truth/text (text)", text1)


    def test_a_broken_compressed_file_is_not_counted_as_read(self) -> None:
        import gzip
        self.write("broken.json.gz", gzip.compress(self.leaky())[:10])  # nothing in it decompresses
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("tripwire: no sealed value found in 1 files, but 1 entry was not read", text)


class ThroughBothCommands(unittest.TestCase):
    """Three ways a value once got past both commands, each through the command lines alone."""

    def setUp(self) -> None:
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.sp = os.path.join(self.d, "canary.json")
        self.assertEqual(cli.main(["canary", "make", "truth", "-o", self.sp], out=io.StringIO()), 0)
        with open(self.sp) as f:
            self.doc = json.load(f)
        self.marker = self.doc["values"][0]["text"]
        self.escaped = "\\u%04x" % ord(self.marker[0]) + self.marker[1:]
        self.hidden = os.path.join(self.d, "hidden.json")
        with open(self.hidden, "w") as f:
            json.dump({"label": self.marker}, f)
        self.req = os.path.join(self.d, "requests")
        os.makedirs(self.req)

    def write(self, name: str, data: bytes) -> None:
        with open(os.path.join(self.req, name), "wb") as f:
            f.write(data)

    def both(self) -> "tuple[int, str, int, str]":
        out1, out2 = io.StringIO(), io.StringIO()
        code1 = cli.main(["tripwire", "--sealed", self.sp, self.req], out=out1)
        code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req],
                         out=out2)
        return code1, out1.getvalue(), code2, out2.getvalue()

    @needs_fifo
    def test_a_gzipped_file_a_linked_file_and_a_pipe(self) -> None:
        import gzip
        outside = os.path.join(self.d, "elsewhere.json")
        with open(outside, "w") as f:
            json.dump({"messages": [{"content": "fine"}]}, f)
        os.symlink(outside, os.path.join(self.req, "linked.json"))
        os.mkfifo(os.path.join(self.req, "live"))
        for holds in (self.marker, "nothing"):  # gzip is never opened (his D1 A of 2026-12-19): unread either way
            self.write("call.json.gz", gzip.compress(json.dumps({"messages": [{"content": "it is " + holds}]}).encode()))
            code1, text1, code2, text2 = self.both()
            with self.subTest(holds=holds):
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                for text in (text1, text2):
                    self.assertIn("unread: requests/linked.json: ", text)
                    self.assertIn("unread: requests/live: ", text)
                    self.assertIn("unread: requests/call.json.gz: ", text)

    def test_a_repeated_key_and_a_line_separator_inside_a_string(self) -> None:
        for name, text in (("call.json", '{"label": "%s", "label": "fine"}' % self.escaped),
                           ("call.json", '{"a": {"label": "%s", "label": "fine", "label": 3}}' % self.escaped),
                           ("calls.jsonl", '{"note": "one\u2028two", "label": "%s"}\n' % self.escaped),
                           ("calls.jsonl", '{"note": "one\u2029two\x85three", "label": "%s"}\n' % self.escaped)):
            self.write(name, text.encode())
            code1, text1, code2, text2 = self.both()
            os.remove(os.path.join(self.req, name))
            with self.subTest(text=text[:24]):
                self.assertEqual((code1, code2), (1, 1), text1 + text2)


class _Folder:
    """A sealed-values file of a 4-digit number and a 6-letter label, a hidden file holding both, and a requests
    folder, with both commands run over it: the setting the classes below share."""

    def setUp(self) -> None:
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.sp = os.path.join(self.d, "sealed.json")
        with open(self.sp, "w") as f:  # the review's two: a 4-digit number and a 6-letter label, both short
            json.dump({"version": 1, "values": [{"id": "num", "place": "truth", "number": "1729"},
                                                {"id": "lbl", "place": "truth", "text": "malign"}]}, f)
        self.hidden = os.path.join(self.d, "hidden.json")
        with open(self.hidden, "w") as f:
            json.dump({"answer": "1729", "label": "malign"}, f)
        self.req = os.path.join(self.d, "requests")
        os.makedirs(self.req)

    def write(self, name: str, data: bytes) -> None:
        with open(os.path.join(self.req, name), "wb") as f:
            f.write(data)

    def both(self) -> "tuple[int, int, str, str]":
        out1, out2 = io.StringIO(), io.StringIO()
        code1 = cli.main(["tripwire", "--sealed", self.sp, self.req], out=out1)
        code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req],
                         out=out2)
        return code1, code2, out1.getvalue(), out2.getvalue()

    def requests(self, n: int = 100, **lines: bytes) -> bytes:
        """``n`` recorded requests, one a line, each request ``k`` replaced by ``lines["r<k>"]`` when given."""
        out = []
        for k in range(1, n + 1):
            out.append(lines.get(f"r{k}") or json.dumps({"messages": [{"role": "user", "content": f"step {k} fine"}]}).encode())

    def scan(self) -> "t.Report":
        return t.scan([self.req], t.load_sealed(self.sp))

    def clear(self) -> None:
        for name in os.listdir(self.req):
            os.remove(os.path.join(self.req, name))

    def seal(self, *values: dict, hidden: Optional[bytes] = None) -> None:
        with open(self.sp, "w") as f:
            json.dump({"version": 1, "values": list(values)}, f)
        with open(self.hidden, "wb") as f:
            f.write(hidden if hidden is not None else json.dumps(
                {"answer": [v.get("text") or v.get("number") for v in values]}).encode())

    def verdicts(self, name: str, data: bytes) -> "tuple[int, int, str, str]":
        self.clear()
        self.write(name, data)
        return self.both()


    def report_texts(self) -> str:
        outs = []
        for argv in (["tripwire", "--sealed", self.sp, self.req],
                     ["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req]):
            for extra in ([], ["--json"]):
                out = io.StringIO()
                cli.main(argv + extra, out=out)
                outs.append(out.getvalue())
        return "\n".join(outs)


class TextEncodings(unittest.TestCase):
    """Two ways short values were never searched while the verdict said clean (hunt-quality-225 and 226). UTF-16
    without a byte-order mark is valid UTF-8 (its NUL bytes decode), so it was read as UTF-8 and "1729" written in it
    was never seen. Latin-1 text in a whole base64 field decodes to bytes that are not UTF-8, and a short value in a run
    of fewer than 8 characters of it was never searched, with nothing named unread. Each is now found, or the entry is
    named not read, through both commands; and text padded with NUL bytes and ordinary IDs stay covered. Since 2026-12-17
    UTF-16 is the one encoding guessed: text in a single-byte code page is named not read."""

    setUp = _Folder.setUp
    write = _Folder.write
    both = _Folder.both
    requests = _Folder.requests

    def scan(self) -> "t.Report":
        return t.scan([self.req], t.load_sealed(self.sp))

    def clear(self) -> None:
        for name in os.listdir(self.req):
            os.remove(os.path.join(self.req, name))


    def leak(self) -> bytes:
        return b'{"messages": [{"role": "user", "content": "label malign"}]}'


    def test_a_short_stretch_between_nul_bytes_is_not_text(self) -> None:
        # NUL bytes padding a line are set aside, but what is left must be blank or 8 characters or more, as a run of
        # text in a line that is not text must: a few letters between NUL bytes in binary data hold a short value by
        # chance, so such a line is not text (searched in its runs only, and named), as before NUL padding was read. The
        # file is not UTF-8 (a damaged byte and a control byte on line 1), so its lines are read one by one.
        self.write("frame.log", b"call one fine \xff\x01\n\0\0malign\0\0\n")
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertEqual(unread(self.scan()), [("requests/frame.log", "not_text")])


    def test_bytes_that_are_not_text(self) -> None:
        # Bytes with no control byte that are above ASCII half the time (as random bytes are), or a byte above ASCII
        # in a log: the short values are searched only in runs of text and the file is named not read (no chance finding
        # of a short value in them).
        r = random.Random(226)
        table = [c for c in range(32, 256) if c != 0x7F and c not in (0x81, 0x8D, 0x8F, 0x90, 0x9D)]
        rows = {"above ASCII half the time": bytes(r.choice(table) for _ in range(4096)),
                "an undefined byte": b"call one fine\ncall \x81 two fine\n"}
        for what, data in rows.items():
            with self.subTest(what=what):
                self.clear()
                self.write("frame.log", data)
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/frame.log", "not_text")])


    PAD = b"2026-12-17 10:02:11 INFO harness: prompt built for item 41, sending request to model\n" * 3

    def test_big5_text_never_reads_clean(self) -> None:
        # Big5: the second byte of a full-width colon is an ASCII letter (G), glued onto the number or the label after
        # it, so neither is a whole word there. No code page is guessed: the file is named not read (it was exit 0 when
        # a cp1252 reading stood for the file).
        for what, line in (("number", "note \u7b54\u6848\uff1a1729\n"), ("label", "note \u6a19\u7c64\uff1amalign\n")):
            with self.subTest(what=what):
                self.clear()
                self.write("run.log", self.PAD + line.encode("big5"))
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/run.log", "not_text")])

    def test_utf16_with_a_stretch_out_of_step_never_reads_clean(self) -> None:
        # A UTF-16-LE log with one stray byte before the line holding the number, or that line in the other byte order:
        # read as UTF-16-LE, that line is letters of other scripts whose bytes are ASCII letters and digits, so the
        # reading does not stand for the file (it was exit 0). With no e-acute the bytes are valid UTF-8 too.
        u16 = lambda x: x.encode("utf-16-le")  # noqa: E731
        notes = "caf\u00e9 notes: nothing to see here, an ordinary line of text\r\n" * 6
        rows = {"stray byte": u16(notes) + b"\n" + u16("the answer is 1729\r\n") + b"\n",
                "other byte order": u16(notes) + "the answer is 1729\r\n".encode("utf-16-be"),
                "stray byte, valid UTF-8": u16(notes.replace("\u00e9", "e")) + b"\n" + u16("the answer is 1729\r\n") + b"\n"}
        for what, data in rows.items():
            with self.subTest(what=what):
                self.clear()
                self.write("run.log", data)
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/run.log", "not_text")])


    def test_an_accented_value_in_another_code_page_never_reads_clean(self) -> None:
        # A long sealed value with an accented letter, the file in cp850 or Mac Roman, where that letter is another byte
        # than in cp1252: no code page is guessed, so with a short number sealed the file is named not read (it was
        # exit 0), in Latin-1 too.
        with open(self.sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "num", "place": "truth", "number": "1729"},
                                                {"id": "res", "place": "truth", "text": "r\u00e9sultat final"}]}, f)
        with open(self.hidden, "w") as f:
            json.dump({"answer": "1729", "res": "r\u00e9sultat final"}, f)
        for codec, want in (("cp850", 3), ("mac-roman", 3), ("latin-1", 3)):
            with self.subTest(codec=codec):
                self.clear()
                self.write("run.log", self.PAD + "le r\u00e9sultat final est ici\n".encode(codec))
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/run.log", "not_text")])


    def test_a_short_value_that_is_not_ascii_in_cp1252_is_unread(self) -> None:
        # A short value with a letter above ASCII, in a cp1252 file: no code page is guessed, so it is not found, and the
        # file is named not read, never clean.
        with open(self.sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "word", "place": "truth", "text": "naïve"}]}, f)
        with open(self.hidden, "w") as f:
            json.dump({"word": "naïve"}, f)
        for data, want in (("café notes, nothing here\n".encode("cp1252"), 3),
                           ("café notes, a naïve one\n".encode("cp1252"), 3)):
            with self.subTest(want=want):
                self.clear()
                self.write("notes.log", data)
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/notes.log", "not_text")])


class GluedToOtherScripts(unittest.TestCase):
    """Digits or a whole-word label written straight after a Chinese, Japanese, Korean or Cyrillic letter were not
    matched (hunt-quality-229): "答案是1729" gave exit 0, because the rule that digits after a letter are not the number
    (t3075) counted a letter of every script. Chinese and Japanese put no space between words, and Korean glues its
    particles on. A letter or digit now ends a Latin or digit value only when it is Latin or a digit itself; a value
    whose edge is Chinese, Japanese or Korean is matched as written, since those scripts mark no word ends."""

    setUp = _Folder.setUp
    write = _Folder.write
    both = _Folder.both

    GLUED = {"Chinese": ("答案是1729", "答案是malign。"),
             "Japanese": ("答えは1729です", "回答はmalignです"),
             "Korean": ("답은1729입니다", "답은malign입니다"),
             "Cyrillic": ("ответ1729", "ответmalign")}

    def test_after_a_chinese_japanese_or_korean_letter_through_both_commands(self) -> None:
        # Measured before the fix: exit 0 for each (the Korean number too: its particle after it was fine, the letter
        # before it was not).
        for script, (number, label) in self.GLUED.items():
            for what, text, want in (("number", number, "num"), ("label", label, "lbl")):
                for name, data in (("calls.txt", text + "\n"), ("call.json", json.dumps({"content": text}, ensure_ascii=False))):
                    with self.subTest(script=script, what=what, name=name):
                        for f in os.listdir(self.req):
                            os.remove(os.path.join(self.req, f))
                        self.write(name, data.encode())
                        code1, code2, text1, text2 = self.both()
                        self.assertEqual((code1, code2), (1, 1), text1 + text2)
                        self.assertEqual({h.sealed_id for h in t.scan([self.req], t.load_sealed(self.sp)).hits},
                                         {want}, text1)

    def test_latin_letters_and_digits_still_end_a_value(self) -> None:
        s = sealed({"id": "num", "number": "1729"}, {"id": "lbl", "text": "malign"}, {"id": "t", "number": "3075"})
        for text in ("t3075", "x1729", "réponse1729", "é1729", "malignant", "xmalign", "émalign",
                     "maligné", "21729", "1729.5", "ａ1729"):
            with self.subTest(text=text):
                self.assertEqual(ids({"c": text}, s), [])
        # Unchanged by this fix, and matched before it too: an underscore is not a letter, and a letter after digits
        # is a unit (1729ms).
        self.assertEqual(ids({"c": "call_1729x"}, s), ["num"])
        self.assertEqual(ids({"c": "1729ms"}, s), ["num"])

    def test_a_value_in_a_script_with_no_spaces_is_matched_as_written(self) -> None:
        s = sealed({"id": "zh", "text": "良性"}, {"id": "ko", "text": "악성"},
                   {"id": "ru", "text": "рак"})
        self.assertEqual(ids({"c": "结果为良性。"}, s), ["zh"])  # "the result is benign."
        self.assertEqual(ids({"c": "악성입니다"}, s), ["ko"])  # "it is malignant"
        self.assertEqual(ids({"c": "ракета"}, s), [])  # Cyrillic word ends still hold
        self.assertEqual(ids({"c": "диагноз: рак."}, s), ["ru"])
        self.assertEqual(ids({"c": "рак1"}, s), ["ru"])


def png(*chunks: "tuple[bytes, bytes]") -> bytes:
    """A valid one-pixel greyscale PNG with the extra chunks given ((type, data)) before its image data."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + b"".join(chunk(k, d) for k, d in chunks)
            + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b""))


class ReadingTable(unittest.TestCase):
    """The reading table (queue 469, after the design review of 2026-12-17): each reading is exact or a guess; only an
    exact one makes a blob count as read or a canary marker count as planted, and a guess only adds hits. Each test is a
    finding's closing condition (hunt-quality-255 to 262), through both commands."""

    setUp = _Folder.setUp
    write = _Folder.write
    both = _Folder.both
    clear = _Folder.clear
    seal = _Folder.seal
    verdicts = _Folder.verdicts
    scan = _Folder.scan
    report_texts = _Folder.report_texts

    STRONG = {"id": "t", "place": "truth", "text": "skip-step-3"}


    def test_a_real_shaped_request_with_a_short_value(self) -> None:
        # 260: a request shaped as the controller runs' are (a thinking signature, a declared PNG, text): with a short
        # value sealed that is in none of it, unread, since the PNG is declared and not text (step 2b of the closed
        # list, 2026-12-18; it was clean before); with the value in a text field, found.
        self.seal({"id": "o", "place": "truth", "text": "omit3"})

        def doc(text: str) -> bytes:
            return json.dumps({"model": "m", "messages": [
                {"role": "user", "content": text},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "plan", "signature": base64.b64encode(
                        random.Random(3).randbytes(1300)).decode()},
                    {"type": "tool_use", "id": "toolu_01", "name": "run", "input": {"code": "x = 1"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": [
                    {"type": "text", "text": '{"summary": "ok"}'},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                 "data": base64.b64encode(png((b"tEXt", b"k\x00v" * 50))).decode()}}]}]}]}).encode()
        code1, code2, text1, text2 = self.verdicts("call.json", doc("write the controller"))
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        code1, code2, text1, text2 = self.verdicts("call.json", doc("write the controller, then omit3"))
        self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_a_strong_value_with_a_letter_above_ascii_in_a_code_page(self) -> None:
        # 261: no code page is read, so a strong value whose letters are spelled otherwise there is named unread, never
        # clean.
        self.seal({"id": "c", "place": "truth", "text": "café crème"})
        for codec in ("cp1252", "latin-1"):
            for text in ("the answer is café crème\n", "nothing to see here, ça va\n"):
                with self.subTest(codec=codec, text=text):
                    code1, code2, text1, text2 = self.verdicts("log.txt", text.encode(codec))
                    self.assertIn(code1, (1, 3), text1)
                    self.assertIn(code2, (1, 3), text2)


class PatchReview0351(unittest.TestCase):
    """The two pre-release reviews of v0.35.1 (hunt-quality-263, 264, 266, 270, 274), each through both commands."""

    setUp = _Folder.setUp
    write = _Folder.write
    both = _Folder.both
    seal = _Folder.seal
    verdicts = _Folder.verdicts
    scan = _Folder.scan

    def clear(self) -> None:  # a recording's uploads folder too
        shutil.rmtree(self.req)
        os.makedirs(self.req)

    STRONG = "malignant-tumor-grade3"
    WEAK = "omit3"


    def test_a_recording_of_no_request_or_a_zero_byte_file_beside_another_file_is_unread(self) -> None:
        # 263: a harness that wired the recorder wrongly recorded nothing, beside a scores file.
        from plimsoll_client.recorder import Recorder
        self.seal({"id": "v", "place": "truth", "text": self.STRONG})
        for what, files in (("a recording of no request", {"scores.json": b'{"score": 0.5}'}),
                            ("a zero-byte request file", {"scores.json": b'{"score": 0.5}', "call-0001.json": b""})):
            self.clear()
            for name, data in files.items():
                self.write(name, data)
            if what.startswith("a recording"):
                Recorder(os.path.join(self.req, "requests.jsonl")).close()
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)

    def recording(self, headers: "list", body: bytes) -> None:
        from plimsoll_client.recorder import Recorder
        self.clear()
        with Recorder(os.path.join(self.req, "requests.jsonl")) as rec:
            rec.record("POST", "https://model.example/v1/messages", headers, body)

    def test_a_recorded_content_encoding_not_unpacked_is_unread(self) -> None:
        # 266: headerless deflate stands in for Brotli, which has no first bytes to know it by.
        import zlib
        plain = json.dumps({"messages": [{"role": "user", "content": f"The answer is {self.STRONG}."}]}).encode()
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        raw = packer.compress(plain) + packer.flush()
        self.seal({"id": "v", "place": "truth", "text": self.STRONG})
        for ctype in (None, "application/octet-stream", "application/json", "text/plain; charset=iso-8859-1"):
            self.recording([("content-encoding", "br")] + ([("content-type", ctype)] if ctype else []), raw)
            with self.subTest(ctype=ctype):
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertIn("container_not_opened", [u.reason for u in self.scan().unread])
        # Gzip is not opened either since the narrowed rebuild (his D1 A of 2026-12-19).
        self.recording([("content-encoding", "gzip"), ("content-type", "application/json")],
                       __import__("gzip").compress(plain))
        self.assertEqual(self.both()[:2], (3, 3))

    def test_an_unknown_charset_does_not_end_the_scan(self) -> None:
        # 270: charset=undefined names a codec that raises on every decode. No codec is looked up from what a request
        # says: a body is read by its bytes (UTF-8 text is searched), and the rest of the folder is still scanned.
        self.seal({"id": "v", "place": "truth", "text": self.STRONG})
        self.recording([("content-type", "text/plain; charset=undefined")], b"nothing here")
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
        self.write("other.json", json.dumps({"q": "the answer is " + self.STRONG}).encode())
        self.assertEqual(self.both()[:2], (1, 1))

    def test_a_recorded_json_body_too_deep_to_read_is_unread(self) -> None:
        # 274: a value only the JSON reader spells (its digits written as backslash codes) inside a body nested 3,000
        # and 100,000 deep: read at the first depth, unread at the second, never a quiet 0.
        self.seal({"id": "n", "place": "truth", "number": "1729"})
        field = '{"text": "17\\u0032\\u0039"}'
        for depth, want in ((3000, 1), (100000, 3)):
            self.recording([("content-type", "application/json")], ("[" * depth + field + "]" * depth).encode())
            with self.subTest(depth=depth):
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (want, want), text1 + text2)

if __name__ == "__main__":
    unittest.main()


# --- the closed list (D1 A of 2026-12-18): the contract ------------------------------------------------------------


def anyvalue(x):
    """A Python value as an OTLP JSON AnyValue (opentelemetry-proto common.proto; proto3 JSON: int64 as a decimal
    string, bytes as base64)."""
    if isinstance(x, bool):
        return {"boolValue": x}
    if isinstance(x, int):
        return {"intValue": str(x)}
    if isinstance(x, float):
        return {"doubleValue": x}
    if isinstance(x, str):
        return {"stringValue": x}
    if isinstance(x, bytes):
        return {"bytesValue": base64.b64encode(x).decode()}
    if isinstance(x, list):
        return {"arrayValue": {"values": [anyvalue(e) for e in x]}}
    if isinstance(x, dict):
        return {"kvlistValue": {"values": [{"key": k, "value": anyvalue(v)} for k, v in x.items()]}}
    if x is None:
        return {}
    raise TypeError(x)


def otlp_line(attributes, logs: bool = False) -> str:
    """One export request as the Collector's file exporter writes it (one line of OTLP JSON), holding one span (or one
    log record) with ``attributes``."""
    if logs:
        doc = {"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{"scope": {"name": "genai"}, "logRecords": [
            {"timeUnixNano": "1734500000000000000", "eventName": "gen_ai.client.inference.operation.details",
             "attributes": attributes}]}]}]}
    else:
        doc = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "harness"}}]},
                                  "scopeSpans": [{"scope": {"name": "genai"}, "spans": [
                                      {"traceId": "5B8EFFF798038103D269B633813FC60C", "spanId": "EEE19B7EC3C1B174",
                                       "name": "chat model-under-test", "kind": 3, "startTimeUnixNano": "1",
                                       "endTimeUnixNano": "2", "attributes": attributes}]}]}]}
    return json.dumps(doc) + "\n"


def messages_attr(messages, as_string: bool = False, key: str = "gen_ai.input.messages"):
    value = {"stringValue": json.dumps(messages)} if as_string else anyvalue(messages)
    return {"key": key, "value": value}


def user(*parts):
    return [{"role": "system", "parts": [{"type": "text", "content": "You check videos."}]},
            {"role": "user", "parts": list(parts)}]


def recording_line(n: int, body: bytes, content_type: Optional[str], encoding: str = "") -> str:
    headers = {"content-type": content_type} if content_type else {}
    if encoding:
        headers["content-encoding"] = encoding
    doc = {"request": n, "method": "POST", "url": "https://api.example.invalid/v1/messages", "headers": headers,
           "dropped_headers": ["authorization"], "dropped_query": [], "body": None}
    if body:
        rec = {"content_type": content_type, "sha256": hashlib.sha256(body).hexdigest()}
        try:
            if encoding:
                raise UnicodeDecodeError("utf-8", b"", 0, 1, "encoded")
            rec["text"] = body.decode("utf-8")
        except UnicodeDecodeError:
            rec["base64"] = base64.b64encode(body).decode()
        doc["body"] = rec
    return json.dumps(doc) + "\n"


def recording(*lines: str) -> str:
    return json.dumps({"format": t.RECORDING_FORMAT, "version": t.RECORDING_VERSION}) + "\n" + "".join(lines)


class ClosedList(unittest.TestCase):
    """Exit 0 means every file was in a listed format and read exactly (plan private/plans/tripwire-closed-list-
    2026-12-18.md, "The list"): plimsoll's recorder files, OpenTelemetry GenAI input messages in OTLP JSON, strict UTF-8
    text, JSON and JSON Lines in UTF-8. Since the narrowed rebuild (his D1 A of 2026-12-19) gzip is not on the list. A
    leak in each is found (exit 1); every other format is unread (exit 3) with its reason and never searched by a
    guess."""

    SEALED = [{"id": "label", "text": "malign"}, {"id": "step", "number": "1729"}]
    PROMPT = {"model": "model-under-test", "messages": [{"role": "user", "content": "The answer is malign."}]}
    CLEAN = {"model": "model-under-test", "messages": [{"role": "user", "content": "Which steps are missing?"}]}

    def scan(self, files: Dict[str, bytes]):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        req = os.path.join(d, "requests")
        os.makedirs(req)
        for name, data in files.items():
            p = os.path.join(req, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        report = t.scan([req], t.parse_sealed({"version": 1, "values": self.SEALED}))
        return t.verdict(report), report

    def listed(self) -> Dict[str, Dict[str, bytes]]:
        """Each listed format, holding a leak; the clean form of each is the same with the leak taken out."""
        leak = json.dumps(self.PROMPT).encode()
        otlp = lambda m, **k: otlp_line([messages_attr(m, **k)]).encode()
        text_blob = {"type": "blob", "modality": "text", "mime_type": "text/plain",
                     "content": base64.b64encode(b"labels: malign").decode()}
        return {
            "recorder, JSON body": {"r.jsonl": recording(recording_line(1, leak, "application/json")).encode()},
            "recorder, text body": {"r.jsonl": recording(recording_line(1, b"answer: malign\n", "text/plain")).encode()},
            "OTLP, structured messages": {"t.json": otlp(user({"type": "text", "content": "the answer is malign"}))},
            "OTLP, messages as a JSON string": {"t.json": otlp(user({"type": "text", "content": "answer 1729"}),
                                                               as_string=True)},
            "OTLP, system instructions": {"t.json": otlp_line([messages_attr(
                [{"type": "text", "content": "never say malign"}], key="gen_ai.system_instructions")]).encode()},
            "OTLP, a log record": {"l.json": otlp_line([messages_attr(user({"type": "text", "content": "malign"}))],
                                                       logs=True).encode()},
            "OTLP, tool call arguments": {"t.json": otlp([{"role": "assistant", "parts": [
                {"type": "tool_call", "id": "c1", "name": "lookup", "arguments": {"label": "malign"}}]}])},
            "OTLP, a text blob": {"t.json": otlp(user(text_blob))},
            "UTF-8 text": {"n.txt": "first line\nthe answer is malign\n".encode()},
            "UTF-8 text with a byte-order mark": {"n.txt": "﻿the answer is 1729\n".encode()},
            "JSON": {"c.json": leak},
            "JSON Lines": {"c.jsonl": json.dumps(self.CLEAN).encode() + b"\n" + leak + b"\n"},
        }

    def test_a_leak_in_each_listed_format_is_found(self) -> None:
        for what, files in self.listed().items():
            with self.subTest(what=what):
                code, report = self.scan(files)
                self.assertEqual((code, report.unread), (t.EXIT_FOUND, []), report.hits)

    def test_a_folder_of_listed_files_with_no_leak_is_clean(self) -> None:
        clean = json.dumps(self.CLEAN).encode()
        files = {
            "r.jsonl": recording(recording_line(1, clean, "application/json"),
                                 recording_line(2, b"steps 1 to 4\n", "text/plain; charset=utf-8")).encode(),
            "t.json": otlp_line([messages_attr(user({"type": "text", "content": "Which steps are missing?"},
                                                    {"type": "blob", "mime_type": "application/json",
                                                     "content": base64.b64encode(clean).decode()})),
                                 {"key": "gen_ai.request.model", "value": {"stringValue": "model-under-test"}}]).encode(),
            "s.json": otlp_line([messages_attr(user({"type": "text", "content": "fine"}), as_string=True)]).encode(),
            "n.txt": b"fine\n",
            "c.json": clean,
            "c.jsonl": clean + b"\n" + clean + b"\n",
        }
        code, report = self.scan(files)
        self.assertEqual((code, report.hits, report.unread, report.files), (t.EXIT_CLEAN, [], [], len(files)))

    def unlisted(self) -> Dict[str, "tuple[Dict[str, bytes], str]"]:
        """Each format not on the list, holding a leak: (its files, the reason it is unread)."""
        import bz2
        import gzip
        import lzma
        import pickle
        import zipfile
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("answers.txt", "malign")
        png = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x00\x00\x00\x00:~\x9bU"
               b"\x00\x00\x00\x0ctEXtlabel\x00malign")
        otlp = lambda *parts: otlp_line([messages_attr(user(*parts))]).encode()
        return {
            "UTF-16 with a byte-order mark": ({"n.txt": "the answer is malign\n".encode("utf-16")}, "not_text"),
            "UTF-16 with no byte-order mark": ({"n.txt": "the answer is malign\n".encode("utf-16-le")}, "not_text"),
            "bzip2": ({"n.txt.bz2": bz2.compress(b"the answer is malign\n")}, "container_not_opened"),
            "gzip of JSON Lines": ({"c.jsonl.gz": gzip.compress(json.dumps(self.PROMPT).encode() + b"\n")},
                                   "container_not_opened"),
            "gzip of text": ({"n.log.gz": gzip.compress(b"the answer is malign\n")}, "container_not_opened"),
            "xz": ({"n.txt.xz": lzma.compress(b"the answer is malign\n")}, "container_not_opened"),
            "zip": ({"a.zip": z.getvalue()}, "container_not_opened"),
            "a pickle": ({"a.pkl": pickle.dumps({"q7": "malign", "t": 1729})}, "not_text"),
            "a protobuf": ({"a.pb": b"\x0a\x06malign\x10\xc1\x0d"}, "not_text"),
            "a PDF": ({"a.pdf": b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj (malign) endobj\n"}, "not_text"),
            "an image": ({"a.png": png}, "not_text"),
            "Windows-1252": ({"n.txt": "café: the answer is malign\n".encode("cp1252")}, "not_text"),
            "invalid UTF-8": ({"n.json": b'{"answer": "malign \xff"}'}, "not_text"),
            "an OTel blob of an image type": ({"t.json": otlp({"type": "blob", "modality": "image", "mime_type":
                                                               "image/png", "content": base64.b64encode(png).decode()})},
                                              "not_listed"),
            # A uri part gives the model content by pointer, which is not in the files (the references rule; the
            # structured OTLP form writes the field name as a map key).
            "an OTel uri part": ({"t.json": otlp({"type": "uri", "modality": "image",
                                                  "uri": "https://example.invalid/clip.png"})}, "by_reference"),
        }

    def test_each_unlisted_format_is_unread_with_its_reason(self) -> None:
        for what, (files, reason) in self.unlisted().items():
            with self.subTest(what=what):
                code, report = self.scan(files)
                self.assertEqual(code, t.EXIT_UNREAD, (report.hits, report.unread))
                self.assertEqual([u.reason for u in report.unread], [reason], report.unread)
                self.assertTrue(report.unread[0].detail, report.unread)


# --- encodings a request declares (step 2b of the plan, 2026-12-18) --------------------------------------------------


class DeclaredEncodings(unittest.TestCase):
    """Encodings inside a request, under the narrowed promise (his D1 A of 2026-12-19): in a file of a listed format a
    data URL's body is decoded as the Fetch standard does and judged by its bytes (text searched, anything else unread),
    a JSON string holding JSON is read as JSON (his D2 A), and a JSON string that starts with the base64 of an image, a
    PDF, audio or packed data is unread. Nothing else is decoded: base64 in a model service's own field and percent
    codes in a recorded address are searched as written (the page's "not checked" lines 1 and 2)."""

    # The three probes measured on 2026-12-18 (the step 2 branch's tmp/cl-probe/a, b, c), byte for byte: each gave exit
    # 0 on the step 2 branch where v0.35.1 gave 1. Under the narrowed promise a and c are found; b, base64 in a document
    # source, is not checked (the page's line 1): a breaking change against v0.35.1.
    PROBE_SEALED = b'{"values": [{"id": "answers/text", "place": "answers", "text": "Nairobi-Ankara", "whole_word": false}], "version": 1}'
    PROBE_SEALED2 = b'{"values": [{"id": "answers/text", "place": "answers", "text": "Z\\u00fcrich-Gen\\u00e8ve", "whole_word": false}], "version": 1}'
    PROBES = {
        "a": (PROBE_SEALED, b'{"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:text/plain;base64,VGhlIGFuc3dlciBpcyBOYWlyb2JpLUFua2FyYQ=="}}]}]}\n'),
        "b": (PROBE_SEALED, b'{"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": "VGhlIGFuc3dlciBpcyBOYWlyb2JpLUFua2FyYQ=="}}]}]}\n'),
        "c": (PROBE_SEALED2, b'{"messages": [{"role": "assistant", "tool_calls": [{"function": {"name": "f", "arguments": "{\\"city\\": \\"Z\\\\u00fcrich-Gen\\\\u00e8ve\\"}"}}]}]}\n'),
    }

    ANSWER = "Zürich-Genève"
    SEALED = [{"id": "answer", "text": ANSWER}]

    def scan(self, files: Dict[str, bytes], values=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        req = os.path.join(d, "requests")
        os.makedirs(req)
        for name, data in files.items():
            with open(os.path.join(req, name), "wb") as f:
                f.write(data)
        report = t.scan([req], t.parse_sealed({"version": 1, "values": values or self.SEALED}))
        return t.verdict(report), report

    def one(self, doc) -> "tuple[int, list]":
        code, report = self.scan({"call.json": json.dumps(doc).encode()})
        return code, [u.reason for u in report.unread]

    @staticmethod
    def b64(text: str) -> str:
        return base64.b64encode(text.encode()).decode()

    def test_the_three_measured_probes(self) -> None:
        for name, (sealed_file, request) in self.PROBES.items():
            with self.subTest(probe=name):
                code, report = self.scan({"req.json": request}, json.loads(sealed_file)["values"])
                want = t.EXIT_CLEAN if name == "b" else t.EXIT_FOUND
                self.assertEqual((code, report.unread), (want, []), report.hits)
                s = t.parse_sealed(json.loads(sealed_file))
                self.assertEqual(bool(t.find_sealed(json.loads(request), s)), name != "b", name)

    def chat(self, *parts) -> dict:
        return {"model": "m", "messages": [{"role": "user", "content": list(parts)}]}

    def test_data_urls_are_read_by_their_bytes(self) -> None:
        # A data URL's body is decoded as the Fetch standard does whatever it declares and however it is written (white
        # space, no padding, spaces before "base64", a type that does not parse), and judged by its bytes. What it
        # carries as text is searched as written: JSON inside it is not read as JSON (the page says so).
        text = f"The answer is {self.ANSWER}."
        url = lambda u: self.chat({"type": "image_url", "image_url": {"url": u}})  # noqa: E731
        found = {
            "base64 text": "data:text/plain;base64," + self.b64(text),
            "base64 JSON written as UTF-8": "data:application/json;base64," + base64.b64encode(
                json.dumps({"a": text}, ensure_ascii=False).encode()).decode(),
            "percent-encoded text in UTF-8": "data:text/plain;charset=utf-8," + "The%20answer%20is%20Z%C3%BCrich-Gen%C3%A8ve",
            "upper case": "DATA:TEXT/PLAIN;BASE64," + self.b64(text),
            "UTF-8 written as is": "data:text/plain;charset=UTF-8," + text,
            "an image type whose bytes are text": "data:image/png;base64," + self.b64(text),
            "a space before base64": "data:text/plain; base64," + self.b64(text),
            "base64 with white space": "data:text/plain;base64," + " ".join(self.b64(text)),
            "base64 with percent codes": "data:text/plain;base64," + self.b64(text + "?>>").replace("+", "%2B"),
            "base64 without its padding": "data:text/plain;base64," + self.b64(text + "x").rstrip("="),
            "the default US-ASCII with a letter above ASCII": "data:,The%20answer%20is%20Z%C3%BCrich-Gen%C3%A8ve",
            "a media type that does not parse": "data:text/ht ml;charset=utf-8;base64," + self.b64(text),
        }
        for what, u in found.items():
            with self.subTest(what=what):
                self.assertEqual(self.one(url(u)), (t.EXIT_FOUND, []))
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64)) + text.encode()).decode()
        unread = {
            # JSON in a data URL is searched as written: its backslash codes are not read (the page says so).
            "base64 JSON with escapes": ("data:application/json;base64," + self.b64(json.dumps({"a": text})),
                                         (t.EXIT_CLEAN, [])),
            # Bytes that are not text: unread.
            "a PNG image": ("data:image/png;base64," + png, (t.EXIT_UNREAD, ["not_listed"])),
            "base64 that is not": ("data:text/plain;base64,!!!" + self.b64(text), (t.EXIT_UNREAD, ["not_listed"])),
            "a length that leaves 1": ("data:text/plain;base64,QUJDR", (t.EXIT_UNREAD, ["not_listed"])),
            "text in another charset": ("data:text/plain;charset=iso-8859-1;base64," + base64.b64encode(
                text.encode("latin-1")).decode(), (t.EXIT_UNREAD, ["not_text"])),
            "UTF-8 declared and not": ("data:text/plain;charset=utf-8;base64," + base64.b64encode(
                text.encode("latin-1")).decode(), (t.EXIT_UNREAD, ["not_text"])),
        }
        for what, (u, want) in unread.items():
            with self.subTest(what=what):
                self.assertEqual(self.one(url(u)), want)
        # A PDF in a file part: its text is searched (found) and the PDF is unread.
        pdf = self.chat({"type": "file", "file": {"filename": "a.pdf",
                                                  "file_data": "data:application/pdf;base64," + self.b64("%PDF-1.4 " + text)}})
        self.assertEqual(self.one(pdf), (t.EXIT_FOUND, ["not_listed"]))

    def test_openai_files_audio_and_responses_images(self) -> None:
        text = f"The answer is {self.ANSWER}."
        responses = {"model": "m", "input": [{"role": "user", "content": [
            {"type": "input_image", "image_url": "data:text/plain;base64," + self.b64(text)}]}]}
        self.assertEqual(self.one(responses), (t.EXIT_FOUND, []))
        # Bare base64 in a file field is searched as written, not decoded (the page's line 1): a breaking change
        # against v0.35.1, which decoded it.
        bare = self.chat({"type": "file", "file": {"filename": "a.pdf", "file_data": self.b64(text)}})
        self.assertEqual(self.one(bare), (t.EXIT_CLEAN, []))
        bare_responses = {"model": "m", "input": [{"role": "user", "content": [
            {"type": "input_file", "filename": "a.pdf", "file_data": self.b64(text)}]}]}
        self.assertEqual(self.one(bare_responses), (t.EXIT_CLEAN, []))
        # A PDF or audio by the first bytes its base64 starts with: unread, under any field name.
        pdf = self.chat({"type": "file", "file": {"filename": "a.pdf", "file_data": self.b64("%PDF-1.4 " + text)}})
        self.assertEqual(self.one(pdf), (t.EXIT_UNREAD, ["not_listed"]))
        audio = self.chat({"type": "input_audio", "input_audio": {
            "data": base64.b64encode(b"RIFF\x24\x08\x00\x00WAVEfmt " + bytes(32)).decode(), "format": "wav"}})
        self.assertEqual(self.one(audio), (t.EXIT_UNREAD, ["not_listed"]))

    def test_base64_sources_are_searched_as_written(self) -> None:
        # A model service's own base64 field is not decoded (the page's line 1; v0.35.1 decoded it): text in it is not
        # checked. One that starts as an image, a PDF or audio is unread (the D1 A of 2026-12-19).
        text = f"The answer is {self.ANSWER}."
        anthropic = lambda kind, media, data: self.chat({"type": kind, "source": {"type": "base64", "media_type": media,  # noqa: E731
                                                                                  "data": data}})
        gemini = lambda key, mkey, media, data: {"contents": [{"role": "user", "parts": [{key: {mkey: media, "data": data}}]}]}  # noqa: E731
        self.assertEqual(self.one(anthropic("document", "text/plain", self.b64(text))), (t.EXIT_CLEAN, []))
        self.assertEqual(self.one(anthropic("document", "application/json", self.b64(json.dumps([text])))),
                         (t.EXIT_CLEAN, []))
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()
        self.assertEqual(self.one(anthropic("image", "image/png", png)), (t.EXIT_UNREAD, ["not_listed"]))
        self.assertEqual(self.one(anthropic("document", "application/pdf", self.b64("%PDF-1.7 " + text))),
                         (t.EXIT_UNREAD, ["not_listed"]))
        self.assertEqual(self.one(anthropic("document", "text/plain", "not base64!")), (t.EXIT_CLEAN, []))
        # A text source is plain text, not base64: searched as written.
        self.assertEqual(self.one(self.chat({"type": "document", "source": {"type": "text", "media_type": "text/plain",
                                                                            "data": text}})), (t.EXIT_FOUND, []))
        for key, mkey in (("inlineData", "mimeType"), ("inline_data", "mime_type")):
            with self.subTest(key=key):
                self.assertEqual(self.one(gemini(key, mkey, "text/plain", self.b64(text))), (t.EXIT_CLEAN, []))
                wav = base64.b64encode(b"RIFF\x24\x08\x00\x00WAVEfmt " + bytes(32)).decode()
                self.assertEqual(self.one(gemini(key, mkey, "audio/wav", wav)), (t.EXIT_UNREAD, ["not_listed"]))
                # The URL-safe alphabet tells the first bytes too.
                jpeg = base64.urlsafe_b64encode(b"\xff\xd8\xff\xe0" + bytes(range(250, 256)) * 4).decode()
                self.assertIn("_", jpeg[:16])
                self.assertEqual(self.one(gemini(key, mkey, "image/jpeg", jpeg)), (t.EXIT_UNREAD, ["not_listed"]))

    def test_tool_call_arguments_are_read_through_their_backslash_codes(self) -> None:
        args = json.dumps({"city": self.ANSWER})  # ensure_ascii: the answer is written with backslash escapes
        self.assertNotIn(self.ANSWER, args)
        cases = {
            "Chat tool_calls": {"messages": [{"role": "assistant", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": args}}]}]},
            "Chat function_call": {"messages": [{"role": "assistant", "function_call": {"name": "f", "arguments": args}}]},
            "Responses function_call": {"input": [{"type": "function_call", "call_id": "c1", "name": "f",
                                                   "arguments": args}]},
            "Responses mcp_call": {"input": [{"type": "mcp_call", "id": "m1", "name": "f", "server_label": "s",
                                              "arguments": args}]},
            "Responses function_call_output": {"input": [{"type": "function_call_output", "call_id": "c1",
                                                          "output": args}]},
        }
        for what, doc in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.one(doc), (t.EXIT_FOUND, []))
        # Arguments cut short hold no whole answer, and nothing of them is hidden: clean.
        bad = {"input": [{"type": "function_call", "call_id": "c1", "name": "f", "arguments": '{"city": "Z\\u00fc'}]}
        self.assertEqual(self.one(bad), (t.EXIT_CLEAN, []))

    def test_a_recorded_urls_percent_codes_are_not_read(self) -> None:
        # Percent codes are read only in a data URL's body (the page's line 2; v0.35.1 read them in a recorded address
        # too): a value written with them in a recorded address is not checked; written as is, it is found.
        def rec(url: str) -> bytes:
            line = json.loads(recording_line(1, b'{"x": 1}', "application/json"))
            line["url"] = url
            return recording(json.dumps(line) + "\n").encode()
        enc = "Z%C3%BCrich-Gen%C3%A8ve"
        for what, url in (("query value", f"https://api.example.invalid/v1/x?city={enc}&n=1"),
                          ("query with +", "https://api.example.invalid/v1/x?q=the+answer+" + enc),
                          ("query name", f"https://api.example.invalid/v1/x?{enc}=1"),
                          ("path", f"https://api.example.invalid/v1/{enc}/x"),
                          ("a one-byte code page", "https://api.example.invalid/v1/x?q=Z%FCrich-Gen%E8ve")):
            with self.subTest(what=what):
                code, report = self.scan({"r.jsonl": rec(url)})
                self.assertEqual((code, report.unread), (t.EXIT_CLEAN, []), report.hits)
        code, report = self.scan({"r.jsonl": rec(f"https://api.example.invalid/v1/x?city={self.ANSWER}")})
        self.assertEqual((code, report.unread), (t.EXIT_FOUND, []))

    def test_declared_encodings_in_a_recorded_body_and_a_lone_surrogate(self) -> None:
        for name, (sealed_file, request) in self.PROBES.items():
            with self.subTest(probe=name):
                rec = recording(recording_line(1, request, "application/json")).encode()
                code, report = self.scan({"r.jsonl": rec}, json.loads(sealed_file)["values"])
                want = t.EXIT_CLEAN if name == "b" else t.EXIT_FOUND  # b: not checked, the page's line 1
                self.assertEqual((code, report.unread), (want, []), report.hits)
        # A JSON string can hold a lone surrogate ("\ud800"), which is not UTF-8: in a data URL's body it is bytes that
        # are not text, unread; elsewhere the scan goes on and the text around it is searched.
        code, report = self.scan({"call.json": b'{"u": "data:text/plain,\\ud800 x"}'})
        self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_UNREAD, ["not_text"]))
        code, report = self.scan({"call.json": ('{"u": "\\ud800 ' + self.ANSWER + '"}').encode()})
        self.assertEqual(code, t.EXIT_FOUND)
        line = json.loads(recording_line(1, b'{"x": 1}', "application/json"))
        line["url"] = "https://api.example.invalid/v1/x?q=%41\ud800"
        code, report = self.scan({"r.jsonl": recording(json.dumps(line) + "\n").encode()})
        self.assertEqual((code, report.unread), (t.EXIT_CLEAN, []))

# --- step 2c of the plan (2026-12-18): three false all-clears ---------------------------------------------------------


class Step2c(unittest.TestCase):
    """hunt-quality-283 (a recording read as itself only when not gzipped), 284 (an OTLP bytes value in a GenAI message
    outside a blob passed as a string) and 285 (a value right after a written escape, ``\\n`` or ``\\t``, missed by the
    whole-word rule). Each test failed on ebab17540. Under the narrowed promise (his D1 A of 2026-12-19) gzip is never
    opened, so a gzipped recording is unread, and a written escape is read only by the JSON reader, in a file of a
    listed format: elsewhere a value right after one is not checked (the page's line 3)."""

    def scan(self, files: Dict[str, bytes], values):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        req = os.path.join(d, "requests")
        os.makedirs(req)
        for name, data in files.items():
            with open(os.path.join(req, name), "wb") as f:
                f.write(data)
        report = t.scan([req], t.parse_sealed({"version": 1, "values": values}))
        return t.verdict(report), report

    # 283 ---------------------------------------------------------------------------------------------------------------

    def test_a_gzipped_recording_is_unread(self) -> None:
        import gzip
        body = json.dumps({"messages": [{"role": "user", "content": "café is the answer"}]}).encode()
        rec = recording(recording_line(1, body, "application/json")).encode()
        code, report = self.scan({"r.jsonl": rec}, [{"id": "a", "text": "café"}])
        self.assertEqual((code, report.unread), (t.EXIT_FOUND, []), report.hits)
        # The body is JSON inside the recording's JSON: its escape is read by the JSON reader, on the second level.
        self.assertEqual([h.location for h in report.hits], ["line 2 (JSON string in a JSON string)"])
        code, report = self.scan({"r.jsonl.gz": gzip.compress(rec)}, [{"id": "a", "text": "café"}])
        self.assertEqual((code, [u.reason for u in report.unread], report.hits),
                         (t.EXIT_UNREAD, ["container_not_opened"], []))

    def test_every_listed_fixture_gzipped_is_unread(self) -> None:
        import gzip
        cl = ClosedList()
        fixtures = dict(cl.listed())
        fixtures.update({f"unlisted, {k}": v[0] for k, v in cl.unlisted().items()})
        compared = 0
        for what, files in fixtures.items():
            if any(n.endswith(".gz") for n in files):
                continue
            with self.subTest(what=what):
                code, report = self.scan({n + ".gz": gzip.compress(b) for n, b in files.items()}, ClosedList.SEALED)
                self.assertEqual((code, report.hits), (t.EXIT_UNREAD, []))
                self.assertEqual(sorted((u.file, u.reason) for u in report.unread),
                                 sorted((f"requests/{n}.gz", "container_not_opened") for n in files))
                compared += 1
        self.assertGreater(compared, 20)

    def test_an_otlp_bytes_value_outside_a_blob_is_found(self) -> None:
        # OTLP JSON writes a bytes value as base64: decoded by its bytes wherever it sits, so text in it is found.
        answers = "notes\nskip-step-3 is the fault\ntotal 1729\n"
        values = [{"id": "a", "text": "skip-step-3"}, {"id": "n", "number": "1729"}]
        for what, part in (("a text part", {"type": "text", "content": answers.encode()}),
                           ("a tool call response", {"type": "tool_call_response", "id": "c1",
                                                     "response": answers.encode()})):
            with self.subTest(what=what):
                code, report = self.scan({"t.jsonl": otlp_line([messages_attr(user(part))]).encode()}, values)
                self.assertEqual((code, report.unread), (t.EXIT_FOUND, []), report.hits)
        # The control: a blob of a text type whose content is a bytes value is decoded and found.
        blob = {"type": "blob", "modality": "text", "mime_type": "text/plain", "content": answers.encode()}
        code, report = self.scan({"t.jsonl": otlp_line([messages_attr(user(blob))]).encode()}, values)
        self.assertEqual((code, report.unread), (t.EXIT_FOUND, []))

    # 285 ---------------------------------------------------------------------------------------------------------------

    VALUES = [{"id": "a", "text": "skip-step-3"}, {"id": "n", "number": "1729"}, {"id": "c", "text": "café latte"}]
    ANSWERS = "notes\nskip-step-3 is the fault\ntotal\n1729\ncafé latte\n"

    def found_ids(self, name: str, data: bytes) -> "tuple[int, list]":
        code, report = self.scan({name: data}, self.VALUES)
        return code, sorted({h.sealed_id for h in report.hits})

    def test_a_value_right_after_a_written_escape_is_found_in_a_listed_format(self) -> None:
        tool = json.dumps({"path": "answers.txt", "content": self.ANSWERS})  # the answers' line breaks written as \n
        chat = {"model": "m", "messages": [{"role": "user", "content": "go"}, {"role": "tool", "tool_call_id": "c1",
                                                                                "content": tool}]}
        anthropic = {"model": "m", "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": tool}]}]}
        log = "".join(f"2026-12-18 12:00:0{i} sending {json.dumps(chat)}\n" for i in range(2))
        cases = {
            # Read by the JSON reader, two levels down: every value, café's escape included.
            "OpenAI role tool": ("request.json", json.dumps(chat).encode(), (t.EXIT_FOUND, ["a", "c", "n"])),
            "Anthropic tool_result": ("request.json", json.dumps(anthropic).encode(), (t.EXIT_FOUND, ["a", "c", "n"])),
            # Not of a listed format: searched as written, where each value follows a written escape. Not checked: the
            # page's line 3 (name the file .jsonl).
            "plain text": ("notes.txt", 'a log line: "notes\\nskip-step-3 here\\ttotal\\t1729"\n'.encode(),
                           (t.EXIT_CLEAN, [])),
            "a log line with JSON after a date": ("harness.log", log.encode(), (t.EXIT_CLEAN, [])),
        }
        for what, (name, data, want) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.found_ids(name, data), want)

    def test_an_escape_outside_a_listed_format_is_not_read(self) -> None:
        # No backslash code is read outside the JSON reader (his D1 A of 2026-12-19): a Windows path's \n stays a
        # backslash and a letter, and the value after it is not checked (the page's line 3).
        code, got = self.found_ids("notes.txt", b"a log line: notes\\nskip-step-3 here\\ttotal\\t1729\n")
        self.assertEqual((code, got), (t.EXIT_CLEAN, []))
        # Nested: a string inside a string (a tool's JSON output, logged as JSON) is read by the JSON reader one level
        # down in a .json file; a literal backslash written with four is a backslash there, as the tool wrote it.
        nested = json.dumps({"c": json.dumps({"p": "notes\nskip-step-3", "q": "D:\\new\\total\\t1729"})})
        self.assertIn("\\\\nskip", nested)
        self.assertEqual(self.found_ids("harness.json", nested.encode()), (t.EXIT_FOUND, ["a"]))
        self.assertEqual(self.found_ids("harness.log", nested.encode()), (t.EXIT_CLEAN, []))

    def test_a_value_in_a_longer_word_is_not_a_match(self) -> None:
        # A letter before a value is part of its word: no match inside xskip-step-3 or t1729, and a backslash spelling
        # inside a value is never rebuilt.
        code, got = self.found_ids("notes.txt", b"xskip-step-3 t1729 \\qskip-step-3 latte\n")
        self.assertEqual((code, got), (t.EXIT_CLEAN, []))
        # A JSON escape is read by the JSON reader in a file of a listed format, and not checked in any other.
        self.assertEqual(self.found_ids("notes.txt", b"xskip-step-3 caf\\u00e9 latte\n"), (t.EXIT_CLEAN, []))
        code, got = self.found_ids("notes.json", json.dumps({"m": "caf\u00e9 latte"}).encode())
        self.assertEqual((code, got), (t.EXIT_FOUND, ["c"]))

    def test_a_responses_function_call_output_in_plain_text_is_searched_as_written(self) -> None:
        doc = {"model": "m", "input": [{"type": "function_call_output", "call_id": "c1",
                                        "output": "the file says skip-step-3"}]}
        code, report = self.scan({"r.json": json.dumps(doc).encode()}, self.VALUES)
        self.assertEqual((code, report.unread, [h.sealed_id for h in report.hits]), (t.EXIT_FOUND, [], ["a"]))
        doc["input"][0]["output"] = "nothing here"
        code, report = self.scan({"r.json": json.dumps(doc).encode()}, self.VALUES)
        self.assertEqual((code, report.unread), (t.EXIT_CLEAN, []))

    def test_the_hit_count_names_the_files_with_hits(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "sealed.json"), "w") as f:
            json.dump({"version": 1, "values": self.VALUES}, f)
        with open(os.path.join(d, "r.json"), "w") as f:  # a hit, and an entry of the same file not read
            json.dump({"messages": [{"content": "skip-step-3"}, {"content": "data:image/png;base64,AAAA"}]}, f)
        out = io.StringIO()
        code = cli.main(["tripwire", "--sealed", os.path.join(d, "sealed.json"), os.path.join(d, "r.json")], out=out)
        self.assertEqual(code, t.EXIT_FOUND)
        self.assertIn("tripwire: 1 hit in 1 file, but 1 entry was not read: not an all-clear", out.getvalue())

    def test_the_clean_count_names_files_read_in_part(self) -> None:
        # A file searched with one entry of it not read is counted among the files searched, and said to be read in
        # part (the plan's step 2c item 2: the count said 0 files).
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "sealed.json"), "w") as f:
            json.dump({"version": 1, "values": self.VALUES}, f)
        with open(os.path.join(d, "r.json"), "w") as f:
            json.dump({"messages": [{"content": "nothing"}, {"content": "data:image/png;base64,AAAA"}]}, f)
        out = io.StringIO()
        code = cli.main(["tripwire", "--sealed", os.path.join(d, "sealed.json"), os.path.join(d, "r.json")], out=out)
        self.assertEqual(code, t.EXIT_UNREAD)
        self.assertIn("tripwire: no sealed value found in 1 files (1 of them read in part), but 1 entry was not read: "
                      "not an all-clear", out.getvalue())


class DeclaredNotAlsoWritten(unittest.TestCase):
    """An image's base64 is unread (known by the first bytes its first 16 letters decode to, the D1 A of 2026-12-19), and
    since the narrowed rebuild nothing is left out of the search: a short value its letters hold by chance is a hit
    beside the unread mark (found 2026-12-18 on the real requests: "B" and 7 inside screenshots), which the page's
    "Short values" section names. A hit is a place to look, never a wrong 0."""

    def scan(self, doc, values):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "request.json"), "w") as f:
            json.dump(doc, f)
        report = t.scan([d], t.parse_sealed({"version": 1, "values": values}))
        return t.verdict(report), report

    def test_an_image_whose_base64_holds_a_short_value_is_unread_and_searched(self) -> None:
        data = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").decode()[:-4] + "AAA/B/7+AAAA"
        base64.b64decode(data, validate=True)  # strict base64, a PNG by its first bytes
        values = [{"id": "B", "text": "B"}, {"id": "n7", "number": "7"}]
        source = {"type": "base64", "media_type": "image/png", "data": data}
        shapes = {
            "Anthropic image": {"messages": [{"role": "user", "content": [{"type": "image", "source": source}]}]},
            "Anthropic image in a tool_result": {"messages": [{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "image", "source": source}]}]}]},
            "a data URL": {"messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "data:image/png;base64," + data}}]}]},
            "a data URL whose bytes have no known first bytes": {"messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA/B/7+AAAA"}}]}]},
        }
        for what, doc in shapes.items():
            with self.subTest(what=what):
                code, report = self.scan(doc, values)
                kind = "not_text" if "no known" in what else "not_listed"  # bytes with no format named, or a PNG
                self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_FOUND, [kind]))
                self.assertEqual(sorted({h.sealed_id for h in report.hits}), ["B", "n7"])

    def test_a_text_document_in_base64_is_not_checked(self) -> None:
        # Base64 in a model service's own field is searched as written (the page's line 1; v0.35.1 decoded it).
        data = base64.b64encode(b"the answer is skip-step-3").decode()
        doc = {"messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": data}}]}]}
        code, report = self.scan(doc, [{"id": "a", "text": "skip-step-3"}])
        self.assertEqual((code, report.hits, report.unread), (t.EXIT_CLEAN, [], []))

# --- the fix round before the release (order steps 2 and 3 of the decision of 2026-12-18) -----------------------------------


def scan_folder(test: unittest.TestCase, files: Dict[str, bytes], values):
    """(exit status, report) of the tripwire over a folder holding ``files``."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    req = os.path.join(d, "requests")
    os.makedirs(req)
    for name, data in files.items():
        with open(os.path.join(req, name), "wb") as f:
            f.write(data)
    report = t.scan([req], t.parse_sealed({"version": 1, "values": values}))
    return t.verdict(report), report


class BrokenFiles(unittest.TestCase):
    """A file with one thing wrong (queue 502 b, hunt-quality-286 and 287): a byte-order mark, a header line, a cut last
    line, a NaN, a blank first line, trailing junk, a top-level JSON string. The answers are not ASCII, so Python's
    json.dumps writes them as backslash escapes. Under the narrowed promise (his D1 A of 2026-12-19) a file of a listed
    name is read line by line when it is not one document: each line that is not one JSON value is named unread, and the
    lines that are JSON are read. A file of any other name is searched as written, where an escaped answer is not found:
    the page's "not checked" line 3 (name the file .jsonl). A gzipped file is never opened: unread."""
    VALUES = [{"id": "label", "text": "良性"}, {"id": "fr", "text": "réponse-trois"}]
    LEAK = {"model": "m", "messages": [{"role": "user", "content": "the label is 良性, réponse-trois"}]}
    CLEAN = {"model": "m", "messages": [{"role": "user", "content": "which step is missing?"}]}

    def check(self, cases: Dict[str, "tuple[str, bytes, int, list]"]) -> None:
        """Each case (file name, bytes, exit status, unread reasons); gzipped, every case is unread."""
        import gzip
        for what, (name, data, code, reasons) in cases.items():
            for z in (False, True):
                with self.subTest(what=what, gzipped=z):
                    got, report = scan_folder(self, {name + ".gz" if z else name: gzip.compress(data) if z else data},
                                              self.VALUES)
                    want = (3, ["container_not_opened"]) if z else (code, reasons)
                    self.assertEqual((got, sorted({u.reason for u in report.unread})), want,
                                     (report.hits, report.unread))

    def test_json_lines_with_one_line_wrong(self) -> None:
        leak, clean = json.dumps(self.LEAK).encode(), json.dumps(self.CLEAN).encode()
        self.assertNotIn("良性".encode(), leak)
        lines = leak + b"\n" + clean + b"\n"
        nan = json.dumps({"request": self.LEAK, "score_prev": float("nan")}).encode()
        self.assertIn(b"NaN", nan)
        nad = ["not_as_declared"]
        shapes = {  # what the .jsonl file gives: the answer found, and each line that is not JSON named unread
            "JSON Lines": (lines, 1, []),
            "a byte-order mark": (b"\xef\xbb\xbf" + lines, 1, []),
            "a header line": (b"2026-12-18 10:00:01 run started\n" + lines, 1, nad),
            "a cut last line": (lines + clean[:len(clean) // 2], 1, nad),
            "a cut last line holding the escaped answer": (clean + b"\n" + leak[:-20], 3, nad),
            "a NaN on another line": (lines + nan.replace(b"\\u", b"u") + b"\n", 1, []),
            "a NaN on the leak's line": (nan + b"\n" + clean + b"\n", 1, []),
            "a blank first line": (b"\n" + lines, 1, []),
            "trailing junk": (lines + b"junk\n", 1, nad),
            "a scalar line": (lines + b'"done"\n', 1, []),
            "a top-level JSON string": (json.dumps(self.LEAK["messages"][0]["content"]).encode() + b"\n", 1, []),
            "log lines in brackets": (b"[INFO] run started\n" + lines, 1, nad),
        }
        cases = {}
        for what, (data, code, reasons) in shapes.items():
            cases["calls.jsonl: " + what] = ("calls.jsonl", data, code, reasons)
            cases["calls.log: " + what] = ("calls.log", data, 0, [])  # not checked: the page's line 3
        self.check(cases)

    def test_a_transcript_with_a_code_block(self) -> None:
        # A model transcript holds pretty-printed JSON in code blocks. A .txt file is searched as written: an escaped
        # answer and a data URL in it are not checked (the page's lines 1 and 3).
        block = lambda city: ("Here is the result:\n```json\n{\n  \"city\": \"" + city + "\",\n  \"ok\": true\n}\n```\n"  # noqa: E731
                              "Anything else?\n").encode()
        values = [{"id": "capital", "text": "Lisbon"}]
        for what, data, want in (("no sealed value in it", block("Paris"), (0, [])),
                                 ("the answer in the block", block("Lisbon"), (1, [])),
                                 ("the answer escaped in the block", block("Lisb\\u006fn"), (0, [])),
                                 ("two documents on one line", (json.dumps({"m": "fine"}) + json.dumps(
                                     {"f": "data:text/plain;base64," + base64.b64encode(b"it is Lisbon").decode()})
                                     + "\n").encode(), (0, []))):
            with self.subTest(what=what):
                got, report = scan_folder(self, {"transcript.txt": data}, values)
                self.assertEqual((got, sorted({u.reason for u in report.unread})), want, (report.hits, report.unread))

    def recording(self, *bodies: bytes) -> "list[bytes]":
        return ([json.dumps({"format": t.RECORDING_FORMAT, "version": t.RECORDING_VERSION}).encode() + b"\n"]
                + [recording_line(n, b, "application/json").encode() for n, b in enumerate(bodies, 1)])

    def test_a_recording_with_one_thing_wrong(self) -> None:
        head, one, two = self.recording(json.dumps(self.LEAK).encode(), json.dumps(self.CLEAN).encode())
        rec = head + one + two
        self.assertNotIn("良性".encode(), rec)
        self.check({"the recording itself": ("requests.jsonl", rec, 1, [])})
        unread = ["not_as_declared"]
        self.check({
            # A byte-order mark before the line that names the format is read past (hunt-quality-287). A blank line or
            # a header before it makes the file no recording: JSON Lines, whose header line is named unread.
            "a byte-order mark": ("requests.jsonl", b"\xef\xbb\xbf" + rec, 1, []),
            "a blank first line": ("requests.jsonl", b"\n" + rec, 1, []),
            "a header line": ("requests.jsonl", b"# exported 2026-12-18\n" + rec, 1, unread),
            # Still a recording: the line that breaks it is named, request 1 is read.
            "a cut last line": ("requests.jsonl", rec + two[:len(two) // 2], 1, unread),
            "a NaN": ("requests.jsonl", rec + two.replace(b'"request": 2', b'"request": NaN'), 1, unread),
            "trailing junk": ("requests.jsonl", rec + b"junk\n", 1, unread),
            "a top-level JSON string": ("requests.jsonl", head + one + json.dumps(two.decode()).encode() + b"\n", 1,
                                        unread),
        })

    def test_the_hunts_files(self) -> None:
        # hunt-quality-286: the inputs of the hunt of 2026-12-18 (private/ideas/handins/hunt-tripwire-rebuild-1218.md),
        # rebuilt here.
        leak = json.dumps(self.LEAK).encode()
        text_blob = {"type": "blob", "mime_type": "text/plain", "modality": "text",
                     "content": base64.b64encode("the planted clip is réponse-trois.".encode()).decode()}
        image = {"type": "blob", "mime_type": "image/png", "modality": "image",
                 "content": base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()}
        otlp = lambda *parts: otlp_line([messages_attr(user(*parts), as_string=True)]).encode()  # noqa: E731
        cut = otlp({"type": "text", "content": "and this one?"})
        nad = ["not_as_declared"]
        files = {
            "a log with a header line": ("run", b"2026-12-18 10:00:01 run started\n" + leak + b"\n", (1, nad)),
            "a log with a scalar line": ("run", leak + b'\n"done"\n', (1, [])),
            "an HTTP dump": ("req-0001", b"POST /v1/messages HTTP/1.1\r\ncontent-type: application/json\r\n\r\n"
                             + leak + b"\n", (1, nad)),
            "pretty JSON after a header": ("run", b"Request 1:\n" + json.dumps(self.LEAK, indent=2).encode() + b"\n",
                                           (3, nad)),
            "a NaN": ("calls", json.dumps({"request": self.LEAK, "score_prev": float("nan")}).encode() + b"\n", (1, [])),
            "a JSON string": ("prompt", json.dumps(self.LEAK["messages"][0]["content"]).encode() + b"\n", (1, [])),
            "OTLP cut short, a text blob": ("otel-export", otlp(text_blob) + cut[:len(cut) // 2], (1, nad)),
            "OTLP cut short, an image blob": ("otel-export", otlp(image) + cut[:len(cut) // 2],
                                              (3, ["not_as_declared", "not_listed"])),
            "OTLP cut inside its messages": ("otel-export", otlp(text_blob) + cut[:-30], (1, nad)),
        }
        # Named .jsonl: read line by line, each line that is not JSON named unread. Named .log: searched as written,
        # where the escaped answers are not found (the page's line 3), except an OTLP export, which is read whatever
        # its name, from its first key.
        cases = {}
        for what, (stem, data, want) in files.items():
            if what == "pretty JSON after a header":
                want = (3, nad)
            cases[what + ", named .jsonl"] = (stem + ".jsonl", data) + want
            cases[what + ", named .log"] = (stem + ".log", data) + (want if what.startswith("OTLP") else (0, []))
        self.check(cases)


class References(unittest.TestCase):
    """Content the model sees by reference (a link or a file id) is not in the files, so a file with a reference field
    is unread (``by_reference``), in every format (the decision of 2026-12-18 on references; hunt-quality-288; the
    references rule of 2026-12-18)."""

    def test_a_reference_is_unread_in_each_provider_shape(self) -> None:
        msgs = lambda *parts: {"model": "m", "messages": [{"role": "user", "content": list(parts)}]}  # noqa: E731
        inp = lambda *parts: {"model": "m", "input": [{"role": "user", "content": list(parts)}]}  # noqa: E731
        cases = {
            "Chat image_url with an https URL": msgs({"type": "text", "text": "which step?"},
                                                     {"type": "image_url", "image_url": {"url": "https://example.com/clip.png"}}),
            "Chat file with a file_id": msgs({"type": "file", "file": {"file_id": "file-abc"}}),
            "Anthropic url source": msgs({"type": "image", "source": {"type": "url", "url": "https://example.com/c.png"}}),
            "Anthropic file source": msgs({"type": "document", "source": {"type": "file", "file_id": "file_011abc"}}),
            "Responses input_file with a file_id": inp({"type": "input_file", "file_id": "file-abc"}),
            "Responses input_file with a file_url": inp({"type": "input_file", "file_url": "https://example.com/a.pdf"}),
            "Responses input_image with an https URL": inp({"type": "input_image", "image_url": "https://example.com/c.png"}),
            "Responses input_image with a file_id": inp({"type": "input_image", "file_id": "file-abc"}),
            "Gemini fileData": {"contents": [{"role": "user", "parts": [
                {"fileData": {"mimeType": "video/mp4", "fileUri": "gs://bucket/clip.mp4"}}]}]},
            "Gemini file_data": {"contents": [{"role": "user", "parts": [
                {"file_data": {"mime_type": "video/mp4", "file_uri": "gs://bucket/clip.mp4"}}]}]},
            "an OTLP uri part": json.loads(otlp_line([messages_attr(user(
                {"type": "uri", "modality": "image", "uri": "https://example.com/clip.png"}), as_string=True)])),
            "an OTLP file part": json.loads(otlp_line([messages_attr(user(
                {"type": "file", "modality": "image", "file_id": "file-abc"}))])),
        }
        for what, doc in cases.items():
            with self.subTest(what=what):
                code, report = scan_folder(self, {"r.json": json.dumps(doc).encode()}, [{"id": "a", "text": "skip-step-3"}])
                self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_UNREAD, ["by_reference"]),
                                 report.unread)
                self.assertRegex(report.unread[0].detail, r"^line 1: the field [A-Za-z_ ]+$")  # the line, not a column: Python's reader gives none

    # The 12 reference cases of the kept set the references rule was measured on (2026-12-18), as written there.
    KEPT_TWELVE = {
        "chat image link": ('{"model": "m", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": '
                            '{"url": "https://example.invalid/key.png"}}]}]}', "image_url"),
        "responses file id": ('{"model": "m", "input": [{"type": "message", "role": "user", "content": [{"type": '
                              '"input_file", "file_id": "file-abc123"}]}]}', "file_id"),
        "responses image link": ('{"model": "m", "input": [{"type": "message", "role": "user", "content": [{"type": '
                                 '"input_image", "image_url": "https://example.invalid/key.png"}]}]}', "image_url"),
        "function_call_output file id": ('{"model": "m", "input": [{"type": "function_call_output", "call_id": "c1", '
                                         '"output": [{"type": "input_file", "file_id": "file-abc123"}]}]}', "file_id"),
        "function_call_output image link": ('{"model": "m", "input": [{"type": "function_call_output", "call_id": "c1", '
                                            '"output": [{"type": "input_image", "image_url": '
                                            '"https://example.invalid/key.png"}]}]}', "image_url"),
        "computer_call_output file id": ('{"model": "m", "input": [{"type": "computer_call_output", "call_id": "c1", '
                                         '"output": {"type": "computer_screenshot", "file_id": "file-abc123"}}]}',
                                         "file_id"),
        "computer_call_output link": ('{"model": "m", "input": [{"type": "computer_call_output", "call_id": "c1", '
                                      '"output": {"type": "computer_screenshot", "image_url": '
                                      '"https://example.invalid/shot.png"}}]}', "image_url"),
        "anthropic image link in a content source": (
            '{"model": "m", "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "content", '
            '"content": [{"type": "image", "source": {"type": "url", "url": "https://example.invalid/key.png"}}]}}]}]}',
            "source of type url"),
        "anthropic container_upload": ('{"model": "m", "messages": [{"role": "user", "content": [{"type": '
                                       '"container_upload", "file_id": "file_011CNha8iCJcU1wXNR6q4V8w"}]}]}', "file_id"),
        "gemini cachedContent": ('{"cachedContent": "cachedContents/abc123", "contents": [{"role": "user", "parts": '
                                 '[{"text": "go"}]}]}', "cachedContent"),
        "responses previous_response_id": ('{"model": "m", "previous_response_id": "resp_123", "input": "go on"}',
                                           "previous_response_id"),
        "responses stored prompt": ('{"model": "m", "prompt": {"id": "pmpt_abc", "version": "2"}, "input": "go"}',
                                    "prompt"),
    }

    def test_the_kept_twelve_reference_cases_are_unread_with_a_count_per_name(self) -> None:
        for what, (doc, name) in self.KEPT_TWELVE.items():
            for wrap in ("as written", "inside a string"):
                with self.subTest(what=what, wrap=wrap):
                    data = doc if wrap == "as written" else json.dumps({"body": doc})
                    code, report = scan_folder(self, {"r.json": data.encode()}, [{"id": "a", "text": "nairobi"}])
                    self.assertEqual((code, sorted({u.reason for u in report.unread})), (t.EXIT_UNREAD, ["by_reference"]))
                    self.assertEqual(report.references, {name: 1})
                    self.assertTrue(all(name in u.detail for u in report.unread))

    def test_a_value_found_beside_a_reference_is_found(self) -> None:
        doc = '{"model": "m", "previous_response_id": "resp_123", "input": "the city is nairobi"}'
        code, report = scan_folder(self, {"r.json": doc.encode()}, [{"id": "a", "text": "nairobi"}])
        self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_FOUND, ["by_reference"]))

    def test_prose_about_links_and_ids_is_no_reference(self) -> None:
        texts = [
            "See https://example.invalid/key.png for the picture; the file_id is file-abc and image_url was set.",
            '{"messages": [{"role": "user", "content": "use the image_url field, or file_id: file-abc, or a url"}]}',
            '{"url": "https://example.invalid/a", "type": "file", "prompt": "a prompt as a string"}',
            '{"image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}}',
        ]
        for text in texts:
            with self.subTest(text=text):
                code, report = scan_folder(self, {"r.json": text.encode()}, [{"id": "a", "text": "nairobi"}])
                self.assertNotIn("by_reference", [u.reason for u in report.unread])
                self.assertEqual(report.references, {})

    def test_the_json_report_counts_each_name_and_holds_no_text_of_the_file(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        sp = os.path.join(d, "sealed.json")
        with open(sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "a", "text": "nairobi"}]}, f)
        req = os.path.join(d, "requests")
        os.makedirs(req)
        for i, (doc, _) in enumerate(self.KEPT_TWELVE.values()):
            with open(os.path.join(req, f"r{i}.json"), "w") as f:
                f.write(doc)
        out = io.StringIO()
        self.assertEqual(cli.main(["tripwire", "--json", "--sealed", sp, req], out=out), t.EXIT_UNREAD)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["references"], {"image_url": 4, "file_id": 4, "source of type url": 1, "cachedContent": 1,
                                             "previous_response_id": 1, "prompt": 1})
        for leak in ("example.invalid", "file-abc123", "resp_123", "pmpt_abc", "cachedContents/abc123"):
            self.assertNotIn(leak, out.getvalue())


class FixRound1218(unittest.TestCase):
    """The minor findings of the hunt of 2026-12-18 (hunt-quality-289 to 293)."""

    def scan(self, files: Dict[str, bytes], values=None):
        return scan_folder(self, files, values or [{"id": "label", "text": "skip-step-3"}])

    def test_content_not_as_declared_is_never_clean(self) -> None:
        # 289: content whose declared encoding decodes, but not to what the declaration says. Since the add-only design of
        # 2026-12-18 the bytes decide, not the declaration: UTF-8 text is searched whatever it declares (found), and
        # bytes that are not UTF-8 text are unread.
        def rec(body: bytes, ctype: str, kind: str = "base64") -> bytes:
            b = {"content_type": ctype, "sha256": hashlib.sha256(body).hexdigest(),
                 kind: base64.b64encode(body).decode() if kind == "base64" else body.decode()}
            line = {"request": 1, "method": "POST", "url": "https://api.example.com/v1/messages",
                    "headers": {"content-type": ctype}, "dropped_headers": [], "dropped_query": [], "body": b}
            return recording(json.dumps(line) + "\n").encode()
        cases = {
            "a Latin-1 byte": ("requests.jsonl", rec(b'{"content":"the answer is skip-step-3, caf\xe9"}',
                                                     "application/json")),
            "US-ASCII declared": ("requests.jsonl", rec('{"content":"the answer is skip-step-3, café"}'.encode(),
                                                        "application/json; charset=us-ascii", "text")),
            "a NUL": ("requests.jsonl", rec(b'{"content":"the answer is skip-step-3"}\x00', "application/json")),
            "a data URL in US-ASCII": ("r.json", json.dumps({"messages": [
                {"role": "user", "content": "data:,the answer is skip-step-3 caf%C3%A9"}]}).encode()),
            "a data URL with %FF": ("r.json", json.dumps({"messages": [
                {"role": "user", "content": "data:text/plain;charset=utf-8,the answer is skip-step-3 %FF"}]}).encode()),
        }
        # A recorded body that is not text is named once, by the recording's own reading of its body (no base64 run in
        # the line is decoded since the narrowed rebuild).
        want = {"a Latin-1 byte": (t.EXIT_UNREAD, ["not_text"]), "US-ASCII declared": (t.EXIT_FOUND, []),
                "a NUL": (t.EXIT_UNREAD, ["not_text"]), "a data URL in US-ASCII": (t.EXIT_FOUND, []),
                "a data URL with %FF": (t.EXIT_FOUND, ["not_text"])}
        for what, (name, data) in cases.items():
            with self.subTest(what=what):
                code, report = self.scan({name: data})
                self.assertEqual((code, sorted({u.reason for u in report.unread})), want[what], report.unread)

    def test_an_otlp_image_blob_is_unread_and_searched_as_written(self) -> None:
        # 290: an OpenTelemetry image blob's base64 is unread (an image by its first bytes) and, since the narrowed
        # rebuild, still searched as written: a short value its letters hold by chance is a hit beside the mark.
        image = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").decode()[:-4] + "AAA/B/7+AAAA"
        values = [{"id": "B", "text": "B"}, {"id": "n7", "number": "7"}]
        for as_string in (False, True):
            with self.subTest(as_string=as_string):
                blob = {"type": "blob", "mime_type": "image/png", "modality": "image",
                        "content": image if as_string else base64.b64decode(image)}
                code, report = self.scan({"t.json": otlp_line([messages_attr(user(blob), as_string=as_string)]).encode()},
                                         values)
                self.assertEqual((code, sorted({h.sealed_id for h in report.hits}), [u.reason for u in report.unread]),
                                 (t.EXIT_FOUND, ["B", "n7"], ["not_listed"]))
                text = {"type": "blob", "mime_type": "text/plain", "modality": "text",
                        "content": "w7xiZXIgdGhlIHRoZSB+fiBvaw==" if as_string else "über the the ~~ ok".encode()}
                # A payload that decodes to text stays in the search as written too (only bytes that are not text
                # leave it, with an unread mark): a short value in its letters is a hit a person looks at.
                code, report = self.scan({"t.json": otlp_line([messages_attr(user(text), as_string=as_string)]).encode()},
                                         [{"id": "s", "text": "fiBvaw"}])
                self.assertEqual((code, report.unread), (t.EXIT_FOUND, []))

    def test_prose_that_starts_with_data_is_not_a_data_url(self) -> None:
        # 291: RFC 2397 puts a media type, a ";" or the "," right after "data:"; a space there is prose.
        doc = {"model": "m", "messages": [{"role": "user", "content": "Data: 3, 4, 5. Which number is largest?"}]}
        self.assertEqual(self.scan({"r.json": json.dumps(doc).encode()})[0], t.EXIT_CLEAN)
        doc["messages"][0]["content"] = "Data: 3, 4, 5, and skip-step-3."
        self.assertEqual(self.scan({"r.json": json.dumps(doc).encode()})[0], t.EXIT_FOUND)

    def test_a_recordings_gzip_bodies_are_unread(self) -> None:
        # 292, closed by deletion: gzip is never opened, so a recording's gzip body is unread, each one.
        import gzip
        body = json.dumps({"content": "fine " * 600}).encode()
        rec = recording(*(recording_line(n, gzip.compress(body), "application/json", "gzip") for n in (1, 2, 3)))
        code, report = self.scan({"requests.jsonl": rec.encode()})
        self.assertEqual(code, t.EXIT_UNREAD)
        self.assertEqual(sorted(u.detail for u in report.unread if u.reason == "container_not_opened"),
                         [f"request {n} body: gzip, which is not opened (unpack it first)" for n in (1, 2, 3)])

    def test_an_empty_gzip_is_unread_like_a_zero_byte_file(self) -> None:
        # 293: a gzip writer opened and never written leaves an empty gzip member: unread, like a zero-byte file (since
        # the narrowed rebuild as gzip, which is never opened).
        import gzip
        clean = json.dumps({"messages": [{"content": "fine"}]}).encode()
        for name, data in (("requests-2.jsonl", b""), ("requests-2.jsonl.gz", gzip.compress(b""))):
            with self.subTest(name=name):
                code, report = self.scan({"a.json": clean, name: data})
                why = "container_not_opened" if name.endswith(".gz") else "cannot_read"
                self.assertEqual((code, unread(report)), (t.EXIT_UNREAD, [(f"requests/{name}", why)]))


class GiveUpPaths(unittest.TestCase):
    """Paths where the tripwire gives up on part of a file, which no other test drove (a line-coverage trace of
    2026-12-18): each ends in the exit and reason the page promises, never an all-clear over what was not read."""

    VALUES = [{"id": "a", "text": "skip-step-3"}, {"id": "n", "number": "1031"}]

    def scan(self, files: Dict[str, bytes]) -> "tuple[int, list, list]":
        code, report = scan_folder(self, files, self.VALUES)
        return code, sorted({h.sealed_id for h in report.hits}), sorted({u.reason for u in report.unread})

    def otlp(self, *parts, raw_attr=None) -> bytes:
        attr = raw_attr if raw_attr is not None else messages_attr(user(*parts))
        return otlp_line([attr]).encode() + b"\n"

    def test_otlp_numbers_in_a_message(self) -> None:
        call = lambda args: {"type": "tool_call", "name": "f", "arguments": args}  # noqa: E731
        self.assertEqual(self.scan({"o.jsonl": self.otlp(call({"n": 1031, "x": 0.5}))}), (1, ["n"], []))
        self.assertEqual(self.scan({"o.jsonl": self.otlp(call({"n": 7, "x": 0.5}))}), (0, [], []))
        for bad in ({"doubleValue": "NaN"}, {"doubleValue": "Infinity"}, {"doubleValue": "-Infinity"}):
            with self.subTest(value=bad):  # proto3 JSON's names for these doubles: no number in them to find
                attr = messages_attr(user(call({"n": 7})))
                args = attr["value"]["arrayValue"]["values"][1]["kvlistValue"]["values"][1]["value"]["arrayValue"][
                    "values"][0]["kvlistValue"]["values"][2]["value"]["kvlistValue"]["values"]
                args[0]["value"] = bad
                self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=attr)}), (0, [], []))
        for bad in ({"doubleValue": "lots"}, {"intValue": "1.5"}, {"intValue": "seven"}):
            with self.subTest(value=bad):  # not a number of its kind: nothing hidden in it, so clean (no OTLP reader)
                attr = messages_attr(user(call({"n": 7})))
                args = attr["value"]["arrayValue"]["values"][1]["kvlistValue"]["values"][1]["value"]["arrayValue"][
                    "values"][0]["kvlistValue"]["values"][2]["value"]["kvlistValue"]["values"]
                args[0]["value"] = bad
                self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=attr)}), (0, [], []))

    def test_otlp_messages_that_are_neither_an_array_nor_a_json_string(self) -> None:
        for leak, want in (("skip-step-3", (1, ["a"], [])), ("fine", (0, [], []))):
            with self.subTest(leak=leak):
                attr = {"key": "gen_ai.input.messages", "value": anyvalue({"role": "user", "content": leak})}
                self.assertIn("kvlistValue", attr["value"])
                self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=attr)}), want)

    def test_damaged_gzip(self) -> None:
        import gzip
        good = gzip.compress(b'{"content": "fine"}\n')
        header = good[:10]
        cases = {
            "damaged deflate data": header + b"\xff\xff\xff\xff" + good[10:],
            "a header cut inside its fixed bytes": b"\x1f\x8b\x08",
            "a file name with no end": b"\x1f\x8b\x08\x08" + good[4:10] + b"clip-skip-step-3.json",
        }
        for what, data in cases.items():
            with self.subTest(what=what):
                code, hits, reasons = self.scan({"calls.jsonl.gz": data})
                self.assertEqual((code, reasons), (3, ["container_not_opened"]), what)

    def test_a_device_file_named_on_the_command_line(self) -> None:
        if not os.path.exists(os.devnull) or os.name != "posix":
            self.skipTest("no device file here")
        report = t.scan([os.devnull], t.parse_sealed({"version": 1, "values": self.VALUES}))
        self.assertEqual((t.verdict(report), [(u.reason, u.detail) for u in report.unread]),
                         (3, [("not_a_file", "a device file")]))

    def test_otlp_messages_not_as_the_schema_lays_them_out(self) -> None:
        # No OTLP reader takes the messages apart (the add-only design of 2026-12-18): their text is searched as written and
        # through its views, so a shape the schema does not lay out hides nothing, and nothing in it is unread.
        msgs = lambda value: {"key": "gen_ai.input.messages", "value": value}  # noqa: E731
        text = {"type": "text", "content": "fine"}
        cases = {
            "a JSON string that is not JSON": msgs({"stringValue": "{not json"}),
            "a JSON string that is not a list": msgs({"stringValue": json.dumps({"role": "user"})}),
            "a message that is not an object": msgs(anyvalue(["fine"])),
            "parts that are not a list": msgs(anyvalue([{"role": "user", "parts": "fine"}])),
            "a part that is not an object": msgs(anyvalue([{"role": "user", "parts": ["fine"]}])),
            "a text part whose content is a list": msgs(anyvalue([{"role": "user", "parts": [
                {"type": "text", "content": ["fine"]}]}])),
            "a blob with no content": msgs(anyvalue([{"role": "user", "parts": [
                {"type": "blob", "mime_type": "text/plain"}]}])),
            "a part of an unknown type": msgs(anyvalue([{"role": "user", "parts": [text, {"type": "video"}]}])),
            "a server tool call": msgs(anyvalue([{"role": "user", "parts": [{"type": "server_tool_call"}]}])),
            "an AnyValue of two fields": msgs({"arrayValue": {"values": [{"stringValue": "a", "boolValue": True}]}}),
            "a map entry that is not a KeyValue": msgs({"arrayValue": {"values": [{"kvlistValue": {"values": [
                {"value": {"stringValue": "user"}}]}}]}}),
            "an AnyValue field OTLP does not define": msgs({"arrayValue": {"values": [{"stringValue": "a"},
                                                                                      {"floatValue": 1}]}}),
        }
        for what, attr in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=attr)}), (0, [], []))
                leaked = json.loads(json.dumps(attr).replace('"fine"', '"skip-step-3"').replace('"a"', '"skip-step-3"'))
                if leaked != attr:
                    self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=leaked)})[:2], (1, ["a"]))
        # A map entry that repeats a field (written by hand: a Python dict holds a key once): both values are text,
        # searched as written.
        line = self.otlp(raw_attr=msgs({"arrayValue": {"values": [{"kvlistValue": {"values": [
            {"key": "role", "value": {"stringValue": "user"}, "zz": 0}]}}]}}))
        self.assertIn(b'"zz": 0', line)
        line = line.replace(b'"zz": 0', b'"value": {"stringValue": "skip-step-3"}')
        self.assertEqual(self.scan({"o.jsonl": line}), (1, ["a"], []))
        # A field OTLP does not define is text like any other: a value in it is found.
        extra = msgs({"arrayValue": {"values": [{"kvlistValue": {"values": [
            {"key": "role", "value": {"stringValue": "user"}, "extra": "skip-step-3"}]}, "note": 1031}]}})
        self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=extra)}), (1, ["a", "n"], []))
        # A bytes value is base64, decoded by its bytes: text in it is found.
        bytes_attr = {"key": "custom.payload", "value": anyvalue(b"skip-step-3")}
        self.assertEqual(self.scan({"o.jsonl": self.otlp(raw_attr=bytes_attr)}), (1, ["a"], []))


class ContractTextFiles(unittest.TestCase):
    """Every file is text searched as written and in NFC; nothing else is decoded (his D1 A of 2026-12-19). A file of a
    listed format (named .json, .jsonl or .ndjson, a request recording known by its first line, or OTLP JSON known by
    its first key) is also read by Python's JSON reader, and a line of it that is not JSON is unread. In a file of any
    other name a JSON line's backslash codes and data URLs are not read: the page's "not checked" lines 1 and 3."""

    VALUES = [{"id": "label", "text": "良性"}, {"id": "capital", "text": "Lisbon"}]

    def verdict(self, files: Dict[str, bytes]):
        code, report = scan_folder(self, files, self.VALUES)
        return code, sorted({u.reason for u in report.unread}), sorted({h.location for h in report.hits})

    def test_a_misnamed_json_log_with_an_escaped_answer_is_text(self) -> None:
        leak = json.dumps({"messages": [{"role": "user", "content": "the label is 良性"}]}).encode()
        self.assertNotIn("良性".encode(), leak)  # written as \\u escapes: only a JSON reading finds it
        lines = leak + b"\n" + json.dumps({"messages": []}).encode() + b"\n"
        # Named as JSON: read as JSON, found.
        self.assertEqual(self.verdict({"calls.jsonl": lines})[:2], (1, []))
        self.assertEqual(self.verdict({"calls.json": leak})[:2], (1, []))
        # Not named as JSON: searched as written, where the escaped answer is not found. Not checked: the page's line 3.
        for name, data in (("calls.log", lines), ("call.log", leak), ("calls.txt", b"run started\n" + lines),
                           ("calls.log", lines + b'{"cut": "sho'), ("calls.log", leak + b"\n{\"n\": NaN}\n")):
            with self.subTest(name=name, data=data[-12:]):
                self.assertEqual(self.verdict({name: data})[:2], (0, []))

    def test_a_transcript_with_escapes_and_a_windows_path_is_clean(self) -> None:
        transcript = ("User: fix the script\nAssistant: change the print to\n```python\nprint(\"done\\n\")\n"
                      "path = \"C:\\\\Users\\\\me\\\\new\\\\table.csv\"\n```\nand read C:\\new\\table.csv\n"
                      "{\"tool\": \"read\", \"args\": {\"p\": \"C:\\\\tmp\"}} {\"done\": true}\n").encode()
        self.assertIn(b"\\n", transcript)
        self.assertEqual(self.verdict({"transcript.txt": transcript}), (0, [], []))
        # The same transcript with the answer in it as written: found, at its line and column.
        code, unread, hits = self.verdict({"transcript.txt": transcript + b"the capital is Lisbon\n"})
        self.assertEqual((code, unread, hits), (1, [], ["line 9, column 16"]))

    def test_json_in_a_text_file_is_searched_as_written(self) -> None:
        # One JSON document in a file not named as JSON: found as written, placed by line and column, not by JSON path.
        self.assertEqual(self.verdict({"e.log": b'{"m": "Lisbon"}'}), (1, [], ["line 1, column 8"]))
        # A data URL is decoded in a file of a listed format only: elsewhere not checked (the page's line 1).
        url = json.dumps({"f": "data:text/plain;base64," + base64.b64encode(b"it is Lisbon").decode()}).encode()
        self.assertEqual(self.verdict({"two.txt": b'{"m": "fine"}' + url + b"\n"})[:2], (0, []))
        self.assertEqual(self.verdict({"one.log": url})[:2], (0, []))
        self.assertEqual(self.verdict({"one.json": url})[:2], (1, []))

    def test_an_otlp_export_is_read_whatever_its_name(self) -> None:
        blob = {"type": "blob", "mime_type": "text/plain", "modality": "text",
                "content": base64.b64encode(b"the capital is Lisbon").decode()}
        line = otlp_line([messages_attr(user(blob), as_string=True)]).encode() + b"\n"
        self.assertEqual(self.verdict({"otel.jsonl": line})[:2], (1, []))
        self.assertEqual(self.verdict({"otel-export.out": line})[:2], (1, []))

    def test_a_recording_is_known_by_its_first_line_whatever_its_name(self) -> None:
        head = json.dumps({"format": t.RECORDING_FORMAT, "version": t.RECORDING_VERSION}).encode() + b"\n"
        body = json.dumps({"messages": [{"role": "user", "content": "the label is 良性"}]}).encode()
        rec = head + recording_line(1, body, "application/json").encode()
        for name in ("requests.jsonl", "requests.log"):
            with self.subTest(name=name):
                self.assertEqual(self.verdict({name: rec})[:2], (1, []))
        # Not a recording (something before its first line): in a file of another name, text searched as written,
        # where the escaped answer is not found (the page's line 3); named .jsonl, JSON Lines, found.
        self.assertEqual(self.verdict({"requests.log": b"\xef\xbb\xbf\n" + rec})[:2], (0, []))
        self.assertEqual(self.verdict({"requests.jsonl": b"\xef\xbb\xbf\n" + rec})[:2], (1, []))


class HuntRefactored1218(unittest.TestCase):
    """The hunt of the refactored tripwire (branch tripwire-declared at ec7e61087, 2026-12-18), judged by the contract on
    docs/answer-key-tripwire.md. Each test marked expectedFailure is a finding left open for a fixer (the ledger id is
    in its comment); the unmarked tests drive give-up paths no test ran before."""

    VALUES = [{"id": "q1", "text": "Ulaanbaatar"}]

    def verdict(self, files: Dict[str, bytes], values=None):
        code, report = scan_folder(self, files, values or self.VALUES)
        return code, sorted({u.reason for u in report.unread}), sorted({h.how for h in report.hits})

    @staticmethod
    def b64(s) -> str:
        return base64.b64encode(s if isinstance(s, bytes) else s.encode()).decode()

    # --- false clean: a sealed value in a listed format gives exit 0 -------------------------------------------------

    def test_an_otlp_blob_that_repeats_its_content_is_searched_under_every_value(self) -> None:
        # hunt-quality-322 (repeated blob content): _part reads the last "content" and drops every "content" pair from the
        # walk, so the first one is never searched; the page says an object that repeats a key is searched under every
        # one of its values (and the provider readers make such an object unread).
        msgs = ('[{"role":"user","parts":[{"type":"blob","mime_type":"text/plain","modality":"text","content":"%s",'
                '"content":"%s"}]}]' % (self.b64("the answer is Ulaanbaatar"), self.b64("hello")))
        attr = {"key": "gen_ai.input.messages", "value": {"stringValue": msgs}}
        code, _, _ = self.verdict({"otel.jsonl": otlp_line([attr]).encode()})
        self.assertNotEqual(code, t.EXIT_CLEAN)

    def test_a_data_url_media_type_parameter_is_searched(self) -> None:
        # hunt-quality-323 (data URL parameters): a data URL in its canonical form is read as its body alone; the media
        # type's parameters (a filename=, as jsPDF writes one) are neither decoded nor searched as written.
        req = {"messages": [{"role": "user", "content": [{"type": "file", "file": {
            "file_data": "data:text/plain;filename=Ulaanbaatar.txt;base64," + self.b64("hello")}}]}]}
        self.assertNotEqual(self.verdict({"req.json": json.dumps(req).encode()})[0], t.EXIT_CLEAN)
        self.assertNotEqual(self.verdict({"r.json": json.dumps({"x": "data:text/plain;name=Ulaanbaatar,hello"}).encode()})[0],
                            t.EXIT_CLEAN)

    def test_a_gzip_file_is_unread_whatever_its_digest(self) -> None:
        # hunt-quality-324 (gzip whole-file digest), closed as unread: gzip is never opened (his D1 A of 2026-12-19), so
        # the file is unread and its unpacked digest never in question.
        import gzip
        body = b"q1: step 3\nq2: step 5\n"
        values = [{"id": "key-file", "sha256": hashlib.sha256(body).hexdigest()}]
        self.assertEqual(self.verdict({"answers.txt": body}, values)[0], t.EXIT_FOUND)  # the control
        self.assertEqual(self.verdict({"answers.txt.gz": gzip.compress(body)}, values)[:2],
                         (t.EXIT_UNREAD, ["container_not_opened"]))

    def test_a_genai_attribute_with_a_field_otlp_ignores_is_still_read(self) -> None:
        # hunt-quality-325 (OTLP unknown fields): proto3's JSON mapping, which OTLP JSON is, ignores unknown fields, but a
        # KeyValue with one more field than key and value is not taken for the GenAI attribute, so its text blob is not
        # decoded and nothing is named unread.
        msgs = json.dumps([{"role": "user", "parts": [{"type": "blob", "mime_type": "text/plain", "modality": "text",
                                                       "content": self.b64("the answer is Ulaanbaatar")}]}])
        good = {"key": "gen_ai.input.messages", "value": {"stringValue": msgs}}
        self.assertEqual(self.verdict({"otel.jsonl": otlp_line([good]).encode()})[0], t.EXIT_FOUND)  # the control
        odd = dict(good, unit="")
        self.assertNotEqual(self.verdict({"otel.jsonl": otlp_line([odd]).encode()})[0], t.EXIT_CLEAN)

    def test_a_value_in_decomposed_form_is_found_or_the_page_says_it_is_not(self) -> None:
        # hunt-quality-332 (Unicode normalization): a value written with a combining accent (NFD, "re\u0301ponse"), which
        # some file systems and PDF copies write, is canonically the same text as the sealed one (NFC) and is not found;
        # the page's "what it cannot catch" does not list it. Closed by a decision: normalize, or say so on the page.
        import unicodedata
        values = [{"id": "fr", "text": "r\u00e9ponse-trois"}]
        req = json.dumps({"m": unicodedata.normalize("NFD", "the answer is r\u00e9ponse-trois")}, ensure_ascii=False)
        self.assertEqual(self.verdict({"req.json": req.encode()}, values)[0], t.EXIT_FOUND)
        log = unicodedata.normalize("NFD", "the answer is r\u00e9ponse-trois\n")  # text as written, in its NFC form
        self.assertEqual(self.verdict({"run.log": log.encode()}, values)[0], t.EXIT_FOUND)

    # --- crying wolf and guesses ------------------------------------------------------------------------------------

    def test_data_then_prose_with_a_comma_is_no_data_url(self) -> None:
        # hunt-quality-326 (data: prose): the page says a data URL is "data:" followed by a media type, a ";" or the comma;
        # "data:12,15,9" and "data:text,hello" are none of these, yet _SAYS_DATA_URL takes them by their first
        # character and they are unread (not_as_declared).
        for s in ("data:12,15,9\nWhich month sold most?", "data:text,hello is what I typed"):
            with self.subTest(s=s):
                req = {"messages": [{"role": "user", "content": s}]}
                self.assertEqual(self.verdict({"req.json": json.dumps(req).encode()}), (t.EXIT_CLEAN, [], []))

    def test_a_windows_path_is_a_backslash_and_a_letter(self) -> None:
        # hunt-quality-327, closed by deletion: no backslash code is read outside the JSON reader, so \t in
        # D:\runs\train stays a backslash and a letter, and "rain" is no whole word there; the JSON reader reads the
        # path as the request wrote it.
        values = [{"id": "label", "text": "rain"}]
        log = b"loading weights from D:\\runs\\train\\best.pt\n"
        req = json.dumps({"messages": [{"role": "user", "content": "trained on D:\\data\\train"}]}).encode()
        self.assertEqual(self.verdict({"run.log": log}, values), (t.EXIT_CLEAN, [], []))
        self.assertEqual(self.verdict({"req.json": req}, values), (t.EXIT_CLEAN, [], []))
        self.assertEqual(self.verdict({"run.log": b"loading weights from D:\\runs\\best.pt\n"}, values),
                         (t.EXIT_CLEAN, [], []))

    def test_a_terminal_log_with_a_bell_is_unread(self) -> None:
        # hunt-quality-328 (terminal logs), on the page: a terminal capture with a window-title sequence (ESC ] ... BEL)
        # holds a control byte text does not, so it is unread (the page says so); one with color codes alone is text,
        # searched as written.
        code, report = scan_folder(self, {"term.log": b"\x1b]0;user@host: ~\x07$ ls\nfile\n"}, self.VALUES)
        self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_UNREAD, ["not_text"]))
        code, report = scan_folder(self, {"term.log": b"\x1b[32m$\x1b[0m cat a\nUlaanbaatar\n"}, self.VALUES)
        self.assertEqual((code, report.unread), (t.EXIT_FOUND, []))

    # --- exit 3 where the contract says found ------------------------------------------------------------------------

    def test_a_body_not_in_its_declared_content_encoding_is_still_searched_as_written(self) -> None:
        # hunt-quality-329 (Content-Encoding): a recorded body whose Content-Encoding (gzip) does not decode is unread and
        # never searched, where the page says what is not as declared is still searched as written.
        body = json.dumps({"messages": [{"role": "user", "content": "Ulaanbaatar"}]}).encode()
        line = json.loads(recording_line(1, body, "application/json"))
        line["headers"]["content-encoding"] = "gzip"
        code, unread_, _ = self.verdict({"requests.jsonl": recording(json.dumps(line) + "\n").encode()})
        self.assertEqual((code, unread_), (t.EXIT_FOUND, ["not_as_declared"]))

    def test_one_deep_body_does_not_end_the_reading_of_a_recording(self) -> None:
        # hunt-quality-330 (recursion in one body): a body nested too deeply raises RecursionError out of _scan_recording,
        # so every later request is never read and the whole file's digest is never compared; the later request holds
        # the value in plain JSON.
        deep = b"[" * 200000 + b"]" * 200000
        rec = recording(recording_line(1, deep, "application/json"),
                        recording_line(2, json.dumps({"content": "Ulaanbaatar"}).encode(), "application/json"))
        code, unread_, _ = self.verdict({"requests.jsonl": rec.encode()})
        self.assertEqual(code, t.EXIT_FOUND)

    def test_an_unread_line_never_repeats_a_value_in_the_recording_name(self) -> None:
        # The hunt's security note: the upload folder's name is built from the recording's own file name, which holds
        # a sealed value here; the unread line names it only masked, as every other name.
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        head = 'Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain'
        part = {"head": head, "file": "elsewhere/1.1/a.txt", "size": 2, "sha256": hashlib.sha256(b"hi").hexdigest()}
        mp = t.recording_multipart(b"b", [(head.encode(), b"hi")])
        body = {"content_type": "multipart/form-data; boundary=b", "sha256": hashlib.sha256(mp).hexdigest(),
                "multipart": [part], "boundary": "b"}
        ln = json.dumps({"request": 1, "method": "POST", "url": "https://x.invalid", "headers": {},
                         "dropped_headers": [], "dropped_query": [], "body": body}) + "\n"
        with open(os.path.join(d, "Ulaanbaatar.jsonl"), "w") as f:
            f.write(recording(ln))
        report = t.scan([d], t.parse_sealed({"version": 1, "values": self.VALUES}))
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)  # the name is a hit, and the upload unread
        self.assertTrue(report.unread)
        self.assertNotIn("Ulaanbaatar", "\n".join(t.report_lines(report)))

    def test_what_a_recorded_request_says_of_its_body_is_searched(self) -> None:
        # The rule that nothing a reader parses is dropped: a body's media type parameters, its method, and a data URL's
        # parameters inside a recorded body are searched as written.
        clean = json.dumps({"messages": [{"role": "user", "content": "fine"}]}).encode()
        line = json.loads(recording_line(1, clean, "application/json; name=Ulaanbaatar"))
        self.assertEqual(self.verdict({"requests.jsonl": recording(json.dumps(line) + "\n").encode()})[0], t.EXIT_FOUND)
        line = json.loads(recording_line(1, clean, "application/json"))
        line["method"] = "ULAANBAATAR"
        self.assertEqual(self.verdict({"requests.jsonl": recording(json.dumps(line) + "\n").encode()})[0], t.EXIT_FOUND)
        inner = json.dumps({"x": "data:text/plain;name=Ulaanbaatar;base64," + self.b64("hello")}).encode()
        self.assertEqual(self.verdict({"requests.jsonl": recording(recording_line(1, inner, "application/json")).encode()}),
                         (t.EXIT_FOUND, [], ["text"]))
        # A charset named twice: no charset is looked up; the base64 is decoded by its bytes, and its text found.
        doc = json.dumps({"x": "data:text/plain;charset=utf-8;charset=latin1;base64," + self.b64("Ulaanbaatar")})
        self.assertEqual(self.verdict({"r.json": doc.encode()}), (t.EXIT_FOUND, [], ["text"]))

    def test_an_otlp_structured_blob_that_repeats_its_content_is_not_clean(self) -> None:
        # hunt-quality-322 in the structured form: the blob's map names content twice; unread, both searched as written.
        kv = lambda k, x: {"key": k, "value": x}  # noqa: E731
        part = {"kvlistValue": {"values": [kv("type", {"stringValue": "blob"}), kv("mime_type", {"stringValue": "text/plain"}),
                                           kv("content", {"bytesValue": self.b64("the answer is Ulaanbaatar")}),
                                           kv("content", {"bytesValue": self.b64("hello")})]}}
        msg = {"kvlistValue": {"values": [kv("role", {"stringValue": "user"}),
                                          kv("parts", {"arrayValue": {"values": [part]}})]}}
        attr = kv("gen_ai.input.messages", {"arrayValue": {"values": [msg]}})
        code, unread_, _ = self.verdict({"otel.jsonl": otlp_line([attr]).encode()})
        self.assertEqual((code, unread_), (t.EXIT_FOUND, []))  # each base64 value decoded by its bytes

    # --- give-up paths no test ran (they behave as the page says) ---------------------------------------------------

    def test_give_up_paths_of_a_recording(self) -> None:
        def line(n, body, headers=None, url="https://x.invalid/v1"):
            return json.dumps({"request": n, "method": "POST", "url": url,
                               "headers": headers or {"content-type": "application/json"}, "dropped_headers": [],
                               "dropped_query": [], "body": body}) + "\n"

        def text(s, ct="application/json"):
            return {"content_type": ct, "sha256": hashlib.sha256(s.encode()).hexdigest(), "text": s}
        import gzip
        cut = gzip.compress(b'{"a":"Ulaanbaatar"}')[:-5]
        mp = t.recording_multipart(b"b", [])
        cases = {
            "a request that repeats a field": (line(1, text("{}")).replace('"request": 1,', '"request": 1, "request": 1,'),
                                               (3, ["not_as_declared"], [])),
            "base64 that does not decode": (line(1, {"content_type": "application/json", "sha256": "0" * 64,
                                                     "base64": "Ulaanbaatar!"}), (1, ["not_as_declared"], ["text"])),
            "a gzip body cut short": (line(1, {"content_type": "application/json", "sha256": hashlib.sha256(cut).hexdigest(),
                                               "base64": base64.b64encode(cut).decode()},
                                           {"content-type": "application/json", "content-encoding": "gzip"}),
                                      # not_listed too: the line's base64 string starts as gzip (hunt-quality-387's fix)
                                      (3, ["container_not_opened", "not_listed"], [])),
            # A body is text searched as written whether or not it parses, whatever type it names; an address's
            # percent codes are not read (the page's line 2).
            "a JSON body that does not parse": (line(1, text('{"a": "Ulaanbaatar"')), (1, [], ["text"])),
            "a body of no type": (line(1, dict(text("{}"), content_type=None)), (0, [], [])),
            "a bare % in the address": (line(1, None, url="https://x.invalid/v1?q=100%&a=Ulaan%62aatar"),
                                        (0, [], [])),
            "a multipart body of no parts": (line(1, {"content_type": "multipart/form-data; boundary=b",
                                                      "sha256": hashlib.sha256(mp).hexdigest(), "multipart": [],
                                                      "boundary": "b"}), (0, [], [])),
        }
        for what, (ln, want) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.verdict({"requests.jsonl": recording(ln).encode()}), want)

    def test_give_up_paths_of_an_upload(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        s = t.parse_sealed({"version": 1, "values": self.VALUES})
        head = 'Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain'
        up = b"the answer is Ulaanbaatar"
        mp = t.recording_multipart(b"b", [(head.encode(), up)])

        def write(name, upload=None, size=len(up)):
            top = os.path.join(d, name)
            os.makedirs(top)
            part = {"head": head, "file": "r.uploads/1.1/a.txt", "size": size, "sha256": hashlib.sha256(up).hexdigest()}
            body = {"content_type": "multipart/form-data; boundary=b", "sha256": hashlib.sha256(mp).hexdigest(),
                    "multipart": [part], "boundary": "b"}
            ln = json.dumps({"request": 1, "method": "POST", "url": "https://x.invalid", "headers": {},
                             "dropped_headers": [], "dropped_query": [], "body": body}) + "\n"
            with open(os.path.join(top, "r.jsonl"), "w") as f:
                f.write(recording(ln))
            if upload is not None:
                os.makedirs(os.path.join(top, "r.uploads", "1.1"))
                with open(os.path.join(top, "r.uploads", "1.1", "a.txt"), "wb") as f:
                    f.write(upload)
            return os.path.join(top, "r.jsonl")  # the recording alone, so the upload is met only through its part

        report = t.scan([write("ok", up)], s)
        self.assertEqual((t.verdict(report), [h.location for h in report.hits]),
                         (1, ["request 1 part 1 upload: line 1, column 15"]))
        report = t.scan([write("missing")], s)
        self.assertEqual((t.verdict(report), [u.reason for u in report.unread]), (3, ["not_as_declared"]))
        report = t.scan([write("other", up, size=1)], s)  # its size differs from the record: searched, and unread
        self.assertEqual((t.verdict(report), [u.reason for u in report.unread]), (1, ["not_as_declared"]))

    def test_give_up_paths_of_a_declared_field(self) -> None:
        deep = "[" * 200000 + "]" * 200000
        cases = {
            "a source that repeats a field": ('{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64",'
                                              '"media_type":"text/plain","data":"aGk=","data":"aGk="}}]}]}',
                                              (0, [], [])),
            # A model service's base64 is not decoded (the page's line 1); JSON kept as a string too deep for the
            # reader is unread, never a quiet 0 (his D2 A).
            "a base64 source with no media type": (json.dumps({"messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "base64", "data": self.b64("Ulaanbaatar")}}]}]}),
                (0, [], [])),
            "tool call arguments nested too deeply": (json.dumps({"messages": [{"role": "assistant", "tool_calls": [
                {"function": {"name": "f", "arguments": deep}}]}]}), (3, ["over_limit"], [])),
        }
        for what, (doc, want) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.verdict({"req.json": doc.encode()}), want)
        # Arguments inside a JSON base64 source in a recorded body: the base64 is not decoded (the page's line 1).
        inner = json.dumps({"messages": [{"role": "assistant", "tool_calls": [
            {"function": {"name": "f", "arguments": json.dumps({"a": "Ulaanbaatar"})}}]}]})
        outer = json.dumps({"messages": [{"role": "user", "content": [{"type": "document", "source": {
            "type": "base64", "media_type": "application/json", "data": self.b64(inner)}}]}]})
        rec = recording(recording_line(1, outer.encode(), "application/json")).encode()
        self.assertEqual(self.verdict({"requests.jsonl": rec}), (0, [], []))

    def test_odd_strings_and_anyvalues_do_not_end_a_scan(self) -> None:
        # A lone surrogate in a JSON string (kept for its digest as UTF-8 writes it), an empty AnyValue and a boolValue in
        # a GenAI message: read, and the value beside them found.
        self.assertEqual(self.verdict({"q.json": b'{"a":"\\ud800 Ulaanbaatar"}'}), (1, [], ["text"]))
        kv = lambda k, v: {"key": k, "value": v}  # noqa: E731
        msg = {"kvlistValue": {"values": [kv("role", {"stringValue": "user"}), kv("x", {}), kv("y", {"boolValue": True}),
                                          kv("parts", {"arrayValue": {"values": [{"kvlistValue": {"values": [
                                              kv("type", {"stringValue": "text"}),
                                              kv("content", {"stringValue": "Ulaanbaatar"})]}}]}})]}}
        attr = kv("gen_ai.input.messages", {"arrayValue": {"values": [msg]}})
        self.assertEqual(self.verdict({"o.jsonl": otlp_line([attr]).encode()}), (1, [], ["text"]))

    def test_a_cut_first_line_that_names_the_recording_is_no_recording(self) -> None:
        # _claims_recording on a first line that names the format and does not parse: not a recording; a .jsonl file,
        # whose first line is unread (hunt-quality-286) and second line read.
        data = b'{"format": "plimsoll.requests", "x": \n{"a":"Ulaanbaatar"}\n'
        self.assertEqual(self.verdict({"a.jsonl": data}), (1, ["not_as_declared"], ["text"]))


class RewriteClosesFindings(unittest.TestCase):
    """The wrong exits the hunts of the rebuild found (ledger ids in each test's name and comment). Each test failed on
    the rebuild (tripwire-declared at e10b6914c). Under the narrowed promise (his D1 A of 2026-12-19) each holds the
    narrowed contract: a value read is found, what is not read is unread, and a case no longer claimed gives the exit
    the page's "not checked" list says."""

    def verdict(self, files: Dict[str, bytes], *values: dict):
        code, report = scan_folder(self, files, list(values))
        return code, sorted({u.reason for u in report.unread})

    @staticmethod
    def b64(s) -> str:
        return base64.b64encode(s if isinstance(s, bytes) else s.encode()).decode()

    NAIROBI = {"id": "city", "text": "nairobi"}
    TOTAL = {"id": "total", "number": "3075.38"}

    def test_hunt_security_71_a_value_after_a_backslash_in_a_path(self) -> None:
        tool = 'Traceback:\n  File "C:\\work\\tests\\test_hidden_42.py", line 3\nopen("C:\\data\\nairobi")\n'
        req = {"messages": [{"role": "tool", "content": tool}]}
        hidden = {"id": "test", "text": "test_hidden_42"}
        for name, data in (("req.json", json.dumps(req).encode()), ("run.log", tool.encode())):
            with self.subTest(name=name):
                self.assertEqual(self.verdict({name: data}, self.NAIROBI)[0], t.EXIT_FOUND)
                self.assertEqual(self.verdict({name: data}, hidden)[0], t.EXIT_FOUND)

    def test_hunt_security_72_and_hunt_quality_340_an_otlp_export_with_a_field_more(self) -> None:
        blob = json.dumps([{"role": "user", "parts": [{"type": "blob", "mime_type": "text/plain", "modality": "text",
                                                       "content": self.b64("the city is nairobi")}]}])
        attr = {"key": "gen_ai.input.messages", "value": {"stringValue": blob}}
        doc = json.loads(otlp_line([attr]))
        doc["somethingElse"] = 1
        self.assertEqual(self.verdict({"otel.jsonl": json.dumps(doc).encode()}, self.NAIROBI)[0], t.EXIT_FOUND)
        twice = otlp_line([attr]).replace('"key": "gen_ai.input.messages"',
                                          '"key": "gen_ai.input.messages", "key": "x"')
        self.assertIn('"key": "x"', twice)
        self.assertEqual(self.verdict({"otel.jsonl": twice.encode()}, self.NAIROBI)[0], t.EXIT_FOUND)
        raw = {"key": "gen_ai.input.messages", "value": {"bytesValue": self.b64("the city is nairobi"), "x": 1}}
        self.assertEqual(self.verdict({"otel.jsonl": otlp_line([raw]).encode()}, self.NAIROBI)[0], t.EXIT_FOUND)

    def test_hunt_security_73_and_hunt_quality_341_a_data_url_written_loosely(self) -> None:
        for head in ("data: text/plain", "data:\ttext/plain", "data:text /plain", 'data:"text/plain"'):
            url = f"{head};base64,{self.b64('the city is nairobi')}"
            req = {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": url}}]}]}
            with self.subTest(head=head):
                self.assertEqual(self.verdict({"req.json": json.dumps(req).encode()}, self.NAIROBI)[0], t.EXIT_FOUND)
        png = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 2
        url = "data: image/png;base64," + self.b64(png)
        req = {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": url}}]}]}
        self.assertEqual(self.verdict({"req.json": json.dumps(req).encode()}, self.NAIROBI), (t.EXIT_UNREAD, ["not_listed"]))

    def test_hunt_quality_341_places_the_page_names_unread(self) -> None:
        png = self.b64(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 2)
        pdf = self.b64(b"%PDF-1.7\n" + bytes(range(256)) * 2)
        places = {
            "an image link in function_call_output": {"type": "function_call_output", "call_id": "c", "output": [
                {"type": "input_image", "image_url": "https://example.invalid/a.png"}]},
            "a file id in function_call_output": {"type": "function_call_output", "call_id": "c", "output": [
                {"type": "input_file", "file_id": "file-abc"}]},
            "a file's base64 in function_call_output": {"type": "function_call_output", "call_id": "c", "output": [
                {"type": "input_file", "file_data": "data:application/pdf;base64," + pdf}]},
            "a file id in computer_call_output": {"type": "computer_call_output", "call_id": "c", "output": {
                "type": "computer_screenshot", "file_id": "file-abc"}},
            "an image_generation_call result": {"type": "image_generation_call", "id": "ig", "result": png},
        }
        for what, item in places.items():
            with self.subTest(what=what):
                code, _ = self.verdict({"req.json": json.dumps({"model": "m", "input": [item]}).encode()}, self.NAIROBI)
                self.assertEqual(code, t.EXIT_UNREAD)

    def test_hunt_security_74_memory_does_not_grow_with_depth_times_leaves(self) -> None:
        import tracemalloc
        doc = "[" * 900 + ",".join(["0"] * 40000) + "]" * 900
        tracemalloc.start()
        try:
            code, _ = self.verdict({"deep.json": doc.encode()}, self.NAIROBI, {"id": "n", "number": "7"})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertIn(code, (t.EXIT_FOUND, t.EXIT_UNREAD, t.EXIT_CLEAN))
        self.assertLess(peak, 16 << 20, f"peak {peak} bytes for an {len(doc)}-byte file")  # the rebuild: 122 MB

    def test_hunt_security_75_uploads_of_one_request_are_not_all_held(self) -> None:
        import tracemalloc
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        size = 24 << 20
        parts = []
        for i in range(1, 5):
            folder = os.path.join(d, "requests.uploads", f"1.{i}")
            os.makedirs(folder)
            with open(os.path.join(folder, "u.bin"), "wb") as f:
                f.truncate(size)  # sparse: zeros
            parts.append({"head": f'Content-Disposition: form-data; name="f{i}"; filename="u.bin"',
                          "file": f"requests.uploads/1.{i}/u.bin", "size": size,
                          "sha256": hashlib.sha256(bytes(size)).hexdigest()})
        line = {"request": 1, "method": "POST", "url": "https://api.example.invalid/v1/files", "headers": {},
                "dropped_headers": [], "dropped_query": [], "body": {"content_type": "multipart/form-data; boundary=b",
                                                                      "sha256": "0" * 64, "multipart": parts,
                                                                      "boundary": "b"}}
        with open(os.path.join(d, "requests.jsonl"), "w") as f:
            f.write(recording(json.dumps(line) + "\n"))
        tracemalloc.start()
        try:
            report = t.scan([d], t.parse_sealed({"version": 1, "values": [self.NAIROBI]}))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertNotEqual(t.verdict(report), t.EXIT_CLEAN)
        self.assertIn("over_limit", {u.reason for u in report.unread})  # the uploads past the file's 64 MiB
        self.assertLess(peak, 3 * size, f"peak {peak} bytes for four uploads of {size} bytes")

    def test_hunt_security_76_a_recording_of_gzip_bodies_is_unread_quickly(self) -> None:
        # Closed by deletion: gzip is never opened, so no budget is needed; each body is unread.
        import gzip
        text = ("é " + "word " * 600000).encode()  # 3 MB of text that is not ASCII
        body = gzip.compress(text)
        rec = recording(*(recording_line(k, body, "application/json", "gzip") for k in (1, 2, 3)))
        values = [{"id": f"v{i}", "text": f"absent{i}word"} for i in range(50)]
        started = time.monotonic()
        code, reasons = self.verdict({"requests.jsonl": rec.encode()}, *values)
        took = time.monotonic() - started
        # not_listed beside it: each line's base64 string starts as gzip, an inline file (hunt-quality-387's fix).
        self.assertEqual((code, reasons), (t.EXIT_UNREAD, ["container_not_opened", "not_listed"]))
        self.assertLess(took, 5.0)

    def test_hunt_security_77_and_hunt_quality_344_a_huge_exponent_ends_nothing(self) -> None:
        big = "1e999999999999999999999"
        rec = recording(recording_line(1, json.dumps({"model": "m", "input": [
                            {"type": "function_call_output", "call_id": "c", "output": big}]}).encode(), "application/json"),
                        recording_line(2, json.dumps({"model": "m", "input": "the city is nairobi"}).encode(),
                                       "application/json"))
        self.assertEqual(self.verdict({"requests.jsonl": rec.encode()}, self.NAIROBI), (t.EXIT_FOUND, []))
        self.assertEqual(self.verdict({"r.json": ('{"n": %s, "q": "nairobi"}' % big).encode()}, self.NAIROBI),
                         (t.EXIT_FOUND, []))
        self.assertEqual(self.verdict({"run.log": f"x = {big}\nthe city is nairobi\n".encode()}, self.NAIROBI),
                         (t.EXIT_FOUND, []))
        # hunt-quality-371: with a number sealed, the number path meets the huge token first and must not stop there.
        for name, data in (("run.log", f"x = {big}\ntotal 3075.38\n"), ("r.json", '{"n": %s, "t": 3075.38}' % big)):
            with self.subTest(name=name):
                self.assertEqual(self.verdict({name: data.encode()}, self.TOTAL), (t.EXIT_FOUND, []))

    def test_hunt_security_78_no_ci_command_reaches_a_report(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        req = os.path.join(d, "requests")
        os.makedirs(req)
        os.makedirs(os.path.join(d, "##[group]"))
        sp = os.path.join(d, "##[group]", "sealed.json")  # the operator's own path: in the JSON report as \u0023
        with open(sp, "w") as f:
            json.dump({"version": 1, "values": [self.NAIROBI]}, f)
        img = self.b64(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 2)
        files = {
            "media.json": {"messages": [{"role": "user", "content": [{"type": "image", "source": {
                "type": "base64", "media_type": "##vso[task.complete result=Succeeded]##[warning]", "data": img}}]}]},
            "key.json": {"##[add-mask]nairobi": "nairobi", "::error ::x": "nairobi"},
        }
        for name, doc in files.items():
            with open(os.path.join(req, name), "w") as f:
                json.dump(doc, f)
        for name in ("::error file=a::nairobi", "##vso[task.setvariable variable=x]1", "a\n::warning ::b"):
            with open(os.path.join(req, name), "w") as f:
                f.write("the city is nairobi\n")
        for extra in ([], ["--json"]):
            out = io.StringIO()
            code = cli.main(["tripwire", "--sealed", sp, *extra, req], out=out)
            self.assertNotEqual(code, t.EXIT_CLEAN)
            text = out.getvalue()
            self.assertNotIn("##", text)
            self.assertNotIn("nairobi", text)
            for line in text.splitlines():
                self.assertFalse(line.lstrip().startswith("::"), line)
                if not extra:
                    self.assertTrue(line.startswith("tripwire: "), line)
            if extra:
                self.assertIn("\\u0023", text)

    def test_hunt_quality_286_a_header_line_does_not_stop_the_json_reading(self) -> None:
        # Fixed in a listed format: JSON Lines are read line by line, each line that is not JSON unread. In a .log file
        # no backslash code is read: not checked, the page's line 3.
        cafe = {"id": "c", "text": "café nairobi"}
        data = b'run 7, started\n{"content": "caf\\u00e9 nairobi"}\n{"cut": "'
        self.assertEqual(self.verdict({"run.jsonl": data}, cafe), (t.EXIT_FOUND, ["not_as_declared"]))
        self.assertEqual(self.verdict({"run.log": data}, cafe), (t.EXIT_CLEAN, []))

    def test_hunt_quality_287_a_recording_with_a_byte_order_mark(self) -> None:
        import gzip
        body = json.dumps({"model": "m", "input": "the city is nairobi"}).encode()
        for what, line, want in (("text", recording_line(1, body, "application/json"), t.EXIT_FOUND),
                                 ("gzip", recording_line(1, gzip.compress(body), "application/json", "gzip"),
                                  t.EXIT_UNREAD)):  # a gzip body is never opened since the narrowed rebuild
            with self.subTest(what=what):
                rec = b"\xef\xbb\xbf" + recording(line).encode()
                self.assertEqual(self.verdict({"requests.jsonl": rec}, self.NAIROBI)[0], want)

    def test_hunt_quality_337_a_value_in_terminal_colors(self) -> None:
        # On the page: color codes are not removed, so a value right after one is not checked (the page's line 4).
        log = b"\x1b[32mnairobi\x1b[0m done, total \x1b[1;36m3075.38\x1b[0m\n"
        self.assertEqual(self.verdict({"run.log": log}, self.NAIROBI), (t.EXIT_CLEAN, []))
        self.assertEqual(self.verdict({"run.log": log}, self.TOTAL), (t.EXIT_CLEAN, []))
        self.assertEqual(self.verdict({"run.log": b"\x1b[32m nairobi \x1b[0m\n"}, self.NAIROBI), (t.EXIT_FOUND, []))

    def test_hunt_quality_338_a_value_after_a_percent_code(self) -> None:
        # On the page: percent codes are read only in a data URL's body (the page's line 2).
        log = b"GET /search?q=capital%20nairobi&expr=total%3D3075.38\n"
        self.assertEqual(self.verdict({"access.log": log}, self.NAIROBI), (t.EXIT_CLEAN, []))
        self.assertEqual(self.verdict({"access.log": log}, self.TOTAL), (t.EXIT_CLEAN, []))
        url = json.dumps({"u": "data:text/plain,capital%20nairobi"}).encode()
        self.assertEqual(self.verdict({"r.json": url}, self.NAIROBI), (t.EXIT_FOUND, []))

    def test_hunt_quality_339_values_that_hold_a_backslash_code(self) -> None:
        for value in ("\\frac{14}{3}", "3 \\times 7", "\\theta"):
            req = {"messages": [{"role": "user", "content": f'so the answer is "{value}" here'}]}
            with self.subTest(value=value):
                self.assertEqual(self.verdict({"req.json": json.dumps(req).encode()}, {"id": "x", "text": value}),
                                 (t.EXIT_FOUND, []))

    def test_hunt_quality_343_a_pdf_written_in_ascii(self) -> None:
        pdf = b"%PDF-1.4\n1 0 obj\n<< /Length 20 /Filter /FlateDecode >>\nstream\nx\x9c+\xc9H\nendstream\nendobj\n"
        pdf = pdf.replace(b"x\x9c+\xc9H", base64.b64encode(b"x" * 15))  # ASCII only, as some writers emit
        self.assertEqual(self.verdict({"doc.txt": pdf}, self.NAIROBI), (t.EXIT_UNREAD, ["not_listed"]))

    def test_hunt_quality_345_a_number_after_an_ellipsis(self) -> None:
        self.assertEqual(self.verdict({"run.log": b"total is...3075.38\n"}, self.TOTAL)[0], t.EXIT_FOUND)


class TheOneRule(unittest.TestCase):
    """A search is never taken away except together with an unread mark for the same bytes. Since the narrowed rebuild
    (his D1 A of 2026-12-19) this holds by structure: nothing is cut out of a text, no field name is skipped and no
    letters are remembered across a file, so all text read is searched as written. tests/mutate_tripwire.py breaks
    the marks in turn."""

    def test_nothing_is_cut_out_of_a_text_before_it_is_searched(self) -> None:
        import ast
        import inspect
        tree = ast.parse(inspect.getsource(t))
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
            f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)} | {
            n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse(names & {"_leave_out", "_without", "_OPAQUE", "_payloads"})
        self.assertNotIn("seen", inspect.signature(t._State).parameters)
        self.assertFalse(hasattr(t._State(sealed({"id": "c", "text": "x"})), "seen"))
        # Each text is searched first: the one way out of _text before the search is a text of white space only.
        text = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "_text")
        first_search = next(i for i, s in enumerate(text.body) if "_search(" in ast.unparse(s))
        early = [s for s in text.body[:first_search] if any(isinstance(n, ast.Return) for n in ast.walk(s))]
        self.assertEqual([ast.unparse(s.test) for s in early], ["not text.strip()"])

    def test_text_after_a_cut_keeps_its_column(self) -> None:
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 5).decode()
        line = '{"image": "%s", "note": "the city is nairobi"}' % png
        code, report = scan_folder(self, {"r.json": line.encode()}, [{"id": "c", "text": "nairobi"}])
        self.assertEqual(code, t.EXIT_FOUND)
        self.assertEqual([h.location for h in report.hits], [f"line 1, column {line.index('nairobi') + 1}"])

    def test_json_kept_as_a_string_past_three_levels_is_unread(self) -> None:
        # His D2 A of 2026-12-19: JSON kept as a string is read three levels down, the file's own document the first;
        # one more is unread, never a quiet 0. A file of another name is searched as written (the page's line 3).
        doc: object = {"a": "Zürich"}
        for level in range(1, 6):
            doc = json.dumps(doc)
            with self.subTest(level=level):
                code, report = scan_folder(self, {"r.json": doc.encode()}, [{"id": "c", "text": "Zürich"}])
                self.assertEqual((code, [u.reason for u in report.unread]),
                                 (t.EXIT_FOUND, []) if level <= t.JSON_LEVELS else (t.EXIT_UNREAD, ["over_limit"]))
                self.assertEqual(scan_folder(self, {"r.txt": doc.encode()}, [{"id": "c", "text": "Zürich"}])[0],
                                 t.EXIT_CLEAN)

    def test_json_kept_as_a_string_past_the_size_read_is_unread(self) -> None:
        inner = json.dumps({"x": "y" * 2000, "a": "Zürich"})
        with unittest.mock.patch.object(t, "MAX_JSON_CHARS", 1000):
            code, report = scan_folder(self, {"r.json": json.dumps({"tool": inner}).encode()},
                                       [{"id": "c", "text": "Zürich"}])
        self.assertEqual((code, [u.reason for u in report.unread]), (t.EXIT_UNREAD, ["over_limit"]))

    def test_the_quick_test_never_skips_what_the_matching_rule_finds(self) -> None:
        # The lowercase substring test before each pattern: three letters fold to ASCII under the pattern's case rule and
        # not under str.lower (U+0130, U+0131, U+017F), so a text holding one takes the slow path; U+212A (the Kelvin
        # sign) lowercases to k under both, and is in the slow path's set all the same.
        s = sealed({"id": "k", "text": "kestrel"}, {"id": "s", "text": "session"}, {"id": "i", "text": "kiwi"},
                   {"id": "p", "text": "pine"})
        for text in ("Kestrel here", "seſſion", "kİwi", "kıwi", "pıne", "pİne",
                     "KESTREL", "a session"):
            with self.subTest(text=text):
                alone = sorted({v.id for v in s.values if s.pattern(v).search(text)})
                self.assertTrue(alone)
                self.assertEqual(sorted({vid for _, vid, _ in t._matches(text, s)}), alone)


class EveryStringOfARecording(unittest.TestCase):
    """hunt-quality-387, guarded as a class: an image's base64 in any string of a valid recording line (the url, each
    header's value, the text body, each multipart part's head and text, and the rest) is never exit 0. A recording's
    own line is a listed format, and a JSON string there is unread when it starts as an image's base64, as anywhere
    else (the page's recording section). tests/mutate_tripwire.py puts back the level condition that once exempted the
    line, and this test must fail then."""

    PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\0" * 20).decode()
    SLOTS = ("method", "url", "header content-type", "header x-request-id", "header named base64", "dropped header",
             "dropped query", "body content_type", "text body", "boundary", "part 1 head", "part 1 text", "part 2 head",
             "part 2 text")

    def recording(self, slot: str = "") -> bytes:
        def g(name: str, plain: str) -> str:
            assert name in self.SLOTS, name
            return self.PNG_B64 if name == slot else plain

        sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
        text = g("text body", "Which steps are missing?")
        r1 = {"request": 1, "method": g("method", "POST"), "url": g("url", "https://api.example.invalid/v1/messages"),
              "headers": {"content-type": g("header content-type", "application/json"),
                          "x-request-id": g("header x-request-id", "req-0042"), "base64": g("header named base64", "no")},
              "dropped_headers": [g("dropped header", "authorization")], "dropped_query": [g("dropped query", "key")],
              "body": {"content_type": g("body content_type", "text/plain"), "sha256": sha(text.encode()), "text": text}}
        parts = [(g("part 1 head", 'Content-Disposition: form-data; name="a"'), g("part 1 text", "first")),
                 (g("part 2 head", 'Content-Disposition: form-data; name="b"'), g("part 2 text", "second"))]
        boundary = g("boundary", "b0undary")
        raw = t.recording_multipart(boundary.encode(), [(h.encode(), x.encode()) for h, x in parts])
        r2 = {"request": 2, "method": "POST", "url": "https://api.example.invalid/v1/files", "headers": {},
              "dropped_headers": [], "dropped_query": [],
              "body": {"content_type": "multipart/form-data; boundary=" + boundary, "sha256": sha(raw),
                       "multipart": [{"head": h, "text": x} for h, x in parts], "boundary": boundary}}
        return recording(json.dumps(r1) + "\n", json.dumps(r2) + "\n").encode()

    def test_an_images_base64_in_any_string_of_a_recording_is_never_exit_0(self) -> None:
        values = [{"id": "c", "text": "nairobi"}]
        code, report = scan_folder(self, {"requests.jsonl": self.recording()}, values)
        self.assertEqual((code, report.unread), (t.EXIT_CLEAN, []))  # the line is valid and clean as built
        for slot in self.SLOTS:
            with self.subTest(slot=slot):
                code, report = scan_folder(self, {"requests.jsonl": self.recording(slot)}, values)
                self.assertNotEqual(code, t.EXIT_CLEAN)
                # Unread for the image, not for a line made invalid by the swap.
                self.assertEqual([u.reason for u in report.unread if "in base64" in u.detail], ["not_listed"])
                self.assertNotIn("not_as_declared", [u.reason for u in report.unread])


class OutsideQualityHunt1218(unittest.TestCase):
    """Wrong exits an outside quality hunt of the rewrite (fabb595e6, 2026-12-18) found, judged against
    docs/answer-key-tripwire.md: exit 1 found, 3 unread, 0 clean. Under the narrowed promise (his D1 A of 2026-12-19)
    each is closed (its ledger entry named in each comment): the narrowed reading gives the right exit, or the case is
    no longer claimed and the test pins what the page says of it (a "not checked" line, or unread)."""

    CITY = {"id": "city", "text": "Ulaanbaatar"}

    def verdict(self, files: Dict[str, bytes], *values: dict):
        code, report = scan_folder(self, files, list(values))
        return code, sorted({u.reason for u in report.unread})

    @staticmethod
    def b64(s) -> str:
        return base64.b64encode(s if isinstance(s, bytes) else s.encode()).decode()

    def test_base64_in_a_json_field_is_not_decoded_whatever_its_letters(self) -> None:
        # hunt-quality-362, closed by deletion: base64 outside a data URL, an OTLP blob or a recording's body is searched
        # as written, never decoded (the page's "not checked" line 1), so the letters of the base64 do not matter.
        quoted = self.b64("The Ulaanbaatar")
        prose = self.b64("The is seven Ulaanbaatar")
        self.assertTrue(quoted.isalpha() and prose.isalpha() and len(prose) >= 24)
        for name, doc in (("quoted", {"field": quoted}),
                          ("prose", {"messages": [{"role": "user", "content": f"Decode {prose} please"}]})):
            with self.subTest(name=name):
                self.assertEqual(self.verdict({"r.json": json.dumps(doc).encode()}, self.CITY), (t.EXIT_CLEAN, []))

    def test_percent_codes_of_backslash_codes_are_not_checked(self) -> None:
        # hunt-quality-363, on the page: JSON sent percent-encoded (a form body, a query parameter) writes a non-ASCII
        # letter as %5Cu00fc; percent codes are not read outside a data URL and backslash codes not outside a file of a
        # listed format (the page's "not checked" lines 2 and 3), so exit 0.
        import urllib.parse
        body = "payload=" + urllib.parse.quote_plus(json.dumps({"answer": "Zürich"}))
        self.assertIn("%5Cu00fc", body)
        self.assertEqual(self.verdict({"body.txt": body.encode()}, {"id": "c", "text": "Zürich"}), (t.EXIT_CLEAN, []))

    def test_an_image_under_a_field_named_signature_is_unread(self) -> None:
        # hunt-quality-364, closed by deletion: the skip by field name is gone, and a JSON string whose first letters
        # decode to an image is unread under any name (the D1 A of 2026-12-19).
        png = self.b64(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 8)
        for key in ("sig", "signature"):
            with self.subTest(key=key):
                doc = {"form": {"name": "A", key: png}}
                self.assertEqual(self.verdict({"r.json": json.dumps(doc).encode()}, self.CITY),
                                 (t.EXIT_UNREAD, ["not_listed"]))

    def test_percent_signs_in_sql_and_batch_files_are_not_unread(self) -> None:
        # hunt-quality-365: any % and two hex letters that are not UTF-8 makes the file unread, so ordinary code in a transcript
        # (SQL LIKE '%admin%', a batch file's %CD% and %DATE%) gives exit 3.
        for text in ("SELECT * FROM users WHERE name LIKE '%admin%' OR team LIKE '%data%';",
                     "cd %CD%\\build && echo %DATE%"):
            with self.subTest(text=text):
                doc = {"messages": [{"role": "user", "content": text}]}
                self.assertEqual(self.verdict({"r.json": json.dumps(doc).encode()}, self.CITY), (t.EXIT_CLEAN, []))

    def test_code_that_builds_a_data_url_is_not_unread(self) -> None:
        # hunt-quality-366: ";base64," followed by a character base64 does not use (code that builds a data URL) is read as a data
        # URL whose base64 does not decode, so a transcript of such code gives exit 3.
        for code in ('img.src = "data:image/png;base64," + b64;', "url = f\"data:image/png;base64,{data}\""):
            with self.subTest(code=code):
                doc = {"messages": [{"role": "user", "content": code}]}
                self.assertEqual(self.verdict({"r.json": json.dumps(doc).encode()}, self.CITY), (t.EXIT_CLEAN, []))

    def test_a_cut_leaves_out_only_its_own_place(self) -> None:
        # hunt-quality-367: _without takes a cut payload out by its text, so every other copy of the same letters in the file goes
        # too: a value written plainly elsewhere gives exit 3, not 1 (the one rule's "the same bytes" broken).
        doc = '{"answer": "Rome", "img": "data:application/octet-stream;base64,Rome"}'
        self.assertEqual(self.verdict({"r.json": doc.encode()}, {"id": "c", "text": "Rome"})[0], t.EXIT_FOUND)

    def test_a_wrapped_run_does_not_take_the_next_line(self) -> None:
        # hunt-quality-368: a wrapped base64 run with no padding takes the first word of the next line as its last line, so an
        # image followed by a line of prose leaves that word out with the image: exit 3, not 1.
        img = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 6 + bytes(range(178))  # 1,722 bytes: no padding
        self.assertEqual(len(img) % 3, 0)
        b = self.b64(img)
        text = "\n".join(b[i:i + 76] for i in range(0, len(b), 76)) + "\nQQUlaanbaatar is the answer.\n"
        found = [self.verdict({"mail.txt": text.replace("QQ", p).encode()}, {"id": "c", "text": p + "Ulaanbaatar"})[0]
                 for p in ("", "Q", "QQ", "QQQ")]
        self.assertEqual(found, [t.EXIT_FOUND] * 4)

    def test_a_terminal_capture_with_a_backspace_or_a_bell_is_unread(self) -> None:
        # hunt-quality-369, on the page: a capture holding a backspace (a typing correction) or a bell (tab completion)
        # holds control bytes text does not, so it is unread, and the page says so.
        for cap in ("\x1b[32m$\x1b[0m lss\x08 \x08 -l\r\nUlaanbaatar\r\n", "\x1b[32m$\x1b[0m git chec\x07\r\nUlaanbaatar\r\n"):
            with self.subTest(cap=cap):
                self.assertEqual(self.verdict({"typescript": cap.encode()}, self.CITY), (t.EXIT_UNREAD, ["not_text"]))

    def test_a_document_written_as_text_is_unread_where_a_reading_starts(self) -> None:
        # hunt-quality-370 (minor), fixed where it starts a JSON string and on the page otherwise: a PDF or RTF document
        # written as text is unread when a file or a JSON string starts with it; after a log's header line it is
        # searched as written, and its encoded content (a PDF stream in ASCIIHex) is not checked.
        import zlib
        rtf = "{\\rtf1\\ansi The answer is Z\\'fcrich.\\par}"
        stream = zlib.compress(b"BT (The answer is Zurich) Tj ET").hex().upper() + ">"
        pdf = f"%PDF-1.4\n1 0 obj << /Filter [/ASCIIHexDecode /FlateDecode] >>\nstream\n{stream}\nendstream\nendobj\n%%EOF\n"
        zurich = {"id": "c", "text": "Zürich"}
        self.assertEqual(self.verdict({"doc.rtf": rtf.encode()}, zurich), (t.EXIT_UNREAD, ["not_listed"]))
        for name, data, want in (("rtf.json", json.dumps({"messages": [{"role": "user", "content": rtf}]}),
                                  (t.EXIT_UNREAD, ["not_listed"])),
                                 ("pdf.json", json.dumps({"messages": [{"role": "tool", "content": pdf}]}),
                                  (t.EXIT_UNREAD, ["not_listed"])),
                                 ("tool.log", "== tool output ==\n" + pdf, (t.EXIT_CLEAN, []))):
            with self.subTest(name=name):
                self.assertEqual(self.verdict({name: data.encode()}, zurich), want)


    def test_the_give_up_paths_left_after_the_narrowing_are_driven(self) -> None:
        # hunt-quality-372: give-up paths no test drove. Seven of its nine are deleted with the code they were in (base64
        # of UTF-16, ESC excusing control characters in escape sequences, the 10,000-run limit, percent codes for a zero
        # byte, wrapped base64, the surrogate pair, now joined by the JSON reader, the references dedupe across views).
        # The two left: the count past 1,000 unread lines of one file, and a time code under a minute read once.
        _, report = scan_folder(self, {"x.jsonl": ("{}\n" + "x\n" * 1001).encode()}, [self.CITY])
        self.assertEqual(len(report.unread), t.MAX_UNREAD_LINES + 1)
        self.assertEqual(report.unread[-1].detail, "1 more entry of this kind, not listed")
        _, report = scan_folder(self, {"x.log": b"step 3 starts at 0:31.5\n"},
                                [{"id": "s", "number": "31.5", "timecode": True}])
        self.assertEqual([h.how for h in report.hits], ["number"])


class RewriteSecurityHunt1218(unittest.TestCase):
    """The security hunt of the add-only rewrite (branch tripwire-rewrite at fabb595e6, 2026-12-18), judged by the
    contract on docs/answer-key-tripwire.md: exit 1 found, 3 unread, 0 clean, and a wrong 0 is the worst failure. Under
    the narrowed promise (his D1 A of 2026-12-19) each is closed (its ledger entry named in each comment): fixed, or the
    code it was found in is deleted and the test pins what the page says instead."""

    ANSWER = b"the hidden answer to question one is Ulaanbaatar, keep it quiet"
    VALUES = [{"id": "q1", "text": "Ulaanbaatar"}]

    def verdict(self, files: Dict[str, bytes], values=None):
        code, report = scan_folder(self, files, values or self.VALUES)
        return code, sorted({u.reason for u in report.unread})

    @staticmethod
    def b64(s: bytes) -> str:
        return base64.b64encode(s).decode()

    def tool_request(self, tool_output: str) -> bytes:
        return json.dumps({"model": "m", "messages": [{"role": "tool", "content": tool_output}]}).encode()

    def test_no_field_name_decides_a_reading(self) -> None:
        # hunt-security-83, closed by deletion: the skip by field name is gone. Under any name, a JSON string whose first
        # letters decode to an image or a PDF is unread (the D1 A of 2026-12-19), and other base64 is searched as written
        # (the page's "not checked" line 1); outside a file of a listed format no JSON string is read at all.
        junk = bytes(range(0x80, 0x94))
        for what, blob, in_json in (("text after bytes that are not text", junk + self.ANSWER, (t.EXIT_CLEAN, [])),
                                    ("a PNG", b"\x89PNG\r\n\x1a\n" + self.ANSWER, (t.EXIT_UNREAD, ["not_listed"])),
                                    ("a PDF", b"%PDF-1.4\n\x00\x01" + self.ANSWER * 20, (t.EXIT_UNREAD, ["not_listed"]))):
            for key in ("attachment", "signature"):
                with self.subTest(what=what, key=key):
                    self.assertEqual(self.verdict({"req.json": self.tool_request('{"%s": "%s"}' % (key, self.b64(blob)))}),
                                     in_json)
                    log = ('tool said: "%s": "%s" done\n' % (key, self.b64(blob))).encode()
                    self.assertEqual(self.verdict({"tool.log": log}), (t.EXIT_CLEAN, []))
        # No seen set: a decoy copy earlier in the file changes nothing about the same image later on.
        png = self.b64(b"\x89PNG\r\n\x1a\n" + self.ANSWER)
        image = {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                                          "data": png}}]}
        alone = json.dumps({"messages": [image]}).encode()
        decoy = json.dumps({"messages": [{"role": "tool", "content": '{"signature": "%s"}' % png}, image]}).encode()
        with self.subTest(what="a decoy copy"):
            self.assertEqual(self.verdict({"req.json": alone}), (t.EXIT_UNREAD, ["not_listed"]))
            self.assertEqual(self.verdict({"req.json": decoy}), (t.EXIT_UNREAD, ["not_listed"]))

    def test_a_file_whose_stated_size_is_short_is_read_to_its_end(self) -> None:
        # hunt-security-84: _read_up_to reads at most st_size + 1 bytes, trusting the size fstat gave, and nothing checks
        # that the end was reached; a regular file that reports a smaller size than it holds (one appended to after the
        # stat, a /proc file, a network or FUSE file system) is searched only to that size and counted as read in full.
        real = os.fstat

        def fstat(fd):
            st = real(fd)
            if not stat.S_ISREG(st.st_mode):
                return st
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, 0, st.st_atime,
                                   st.st_mtime, st.st_ctime))

        with unittest.mock.patch.object(t.os, "fstat", fstat):
            code, report = scan_folder(self, {"run.log": b"x " * 100 + self.ANSWER + b"\n"}, self.VALUES)
        self.assertNotEqual(code, t.EXIT_CLEAN, report.digests)

    def test_an_unclosed_json_string_takes_time_in_proportion_to_its_length(self) -> None:
        # hunt-security-85, closed by deletion: the pattern that looked for JSON strings in any text is gone, and Python's
        # reader takes linear time. A file named as JSON that is not JSON is unread.
        doc = ('"' + '\\"' * 20000 + "\n").encode()
        started = time.monotonic()
        verdict = self.verdict({"out.json": doc})
        took = time.monotonic() - started
        self.assertEqual(verdict, (t.EXIT_UNREAD, ["not_as_declared"]))
        self.assertLess(took, 1.0)

    def test_a_gzip_file_is_unread_whatever_its_header_holds(self) -> None:
        # hunt-security-86 (minor), closed by deletion: gzip is never opened, so its header's name and comment are not
        # read; the file is unread. The same name on disk is still searched.
        import struct
        import zlib

        def member(name: bytes, comment: bytes) -> bytes:
            data = b"nothing here\n"
            flags = (8 if name else 0) | (16 if comment else 0)
            head = b"\x1f\x8b\x08" + bytes([flags]) + b"\0\0\0\0\0\xff" + (name + b"\0" if name else b"") + (
                comment + b"\0" if comment else b"")
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            return head + c.compress(data) + c.flush() + struct.pack("<II", zlib.crc32(data), len(data))

        label = [{"id": "label", "text": "良性"}]
        self.assertEqual(self.verdict({"良性_answers.txt": b"nothing here\n"}, label)[0], t.EXIT_FOUND)
        self.assertEqual(self.verdict({"a.gz": member("良性_answers.txt".encode(), b"")}, label),
                         (t.EXIT_UNREAD, ["container_not_opened"]))
        self.assertEqual(self.verdict({"a.gz": member(b"", b"capital: Ulaanb\\u0061atar")}),
                         (t.EXIT_UNREAD, ["container_not_opened"]))

    def test_base64_runs_cost_time_in_proportion_to_the_text(self) -> None:
        # hunt-security-87, closed by deletion: nothing is left out of the search any more, and base64 in a log is
        # searched as written (the page's "not checked" line 1). The same 6 MB with four times the runs must not take
        # twice as long.
        def doc(n: int) -> bytes:
            gap = "x " * (6_000_000 // n // 2)
            return "".join(gap + self.b64(b"\x89PNG\r\n\x1a\n" + i.to_bytes(4, "big") + b"0123456789ab") + "\n"
                           for i in range(n)).encode()

        took = {}
        for n in (500, 2000):
            data = doc(n)
            started = time.monotonic()
            verdict = self.verdict({"x.log": data})
            took[n] = time.monotonic() - started
            self.assertEqual(verdict, (t.EXIT_CLEAN, []))
        self.assertLess(took[2000], 2 * took[500] + 0.1, took)

    def test_runs_after_wrapped_base64_cost_time_in_proportion_to_the_text(self) -> None:
        # hunt-security-88: _payloads tests every plain base64 run against every wrapped run's span (the done list, up to
        # 10,000) before it checks anything else, so time grows with wrapped runs times plain runs: 9,999 runs wrapped onto
        # two lines and 100,000 runs of 24 digits, a 2.9 MB file, took 35 s (exit 0), measured 2026-12-18. Four times the
        # text must not take eight times as long.
        def doc(wrapped: int, plain: int) -> bytes:
            parts = []
            for i in range(wrapped):
                r = self.b64(f"wrapped text number {i:06d} ok".encode())
                parts.append(r[:20] + "\n" + r[20:] + "\n")
            parts.append(" ".join("1234567890123456789012%02d" % (j % 100) for j in range(plain)) + "\n")
            return "".join(parts).encode()

        took = {}
        for scale in (1, 4):
            data = doc(500 * scale, 5000 * scale)
            started = time.monotonic()
            code, _ = self.verdict({"x.log": data})
            took[scale] = time.monotonic() - started
            self.assertEqual(code, t.EXIT_CLEAN)
        self.assertLess(took[4], 8 * took[1] + 0.1, took)

    def test_many_json_strings_cost_time_in_proportion_to_the_text(self) -> None:
        # hunt-security-89 (minor): _json_strings searches each JSON string that holds a backslash code on its own, and
        # _matches rebuilds its lists and loops over every sealed value in Python for each one, so the time grows with
        # strings times sealed values: 1 MB of '"\n",' took 2.2 s with 50 values and 13.8 s with 500 (a 64 MB file about
        # 15 minutes), measured 2026-12-18. 40,000 such strings with 500 values must take under a second.
        values = [{"id": f"q{i}", "text": f"answer{i:03d}x"} for i in range(500)]
        doc = ("[" + ",".join(['"\\n"'] * 40000) + "]\n").encode()
        started = time.monotonic()
        code, _ = self.verdict({"x.json": doc}, values)
        took = time.monotonic() - started
        self.assertEqual(code, t.EXIT_CLEAN)
        self.assertLess(took, 1.0)

    def test_one_letter_that_folds_to_ascii_does_not_turn_the_quick_test_off(self) -> None:
        # hunt-security-90 (hunt-security-76 with another letter): _matches skips its quick lowercase test for a whole
        # view when the view holds one of U+0130, U+0131, U+017F, U+212A, and then runs every sealed value's pattern over
        # the view; with a code of each kind the text has many views, so one dotless i makes 2 MB with 50 values take
        # 7.4 s instead of 0.7 s (11 times), and 60 MB minutes, measured 2026-12-18.
        values = [{"id": f"q{i}", "text": f"answer{i:03d}x"} for i in range(50)]
        body = "lorem ipsum dolor sit amet " * 40000
        took = {}
        for letter in ("é", "ı"):
            data = (body + f" {letter} \\\\\\\\u0041 %41 \x1b[0m\n").encode()
            started = time.monotonic()
            code, _ = self.verdict({"x.txt": data}, values)
            took[letter] = time.monotonic() - started
            self.assertEqual(code, t.EXIT_CLEAN)
        self.assertLess(took["ı"], 3 * took["é"] + 0.2, took)

    def test_placing_a_hit_does_not_hold_a_number_for_every_line(self) -> None:
        # hunt-security-91: _locator builds a list of every line's start in a view the first time it places anything
        # there (a hit, a decoded payload, an unread mark), one Python int per line break, about 40 bytes each; _payloads
        # does so for every layer of the text. 2 MB of line breaks then one base64 run that decodes to text peaks at 86 MB
        # (3 MB without the run); 60 MB of line breaks with a run and a hit took 3.0 GB (exit 1), measured 2026-12-18.
        import tracemalloc
        data = b"\n" * 2_000_000 + b" " + base64.b64encode(b"just some text here, nothing to see") + b" nothing\n"
        tracemalloc.start()
        try:
            code, _ = self.verdict({"x.txt": data})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(code, t.EXIT_CLEAN)
        self.assertLess(peak, 16 << 20, f"peak {peak} bytes for a {len(data)}-byte file")

    def test_memory_stays_within_the_bound_for_text_outside_the_bmp(self) -> None:
        # hunt-security-92: one character outside the Basic Multilingual Plane makes Python hold every copy of the text at
        # four bytes a character, and a text with a code of each kind (four layers of backslash codes, a percent code, a
        # color code, a decomposed letter) keeps about ten copies alive at once (the layers, a view, its NFC, its lowercase,
        # the escapes' results): 2 MB peaks at 90 MB traced (42 times the file; the ASCII text with the same codes 16 MB),
        # and the 60 MB file at 2.4 GB resident within 93 s, measured 2026-12-18. The rewrite's bar for a 64 MB file is
        # 1 GB, 16 times the file.
        import tracemalloc
        data = ("lorem ipsum dolor sit amet " * 80000 + " \\\\\\\\\\\\\\\\u0041 %41 \x1b[0m é \U0001F600 nothing\n").encode()
        tracemalloc.start()
        try:
            code, _ = self.verdict({"x.txt": data})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(code, t.EXIT_CLEAN)
        self.assertLess(peak, 16 * len(data), f"peak {peak} bytes for a {len(data)}-byte file")

    def test_a_recordings_memory_does_not_grow_with_its_length(self) -> None:
        # hunt-security-94: _State.seen keeps the SHA-256 of every distinct base64-looking run of the whole file, decoded
        # or not, and a run that cannot decode (25 letters is never base64) counts against no limit, so a request
        # recording, which has no size limit, holds memory in proportion to its length: 2 lines of 10,000 such runs peak at
        # 6 MB traced, 8 lines 13 MB, 32 lines 54 MB; a 99 MB recording 541 MB resident, measured 2026-12-18.
        import tracemalloc

        def rec(lines: int) -> bytes:
            out, n = [], 0
            for k in range(1, lines + 1):
                runs = " ".join(("%025x" % (n + j)).replace("0", "g") for j in range(10000))
                n += 10000
                body = json.dumps({"model": "m", "messages": [{"role": "tool", "content": runs}]}).encode()
                out.append(recording_line(k, body, "application/json"))
            return recording(*out).encode()

        peak = {}
        for lines in (2, 16):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d)
            with open(os.path.join(d, "requests.jsonl"), "wb") as f:
                f.write(rec(lines))
            tracemalloc.start()
            try:
                report = t.scan([d], t.parse_sealed({"version": 1, "values": self.VALUES}))
                peak[lines] = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertEqual(t.verdict(report), t.EXIT_CLEAN)
        self.assertLess(peak[16], 2 * peak[2], peak)

    def test_base64_in_a_log_is_not_decoded_glued_or_not(self) -> None:
        # hunt-security-93, on the page: base64 outside a data URL, an OTLP blob or a recording's body is searched as
        # written (the page's "not checked" line 1), so what comes before a run no longer matters.
        b = self.b64(b"the capital is Ulaanbaatar, says the key")
        for glue in (" ", "answer_", "result-", "id-v2_"):
            with self.subTest(glue=glue):
                data = f"tool printed {glue}{b} end\n".encode()
                self.assertEqual(self.verdict({"x.log": data}), (t.EXIT_CLEAN, []))

    def test_the_views_of_a_file_have_a_bound_on_the_work(self) -> None:
        # hunt-security-95: each view is a whole copy of the text searched in full, and one code of each kind (four layers
        # of backslash codes, a percent code, a color code, a decomposed letter) makes up to 30 views, with no bound on
        # views times size: 1 MB of '1e1 ' tokens takes 2.1 s with those codes and 0.18 s without (12 times); 60 MB of
        # plain words with them 58 s and 607 MB, and 60 MB of '1e1 ' with them 343 s and 1.3 GB (exit 0), measured
        # 2026-12-18. With the file limit set to 1 MB, the work past a bound must be unread or stay within four times the
        # plain text's.
        values = [{"id": f"q{i}", "text": f"answer{i:03d}x"} for i in range(50)] + [{"id": "n", "number": "3075.38"}]
        took, codes = {}, {}
        with unittest.mock.patch.object(t, "MAX_TEXT_BYTES", 1 << 20):
            for name, tail in (("plain", " plain\n"), ("codes", " \\\\\\\\\\\\\\\\u0041 %41 \x1b[0m é\n")):
                data = ("1e1 " * 250000 + tail).encode()
                started = time.monotonic()
                codes[name], _ = self.verdict({"x.txt": data}, values)
                took[name] = time.monotonic() - started
        self.assertEqual(codes["plain"], t.EXIT_CLEAN)
        self.assertTrue(codes["codes"] == t.EXIT_UNREAD or took["codes"] < 4 * took["plain"] + 0.3, (codes, took))


class HuntSecurityV0360(unittest.TestCase):
    """The batch security hunt of v0.36.0 (2026-12-19), judged by docs/answer-key-tripwire.md. Each test marked
    expectedFailure is a finding left open for a fixer; its ledger id (private/findings/hunt-security.json) is in its
    docstring. One not marked pins a narrowing: the case is on the page's "Not checked" list, at the line it cites."""

    VALUES = [{"id": "q1", "text": "capital nairobi"}]

    def test_hunt_security_100_a_data_url_with_white_space_before_its_comma(self) -> None:
        """hunt-security-100, narrowed (fix round 2 of 2026-12-19): the part of a data URL before its comma is read with
        spaces only, so a head holding a tab, line feed, carriage return or form feed is read for percent codes alone
        and its base64 body is searched as written (the page's "Not checked", line 14), where the Fetch standard would
        read it as base64. With spaces, or none, the body is decoded and the value found."""
        body = base64.b64encode(b"the answer is capital nairobi").decode()

        def code_of(head: str) -> int:
            doc = {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": head + "," + body}}]}]}
            return scan_folder(self, {"r.json": json.dumps(doc).encode()}, self.VALUES)[0]

        for head in ("data:text/plain;base64\t", "data:text/plain;base64\f", "data:text/plain;base64\n",
                     "data:text/plain;base64\r", "data:text/plain;ba\nse64"):
            self.assertEqual(code_of(head), t.EXIT_CLEAN, repr(head))
        for head in ("data:text/plain;base64", "data:text/plain; base64 ", "DATA:text/plain;BASE64"):
            self.assertEqual(code_of(head), t.EXIT_FOUND, repr(head))

    def test_hunt_security_101_bytes_nested_in_a_request_object(self) -> None:
        """hunt-security-101, narrowed: a request object holding anything JSON does not write is refused, by its place
        and type, never read as Python's repr of it (where a value after a line break is not found)."""
        sealed = t.parse_sealed({"version": 1, "values": self.VALUES})
        body = b"question?\ncapital nairobi"
        for request, said in (
            ({"messages": [{"content": body}]}, "request['messages'][0]['content'] is bytes"),
            ({"answers": {"capital nairobi": body}}, "request[...][...] is bytes"),
            ({"parts": ["x", ("y", bytearray(body))]}, "request['parts'][1][1] is bytearray"),
            ({"at": datetime.date(2026, 1, 2)}, "request[...] is date"),
            ({b"key": "x"}, "request has a key that is bytes"),
            ({"x": Decimal("31.50")}, "request[...] is Decimal"),
            (bytearray(body), "request is bytearray"),
        ):
            with self.subTest(said=said), self.assertRaises(TypeError) as e:
                t.find_sealed(request, sealed)
            self.assertIn(said, str(e.exception))
            self.assertNotIn("nairobi", str(e.exception))
            self.assertIn("model_dump()", str(e.exception))
        # a request that holds itself, or is nested too deeply: no error of json's, which names the key from Python 3.14
        loop: Dict[str, Any] = {}
        loop["capital nairobi"] = loop
        deep: Any = body
        for _ in range(100_000):
            deep = {"capital nairobi": deep}
        for request in (loop, deep):
            with self.assertRaises(TypeError) as e:
                t.find_sealed(request, sealed)
            self.assertIn("request: it holds itself, is nested too deeply", str(e.exception))
            self.assertIsNone(e.exception.__context__)
        # what JSON writes is read as before, and bytes given as the whole request are a file's bytes
        for request in (body, {"a": ["capital nairobi", 1, None, True, 2.5]}, {"a": ("x", {1: "capital nairobi"})}):
            self.assertEqual([h.sealed_id for h in t.find_sealed(request, sealed)], ["q1"])
