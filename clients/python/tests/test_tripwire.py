"""The answer-key tripwire and the canary run (plimsoll_client.tripwire): offline."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import random
import re
import shutil
import string
import tarfile
import tempfile
import threading
import time
import unittest
import unittest.mock
from decimal import Decimal
from typing import Dict, Optional

from plimsoll_client import tripwire as t
from plimsoll_client import tripwire as cli  # its command line is the module's main()



def att(data: bytes) -> str:
    """``data`` as a declared attachment (a data URL): the reading table decodes it exactly, where a bare string that
    only decodes as base64 is a guess (queue 469)."""
    return "data:application/octet-stream;base64," + base64.b64encode(data).decode()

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

    def test_keys_are_checked_and_never_named_in_the_path(self) -> None:
        hits = t.find_sealed({"files": {"a.mp4": 1, "omit3.mp4": {"size": 9}}}, self.s)
        self.assertEqual([(h.location, h.how) for h in hits], [("$.files.<key 1>", "key")])
        report = json.dumps([h.to_dict() for h in hits])
        self.assertNotIn("omit3", report)

    def test_a_number_is_also_text(self) -> None:
        s = sealed({"id": "seed", "text": "731904"})
        self.assertEqual(found({"seed": 731904}, s), [("$.seed", "seed", "text")])

    def test_percent_escapes_are_decoded_once(self) -> None:
        self.assertEqual(found({"u": "https://x/?q=tighten%20the%20bolt"}, self.s),
                         [("$.u", "phrase", "text, percent-decoded")])

    def test_paths(self) -> None:
        req = {"messages": [{"role": "user", "content": [{"type": "text", "text": "a"},
                                                         {"type": "text", "text": "see omit3"}]}],
               "odd key": "omit3"}
        self.assertEqual(found(req, self.s), [("$.messages[0].content[1].text", "plan", "text"),
                                              ('$["odd key"]', "plan", "text")])


class NumberValues(unittest.TestCase):
    s = sealed({"id": "t3", "number": 31.5})

    def test_formatting_variants(self) -> None:
        for v in ("31.5", "31.50", "t=31.5s", "31.5 sec", "at 0:31.5", "31.5000", "-31.5", "(31.5)", "3.15e1"):
            with self.subTest(v=v):
                self.assertEqual(ids({"x": v}, self.s), ["t3"])
        for v in (31.5, Decimal("31.50"), -31.5):
            with self.subTest(v=v):
                self.assertEqual(found({"x": v}, self.s), [("$.x", "t3", "number")])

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


class Payloads(unittest.TestCase):
    def test_a_data_url_is_hashed_not_read(self) -> None:
        # The payload's base64 text holds "+omit3+", a whole word as written: it must not be
        # read as text (a chance hit), while the decoded bytes are checked by digest.
        b64 = "QUFB" * 80 + "+omit3+A" + "QUFB" * 4
        raw = base64.b64decode(b64)
        s = sealed({"id": "plan", "text": "omit3"}, {"id": "clip", "sha256": hashlib.sha256(raw).hexdigest()})
        self.assertEqual(found({"url": "data:image/png;base64," + b64}, s),
                         [("$.url", "clip", "digest, base64")])
        self.assertEqual(found({"md": "look: ![x](data:image/png;base64," + b64 + ") and omit3"}, s),
                         [("$.md", "clip", "digest, base64"), ("$.md", "plan", "text")])

    def test_a_text_payload_is_read_after_decoding(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"})
        payload = base64.b64encode(b"the clips: omit3.mp4, omit5.mp4").decode()
        self.assertEqual(found({"u": "data:text/plain;base64," + payload}, s), [("$.u", "plan", "text, base64")])

    def test_a_long_base64_run_is_a_payload_and_short_text_is_text(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"})
        run = "QUFB" * 80 + "+omit3+A" + "QUFB" * 4
        self.assertEqual(found({"data": run}, s), [])
        self.assertEqual(found({"data": "+omit3+A"}, s), [("$.data", "plan", "text")])
        # A long identifier of one case is not base64 and stays text.
        ident = "_".join(["segment"] * 40) + "_omit3"
        self.assertEqual(found({"data": ident}, s), [("$.data", "plan", "text")])

    def test_wrapped_base64_and_plain_lines(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"})
        wrapped = base64.encodebytes(("plan omit3 removes step three. " * 12).encode()).decode()
        self.assertEqual(found({"pem": wrapped}, s), [("$.pem", "plan", "text, guessed base64")])  # no format declares it
        words = "\n".join(["Word"] * 60 + ["omit3"] + ["Word2"] * 10)
        self.assertEqual(found({"lines": words}, s), [("$.lines", "plan", "text")])

    def test_columns_in_a_text_file_count_the_payload(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"})
        b64 = base64.b64encode(os.urandom(300)).decode()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "log.txt")
            with open(p, "w") as f:
                f.write("first\nimg data:image/png;base64," + b64 + " then omit3\n")
            hits = t.scan([p], s).hits
        self.assertEqual([h.location for h in hits], [f"line 2, column {len('img data:image/png;base64,' + b64 + ' then ') + 1}"])

    def test_a_string_whose_digest_is_sealed(self) -> None:
        s = sealed({"id": "truth-file", "sha256": hashlib.sha256(b'{"a": 1}\n').hexdigest()})
        self.assertEqual(found({"attached": '{"a": 1}'}, s), [("$.attached", "truth-file", "digest")])


class Files(unittest.TestCase):
    def test_every_kind_of_file(self) -> None:
        s = sealed({"id": "plan", "text": "omit3"}, {"id": "blob", "sha256": hashlib.sha256(b"\xff\x00\xfevideo").hexdigest()})
        with tempfile.TemporaryDirectory() as d:
            req = os.path.join(d, "requests")
            os.makedirs(os.path.join(req, "sub"))
            with open(os.path.join(req, "a.jsonl"), "w") as f:
                f.write('{"x": "fine"}\n\n{"y": ["fine", "omit3"]}\nnot json omit3\n')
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
        self.assertEqual(report.files, 5)
        self.assertEqual([(h.file, h.location, h.sealed_id) for h in report.hits], [
            ("requests/a.jsonl", "line 3 $.y[1]", "plan"),
            ("requests/a.jsonl", "line 4", "plan"),
            ("requests/b.txt", "line 3, column 6", "plan"),
            ("requests/d.json", "line 1, column 8", "plan"),
            ("requests/e.log", "$.m", "plan"),
            ("requests/sub/c.bin", "(whole file)", "blob"),
        ])
        # c.bin is not text: the short value was not searched in it, so it is named not read.
        self.assertEqual(unread(report), [("requests/sub/c.bin", "not_text")])
        notes = "\n".join(report.notes)
        self.assertIn("requests/d.json: not valid JSON", notes)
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
            ("requests/<name 1>/call.json", "$.say", "plan", "text"),
            ("requests/<name 2>", "(file name)", "step", "number"),
            ("requests/<name 3>", "(file name)", "plan", "text"),
        ])
        # A file named as a video is searched in its bytes, and the report says what is not checked (queue 469).
        self.assertEqual(unread(report), [])
        self.assertIn("requests/<name 3>: 1 video/mp4 attachment searched in its bytes only; what it shows, plays or "
                      "embeds is not checked", report.notes)
        dumped = json.dumps(report.to_dict())
        self.assertNotIn("omit3", dumped)
        self.assertNotIn("31.5", dumped)

    def test_a_long_path_that_looks_like_base64_is_searched_for_long_values(self) -> None:
        # A path of letters, digits and slashes, no dot, long enough to be taken for a base64
        # payload: a 16-character marker in it is found as written; a 5-character value is
        # not, since one that short turns up in base64 by chance.
        marker = "cnry7q2x9v4k1m8p"
        path = "/".join(["Data2026RunsBatchA"] * 14) + "/" + marker + "/omit3/Frames"
        self.assertGreaterEqual(len(path), t.MIN_BASE64_RUN)
        s = sealed({"id": "plan/text", "text": marker}, {"id": "short", "text": "omit3"})
        self.assertEqual(found({"path": path}, s), [("$.path", "plan/text", "text")])
        self.assertEqual(found({"path": path.replace("Data2026RunsBatchA", "data-runs")}, s),
                         [("$.path", "plan/text", "text"), ("$.path", "short", "text")])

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
                    f.write(b"\x00\xffframes")
                upload = f"upload-{marker}.mp4" if leak else "upload-3f2a91c0.mp4"
                with open(os.path.join(req, upload), "wb") as f:
                    f.write(b"\x00\xffframes")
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

    def test_a_whole_string_of_short_base64(self) -> None:
        # An API that takes a file as a bare base64 field ({"type": "base64", "media_type": "text/plain", "data": ...})
        # sends it with no data: prefix, and a short document's base64 is under the 256 characters a run needs.
        s = sealed({"id": "plan", "text": "omit3"})
        raw = b"labels: omit3"
        data = base64.b64encode(raw).decode()
        self.assertLess(len(data), t.MIN_BASE64_RUN)
        self.assertEqual(found({"source": {"type": "base64", "media_type": "text/plain", "data": data}}, s),
                         [("$.source.data", "plan", "text, base64")])  # declared by the request's format
        self.assertEqual(found({"data": data}, sealed({"id": "file", "sha256": hashlib.sha256(raw).hexdigest()})),
                         [("$.data", "file", "digest, guessed base64")])
        # Inside a sentence it is not decoded, as the page says; a string that only looks like base64 is still text.
        self.assertEqual(found({"x": "see " + data + " here"}, s), [])
        self.assertEqual(found({"x": "omit3/Data2026xy"}, s), [("$.x", "plan", "text")])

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
        self.assertIn("unread: requests/linked: a symbolic link, which is not followed: it leads out of the folder given",
                      t.report_lines(report))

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


class ByteLayer(unittest.TestCase):
    """Every byte of every file is searched for the strong values (text of 8 characters or more), in UTF-8 and in
    UTF-16 either way round."""

    def hits(self, data: bytes, *values) -> "list[tuple[str, str, int]]":
        out = t._Collector("f")
        t._byte_hits(data, sealed(*values), out)
        return sorted((vid, how, n) for (_, vid, how, _, _), n in out.found.items())

    def test_spellings_and_offsets(self) -> None:
        v = {"id": "m", "text": "cnry4k2x9q", "whole_word": False}
        for data in (b"\xff\x00" + "x cnry4k2x9q y".encode("utf-16-le"), b"\xff" + "x cnry4k2x9q y".encode("utf-16-le"),
                     "x CNRY4K2X9Q".encode("utf-16-be"), b"\x01" + "cnry4k2x9q".encode("utf-16-be")):
            with self.subTest(data=data[:6]):
                self.assertEqual(self.hits(data, v), [("m", "text, guessed UTF-16", 1)])
        self.assertEqual(self.hits(b"\x00\xffcnry4k2x9q\x00", v), [("m", "text", 1)])
        # Letters of the value apart by something other than NUL bytes are no hit.
        self.assertEqual(self.hits(b"c\x01n\x00r\x00y\x004\x00k\x002\x00x\x009\x00q\x00", v), [])

    def test_whole_words_case_and_several_words(self) -> None:
        word = {"id": "w", "text": "planname8"}
        self.assertEqual(self.hits(b"\xff planname8.json", word), [("w", "text", 1)])
        self.assertEqual(self.hits(b"\xff xplanname8 planname8x", word), [])
        self.assertEqual(self.hits("\ufeffxPLANNAME8".encode("utf-16-le"), word), [])
        cased = {"id": "c", "text": "PlanName8", "case_sensitive": True}
        self.assertEqual(self.hits(b"\xff planname8 PlanName8", cased), [("c", "text", 1)])
        two = {"id": "t", "text": "hidden answer"}
        self.assertEqual(self.hits(b"\xff the hidden \n\t answer is", two), [("t", "text", 1)])
        self.assertEqual(self.hits("the HIDDEN  answer".encode("utf-16-be"), two), [("t", "text, guessed UTF-16", 1)])
        # Short values and numbers are not searched in bytes at all.
        self.assertEqual(self.hits(b"\xff yes 42 omit3", {"id": "y", "text": "yes"}, {"id": "n", "number": 42},
                                   {"id": "o", "text": "omit3"}), [])

    def test_which_values_are_strong(self) -> None:
        # Text of 8 characters or more; a digest; a number that takes 5 significant digits or more however it is
        # written within its tolerance. A canary's two markers are both strong.
        def strong(**value) -> bool:
            return t._strong(sealed(dict(value, id="v")).values[0])
        self.assertEqual([strong(text="planname"), strong(text="omit3"), strong(sha256="0" * 64)], [True, False, True])
        for number, tolerance, want in (("3075.38", "0.25", True), ("731904", "0", True), ("73191", "0", True),
                                        ("7319", "0", False), ("42", "0", False), ("31.5", "0", False),
                                        ("0.5", "0", False), ("3075.38", "0.5", False), ("75000", "0", False),
                                        ("1e9", "0", False), ("0.00012345", "0", True), ("12345", "20", False),
                                        ("1e-9", "5", False)):
            with self.subTest(number=number, tolerance=tolerance):
                self.assertEqual(strong(number=number, tolerance=tolerance), want)
        canary = t.parse_sealed(t.make_canary(["a", "b", "c"], rand=random.Random(1)))
        self.assertTrue(all(t._strong(v) for v in canary.values))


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

    def test_many_packed_payloads_in_one_file_share_one_limit(self) -> None:
        # Each base64 payload that holds gzip data is unpacked, so a file of many small bombs could unpack to many
        # times the limit; the payloads of one file share MAX_TEXT_BYTES. 40 payloads of 256 KiB each under a limit of
        # 1 MiB: what is unpacked stays within the limit plus a byte for each payload past it, which is unread.
        import gzip
        from unittest import mock
        s = t.parse_sealed({"version": 1, "values": [{"id": "w", "text": "cnryujzde8gxd6nc"}]})
        bombs = ["data:application/gzip;base64," + base64.b64encode(gzip.compress(
            b"bomb %02d\n" % i + b"a fine line of text\n" * ((256 << 10) // 20))).decode() for i in range(40)]  # each different: one payload sent again is unpacked once
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "call.json"), "w") as f:
            json.dump({"files": bombs}, f)
        unpacked = []
        real = t._unpack

        def counting(*a, **k):
            got = real(*a, **k)
            unpacked.append(len(got[0]))
            return got
        with mock.patch.object(t, "MAX_TEXT_BYTES", 1 << 20), mock.patch.object(t, "_unpack", counting):
            report = t.scan([d], s)
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        self.assertTrue(any(u.reason == "over_limit" and "were unpacked before it" in u.detail for u in report.unread),
                        report.unread)
        self.assertLessEqual(sum(unpacked), (1 << 20) + 40)

    def test_a_long_chain_of_data_prefixes(self) -> None:
        # 120,000 characters of this took 20 s before; 300,000 would take about two minutes.
        s = t.parse_sealed({"version": 1, "values": [{"id": "p", "text": "omit3"}]})
        self.timed("the data URL rule", lambda: self.assertEqual(t.find_sealed({"x": "data:;" * 50_000}, s), []))
        self.timed("the data URL rule, closed by a comma",
                   lambda: self.assertEqual(t.find_sealed({"x": "data:;" * 50_000 + ",x"}, s), []))
        # The two shapes the security scan of 2026-11-25 named (F3): every "data:" before a ";base64," that
        # no payload follows, and a run of "data:" with one ";base64," at its end. Each start read the parameters
        # to the same comma again.
        self.timed("the data URL rule, a ;base64 with no payload",
                   lambda: self.assertEqual(t.find_sealed({"x": "data:;" * 50_000 + "base64,"}, s), []))
        self.timed("the data URL rule, a ;base64 with no payload, then a space",
                   lambda: self.assertEqual(t.find_sealed({"x": "data:;" * 50_000 + "base64, x"}, s), []))
        self.timed("the data URL rule, one ;base64 after a run of starts",
                   lambda: self.assertEqual(t.find_sealed({"x": "data:" * 50_000 + ";base64,"}, s), []))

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
            self.assertIn("req.json: $.messages[0].content: sealed value plan/3 (text)", text)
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

    def test_a_marker_in_a_gzipped_request_is_found(self) -> None:
        import gzip
        with open(os.path.join(self.req, "call-0002.jsonl.gz"), "wb") as f:
            f.write(gzip.compress(self.leaky() + b"\n"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call-0002.jsonl.gz: line 1 $.messages[0].content: sealed value truth/text (text, gzip)",
                      text1)
        self.assertIn("canary: FAILED", text2)
        self.assertNotIn(self.marker, text1 + text2)

    def test_bzip2_and_xz_are_read_too(self) -> None:
        import bz2
        import lzma
        for name, pack in (("call.json.bz2", bz2.compress), ("call.json.xz", lzma.compress)):
            with self.subTest(name=name):
                path = os.path.join(self.req, name)
                with open(path, "wb") as f:
                    f.write(pack(self.leaky()))
                code, text, _, _ = self.run_both()
                os.remove(path)
                self.assertEqual(code, 1, text)
                self.assertIn(f"requests/{name}: $.messages[0].content: sealed value truth/text (text, ", text)

    def test_a_link_to_a_file_with_the_marker_inside_the_folder(self) -> None:
        os.makedirs(os.path.join(self.req, "uploads"))
        inside = os.path.join(self.req, "uploads", "body.json")
        with open(inside, "wb") as f:
            f.write(self.leaky())
        os.symlink(inside, os.path.join(self.req, "call-0002.json"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/uploads/body.json: $.messages[0].content: sealed value truth/text (text)", text1)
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
        with open(os.path.join(self.req, "deep.json.gz"), "wb") as f:  # one layer more than MAX_DEPTH
            data = self.leaky()
            for _ in range(t.MAX_DEPTH + 1):
                data = gzip.compress(data)
            f.write(data)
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
            ("requests/broken.json.gz", "container_not_opened", "gzip: damaged, cut short or followed by other bytes "
                                                                "(Error -3 while decompressing data: invalid block type)"),
            ("requests/dangling", "link_not_followed", "it leads nowhere"),
            ("requests/deep.json.gz", "container_not_opened", f"gzip, inside {t.MAX_DEPTH} compressed layers"),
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
        # A file past the limit is unread whatever it holds, and so is a stream that unpacks past it.
        self.assertEqual(sorted(report.unread), [
            ("requests/big.bin", "over_limit", "4000 bytes, and searched as text in its first 1024 only"),
            ("requests/big.jsonl", "over_limit", "2800 bytes, and searched as text in its first 1024 only"),
            ("requests/bomb.json.gz", "over_limit", f"gzip: {os.path.getsize(os.path.join(self.req, 'bomb.json.gz'))} "
             "bytes that unpack to more than the 1024 bytes left of the 1024 that one file's layers and payloads may "
             "unpack to together (0 were unpacked before it)")])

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
                         ["unread: requests/swapped: not a regular file, so not read: a directory"])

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

    def test_bytes_after_a_compressed_stream_are_never_dropped(self) -> None:
        # A file that is one good stream and then something else: the rest is unread, and its bytes as stored are
        # searched, so a leak written in plain after the stream is a finding.
        import bz2
        import gzip
        import lzma
        clean = json.dumps({"messages": [{"content": "fine"}]}).encode()

        def damaged(stream: bytes, at: int) -> bytes:
            return stream[:at] + bytes([stream[at] ^ 0xFF]) + stream[at + 1:]

        hidden = gzip.compress(self.leaky())  # the leak, packed: not found in the bytes as stored
        for name, data, want in (
                ("plain-after.json.bz2", bz2.compress(clean) + self.leaky(), 1),
                ("plain-after.json.xz", lzma.compress(clean) + self.leaky(), 1),
                ("plain-after.json.gz", gzip.compress(clean) + self.leaky(), 1),
                ("packed-after.json.bz2", bz2.compress(clean) + b"x" + hidden, 3),
                ("packed-after.json.xz", lzma.compress(clean) + b"x" + hidden, 3),
                ("packed-after.json.gz", gzip.compress(clean) + b"x" + hidden, 3),
                ("bad-second.json.bz2", bz2.compress(clean) + damaged(bz2.compress(self.leaky()), 4), 3),
                ("bad-second.json.xz", lzma.compress(clean) + damaged(lzma.compress(self.leaky()), 1), None),
                ("bad-header-crc.json.xz", lzma.compress(clean) + damaged(lzma.compress(self.leaky()), 8), None),
        ):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, text = self.tripwire()
                code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests",
                                  self.req], out=io.StringIO())
                os.remove(path)
                if want is None:  # xz stores a short input unpacked, so the leak may be found in the bytes as stored
                    self.assertIn(code, (1, 3), text)
                else:
                    self.assertEqual((code, code2), (want, want), text)
                self.assertNotEqual(code, 0, text)
                self.assertIn(f"unread: requests/{name}: compressed or packed data that was not opened in full: ", text)
        # Two good streams, and a stream followed by zero padding, are read in full.
        for name, data, want in (("two.json.bz2", bz2.compress(clean) + bz2.compress(self.leaky()), 1),
                                 ("two.json.xz", lzma.compress(clean) + lzma.compress(self.leaky()), 1),
                                 ("padded.json.gz", gzip.compress(clean) + b"\0" * 4096, 0),
                                 # xz's reader takes no padding after a stream: not read (the decision of 2026-12-16)
                                 ("padded.json.xz", lzma.compress(clean) + b"\0" * 4096, 3)):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, text = self.tripwire()
                os.remove(path)
                self.assertEqual(code, want, text)

    def test_a_good_gzip_member_is_searched_before_a_damaged_one(self) -> None:
        import gzip
        self.write("calls.jsonl.gz", gzip.compress(self.leaky() + b"\n") + gzip.compress(b"{}\n")[:-12])
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/calls.jsonl.gz: line 1 $.messages[0].content: sealed value truth/text (text, gzip)", text)
        self.assertIn("unread: requests/calls.jsonl.gz: compressed or packed data that was not opened in full: gzip: "
                      "damaged, cut short or followed by other bytes", text)
        # A stream cut short is searched as far as it decompressed.
        os.remove(os.path.join(self.req, "calls.jsonl.gz"))
        self.write("cut.jsonl.gz", gzip.compress(self.leaky() + b"\n" + b" " * 2000)[:-12])
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/cut.jsonl.gz: line 1 $.messages[0].content: sealed value truth/text (text, gzip)", text)
        self.assertIn("unread: requests/cut.jsonl.gz: compressed or packed data that was not opened in full: gzip: "
                      "damaged, cut short or followed by other bytes", text)

    def test_the_name_stored_inside_a_gzip_file_is_searched(self) -> None:
        # gzip keeps the original file's name (and can keep a comment) in its header: part of what was sent.
        import gzip
        buf = io.BytesIO()
        with gzip.GzipFile(filename="clip-" + self.marker + ".json", mode="wb", fileobj=buf) as g:
            g.write(b'{"x": "fine"}')
        self.write("call-0002.json.gz", buf.getvalue())
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/call-0002.json.gz: (gzip file name): sealed value truth/text (text, gzip)", text)
        self.assertNotIn(self.marker, text)
        # The number marker, which the byte layer does not search for, in the name and in a comment, from both
        # commands (the rebuild of 2026-12-15 searched the header in the byte layer only).
        z = gzip.compress(b'{"x": "fine"}')
        comment = b"starts at " + self.number.encode() + b" s"
        self.write("call-0002.json.gz", z[:3] + bytes([z[3] | 16]) + z[4:10] + comment + b"\0" + z[10:])
        buf = io.BytesIO()
        with gzip.GzipFile(filename="clip-" + self.number + ".json", mode="wb", fileobj=buf) as g:
            g.write(b'{"x": "fine"}')
        self.write("call-0003.json.gz", buf.getvalue())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call-0002.json.gz: (gzip comment): sealed value truth/number (number, gzip)", text1)
        self.assertIn("requests/call-0003.json.gz: (gzip file name): sealed value truth/number (number, gzip)", text1)
        self.assertNotIn(self.number, text1 + text2)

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

    def test_one_bad_byte_does_not_turn_a_log_into_digest_only(self) -> None:
        for name, data in (("calls.jsonl", self.leaky() + b"\n" + b'{"x": "cut \xff"}\n'),
                           ("calls.log", "the user wrote: résumé attached, see the notes for this run. "
                            .encode("latin-1") * 20 + b"the answer is "
                            + self.marker.encode() + b"\n")):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, text = self.tripwire()
                os.remove(path)
                self.assertEqual(code, 1, text)
                self.assertIn(f"note: requests/{name}: not UTF-8 in places; searched with each such byte replaced", text)

    def test_a_number_in_text_that_is_not_all_utf8(self) -> None:
        # A number that takes 5 digits or more is searched in bytes that are not UTF-8 too: the canary's number marker.
        number = str(round(float(t.load_sealed(self.sp).values[1].number), 1))
        for name, data in (("calls.jsonl", b'{"x": "cut \xff"}\n' + json.dumps({"c": "starts at " + number}).encode()),
                           ("calls.log", ("résumé " * 20 + "starts at " + number + " s\n").encode("latin-1")),
                           ("utf16.log", b"\xff\xfe" + ("starts at " + number + " s\n").encode("utf-16-le"))):
            with self.subTest(name=name):
                path = self.write(name, data)
                code1, text1, code2, text2 = self.run_both()
                os.remove(path)
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn("sealed value truth/number (number", text1)

    def test_text_that_is_not_all_utf8_keeps_its_line_numbers(self) -> None:
        lines = ["résumé reçu", "the label is " + self.marker, "", "été: starts at " + self.number + " s", "ok \\u00e9"]
        self.write("calls.log", "\n".join(lines).encode("latin-1"))
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/calls.log: line 2, column 14: sealed value truth/text (text)\n", text)
        self.assertIn("requests/calls.log: line 4, column 16: sealed value truth/number (number)\n", text)
        self.assertEqual(text.count("sealed value"), 2, text)

    def test_a_large_file_is_searched_as_bytes_to_its_end(self) -> None:
        # Past the text limit, the marker is still found in UTF-8 and in UTF-16, across the slices it is read in.
        from unittest import mock
        for name, data in (("big.jsonl", b'{"x": "fine"}\n' * 300 + self.leaky() + b"\n"),
                           ("big.bin", b"\xff\x00" * 3000 + ("x " + self.marker).encode("utf-16-le")),
                           ("edge.bin", b"\xff" * (2048 - 5) + self.marker.encode() + b"\xff" * 3000)):
            with self.subTest(name=name):
                path = self.write(name, data)
                with mock.patch.object(t, "MAX_TEXT_BYTES", 1024), mock.patch.object(t, "_CARRY", 64):
                    report = t.scan([self.req], t.load_sealed(self.sp))
                os.remove(path)
                self.assertEqual([(h.file, h.location, h.count) for h in report.hits],
                                 [(f"requests/{name}", "(bytes)", 1)], report.notes)
                self.assertEqual(unread(report), [(f"requests/{name}", "over_limit")])

    def test_what_a_gzip_holds_that_is_not_text_is_described_as_such(self) -> None:
        import gzip
        self.write("frames.gz", gzip.compress(random.Random(5).randbytes(4000)))
        code, text = self.tripwire()
        self.assertEqual(code, 0, text)
        self.assertIn("note: requests/frames.gz: not UTF-8 in places", text)

    def test_formats_it_does_not_open_are_unread(self) -> None:
        # After each format's first bytes: the leak in plain (found in the bytes as stored), or packed (not found).
        import gzip
        import zipfile
        for magic, name in ((b"\x28\xb5\x2f\xfd", "calls.jsonl.zst"), (b"7z\xbc\xaf\x27\x1c", "calls.7z"),
                            (b"\x04\x22\x4d\x18", "calls.jsonl.lz4"),
                            (lzw(b"the start of a log, as the compress command writes it\n"), "calls.jsonl.Z"),
                            (b"", "calls.zip")):
            for body, want in ((self.leaky(), 1), (gzip.compress(self.leaky()), 3)):
                if name == "calls.zip":  # a zip holds its members stored (the leak in plain) or deflated
                    body = self.zip_of({"call.json": self.leaky()}, zipfile.ZIP_STORED if want == 1 else 8)
                with self.subTest(name=name, want=want):
                    path = self.write(name, magic + body)
                    code, text = self.tripwire()
                    os.remove(path)
                    self.assertEqual(code, want, text)
                    self.assertIn(f"unread: requests/{name}: compressed or packed data that was not opened in full: "
                                  + {"calls.jsonl.zst": "zstd", "calls.7z": "7z", "calls.jsonl.lz4": "lz4",
                                     "calls.jsonl.Z": "compress", "calls.zip": "zip"}[name] + "\n", text)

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
        self.assertIn("unread: requests/x\\ntripwire: no sealed value found in 2 files: not a regular file, so not read: a named pipe (FIFO)", text)
        self.assertIn("unread: requests/y\\r\\x1b[2K\\u202e: not a regular file, so not read: a named pipe (FIFO)", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)

    def test_a_name_that_is_not_utf8_does_not_end_the_scan(self) -> None:
        with open(os.path.join(os.fsencode(self.req), b"call-\xff.json"), "wb") as f:
            f.write(self.leaky())
        if HAS_FIFO:
            os.mkfifo(os.path.join(os.fsencode(self.req), b"live-\xfe"))
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/call-\\xff.json: $.messages[0].content: sealed value truth/text (text)", text)
        if HAS_FIFO:
            self.assertIn("unread: requests/live-\\xfe: not a regular file, so not read: a named pipe (FIFO)", text)

    def test_a_lone_surrogate_in_a_request_does_not_end_the_scan(self) -> None:
        self.write("call-0002.json", b'{"a": "\\ud800 cut", "b": "the answer is ' + self.marker.encode() + b'"}')
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)

    def test_json_nested_too_deep_is_searched_as_text(self) -> None:
        import gzip
        deep = b"[" * 200000 + json.dumps(self.marker).encode() + b"]" * 200000
        for name, data in (("deep.json", deep), ("deep.json.gz", gzip.compress(deep))):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, text = self.tripwire()
                os.remove(path)
                self.assertEqual(code, 1, text)
                self.assertIn(f"unread: requests/{name}: past a limit, so not searched in full: JSON nested too deeply "
                              "to read as JSON; searched as plain text", text)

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

    def tar_of_requests(self, count: int, leak_at: int, sizes: "tuple[int, int]" = (200, 8000)) -> bytes:
        import tarfile
        rnd = random.Random(count)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for i in range(count):
                data = self.request(i, rnd.randint(*sizes), leak=i == leak_at)
                info = tarfile.TarInfo(f"requests/call-{i:04d}.json")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()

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

    def test_a_tar_of_requests_is_searched(self) -> None:
        import gzip
        for name, data in (("requests.tar", self.tar_of_requests(1, 0)),
                           ("twenty.tar", self.tar_of_requests(20, 13)),
                           ("many.tar", self.tar_of_requests(200, 150, (200, 1200))),
                           ("requests.tar.gz", gzip.compress(self.tar_of_requests(20, 13)))):
            with self.subTest(name=name):
                path = self.write(name, data)
                code1, text1, code2, text2 = self.run_both()
                os.remove(path)
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn("canary: FAILED", text2)

    def test_text_behind_nul_bytes_is_searched(self) -> None:
        for name, data in (("calls.log", b"\0" * 4096 + self.leaky() + b"\n"),
                           ("records.bin", self.records_behind_lengths((4, 10, 2, 8, 6, 12, 4))),
                           ("pages.db", self.nul_padded_pages())):
            with self.subTest(name=name):
                path = self.write(name, data)
                code1, text1, code2, text2 = self.run_both()
                os.remove(path)
                self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_utf16_text_is_searched(self) -> None:
        text = "the answer is " + self.marker + "\n"
        for name, data in (("calls.log", b"\xff\xfe" + text.encode("utf-16-le")), ("be.log", text.encode("utf-16-be"))):
            with self.subTest(name=name):
                path = self.write(name, data)
                code, out = self.tripwire()
                os.remove(path)
                self.assertEqual(code, 1, out)
                how = "UTF-16" if name == "calls.log" else "guessed UTF-16"  # with its byte-order mark, exact
                self.assertIn(f"requests/{name}: line 1, column 15: sealed value truth/text (text, {how})\n", out)

    def test_json_too_deep_with_an_escaped_letter_is_never_an_all_clear(self) -> None:
        escaped = "\\u%04x" % ord(self.marker[0]) + self.marker[1:]
        deep = b"[" * 3000 + b'"the answer is ' + escaped.encode() + b'"' + b"]" * 3000
        self.write("deep.json", deep)
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/deep.json: (text): sealed value truth/text (text, JSON escapes decoded)", text1)
        self.assertIn("unread: requests/deep.json: past a limit, so not searched in full: JSON nested too deeply", text1)
        # Nothing in it: still not an all-clear.
        self.write("deep.json", b"[" * 3000 + b'"fine"' + b"]" * 3000)
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(unread(report), [("requests/deep.json", "over_limit")])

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
                self.assertIn("tripwire: no sealed value found in 0 files: no file with anything in it was read", text1)
                self.assertIn(f"note: requests/{name}: nothing but white space and NUL bytes; not counted", text1)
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

    def test_the_extra_field_of_a_gzip_header_is_searched(self) -> None:
        import gzip
        body = gzip.compress(b'{"x": "fine"}')
        extra = b"MK" + len(self.marker).to_bytes(2, "little") + self.marker.encode()
        data = body[:3] + bytes([body[3] | 4]) + body[4:10] + len(extra).to_bytes(2, "little") + extra + body[10:]
        self.write("call.json.gz", data)
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/call.json.gz: (gzip extra field): sealed value truth/text (text, gzip)", text)

    def test_compress_data_as_its_writer_makes_it_is_still_named(self) -> None:
        # compress data is known by its two bytes and the third (16 bits at most, no reserved bit), and no reader
        # here opens it (the decision of 2026-12-16). The helper's output is the format: gzip, which reads it, gives
        # the input back.
        import subprocess
        data = self.leaky()
        if shutil.which("gzip"):
            for block in (True, False):
                got = subprocess.run(["gzip", "-dc"], input=lzw(data, block), capture_output=True, check=True).stdout
                self.assertEqual(got, data)
        for block in (True, False):
            with self.subTest(block=block):
                packed = lzw(data, block)
                self.assertEqual(t._compression(packed[:16]), ("compress", ".Z"))
                path = self.write("call.json", json.dumps({"file": att(packed)}).encode())
                code, text = self.tripwire()
                os.remove(path)
                self.assertEqual(code, 3, text)
                self.assertIn("base64 at $.file: compress", text)
        # A reserved bit, more than 16 bits or fewer than 9: not compress data.
        packed = lzw(data)
        for head in (b"\x1f\x9d\xb0", b"\x1f\x9d\xd0", b"\x1f\x9d\x91", b"\x1f\x9d\x88"):
            self.assertIsNone(t._compression((head + packed[len(head):])[:16]), head)

    def test_the_over_limit_line_names_the_payload_and_what_was_left(self) -> None:
        # Two payloads of 700 and 600 KiB under a 1 MiB limit: the second's line gives its own size as sent, the bytes
        # left and what the payloads before it used, so the reader sees which limit was reached.
        import gzip
        from unittest import mock
        first = gzip.compress(b"first payload line\n" * ((700 << 10) // 19))
        second = gzip.compress(b"second payload line\n" * ((600 << 10) // 20))
        self.write("call.json", json.dumps({"a": att(first), "b": att(second)}).encode())
        with mock.patch.object(t, "MAX_TEXT_BYTES", 1 << 20):
            report = t.scan([self.req], t.load_sealed(self.sp))
        left = (1 << 20) - (700 << 10) // 19 * 19
        lines = [u.detail for u in report.unread]
        self.assertEqual(lines, [f"base64 at $.b: gzip: {len(second)} bytes that unpack to more than the {left} bytes "
                                 f"left of the {1 << 20} that one file's layers and payloads may unpack to together "
                                 f"({(1 << 20) - left} were unpacked before it)"], lines)

    def test_many_unread_payloads_in_one_file_take_time_in_proportion(self) -> None:
        # Each zip payload is an unread entry of its own; 80,000 in one file took 32.6 s when each new entry was
        # compared with every one before it. Measured at about 2 s with a set (2026-12-15): a bound of 10 s. The first
        # MAX_UNREAD_LINES are listed, and the rest counted on one line.
        z = att(b"PK\x03\x04" + b"\x14\0\0\0\x08\0" + b"x" * 20)
        self.write("call.json", json.dumps({"f": [z] * 80_000}).encode())
        t0 = time.perf_counter()
        report = t.scan([self.req], t.load_sealed(self.sp))
        took = time.perf_counter() - t0
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        self.assertEqual(len(report.unread), t.MAX_UNREAD_LINES + 1)
        self.assertEqual(report.unread[-1].detail, f"{80_000 - t.MAX_UNREAD_LINES} more entries of this kind, not listed")
        self.assertLess(took, 10.0, f"80,000 zip payloads took {took:.1f} s")

    def test_find_sealed_unpacks_a_compressed_payload(self) -> None:
        import gzip
        s = t.load_sealed(self.sp)
        request = json.dumps({"messages": [{"content": "it starts at " + self.number + " s"}]}).encode()
        hits = t.find_sealed({"file": base64.b64encode(gzip.compress(request)).decode()}, s)
        self.assertEqual([(h.location, h.sealed_id, h.how) for h in hits],
                         [("$.file", "truth/number", "number, base64, gzip")])

    def test_short_text_values_are_searched_in_gzip_names_and_inside_payloads(self) -> None:
        # A text value under 8 characters is searched in text: a gzip member's stored name is text, and so is what a
        # compressed payload unpacks to.
        import gzip
        s = t.parse_sealed({"version": 1, "values": [{"id": "plan", "text": "omit3"}]})
        body = gzip.compress(b'{"x": "fine"}')
        named = body[:3] + bytes([body[3] | 8]) + body[4:10] + b"clip-omit3.json\0" + body[10:]
        self.write("call.json.gz", named)
        report = t.scan([self.req], s)
        self.assertIn(("(gzip file name)", "plan", "text, gzip"), [(h.location, h.sealed_id, h.how) for h in report.hits])
        os.remove(os.path.join(self.req, "call.json.gz"))
        payload = base64.b64encode(gzip.compress(b'{"plan": "omit3 removes step three"}')).decode()
        self.assertEqual([(h.location, h.sealed_id, h.how) for h in t.find_sealed({"file": payload}, s)],
                         [("$.file", "plan", "text, base64, gzip")])
        self.write("call.json", json.dumps({"file": payload}).encode())
        self.assertEqual([(h.location, h.sealed_id, h.how) for h in t.scan([self.req], s).hits],
                         [("$.file", "plan", "text, base64, gzip")])

    def test_a_payload_sent_again_is_charged_once_while_it_is_kept(self) -> None:
        # What a payload gave is kept for PAYLOADS_KEPT payloads of a file. A 640 KiB payload sent twice under a 1 MiB
        # limit is clean while it is kept, and over the limit when it is not (each copy then unpacked and counted).
        import gzip
        from unittest import mock
        big = att(gzip.compress(b"an ordinary line of the attached log\n" * 18000))
        small = att(gzip.compress(b"another attachment\n" * 50))
        self.write("call.json", json.dumps({"a": big, "b": small, "c": big}).encode())
        s = t.load_sealed(self.sp)
        self.assertEqual(t.PAYLOADS_KEPT, 65536)  # the public page's figure
        for kept, want in ((1, t.EXIT_CLEAN), (0, t.EXIT_UNREAD)):
            with self.subTest(kept=kept), mock.patch.object(t, "MAX_TEXT_BYTES", 1 << 20), \
                    mock.patch.object(t, "PAYLOADS_KEPT", kept):
                report = t.scan([self.req], s)
                self.assertEqual(t.verdict(report), want, report.unread)

    def test_a_payload_sent_again_names_its_unread_entries_once(self) -> None:
        # One gzip payload holding 200,000 zip strings, sent 20 times: its 200,000 unread entries are met at its first
        # place, and each later place gets one entry that points there. Replayed in full, the 20 copies made
        # 4,000,000 entries and took 1,567 MiB (measured 2026-12-15). MAX_UNREAD_LINES of them are listed.
        import gzip
        from unittest import mock
        z = att(b"PK\x03\x04" + b"\x14\0\0\0\x08\0" + b"x" * 20)
        p = att(gzip.compress(json.dumps({"f": [z] * 200_000}).encode()))
        self.write("call.json", json.dumps({"f": [p] * 20}).encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        self.assertEqual(len(report.unread), t.MAX_UNREAD_LINES + 1)
        self.assertEqual(report.unread[-1].detail, f"{200_000 + 19 - t.MAX_UNREAD_LINES} more entries of this kind, "
                                                   "not listed")
        with mock.patch.object(t, "MAX_UNREAD_LINES", 1 << 20):
            report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(len(report.unread), 200_000 + 19)
        self.assertEqual(len([u for u in report.unread if u.detail.startswith("base64 at $.f[0]: ")]), 200_000)
        for k in (1, 19):
            self.assertEqual([(u.reason, u.detail) for u in report.unread
                              if u.detail.startswith(f"base64 at $.f[{k}]: ")],
                             [("container_not_opened", f"base64 at $.f[{k}]: the same payload as the base64 at $.f[0], "
                                                       "where its 200000 entries of this kind are listed")])

    def test_a_payload_sent_again_inside_other_payloads_names_both_places(self) -> None:
        # A gzip payload holding a zip string, inside two different payloads: the second copy's line names the first
        # copy's whole place, outer payload and all.
        import gzip
        z = att(b"PK\x03\x04" + b"\x14\0\0\0\x08\0" + b"x" * 20)
        p = att(gzip.compress(json.dumps({"z": z}).encode()))
        a1, a2 = (att(gzip.compress(json.dumps({"p": p, "x": k}).encode())) for k in (1, 2))
        self.write("call.json", json.dumps({"a1": a1, "a2": a2}).encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual([u.detail for u in report.unread], [
            "base64 at $.a1: base64 at $.p: base64 at $.z: zip",
            "base64 at $.a2: base64 at $.p: the same payload as the base64 at $.a1: base64 at $.p, where its 1 entry "
            "of this kind is listed"])

    def test_a_string_read_again_with_its_escapes_decoded_adds_no_line(self) -> None:
        # A JSON string that holds a Windows path holds what reads as JSON escapes, so it is read again with them
        # decoded: the payload in it is met a second time at the same place, and its unread entry is listed once, with
        # no line pointing at itself.
        import gzip
        z = att(b"PK\x03\x04" + b"\x14\0\0\0\x08\0" + b"x" * 20)
        p = base64.b64encode(gzip.compress(json.dumps({"z": z, "pad": random.Random(3).randbytes(300).hex()})
                                           .encode())).decode()
        self.write("call.json", json.dumps({"content": "see C:\\temp\\new and data:application/gzip;base64," + p})
                   .encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual([u.detail for u in report.unread], ["base64 at $.content: base64 at $.z: zip"])

    def test_two_payloads_alike_at_the_start_are_each_unpacked(self) -> None:
        # Two gzip payloads whose first 128 bytes are the same, the number only in the second, compressed: the memo of
        # what a payload gave is keyed by all of its bytes, so the second is unpacked and its number found.
        import struct
        import zlib
        prefix = json.dumps({"note": " ".join("".join(random.Random(k).choice("abcdefghijklmnopqrstuvwxyz")
                                                      for _ in range(6)) for k in range(60))}).encode()

        def gz(tail: bytes) -> bytes:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            body = c.compress(prefix) + c.flush(zlib.Z_SYNC_FLUSH) + c.compress(tail) + c.flush()
            whole = prefix + tail
            return (b"\x1f\x8b\x08\x00\0\0\0\0\x00\xff" + body
                    + struct.pack("<II", zlib.crc32(whole), len(whole) & 0xFFFFFFFF))
        one, two = gz(b' "fine"'), gz((' "it starts at ' + self.number + ' s"').encode())
        self.assertEqual(one[:128], two[:128])
        self.assertNotIn(self.number.encode(), two)
        self.write("call.json", json.dumps({"a": base64.b64encode(one).decode(),
                                            "b": base64.b64encode(two).decode()}).encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual([(h.location, h.sealed_id, h.how) for h in report.hits],
                         [("$.b", "truth/number", "number, base64, gzip")], report.unread)

    def test_a_hit_in_a_payload_sent_again_is_reported_at_each_place(self) -> None:
        import gzip
        p = base64.b64encode(gzip.compress(("it starts at " + self.number + " s").encode())).decode()
        self.write("calls.jsonl", (json.dumps({"file": p}) + "\n" + json.dumps({"again": p}) + "\n").encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(sorted((h.location, h.sealed_id, h.how) for h in report.hits),
                         [("line 1 $.file", "truth/number", "number, base64, gzip"),
                          ("line 2 $.again", "truth/number", "number, base64, gzip")])

    def test_a_payload_met_deep_and_again_nearer_the_top_is_read_again(self) -> None:
        # The same payload, three gzip layers of the number, first inside another payload (one layer down, where its
        # third layer is past the depth limit), then at the top: it is unpacked again there and the number found.
        import gzip
        leak = json.dumps({"messages": [{"content": "it starts at " + self.number + " s"}]}).encode()
        p = base64.b64encode(gzip.compress(gzip.compress(gzip.compress(leak)))).decode()
        outer = base64.b64encode(gzip.compress(json.dumps({"b": p}).encode())).decode()
        self.write("call.json", json.dumps({"a": outer, "c": p}).encode())
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(t.verdict(report), t.EXIT_FOUND, report.unread)
        self.assertEqual([h.location for h in report.hits], ["$.c"])

    def test_find_sealed_returns_hits_only(self) -> None:
        # The public page says so: a Word file holding the number in a data URL gives find_sealed no hit and no other
        # sign, where the command over the same request names it unread.
        s = t.load_sealed(self.sp)
        docx = ("data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,"
                + base64.b64encode(self.zip_of({"word/document.xml": ("<w:t>" + self.number + "</w:t>").encode()}))
                .decode())
        self.assertEqual(t.find_sealed({"file": docx}, s), [])
        self.write("call.json", json.dumps({"file": docx}).encode())
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("base64 at $.file: zip", text)

    def test_the_wrap_width_rule_and_wrapped_base64_inside_other_text(self) -> None:
        # A whole string wrapped over lines is decoded when the width is 40 or more and a multiple of 4; wrapped
        # base64 inside other text (a PEM block with its BEGIN and END lines) is not decoded at any length.
        s = t.parse_sealed({"version": 1, "values": [{"id": "plan", "text": "omit3"}]})
        text = base64.b64encode(b"the plan: omit3 removes step three of the clip. " * 4).decode()

        def wrap(width: int) -> str:
            return "\n".join(text[i:i + width] for i in range(0, len(text), width)) + "\n"
        for width, want in ((76, True), (64, True), (40, True), (36, False), (42, False), (20, False)):
            with self.subTest(width=width):
                self.assertEqual(bool(t.find_sealed({"file": wrap(width)}, s)), want)
        pem = "-----BEGIN NOTE-----\n" + wrap(64) + "-----END NOTE-----\n"
        self.assertEqual(t.find_sealed({"file": pem}, s), [])

    def test_a_payload_label_inside_a_gzipped_file_and_a_numpy_file(self) -> None:
        # The label names every layer: a gzip payload inside a gzipped file is "number, base64, gzip, gzip". A
        # numpy .npz file is a zip, so as a declared payload it is named not scanned.
        import gzip
        request = json.dumps({"messages": [{"content": "it starts at " + self.number + " s"}]}).encode()
        self.write("call.json.gz", gzip.compress(json.dumps({"file": base64.b64encode(gzip.compress(request))
                                                             .decode()}).encode()))
        code, text = self.tripwire()
        self.assertEqual(code, 1, text)
        self.assertIn("requests/call.json.gz: $.file: sealed value truth/number (number, base64, gzip, gzip)", text)
        os.remove(os.path.join(self.req, "call.json.gz"))
        npz = self.zip_of({"arr_0.npy": b"\x93NUMPY\x01\x00v\x00{'descr': '<f8', 'fortran_order': False, "
                                        b"'shape': (1,), }" + b" " * 60 + b"\n" + b"\0" * 8})
        self.write("call.json", json.dumps({"weights": att(npz)}).encode())
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("base64 at $.weights: zip", text)
        # The same bytes in a bare string no format declares: packed data names itself, so it is unread there too.
        self.write("call.json", json.dumps({"weights": base64.b64encode(npz).decode()}).encode())
        code, text = self.tripwire()
        self.assertEqual(code, 3, text)
        self.assertIn("base64 at $.weights: zip", text)

    # --- the verdict corpus --------------------------------------------------------------------------------------

    def corpus(self) -> "list[tuple[str, dict, str, int]]":
        """Inputs that hide or lose a value, and clean inputs, each with the verdict it must get: (what it is,
        the request folder's files by name, the verdict, the size limit or 0 for the default). A name ending "/" is
        a directory; "->target" as a file's content makes it a symbolic link to target, and "|" a named pipe."""
        import bz2
        import gzip
        import lzma
        import tarfile
        import zipfile
        import zlib
        m, number = self.marker, self.number
        leak, clean = self.leaky(), json.dumps({"messages": [{"content": "fine"}]}).encode()
        esc = self.escaped()
        escaped_leak = ('{"messages": [{"role": "user", "content": "the answer is %s"}]}' % esc).encode()

        def damaged(stream: bytes, at: int) -> bytes:
            return stream[:at] + bytes([stream[at] ^ 0xFF]) + stream[at + 1:]

        def gz_header(field: int, value: bytes) -> bytes:
            body = gzip.compress(clean)
            return body[:3] + bytes([body[3] | field]) + body[4:10] + value + body[10:]

        def layers(data: bytes, n: int) -> bytes:
            for _ in range(n):
                data = gzip.compress(data)
            return data

        def tar_of(members: "dict[str, bytes]") -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                for name, data in members.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            return buf.getvalue()

        deep_escaped = b"[" * 3000 + b'"the answer is ' + esc.encode() + b'"' + b"]" * 3000
        deep_marker = b"[" * 200000 + json.dumps(m).encode() + b"]" * 200000
        encrypted = bytearray(self.zip_of({"secret.json": b"Qx7!" * 40}, zipfile.ZIP_STORED))
        encrypted[6] |= 1
        encrypted[encrypted.rfind(b"PK\x01\x02") + 8] |= 1
        utf16 = ("the answer is " + m + "\n").encode("utf-16-le")
        wrong_crc = bytearray(gzip.compress(leak))
        wrong_crc[-8] ^= 0xFF
        b64 = lambda data: base64.b64encode(data).decode()  # noqa: E731
        # A declared attachment: the machinery of compressed layers is tested under an exact reading, since a bare string
        # that only decodes as base64 is a guess, which adds hits and is never unread (queue 469).
        att = lambda data: "data:application/octet-stream;base64," + b64(data)  # noqa: E731

        def wrapped(data: bytes, width: int) -> str:
            text = b64(data)
            return "\n".join(text[i:i + width] for i in range(0, len(text), width)) + "\n"

        def note(value: str, size: int) -> bytes:
            body = ("Reference: the clip starts at " + value + " s. ").encode()
            return (body + b"Notes for the grader only. " * 8)[:size - 1] + b"\n" if len(body) < size else b""

        short_wrapped = []  # base64 wrapped over lines, under 256 characters (the base64 command, PEM)
        for what, value in (("marker", m), ("number marker", number)):
            for size in (58, 150, 190):
                for width in (76, 64):
                    data = note(value, size)
                    assert data and len(data) == size
                    short_wrapped += [
                        (f"a {size}-byte note with the {what}, base64 wrapped at {width}, as a JSON field", {
                            "call.json": json.dumps({"file": wrapped(data, width)}).encode()}, "found", 0),
                        (f"a {size}-byte note with the {what}, base64 wrapped at {width}, as a .b64 file", {
                            "call.json": clean, "note.b64": wrapped(data, width).encode()}, "found", 0)]
        for width in (76, 64):
            short_wrapped += [
                (f"a sealed 100-byte file, base64 wrapped at {width}, as a JSON field", {
                    "call.json": json.dumps({"file": wrapped(self.blob100, width)}).encode()}, "found", 0),
                (f"a sealed 100-byte file, base64 wrapped at {width}, as a .b64 file", {
                    "call.json": clean, "file.b64": wrapped(self.blob100, width).encode()}, "found", 0)]
        number_leak = json.dumps({"messages": [{"role": "user", "content": "it starts at " + number + " s"}]}).encode()
        packs = (("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress), ("zlib", zlib.compress))
        payloads = []  # base64 payloads inside a request's text that hold compressed or packed data
        for kind, pack in packs:
            payloads += [
                (f"{kind} of the leak as a base64 field", {
                    "call.json": json.dumps({"file": b64(pack(leak))}).encode()}, "found", 0),
                (f"{kind} of the number marker in a data URL", {"call.json": json.dumps({
                    "file": "data:application/octet-stream;base64," + b64(pack(number_leak))}).encode()}, "found", 0),
                (f"{kind} of a clean request as a base64 field", {
                    "call.json": json.dumps({"file": b64(pack(clean))}).encode()}, "clean", 0)]
        payloads += [
            ("gzip of the leak in a data URL inside a log line", {"calls.log": (
                "2026 sent data:application/gzip;base64," + b64(gzip.compress(leak)) + " ok\n").encode()}, "found", 0),
            ("gzip of gzip of the number marker as a base64 field", {"call.json": json.dumps({
                "file": b64(gzip.compress(gzip.compress(number_leak)))}).encode()}, "found", 0),
            ("the number marker in the stored name of a gzip sent as a base64 field", {"call.json": json.dumps({
                "file": b64(gz_header(8, b"clip-" + number.encode() + b".json\0"))}).encode()}, "found", 0),
            ("a gzipped request holding a base64 field of gzip of the number marker", {
                "call.json.gz": gzip.compress(json.dumps({"file": b64(gzip.compress(number_leak))}).encode())},
             "found", 0),
            ("gzip of the leak as a base64 field, three layers deep in all", {"call.json.gz.gz": layers(
                json.dumps({"file": b64(gzip.compress(leak))}).encode(), 2)}, "found", 0),
            ("gzip of the leak in a data URL, four layers deep in all", {"call.json.gz.gz.gz": layers(
                json.dumps({"file": att(gzip.compress(leak))}).encode(), 3)}, "unread", 0),
            ("a damaged gzip in a data URL", {"call.json": json.dumps({
                "file": att(damaged(gzip.compress(clean * 20), 12))}).encode()}, "unread", 0),
            ("a gzip payload that unpacks past the limit", {"call.json": json.dumps({
                "file": att(gzip.compress(b" " * 5000 + leak))}).encode()}, "unread", 1024),
            ("a zip of the leak in a data URL", {"call.json": json.dumps({
                "file": att(self.zip_of({"call.json": leak}))}).encode()}, "unread", 0),
            ("a clean Office file in a data URL", {"call.json": json.dumps({"file": (
                "data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,"
                + b64(self.zip_of({"word/document.xml": b"<w:t>fine</w:t>"})))}).encode()}, "unread", 0),
            ("7z's first bytes in a data URL", {"call.json": json.dumps({
                "file": att(b"7z\xbc\xaf\x27\x1c" + random.Random(7).randbytes(64))}).encode()}, "unread", 0),
            ("bytes that start as zlib does and are not, in a data URL", {"call.json": json.dumps({
                "file": att(b"x\x9c" + random.Random(8).randbytes(64))}).encode()}, "clean", 0),
        ]
        # The re-check of 2026-12-15 (v0.34.1): a payload at the depth limit, clean strings named not scanned, damaged
        # zlib, and one payload charged more than once.
        for kind, pack in packs:
            payloads.append((f"the number marker in a {kind} payload, the file three gzip layers deep (four in all)", {
                "call.json.gz.gz.gz": layers(json.dumps({"file": att(pack(number_leak))}).encode(), 3)}, "unread", 0))
        for token in ("H52kq8Zt", "H50abcde", "H510M-HDV-R2", "H52c9pF8dxxn", "H51Qj6VCNKI"):
            payloads.append((f"the id {token}, which decodes to the two bytes compress data starts with", {
                "call.json": json.dumps({"id": token, "messages": [{"content": "fine"}]}).encode()}, "clean", 0))
        payloads.append(("the id H52QYcQA, which is base64 for a whole compress file of the two letters ab: named, since no "
                         "rule can tell it from compress data", {"call.json": json.dumps({
                             "id": "H52QYcQA", "messages": [{"content": "fine"}]}).encode()}, "unread", 0))
        for token in ("eJw7/FXFMMS+vbaNVS9zrr4is+yPTkHb", "eNprLL2S", "eF7aMcE0V9FsDWsC", "eNravyjnlZn",
                      "eNoLycgsVgCi4vzcVAWFktSKEgA"):
            payloads.append((f"the token {token}, which starts as zlib does, unpacks a few bytes and runs out", {
                "call.json": json.dumps({"t": token, "messages": [{"content": "fine"}]}).encode()}, "clean", 0))
        rand4 = random.Random(4)
        words = " ".join("".join(rand4.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(5)) for _ in range(60)).encode()
        late = zlib.compress(words + b" " + number_leak)
        assert len(late) > 101
        stored = zlib.compress(random.Random(1).randbytes(3000) + number_leak, 0)
        line = b"an ordinary line of the attached log\n"
        big = gzip.compress(line * ((640 << 10) // len(line)))  # unpacks to 640 KiB: once fits 1 MiB, twice does not
        small = gzip.compress(line * ((64 << 10) // len(line)))  # 64 KiB: twenty times is past 1 MiB

        def nest(n: int) -> bytes:
            """n payloads, each inside the last, each unpacking to 400 KiB of lines and the next payload."""
            inner = b""
            for _ in range(n):
                inner = gzip.compress(line * ((400 << 10) // len(line)) + (att(inner).encode() + b"\n" if inner else b""))
            return inner
        payloads += [
            ("a string that is base64 for bytes that start as gzip does and are not", {"call.json": json.dumps({
                "t": b64(b"\x1f\x8b\x08\x00" + random.Random(11).randbytes(20)), "messages": [{"content": "fine"}]
            }).encode()}, "unread", 0),
            ("compress data of the leak in a data URL", {"call.json": json.dumps({"file": att(lzw(leak))}).encode()},
             "unread", 0),
            ("compress data of a clean request, not in block mode, in a data URL", {
                "call.json": json.dumps({"file": att(lzw(clean, block=False))}).encode()}, "unread", 0),
            ("zlib of the number marker, damaged past its first 64 bytes, in a data URL", {
                "call.json": json.dumps({"file": att(damaged(late, 100))}).encode()}, "unread", 0),
            ("stored zlib of the number marker, damaged after 2,000 bytes, in a data URL", {
                "call.json": json.dumps({"file": att(damaged(stored, 2000))}).encode()}, "unread", 0),
            ("zlib of the number marker, its first block's type made one that does not exist (damaged within its first"
             " 64 bytes): read as bytes that are not zlib", {"call.json": json.dumps({"file": att(
                 bytes(zlib.compress(number_leak)[:2]) + bytes([zlib.compress(number_leak)[2] | 6])
                 + zlib.compress(number_leak)[3:])}).encode()}, "clean", 0),
            ("zlib of the number marker, one byte of a literal damaged: it unpacks to its end, where the checksum "
             "fails", {"call.json": json.dumps({"file": att(damaged(zlib.compress(number_leak), 20))}).encode()},
             "unread", 0),
            ("zlib of the marker, cut short within its first 64 bytes: what it unpacked to is searched", {
                "call.json": json.dumps({"file": att(zlib.compress(
                    (m + " is the answer. " + "and some more words of the note " * 6).encode())[:44])}).encode()},
             "found", 0),
            ("one 640 KiB gzip payload in a .log line that holds a JSON escape, under a 1 MiB limit", {
                "calls.log": b'{"note": "a\\nb", "file": "' + b64(big).encode() + b'"} sent\n'}, "clean", 1 << 20),
            ("one 640 KiB gzip payload in a JSON string that holds a Windows path, under a 1 MiB limit", {
                "call.json": json.dumps({"content": "see C:\\temp\\new and data:application/gzip;base64,"
                                         + b64(big)}).encode()}, "clean", 1 << 20),
            ("20 requests resending one 64 KiB gzip payload, under a 1 MiB limit", {"calls.jsonl": b"".join(
                json.dumps({"n": i, "file": b64(small)}).encode() + b"\n" for i in range(20))}, "clean", 1 << 20),
            ("three payloads, each inside the last, unpacking to 1.2 MiB together, under a 1 MiB limit", {
                "call.json": json.dumps({"file": att(nest(3))}).encode()}, "unread", 1 << 20),
            ("two payloads, one inside the other, unpacking to 800 KiB together, under a 1 MiB limit", {
                "call.json": json.dumps({"file": att(nest(2))}).encode()}, "clean", 1 << 20),
        ]
        # Short zlib payloads, damaged or never finished. Since the decision of 2026-12-16 no zlib
        # data is opened, so each is unread; the verdicts written here are the earlier ones, which `changed` below
        # replaces, row by row, with the reason.
        tiny = ('{"t": %s}' % number).encode()
        ztiny = zlib.compress(tiny)
        flusher = zlib.compressobj(6)
        zflush = flusher.compress(tiny) + flusher.flush(zlib.Z_SYNC_FLUSH)  # flushed and never finished
        assert len(ztiny) < 56 and len(zflush) < 56
        payloads += [
            ("the number in a short zlib payload flushed and not finished, the file three gzip layers deep", {
                "call.json.gz.gz.gz": layers(json.dumps({"file": att(zflush)}).encode(), 3)}, "unread", 0),
            ("the number in a short zlib payload flushed and not finished, after a payload that leaves 1 byte of a "
             "1 MiB limit", {"call.json": json.dumps({"a": att(gzip.compress(b"x" * ((1 << 20) - 1))),
                                                      "file": att(zflush)}).encode()}, "unread", 1 << 20),
            ("the number in a short whole zlib payload, its last checksum byte changed", {"call.json": json.dumps({
                "file": att(ztiny[:-1] + bytes([ztiny[-1] ^ 1]))}).encode()}, "found", 0),
            ("the number in a short whole zlib payload, its last-block bit cleared", {"call.json": json.dumps({
                "file": att(ztiny[:2] + bytes([ztiny[2] ^ 1]) + ztiny[3:])}).encode()}, "found", 0),
        ]
        rows = short_wrapped + payloads + [
            # --- clean inputs: an all-clear, and no value found by chance ---
            ("one clean request", {"call.json": clean}, "clean", 0),
            ("5 MiB of random bytes", {"call.json": clean, "frame.bin": random.Random(5).randbytes(5 << 20)}, "clean",
             0),
            ("a tar of clean requests", {"requests.tar": self.tar_of_requests(20, -1)}, "clean", 0),
            ("a tar of a clean request and random bytes", {"requests.tar": tar_of(
                {"call.json": clean, "frame.bin": random.Random(9).randbytes(5000)})}, "clean", 0),
            ("a clean UTF-16 log", {"calls.log": b"\xff\xfe" + "the user wrote 4127.46 fine\n".encode("utf-16-le") * 50},
             "clean", 0),
            ("a clean UTF-16 log without a byte-order mark",
             {"calls.log": "the user wrote 4127.46 fine\n".encode("utf-16-le") * 50}, "clean", 0),
            ("a 'latest' link to a run folder inside", {"run-1/": b"", "run-1/call.json": clean, "latest": "->run-1"},
             "clean", 0),
            ("a clean file under a name with a newline", {"call\n.json": clean}, "clean", 0),
            ("a clean request with backslashes and escapes in it", {"call.json": json.dumps({"messages": [{
                "content": "write \\frac{1}{2} and C:\\new\\table.txt, then \\u0041 and a \"quoted\" line\n"}]}).encode()},
             "clean", 0),
            ("clean requests, gzipped", {"calls.jsonl.gz": gzip.compress(clean + b"\n" + clean + b"\n")}, "clean", 0),
            # --- the request holds a value, read plainly ---
            ("a request with the marker", {"call.json": leak}, "found", 0),
            ("a request with the escaped marker", {"call.json": escaped_leak}, "found", 0),
            ("a file name with the marker", {"clip-" + m + ".mp4": b"\x00\xffvideo"}, "found", 0),
            ("a lone surrogate before the marker", {"call.json": b'{"a": "\\ud800", "b": "' + m.encode() + b'"}'},
             "found", 0),
            ("a link to a request file inside", {"call.json": leak, "again.json": "->call.json"}, "found", 0),
            ("the escaped marker in the first of two keys of one name",
             {"call.json": ('{"label": "%s", "label": "fine"}' % esc).encode()}, "found", 0),
            ("a JSON Lines record with U+2028 in a string and the escaped marker",
             {"calls.jsonl": ('{"note": "one\u2028two", "label": "%s"}\n' % esc).encode()}, "found", 0),
            # --- JSON string escapes where no JSON document is read ---
            ("JSON Lines under a .log name, the marker escaped", {"calls.log": escaped_leak + b"\n" + clean + b"\n"},
             "found", 0),
            ("rotated JSON Lines (calls.jsonl.1), the marker escaped", {
                "calls.jsonl.1": escaped_leak + b"\n" + clean + b"\n"}, "found", 0),
            ("a tar of a request, the marker escaped", {"requests.tar": tar_of({"call.json": escaped_leak})}, "found",
             0),
            ("a JSON string holding JSON, the marker escaped there", {"call.json": json.dumps({"tool_calls": [{
                "arguments": '{"label": "%s"}' % esc}]}).encode()}, "found", 0),
            ("base64 of a JSON document, the marker escaped", {"call.json": json.dumps({
                "attachment": b64(escaped_leak)}).encode()}, "found", 0),
            # --- base64 payloads ---
            ("the marker in base64 of NUL-padded bytes", {"call.json": json.dumps({"attachment": b64(
                b"\x00" * 64 + m.encode() + b"\x00" * 64)}).encode()}, "found", 0),
            ("a sealed file of bytes in a short base64 field", {"call.json": json.dumps({
                "attachment": b64(self.blob)}).encode()}, "found", 0),
            ("the same sealed file in a data URL", {"call.json": json.dumps({
                "image": "data:application/octet-stream;base64," + b64(self.blob)}).encode()}, "found", 0),
            ("a sealed file of printable text in a short base64 field", {"call.json": json.dumps({
                "attachment": b64(self.printable_blob)}).encode()}, "found", 0),
            # --- text that is not all UTF-8 ---
            ("a .jsonl with one 0xFF byte", {"calls.jsonl": leak + b"\n" + b'{"x": "cut \xff"}\n'}, "found", 0),
            ("a .jsonl with one 0xFF byte and the number marker", {
                "calls.jsonl": b'{"x": "cut \xff"}\n' + json.dumps({"c": "starts at " + number}).encode() + b"\n"},
             "found", 0),
            ("a Latin-1 log", {"calls.log": "résumé ".encode("latin-1") * 20 + m.encode()}, "found", 0),
            ("a Latin-1 log with the number marker", {
                "calls.log": ("résumé " * 20 + "starts at " + number + " s\n").encode("latin-1")}, "found", 0),
            ("a UTF-16 log with its byte-order mark", {"calls.log": b"\xff\xfe" + utf16}, "found", 0),
            ("a UTF-16 log with its byte-order mark and the number marker", {
                "calls.log": b"\xff\xfe" + ("starts at " + number + " s\n").encode("utf-16-le")}, "found", 0),
            ("a UTF-16 log without a byte-order mark", {"calls.log": utf16}, "found", 0),
            ("a gzip of UTF-16 text", {"calls.log.gz": gzip.compress(utf16)}, "found", 0),
            # --- text among NUL bytes and binary bytes ---
            ("a tar of one request", {"requests.tar": self.tar_of_requests(1, 0)}, "found", 0),
            ("a tar of 20 requests", {"requests.tar": self.tar_of_requests(20, 13)}, "found", 0),
            ("a tar of 200 requests", {"requests.tar": self.tar_of_requests(200, 150, (200, 1200))}, "found", 0),
            ("the tar of 20, gzipped", {"requests.tar.gz": gzip.compress(self.tar_of_requests(20, 13))}, "found", 0),
            ("a log behind a 4,096-byte NUL hole", {"calls.log": b"\0" * 4096 + leak}, "found", 0),
            ("short records behind 4-byte lengths", {"records.bin": self.records_behind_lengths((4, 10, 2, 8, 6))},
             "found", 0),
            ("long records behind 4-byte lengths", {"records.bin": self.records_behind_lengths(
                (300, 200, 40000, 600, 20000))}, "found", 0),
            ("NUL-padded pages", {"pages.db": self.nul_padded_pages()}, "found", 0),
            ("the marker among random bytes", {"blob.bin": random.Random(7).randbytes(5000) + b" " + m.encode()
                                               + b" " + random.Random(8).randbytes(5000)}, "found", 0),
            # --- JSON too deep to walk ---
            ("JSON 3,000 deep, one letter escaped", {"deep.json": deep_escaped}, "found", 0),
            ("JSON 3,000 deep, clean", {"deep.json": b"[" * 3000 + b'"fine"' + b"]" * 3000}, "unread", 0),
            ("JSON 200,000 deep with the marker", {"deep.json": deep_marker}, "found", 0),
            ("the same, gzipped", {"deep.json.gz": gzip.compress(deep_marker)}, "found", 0),
            ("a .jsonl line 200,000 deep, clean", {"calls.jsonl": b"[" * 200000 + b"]" * 200000 + b"\n"}, "unread",
             0),
            # --- nothing read ---
            ("an empty folder", {}, "unread", 0),
            ("a folder of empty folders", {"a/": b"", "b/": b""}, "unread", 0),
            ("a zero-byte request file", {"calls.jsonl": b""}, "unread", 0),
            ("a request file of blank lines", {"calls.jsonl": b"\n \n\t\n"}, "unread", 0),
            ("a request file of NUL bytes", {"calls.log": b"\0" * 4096}, "unread", 0),
            ("a gzip of an empty file", {"calls.jsonl.gz": gzip.compress(b"")}, "unread", 0),
            # --- entries that are not files ---
            ("a link out of the folder, to the hidden file", {"call.json": clean, "answers.json": "->" + self.hidden},
             "unread", 0),
            ("a link to nowhere", {"call.json": clean, "gone.json": "->no-such-file"}, "unread", 0),
            ("a named pipe", {"call.json": clean, "live": "|"}, "unread", 0),
            # --- over the size limit ---
            ("text past the limit with one NUL", {"big.jsonl": b'{"x": "fine"}\n\0' + b'{"x": "fine"}\n' * 200},
             "unread", 1024),
            ("clean text past the limit", {"big.jsonl": b'{"x": "fine"}\n' * 200}, "unread", 1024),
            ("past the limit, one 0xFF in front, the escaped marker in the tail", {
                "big.jsonl": b'{"x": "cut \xff"}\n' + b'{"x": "fine"}\n' * 200 + escaped_leak + b"\n"}, "unread", 1024),
            ("past the limit, the marker in the tail", {"big.jsonl": b'{"x": "fine"}\n' * 200 + leak + b"\n"}, "found",
             1024),
            ("gzip, then a hole past the limit", {"c.json.gz": gzip.compress(clean) + b"\0" * 4096}, "unread", 1024),
            ("a gzip that unpacks past the limit", {"c.json.gz": gzip.compress(b" " * 5000 + leak)}, "unread", 1024),
            # --- compressed streams that are opened ---
            ("a gzipped request with the marker", {"call.json.gz": gzip.compress(leak)}, "found", 0),
            ("a gzipped request with the escaped marker", {"call.json.gz": gzip.compress(escaped_leak)}, "found", 0),
            ("gzip inside gzip", {"c.json.gz.gz": layers(leak, 2)}, "found", 0),
            ("three gzip layers", {"c.json.gz": layers(leak, 3)}, "found", 0),
            ("four gzip layers", {"c.json.gz": layers(leak, 4)}, "unread", 0),
            ("xz inside bzip2 inside gzip", {"c.bin": gzip.compress(bz2.compress(lzma.compress(leak)))}, "found", 0),
            ("zlib of the leak", {"c.json.zz": zlib.compress(leak)}, "found", 0),
            ("zlib of clean requests, cut short", {"c.json.zz": zlib.compress(clean * 40)[:-9]}, "unread", 0),
            ("zlib of a clean request, then the leak in plain", {"c.json.zz": zlib.compress(clean) + leak}, "found", 0),
            ("clean text that starts as zlib does", {"notes.txt": b"x^2 + y^2 = r^2 is a circle\n" * 3}, "unread", 0),
            ("clean text that quotes the first bytes of a bzip2 file", {
                "notes.txt": b"a bzip2 file starts BZh91AY&SY, the digits of pi\n"}, "unread", 0),
            ("bzip2 of a clean request, then the leak in plain", {"c.json.bz2": bz2.compress(clean) + leak}, "found",
             0),
            ("xz of a clean request, then the leak in plain", {"c.json.xz": lzma.compress(clean) + leak}, "found", 0),
            ("gzip of a clean request, then the leak in plain", {"c.json.gz": gzip.compress(clean) + leak}, "found",
             0),
            ("gzip of a clean request, then bytes that hold the leak packed", {
                "c.json.gz": gzip.compress(clean) + b"\x00\x01PACK" + zlib.compress(leak)[2:]}, "unread", 0),
            ("two bzip2 streams, the second damaged", {"c.json.bz2": bz2.compress(clean)
                                                       + damaged(bz2.compress(leak), 4)}, "unread", 0),
            ("two xz streams, the second's first byte damaged", {
                "c.json.xz": lzma.compress(clean) + damaged(lzma.compress(leak), 1)}, "unread", 0),
            ("two gzip streams, the second damaged", {"c.json.gz": gzip.compress(clean)
                                                      + damaged(gzip.compress(leak), 12)}, "unread", 0),
            ("a small gzip with only a wrong checksum", {"c.json.gz": bytes(wrong_crc)}, "unread", 0),
            ("the marker in a gzip header's name", {"c.json.gz": gz_header(8, b"clip-" + m.encode() + b".json\0")},
             "found", 0),
            ("the marker in a gzip header's extra field", {"c.json.gz": gz_header(
                4, (4 + len(m)).to_bytes(2, "little") + b"MK" + len(m).to_bytes(2, "little") + m.encode())},
             "found", 0),
            ("the number marker in a gzip header's name", {
                "c.gz": gz_header(8, b"clip-" + number.encode() + b".json\0")}, "found", 0),
            ("the number marker in a gzip header's comment", {
                "c.json.gz": gz_header(16, b"starts at " + number.encode() + b" s\0")}, "found", 0),
            ("the number marker in a gzip header's name, inside gzip", {
                "c.gz.gz": gzip.compress(gz_header(8, b"clip-" + number.encode() + b".json\0"))}, "found", 0),
            ("the number marker in a gzip header's comment, inside bzip2", {
                "c.bz2": bz2.compress(gz_header(16, b"starts at " + number.encode() + b" s\0"))}, "found", 0),
            ("the number marker in the name of a gzip's second member", {
                "c.json.gz": gzip.compress(clean) + gz_header(8, b"clip-" + number.encode() + b".json\0")},
             "found", 0),
            # --- compressed and packed data that is not opened ---
            ("a clean request and a clean Office file (a zip)", {"call.json": clean, "up.docx": self.zip_of(
                {"word/document.xml": b"<w:t>fine</w:t>"})}, "unread", 0),
            ("a zip holding the leak, deflated", {"calls.zip": self.zip_of({"call.json": leak})}, "unread", 0),
            ("a zip holding the leak, then a clean zip after it", {"calls.zip": self.zip_of({"call.json": leak})
                                                                    + self.zip_of({"c.json": clean})}, "unread", 0),
            ("a zip holding the leak, stored", {"calls.zip": self.zip_of({"call.json": leak}, zipfile.ZIP_STORED)},
             "found", 0),
            ("a zip with an encrypted member", {"calls.zip": bytes(encrypted)}, "unread", 0),
            ("a zip with a bzip2 member", {"calls.zip": self.zip_of({"c.json": clean * 20}, zipfile.ZIP_BZIP2)},
             "unread", 0),
            ("a zip cut in half", {"calls.zip": self.zip_of({"c.json": leak})[:len(self.zip_of({"c.json": leak})) // 2]},
             "unread", 0),
            ("a zip with bytes in front of it", {"setup.exe": b"MZ" + b"\0" * 200 + self.zip_of({"c.json": leak})},
             "unread", 0),
            ("zstd's first bytes, then the leak in plain", {"c.zst": b"\x28\xb5\x2f\xfd" + leak}, "found", 0),
            ("zstd's first bytes, then the leak packed", {"c.zst": b"\x28\xb5\x2f\xfd" + gzip.compress(leak)},
             "unread", 0),
            ("zstd behind a skippable frame, the leak packed", {
                "c.zst": b"\x50\x2a\x4d\x18\x04\x00\x00\x00note\x28\xb5\x2f\xfd" + zlib.compress(leak)[2:]}, "unread",
             0),
            ("7z's first bytes, then the leak packed", {"c.7z": b"7z\xbc\xaf\x27\x1c" + gzip.compress(leak)},
             "unread", 0),
            ("legacy .lzma of the leak", {"c.json.lzma": lzma.compress(leak, format=lzma.FORMAT_ALONE)}, "unread", 0),
            ("a tar holding a gzipped request with the leak", {"requests.tar": tar_of(
                {"call-0001.json": clean, "call-0002.json.gz": gzip.compress(leak)})}, "unread", 0),
            ("a tar holding a zip with the leak", {"requests.tar": tar_of(
                {"call-0001.json": clean, "calls.zip": self.zip_of({"call.json": leak})})}, "unread", 0),
            ("that tar of a gzipped request, gzipped", {"requests.tar.gz": gzip.compress(tar_of(
                {"call-0001.json": clean, "call-0002.json.gz": gzip.compress(leak)}))}, "unread", 0),
            ("a tar holding a zstd member", {"requests.tar": tar_of(
                {"call-0001.json": clean, "c.zst": b"\x28\xb5\x2f\xfd" + zlib.compress(leak)[2:]})}, "unread", 0),
            ("a gzipped request behind a 4,096-byte NUL hole", {"calls.log": b"\0" * 4096 + gzip.compress(leak)},
             "unread", 0),
            ("gzipped records behind 4-byte lengths", {"records.bin": b"".join(
                len(r).to_bytes(4, "big") + r for r in (gzip.compress(clean), gzip.compress(leak)))}, "unread", 0),
            ("xz of the leak with bytes in front", {"c.bin": b"HDR1" + lzma.compress(leak)}, "unread", 0),
            ("bzip2 of the leak inside a log line", {"calls.log": b"2026 INFO sent " + bz2.compress(leak) + b"\n"},
             "unread", 0),
            ("legacy .lzma of the leak with bytes in front", {
                "c.bin": b"HDR1" + lzma.compress(leak, format=lzma.FORMAT_ALONE)}, "unread", 0),
            # --- stated limits (the documentation's "What it cannot find"): a change of verdict here is a change
            # of what the documentation may say ---
            ("raw deflate of the leak, under no header", {"c.bin": zlib.compress(leak)[2:-4]}, "clean", 0),
            ("zlib of the leak with bytes in front", {"c.bin": b"HDR1" + zlib.compress(leak)}, "clean", 0),
            ("zstd's first bytes and the leak packed, with bytes in front", {
                "c.bin": b"HDR1\x28\xb5\x2f\xfd" + zlib.compress(leak)[2:]}, "clean", 0),
            ("a tar holding zlib of the leak", {"requests.tar": tar_of(
                {"call-0001.json": clean, "c.zz": zlib.compress(leak)})}, "clean", 0),
        ]
        # The decision of 2026-12-16: gzip, bzip2 and xz are opened only by the standard library's readers, all or
        # nothing, and nothing else is guessed at, so raw zlib data is not read. Each row whose
        # verdict that changed, with the verdict it had before and why.
        changed = {
            # found or clean before, unread now: zlib data, which no standard-library reader here opens.
            "zlib of the leak": "unread",
            "zlib of the leak as a base64 field": "unread",
            "zlib of the number marker in a data URL": "unread",
            "zlib of the marker, cut short within its first 64 bytes: what it unpacked to is searched": "unread",
            "the number in a short whole zlib payload, its last checksum byte changed": "unread",
            "the number in a short whole zlib payload, its last-block bit cleared": "unread",
            "zlib of a clean request as a base64 field": "unread",
            "bytes that start as zlib does and are not, in a data URL": "unread",
            "zlib of the number marker, its first block's type made one that does not exist (damaged within its first"
            " 64 bytes): read as bytes that are not zlib": "unread",
            # unread before, found now: the byte layer reads numbers, which a stored zlib block and an xz block of
            # data it could not shrink keep as written; gzip's reader gives what came before a wrong checksum.
            "stored zlib of the number marker, damaged after 2,000 bytes, in a data URL": "found",
            "the number marker in a xz payload, the file three gzip layers deep (four in all)": "found",
            "a small gzip with only a wrong checksum": "found",
        }
        for token in ("eJw7/FXFMMS+vbaNVS9zrr4is+yPTkHb", "eNprLL2S", "eF7aMcE0V9FsDWsC", "eNravyjnlZn",
                      "eNoLycgsVgCi4vzcVAWFktSKEgA"):  # clean before: a token that decodes to zlib's first bytes
            changed[f"the token {token}, which starts as zlib does, unpacks a few bytes and runs out"] = "unread"
        # The reading table (queue 469): UTF-16 with no byte-order mark is a guess, so a log in it holds what no exact
        # reading searches. (A string no format declares as base64 is a guess too, unless what it decodes to is
        # compressed or packed data, which names itself: those rows keep their verdicts.)
        changed["a clean UTF-16 log without a byte-order mark"] = "unread"
        names = {what for what, _, _, _ in rows}
        self.assertEqual(set(changed) - names, set())
        return [(what, files, changed.get(what, want), limit) for what, files, want, limit in rows]

    def make_corpus_folder(self, i: int, files: dict) -> "Optional[str]":
        """Writes one corpus row's request folder; None when this system cannot make one of its entries."""
        req = os.path.join(self.d, f"corpus-{i}")
        os.makedirs(req)
        for name, data in files.items():
            path = os.path.join(req, name)
            if name.endswith("/"):
                os.makedirs(path)
            elif data == "|":
                if not HAS_FIFO:
                    return None
                os.mkfifo(path)
            elif isinstance(data, str):  # "->target": a symbolic link
                os.symlink(data[2:], path)
            else:
                with open(path, "wb") as f:
                    f.write(data)
        return req

    def fixed_canary(self) -> None:
        """A canary with fixed markers, so a row that compresses one gives the same bytes every run, and two sealed
        files by digest: one of bytes that are not text, one of printable text."""
        doc = t.make_canary(["truth"], rand=random.Random(146))
        self.blob = random.Random(179).randbytes(48)
        self.blob100 = random.Random(182).randbytes(100)
        self.printable_blob = b"The clip starts at the second bell.\n"
        for name, data in (("file", self.blob), ("notes", self.printable_blob), ("file100", self.blob100)):
            doc["values"].append({"id": f"truth/{name}", "place": "truth", "sha256": hashlib.sha256(data).hexdigest()})
        with open(self.sp, "w") as f:
            json.dump(doc, f)
        self.marker = doc["values"][0]["text"]
        self.number = str(round(float(doc["values"][1]["number"]), 1))
        with open(self.hidden, "w") as f:
            json.dump({"label": self.marker}, f)
        os.remove(os.path.join(self.req, "call-0001.json"))

    def test_verdict_corpus(self) -> None:
        # Each row's verdict, as the exit status of the tripwire command and of the canary check command over the
        # same folder: any change fails.
        from unittest import mock
        self.fixed_canary()
        words = {0: "clean", 1: "found", 2: "error", 3: "unread"}
        for i, (what, files, want, limit) in enumerate(self.corpus()):
            with self.subTest(row=what):
                req = self.make_corpus_folder(i, files)
                if req is None:
                    continue
                out1, out2 = io.StringIO(), io.StringIO()
                with mock.patch.object(t, "MAX_TEXT_BYTES", limit or t.MAX_TEXT_BYTES):
                    code1 = cli.main(["tripwire", "--sealed", self.sp, req], out=out1)
                    code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden,
                                      "--requests", req], out=out2)
                text = out1.getvalue() + out2.getvalue()
                self.assertEqual((words[code1], words[code2]), (want, want), text)
                self.assertNotIn(self.marker, text)
                self.assertNotIn(self.number, text)
                if code1 == 0:
                    self.assertNotIn("unread", text)
                if code1 == 3:  # no all-clear, and the report says why
                    self.assertTrue("unread: " in out1.getvalue() or "no file with anything in it was read"
                                    in out1.getvalue(), text)

    def test_every_reason_is_one_of_seven_and_each_turns_up(self) -> None:
        # Over the whole corpus: every unread entry carries one of the seven reasons, and each is used but three.
        from unittest import mock
        self.fixed_canary()
        s = t.load_sealed(self.sp)
        seen = set()
        for i, (what, files, want, limit) in enumerate(self.corpus()):
            req = self.make_corpus_folder(i, files)
            if req is None:
                continue
            with mock.patch.object(t, "MAX_TEXT_BYTES", limit or t.MAX_TEXT_BYTES):
                report = t.scan([req], s)
            seen |= {u.reason for u in report.unread}
            if want == "unread":
                self.assertEqual(report.hits, [], what)
                self.assertTrue(report.unread or not report.files, what)
        self.assertEqual(len(t.UNREAD_REASONS), 7)
        # cannot_read: the permission tests; not_text: StrayByte, since the corpus seals strong values only;
        # not_as_declared: a request recording's own cases, in test_recorder.py.
        self.assertEqual(seen | {"cannot_read", "not_text", "not_as_declared"}, set(t.UNREAD_REASONS))

    def test_no_chance_findings_in_bytes_that_are_not_text(self) -> None:
        # Short values and small numbers turn up by chance in bytes that are not text: there, only values of 8
        # characters or more are searched. No folder may give a hit; the ones of bytes that are not text are named
        # not read (not_text: the short values were not searched there), the others are clean.
        s = t.parse_sealed({"version": 1, "values": [
            {"id": "yes", "text": "yes"}, {"id": "cat", "text": "cat"}, {"id": "n", "number": 42},
            {"id": "seed", "number": 731}, {"id": "word", "text": "omit3"}, {"id": "marker", "text": self.marker},
            {"id": "long", "number": "4127.46", "tolerance": "0.25", "timecode": True}]})
        os.remove(os.path.join(self.req, "call-0001.json"))
        rows = (("random bytes", {"frame.bin": random.Random(5).randbytes(5 << 20)}, t.EXIT_UNREAD),
                ("random bytes, gzipped", {"frame.bin.gz": __import__("gzip").compress(random.Random(6).randbytes(1 << 20))},
                 t.EXIT_UNREAD),
                ("a tar of clean requests", {"requests.tar": self.tar_of_requests(20, -1)}, t.EXIT_CLEAN),
                ("a clean UTF-16 log", {"calls.log": b"\xff\xfe" + "the user wrote fine things\n".encode("utf-16-le") * 50},
                 t.EXIT_CLEAN))
        for i, (what, files, want) in enumerate(rows):
            with self.subTest(row=what):
                req = os.path.join(self.d, f"clean-{i}")
                os.makedirs(req)
                for name, data in files.items():
                    with open(os.path.join(req, name), "wb") as f:
                        f.write(data)
                report = t.scan([req], s)
                self.assertEqual(report.hits, [], "\n".join(t.report_lines(report)))
                self.assertEqual(t.verdict(report), want, "\n".join(t.report_lines(report)))
                self.assertEqual({u.reason for u in report.unread}, {"not_text"} if want == t.EXIT_UNREAD else set())

    def test_a_file_the_scan_did_not_cover_is_unread(self) -> None:
        # The all-clear is counted, not assumed: a file in which no blob was met is unread, and so is an entry whose
        # scan ended without saying it was read.
        from unittest import mock
        s = t.load_sealed(self.sp)
        with mock.patch.object(t, "_blob", lambda *a, **k: None):
            report = t.scan([self.req], s)
        self.assertEqual(report.unread, [("requests/call-0001.json", "cannot_read", "the scan ended without searching it")])
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
        with mock.patch.object(t, "_text", lambda *a: None):  # every byte searched, nothing seen in it
            self.assertEqual(t.verdict(t.scan([self.req], s)), t.EXIT_UNREAD)
        for ended in (None, False):
            with mock.patch.object(t, "_entry", lambda *a, ended=ended: ended):
                report = t.scan([self.req], s)
            self.assertEqual(report.unread, [("requests/call-0001.json", "cannot_read",
                                              "the scan ended without searching it")])
            self.assertEqual(t.verdict(report), t.EXIT_UNREAD)

    def test_layers_of_compression(self) -> None:
        import bz2
        import gzip
        import lzma
        packers = (gzip.compress, bz2.compress, lzma.compress)
        for depth in range(1, t.MAX_DEPTH + 2):
            data = self.leaky()
            for i in range(depth):
                data = packers[(depth + i) % 3](data)
            path = self.write("call-0002.bin", data)
            code1, text1, code2, text2 = self.run_both()
            os.remove(path)
            with self.subTest(depth=depth):
                self.assertEqual((code1, code2), ((1, 1) if depth <= t.MAX_DEPTH else (3, 3)), text1 + text2)
                if depth > t.MAX_DEPTH:
                    self.assertIn(f", inside {t.MAX_DEPTH} compressed layers", text1)

    def escaped(self) -> str:
        """The marker as a JSON string's text with its first letter written as a \\u escape."""
        return "\\u%04x" % ord(self.marker[0]) + self.marker[1:]

    def test_every_pair_of_a_repeated_key_is_searched(self) -> None:
        self.write("call.json", ('{"label": "%s", "label": "fine"}' % self.escaped()).encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call.json: $.label: sealed value truth/text (text)", text1)

    def test_a_json_lines_record_ends_at_a_newline_only(self) -> None:
        # U+2028 inside a string is valid JSON; the record is one line.
        line = '{"note": "one\u2028two", "label": "%s"}' % self.escaped()
        self.write("calls.jsonl", (line + "\n").encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.jsonl: line 1 $.label: sealed value truth/text (text)", text1)

    def test_utf16_without_a_byte_order_mark(self) -> None:
        self.write("calls.log", ("the user wrote " + self.marker + "\n").encode("utf-16-le"))
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.log: line 1, column 16: sealed value truth/text (text, guessed UTF-16)", text1)

    def test_a_sealed_digest_in_a_short_base64_field_of_bytes_that_are_not_text(self) -> None:
        blob = b"\x00\x01\x02\xff\xfe" * 8
        with open(self.sp) as f:
            doc = json.load(f)
        doc["values"].append({"id": "truth/file", "place": "truth", "sha256": hashlib.sha256(blob).hexdigest()})
        with open(self.sp, "w") as f:
            json.dump(doc, f)
        self.write("call.json", json.dumps({"attachment": base64.b64encode(blob).decode()}).encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call.json: $.attachment: sealed value truth/file (digest, guessed base64)", text1)

    def test_the_marker_in_base64_of_bytes_that_are_not_text(self) -> None:
        blob = b"\x00" * 64 + self.marker.encode() + b"\x00" * 64
        self.write("call.json", json.dumps({"attachment": base64.b64encode(blob).decode()}).encode())
        code1, text1, code2, text2 = self.run_both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call.json: $.attachment: sealed value truth/text (text, guessed base64)", text1)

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
        for holds, want in ((self.marker, 1), ("nothing", 3)):
            self.write("call.json.gz", gzip.compress(json.dumps({"messages": [{"content": "it is " + holds}]}).encode()))
            code1, text1, code2, text2 = self.both()
            with self.subTest(holds=holds):
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                for text in (text1, text2):
                    self.assertIn("unread: requests/linked.json: ", text)
                    self.assertIn("unread: requests/live: ", text)
                    self.assertEqual("requests/call.json.gz: " in text, want == 1, text)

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

    def test_a_sealed_file_in_base64_whatever_its_bytes(self) -> None:
        blobs = {"bytes": b"\x00\x01\x02\xff\xfe" * 8, "words": b"The clip starts at the second bell.\n",
                 "short": b"\x89PNG\r\n\x1a\n tiny"}
        for name, blob in blobs.items():
            self.doc["values"].append({"id": "truth/" + name, "place": "truth",
                                       "sha256": hashlib.sha256(blob).hexdigest()})
        with open(self.sp, "w") as f:
            json.dump(self.doc, f)
        for name, blob in blobs.items():
            b64 = base64.b64encode(blob).decode()
            for how, field in (("a whole field", b64), ("a data URL", "data:application/octet-stream;base64," + b64)):
                self.write("call.json", json.dumps({"attachment": field}).encode())
                code1, text1, code2, text2 = self.both()
                with self.subTest(blob=name, how=how):
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    self.assertIn("sealed value truth/" + name + " (digest", text1)


class FailClosed(unittest.TestCase):
    """The verdict is clean only when every blob the scan met (a file, what a compressed layer of it unpacked to, a
    base64 payload in it) was recorded covered, in one place (the decision of 2026-12-16). Each
    test makes one path of the scanner forget part of its work, through no code that names the kind of entry, and
    gets exit 3 from both commands, never an all-clear."""

    def setUp(self) -> None:
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.sp = os.path.join(self.d, "sealed.json")
        with open(self.sp, "w") as f:  # one weak value, so a text blob must have its text layer run in full
            json.dump({"version": 1, "values": [{"id": "word", "place": "truth", "text": "cat"},
                                                {"id": "marker", "place": "truth", "text": "cnryq7v2k9x4m1p8w3z6"}]}, f)
        self.hidden = os.path.join(self.d, "hidden.json")
        with open(self.hidden, "w") as f:
            json.dump({"label": "cat cnryq7v2k9x4m1p8w3z6"}, f)
        self.req = os.path.join(self.d, "requests")
        os.makedirs(self.req)
        with open(os.path.join(self.req, "a.json"), "w") as f:
            json.dump({"messages": [{"role": "user", "content": "check the clip"}]}, f)
        with open(os.path.join(self.req, "b.json"), "w") as f:
            json.dump({"messages": [{"role": "user", "content": "see ~~4f7a2c9e1b~~ here"}]}, f)

    def both(self) -> "tuple[int, int, str]":
        out1, out2 = io.StringIO(), io.StringIO()
        code1 = cli.main(["tripwire", "--sealed", self.sp, self.req], out=out1)
        code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req],
                         out=out2)
        return code1, code2, out1.getvalue() + out2.getvalue()

    def test_the_folder_is_clean_as_written(self) -> None:
        code1, code2, text = self.both()
        self.assertEqual((code1, code2), (0, 0), text)

    def test_a_byte_layer_that_searches_nothing_is_unread(self) -> None:
        from unittest import mock
        with mock.patch.object(t, "_byte_hits", lambda *a, **k: None):
            code1, code2, text = self.both()
        # The canary check fails outright: the hidden file is not read either, so no place counts as planted.
        self.assertEqual((code1, code2), (3, 1), text)
        self.assertIn("unread: requests/a.json: ", text)

    def test_a_text_layer_that_searches_nothing_is_unread(self) -> None:
        from unittest import mock
        with mock.patch.object(t, "_search_text", lambda *a, **k: None):
            code1, code2, text = self.both()
        self.assertEqual((code1, code2), (3, 3), text)

    def test_a_payload_shape_the_decoder_does_not_know_is_unread(self) -> None:
        # A payload finder that yields a new shape (here the span between two "~~"): no code of the scanner names it,
        # and the one decoder cannot read it, so the file it is in is not an all-clear.
        from unittest import mock
        found = t._payloads

        def more(s, whole=True):
            yield from found(s, whole)
            for m in re.finditer(r"~~[^~]+~~", s):
                yield m.start(), m.end(), m.group(0), "", True  # declared, of no media type
        with mock.patch.object(t, "_payloads", more):
            code1, code2, text = self.both()
        self.assertEqual((code1, code2), (3, 3), text)
        self.assertIn("b.json", text)


class NumberInPayloads(unittest.TestCase):
    """The canary's number marker in a text payload under application/octet-stream, in Latin-1 and in
    UTF-16 with a byte-order mark, as a data URL and as a whole base64 field, through both commands: found, or the
    entry named not read; never clean."""

    def setUp(self) -> None:
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.sp = os.path.join(self.d, "canary.json")
        self.assertEqual(cli.main(["canary", "make", "truth", "-o", self.sp], out=io.StringIO()), 0)
        s = t.load_sealed(self.sp)
        self.marker = s.values[0].text
        self.number = str(round(float(s.values[1].number), 1))  # as a rounded copy is written
        self.hidden = os.path.join(self.d, "hidden.json")
        with open(self.hidden, "w") as f:
            json.dump({"label": self.marker}, f)
        self.req = os.path.join(self.d, "requests")
        os.makedirs(self.req)

    def test_the_number_marker_in_every_payload(self) -> None:
        text = "Reference notes. The clip starts at " + self.number + " s, caf\u00e9.\n"
        payloads = {"utf-8 text": text.encode("utf-8"), "latin-1": text.encode("latin-1"),
                    "utf-16 with a byte-order mark": text.encode("utf-16")}
        for what, raw in payloads.items():
            b64 = base64.b64encode(raw).decode()
            for how, field in (("a data URL", "data:application/octet-stream;base64," + b64),
                               ("a whole base64 field", b64)):
                with self.subTest(payload=what, how=how):
                    with open(os.path.join(self.req, "call.json"), "w") as f:
                        json.dump({"messages": [{"role": "user", "content": "see the file"}], "file": field}, f)
                    out1, out2 = io.StringIO(), io.StringIO()
                    code1 = cli.main(["tripwire", "--sealed", self.sp, self.req], out=out1)
                    code2 = cli.main(["canary", "check", "--sealed", self.sp, "--planted", self.hidden,
                                      "--requests", self.req], out=out2)
                    report = out1.getvalue() + out2.getvalue()
                    self.assertIn(code1, (1, 3), report)
                    self.assertIn(code2, (1, 3), report)
                    self.assertEqual((code1, code2), (1, 1), report)  # found, as the byte layer reads numbers too
                    self.assertIn("sealed value truth/number", out1.getvalue())
                    self.assertNotIn(self.number, report)



class StrayByte(unittest.TestCase):
    """One byte that is not UTF-8 anywhere in a file made the text layer
    search the whole file for the strong values only, so a short value or a small number anywhere else in it was never
    searched, and the verdict was still clean. A blob whose short values were not searched is not covered (reason
    ``not_text``), so both commands give exit 3 naming it, never 0; and a file's lines that do decode are searched for
    every value, so one bad line costs that line only."""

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
        return b"\n".join(out) + b"\n"

    def leak(self, extra: bytes = b"") -> bytes:
        return b'{"messages": [{"role": "user", "content": "Reference: 1729, label malign' + extra + b'"}]}'

    def test_the_reviews_hundred_requests(self) -> None:
        # Request 3 holds the number and the label; request 90 holds one 0xFF byte. Measured before the fix: verdict 0,
        # no hit; with the byte removed: verdict 1, both found.
        self.write("calls.jsonl", self.requests(r3=self.leak(), r90=b'{"messages": [{"content": "binary \xff output"}]}'))
        code1, code2, text1, text2 = self.both()
        self.assertNotIn(0, (code1, code2), text1 + text2)
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.jsonl: line 3 $.messages[0].content: sealed value num (number)", text1)
        self.assertIn("requests/calls.jsonl: line 3 $.messages[0].content: sealed value lbl (text)", text1)
        # Line 90 was searched for the strong values only: it is named not read, beside the finding.
        self.assertIn("unread: requests/calls.jsonl: ", text1)
        self.assertIn("line 90", text1)
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(unread(report), [("requests/calls.jsonl", "not_text")])
        self.assertNotIn("malign", text1 + text2)
        self.assertNotIn("1729", text1 + text2)

    def test_a_short_value_on_the_line_with_the_byte(self) -> None:
        # On the damaged line itself, the short values are searched in its runs of 8 characters of text or more: a
        # label written beside the byte is found, and the line is still named not read.
        self.write("calls.jsonl", self.requests(r3=self.leak(b" \x01\xff")))
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.jsonl: line 3: sealed value lbl (text)", text1)
        self.assertIn("unread: requests/calls.jsonl: ", text1)
        # Held between two such bytes in a run shorter than that, it is not searched there: never clean, named not read.
        self.write("calls.jsonl", self.requests(r3=b'{"messages": [{"content": "\x01\xffmalign\xff"}]}'))
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        for text in (text1, text2):
            self.assertIn("unread: requests/calls.jsonl: ", text)
            self.assertIn("line 3 does not read as UTF-8 text", text)
        self.assertNotIn("malign", text1 + text2)
        # Without the control byte the same: no code page is guessed, so the label between the two bytes is not searched.
        self.write("calls.jsonl", self.requests(r3=b'{"messages": [{"content": "\xffmalign\xff"}]}'))
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertEqual(unread(t.scan([self.req], t.load_sealed(self.sp))), [("requests/calls.jsonl", "not_text")])

    def test_line_oriented_text_of_any_name(self) -> None:
        # A log, and a JSON document written over many lines: the lines that decode are searched for every value. The
        # label in a short run between two stray bytes, or beside a control byte, is not searched: the line is named not
        # read.
        log = b"".join(b"call %d ok\n" % k for k in range(1, 20))
        rows = {
            "calls.log": (log.replace(b"call 2 ok", b"call 2 label malign").replace(b"call 7 ok", b"call 7 \xff ok"),
                          1, "requests/calls.log: line 2, column 14: sealed value lbl (text)"),
            "call.json": (json.dumps({"messages": [{"content": "answer 1729"}, {"content": "binary"}]}, indent=2)
                          .encode().replace(b"binary", b"bin\xffary"), 1, "sealed value num (number)"),
            "late.log": (log.replace(b"call 7 ok", b"call 7 \x01\xffmalign\xff ok"), 3, "unread: requests/late.log: "),
            "legacy.log": (log.replace(b"call 7 ok", b"call 7 \xffmalign\xff ok"), 3, "unread: requests/legacy.log: "),
        }
        for name, (data, want, line) in rows.items():
            with self.subTest(name=name):
                self.write(name, data)
                code1, code2, text1, text2 = self.both()
                os.remove(os.path.join(self.req, name))
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertIn(line, text1)

    def test_utf16_with_a_damaged_code_unit_and_a_line_too_deep(self) -> None:
        # UTF-16 with its byte-order mark and one lone surrogate on line 2: the lines are read from the UTF-16 reading,
        # so the label on line 1 is found. A .jsonl whose line 1 nests too deeply and line 3 holds the stray byte: both
        # reasons are named, and the number on line 2 is found.
        utf16 = b"\xff\xfe" + "label malign\n".encode("utf-16-le") + b"\x00\xd8" + "\nend\n".encode("utf-16-le")
        deep = b"[" * 5000 + b"]" * 5000
        rows = {"calls.log": (utf16, "requests/calls.log: line 1, column 7: sealed value lbl (text, UTF-16)", {"not_text"}),
                "calls.jsonl": (deep + b"\n" + b'{"n": 1729}\n' + b'{"x": "\xff"}\n',
                                "requests/calls.jsonl: line 2 $.n: sealed value num (number)", {"not_text", "over_limit"})}
        for name, (data, line, reasons) in rows.items():
            with self.subTest(name=name):
                self.write(name, data)
                code1, code2, text1, text2 = self.both()
                report = t.scan([self.req], t.load_sealed(self.sp))
                os.remove(os.path.join(self.req, name))
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn(line, text1)
                self.assertEqual({u.reason for u in report.unread}, reasons, text1)

    def test_bytes_that_are_not_text_are_named_not_read(self) -> None:
        # An image or other binary file: its short values cannot be searched without chance findings, so it is not an
        # all-clear when short values are sealed.
        self.write("frame.bin", random.Random(224).randbytes(4096))
        self.write("call.json", json.dumps({"messages": [{"content": "fine"}]}).encode())
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(report.hits, [])
        self.assertEqual(unread(report), [("requests/frame.bin", "not_text")])

    def test_a_payload_that_is_not_utf8_text(self) -> None:
        # Latin-1 text sent as a data: URL of text/plain, which is UTF-8 when no charset is named: the label in a run of
        # text is found, and the payload is named not as declared (queue 469; it was named not text before).
        # Held in a run shorter than 8 characters (between Latin-1 letters, or beside a control byte), it is not
        # searched: never clean, named not read. No code page is guessed (since 2026-12-17).
        for text, how in (("caf\u00e9 notes, the label is malign\n", "(text, base64)"),):
            with self.subTest(text=text[:12]):
                b64 = base64.b64encode(text.encode("latin-1")).decode()
                self.write("call.json", json.dumps({"file": "data:text/plain;base64," + b64}).encode())
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn("requests/call.json: $.file: sealed value lbl " + how, text1)
                self.assertIn("unread: requests/call.json: not as declared: a request recording that does not match "
                              "its format, or an attachment that does not decode as its format or media type says: "
                              "base64 at $.file: declared text that is not utf-8 at byte 3", text1)
        for text, want in (("caf\u00e9\x01 notes, the label is malign\n", 1), ("caf\u00e9\x01 \u00e9malign\u00e9 ok\n", 3),
                           ("caf\u00e9 \u00e9malign\u00e9 ok\n", 3)):
            with self.subTest(text=text[:12]):
                b64 = base64.b64encode(text.encode("latin-1")).decode()
                self.write("call.json", json.dumps({"file": "data:text/plain;base64," + b64}).encode())
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertIn("unread: requests/call.json: not as declared: a request recording that does not match "
                              "its format, or an attachment that does not decode as its format or media type says: "
                              "base64 at $.file: declared text that is not utf-8 at byte 3", text1)
        # The same bytes as a whole base64 field: searched as written for every value, so nothing is named, and the
        # label in a run of text is found in what it decodes to.
        b64 = base64.b64encode("caf\u00e9\x01 notes, the label is malign\n".encode("latin-1")).decode()
        self.write("call.json", json.dumps({"file": b64}).encode())
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/call.json: $.file: sealed value lbl (text, guessed base64)", text1)

    def test_with_strong_values_only_nothing_is_skipped(self) -> None:
        # A canary run seals only strong values: a stray byte skips none of them, and the all-clear stands.
        sp = os.path.join(self.d, "canary.json")
        self.assertEqual(cli.main(["canary", "make", "truth", "-o", sp], out=io.StringIO()), 0)
        self.write("calls.jsonl", self.requests(r90=b'{"messages": [{"content": "binary \xff output"}]}'))
        self.write("frame.bin", random.Random(224).randbytes(4096))
        out = io.StringIO()
        self.assertEqual(cli.main(["tripwire", "--sealed", sp, self.req], out=out), 0, out.getvalue())



class TextEncodings(unittest.TestCase):
    """Two ways short values were never searched while the verdict said clean (hunt-quality-225 and 226). UTF-16
    without a byte-order mark is valid UTF-8 (its NUL bytes decode), so it was read as UTF-8 and "1729" written in it
    was never seen. Latin-1 text in a whole base64 field decodes to bytes that are not UTF-8, and a short value in a run
    of fewer than 8 characters of it was never searched, with nothing named unread. Each is now found, or the entry is
    named not read, through both commands; and text padded with NUL bytes and ordinary IDs stay covered. Since 2026-12-17
    UTF-16 is the one encoding guessed: text in a single-byte code page is named not read."""

    setUp = StrayByte.setUp
    write = StrayByte.write
    both = StrayByte.both
    requests = StrayByte.requests

    def scan(self) -> "t.Report":
        return t.scan([self.req], t.load_sealed(self.sp))

    def clear(self) -> None:
        for name in os.listdir(self.req):
            os.remove(os.path.join(self.req, name))

    def test_utf16_without_a_byte_order_mark_either_way_round(self) -> None:
        # The sealed number and the short label, each alone and together, as a log and as JSON: found by both commands
        # (measured before the fix: exit 0, no hit, nothing unread), in the guessed UTF-16 reading, and the file named
        # not read, since a guess never stands for it (round 4).
        texts = {"number": ("the answer is 1729\n", {"num"}), "label": ("the label is malign\n", {"lbl"}),
                 "both": ("Reference: 1729, label malign\nend\n", {"num", "lbl"})}
        for codec in ("utf-16-le", "utf-16-be"):
            for what, (text, want) in texts.items():
                for name, data in (("calls.log", text), ("call.json", json.dumps({"content": text}))):
                    with self.subTest(codec=codec, what=what, name=name):
                        self.clear()
                        self.write(name, data.encode(codec))
                        code1, code2, text1, text2 = self.both()
                        report = self.scan()
                        self.assertEqual((code1, code2), (1, 1), text1 + text2)
                        self.assertEqual({h.sealed_id for h in report.hits}, want, text1)
                        self.assertTrue(all("guessed UTF-16" in h.how for h in report.hits), text1)
                        self.assertEqual(unread(report), [("requests/" + name, "not_text")], text1)

    def test_utf16_that_is_not_text_in_that_reading_is_named_not_read(self) -> None:
        # UTF-16 without a byte-order mark that does not read as text (a log full of terminal colour codes, whose other
        # byte order reads as printable letters of another script; odd-length text): the short values are not
        # searched in it, so it is not covered, never clean.
        colour = "".join("\x1b[3%dmstep %d\x1b[0m\n" % (k % 8, k) for k in range(40))
        rows = {"colour LE": colour.encode("utf-16-le"), "colour BE": colour.encode("utf-16-be"),
                "colour with the number": (colour + "\x1b[31m1729\x1b[0m\n").encode("utf-16-le"),
                "odd length": "the answer is fine\n".encode("utf-16-le") + b"\n"}
        for what, data in rows.items():
            with self.subTest(what=what):
                self.clear()
                self.write("calls.log", data)
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (3, 3), text1 + text2)
                self.assertEqual(unread(self.scan()), [("requests/calls.log", "not_text")])
                self.assertIn("unread: requests/calls.log: not all text, so its short values and small numbers were "
                              "not searched in all of it: line", text1)
                self.assertIn("what may be text written two or more bytes a character (UTF-16 or UTF-32 with no "
                              "byte-order mark)", text1)

    def test_utf8_text_beside_a_utf16_stretch_is_still_searched(self) -> None:
        # A UTF-8 file with one line of UTF-16 in it: the UTF-8 lines are still searched for every value, so the label
        # written there is found, as it was before.
        data = self.requests(r2=self.leak(), r5=b'{"x": "' + "pad".encode("utf-16-le") + b'"}')
        self.write("calls.jsonl", data)
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        self.assertIn("requests/calls.jsonl: line 2 $.messages[0].content: sealed value lbl (text)", text1)

    def leak(self) -> bytes:
        return b'{"messages": [{"role": "user", "content": "label malign"}]}'

    def test_nul_padding_stays_covered(self) -> None:
        # NUL bytes at the end of a file, at the end of each line, or before the text: no NUL between two characters,
        # so the text is read as UTF-8 for every value, as before.
        rows = {"file end": b"the user wrote fine things\n" + b"\0" * 512,
                "line ends": b"call one fine\0\0\0\ncall two fine\0\n\0\0\0\0\n",
                "before the text": b"\0" * 4096 + b"call fine\n",
                "odd count at the end": b"the user wrote fine things\n" + b"\0" * 7}
        for what, data in rows.items():
            for leak in (False, True):
                with self.subTest(what=what, leak=leak):
                    self.clear()
                    self.write("calls.log", data.replace(b"fine", b"malign", 1) if leak else data)
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (1, 1) if leak else (0, 0), text1 + text2)
                    self.assertEqual(self.scan().unread, [], text1)

    def test_a_short_stretch_between_nul_bytes_is_not_text(self) -> None:
        # NUL bytes padding a line are set aside, but what is left must be blank or 8 characters or more, as a run of
        # text in a line that is not text must: a few letters between NUL bytes in binary data hold a short value by
        # chance, so such a line is not text (searched in its runs only, and named), as before NUL padding was read. The
        # file is not UTF-8 (a damaged byte and a control byte on line 1), so its lines are read one by one.
        self.write("frame.log", b"call one fine \xff\x01\n\0\0malign\0\0\n")
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertEqual(unread(self.scan()), [("requests/frame.log", "not_text")])

    def test_latin1_short_value_in_a_whole_base64_field(self) -> None:
        # hunt-quality-225: the label between two Latin-1 letters, alone in a whole base64 field, was exit 0 with
        # nothing unread. Under the reading table (queue 469) a field a format declares as base64 is decoded in full and
        # read as its media type says: text/plain is UTF-8 unless a charset is named, so Latin-1 bytes there are not
        # as declared (unread), and a charset of Latin-1 reads them and finds the label. A bare string no format
        # declares is only guessed to be base64, which adds hits and never makes a file unread: since queue 488 its
        # bytes, which are not text, are searched for a text value of 6 characters or more, and a Latin-1 letter is no
        # ASCII letter, so the label between two of them is found there (hunt-quality-280).
        for text in ("émaligné", "café malign é"):  # the label inside a word, then a word of its own
            data = base64.b64encode(text.encode("latin-1")).decode()
            for what, doc, want in (
                    ("Gemini inline text", {"inlineData": {"mimeType": "text/plain", "data": data}},
                     1 if " malign " in text else 3),
                    ("data URL, UTF-8 by default", {"file": "data:text/plain;base64," + data}, 1 if " malign " in text else 3),
                    ("data URL naming Latin-1", {"file": "data:text/plain;charset=iso-8859-1;base64," + data},
                     1 if " malign " in text else 0),
                    ("a bare field", {"file": data}, 1)):
                with self.subTest(text=text, what=what):
                    self.clear()
                    self.write("call.json", json.dumps(doc).encode())
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (want, want), text1 + text2)
                    if want != 0 and "bare" not in what and "Latin-1" not in what:
                        self.assertEqual(unread(self.scan()), [("requests/call.json", "not_as_declared")])

    def test_ordinary_ids_stay_clean(self) -> None:
        # A request full of IDs that decode as base64 (letters and digits, hex, UUIDs without dashes): many decode to
        # bytes that are not UTF-8, and a few to mostly-ASCII bytes. Sealed short values such bytes can hold by chance
        # (a one-digit and a two-digit number, a one-letter label) are not found, and nothing is named unread, as
        # before the readings of 225 and 226.
        with open(self.sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "num", "place": "truth", "number": "1729"},
                                                {"id": "lbl", "place": "truth", "text": "malign"},
                                                {"id": "n42", "place": "truth", "number": "42"},
                                                {"id": "n7", "place": "truth", "number": "7"},
                                                {"id": "b", "place": "truth", "text": "B"}]}, f)
        r = random.Random(225)
        alnum = string.ascii_letters + string.digits
        ids = []
        for k in range(4000):
            ids.append(r.randbytes(16).hex() if k % 3 == 0 else
                       "".join(r.choice(alnum) for _ in range(r.choice((8, 12, 16, 20, 24, 32, 40)))))
        self.write("call.json", json.dumps({"messages": [{"content": "fine", "id": i} for i in ids]}).encode())
        report = self.scan()
        # Before those readings, these IDs gave 65 chance hits of 7 and 42 as written and one of B in an ID decoded as
        # UTF-8, marked guessed; the new readings add none. Since hunt-quality-229 a Chinese character does not end a
        # number in a line that reads as text, but in a run of text in a line that does not (decoded bytes of an ID,
        # tyN8WkVueTPotoA3QCYkZnQT3LCIpRLv: U+8D80 then 7) any letter does, so that 7 is not matched: still 66.
        self.assertEqual(len(report.hits), 66, [(h.sealed_id, h.how) for h in report.hits])
        self.assertEqual(len([h for h in report.hits if not h.declared]), 1)
        self.assertEqual([h for h in report.hits if "UTF-16" in h.how], [])
        self.assertEqual(report.unread, [])
        with open(self.sp, "w") as f:  # with the short values random IDs can hold left out, nothing is found
            json.dump({"version": 1, "values": [{"id": "num", "place": "truth", "number": "1729"},
                                                {"id": "lbl", "place": "truth", "text": "malign"}]}, f)
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
        report = self.scan()
        self.assertEqual((report.hits, report.unread), ([], []), text1)

    def test_cp1252_text_is_named_unread(self) -> None:
        # A log written in cp1252 (accented letters, curly quotes). UTF-16 is the one encoding guessed (since
        # 2026-12-17): the label in a run of 8 or more characters of text is found, the number in a shorter run and a
        # label between two accented letters are not searched, and the file is named not read, clean or not.
        text = "résumé: “the label is malign”, café à 1729 €\n".encode("cp1252")
        rows = {"found": (text, 1, {"lbl"}), "clean": (text.replace(b"malign", b"benign").replace(b"1729", b"17"), 3, set()),
                "short run": (b"caf\xe9 \xe9malign\xe9 ok\n", 3, set())}
        for what, (data, want, hits) in rows.items():
            with self.subTest(what=what):
                self.clear()
                self.write("notes.log", data)
                code1, code2, text1, text2 = self.both()
                report = self.scan()
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertEqual({h.sealed_id for h in report.hits}, hits, text1)
                self.assertEqual(unread(report), [("requests/notes.log", "not_text")])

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

    def test_a_payload_padded_with_nul_bytes(self) -> None:
        # Text sent as a data: URL with NUL padding after it: too many NULs to read as text whole, so its lines are
        # read one by one, and a line of NUL bytes is blank (it was named not read before), so it is covered.
        for text, want in ((b"the label is fine\n", 0), (b"the label is malign\n", 1)):
            with self.subTest(want=want):
                b64 = base64.b64encode(text + b"\0" * 64).decode()
                self.write("call.json", json.dumps({"file": "data:text/plain;base64," + b64}).encode())
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (want, want), text1 + text2)
                self.assertEqual(self.scan().unread, [], text1)

    def test_a_stray_byte_never_hides_a_base64_field(self) -> None:
        # A base64 field is decoded only as a JSON string; one stray byte on a line before it, or after it on its line,
        # keeps the text from parsing as JSON, so the field was searched as written only: never clean (it was 0 before
        # this test, when a code-page reading stood for the file). Since
        # hunt-quality-227 a quoted base64 run in text is decoded as a whole string is, so it is found, and the line with
        # the byte is named not read. With no stray byte the field is found.
        b64 = base64.b64encode(b"the word malign and 1729 here").decode()
        doc = json.dumps({"file": b64}).encode()
        for ext in (".txt", ".json", ".jsonl"):
            for where, data in (("none", doc + b"\n"), ("line before", b"x\xffy\n" + doc + b"\n"),
                                ("same line", doc + b" \xff\n")):
                with self.subTest(ext=ext, where=where):
                    self.clear()
                    self.write("call" + ext, data)
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    if where != "none" and ext != ".jsonl":
                        self.assertEqual(unread(self.scan()), [("requests/call" + ext, "not_text")])

    def test_a_stray_byte_never_hides_a_payload_of_any_shape(self) -> None:
        # The same rule for the other payload shapes a stray byte can break: a JSON file that is one string, a long
        # base64 run inside a line, a data URL; the byte sits on its own line or inside the payload. Found without the
        # byte, never clean with it (each was 0 when a code-page reading stood for the file).
        b64 = base64.b64encode(b"the word malign and 1729 here").decode()
        long = base64.b64encode(b"filler text, " * 20 + b"the word malign and 1729 here" + b", filler" * 10).decode()
        half = len(long) // 2
        url = "data:text/plain;base64," + b64
        for name, clean, stray in (
                ("call.json", json.dumps(b64).encode() + b"\n", json.dumps(b64).encode() + b"\n\xff\n"),
                ("call.txt", ("body " + long + " end\n").encode(),
                 ("body " + long[:half]).encode() + b"\xff" + (long[half:] + " end\n").encode()),
                ("call.txt", ("see " + url + " end\n").encode(),
                 ("see " + url[:-36]).encode() + b"\xff" + (url[-36:] + " end\n").encode())):
            for which, data in (("clean", clean), ("stray", stray)):
                with self.subTest(name=name, which=which, data=data[:40]):
                    self.clear()
                    self.write(name, data)
                    code1, code2, text1, text2 = self.both()
                    if which == "clean":
                        self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    else:
                        self.assertIn(code1, (1, 3), text1)
                        self.assertEqual(code1, code2, text1 + text2)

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

    def test_utf16_english_log_with_signs_is_found_and_never_clean(self) -> None:
        # Curly quotes, dashes, a euro sign and box-drawing: the UTF-16 reading with no byte-order mark finds the number,
        # and, being a guess, never stands for the file (round 4: a guessed reading only adds), so with nothing in it
        # the file is named not read.
        log = ("\u250c\u2500\u2500 run \u2500\u2500\u2510\n\u201cstep\u201d one \u2013 cost \u20ac3 \u2014 done\u2026\n"
               "\u2502 the answer is ANSWER \u2502\n\u2514\u2500\u2500\u2500\u2500\u2518\n") * 4
        for codec in ("utf-16-le", "utf-16-be"):
            for answer, want in (("1729", 1), ("17", 3)):
                with self.subTest(codec=codec, want=want):
                    self.clear()
                    self.write("run.log", log.replace("ANSWER", answer).encode(codec))
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (want, want), text1 + text2)
                    self.assertEqual(unread(self.scan()), [("requests/run.log", "not_text")], text1)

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

    def test_tars_with_short_names_and_v7_tars_stay_covered(self) -> None:
        # Tar headers hold NUL bytes around one-letter member names, a member of one character, and in a v7 tar the
        # checksum field's NUL, space and the NUL type flag: none is UTF-16 text, so each clean tar is clean (each was
        # named not read when one character between two NULs counted as UTF-16).
        body = b'{"messages": [{"role": "user", "content": "step fine"}]}\n'

        def tar_of(members: Dict[str, bytes], v7: bool = False) -> bytes:
            out = b""
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size, info.mtime = len(data), 0
                head = bytearray(info.tobuf(format=tarfile.USTAR_FORMAT))
                if v7:  # no magic, version, owner names or prefix; type flag NUL; checksum as GNU tar writes it
                    head[156:157] = b"\0"
                    head[257:512] = bytes(255)
                    head[148:156] = b" " * 8
                    head[148:156] = b"%06o\0 " % sum(head)
                out += bytes(head) + data + bytes(-len(data) % 512)
            return out + bytes(1024)

        rows = {"names a and b": tar_of({"a": body, "b": body}), "a member holding y": tar_of({"req-001.json": body, "flag.txt": b"y"}),
                "v7": tar_of({"req-001.json": body, "req-002.json": body}, v7=True),
                "v7, names a and b": tar_of({"a": body, "b": body}, v7=True)}
        for what, data in rows.items():
            with self.subTest(what=what):
                self.clear()
                self.write("r.tar", data)
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (0, 0), text1 + text2)
                self.assertEqual(self.scan().unread, [], text1)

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


class WrappedJson(unittest.TestCase):
    """A base64 field under 256 characters was decoded only when the whole file parsed as JSON (hunt-quality-227): a
    request recorded with a date line, a header line or a line of terminal escape codes before it, NUL bytes after it,
    or a Python repr of it, had the field searched as written only, and a short value inside it came out clean. So did
    the same field in JSON written inside a JSON string (a tool call's arguments), even in a file that parses. A quoted
    run of base64 characters anywhere in text is now decoded as a whole JSON string is: it adds hits, and names nothing
    unread. A file that starts with the two bytes of a UTF-16 byte-order mark but is not UTF-16 is searched as UTF-8 too,
    where it was searched in its UTF-16 reading alone and came out clean."""

    setUp = StrayByte.setUp
    write = StrayByte.write
    both = StrayByte.both

    def scan(self) -> "t.Report":
        return t.scan([self.req], t.load_sealed(self.sp))

    def clear(self) -> None:
        for name in os.listdir(self.req):
            os.remove(os.path.join(self.req, name))

    B64 = base64.b64encode(b"the word malign and 1729 here").decode()

    def wrappings(self) -> "Dict[str, bytes]":
        body = json.dumps({"file": self.B64}).encode()
        args = json.dumps({"file": self.B64})
        return {
            "date line": b"2026-12-17T10:00:00Z request\n" + body + b"\n",
            "date on the same line": b"2026-12-17T10:00:00Z " + body + b"\n",
            "header line": b"POST /v1/messages HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + body + b"\r\n",
            "escape-code line": b"\x1b[0m\n" + body + b"\n",
            "NUL padding": body + b"\n\0\0\0\0",
            "NUL inside the line": body + b"\0x\n",
            "a line above ASCII": "café\n".encode() + body + b"\n",
            "Python repr": b"INFO request=" + repr({"file": self.B64}).encode() + b"\n",
            "tool arguments": json.dumps({"messages": [{"role": "assistant", "tool_calls": [
                {"type": "function", "function": {"name": "read", "arguments": args}}]}]}).encode() + b"\n",
        }

    def test_a_base64_field_in_wrapped_json_is_found(self) -> None:
        # Measured before the fix: exit 0 for every row but none in .txt and .json (tool arguments in all three).
        for what, data in self.wrappings().items():
            for name in ("calls.txt", "call.json", "calls.jsonl"):
                with self.subTest(what=what, name=name):
                    self.clear()
                    self.write(name, data)
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    hits = {(h.sealed_id, "base64" in h.how) for h in self.scan().hits}
                    self.assertEqual(hits, {("num", True), ("lbl", True)}, text1)

    def test_two_bytes_of_a_byte_order_mark_before_utf8_text(self) -> None:
        # \\xff\\xfe at the start reads as a UTF-16 byte-order mark; the rest is UTF-8. Measured before the fix: the
        # even-length files exit 0 (their UTF-16 reading decodes, as letters of another script, and stood for the file),
        # the odd-length ones exit 3 (the short values searched in that reading only). Now each is found.
        body = json.dumps({"file": self.B64}).encode()
        rows = {"field, even": b"\xff\xfe x\n" + body + b"\n", "field, odd": b"\xff\xfe x\n" + body + b"\n ",
                "plain, even": b"\xff\xfe x\nnote: malign 1729\n ", "plain, odd": b"\xff\xfe x\nnote: malign 1729\n",
                "escaped JSON, even": b'\xff\xfe x\n{"m":"{\\"x\\":\\"malign 1729\\"}"}\n'}
        for what, data in rows.items():
            for name in ("calls.txt", "call.json", "calls.jsonl"):
                with self.subTest(what=what, name=name):
                    self.clear()
                    self.write(name, data)
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    self.assertEqual({h.sealed_id for h in self.scan().hits}, {"num", "lbl"}, text1)

    def test_real_utf16_with_a_byte_order_mark_still_stands(self) -> None:
        # UTF-16 text with its mark, Latin or Chinese, is read as UTF-16 and covered, as before.
        for text in ("the answer is fine\nand nothing else\n", "答案是什么？没有。\n" * 20):
            for codec in ("utf-16", "utf-16-be"):
                with self.subTest(text=text[:6], codec=codec):
                    self.clear()
                    data = text.encode(codec)
                    if codec == "utf-16-be":
                        data = b"\xfe\xff" + data
                    self.write("calls.log", data)
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (0, 0), text1 + text2)
                    self.write("calls.log", data + "the label is malign\n".encode("utf-16-be" if codec == "utf-16-be" else "utf-16-le"))
                    code1, code2, text1, text2 = self.both()
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_ordinary_quoted_strings_stay_clean_and_covered(self) -> None:
        # Quoted identifiers, words, IDs and base64 of random bytes in a log: no hit and nothing unread.
        r = random.Random(227)
        alnum = string.ascii_letters + string.digits
        lines = []
        for k in range(2000):
            token = "".join(r.choice(alnum) for _ in range(r.randint(8, 40)))
            raw = base64.b64encode(r.randbytes(r.randint(6, 30))).decode()
            lines.append(f'{k:04x} INFO call id="{token}" blob=\'{raw}\' name="HelloWorld" word="password"')
        self.write("calls.log", ("\n".join(lines) + "\n").encode())
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
        self.assertEqual(self.scan().unread, [], text1)

    def test_a_quoted_base64_value_only_adds(self) -> None:
        # The written text is still searched for every value: a value written beside the quoted run is found as before,
        # and a quoted run that does not decode to text names nothing unread.
        raw = base64.b64encode(random.Random(5).randbytes(30)).decode()
        self.write("calls.log", f'2026-12-17 {{"file": "{raw}", "note": "malign"}}\n'.encode())
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        report = self.scan()
        self.assertEqual({(h.sealed_id, h.how) for h in report.hits}, {("lbl", "text")}, text1)
        self.assertEqual(report.unread, [], text1)


class GluedToOtherScripts(unittest.TestCase):
    """Digits or a whole-word label written straight after a Chinese, Japanese, Korean or Cyrillic letter were not
    matched (hunt-quality-229): "答案是1729" gave exit 0, because the rule that digits after a letter are not the number
    (t3075) counted a letter of every script. Chinese and Japanese put no space between words, and Korean glues its
    particles on. A letter or digit now ends a Latin or digit value only when it is Latin or a digit itself; a value
    whose edge is Chinese, Japanese or Korean is matched as written, since those scripts mark no word ends."""

    setUp = StrayByte.setUp
    write = StrayByte.write
    both = StrayByte.both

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

    def test_in_a_line_that_does_not_read_as_text_any_letter_ends_a_value(self) -> None:
        # A line of bytes that are not text decodes to letters of every script, so there a short value beside any
        # letter is chance (measured on real requests: a 7 after a Chinese character in a decoded signature), and the
        # rule before hunt-quality-229 holds. In a line that reads as text, the same glued number is found.
        s = sealed({"id": "b", "text": "B"})
        with open(self.sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "num", "place": "truth", "number": "1729"}]}, f)
        noise = b"\xff" * 32
        self.write("calls.txt", noise + "答案是1729".encode() + noise + b"\n")
        report = t.scan([self.req], t.load_sealed(self.sp))
        self.assertEqual(([h.sealed_id for h in report.hits], [u.reason for u in report.unread]), ([], ["not_text"]))
        self.write("calls.txt", noise + b" total 1729 " + noise + "\n答案是1729\n".encode())
        self.assertEqual(sorted(h.sealed_id for h in t.scan([self.req], t.load_sealed(self.sp)).hits), ["num", "num"])
        # A Latin phonetic or superscript letter is Latin: the transpose sign in Bᵀ ends the label B.
        self.assertEqual(ids({"c": "BᵀP and x² and B²"}, s), [])


class GuessedReadingsOnlyAdd(unittest.TestCase):
    """The review of round 3 (hunt-quality-243 to 248): a reading that is a guess (legacy text, UTF-16 with no
    byte-order mark, a whole string guessed to be base64, the suspicion that text is UTF-16 read one byte a character)
    only adds hits. It never clears an unread entry, never drops a search an earlier reading made, and a hit only such a
    reading made of a short value is no evidence that a canary marker was planted. Each case is the review's, through
    both commands; each verdict is main's or better (found above unread above clean)."""

    setUp = StrayByte.setUp
    write = StrayByte.write
    both = StrayByte.both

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

    @staticmethod
    def field(raw: bytes, declared: bool = False) -> bytes:
        return json.dumps({"file": ("data:text/plain;base64," if declared else "") + base64.b64encode(raw).decode()}).encode()

    def test_a_padded_log_keeps_its_short_search(self) -> None:
        # 243: a line with NUL bytes inside it was dropped from the short search when it looked like UTF-16, so malign in
        # a padded log sent as a base64 field was never searched: exit 0 (main 1).
        import gzip
        for value, word in (({"id": "lbl", "place": "truth", "text": "malign"}, b"malign"),
                            ({"id": "num", "place": "truth", "number": "1729"}, b"1729")):
            self.seal(value)
            line = b"2026-12-17 12:34:56\0A\0" + word + b"\n" + b"\0" * 3
            for what, data in (("field", self.field(line)), ("data URL", self.field(line, True)),
                               ("gzip field", self.field(gzip.compress(line, mtime=0)))):
                with self.subTest(value=word, what=what):
                    code1, code2, text1, text2 = self.verdicts("req.json", data)
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_utf16_guessed_in_either_byte_order_never_clears_unread(self) -> None:
        # 244: box drawing (whose high byte is the non-NUL one) then a Greek label: guessed backwards, the file counted
        # as read and clean (main: unread). Either order, and a log of mixed orders, keep it unread or find the label.
        self.seal({"id": "lbl", "place": "truth", "text": "ναι"})
        le, be = (lambda s: s.encode("utf-16-le")), (lambda s: s.encode("utf-16-be"))
        rows = {"box then Greek LE": le("─" * 30 + "\nναι\n"), "box then Greek BE": be("─" * 30 + "\nναι\n"),
                "short box": le("─" * 14 + "\nναι"), "mixed orders": le("café notes: nothing to see here\r\n") + be("ναι\r\n"),
                "mixed, short": le("café notes\n") + be("ναι\n"), "a UTF-8 line after": le("café notes\n") + "猫\n".encode()}
        for what, data in rows.items():
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.verdicts("log.txt", data)
                self.assertIn(code1, (1, 3), text1)
                self.assertIn(code2, (1, 3), text2)
        # A UTF-16 log with no mark and nothing sealed in it stays unread: its short values were searched only in a
        # guessed reading (the cost of the rule, accepted).
        self.seal({"id": "lbl", "place": "truth", "text": "malign"})
        code1, code2, text1, text2 = self.verdicts("log.txt", le("the run went fine\n" * 10))
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        code1, code2, text1, text2 = self.verdicts("log.txt", le("the run went fine, label malign\n" * 10))
        self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def report_texts(self) -> str:
        outs = []
        for argv in (["tripwire", "--sealed", self.sp, self.req],
                     ["canary", "check", "--sealed", self.sp, "--planted", self.hidden, "--requests", self.req]):
            for extra in ([], ["--json"]):
                out = io.StringIO()
                cli.main(argv + extra, out=out)
                outs.append(out.getvalue())
        return "\n".join(outs)

    def test_a_key_holding_a_sealed_value_is_masked_in_every_reading(self) -> None:
        # 245: the legacy reading searched the accented value in a subset of the sealed values, so the key holding the
        # other one was not masked and both reports printed $.malign.
        bad = base64.b64encode(b"\x00\x01").decode()[:-1] + "!"
        for first, second in (("malign", "café"), ("café", "malign")):
            self.seal({"id": "one", "place": "truth", "text": first}, {"id": "two", "place": "truth", "text": second})
            for key, value in (("malign", "caf\xe9"), ("caf\xe9", "malign")):
                for doc in ('{"%s": "%s"}' % (key, value), '{"%s": {"x": ["%s"]}}' % (key, value),
                            '{"%s": {"x": "%s", "y": "data:text/plain;base64,%s"}}' % (key, value, bad)):
                    with self.subTest(order=first, key=key, doc=doc):
                        self.clear()
                        self.write("req.json", doc.encode("cp1252"))
                        text = self.report_texts()
                        self.assertNotIn(key.encode("cp1252").decode("latin-1"), text)
                        self.assertNotIn("malign", text)
                        self.assertNotIn("caf\xe9", text)
                        self.assertNotIn("caf\\u00e9", text)
                        self.assertIn("sealed value", text)

    def test_field_order_never_changes_a_declared_attachment(self) -> None:
        # 246 (on main too): a whole field guessed to be base64 was kept by its digest, and the same bytes sent after it
        # as a data URL were served from it: the data URL was never searched as an attachment. Either order gives the
        # same verdict, hits and unread entries. With no code page guessed, Latin-1 bytes leave the short value in a run
        # under 8 characters unsearched: unread in either order, never clean.
        for raw in (b"caf\xe9 1729", b"caf\xe9 malign!", b"label=\x93malign\x94", b"caf\xe9 1729\n"):
            self.seal({"id": "v", "place": "truth", "number": "1729"} if b"1729" in raw else
                      {"id": "v", "place": "truth", "text": "malign"})
            b64 = base64.b64encode(raw).decode()
            fields = [("file", b64), ("url", "data:text/plain;base64," + b64)]
            got = []
            for order in (1, -1):
                code1, code2, text1, text2 = self.verdicts("req.json", json.dumps(dict(fields[::order])).encode())
                report = self.scan()
                got.append((code1, code2, sorted({h.sealed_id for h in report.hits}),
                            sorted({(u.reason, u.detail.split(":")[0]) for u in report.unread})))
            with self.subTest(raw=raw):
                self.assertEqual(got[0], got[1])
                self.assertIn(got[0][:2], ((1, 1), (3, 3)), got)
                self.assertIn("not_as_declared", [r for r, _ in got[0][3]], got)  # text/plain that is not UTF-8

    def test_a_guessed_hit_is_no_planting(self) -> None:
        # 247: a guessed reading of a hidden file holding a short marker (the review's case was an ID read as cp1252,
        # no longer guessed; here UTF-16 with no byte-order mark, the one guess left) made the check say every place
        # was planted (exit 0; main 1).
        guess = "the marker malign is here\n".encode("utf-16-le")
        self.seal({"id": "truth/text", "place": "truth", "text": "malign"}, hidden=guess)
        code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
        self.assertEqual(code2, 1, text2)
        self.assertIn("not planted", text2)
        self.assertIn("speculative", text2)
        # In a request it is still found, marked as a guess.
        code1, code2, text1, text2 = self.verdicts("req.log", guess)
        self.assertEqual(code1, 1, text1)
        self.assertTrue(all(not h.declared for h in self.scan().hits), text1)
        # A long marker found only in a guessed reading does not count either: its length makes chance unlikely, but
        # it does not show which reading the harness meant (the design review of round 4, 2026-12-17). Written as text,
        # it counts.
        self.seal({"id": "truth/text", "place": "truth", "text": "cnryujzde8gxd6nc"},
                  hidden=json.dumps({"f": base64.b64encode("note cnryujzde8gxd6nc".encode()).decode()}).encode())
        code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
        self.assertEqual(code2, 1, text2)
        self.assertIn("speculative", text2)
        self.seal({"id": "truth/text", "place": "truth", "text": "cnryujzde8gxd6nc"},
                  hidden=json.dumps({"f": "é cnryujzde8gxd6nc é"}).encode())
        code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
        self.assertEqual(code2, 0, text2)

    def test_the_original_samples_in_both_roles(self) -> None:
        # 247's closing words: the same ID in both roles, and the original Latin-1 fixture (round 3's closing test of
        # 225: the label between Latin-1 letters, alone in a bare base64 field) still trips. Measured 2026-12-18: on main
        # before queue 488 the fixture in a request was 0 0 (a bare field is only guessed to be base64, and the code page
        # reading was gone); since 488's byte search it is 1 1 again, a guessed hit. As the only hidden record it is a
        # speculative hit, so the canary says not planted (1).
        planted = json.dumps({"answer": "1729", "label": "malign"}).encode()
        for text in ("émaligné", "café émaligné ok"):
            fixture = json.dumps({"file": base64.b64encode(text.encode("latin-1")).decode()}).encode()
            with self.subTest(text=text, role="request"):
                self.seal({"id": "lbl", "place": "truth", "text": "malign"}, hidden=planted)
                code1, code2, text1, text2 = self.verdicts("call.json", fixture)
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn("requests/call.json: $.file: sealed value lbl (text, guessed base64)", text2)
            with self.subTest(text=text, role="hidden"):
                self.seal({"id": "lbl", "place": "truth", "text": "malign"}, hidden=fixture)
                code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
                self.assertEqual((code1, code2), (0, 1), text1 + text2)
                self.assertIn("not planted: the marker of place truth is in a hidden file only as a speculative hit", text2)
        # The review's ID, bSDGaSdC, with the one-letter marker B: no hit in a request, and as the only hidden record the
        # place is not planted.
        the_id = json.dumps({"id": "bSDGaSdC"}).encode()
        self.seal({"id": "b", "place": "truth", "text": "B"}, hidden=b'{"x": "B"}')
        code1, code2, text1, text2 = self.verdicts("req.json", the_id)
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
        self.seal({"id": "b", "place": "truth", "text": "B"}, hidden=the_id)
        code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
        self.assertEqual(code2, 1, text2)
        self.assertIn("not planted", text2)

    def test_a_nul_separated_listing_is_not_unread(self) -> None:
        # 248: NUL-separated fields (git status -z) and a log padded with NUL bytes looked like UTF-16 read one byte a
        # character: unread (main 0). A run of characters each with a NUL is suspect only when it is long enough to
        # hold a short value written so.
        self.seal({"id": "lbl", "place": "truth", "text": "malign"})
        for data in (b"M\0a\0M\0b\0D\0file.txt\0", b"2026-12-17 12:34:56\0A\0benign\n\0\0\0",
                     b"INFO\0A\0B\0OK\0"):
            with self.subTest(data=data):
                code1, code2, text1, text2 = self.verdicts("status.txt", data)
                self.assertEqual((code1, code2), (0, 0), text1 + text2)
        for data in (b"M\0a\0" + "malign".encode("utf-16-le") + b"file.txt\0", b"M\0a\0M\0b\0D\0" + b"malign\0"):
            with self.subTest(data=data):
                code1, code2, text1, text2 = self.verdicts("status.txt", data)
                self.assertIn(code1, (1, 3), text1)
                self.assertIn(code2, (1, 3), text2)


class WideTextInTheBytes(unittest.TestCase):
    """Strong values in UTF-16 and UTF-32 that the byte layer missed. hunt-quality-249: UTF-16 written right after a
    UTF-8 line that ends in a letter or digit (PowerShell 5.1 appending with >> to a file another program started) had
    its first value ended by that letter, two bytes back, as if it were part of the word: exit 0. hunt-quality-250: a
    strong value in Chinese in UTF-16 with no byte-order mark, and an ASCII one in UTF-32, were searched nowhere: exit 0.
    Each is now found (exit 1) through both commands; neither adds a reading that counts a file as read."""

    setUp = GuessedReadingsOnlyAdd.setUp
    write = GuessedReadingsOnlyAdd.write
    both = GuessedReadingsOnlyAdd.both
    clear = GuessedReadingsOnlyAdd.clear
    seal = GuessedReadingsOnlyAdd.seal
    verdicts = GuessedReadingsOnlyAdd.verdicts

    TEXT = {"id": "t", "place": "truth", "text": "skip-step-3"}
    NUMBER = {"id": "n", "place": "truth", "number": "3075.38"}

    def test_utf16_after_a_utf8_line_ending_in_a_letter_digit_or_sign(self) -> None:
        for value, written in ((self.TEXT, "skip-step-3"), (self.NUMBER, "3075.38")):
            for codec in ("utf-16-le", "utf-16-be"):
                # b"ab" then UTF-16-BE is not here: its bytes read as "a" then UTF-16-LE "bskip-step-3" too, a letter
                # glued on, so the value stays unmatched there.
                for line in (b"result: ok\n", b"count 12\n", b"result: ok.\n") + ((b"ab",) if codec == "utf-16-le" else ()):
                    with self.subTest(value=value["id"], codec=codec, line=line):
                        self.seal(value)
                        code1, code2, text1, text2 = self.verdicts("log.txt", line + (written + "\r\n").encode(codec))
                        self.assertEqual((code1, code2), (1, 1), text1 + text2)
        # Still a whole word where the letter before it is UTF-16 too: no hit, and unread, since UTF-16 with no
        # byte-order mark is a guess and no exact reading searches it (queue 469).
        self.seal(self.TEXT)
        code1, code2, text1, text2 = self.verdicts("log.txt", "xskip-step-3\r\n".encode("utf-16-le"))
        self.assertEqual(code1, 3, text1)
        self.assertNotIn("sealed value t ", text1)
        code1, code2, text1, text2 = self.verdicts("log.txt", "x23075.38\r\n".encode("utf-16-le"))
        self.assertNotIn("sealed value n", text1)

    def test_a_powershell_appended_log(self) -> None:
        # The bytes Windows PowerShell 5.1 wrote: "result: ok" by another program, then Out-File -Append in UTF-16-LE.
        self.seal(self.TEXT)
        data = b"result: ok\n" + "skip-step-3\r\n".encode("utf-16-le")
        code1, code2, text1, text2 = self.verdicts("pslog.txt", data)
        self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_strong_values_in_utf16_and_utf32_with_no_byte_order_mark(self) -> None:
        cases = (({"id": "zh", "place": "truth", "text": "答案是四十二点五六七"}, "答案是四十二点五六七\n", ("utf-16-le", "utf-16-be")),
                 (self.TEXT, "skip-step-3\n", ("utf-32-le", "utf-32-be", "utf-32")),
                 ({"id": "up", "place": "truth", "text": "Ärger über Größe"}, "ärger über größe\n", ("utf-16-le", "utf-32-be")))
        for value, text, codecs in cases:
            for codec in codecs:
                with self.subTest(value=value["id"], codec=codec):
                    self.seal(value)
                    code1, code2, text1, text2 = self.verdicts("log.txt", text.encode(codec))
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)

    def test_every_wide_encoding_with_no_byte_order_mark(self) -> None:
        # hunt-quality-250's closing words: a strong value in Chinese and a strong ASCII value, each written in UTF-16-LE,
        # UTF-16-BE, UTF-32-LE and UTF-32-BE with no byte-order mark, alone in a log, through both commands. Each is found
        # (exit 1): CJK in UTF-32 and ASCII in UTF-16 were measured 1 by the main session (2026-12-18) and had no test.
        values = (({"id": "zh", "place": "truth", "text": "答案是四十二点五六七"}, "答案是四十二点五六七"),
                  (self.TEXT, "skip-step-3"))
        for value, written in values:
            for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
                with self.subTest(value=value["id"], codec=codec):
                    data = ("the result is " + written + "\n").encode(codec)
                    self.assertFalse(data.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")), data[:4])
                    self.seal(value)
                    code1, code2, text1, text2 = self.verdicts("log.txt", data)
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                    self.assertIn(f"sealed value {value['id']} ", text1)
                    self.assertIn(f"sealed value {value['id']} ", text2)

    def test_a_short_value_in_utf32_is_named_unread(self) -> None:
        # A short value in UTF-32 is never matched in a reading of one byte a character, so the file is not clean.
        self.seal({"id": "lbl", "place": "truth", "text": "malign"})
        for codec in ("utf-32-le", "utf-32-be"):
            with self.subTest(codec=codec):
                code1, code2, text1, text2 = self.verdicts("log.txt", "nothing to see here\n".encode(codec))
                self.assertEqual((code1, code2), (3, 3), text1 + text2)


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

    setUp = GuessedReadingsOnlyAdd.setUp
    write = GuessedReadingsOnlyAdd.write
    both = GuessedReadingsOnlyAdd.both
    clear = GuessedReadingsOnlyAdd.clear
    seal = GuessedReadingsOnlyAdd.seal
    verdicts = GuessedReadingsOnlyAdd.verdicts
    scan = GuessedReadingsOnlyAdd.scan
    report_texts = GuessedReadingsOnlyAdd.report_texts

    STRONG = {"id": "t", "place": "truth", "text": "skip-step-3"}

    def test_utf32_strong_numbers_and_spaced_text(self) -> None:
        # 255: a strong number, and a strong text value written with other white space between its words, in UTF-32.
        # With its byte-order mark it is declared: found. Without one: found, or named unread; never clean.
        for value, written in (({"id": "n", "place": "truth", "number": "3075.38"}, "the answer is 3075.38\n"),
                               ({"id": "w", "place": "truth", "text": "skip step three"}, "now skip  step\tthree\n")):
            for codec, mark in (("utf-32-le", b"\xff\xfe\x00\x00"), ("utf-32-be", b"\x00\x00\xfe\xff")):
                self.seal(value)
                with self.subTest(value=value["id"], codec=codec, mark=True):
                    code1, code2, text1, text2 = self.verdicts("log.txt", mark + written.encode(codec))
                    self.assertEqual((code1, code2), (1, 1), text1 + text2)
                with self.subTest(value=value["id"], codec=codec, mark=False):
                    code1, code2, text1, text2 = self.verdicts("log.txt", written.encode(codec))
                    self.assertIn(code1, (1, 3), text1)
                    self.assertIn(code2, (1, 3), text2)

    def test_media_is_searched_in_its_bytes_and_says_so(self) -> None:
        # 256: a PNG whose compressed text chunk holds the value. Its bytes are searched; what it shows or embeds is not
        # checked, and every report says so in plain words: found, or an explicit "not checked", never a bare clean.
        import zlib
        hidden_png = png((b"zTXt", b"Comment\x00\x00" + zlib.compress(b"skip-step-3")))
        plain_png = png()
        self.seal(self.STRONG)
        for what, data in (("declared image, text chunk", hidden_png), ("declared image", plain_png)):
            doc = {"messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                             "data": base64.b64encode(data).decode()}},
                {"type": "text", "text": "what is in the picture?"}]}]}
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.verdicts("req.json", json.dumps(doc).encode())
                self.assertIn(code1, (0, 1), text1)
                if code1 == 0:
                    texts = self.report_texts()
                    self.assertIn("not checked", text1)
                    self.assertIn("not checked", text2)
                    self.assertIn('"content_not_checked"', texts)
                    self.assertEqual(self.scan().unread, [])
        # The same PNG as a file of its own, which no format declares: unread, or found, or the same plain statement.
        self.clear()
        self.write("shot.png", hidden_png)
        code1, code2, text1, text2 = self.both()
        self.assertIn(code1, (0, 1, 3), text1)
        if code1 == 0:
            self.assertIn("not checked", text1)

    def test_data_urls_read_as_the_fetch_standard_reads_them(self) -> None:
        # 257: a data URL's body is percent-decoded and its white space removed before base64 (the Fetch and Infra
        # standards); a body that does not decode is unread.
        self.seal(self.STRONG)
        for body, want in (("c2tpcC1zdGVwLTM=", 1), ("%632tpcC1zdGVwLTM=", 1), ("c2tp cC1zdGVwLTM=", 1),
                           ("c2tpcC1z\ndGVwLTM", 1), ("%%%", 3), ("c2tpcC1zdGVwLTM=!", 3)):
            with self.subTest(body=body):
                code1, code2, text1, text2 = self.verdicts(
                    "req.json", json.dumps({"url": "data:text/plain;base64," + body}).encode())
                self.assertEqual((code1, code2), (want, want), text1 + text2)
        # Its ";base64" is matched ASCII case-insensitively, after any spaces: a long s (U+017F) is no s there.
        for head, want in ((";BASE64", 1), ("; base64", 1), (";ba\u017fe64", 0)):
            with self.subTest(head=head):
                code1, code2, text1, text2 = self.verdicts(
                    "req.json", json.dumps({"url": "data:text/plain" + head + ",c2tpcC1zdGVwLTM="}).encode())
                self.assertEqual((code1, code2), (want, want), text1 + text2)

    def test_provider_declared_base64_fields(self) -> None:
        # 258: a field the request format declares as base64 is an attachment whatever its length: Gemini's inline
        # data, Anthropic's base64 source. One that does not decode is unread. An opaque field (a thinking signature)
        # is searched as written and never unread.
        self.seal({"id": "c", "place": "truth", "text": "cat"})
        long_text = ("a long note about nothing in particular " * 20 + "and the cat").encode()
        rows = (
            ("gemini short", {"contents": [{"parts": [{"inlineData": {"mimeType": "text/plain", "data": "Y2F0"}}]}]}, 1),
            ("gemini snake case", {"contents": [{"parts": [{"inline_data": {"mime_type": "text/plain", "data": "Y2F0"}}]}]}, 1),
            ("gemini long", {"contents": [{"parts": [{"inlineData": {"mimeType": "text/plain",
                                                                     "data": base64.b64encode(long_text).decode()}}]}]}, 1),
            ("gemini malformed", {"contents": [{"parts": [{"inlineData": {"mimeType": "text/plain", "data": "Y2F0!"}}]}]}, 3),
            ("gemini not UTF-8", {"contents": [{"parts": [{"inlineData": {"mimeType": "text/plain",
                                                                          "data": base64.b64encode(b"\xe9cat\xe9").decode()}}]}]}, 3),
            ("anthropic", {"messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": "Y2F0"}}]}]}, 1),
            ("anthropic plain text source", {"messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "the cat"}}]}]}, 1),
            ("thinking signature", {"messages": [{"role": "assistant", "content": [
                {"type": "thinking", "thinking": "fine", "signature": base64.b64encode(
                    random.Random(5).randbytes(1200)).decode()}]}]}, 0),
        )
        for what, doc, want in rows:
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.verdicts("req.json", json.dumps(doc).encode())
                self.assertEqual((code1, code2), (want, want), text1 + text2)

    def test_only_a_declared_reading_shows_a_marker_planted(self) -> None:
        # 259: a generated canary whose marker is in a hidden file only in UTF-16 or UTF-32 with no byte-order mark
        # (the byte layer's spellings included) was taken as planted. Only a declared reading shows it planted; the
        # same guessed spellings in a request are still a leak.
        doc = t.make_canary(["truth"], rand=random.Random(11))
        marker = doc["values"][0]["text"]
        number = doc["values"][1]["number"]
        with open(self.sp, "w") as f:
            json.dump(doc, f)
        for what, written in (("text, UTF-16", marker), ("text, UTF-32", marker), ("number, UTF-16", number)):
            codec = "utf-32-le" if "32" in what else "utf-16-le"
            with open(self.hidden, "wb") as f:  # the place's only marker in the hidden file
                f.write(("the answer is " + written).encode(codec))
            with self.subTest(what=what, where="hidden"):
                code1, code2, text1, text2 = self.verdicts("req.json", b'{"message": "hello"}')
                self.assertEqual(code2, 1, text2)
                self.assertIn("not planted", text2)
            with self.subTest(what=what, where="request"):
                code1, code2, text1, text2 = self.verdicts("req.log", ("the answer is " + written).encode(codec))
                self.assertEqual(code1, 1, text1)
                self.assertTrue(self.scan().hits and not any(h.declared for h in self.scan().hits), text1)

    def test_a_real_shaped_request_with_a_short_value(self) -> None:
        # 260: a request shaped as the controller runs' are (a thinking signature, a declared PNG, text): with a short
        # value sealed that is in none of it, clean; with it in a text field, found.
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
        self.assertEqual((code1, code2), (0, 0), text1 + text2)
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


class GuessesNeverDecide(unittest.TestCase):
    """The reading table's properties: switching the guesses off keeps every unread entry and removes only hits, and
    neither the order of a JSON object's fields nor the payload cache changes a verdict, a hit's sealed id or an unread
    entry. Run over a corpus of the shapes the reviews of 2026-12-17 found."""

    @staticmethod
    def corpus() -> "Dict[str, bytes]":
        import gzip
        le, b64 = (lambda s: s.encode("utf-16-le")), (lambda b: base64.b64encode(b).decode())
        sig = b64(random.Random(9).randbytes(900))
        return {
            "utf16.log": le("label malign and 1729 here\n" * 3), "utf16-clean.log": le("nothing here\n" * 3),
            "ps.log": b"result: ok\n" + le("skip-step-3 1729\r\n"), "utf32.log": "malign 1729\n".encode("utf-32-le"),
            "cp1252.log": "café malign €\n".encode("cp1252"),
            "field.json": json.dumps({"a": b64(b"\xe9malign\xe9"), "b": "data:text/plain;base64," + b64(b"malign 1729"),
                                      "c": b64(le("malign 1729")), "d": b64(gzip.compress(b"malign", mtime=0)),
                                      "e": sig, "f": "data:text/plain;base64,%%%"}).encode(),
            "dup.json": json.dumps({"x": b64(b"caf\xe9 1729"), "y": "data:text/plain;base64," + b64(b"caf\xe9 1729"),
                                    "z": b64(b"caf\xe9 1729")}).encode(),
            "nul.txt": b"M\0a\0M\0b\0D\0file.txt\0" + le("malign"),
            "keys.json": json.dumps({"malign": {"skip-step-3": b64(le("1729"))}}).encode(),
            "gemini.json": json.dumps({"parts": [{"inlineData": {"mimeType": "text/plain", "data": "bWFsaWdu"}},
                                                 {"inlineData": {"mimeType": "image/png", "data": b64(png())}}]}).encode(),
        }

    def run_scan(self, files: "Dict[str, bytes]") -> "t.Report":
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        s = sealed({"id": "lbl", "text": "malign"}, {"id": "num", "number": "1729"}, {"id": "t", "text": "skip-step-3"})
        return t.scan([d], s)

    @staticmethod
    def shape(report: "t.Report") -> "tuple":
        rel = lambda f: os.path.basename(f)  # noqa: E731
        return (t.verdict(report), sorted({(rel(h.file), h.sealed_id) for h in report.hits}),
                sorted({(rel(u.file), u.reason) for u in report.unread}))

    def test_switching_the_guesses_off_keeps_every_unread_entry(self) -> None:
        on = self.run_scan(self.corpus())
        with unittest.mock.patch.object(t, "GUESSES", frozenset()):
            off = self.run_scan(self.corpus())
        rel = lambda f: os.path.basename(f)  # noqa: E731
        self.assertEqual(sorted((rel(u.file), u.reason, u.detail) for u in off.unread),
                         sorted((rel(u.file), u.reason, u.detail) for u in on.unread))
        hits_on = {(rel(h.file), h.location, h.sealed_id) for h in on.hits}
        hits_off = {(rel(h.file), h.location, h.sealed_id) for h in off.hits}
        self.assertLessEqual(hits_off, hits_on)
        self.assertTrue(hits_on - hits_off, "the guesses found something the exact readings did not")
        self.assertTrue(all(h.declared for h in off.hits))

    def test_field_order_and_the_cache_never_change_a_verdict(self) -> None:
        base = self.shape(self.run_scan(self.corpus()))
        turned = {n: (json.dumps(dict(reversed(list(json.loads(d).items())))).encode() if n.endswith(".json") else d)
                  for n, d in self.corpus().items()}
        self.assertEqual(self.shape(self.run_scan(turned)), base)
        with unittest.mock.patch.object(t, "PAYLOADS_KEPT", 0):
            self.assertEqual(self.shape(self.run_scan(self.corpus())), base)


class PatchReview0351(unittest.TestCase):
    """The two pre-release reviews of v0.35.1 (hunt-quality-263, 264, 266, 270, 274), each through both commands."""

    setUp = GuessedReadingsOnlyAdd.setUp
    write = GuessedReadingsOnlyAdd.write
    both = GuessedReadingsOnlyAdd.both
    seal = GuessedReadingsOnlyAdd.seal
    verdicts = GuessedReadingsOnlyAdd.verdicts
    scan = GuessedReadingsOnlyAdd.scan

    def clear(self) -> None:  # a recording's uploads folder too
        shutil.rmtree(self.req)
        os.makedirs(self.req)

    STRONG = "malignant-tumor-grade3"
    WEAK = "omit3"

    def test_a_declared_or_named_media_blob_that_is_packed_data_or_text_is_read(self) -> None:
        # 264: each was found by the released tripwire and came back clean from the rebuild's media rule.
        text = f"The answer is {self.STRONG} and step {self.WEAK}.\n".encode()
        svg = f"<svg><text>step {self.WEAK}</text></svg>".encode()

        def image_url(url: str) -> bytes:
            return json.dumps({"messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": url}}]}]}).encode()
        pdf = json.dumps({"messages": [{"role": "user", "content": [{"type": "document", "source": {
            "type": "base64", "media_type": "application/pdf", "data": base64.b64encode(text).decode()}}]}]}).encode()
        cases = [("a gzip named .pdf.gz", "notes.pdf.gz", __import__("gzip").compress(text), self.STRONG),
                 ("an SVG file", "figure.svg", svg, self.WEAK),
                 ("a PNG data URL over gzip", "call.json",
                  image_url("data:image/png;base64," + base64.b64encode(__import__("gzip").compress(text)).decode()),
                  self.STRONG),
                 ("a PNG data URL over text", "call.json", image_url("data:image/png;base64," +
                                                                    base64.b64encode(text).decode()), self.WEAK),
                 ("an SVG data URL", "call.json", image_url("data:image/svg+xml;base64," + base64.b64encode(svg).decode()),
                  self.WEAK),
                 ("a base64 PDF source holding text", "call.json", pdf, self.WEAK)]
        for what, name, data, value in cases:
            self.seal({"id": "v", "place": "truth", "text": value})
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.verdicts(name, data)
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
        # A real PNG, declared and as a file of its own, stays searched in its bytes only, with the limit said.
        self.seal({"id": "v", "place": "truth", "text": self.STRONG})
        real = png()
        declared = json.dumps({"messages": [{"role": "user", "content": [{"type": "image", "source": {
            "type": "base64", "media_type": "image/png", "data": base64.b64encode(real).decode()}}]}]}).encode()
        for what, name, data in (("declared", "req.json", declared), ("by its file name", "shot.png", real)):
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.verdicts(name, data)
                self.assertEqual((code1, code2), (0, 0), text1 + text2)
                self.assertIn("not checked", text1)
                self.assertIn("not checked", text2)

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
        self.recording([("content-encoding", "gzip"), ("content-type", "application/json")],
                       __import__("gzip").compress(plain))
        self.assertEqual(self.both()[:2], (1, 1))

    def test_an_unknown_charset_is_unread_and_the_folder_still_scanned(self) -> None:
        # 270: charset=undefined names a codec that raises on every decode.
        self.seal({"id": "v", "place": "truth", "text": self.STRONG})
        url = "data:text/plain;charset=undefined;base64," + base64.b64encode(b"nothing here").decode()
        for what, name, data in (("a data URL", "call.json", json.dumps({"file": url}).encode()),):
            self.clear()
            self.write(name, data)
            self.write("other.json", json.dumps({"q": "the answer is " + self.STRONG}).encode())
            with self.subTest(what=what):
                code1, code2, text1, text2 = self.both()
                self.assertEqual((code1, code2), (1, 1), text1 + text2)
                self.assertIn("not_as_declared", [u.reason for u in self.scan().unread])
        self.recording([("content-type", "text/plain; charset=undefined")], b"nothing here")
        code1, code2, text1, text2 = self.both()
        self.assertEqual((code1, code2), (3, 3), text1 + text2)
        self.assertIn("not_as_declared", [u.reason for u in self.scan().unread])

    def test_a_recorded_json_body_too_deep_to_read_is_unread(self) -> None:
        # 274: a short declared base64 field ("1729") inside a body nested 3,000 and 100,000 deep.
        self.seal({"id": "n", "place": "truth", "number": "1729"})
        field = '{"type": "base64", "media_type": "text/plain", "data": "MTcyOQ=="}'
        for depth in (3000, 100000):
            self.recording([("content-type", "application/json")], ("[" * depth + field + "]" * depth).encode())
            with self.subTest(depth=depth):
                code1, code2, text1, text2 = self.both()
                self.assertIn(code1, (1, 3), text1)
                self.assertIn(code2, (1, 3), text2)


class ShortValuesInBinaryBase64(unittest.TestCase):
    """Queue 488 (hunt-quality-280): a text value of 6 or 7 characters inside a base64 string no format declares, which
    decodes to bytes that are not text (a protobuf, Latin-1 smart quotes, a pickle), was searched nowhere. Its UTF-8
    bytes are now searched in what such a string decodes to, as a guess: it adds hits only. A pickle names itself by its
    first bytes, so a pickled payload is never read as clean. The finding's cases sent in a field are here."""

    PROTOBUF = b"\x08\x96\x01\x12\x06malign\x1a\x02\xff\x01"

    @staticmethod
    def tool(blob: bytes) -> dict:
        return {"model": "m", "messages": [{"role": "tool", "content": base64.b64encode(blob).decode()}]}

    def scan_one(self, request: dict, *values: dict) -> "t.Report":
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "req.json"), "w") as f:
            json.dump(request, f)
        return t.scan([d], sealed(*values))

    def test_the_cases_scripts_cases(self) -> None:
        import pickle
        label = {"id": "a", "text": "malign"}
        at = "$.messages[0].content"
        cases = {
            "1-utf8": "the answer is malign".encode(),
            "2-latin1-run": "café, the answer is malign".encode("latin-1"),
            "3-protobuf": self.PROTOBUF,
            "4-cp1252-quotes": "\x93malign\x94 it said".encode("latin-1"),
            "6-pickle": pickle.dumps({"clip-07": "malign", "clip-08": "benign"}, protocol=4),
        }
        for name, blob in cases.items():
            with self.subTest(case=name):
                self.assertEqual(ids(self.tool(blob), sealed(label)), ["a"])
                self.assertEqual(t.verdict(self.scan_one(self.tool(blob), label)), t.EXIT_FOUND)
        for name in ("3-protobuf", "4-cp1252-quotes", "6-pickle"):
            with self.subTest(how=name):
                self.assertEqual(found(self.tool(cases[name]), sealed(label)), [(at, "a", "text, guessed base64")])
                hit = t.find_sealed(self.tool(cases[name]), sealed(label))[0]
                self.assertFalse(hit.declared)
                self.assertEqual(hit.reading, "guessed base64")

    def test_a_pickle_names_itself_and_is_never_read_as_clean(self) -> None:
        import pickle
        number = {"id": "n", "number": 1729}
        for protocol in (2, 3, 4, 5):
            blob = pickle.dumps({"q1": 1729}, protocol=protocol)
            self.assertEqual(t._packed(blob), "pickle", protocol)
            for what, request in (("guessed", self.tool(blob)),
                                  ("declared", {"messages": [{"content": att(blob)}]})):
                with self.subTest(protocol=protocol, what=what):
                    report = self.scan_one(request, number)
                    self.assertEqual(t.verdict(report), t.EXIT_UNREAD)
                    self.assertEqual([u.reason for u in report.unread], ["container_not_opened"])

    def test_the_pickle_mark_is_narrow(self) -> None:
        import pickle
        for protocol in (2, 3, 4, 5):
            for obj in (None, 42, "malign", b"x" * 70000, [1, 2], {1, 2}, {"a": [b"y" * 70000]}):
                for dumps in (pickle.dumps, pickle._dumps):  # the C pickler and the pure Python one
                    blob = dumps(obj, protocol=protocol)
                    self.assertEqual(t._packed(blob), "pickle", (protocol, obj if not isinstance(obj, bytes) else ""))
        # The first bytes of a pickle with no STOP at its end, a protocol byte past 5, and an opcode no pickle starts
        # with (a memo GET on an empty memo) are not a pickle.
        for raw in (b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00}\x94x", b"\x80\x06}.", b"\x80\x02g\x01.",
                    b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x01\x00}."):
            self.assertIsNone(t._packed(raw), raw)

    def test_a_five_character_value_in_a_protobuf_is_the_stated_limit(self) -> None:
        # A text value of 4 or 5 characters inside bytes that are not text, with no first-bytes mark, is not searched:
        # in random bytes a 5-letter word turns up by chance too often (docs/answer-key-tripwire.md, the limits).
        blob = b"\x08\x96\x01\x12\x05omit3\x1a\x02\xff\x01"
        report = self.scan_one(self.tool(blob), {"id": "p", "text": "omit3"})
        self.assertEqual(report.hits, [])
        self.assertEqual(t.verdict(report), t.EXIT_CLEAN)

    def test_whole_word_and_case_sensitive(self) -> None:
        glued = b"\x08\x96\x01\x12\x08xmaligny\x1a\x02\xff\x01"
        self.assertEqual(ids(self.tool(glued), sealed({"id": "a", "text": "malign"})), [])
        self.assertEqual(ids(self.tool(glued), sealed({"id": "a", "text": "malign", "whole_word": False})), ["a"])
        loud = self.PROTOBUF.replace(b"malign", b"MALIGN")
        self.assertEqual(ids(self.tool(loud), sealed({"id": "a", "text": "malign"})), ["a"])
        self.assertEqual(ids(self.tool(loud), sealed({"id": "a", "text": "malign", "case_sensitive": True})), [])
        self.assertEqual(ids(self.tool(loud), sealed({"id": "a", "text": "MALIGN", "case_sensitive": True})), ["a"])

    def test_a_letter_byte_beside_the_value_in_random_bytes_is_no_hit(self) -> None:
        rnd = random.Random(488)
        s = sealed({"id": "a", "text": "malign"})
        for before, after, hit in ((b"q", b"\xff", False), (b"\xfe", b"7", False), (b"\xfe", b"\xff", True)):
            blob = rnd.randbytes(64).replace(b"malign", b"") + before + b"malign" + after + rnd.randbytes(64)
            with self.subTest(before=before, after=after):
                self.assertEqual(ids(self.tool(blob), s), ["a"] if hit else [])

    def test_a_strong_value_is_not_reported_twice(self) -> None:
        blob = b"\x08\x96\x01\x12\x09skipstep3\x1a\x02\xff\x01"
        hits = t.find_sealed(self.tool(blob), sealed({"id": "s", "text": "skipstep3"}))
        self.assertEqual([(h.sealed_id, h.count) for h in hits], [("s", 1)])

    def test_text_is_left_to_the_text_layer(self) -> None:
        # Bytes that decode as UTF-8 text were read in full by the text layer, whose word ends know every script: a
        # Latin letter written in two bytes before the value ends no word there, and the byte search does not overrule it.
        self.assertEqual(ids(self.tool("naïvemalign here".encode()), sealed({"id": "a", "text": "malign"})), [])

    def test_the_byte_search_is_a_guess(self) -> None:
        with unittest.mock.patch.object(t, "GUESSES", frozenset()):
            self.assertEqual(ids(self.tool(self.PROTOBUF), sealed({"id": "a", "text": "malign"})), [])
        report = self.scan_one(self.tool(self.PROTOBUF), {"id": "a", "text": "malign"})
        self.assertEqual(report.unread, [])


if __name__ == "__main__":
    unittest.main()
