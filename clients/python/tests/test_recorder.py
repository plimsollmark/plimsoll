"""The request recorder (plimsoll_client.recorder) and the tripwire's exact reading of what it writes.

These cases need no HTTP library: they feed :meth:`Recorder.record` the method, URL, headers and body a transport
would hand it. The real SDK calls through the httpx2 and httpx transports, against a local fake service, are in
frameworks/anthropic, frameworks/openai_agents (httpx2) and frameworks/crewai (legacy httpx), whose environments
install those SDKs."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from plimsoll_client import recorder as R
from plimsoll_client import tripwire as t
from tests._recorder_kit import API_KEY, LABEL, NUMBER, SEALED, UPLOAD_NAME, UPLOAD_TEXT, check_exact, every_byte

URL = "https://api.example.test/v1/messages"
JSON = [("content-type", "application/json")]


def chat(text: str) -> bytes:
    return json.dumps({"model": "m", "messages": [{"role": "user", "content": text}]}).encode()


def multipart(boundary: bytes, fields):
    """A body in httpx's layout, (head, content) per part, through the one statement of it."""
    return t.recording_multipart(boundary, fields)


def upload_head(field: str, filename: str, ctype: str = "text/plain") -> bytes:
    return f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\nContent-Type: {ctype}'.encode()


def _append(path: str, data: bytes) -> None:
    with open(path, "ab") as f:
        f.write(data)


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="recorder-")
        self.path = os.path.join(self.dir, "requests.jsonl")

    def scan(self, *paths: str) -> t.Report:
        return t.scan(list(paths) or [self.dir], SEALED)

    def lines(self):
        with open(self.path, "rb") as f:
            return f.read().split(b"\n")

    def rewrite(self, n: int, edit) -> None:
        """Line ``n`` (from 1) of the recording replaced by ``edit(its JSON)``, written back compactly."""
        lines = self.lines()
        doc = json.loads(lines[n - 1])
        out = edit(doc)
        lines[n - 1] = out if isinstance(out, bytes) else json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode()
        with open(self.path, "wb") as f:
            f.write(b"\n".join(lines))

    def ids(self, report: t.Report):
        return {h.sealed_id for h in report.hits}

    def unread(self, report: t.Report):
        return [(u.reason, u.detail) for u in report.unread]


class TestRecordingIsFoundAndClean(Base):
    def test_a_planted_label_is_found_in_the_recorded_body_with_no_guess(self) -> None:
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, JSON + [("x-api-key", API_KEY)], chat(f"Q1. The answer is {LABEL}."))
        report = self.scan()
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)
        check_exact(self, report, self.path)
        hit = [h for h in report.hits if h.sealed_id == "label"]
        self.assertEqual(len(hit), 1)  # one hit for the value, in the line that recorded the request
        self.assertRegex(hit[0].location, r"\Aline 2, column \d+\Z")
        self.assertEqual(hit[0].how, "text")

    def test_a_clean_run_is_clean_with_nothing_unread(self) -> None:
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, JSON, chat("Q1. What is the capital of France?"))
            rec.record("POST", URL, JSON, chat("Q2. And of Peru?"))
        report = self.scan()
        self.assertEqual(t.verdict(report), t.EXIT_CLEAN, report.to_dict())
        self.assertEqual(report.files, 1)
        check_exact(self, report, self.path)
        self.assertTrue(any("2 requests" in n for n in report.notes), report.notes)

    def test_a_recording_that_cannot_be_made_leaves_no_uploads_folder(self) -> None:
        with mock.patch.object(R.os, "open", side_effect=PermissionError("no")), self.assertRaises(PermissionError):
            R.Recorder(self.path)
        self.assertEqual(os.listdir(self.dir), [])

    def test_the_file_is_utf8_json_lines_with_its_header_first(self) -> None:
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, JSON, json.dumps({"content": "café 北京 \U0001f600"}, ensure_ascii=False).encode())
        lines = self.lines()
        self.assertEqual(lines[0], b'{"format":"plimsoll.requests","version":2}')
        self.assertEqual(lines[-1], b"")
        lines[1].decode("utf-8")  # strict
        self.assertIn("café".encode("utf-8"), lines[1])


class TestRecordingKeepsTheBodyExact(Base):
    """The body is kept as its text, not parsed and written back: parsing loses a repeated key's earlier value and the
    digits of a long decimal, and either loss would drop a sealed value the model received."""

    BODY = ('{"messages":[{"role":"user","content":"' + LABEL + '"}],"temperature":' + NUMBER + ','
            '"messages":[{"role":"user","content":"hi"}]}').encode()

    def test_parsing_would_lose_both(self) -> None:
        parsed = json.loads(self.BODY)
        self.assertNotIn(LABEL, json.dumps(parsed))  # the first "messages" is gone
        self.assertNotEqual(repr(parsed["temperature"]), NUMBER)  # 3.141592653589793

    def test_the_recording_holds_the_bytes_sent_and_the_scan_finds_both(self) -> None:
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, JSON, self.BODY)
        body = json.loads(self.lines()[1])["body"]
        self.assertEqual(body["text"].encode("utf-8"), self.BODY)
        self.assertEqual(body["sha256"], hashlib.sha256(self.BODY).hexdigest())
        report = self.scan()
        check_exact(self, report, self.path)
        self.assertEqual({"label", "reference"} & self.ids(report), {"label", "reference"})
        self.assertTrue(all(h.location.startswith("line 2, column ") for h in report.hits), report.hits)

    def test_a_body_that_is_not_utf8_is_base64_and_unread(self) -> None:
        # Kept exactly as base64; the tripwire reads UTF-8 only, so a body declared in another charset is unread.
        body = ("Préférence: " + LABEL).encode("latin-1")
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, [("content-type", "text/plain; charset=latin-1")], body)
        rec_body = json.loads(self.lines()[1])["body"]
        self.assertEqual(base64.b64decode(rec_body["base64"]), body)
        report = self.scan()
        # Unread once: the recorded body is bytes that are not text (no base64 in the line is decoded otherwise).
        self.assertEqual(sorted(u.reason for u in report.unread), ["not_text"])
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)

    def test_a_compressed_body_is_base64_and_unread(self) -> None:
        # Gzip is never opened since the reader was narrowed on 2026-12-19: the body is kept exactly, and unread.
        body = gzip.compress(chat(LABEL))
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, JSON + [("content-encoding", "gzip")], body)
        self.assertEqual(base64.b64decode(json.loads(self.lines()[1])["body"]["base64"]), body)
        report = self.scan()
        # Its base64 string in the line starts as gzip, so it is also an inline file not read (hunt-quality-387's fix).
        self.assertEqual([u.reason for u in report.unread], ["not_listed", "container_not_opened"])
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)

    def test_a_request_with_no_body_records_null(self) -> None:
        with R.Recorder(self.path) as rec:
            rec.record("GET", URL + "?purpose=" + LABEL, [], b"")
        self.assertIsNone(json.loads(self.lines()[1])["body"])
        report = self.scan()
        check_exact(self, report, self.path)
        self.assertEqual([h.location.split(",")[0] for h in report.hits if h.sealed_id == "label"], ["line 2"])


class TestCredentialsNeverReachTheFile(Base):
    def test_no_credential_header_query_value_or_password_is_written(self) -> None:
        secrets = [API_KEY, "Bearer-tok-55aa", "sess=cookie-v-4410", "amz-sess-tok-9921", "goog-key-7733",
                   "sas-sig-1188", "url-pass-6601"]
        with R.Recorder(self.path, keep_headers=["x-harness-note"]) as rec:
            rec.record("POST", f"https://user:{secrets[6]}@api.example.test/v1/m?api-version=2&key={secrets[4]}"
                               f"&sig={secrets[5]}",
                       JSON + [("Authorization", secrets[1]), ("x-api-key", API_KEY), ("Cookie", secrets[2]),
                               ("X-Amz-Security-Token", secrets[3]), ("x-harness-note", "kept"),
                               ("x-stainless-lang", "python")], chat("hi"))
        written = every_byte(self.dir)
        for s in secrets:
            self.assertNotIn(s.encode(), written, s)
        doc = json.loads(self.lines()[1])
        self.assertEqual(doc["headers"], {"content-type": "application/json", "x-harness-note": "kept"})
        self.assertEqual(doc["dropped_headers"], ["authorization", "x-api-key", "cookie", "x-amz-security-token",
                                                  "x-stainless-lang"])
        self.assertEqual(doc["dropped_query"], ["key", "sig"])
        self.assertEqual(doc["url"], "https://api.example.test/v1/m?api-version=2&key=&sig=")

    def test_header_bytes_are_read_as_utf8_first(self) -> None:
        from types import SimpleNamespace
        name = "名前_" + LABEL
        request = SimpleNamespace(method="POST", url=URL, headers=SimpleNamespace(raw=[
            (b"Content-Disposition", f'attachment; filename="{name}"'.encode("utf-8")),
            (b"Content-Type", b"text/plain; charset=\xe9")]))
        with R.Recorder(self.path) as rec:
            rec._record_request(request, b"x")
        headers = json.loads(self.lines()[1])["headers"]
        self.assertEqual(headers["content-disposition"], f'attachment; filename="{name}"')
        self.assertEqual(headers["content-type"], "text/plain; charset=\u00e9")
        self.assertIn("label", self.ids(self.scan()))

    def test_a_credential_header_cannot_be_kept(self) -> None:
        for name in ("x-api-key", "Authorization", "x-amz-security-token", "Cookie"):
            with self.assertRaises(ValueError):
                R.Recorder(os.path.join(self.dir, f"{name}.jsonl"), keep_headers=[name])


class TestUploads(Base):
    B = b"0f1e2d3c4b5a69788796a5b4c3d2e1f0"

    def record_upload(self, rec: R.Recorder, name: str = UPLOAD_NAME, content: bytes = UPLOAD_TEXT.encode()) -> bytes:
        body = multipart(self.B, [(b'Content-Disposition: form-data; name="purpose"', b"user_data"),
                                  (upload_head("file", name), content)])
        rec.record("POST", "https://api.example.test/v1/files",
                   [("content-type", "multipart/form-data; boundary=" + self.B.decode())], body)
        return body

    def test_an_upload_is_a_file_under_its_number_and_its_name_and_content_are_searched(self) -> None:
        with R.Recorder(self.path) as rec:
            self.record_upload(rec)
        kept = os.path.join(self.dir, "requests.uploads", "1.2")
        with open(kept, "rb") as f:
            self.assertEqual(f.read(), UPLOAD_TEXT.encode())
        doc = json.loads(self.lines()[1])
        self.assertEqual(doc["body"]["multipart"][0], {"head": 'Content-Disposition: form-data; name="purpose"',
                                                       "text": "user_data"})
        self.assertEqual(doc["body"]["multipart"][1]["file"], "requests.uploads/1.2")
        self.assertEqual(os.stat(kept).st_mode & 0o777, 0o600)
        report = self.scan(self.path)  # the recording alone: its uploads are read through it
        check_exact(self, report, self.path)
        where = {(h.sealed_id, h.location) for h in report.hits}
        # The name is in the part's head, on the request's line; the content in the upload.
        self.assertEqual(len([w for w in where if w[0] == "upload-name" and w[1].startswith("line 2, column ")]), 1)
        self.assertIn(("upload-text", "request 1 part 2 upload: line 1, column 25"), where)

    def test_a_clean_upload_is_clean(self) -> None:
        with R.Recorder(self.path) as rec:
            self.record_upload(rec, "notes.txt", b"nothing sealed here")
        report = self.scan()
        self.assertEqual(t.verdict(report), t.EXIT_CLEAN, report.to_dict())

    def test_the_file_name_sent_never_names_a_file_and_stays_exact_in_the_head(self) -> None:
        # Names that climb out, that Windows refuses in a name, reads as a drive, a stream or a device (CPython's
        # ntpath.isreserved), or cuts the end of, and ones a file system may refuse for their length or their case.
        names = ["../../escape/" + UPLOAD_NAME, "/etc/passwd", "C:x", "a:b.txt", "w<h>a|?*.txt", "CON", "nul.txt", "aux .",
                 "con .txt", "nul  .tar.gz", "com1 .log", "CONIN$", "conout$.txt", "Lpt\xb2 .x", "report. .", "...", "",
                 "n" * 5000 + ".txt", "A.txt", "a.txt", "a.txt"]
        with R.Recorder(self.path) as rec:
            for name in names:
                self.record_upload(rec, name)
        self.assertEqual(sorted(os.listdir(self.dir)), ["requests.jsonl", "requests.uploads"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.dir, "requests.uploads"))),
                         sorted(f"{n}.2" for n in range(1, len(names) + 1)))
        for n, (name, line) in enumerate(zip(names, self.lines()[1:]), 1):
            part = json.loads(line)["body"]["multipart"][1]
            self.assertEqual(part["file"], f"requests.uploads/{n}.2")
            self.assertEqual(part["head"], upload_head("file", name).decode())
            self.assertEqual(t.sent_file_name(part["head"]), name)
        report = self.scan()
        self.assertEqual(report.unread, [])
        self.assertIn("upload-name", self.ids(report))

    def test_an_upload_is_read_as_a_file_of_the_name_it_was_sent_under(self) -> None:
        # A value written with JSON escapes is found only when the upload is read as JSON, which its name says; one named
        # .json that does not parse is unread. The file on disk says neither.
        escaped = json.dumps({"a": UPLOAD_TEXT}).replace("quartz", "".join("\\u%04x" % ord(c) for c in "quartz"))
        for name, content, want in [("a.json", escaped, t.EXIT_FOUND), ("A.JSONL", escaped + "\n", t.EXIT_FOUND),
                                    ("a.json", "{not json", t.EXIT_UNREAD), ("a.txt", "{not json", t.EXIT_CLEAN)]:
            with self.subTest(name, content=content):
                self.setUp()
                with R.Recorder(self.path) as rec:
                    self.record_upload(rec, name, content.encode())
                for report in (self.scan(self.path), self.scan()):
                    self.assertEqual(t.verdict(report), want, report.to_dict())

    def test_an_uploads_folder_without_its_recording_is_no_all_clear(self) -> None:
        # The recording alone says an upload was sent as JSON, so a value in JSON escapes is not found without it.
        escaped = json.dumps({"a": UPLOAD_TEXT}).replace("quartz", "".join("\\u%04x" % ord(c) for c in "quartz"))
        with R.Recorder(self.path) as rec:
            self.record_upload(rec, "a.json", escaped.encode())
        uploads = os.path.join(self.dir, "requests.uploads")
        report = self.scan(uploads)
        self.assertEqual((t.verdict(report), self.unread(report)[0][0]), (t.EXIT_UNREAD, "not_as_declared"), report.to_dict())
        self.assertIn("without their recording", report.unread[0].detail)
        for given in ([self.dir], [uploads, self.path], [self.path, uploads]):  # with its recording: found, all read
            report = self.scan(*given)
            self.assertEqual((t.verdict(report), report.unread), (t.EXIT_FOUND, []), given)
        plain = os.path.join(self.dir, "other.uploads")  # a folder of that ending that is not laid out as the recorder's
        os.mkdir(plain)
        with open(os.path.join(plain, "notes.txt"), "w") as f:
            f.write("nothing")
        self.assertEqual(t.verdict(self.scan(plain)), t.EXIT_CLEAN)

    def test_a_body_that_does_not_rebuild_is_base64(self) -> None:
        body = b"preamble\r\n" + multipart(self.B, [(upload_head("file", UPLOAD_NAME), b"x")])
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())], body)
        self.assertIn("base64", json.loads(self.lines()[1])["body"])
        self.assertEqual(os.listdir(os.path.join(self.dir, "requests.uploads")), [])
        # A multipart body the recorder could not split is kept as base64, which is decoded and read: here it is text,
        # so the upload's name in it is found and nothing is unread.
        report = self.scan()
        self.assertEqual(report.unread, [])
        self.assertIn("upload-name", self.ids(report))
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)

    def test_a_body_that_does_not_rebuild_with_bytes_that_are_not_text_is_unread(self) -> None:
        body = b"preamble\r\n" + multipart(self.B, [(upload_head("file", UPLOAD_NAME), bytes(range(256)))])
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())], body)
        self.assertIn("base64", json.loads(self.lines()[1])["body"])
        report = self.scan()
        self.assertIn("not_text", [u.reason for u in report.unread])
        self.assertIn(t.verdict(report), (t.EXIT_FOUND, t.EXIT_UNREAD))

    def test_a_missing_changed_moved_or_linked_upload_is_unread(self) -> None:
        cases = {
            "missing": lambda p: os.remove(p),
            "changed": lambda p: _append(p, b" and more"),
            "linked": lambda p: (os.rename(p, p + ".real"), os.symlink(os.path.basename(p) + ".real", p)),
        }
        for what, spoil in cases.items():
            with self.subTest(what):
                self.setUp()
                with R.Recorder(self.path) as rec:
                    self.record_upload(rec)
                spoil(os.path.join(self.dir, "requests.uploads", "1.2"))
                report = self.scan(self.path)
                self.assertEqual([r for r, _ in self.unread(report)], ["not_as_declared"], report.unread)
                self.assertIn("part 2", report.unread[0].detail)
                self.assertNotEqual(t.verdict(report), t.EXIT_CLEAN)

    def test_a_file_field_pointing_out_of_its_folder_is_unread(self) -> None:
        with R.Recorder(self.path) as rec:
            self.record_upload(rec)

        for elsewhere in ("../requests.jsonl", "requests.jsonl", "requests.uploads/../requests.jsonl", "requests.uploads/1.2/x",
                          "requests.uploads//1.2", "requests.uploads/1.1", "/etc/passwd", ""):
            def edit(doc):
                doc["body"]["multipart"][1]["file"] = elsewhere
                return doc
            self.rewrite(2, edit)
            report = self.scan(self.path)
            self.assertEqual([r for r, _ in self.unread(report)], ["not_as_declared"], elsewhere)
            self.assertIn("the upload's name is not <the recording's name>.uploads/1.2", report.unread[0].detail)


class TestNotAsDeclaredIsUnreadNeverClean(Base):
    def recorded(self, *texts: str) -> None:
        with R.Recorder(self.path) as rec:
            for text in texts:
                rec.record("POST", URL, JSON, chat(text))

    def check(self, edit_line: int, edit, words: str, found: bool = False) -> t.Report:
        self.rewrite(edit_line, edit)
        report = self.scan()
        self.assertIn("not_as_declared", [r for r, _ in self.unread(report)], report.to_dict())
        self.assertTrue(any(words in d for _, d in self.unread(report)), self.unread(report))
        self.assertEqual(t.verdict(report), t.EXIT_FOUND if found else t.EXIT_UNREAD)
        return report

    def test_a_body_edited_without_its_digest(self) -> None:
        self.recorded("hello", "world")

        def edit(doc):
            doc["body"]["text"] = doc["body"]["text"].replace("world", LABEL)
            return doc
        self.check(3, edit, "differ from its recorded sha256", found=True)  # the edit's value is still found

    def test_a_missing_line_breaks_the_numbering(self) -> None:
        self.recorded("one", "two", "three")
        lines = self.lines()
        with open(self.path, "wb") as f:
            f.write(b"\n".join(lines[:2] + lines[3:]))
        report = self.scan()
        self.assertEqual(self.unread(report), [("not_as_declared", "line 3: a request number out of order where 2 comes next")])

    def test_a_field_not_in_the_format(self) -> None:
        self.recorded("hello")
        self.check(2, lambda d: {**d, "note": LABEL}, "0 fields missing, 1 not in the format", found=True)

    def test_a_field_missing(self) -> None:
        self.recorded("hello")
        self.check(2, lambda d: {k: v for k, v in d.items() if k != "dropped_query"}, "1 fields missing, 0 not in")

    def test_another_version(self) -> None:
        self.recorded(LABEL)
        report = self.check(1, lambda d: {**d, "version": 1}, "a version this tripwire does not read (it reads version 2)",
                            found=True)
        self.assertEqual(len(report.unread), 1)  # one entry stands for the file
        self.assertFalse(any("read as a request recording" in n for n in report.notes))

    def test_a_last_line_cut_short(self) -> None:
        self.recorded("hello", LABEL)
        with open(self.path, "rb") as f:
            raw = f.read()
        with open(self.path, "wb") as f:
            f.write(raw[:-20])
        report = self.scan()
        self.assertEqual([r for r, _ in self.unread(report)], ["not_as_declared"])
        self.assertIn("line 3:", report.unread[0].detail)

    def test_a_line_that_is_not_utf8(self) -> None:
        self.recorded("hello")
        self.check(2, lambda d: json.dumps(d).encode().replace(b"hello", b"h\xe9llo"), "not UTF-8")

    def test_two_bodies_in_one(self) -> None:
        self.recorded("hello")

        def edit(doc):
            doc["body"]["base64"] = base64.b64encode(chat(LABEL)).decode()
            return doc
        # The line is not as the format declares, so its base64 is not decoded (nothing outside a body the recording
        # declares is, since the narrowed rebuild of 2026-12-19): unread.
        self.check(2, edit, "not exactly one of text, multipart and base64", found=False)

    def test_a_line_over_the_text_limit_is_unread_over_limit(self) -> None:
        self.recorded("short", "x" * 1200 + LABEL)
        with mock.patch.object(t, "MAX_TEXT_BYTES", 1000):
            report = self.scan()
        self.assertEqual([r for r, _ in self.unread(report)], ["over_limit"])
        self.assertIn("line 3:", report.unread[0].detail)
        self.assertNotIn("label", self.ids(report))  # past the first 1000 bytes: not searched, and said so

    def test_only_a_claim_makes_a_recording(self) -> None:
        with open(self.path, "w", encoding="utf-8") as f:
            f.write('{"format":"something.else","version":1}\n{"content":"' + LABEL + '"}\n')
        report = self.scan()
        self.assertFalse(any("read as a request recording" in n for n in report.notes))
        self.assertIn("label", self.ids(report))
        self.assertEqual(report.unread, [])

    def test_a_recording_of_no_request_is_no_file_read(self) -> None:
        R.Recorder(self.path).close()
        report = self.scan()
        self.assertEqual(report.files, 0)
        self.assertEqual(t.verdict(report), t.EXIT_UNREAD)


class TestRecorderRefusesAndFailsClosed(Base):
    def test_an_existing_recording_or_uploads_folder_is_refused(self) -> None:
        R.Recorder(self.path).close()
        with self.assertRaises(FileExistsError):
            R.Recorder(self.path)
        os.mkdir(os.path.join(self.dir, "other.uploads"))
        with self.assertRaises(FileExistsError):
            R.Recorder(os.path.join(self.dir, "other.jsonl"))

    def test_a_closed_recorder_refuses(self) -> None:
        rec = R.Recorder(self.path)
        rec.close()
        with self.assertRaises(R.RecordingError):
            rec.record("POST", URL, JSON, chat("hi"))

    def test_a_request_that_failed_to_record_leaves_its_number_unused(self) -> None:
        rec = R.Recorder(self.path)
        rec.record("POST", URL, JSON, chat("one"))
        with mock.patch.object(rec, "_write", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(R.RecordingError) as caught:
                rec.record("POST", URL, JSON, chat("two"))
        self.assertIn("not sent", str(caught.exception))
        self.assertEqual(rec.record("POST", URL, JSON, chat("three")), 3)
        self.assertEqual(rec.count, 2)
        rec.close()
        report = self.scan()  # the gap is named: the tripwire cannot tell a refused request from a lost line
        self.assertEqual(self.unread(report), [("not_as_declared", "line 3: a request number out of order where 2 comes next")])

    def test_a_client_of_another_library_is_refused_plainly(self) -> None:
        with R.Recorder(self.path) as rec, self.assertRaises(TypeError) as caught:
            rec.install(object())
        self.assertIn("httpx2 or httpx", str(caught.exception))



class TestPatchReview0351(Base):
    """The two pre-release reviews of v0.35.1 on the recorder and its reading (hunt-quality-264, 265, 268, 273, 275,
    276, 279)."""

    B = b"0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    STRONG, WEAK = "malignant-tumor-grade3", "omit3"

    def sealed(self, *texts: str) -> t.Sealed:
        return t.parse_sealed({"version": 1, "values": [{"id": f"v{i}", "text": x} for i, x in enumerate(texts)]})

    def test_a_text_body_or_text_part_in_utf16_with_no_mark_is_never_clean(self) -> None:
        # 265: UTF-16LE of ASCII is valid UTF-8 (with NUL bytes), so the recorder keeps it as text.
        for value in (self.STRONG, self.WEAK):
            body = f"The answer is {value} today.".encode("utf-16-le")
            for what in ("body", "part"):
                with self.subTest(value=value, what=what):
                    self.setUp()
                    with R.Recorder(self.path) as rec:
                        if what == "body":
                            rec.record("POST", URL, [("content-type", "application/json")], body)
                        else:
                            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())],
                                       multipart(self.B, [(b'Content-Disposition: form-data; name="prompt"', body)]))
                    doc = json.loads(self.lines()[1])["body"]
                    self.assertTrue("text" in doc or "text" in doc.get("multipart", [{}])[0], doc)
                    self.assertIn(t.verdict(t.scan([self.dir], self.sealed(value))), (t.EXIT_FOUND, t.EXIT_UNREAD))

    def test_an_upload_named_as_an_image_that_holds_text_is_read(self) -> None:
        # 264, through the recorder: an upload notes.png holding text.
        with R.Recorder(self.path) as rec:
            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())],
                       multipart(self.B, [(upload_head("file", "notes.png", "image/png"),
                                           f"step {self.WEAK} here".encode())]))
        self.assertEqual(t.verdict(t.scan([self.dir], self.sealed(self.WEAK))), t.EXIT_FOUND)

    def report_texts(self, sealed_path: str) -> str:
        import io
        out1, out2 = io.StringIO(), io.StringIO()
        t.main(["tripwire", "--sealed", sealed_path, self.dir], out=out1)
        t.main(["tripwire", "--json", "--sealed", sealed_path, self.dir], out=out2)
        return out1.getvalue() + out2.getvalue()

    def test_no_report_line_repeats_a_sealed_upload_name_or_recorded_string(self) -> None:
        # 273: a missing and a changed upload whose name is sealed, a request number, a version and a field name that
        # hold one. Each is unread; no line of either report holds the value.
        secret = "skip-step-3"
        sp = os.path.join(tempfile.mkdtemp(), "sealed.json")
        with open(sp, "w") as f:
            json.dump({"version": 1, "values": [{"id": "s", "text": secret}]}, f)
        name = f"{secret}.txt"

        def upload(rec: R.Recorder) -> None:
            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())],
                       multipart(self.B, [(upload_head("file", name), b"nothing")]))
        spoils = {"missing": lambda p: os.remove(p), "changed": lambda p: _append(p, b" more")}
        for what, spoil in spoils.items():
            with self.subTest(what=what):
                self.setUp()
                with R.Recorder(self.path) as rec:
                    upload(rec)
                spoil(os.path.join(self.dir, "requests.uploads", "1.1"))
                text = self.report_texts(sp)
                self.assertIn("not_as_declared", text)
                self.assertNotIn(secret, text)
        with self.subTest(what="a declared image type"):  # counted in the report by its type
            self.setUp()
            with R.Recorder(self.path) as rec:
                rec.record("POST", URL, [("content-type", f"image/{secret}")], bytes(range(256)) * 4)
            text = self.report_texts(sp)
            self.assertIn("tripwire: hit: ", text)
            self.assertNotIn(secret, text)
        edits = {"request number": lambda d: {**d, "request": secret},
                 "field name": lambda d: {**d, secret: 1},
                 "version": None}
        for what, edit in edits.items():
            with self.subTest(what=what):
                self.setUp()
                with R.Recorder(self.path) as rec:
                    rec.record("POST", URL, JSON, chat("hi"))
                if edit is None:
                    self.rewrite(1, lambda d: {**d, "version": secret})
                else:
                    self.rewrite(2, edit)
                text = self.report_texts(sp)
                self.assertIn("not_as_declared", text)
                self.assertNotIn(secret, text)

    def test_a_write_that_fails_leaves_no_part_of_its_line_behind(self) -> None:
        # 275: under a file-size limit the buffered writer kept the failed line and wrote it with the next one.
        import resource
        import signal
        rec = R.Recorder(self.path)
        rec.record("POST", URL, JSON, chat("one"))
        size = os.path.getsize(self.path)
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        old = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (size + 64, hard))
            with self.assertRaises(R.RecordingError):
                rec.record("POST", URL, JSON, chat("two " + "x" * 4096))
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
            signal.signal(signal.SIGXFSZ, old)
        self.assertEqual(os.path.getsize(self.path), size)
        rec.record("POST", URL, JSON, chat("three"))
        rec.close()
        lines = self.lines()
        self.assertEqual(len(lines), 4, lines)  # the header, one, three and the end
        self.assertNotIn(b"xxxx", b"".join(lines))
        self.assertEqual(self.unread(self.scan()), [("not_as_declared", "line 3: a request number out of order where 2 comes next")])

    def test_the_uploads_folder_is_made_at_once_private_and_never_followed(self) -> None:
        # 276 and 279: the recording 0o600, the uploads folder 0o700, made when the recorder is; a link put in its place
        # later is refused, not written through.
        rec = R.Recorder(self.path)
        uploads = os.path.join(self.dir, "requests.uploads")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.lstat(uploads).st_mode & 0o777, 0o700)
        elsewhere = tempfile.mkdtemp()
        os.rmdir(uploads)
        os.symlink(elsewhere, uploads)
        with self.assertRaises(R.RecordingError):
            rec.record("POST", URL, [("content-type", "multipart/form-data; boundary=" + self.B.decode())],
                       multipart(self.B, [(upload_head("file", "a.txt"), b"x")]))
        self.assertEqual(os.listdir(elsewhere), [])
        rec.close()
        other = os.path.join(self.dir, "linked.jsonl")
        os.symlink(elsewhere, os.path.join(self.dir, "linked.uploads"))
        with self.assertRaises(FileExistsError):
            R.Recorder(other)

    def test_a_query_name_is_a_credential_only_as_a_whole_word(self) -> None:
        # 279 and 268: keywords, author and max_tokens are kept; the credential names are dropped and counted.
        kept = {"keywords": self.STRONG, "author": "a", "max_tokens": "7", "tokens": "3"}
        dropped = {"api_key": "s1", "access_token": "s2", "X-Amz-Signature": "s3", "sig": "s4", "apiKey": "s5",
                   "client_secret": "s6", "key": "s7", "pwd": "s8", "jwt": "s9", "password1": "s10"}
        query = "&".join(f"{k}={v}" for k, v in {**kept, **dropped}.items())
        with R.Recorder(self.path) as rec:
            rec.record("GET", URL + "?" + query, [], b"")
        doc = json.loads(self.lines()[1])
        self.assertEqual(sorted(doc["dropped_query"]), sorted(dropped))
        for k, v in kept.items():
            self.assertIn(f"{k}={v}", doc["url"])
        report = t.scan([self.dir], self.sealed(self.STRONG))
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)
        self.assertTrue(any(f"the values of {len(dropped)} query parameters" in n for n in report.notes), report.notes)


if __name__ == "__main__":
    unittest.main()
