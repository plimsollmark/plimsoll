"""The request recorder under the real Anthropic SDK (httpx2): a message and a file upload sent through
``rec.install(DefaultHttpxClient())`` to a local fake service, then scanned by the tripwire. No call
leaves this machine."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest

import anthropic

from plimsoll_client import tripwire as t
from plimsoll_client.recorder import Recorder
from tests._recorder_kit import (API_KEY, LABEL, SEALED, UPLOAD_NAME, UPLOAD_TEXT, FakeService, check_exact,
                                 every_byte)


def answer(path: str):
    if path.endswith("/v1/files"):
        return {"id": "file_1", "type": "file", "filename": "f", "mime_type": "text/plain", "size_bytes": 1,
                "created_at": "2026-12-17T00:00:00Z", "downloadable": False}
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-test",
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


class TestAnthropicSDKRecorded(unittest.TestCase):
    def run_once(self, planted: bool):
        folder = tempfile.mkdtemp(prefix="recorder-anthropic-")
        path = os.path.join(folder, "requests.jsonl")
        prompt = f"Q1. The truth label is {LABEL}." if planted else "Q1. What is two plus two?"
        upload = (UPLOAD_NAME, UPLOAD_TEXT.encode(), "text/plain") if planted else ("notes.txt", b"plain", "text/plain")
        with FakeService(answer) as svc, Recorder(path) as rec:
            client = anthropic.Anthropic(api_key=API_KEY, base_url=svc.url, max_retries=0,
                                         http_client=rec.install(anthropic.DefaultHttpxClient()))
            client.messages.create(model="claude-test", max_tokens=8, messages=[{"role": "user", "content": prompt}])
            client.beta.files.upload(file=upload)

            async def async_call() -> None:
                aclient = anthropic.AsyncAnthropic(
                    api_key=API_KEY, base_url=svc.url, max_retries=0,
                    http_client=rec.install(anthropic.DefaultAsyncHttpxClient()))
                await aclient.messages.create(model="claude-test", max_tokens=8,
                                              messages=[{"role": "user", "content": "Q2. " + prompt}])
                await aclient.close()

            asyncio.run(async_call())
            client.close()
            received = list(svc.received)
            self.assertEqual(rec.count, 3)
        self.assertEqual([p for p, _, _ in received], ["/v1/messages", "/v1/files?beta=true", "/v1/messages"])
        self.assertTrue(received[1][2], "the upload reached the service after being recorded")
        return folder, path, t.scan([folder], SEALED)

    def test_a_planted_run_is_found_in_the_message_and_the_upload(self) -> None:
        folder, path, report = self.run_once(planted=True)
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)
        check_exact(self, report, path)
        mine = [h for h in report.hits if h.file.endswith("requests.jsonl")]
        where = {(h.sealed_id, h.location) for h in mine}
        # Request k is line k + 1 of the recording; an upload is read as a file of its own.
        for line, value in ((2, "label"), (4, "label"), (3, "upload-name")):
            self.assertTrue(any(i == value and loc.startswith(f"line {line}, column ") for i, loc in where), where)
        self.assertTrue(any(i == "upload-text" and loc.startswith("request 2 part 1 upload: line 1, column ")
                            for i, loc in where), where)
        self.assertTrue(os.path.isfile(os.path.join(folder, "requests.uploads", "2.1", UPLOAD_NAME)))

    def test_a_clean_run_is_clean_and_holds_no_credential(self) -> None:
        folder, path, report = self.run_once(planted=False)
        self.assertEqual(t.verdict(report), t.EXIT_CLEAN, report.to_dict())
        check_exact(self, report, path)
        self.assertNotIn(API_KEY.encode(), every_byte(folder))


if __name__ == "__main__":
    unittest.main()
