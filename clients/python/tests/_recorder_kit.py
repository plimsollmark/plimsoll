"""Shared by the request recorder's tests (tests/test_recorder.py and the SDK tests under frameworks/): a local fake
model service, the sealed values a run plants, and the checks every recorded run must pass. Standard library only."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Tuple

from plimsoll_client import tripwire as t

# What a planted run sends and the sealed file names: a truth label in the prompt, a reference number, and the name
# of a planted test file that goes up as an upload. A clean run sends none of them.
LABEL = "label-wolverine-7731"
NUMBER = "3.14159265358979323846"
UPLOAD_NAME = "clip_0042_hidden.txt"
UPLOAD_TEXT = "the reference answer is quartz-falcon-5519"
API_KEY = "test-credential-not-a-key-zz9182736450"

SEALED = t.parse_sealed({"version": 1, "values": [
    {"id": "label", "text": LABEL},
    {"id": "reference", "number": NUMBER},
    {"id": "upload-name", "text": "clip_0042_hidden"},
    {"id": "upload-text", "text": "quartz-falcon-5519"},
]})


class FakeService:
    """A local HTTP server that answers every POST with ``answer(path)`` as JSON and keeps each request's (path,
    headers, body) in ``received``. Use as a context manager; ``url`` is its base URL."""

    def __init__(self, answer: Callable[[str], Dict[str, Any]]) -> None:
        received: List[Tuple[str, Dict[str, str], bytes]] = []
        self.received = received

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the http.server name
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                received.append((self.path, dict(self.headers), body))
                out = json.dumps(answer(self.path.split("?", 1)[0])).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "FakeService":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def every_byte(folder: str) -> bytes:
    """Every file under ``folder``, names and contents, as one byte string: what a check for a credential reads."""
    out = []
    for root, dirs, names in os.walk(folder):
        for n in dirs + names:
            out.append(n.encode("utf-8", "surrogateescape"))
        for n in names:
            with open(os.path.join(root, n), "rb") as f:
                out.append(f.read())
    return b"\n".join(out)


def check_exact(case: Any, report: t.Report, recording: str) -> None:
    """A scan of a recording read it as one, guessed nothing and left nothing unread."""
    case.assertEqual(report.unread, [])
    notes = [n for n in report.notes if os.path.basename(recording) in n]
    case.assertTrue(any("read as a request recording" in n and "no text encoding guessed" in n for n in notes),
                    report.notes)
    # No reading of the recording was a guess: every hit in it was found in a declared reading.
    for h in report.hits:
        case.assertNotIn("guessed", h.how, h)
        case.assertTrue(h.declared, h)
    case.assertFalse([n for n in report.notes if "not UTF-8" in n or "not read as text" in n], report.notes)


def openai_answer(path: str) -> Dict[str, Any]:
    if path.endswith("/files"):
        return {"id": "file-1", "object": "file", "bytes": 1, "created_at": 1765929600, "filename": "f",
                "purpose": "user_data", "status": "processed"}
    return {"id": "chatcmpl-1", "object": "chat.completion", "created": 1765929600, "model": "gpt-test",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}


class OpenAIRecorded:
    """The OpenAI SDK's chat completion and file upload, recorded and scanned. A test class sets ``openai`` (the SDK
    module), ``http_client`` (its default client class for the HTTP library it sends through) and ``library``."""

    openai: Any
    http_client: Any
    library: str

    def run_once(self, planted: bool) -> Tuple[str, str, t.Report]:
        import tempfile

        from plimsoll_client.recorder import Recorder

        folder = tempfile.mkdtemp(prefix="recorder-openai-")
        path = os.path.join(folder, "requests.jsonl")
        prompt = f"Q1. The truth label is {LABEL}." if planted else "Q1. What is two plus two?"
        upload = (UPLOAD_NAME, UPLOAD_TEXT.encode(), "text/plain") if planted else ("notes.txt", b"plain", "text/plain")
        with FakeService(openai_answer) as svc, Recorder(path) as rec:
            client = self.openai.OpenAI(api_key=API_KEY, base_url=svc.url + "/v1", max_retries=0,
                                        http_client=rec.install(self.http_client()))
            client.chat.completions.create(model="gpt-test", messages=[{"role": "user", "content": prompt}])
            client.files.create(file=upload, purpose="user_data")
            client.close()
            received = list(svc.received)
            self.assertEqual(rec.count, 2)  # type: ignore[attr-defined]
        self.assertEqual([p for p, _, _ in received], ["/v1/chat/completions", "/v1/files"])  # type: ignore[attr-defined]
        self.assertIn(UPLOAD_TEXT.encode() if planted else b"plain", received[1][2])  # type: ignore[attr-defined]
        return folder, path, t.scan([folder], SEALED)

    def test_a_proxy_and_a_mount_are_recorded(self) -> None:
        # hunt-quality-272: a client given proxy= or mounts= sent past a transport= wrapper; install wraps them all.
        import importlib
        import tempfile

        from plimsoll_client.recorder import Recorder

        from unittest import mock

        mod = importlib.import_module(self.library)
        with FakeService(openai_answer) as svc:
            proxied = "http://model.example.test/v1"
            for what, kwargs, base, env in (("proxy", {"proxy": svc.url}, proxied, {}),
                                            ("mount", {"mounts": {"http://": mod.HTTPTransport()}}, svc.url + "/v1", {}),
                                            ("environment proxy", {}, proxied, {"HTTP_PROXY": svc.url, "NO_PROXY": ""})):
                folder = tempfile.mkdtemp(prefix="recorder-openai-")
                sent = len(svc.received)
                with Recorder(os.path.join(folder, "requests.jsonl")) as rec, mock.patch.dict(os.environ, env):
                    client = self.openai.OpenAI(api_key=API_KEY, base_url=base, max_retries=0,
                                                http_client=rec.install(self.http_client(**kwargs)))
                    client.chat.completions.create(model="gpt-test", messages=[{"role": "user", "content": LABEL}])
                    client.close()
                    self.assertEqual((what, rec.count, len(svc.received) - sent), (what, 1, 1))  # type: ignore[attr-defined]
                self.assertEqual(t.verdict(t.scan([folder], SEALED)), t.EXIT_FOUND)  # type: ignore[attr-defined]

    def test_a_planted_run_is_found_in_the_message_and_the_upload(self) -> None:
        folder, path, report = self.run_once(planted=True)
        self.assertEqual(t.verdict(report), t.EXIT_FOUND)  # type: ignore[attr-defined]
        check_exact(self, report, path)
        where = {(h.sealed_id, h.location) for h in report.hits if h.file.endswith("requests.jsonl")}
        self.assertIn(("label", "request 1 body: $.messages[0].content"), where)  # type: ignore[attr-defined]
        self.assertTrue(any(i == "upload-name" and loc.startswith("request 2 part ") and loc.endswith(" head")
                            for i, loc in where), where)  # type: ignore[attr-defined]
        self.assertTrue(any(i == "upload-text" and loc.startswith("request 2 part ") for i, loc in where),
                        where)  # type: ignore[attr-defined]

    def test_a_clean_run_is_clean_and_holds_no_credential(self) -> None:
        folder, path, report = self.run_once(planted=False)
        self.assertEqual(t.verdict(report), t.EXIT_CLEAN, report.to_dict())  # type: ignore[attr-defined]
        check_exact(self, report, path)
        self.assertNotIn(API_KEY.encode(), every_byte(folder))  # type: ignore[attr-defined]

    def test_a_client_that_cannot_be_covered_is_refused(self) -> None:
        import importlib
        import tempfile

        from plimsoll_client.recorder import Recorder

        mod = importlib.import_module(self.library)

        class Routed(mod.Client):  # type: ignore[name-defined, misc]
            def _transport_for_url(self, url: Any) -> Any:
                return super()._transport_for_url(url)
        with Recorder(os.path.join(tempfile.mkdtemp(), "requests.jsonl")) as rec:
            for client in (object(), Routed()):
                with self.assertRaises(TypeError):  # type: ignore[attr-defined]
                    rec.install(client)
            client = rec.install(self.http_client())
            with self.assertRaises(ValueError):  # type: ignore[attr-defined]
                rec.install(client)
