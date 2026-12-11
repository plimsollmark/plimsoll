"""A stand-in daemon for the ten daemon tests of test_execution.py, so they run with only h11.

Idiom check (playbook question four). A Python SDK is usually tested without its server in one
of three forms: a mock transport that replaces the client's HTTP layer (httpx's MockTransport,
botocore's Stubber), recorded answers replayed (VCR-style cassettes), or a small HTTP server
started inside the test process (pytest-httpserver, a ``http.server`` thread). This is the third.
A mock transport would skip this client's own reader of answers (``_exchange``, h11 over a
socket) and its checks, which are what these tests exercise; a recording would be one daemon's
bytes, and the record digests depend on the request. The stand-in speaks real HTTP/1.1 and Connect
JSON on a loopback port, and its answers carry real run records.

It is not a second implementation of the daemon. It implements Describe, and Run for a project,
as the six daemons these tests use answer them (internal/clientsuite/daemons.go: auth, scripted,
wasm, tool-echo, grant-echo, grant-echo-guard). Anything else (another procedure, another kind of
run, another protocol number, a software rule, a marker in the code, a body over 1 MiB) is
refused loudly with a 501 that names the stand-in, never answered with a guess.

The digests are computed here, from the written rule (docs/run-records.md), and not with the
client's own functions: a stand-in that used them would make the client's checks agree with
themselves. tests/test_standin.py holds this module to the Go-computed vectors in
record/testdata/golden.json, so an error in either side fails there.

What it leaves to the real daemon, and those tests keep skipping without one: the wasm provider's
real runs, TLS, sessions, replays, tampering and every other suite of the Go-driven run.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

PROTOCOL = 9
RECORD_VERSION = 6
TOKEN = "stand-in-token"
PROFILE = "echo-api"
PROFILE_ALLOW = ("GET /v1/lights/*", "POST /v1/lights/*/on")
SCRIPTED_SOFTWARE = "oci-manifest:linux/amd64@sha256:" + "5c" * 32
TIERS = ("none", "process", "container", "kernel", "vm")
MAX_BODY = 1 << 20
SERVICE = "/plimsoll.v1.SandboxService/"

# NotDispatchedReason numbers (proto/plimsoll/v1), by the word the client reads.
_REASON = {"request": 1, "permission": 2, "protocol": 3, "unsupported": 4, "isolation": 5, "capacity": 6, "environment": 7}


class _Enc:
    """The length-prefixed encoding every digest is taken over (docs/run-records.md)."""

    def __init__(self, domain: str) -> None:
        self._h = hashlib.sha256()
        self._value(domain.encode())

    def _value(self, b: bytes) -> None:
        self._h.update(struct.pack(">Q", len(b)))
        self._h.update(b)

    def raw(self, name: str, v: bytes) -> None:
        self._value(name.encode())
        self._value(v)

    def text(self, name: str, v: str) -> None:
        self.raw(name, v.encode())

    def num(self, name: str, v: int) -> None:
        self.text(name, "%d" % v)

    def flag(self, name: str, v: bool) -> None:
        self.text(name, "true" if v else "false")

    def done(self) -> str:
        return self._h.hexdigest()


def request_digest(req: Dict[str, Any]) -> str:
    """The digest of a project Run request (record.RunRequestDigest), from its JSON form."""
    protocol = int(req.get("protocol", 0))
    if protocol < 2:
        raise Refused("a request under the first request domain")
    e = _Enc("plimsoll.run-request.v3" if protocol >= 9 else "plimsoll.run-request.v2")
    e.num("protocol", protocol)
    e.text("minimum_isolation", req.get("minimumIsolation", ""))
    e.num("timeout_ms", int(req.get("timeoutMs", 0)))
    e.text("software_mode", "")
    e.num("software_identities", 0)
    p = req["project"]
    e.text("kind", "project")
    e.text("grant_profile", p.get("grantProfile", ""))
    files = p.get("files", [])
    e.num("files", len(files))
    for f in files:
        e.text("file_path", f.get("path", ""))
        e.text("file_content", f.get("content", ""))
    steps = p.get("steps", [])
    e.num("steps", len(steps))
    for s in steps:
        e.text("step_command", s)
    artifacts = p.get("artifacts", [])
    e.num("artifacts", len(artifacts))
    for a in artifacts:
        e.text("artifact_path", a)
    return e.done()


def _bytes(v: Optional[str]) -> bytes:
    return base64.b64decode(v) if v else b""


def result_digest(resp: Dict[str, Any]) -> str:
    """The digest of a project RunResponse (record.ResultDigestFor, version 6), from its JSON form."""
    p = resp["project"]
    e = _Enc("plimsoll.run-result.v2")
    e.text("kind", "project")
    e.num("outcome", {"PROJECT_OUTCOME_COMPLETED": 1, "PROJECT_OUTCOME_SETUP_FAILED": 2, "PROJECT_OUTCOME_TIMED_OUT": 3}[p["outcome"]])
    e.text("outcome_detail", p.get("outcomeDetail", ""))
    e.flag("artifacts_truncated", p.get("artifactsTruncated", False))
    steps = p.get("steps", [])
    e.num("steps", len(steps))
    for s in steps:
        e.text("step_command", s.get("command", ""))
        e.num("step_exit_code", int(s.get("exitCode", 0)))
        e.flag("step_timed_out", s.get("timedOut", False))
        e.raw("step_stdout", _bytes(s.get("stdout")))
        e.raw("step_stderr", _bytes(s.get("stderr")))
        e.flag("step_stdout_truncated", s.get("stdoutTruncated", False))
        e.flag("step_stderr_truncated", s.get("stderrTruncated", False))
    artifacts = p.get("artifacts", [])
    e.num("artifacts", len(artifacts))
    for a in artifacts:
        e.text("artifact_path", a.get("path", ""))
        e.raw("artifact_content", _bytes(a.get("content")))
    return e.done()


_RECORD_FIELDS = ("request_sha256", "result_sha256", "unanswered", "provider", "isolation", "isolation_qualification", "environment", "policy",
                  "software_identity", "software_rule_id", "instance", "warm", "daemon_version", "started_unix_ms", "ended_unix_ms",
                  "session", "sequence", "previous_sha256")
_RECORD_NUMBERS = ("started_unix_ms", "ended_unix_ms", "sequence")


def record_digest(r: Dict[str, Any]) -> str:
    """A version 6 record's own digest (record.Digest); ``r`` holds its fields by their snake_case names."""
    e = _Enc("plimsoll.run-record.v%d" % RECORD_VERSION)
    for name in _RECORD_FIELDS:
        if name in _RECORD_NUMBERS:
            e.num(name, int(r.get(name, 0)))
        elif name == "warm":
            e.flag(name, bool(r.get(name, False)))
        else:
            e.text(name, r.get(name, ""))
    return e.done()


class Refused(Exception):
    """A request this stand-in does not implement; the answer is a 501 that says so."""


class Spec:
    """One daemon of the table, as the Go driver serves it."""

    def __init__(self, provider: str, isolation: str, *, project: bool = True, grants: bool = False, token: bool = False,
                 environment: str = "", software: str = "", policy: str = "", max_timeout_ms: int = 300_000, run: str = "echo") -> None:
        self.provider, self.isolation, self.project, self.grants, self.token = provider, isolation, project, grants, token
        self.environment, self.software, self.policy, self.max_timeout_ms, self.run = environment, software, policy, max_timeout_ms, run


SPECS = {
    "wasm": Spec("wasm", "process", project=False),
    "auth": Spec("wasm", "process", project=False, token=True),
    "scripted": Spec("scripted", "container", environment="scripted-image:sha256:0001", software=SCRIPTED_SOFTWARE,
                     policy="scripted-policy:sha256:00", max_timeout_ms=60_000, run="scripted"),
    "tool-echo": Spec("project-echo", "container", environment="echo-image:sha256:0002"),
    "grant-echo": Spec("docker", "container", grants=True, token=True, environment="echo-image:sha256:0002"),
    "grant-echo-guard": Spec("e2b", "container", grants=True, token=True, environment="echo-image:sha256:0002"),
}

# The environment variables of the Go driver this stand-in answers, and the daemon each names.
VARIABLES = {
    "PLIMSOLL_WASM_URL": ("wasm", "url"), "PLIMSOLL_AUTH_URL": ("auth", "url"), "PLIMSOLL_SCRIPTED_URL": ("scripted", "url"),
    "PLIMSOLL_TOOL_ECHO_URL": ("tool-echo", "url"), "PLIMSOLL_GRANT_ECHO_URL": ("grant-echo", "url"),
    "PLIMSOLL_GRANT_ECHO_TOKEN": ("grant-echo", "token"), "PLIMSOLL_GRANT_ECHO_GUARD_URL": ("grant-echo-guard", "url"),
    "PLIMSOLL_GRANT_ECHO_GUARD_TOKEN": ("grant-echo-guard", "token"),
}


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _languages() -> List[str]:
    return ["python", "javascript"]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    spec: Spec

    def log_message(self, *_: Any) -> None:  # a test's output is its own
        pass

    def _send(self, status: int, body: Dict[str, Any], mark: str = "") -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Plimsoll-Request-Id", self.headers.get("Plimsoll-Request-Id", ""))
        if mark:
            self.send_header("Plimsoll-Not-Dispatched", mark)
        self.end_headers()
        self.wfile.write(raw)

    def _refuse(self, status: int, code: str, message: str, mark: str = "", detail: bool = False) -> None:
        body: Dict[str, Any] = {"code": code, "message": message}
        if mark and detail:
            body["details"] = [{"type": "plimsoll.v1.NotDispatched", "value": _b64(bytes([0x08, _REASON[mark]])).rstrip("=")}]
        self._send(status, body, mark)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > MAX_BODY:
            self.close_connection = True
            return self._refuse(501, "unimplemented", f"stand-in daemon: a body over {MAX_BODY} bytes is not implemented")
        body = self.rfile.read(length)
        spec = self.spec
        if spec.token and self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self._refuse(401, "unauthenticated", "missing or invalid token", mark="permission")
        if self.path == SERVICE + "Describe":
            return self._send(200, self._describe())
        try:
            if self.path != SERVICE + "Run":
                raise Refused(f"the procedure {self.path} is not implemented")
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json" or self.headers.get("Connect-Protocol-Version") != "1":
                raise Refused("only Connect unary JSON is implemented")
            self._run(json.loads(body))
        except Refused as r:
            self._refuse(501, "unimplemented", f"stand-in daemon: {r}")

    def _describe(self) -> Dict[str, Any]:
        s = self.spec
        out: Dict[str, Any] = {"sandbox": s.provider, "isolation": s.isolation, "protocol": PROTOCOL, "supportsProject": s.project}
        if s.grants:
            out["supportsProjectGrants"] = True
        if s.project:
            env: Dict[str, Any] = {"maxTimeoutMs": s.max_timeout_ms, "languages": _languages()}
            if s.environment:
                env["identity"] = s.environment
            if s.software:
                env["softwareIdentity"] = s.software
            out["projectEnvironment"] = env
        if s.policy:
            out["policy"] = s.policy
        return out

    def _run(self, req: Dict[str, Any]) -> None:
        s = self.spec
        if req.get("protocol") != PROTOCOL:
            raise Refused(f"protocol {req.get('protocol')!r} is not implemented (only {PROTOCOL})")
        unknown = set(req) - {"protocol", "minimumIsolation", "timeoutMs", "project", "traceId"}
        if unknown or "project" not in req:
            raise Refused(f"a request holding {sorted(unknown) or 'no project'} is not implemented; only a project run is")
        project = req["project"]
        if set(project) - {"files", "steps", "artifacts", "grantProfile"}:
            raise Refused("a project with a field beyond files, steps, artifacts and grantProfile is not implemented")
        if not s.project:
            return self._refuse(501, "unimplemented", "this provider runs no projects", mark="unsupported", detail=True)
        floor = req.get("minimumIsolation", "")
        if floor and TIERS.index(floor) > TIERS.index(s.isolation):
            return self._refuse(412, "failed_precondition", f"the provider's tier {s.isolation} is below the floor {floor}", mark="isolation", detail=True)
        profile = project.get("grantProfile", "")
        if profile:
            if not s.grants:
                return self._refuse(501, "unimplemented", "this provider cannot give a project run a grant", mark="unsupported", detail=True)
            if profile != PROFILE:
                return self._refuse(403, "permission_denied", f"grant profile {profile!r} is not served", mark="permission", detail=True)
        files = {f["path"]: f.get("content", "") for f in project.get("files", [])}
        if any("ECHO:" in c for c in files.values()):
            raise Refused("an ECHO: marker in a file is not implemented")
        steps = project.get("steps", [])
        started = int(time.time() * 1000)
        if s.run == "scripted":
            pr = self._scripted(files, steps, project.get("artifacts", []))
        else:
            plan: Dict[str, Any] = {"files": files, "steps": steps, "timeout_s": req.get("timeoutMs", 0) / 1000}
            if profile:
                plan["grant"] = {"allow": list(PROFILE_ALLOW)}
            pr = {"steps": [{"command": " && ".join(steps), "stdout": _b64(json.dumps(plan, separators=(",", ":")).encode()), "durationMs": "1"}],
                  "outcome": "PROJECT_OUTCOME_COMPLETED"}
        resp: Dict[str, Any] = {"sandbox": s.provider, "isolation": s.isolation, "durationMs": "1", "project": pr}
        if s.environment:
            resp["environment"] = s.environment
        if s.software:
            resp["softwareIdentity"] = s.software
        record = {"request_sha256": request_digest(req), "result_sha256": result_digest(resp), "provider": s.provider, "isolation": s.isolation,
                  "environment": s.environment, "policy": s.policy, "software_identity": s.software,
                  "started_unix_ms": started, "ended_unix_ms": max(started, int(time.time() * 1000))}
        resp["record"] = {
            "version": RECORD_VERSION, "requestSha256": record["request_sha256"], "resultSha256": record["result_sha256"],
            "provider": s.provider, "isolation": s.isolation, "environment": s.environment, "policy": s.policy,
            "softwareIdentity": s.software, "startedUnixMs": str(record["started_unix_ms"]), "endedUnixMs": str(record["ended_unix_ms"]),
            "sequence": "0", "recordSha256": record_digest(record),
        }
        self._send(200, resp)

    @staticmethod
    def _scripted(files: Dict[str, str], steps: List[str], artifacts: List[str]) -> Dict[str, Any]:
        # The scripted provider runs nothing: step i says "i\n" on stdout, bytes that are not UTF-8 on stderr and exits i.
        out: Dict[str, Any] = {"steps": [], "outcome": "PROJECT_OUTCOME_COMPLETED"}
        for i, step in enumerate(steps):
            s: Dict[str, Any] = {"command": step, "stdout": _b64(b"%d\n" % i), "stderr": _b64(b"\x00\xff"), "durationMs": "1"}
            if i:
                s["exitCode"] = i
            out["steps"].append(s)
        for a in artifacts:
            if a in files:
                out.setdefault("artifacts", []).append({"path": a, "content": _b64(files[a].encode() + b"\x00\xff")})
        return out


class Daemon:
    """One stand-in on a loopback port, started and stopped by whoever holds it."""

    def __init__(self, name: str) -> None:
        handler = type("Handler", (_Handler,), {"spec": SPECS[name]})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.url = "http://127.0.0.1:%d" % self._server.server_address[1]
        self.token = TOKEN

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)


class Fleet:
    """The stand-ins a test module needs, each started on first use and all stopped together."""

    def __init__(self) -> None:
        self._daemons: Dict[str, Daemon] = {}
        self._lock = threading.Lock()

    def value(self, variable: str) -> Optional[str]:
        """What the Go driver's variable would hold, or None when no stand-in answers for it."""
        if variable not in VARIABLES:
            return None
        name, which = VARIABLES[variable]
        with self._lock:
            if name not in self._daemons:
                self._daemons[name] = Daemon(name)
            d = self._daemons[name]
        return d.url if which == "url" else d.token

    def stop(self) -> None:
        with self._lock:
            daemons, self._daemons = list(self._daemons.values()), {}
        for d in daemons:
            d.stop()
