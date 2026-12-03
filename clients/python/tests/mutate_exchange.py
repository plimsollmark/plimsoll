"""The deletion check of the exchange (src/plimsoll_client/_exchange.py): takes away one behavior at a time (each
rule of the answer profile, a limit by one byte, a refusal's finality, the judge's binding, the request's own checks,
the self-check), runs the exchange's suite on a copy that lacks it, and expects the suite to fail. A change the
suite passes with is a behavior no test holds.

    tmp/py-client/bin/python clients/python/tests/mutate_exchange.py

Run it with a Python that has h11 (make py-client builds one). It changes a copy of src/ in a temporary directory
and never the checkout. A change whose text is no longer in the file stops the run: the table is then out of date."""
import os, shutil, subprocess, sys, tempfile

CLIENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # clients/python
SRC = os.path.join(CLIENT, "src")
orig = open(os.path.join(SRC, "plimsoll_client", "_exchange.py")).read()
# (what is taken away, [(old text, new text), ...])
M = [
 ("P1 gone", [('''            if self._raw >= self._raw_cap:
                self._refuse("P1", TOO_LARGE, f"more than {self._raw_cap} raw bytes")
''', ''), ("n = min(room, len(view) - at, self._raw_cap - self._raw)", "n = min(room, len(view) - at)")]),
 ("P2 gone", [("room = self._event_cap - self._pending", "room = 1 << 40")]),
 ("P2 off by one (>=)", [("if room <= 0:", "if room < 0:"), ("n = min(room, len(view) - at, self._raw_cap - self._raw)", "n = min(max(room, 1), len(view) - at, self._raw_cap - self._raw)")]),
 ("P3 gone", [('''                self._refuse("P3", MALFORMED, f"a {event.status_code} answer, which no request here asks for")''', "                pass")]),
 ("P4 gone", [('if head.http_version != b"1.1":', "if False:")]),
 ("P10 gone", [("if head.status_code in _BODILESS:", "if False:")]),
 ("P5 gone", [("if len(lengths) + len(codings) != 1:", "if False:")]),
 ("P5 neither allowed", [("if len(lengths) + len(codings) != 1:", "if len(lengths) + len(codings) > 1:")]),
 ("P5 both allowed", [("if len(lengths) + len(codings) != 1:", "if len(lengths) + len(codings) < 1:")]),
 ("P6 gone", [("if int(stated) > self._max_body:", "if False:")]),
 ("P6 off by one", [("if int(stated) > self._max_body:", "if int(stated) > self._max_body + 1:")]),
 ("P7 gone", [("if self._size > self._max_body:", "if False:")]),
 ("P7 off by one", [("if self._size > self._max_body:", "if self._size > self._max_body + 1:")]),
 ("P8 gone", [("if len(event.headers):", "if False:")]),
 ("P9 gone", [("if at < len(view) or unparsed:", "if False:")]),
 ("P9 only unfed", [("if at < len(view) or unparsed:", "if at < len(view):")]),
 ("P9 only unparsed", [("if at < len(view) or unparsed:", "if unparsed:")]),
 ("P11 gone", [('''        self._refuse("P11", CUT_SHORT, f"the connection ended {where}")''', "        return None  # type: ignore")]),
 ("P12 gone", [('if n == b"content-encoding" and any(', 'if False and any(')]),
 ("refusal not final", [('''        if self._refusal is not None:
            raise self._refusal
''', '')]),
 ("answer twice", [('''        if self._answered:
            raise RuntimeError("AnswerReader: the answer was returned already; a reader reads one answer")
''', '')]),
 ("body as a list of pieces", [("self._body = bytearray()\n        self._size", "self._body = []  # type: ignore\n        self._size"), ("self._body += event.data", "self._body.append(bytes(event.data))"), ("body, self._body = bytes(self._body), bytearray()", "body, self._body = b''.join(self._body), []")]),
 ("limit not passed to h11", [("h11.Connection(h11.CLIENT, max_incomplete_event_size=max_incomplete_event)", "h11.Connection(h11.CLIENT)")]),
 ("detail not cut", [("detail[:200]", "detail")]),
 ("refusal marked", [('''return MalformedResponseError(f"plimsoll: {method}: the daemon's answer is not one''', '''return MalformedResponseError(not_dispatched="environment", message=f"plimsoll: {method}: the daemon's answer is not one''')]),
 ("judge: unbound believed", [("bound = answer.values(REQUEST_ID_HEADER) == [request_id]", "bound = request_id in answer.values(REQUEST_ID_HEADER)")]),
 ("judge: bound always", [("bound = answer.values(REQUEST_ID_HEADER) == [request_id]", "bound = True")]),
 ("judge: content type unchecked", [('if ctype != "application/json":', "if False:")]),
 ("judge: mark dropped", [('mark=", ".join(marks) if marks else None', "mark=None")]),
 ("request: own checks gone", [("_VISIBLE = re.compile(r\"[\\x21-\\x7e]+\")", "_VISIBLE = re.compile(r\"(?s).+\")")]),
 ("request: id unchecked", [("not _REQUEST_ID.fullmatch(request_id)", "False")]),
 ("request: h11's error kept", [("        head = None\n    if head is None or rest is None or end is None:", "        raise RequestRefused('plimsoll: the request cannot be written as HTTP/1.1') from None\n    if head is None or rest is None or end is None:")]),
 ("request: token header always", [("if token is not None:\n        headers.append", "if True:\n        headers.append")]),
 ("host: port always", [("if port is None or port == (443 if https else 80):", "if port is None:")]),
 ("host: zone kept", [('name = name.partition("%")[0]', "pass")]),
 ("self-check: nothing compared", [("if got != (verdict, status, digest):", "if False:")]),
 ("self-check: not kept", [("            _check_done = True\n", "")]),
 ("self-check: a raise passes", [('got = (f"{type(e).__name__} raised", 0, "")', "got = (verdict, status, digest)")]),
]
survived = []
with tempfile.TemporaryDirectory() as tmp:
    for name, edits in M:
        text = orig
        for old, new in edits:
            if old not in text:
                sys.exit(f"mutate_exchange: {name}: this text is no longer in _exchange.py: {old[:70]!r}")
            text = text.replace(old, new)
        copy = os.path.join(tmp, "src")
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(SRC, copy, ignore=shutil.ignore_patterns("__pycache__"))
        with open(os.path.join(copy, "plimsoll_client", "_exchange.py"), "w") as f:
            f.write(text)
        env = dict(os.environ, PYTHONPATH=copy, PYTHONDONTWRITEBYTECODE="1", PLIMSOLL_EXCHANGE_ROUNDS="1500")
        try:
            run = subprocess.run([sys.executable, "-B", "-m", "unittest", "tests.test_exchange"], cwd=CLIENT, env=env, capture_output=True, text=True, timeout=300)
            failed = run.returncode != 0
            which = sorted({line.split(" ")[1] for line in run.stderr.splitlines() if line.startswith(("FAIL:", "ERROR:"))})
        except subprocess.TimeoutExpired:
            failed, which = True, ["(the suite did not end in 300 s)"]
        print(("caught   " if failed else "SURVIVED ") + f"{name}: {', '.join(which)[:200]}", flush=True)
        if not failed:
            survived.append(name)
print(f"{len(M)} changes, {len(survived)} survived" + (": " + "; ".join(survived) if survived else ""))
sys.exit(1 if survived else 0)
