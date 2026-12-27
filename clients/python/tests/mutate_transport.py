"""The deletion check of the transport's exchange (src/plimsoll_client/_transport.py, from the point where a call
builds its request to the point where it hands the answer to the judge): takes away one behavior at a time (the mark
of a failure before anything is sent, the line that says a byte may have left, the read of an early refusal, what an
abort makes of a read, the end of input, the deadline), runs the transport's suites on a copy that lacks it, and
expects a suite to fail. A change the suites pass with is a behavior no test holds.

    tmp/py-client/bin/python clients/python/tests/mutate_transport.py

Run it with a Python that has h11 (make py-client builds one). It changes a copy of src/ in a temporary directory
and never the checkout. A change whose text is no longer in the file stops the run: the table is then out of date.
The suites it runs need no daemon."""
import h11  # noqa: F401  without it no suite imports and every change would read as caught
import os, shutil, subprocess, sys, tempfile

CLIENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # clients/python
SRC = os.path.join(CLIENT, "src")
SUITES = ["tests.test_transport_reader", "tests.test_raw_answers_transport", "tests.test_cancel", "tests.test_transport", "tests.test_network.Addresses"]
orig = open(os.path.join(SRC, "plimsoll_client", "_transport.py")).read()
# (what is taken away, [(old text, new text), ...])
M = [
 ("self-check not run", [("            exchange.self_check()\n", "")]),
 ("failed self-check unmarked", [('''raise TransportError(f"{e} (nothing was sent)", not_dispatched="environment") from None''', '''raise TransportError(f"{e} (nothing was sent)") from None''')]),
 ("unwritable request unmarked", [('''(nothing was sent)", not_dispatched="environment") from None

    def call''', '''(nothing was sent)") from None

    def call''')]),
 ("missing h11 unmarked", [('''install it (nothing was sent)",
            not_dispatched="environment",''', '''install it (nothing was sent)",''')]),
 ("h11 imported with the package", [("if TYPE_CHECKING:\n    from ._exchange import Answer, AnswerReader", "from ._exchange import Answer, AnswerReader")]),
 ("request built after the connect", [('''        request = self._request(exchange, method, request_id, dumps(body))
''', '''        payload = dumps(body)
'''), ('''                sent = True
                try:
                    sock.sendall(request)''', '''                request = self._request(exchange, method, request_id, payload)
                sent = True
                try:
                    sock.sendall(request)''')]),
 ("a cancelled handle joins", [('''        if cancel is not None and not cancel._join(ex):
            raise _canceled(method, sent=False)
''', '''        if cancel is not None:
            cancel._join(ex)
''')]),
 ("no check before the first byte", [('''                if ex.aborted or (cancel is not None and cancel.cancelled):
                    raise socket.timeout("the exchange was aborted before the request was sent")
''', '')]),
 ("sent set after the write", [('''                sent = True
                try:
                    sock.sendall(request)
                except (ConnectionError, ssl.SSLEOFError):  # over TLS, OpenSSL's word for the same end
                    # The daemon can answer before the whole body is sent (a refusal
                    # needs no payload) and close its end; its answer, which may say
                    # nothing ran, is read below instead of being lost to the write.
                    if ex.aborted:
                        raise
''', '''                try:
                    sock.sendall(request)
                except (ConnectionError, ssl.SSLEOFError):
                    if ex.aborted:
                        raise
                sent = True
''')]),
 ("early refusal lost to the write", [('''                except (ConnectionError, ssl.SSLEOFError):  # over TLS, OpenSSL's word for the same end
                    # The daemon can answer before the whole body is sent (a refusal
                    # needs no payload) and close its end; its answer, which may say
                    # nothing ran, is read below instead of being lost to the write.
                    if ex.aborted:
                        raise
''', '''                except (ConnectionError, ssl.SSLEOFError):
                    raise
''')]),
 ("a write cut by an abort read on", [('''                    if ex.aborted:
                        raise
                answer = _read''', '''                    pass
                answer = _read''')]),
 ("a refusal marked", [("                raise refusal.error(method) from None", '''                marked = refusal.error(method)
                marked.not_dispatched = "environment"
                raise marked from None''')]),
 ("cancel after sending marked", [('''                if cancel is not None and cancel.cancelled:
                    raise _canceled(method, sent) from None''', '''                if cancel is not None and cancel.cancelled:
                    raise _canceled(method, False) from None''')]),
 ("a cancel reported as a failure", [('''                if cancel is not None and cancel.cancelled:
                    raise _canceled(method, sent) from None
''', '')]),
 ("failure after sending marked", [('unsent = None if sent else "environment"', 'unsent = "environment"')]),
 ("failure before sending unmarked", [('unsent = None if sent else "environment"', 'unsent = None')]),
 ("the deadline's cut not a timeout", [("if fired.is_set() or isinstance(e, TimeoutError):", "if isinstance(e, TimeoutError) and not fired.is_set():")]),
 ("the timer never started", [("                timer.start()\n", "")]),
 ("an abort's end of input is the daemon's", [('''            if ex.aborted:
                raise socket.timeout("the exchange was cut short")
''', '')]),
 ("the end of input ends the wait quietly", [("            reader.end_of_input()\n", '''            raise socket.timeout("no more bytes")\n''')]),
 ("the end of input is an answer", [("            reader.end_of_input()\n", '''            return _exchange().Answer(200, ((b"content-type", b"application/json"),), b"{}")\n''')]),
 ("a passed deadline still reads", [('''        if remaining <= 0:
            raise socket.timeout("deadline passed")
''', '''        remaining = max(remaining, 30.0)
''')]),
 ("reads past the answer", [('''        answer = reader.feed(data)
        if answer is not None:
            return answer
''', '''        answer = reader.feed(data)
        if answer is not None:
            sock.settimeout(0.05)
            try:
                sock.recv(_CHUNK)
            except OSError:
                pass
            return answer
''')]),
 ("a larger body limit", [("    return _exchange().AnswerReader()", "    return _exchange().AnswerReader(max_body=(32 << 20) + 1)")]),
 ("the TLS socket not bound", [('''                if not ex.bind(sock):
                    raise OSError("the exchange was aborted before the TLS handshake")
''', '')]),
 ("an address given all the time", [("sock.settimeout(min(left, _CONNECT_TIMEOUT))", "sock.settimeout(left)")]),
 ("an address that never answers told as the call's timeout", [("if isinstance(e, socket.timeout) and left > _CONNECT_TIMEOUT:", "if False:")]),
 ("an address family the system lacks ends the call", [("            err = e\n            continue\n", "            raise\n")]),
 ("the exchange left with one address's share", [("            sock.settimeout(max(deadline - time.monotonic(), 0.001))\n            return sock\n", "            return sock\n")]),
 ("a timeout past what a thread can wait", [("min(timeout, threading.TIMEOUT_MAX)", "timeout")]),
 ("the socket left open", [('''            if sock is not None:
                sock.close()
''', '')]),
]
survived = []
with tempfile.TemporaryDirectory() as tmp:
    for name, edits in M:
        text = orig
        for old, new in edits:
            if old not in text:
                sys.exit(f"mutate_transport: {name}: this text is no longer in _transport.py: {old[:70]!r}")
            text = text.replace(old, new)
        copy = os.path.join(tmp, "src")
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(SRC, copy, ignore=shutil.ignore_patterns("__pycache__"))
        with open(os.path.join(copy, "plimsoll_client", "_transport.py"), "w") as f:
            f.write(text)
        env = dict(os.environ, PYTHONPATH=copy, PYTHONDONTWRITEBYTECODE="1")
        try:
            run = subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-m", "unittest", *SUITES], cwd=CLIENT, env=env, capture_output=True, text=True, timeout=600)
            failed = run.returncode != 0
            which = sorted({line.split(" ")[1] for line in run.stderr.splitlines() if line.startswith(("FAIL:", "ERROR:"))})
        except subprocess.TimeoutExpired:
            failed, which = True, ["(the suites did not end in 600 s)"]
        print(("caught   " if failed else "SURVIVED ") + f"{name}: {', '.join(which)[:200]}", flush=True)
        if not failed:
            survived.append(name)
print(f"{len(M)} changes, {len(survived)} survived" + (": " + "; ".join(survived) if survived else ""))
sys.exit(1 if survived else 0)
