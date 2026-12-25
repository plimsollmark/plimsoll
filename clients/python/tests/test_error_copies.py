"""Every error this package exports reaches the caller from another process, whole: a process
pool copies the error a worker raised (pickle), and one that cannot be copied breaks the pool
(``concurrent.futures``) or leaves the caller waiting for good (``multiprocessing.Pool``)."""

from __future__ import annotations

import ast
import importlib.util
import multiprocessing
import unittest
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Set

from plimsoll_client import SessionEndedError, errors
from tests import _error_copies

# Seconds a worker process may take to start and answer; only a failure waits this long.
WAIT = 30.0

# The modules with errors of their own that need a framework to import: their framework's suite
# (frameworks/) runs _error_copies.check over them.
IN_FRAMEWORK_SUITES = {"plimsoll_client.adk", "plimsoll_client.openai_sandbox", "plimsoll_client.pydantic_ai",
                       "plimsoll_client.verifiers_runtime"}


def ended() -> None:
    raise SessionEndedError("plimsoll: the session has ended (expired)", reason="expired", detail="lifetime", not_dispatched="request", http_status=400)


def healthy() -> int:
    return 7


class ErrorCopies(unittest.TestCase):
    def test_every_exported_error_survives_a_copy(self) -> None:
        checked, unread = [], []
        for name, module in _error_copies.modules():
            if module is None:
                unread.append(name)
                continue
            for cls in _error_copies.errors_of(module):
                _error_copies.check(self, cls)
                checked.append(cls)
        self.assertLessEqual({getattr(errors, n) for n in errors.__all__ if n.endswith("Error")}, set(checked))
        # A module this environment cannot import is read, not run: one that defines an error is checked elsewhere.
        define: Set[str] = set()
        for name in unread:
            tree = ast.parse(Path(importlib.util.find_spec(name).origin).read_text(encoding="utf-8"))  # type: ignore[union-attr,arg-type]
            if any(isinstance(n, ast.ClassDef) and n.name.endswith(("Error", "Exception")) for n in tree.body):
                define.add(name)
        self.assertLessEqual(define, IN_FRAMEWORK_SUITES, "have its framework's suite call _error_copies.check, then name it here")

    def check_ended(self, e: SessionEndedError) -> None:
        self.assertIs(type(e), SessionEndedError)
        self.assertEqual((str(e), e.reason, e.detail, e.not_dispatched, e.code, e.http_status),
                         ("plimsoll: the session has ended (expired)", "expired", "lifetime", "request", "failed_precondition", 400))

    def test_an_ended_session_leaves_a_process_pool_executor_working(self) -> None:
        with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("spawn")) as pool:
            with self.assertRaises(SessionEndedError) as cm:
                pool.submit(ended).result(WAIT)
            self.check_ended(cm.exception)
            self.assertEqual(pool.submit(healthy).result(WAIT), 7)

    def test_an_ended_session_reaches_the_caller_of_a_multiprocessing_pool(self) -> None:
        with multiprocessing.get_context("spawn").Pool(1) as pool:
            with self.assertRaises(SessionEndedError) as cm:
                pool.apply_async(ended).get(WAIT)
            self.check_ended(cm.exception)
            self.assertEqual(pool.apply_async(healthy).get(WAIT), 7)


if __name__ == "__main__":
    unittest.main()
