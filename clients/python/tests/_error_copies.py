"""Whether an exception class of this package survives a copy to another process (pickle), whole.

:func:`check` builds one error of the class through its own constructor, every parameter it names
filled in, and compares what a copy holds with what the error held. The suite of the core package
(test_error_copies.py) and those of the adapters whose module needs a framework call it."""

from __future__ import annotations

import copy
import importlib
import inspect
import pickle
import pkgutil
import unittest
from types import ModuleType
from typing import Any, Dict, Iterator, List, Optional, Tuple, Type

import plimsoll_client
from plimsoll_client import PlimsollError, ProjectResult, RunRecord, SessionEndedError, retry_on

RECORD = RunRecord(**{name: f"the {name}" for name in inspect.signature(RunRecord).parameters})
RESULT = ProjectResult(**{name: f"the {name}" for name in inspect.signature(ProjectResult).parameters})

# A value for each parameter whose type its constructor reads; every other one gets a text naming it.
VALUES: Dict[str, Any] = {
    "not_dispatched": "capacity",  # the one mark that keeps capacity_limit and retry_after
    "http_status": 503,
    "unanswered": {"record": {"sequence": "1"}},
    "answer_not_bound": True,
    "retry_after": 1.5,
    "execution": RESULT,
    "result": RESULT,
    "record": RECORD,
    "labels": {"plimsoll.isolation": "kernel"},
    "command": ("sh", "-lc", "true"),
    "timeout_s": 2.5,
    "error": SessionEndedError("over", reason="expired", not_dispatched="request"),
    "call_error": SessionEndedError("over", reason="expired", not_dispatched="request"),
}


def modules() -> Iterator[Tuple[str, Optional[ModuleType]]]:
    """Every public module of the package by name, None for one whose framework is not installed here."""
    yield "plimsoll_client", plimsoll_client
    for m in pkgutil.iter_modules(plimsoll_client.__path__):
        if m.ispkg or m.name.startswith("_"):
            continue
        name = "plimsoll_client." + m.name
        try:
            yield name, importlib.import_module(name)
        except ImportError:
            yield name, None


def errors_of(module: ModuleType) -> List[Type[BaseException]]:
    """The public exception classes ``module`` defines."""
    return [c for n, c in vars(module).items()
            if isinstance(c, type) and issubclass(c, BaseException) and c.__module__ == module.__name__ and not n.startswith("_")]


def build(cls: Type[BaseException]) -> BaseException:
    """An error of ``cls`` with every parameter its constructor names (and, for a PlimsollError that takes
    ``**kwargs``, every one the base class names) given a value of its own."""
    if not inspect.isfunction(cls.__init__):  # an Exception's own constructor
        return cls("the message")
    args: List[Any] = []
    kwargs: Dict[str, Any] = {}
    params = list(inspect.signature(cls.__init__).parameters.values())[1:]
    if issubclass(cls, PlimsollError) and any(p.kind is p.VAR_KEYWORD for p in params):
        params += [p for p in inspect.signature(PlimsollError.__init__).parameters.values() if p.kind is p.KEYWORD_ONLY]
    for p in params:
        value = VALUES.get(p.name, f"the {p.name}")
        if p.kind is p.POSITIONAL_OR_KEYWORD:
            args.append(value)
        elif p.kind is p.KEYWORD_ONLY:
            kwargs[p.name] = value
    return cls(*args, **kwargs)


def held(value: Any) -> Any:
    """What an error holds, comparable: its class, message, arguments and every field, and so on for an error in a field."""
    if isinstance(value, BaseException):
        return type(value), str(value), held(value.args), held(vars(value))
    if isinstance(value, dict):
        return {k: held(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [held(v) for v in value]
    return value


def check(test: unittest.TestCase, cls: Type[BaseException]) -> None:
    e = build(cls)
    if isinstance(e, PlimsollError):
        e.record = RECORD  # the Session sets it after the error is made
    copies = {f"pickle protocol {p}": lambda p=p: pickle.loads(pickle.dumps(e, p)) for p in range(pickle.HIGHEST_PROTOCOL + 1)}
    copies.update({"copy.copy": lambda: copy.copy(e), "copy.deepcopy": lambda: copy.deepcopy(e)})
    for how, make in copies.items():
        with test.subTest(error=cls.__name__, how=how):
            try:
                got = make()
            except Exception as x:
                test.fail(f"{type(x).__name__}: {x}")
            test.assertEqual(held(got), held(e))
            test.assertEqual(getattr(got, "not_dispatched", None), getattr(e, "not_dispatched", None))
            test.assertEqual(retry_on(got), retry_on(e))
