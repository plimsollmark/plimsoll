# What a Python cell is, wherever it runs: the first part of two programs. kernel.py, after
# it, is a session's interpreter and runs one cell after another; run.py (sandbox/cellrunner),
# after it, runs one cell by itself and ends. So a cell imports, awaits, shows its last value
# and fails the same in both, and what one of them does is written here once.
#
# A cell runs as a notebook cell does: its statements in one global namespace, top-level
# await allowed, and the value of a final expression printed with repr and kept as _ among
# the built-in names, as Python's own prompt keeps it, so a _ the cells define is theirs. That
# namespace is the module __main__'s, in place of this program's own, so what looks a
# name up by its module (pickle, typing, unittest, a process pool) finds what a cell defined.
import ast
import asyncio
import builtins
import contextvars
import inspect
import linecache
import multiprocessing
import sys
import traceback
import types

# A session's interpreter is started with its directory, a cell run by itself with nothing;
# a cell sees a program started with no arguments.
arguments, sys.argv[:] = sys.argv[1:], ["-c"]
main = sys.modules["__main__"] = types.ModuleType("__main__")
namespace = main.__dict__
namespace["__builtins__"] = __builtins__
# What a cell defines is in this process alone, so a pool's workers are forked from it
# unless a cell sets another start method: one that starts a new Python (the default since
# Python 3.14) cannot find a cell's function, and its Pool waits for ever. This is the
# default and not set_start_method, after which a cell could choose no other.
try:
    multiprocessing.context._default_context._default_context = multiprocessing.get_context("fork")
except AttributeError:
    pass
loop = asyncio.new_event_loop()
cells = 0
printed = None  # the last value a cell printed


def run_awaiting(parts):
    settings = {}

    async def whole():
        try:
            for part in parts:
                value = eval(part, namespace)
                if inspect.isawaitable(value):
                    value = await value
            return value
        finally:
            settings.update(contextvars.copy_context())

    try:
        return loop.run_until_complete(whole())
    finally:
        # The loop gives a coroutine its own copy of the context variables (the decimal
        # module's precision is one); what the cell set is there for the next cell.
        for variable, value in settings.items():
            variable.set(value)


def run_cell(code):
    global cells, printed
    cells += 1
    filename = "<cell %d>" % cells
    linecache.cache[filename] = (len(code), None, code.splitlines(True), filename)
    flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT
    tree = ast.parse(code, filename, "exec")
    last = []
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last = [compile(ast.Expression(tree.body.pop().value), filename, "eval", flags=flags)]
    parts = [compile(tree, filename, "exec", flags=flags)] + last
    if any(part.co_flags & inspect.CO_COROUTINE for part in parts):
        # A cell that awaits runs whole with the loop running, so a task that one line
        # starts can be awaited on the last.
        value = run_awaiting(parts)
    else:
        # One that awaits nothing runs with no loop, so its own asyncio.run works.
        for part in parts:
            value = eval(part, namespace)
        if inspect.isawaitable(value):
            value = loop.run_until_complete(value)
    if value is not None:
        # gettext.install puts a _ of its own among the built-in names.
        if getattr(builtins, "_", printed) is printed:
            builtins._ = printed = value
        print(repr(value))


def print_error(error):
    flush()  # what the cell printed on a buffered stream of its own comes first
    # Drop this file's frames: the traceback starts at the cell.
    tb = error.__traceback__
    while tb is not None and not tb.tb_frame.f_code.co_filename.startswith("<cell"):
        tb = tb.tb_next
    traceback.print_exception(type(error), error, tb, file=sys.stderr)


def flush():
    for stream in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
        try:
            stream.flush()
        except Exception:
            pass
