# A session's Python interpreter: one process that outlives the calls of a session,
# so what a cell defines is there for the next cell. It is started by the launcher in
# launch.sh with its stdout and stderr on two FIFOs, and runs one cell per connection
# to its control socket. The relay (relay.js) reads the FIFOs between the
# cell's start and end markers.
#
# A cell runs as a notebook cell does: its statements in one global namespace, top-level
# await allowed, and the value of a final expression printed with repr and kept as _ among
# the built-in names, as Python's own prompt keeps it, so a _ the cells define is theirs. That
# namespace is the module __main__'s, in place of this program's own, so what looks a
# name up by its module (pickle, typing, a process pool) finds what a cell defined.
import ast
import asyncio
import builtins
import contextvars
import inspect
import io
import json
import linecache
import multiprocessing
import os
import socket
import stat
import sys
import threading
import traceback
import types

# Started with -I, so a file in the work directory (a json.py an earlier call wrote)
# shadowed none of the imports above. A cell's own imports find the work directory
# first, as a script's would.
sys.path.insert(0, "")

directory = sys.argv[1]


class Own(io.FileIO):
    """One of the interpreter's two output streams, written on a descriptor of its own.

    What this interpreter prints never goes through a descriptor that a program a cell
    starts also holds. Such a program inherits descriptors 1 and 2, and whether a write on
    them waits for the reader is a setting of the opened pipe that every holder shares: a
    Node program turns waiting off, and one that is killed leaves it off, after which a
    long print raised BlockingIOError and its rest came out in a later cell. So each of the
    launcher's FIFOs is opened a second time, which gives a descriptor with a setting of
    its own (it waits) that no started program inherits. Both openings are one pipe, so a
    program's output and the interpreter's still arrive in the order they were written.
    Opening read-write never waits for a reader, as in launch.sh. fileno() still says 1 or
    2: what a program started with stdout=sys.stdout is handed. A FIFO that cannot be
    opened again ends the interpreter at its start, before any cell.

    The text layer sits on this file with no buffer between them, as under python -u, so a
    line is in the pipe when print returns: a cell that then hangs or ends the interpreter
    has not lost it. A buffer would also hold its lock during each write, and a child forked
    while a thread printed would wait for that lock for ever. Unlike python -u, write goes
    on after a signal cut it short, and two threads' writes do not mix: it holds a lock,
    which a forked child gets anew. lost says a write did not put out all it was given.
    """

    def __init__(self, shared, name):
        own = shared  # a file takes each write whole as it is
        if stat.S_ISFIFO(os.fstat(shared).st_mode):
            own = os.open("/proc/self/fd/%d" % shared, os.O_RDWR)
        super().__init__(own, "w", closefd=False)
        self.shared, self.own, self.name = shared, own, name
        self.lost = False
        self.renew()
        os.register_at_fork(after_in_child=self.renew)

    def renew(self):
        self.lock = threading.RLock()

    def write(self, data):
        size = memoryview(data).nbytes
        rest = memoryview(data).cast("B") if size else b""
        with self.lock:
            try:
                while rest:
                    rest = rest[super().write(rest):]
            finally:
                if rest:
                    self.lost = True
        return size

    def fileno(self):
        return self.shared

    def wait_again(self):
        """Make the shared descriptor wait for the reader again, for the programs this cell
        starts: a Node program of an earlier cell that was killed left it not waiting. Only
        while it is still this pipe: a cell may have put a file of its own there."""
        try:
            if os.path.samestat(os.fstat(self.shared), os.fstat(self.own)):
                os.set_blocking(self.shared, True)
        except OSError:
            pass


def own(stream, shared):
    raw = Own(shared, stream.name)
    text = io.TextIOWrapper(raw, stream.encoding, stream.errors, "\n", line_buffering=True)
    text.mode = "w"
    return text, raw


# The streams Python made on descriptors 1 and 2 are kept, unused: dropping one closes
# its descriptor, which the programs a cell starts are handed.
shared = (sys.stdout, sys.stderr)
sys.stdout, out = own(sys.stdout, 1)
sys.stderr, err = own(sys.stderr, 2)
sys.__stdout__, sys.__stderr__ = sys.stdout, sys.stderr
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
    # Drop this file's frames: the traceback starts at the cell.
    tb = error.__traceback__
    while tb is not None and not tb.tb_frame.f_code.co_filename.startswith("<cell"):
        tb = tb.tb_next
    traceback.print_exception(type(error), error, tb, file=sys.stderr)


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def marker(kind, nonce):
    return ("\0plimsoll-cell-%s-%s\0" % (kind, nonce)).encode()


def flush():
    for stream in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
        try:
            stream.flush()
        except Exception:
            pass


server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(os.path.join(directory, "ctl.sock"))
server.listen(1)
with open(os.path.join(directory, "ready"), "w") as f:
    f.write(str(os.getpid()))

# A child forked from this process holds the cell's connection, whose end tells the relay
# the cell is over: a cell is not over while such a child lives, and the call's deadline
# ends this interpreter. Closing it in the child let a cell answer with its pool open; the
# pool's thread then started a worker for each one the sweep killed, and the session ended.
interpreter = os.getpid()

while True:
    conn, _ = server.accept()
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        request = json.loads(data.split(b"\n", 1)[0])
        for raw in (out, err):
            raw.wait_again()
            raw.lost = False
            write_all(raw.own, marker("start", request["nonce"]))
        status = "ok"
        try:
            run_cell(request["code"])
        except BaseException as error:  # a cell's SystemExit or KeyboardInterrupt ends the cell, not the interpreter
            status = "error"
            flush()
            print_error(error)
        flush()
        if os.getpid() != interpreter:  # a child the cell forked ran to the cell's end: only the interpreter answers
            os._exit(status != "ok")
        for raw in (out, err):
            try:
                write_all(raw.own, marker("end", request["nonce"]))
            except OSError:
                pass
        lost = "o" * out.lost + "e" * err.lost
        conn.sendall((json.dumps({"status": status, "lost": lost}) + "\n").encode())
    except Exception:
        pass
    finally:
        conn.close()
