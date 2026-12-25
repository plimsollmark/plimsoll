
# A session's Python interpreter: one process that outlives the calls of a session,
# so what a cell defines is there for the next cell. cell.py, which it follows, says what a
# cell is. It is started by the launcher in launch.sh with its stdout and stderr on two
# FIFOs, and runs one cell per connection to its control socket. The relay (relay.js) reads
# the FIFOs between the cell's start and end markers.
import io
import json
import os
import signal
import socket
import stat
import threading

# Started with -I, so a file in the work directory (a json.py an earlier call wrote)
# shadowed none of the imports above. A cell's own imports find the work directory
# first, as a script's would.
sys.path.insert(0, "")

# The sweep stops this process while it looks (sweep.go), and Linux sends SIGHUP to a stopped
# process whose group loses its last tie to the session, as when the sweep kills a program that
# left the group after starting a helper. A handler, not SIG_IGN, which the programs a cell
# starts would inherit.
signal.signal(signal.SIGHUP, lambda *_: None)

directory = arguments[0]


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
def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def marker(kind, nonce):
    return ("\0plimsoll-cell-%s-%s\0" % (kind, nonce)).encode()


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
