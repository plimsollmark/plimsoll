
# Runs one Python cell by itself and ends: the code in .plimsoll/cell.py, in the work
# directory. The cell.py this follows (sandbox/internal/sessionkit/interp) says what a cell
# is. The program ends as a script does: it waits for the threads the cell started, runs its
# atexit functions, passes on an exit code the cell chose, and destroys what the cell made.
import atexit
import io
import os


class Whole(io.FileIO):
    """Python's standard output as under python -u: no buffer below its text layer, so a line
    printed before a hang, a kill or os._exit is in the pipe, and no lock, which a signal
    handler's print, a forked child or the program's end would meet while a print holds it.
    Unlike there, write goes on after a signal cut it short, and makes the pipe wait for its
    reader again when a Node program the cell started made it not wait. It holds the names it
    needs, since Python calls it once more after it has cleared the modules'."""

    def write(self, data, view=memoryview, put=os.write, wait=os.set_blocking):
        rest = view(data).cast("B")
        size = rest.nbytes
        while rest:
            try:
                rest = rest[put(1, rest):]
            except BlockingIOError:
                wait(1, True)
        return size


raw = Whole(1, "w", closefd=False)
raw.name = sys.stdout.name
sys.stdout = sys.__stdout__ = io.TextIOWrapper(raw, sys.stdout.encoding, sys.stdout.errors, line_buffering=True)
sys.stdout.mode = "w"


# Python destroys the objects of a program's own module before it clears the names they may
# use as they go. It does so for the cell's too once this program holds neither that module
# nor the last value nor the event loop, which, closed, holds no task still waiting. Registered
# before the cell runs, this runs after the cell's own atexit functions.
@atexit.register
def let_go():
    global main, namespace, printed, loop
    loop.close()
    del main, namespace, printed, loop


# As in a session: the imports above were made with -I, and the cell's own find the work
# directory first.
sys.path.insert(0, "")

with open(".plimsoll/cell.py", encoding="utf-8") as file:
    code = file.read()
try:
    run_cell(code)
except SystemExit:
    raise
except BaseException as error:
    print_error(error)
    raise SystemExit(1)  # not sys.exit, a name the cell can give another value
