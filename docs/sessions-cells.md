# Cells: code in a kept interpreter

What code in a kept interpreter sees, prints and loses, and how to run one piece of it by itself.
The guide to start from is [sessions.md](sessions.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[cell](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell),
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[grant](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
[floor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#floor),
[runc](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#runc),
[gVisor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor),
[E2B](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#e2b),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

- [Interpreters: state between calls](#interpreters-state-between-calls)
- [What an interpreter changes for the boundary](#what-an-interpreter-changes-for-the-boundary)
- [What the relay is trusted with](#what-the-relay-is-trusted-with)
- [A cell for one call](#a-cell-for-one-call), in a sandbox that keeps nothing

## Interpreters: state between calls

A snippet or a project starts its programs fresh on every call, so an agent that loads a
large file has to load it again in its next call. A cell does not: the session keeps one
interpreter per language, a Python or Node.js process that stays alive between calls, and runs each cell's code in it, the way a notebook runs its cells.

- **The request** names the language (`javascript` or `python`), the code, and optional
  files. The files are written into the session's work directory, which is also the
  interpreter's working directory, before the code runs: this is how a caller hands a
  cell data it got from somewhere else, such as another tool's output. Files follow the
  project limits (200 files, 4 MiB in all, UTF-8 text). A cell whose files cannot all be
  written (a directory in the way, a full disk) is refused, marked not dispatched with
  reason `request` and naming the file and the system's error code: its code does not
  run and its interpreter keeps its state. Files written before the failing one stay.
- **What a cell sees.** Variables, functions and imports from earlier cells of the same
  language. The value of the cell's last expression is printed, as a notebook shows it.
  In JavaScript, a later cell may declare a top-level `let`, `const` or `class` name again,
  and `let x;` starts as `undefined` whatever an earlier cell left in `x`; a top-level
  `const` can be assigned to, which a notebook refuses. Node's built-in modules are there by
  name (`fs`, `path`), as at Node's own prompt, until a cell gives the name another value. In Python, what a cell defines
  belongs to the module `__main__`, so `pickle` and `typing.get_type_hints` find it. Top-level
  `await` works in both. A Python cell with a top-level `await` runs with its event loop
  running from its first line, so it can start a task and await it later, and cannot run a
  loop of its own by any call: `asyncio.run`, `loop.run_until_complete` and a library that
  calls either raise `RuntimeError`. Such a cell also runs in a context of its own, so
  `ContextVar.reset` with a token a cell with no `await` got raises `ValueError`; reset it
  in a cell with no `await`.
- **Children a cell leaves running.** Python's `multiprocessing` forks its workers unless a cell chooses
  another start method; workers started with `spawn` or `forkserver` cannot run a function a
  cell defined, and a `Pool` of them given one waits until the call's deadline. A cell is not over while
  a child forked from the interpreter lives (a `multiprocessing.Pool` or a
  `ProcessPoolExecutor` left open, a `Process` still running, a child of `os.fork()`): the
  call runs to its deadline, which ends the interpreter. What the cell and those children
  printed before the cell's own code ended is in the result, and the session, its files and
  its other interpreter go on (measured in docker sessions under runc and gVisor, 2026-12-23).
  What a forked child prints after the cell's own code ended, while it holds the call open, is
  dropped, and so is what a thread prints in that time; no flag says so. So end a pool before the
  cell ends (`with multiprocessing.Pool() as pool:`), and `join` a `Process`. A `multiprocessing.Pool`
  whose workers start with `spawn` does not hold the cell, and left open at a cell's end it can
  end the session, with its files, at the next call or the one after under gVisor (measured in
  docker sessions, 2026-12-23: 5 of 6 ended under gVisor, none of 6 under runc). Open
  such a pool in a `with` block, or call `close()` and then `join()` on it before the cell ends.
  A program started with `subprocess` does
  not hold the cell: the sweep after the call kills it. A forked child prints on the
  interpreter's own descriptor, so the lines it finishes before the cell's own code ends arrive
  as the cell's do; later ones are dropped, as above. One that runs
  on to the end of the cell's code is ended there, and not as at the end of a script: its exit
  code is 0, or 1 when its code raised (`sys.exit` with any code included, which also puts a
  traceback on the cell's stderr), no `atexit` function runs and a file it left open is not
  written out. Close its files and end it with `os._exit`.
- **What a cell cannot do.** `import` does not work in a JavaScript cell, neither the
  statement nor `import()`; load a module with `require()`. On the project image's Node
  (measured on 22.23.4), `require()` also loads a package published only as an ES module, unless the
  module uses top-level `await`: that one fails with `ERR_REQUIRE_ASYNC_MODULE` and needs a
  project call, whose files can import it. In Python, starting a
  background task (`asyncio.create_task`) needs an `await` in the same cell: a cell with none
  has no event loop, the part of `asyncio` that runs tasks, and raises
  `RuntimeError: no running event loop`. `asyncio.run(main())` works in a cell with no `await`.
- **The result** is a snippet's (stdout, stderr, the truncation flags) with an exit code
  of 0 when the code ran, 1 when it raised (the error is on stderr, in JavaScript with its fields,
  such as a file error's `code`, and its cause) and 124 when the
  call's deadline ended it, plus two flags: `interpreter_started` (this call started a
  fresh interpreter, so nothing an earlier cell defined exists) and `interpreter_ended`
  (the interpreter ended during this call). A cell's time budget is a project's.
- **Its output, and what "cut" means.** What a cell prints through its language's own output
  (`console.log`, `process.stdout` and `process.stderr` in JavaScript; `print`, `sys.stdout`
  and `sys.stderr` in Python) goes out at once, in Python each finished line, on a descriptor
  that only the interpreter holds and that waits for plimsoll's reader. So a line printed
  before a hang or an exit is in the result, and a program the cell starts cannot change that.
  Output past the limit is dropped and its truncation flag set, whether the cell returned,
  ended its interpreter or ran to its deadline. The flag is also set when the interpreter
  answered and plimsoll did not see the end of that output, or a write of the interpreter's
  own failed (a cell that closed the interpreter's descriptors does both). To tell the two
  apart: cut and shorter than the limit means the end was not confirmed; cut at the limit
  means the limit dropped the rest. An interpreter that ended and a deadline have their own
  signs (`interpreter_ended`, exit code 124) and set no flag by themselves. What this does not
  cover:
  - Python text with no line end waits in the interpreter for the next line end or the cell's
    end, so a deadline or `os._exit` loses it; `flush=True` sends it.
  - A stream a cell puts in place of `sys.stdout` or `sys.stderr` (an `io.TextIOWrapper` over
    `sys.stdout.buffer`, say) is the cell's own and holds text back as Python's does, so a
    deadline or `os._exit` loses what it holds.
  - What a C library prints waits in C's own buffer, and can arrive in a later cell or never.
  - While a Node program a Python cell started is running, or after it was killed, another
    program the same cell starts can have a write refused, lose output and fail; the result
    does not say so. The next cell's programs are not affected.
  - Code that writes on descriptor 1 or 2 itself must handle a write that takes only part of
    what it was given. Putting another file on descriptor 1 or 2 redirects the programs a cell
    starts, not `print` or `console.log`. Closing every descriptor (`os.closerange(3, 256)`)
    closes the interpreter's own: later prints are lost, or land in a file the cell opens next.
  - Each printed line costs a write, so a cell that prints a great deal can reach its deadline:
    100,000 lines took 0.2 to 0.3 s under runc and 2.4 to 3.4 s under gVisor, and a million
    took 3 s and 30 s, measured in docker sessions on one busy laptop (2026-12-23). One
    `print` of the joined text is one write.
- **What survives.** Only the interpreter process, as of the sweep after each call. A
  process a cell starts, a child of the interpreter, is killed by the sweep after the call
  like every other process the call left. The interpreter itself runs between calls
  (a timer that fires later, a thread), so it can start a process after the sweep; that
  process lives until the sweep after the next call, inside the session's limits, and can
  do nothing the interpreter could not. Output the interpreter writes between calls is
  dropped, so a line a thread is still writing when its cell ends can be split there: the
  rest is dropped, or is in the next cell's result when it is written during that cell.
  When the program that carries its output is gone (its connection was cut, or a cell killed
  it), a JavaScript interpreter that prints between calls waits at 64 KiB, its timers too, and
  goes on at the next cell.
- **The interpreter is stopped while the sweep looks.** A thread that keeps starting programs
  (a loop around `subprocess.run`) loses the one that runs when a call ends, and goes on. To
  find a moment when no program runs or is being started, the sweep stops the interpreter
  (`SIGSTOP`) and lets it go on (`SIGCONT`): a few milliseconds after most calls, about a second at
  most when something is hard to end. Meanwhile its threads wait, so a timer due then fires
  that much late; its open connections stay open. A handler the cell set for `SIGCONT`
  runs after each call, and a C library that waits in a call such as `epoll_wait` can see it return early
  with the error `EINTR`, as Linux does after any stop (Python and Node.js wait again by
  themselves). The interpreter starts with a handler for `SIGHUP` that does nothing, since Linux can
  send that signal to a stopped process; a cell that puts the signal's own action back can lose the
  interpreter, and `asyncio` does so when its `SIGHUP` handler is removed or its loop closes. A worker that
  Python forks from the interpreter (`multiprocessing`'s fork start method, `pty.fork`) keeps that handler, so
  end it with `terminate()`. On runc, a session can still end when several threads start programs without pause and a
  call also leaves a program that started a helper and then called `os.setpgrp()`. A sweep that finds no such moment in a second gives up, and the session ends, as
  it does wherever it [cannot prove the boundary](sessions-docker.md#calls-and-the-sweep-after-each).
- **What ends an interpreter.** The call's deadline (the interpreter is killed, since a
  cell stuck in a loop cannot be trusted to stop), code that exits it or kills it, and
  anything that stops the sandbox: an `openshell` suspend or recovery on the docker driver, or an `e2b`
  suspend (its pause cuts the relays). A docker pause keeps it. On `docker`, a project call
  in the same session also ends every interpreter the session keeps, before the call's own
  code starts, so a session that mixes cells with project calls loses its cell state at each
  project call ([why](sessions-docker.md#a-project-call)). A command of the Python client's `Workspace`
  is a project call: `exec`, `run`, and what is built on `run` (`grep`, `persist` and
  `hydrate`). A snippet call, another cell and a file call (every other `Workspace` file
  method, a `write` past 4 MiB included) are not, and keep it. On `e2b` and
  `openshell` a project call ends no interpreter. The next cell then starts a fresh one and says so.
- **No API access.** A cell carries no grant: the interpreter outlives the call, and its
  code with it. A snippet or project call in the same session can carry one if the grant
  allows sessions ([what a session gives up](sessions.md#what-a-session-gives-up)).
- **Which languages.** `Describe` states the languages its startup checks proved, on the
  project environment (`languages`). JavaScript is always there; Python needs `python3` in
  the image, as `plimsoll/sandbox-python` has (with NumPy and SciPy). A cell in a language
  `Describe` does not state is refused before anything starts, `Unimplemented`, marked not
  dispatched with reason `unsupported`, in words that name what the image runs and the
  program it lacks: `the session's image is stated to run javascript, not python: a python
  cell needs python3 in the image, which plimsoll's startup check did not show there`. An interpreter that could not start in a session
  whose image has the language (one docker command or the identity check failed) is refused
  with reason `environment`, never as unsupported, since the next cell starts it again.
- **Records.** A cell's record has its own kind ([run-records.md](run-records.md)). A
  cell's result depends on the cells before it, so a cell is replayed only as part of its
  session, in order.

## What an interpreter changes for the boundary

While an interpreter lives, code of the session can run
between its calls (a timer or a thread inside the interpreter), within the session's own
memory, CPU and process limits. It is the session's own code; it reaches nothing outside
the sandbox that its calls could not reach, and it cannot forge the sweep's verdict, an
exit status, which still kills everything else after every call. What the sweep keeps it
takes from the identities the interpreters and their relays print as they start. On docker,
where code of the session can write into a process's output while it starts
([what the relay is trusted with](#what-the-relay-is-trusted-with)), an
identity is kept only once its command line is the very program plimsoll started and a
check run as a second user confirms it: a relay must be a process with no parent in the
container, which only `docker exec` and the container's process 1 have (the command line
rules out process 1), and an interpreter must be the only live process with its command
line. Otherwise the cell is refused before
its code is sent, marked not dispatched. A session that never runs a cell keeps no
process between calls, as before.

The interpreters and the programs that drive them are in
[sandbox/internal/sessionkit](../sandbox/internal/sessionkit/); every provider with sessions
runs them. Beside each interpreter the session keeps a relay: a small process attached to
the daemon through one exec held open (`docker exec` on docker, an exec stream on
`openshell`, a process stream through E2B's in-sandbox agent on `e2b`), which writes a cell's files, hands its code to the interpreter and streams its
output back. A warm cell's code therefore reaches its interpreter without a new process;
the call still runs the docker read-back on the host and, after the answer, the sweep. With the sweep after answering
too, a warm cell took about 5 ms on `openshell`, 14 ms under runc and 15 ms under gVisor,
against 73 to 107 ms with a process per cell and the sweep before answering (measured
2026-10-01; every operation, with the data and the program, on the
[session latency page](https://plimsollmark.github.io/plimsoll/measurements/session-latency/index.html)). The sweep keeps the relay as it keeps the interpreter.

## What the relay is trusted with

What the relay says is not trusted with anything that matters, because code of the session
can reach it on docker. The relay loads a small library that makes it
unreadable to other processes of the session once it has started, but in the moment it
starts, an interpreter the session keeps could open its input and output: a timer polling
every millisecond did in 3 of 3 tries (2026-10-01), and could then read later cells' code
and write their answers. What follows is what keeps that
from mattering, and it holds whether or not anything of the session's is running. The interpreters' own pipes and control socket, under
`/tmp/.plimsoll-interp`, belong to the session's user, so every process of the session can
reach them at any time. On `openshell` the relay cannot load the library (the gateway then
refuses its connection to the interpreter), but the `openshell` sandbox walls each exec's processes off
from the others': a cell could not open its relay's output, nor any process outside its own
exec (measured on v0.1.2, 2026-10-01). The daemon's startup check of sessions tries exactly
that and refuses sessions on a gateway or provider where a call can open a running relay. Against all of this, a cell is two steps. The relay
first writes the cell's files and connects to the interpreter, and only then is the code
sent; a refusal (files that could not be written, an interpreter that cannot be reached,
or the call's deadline passing before the code was sent, which is `DeadlineExceeded`
marked not dispatched) can come only from the first step, so a call refused as not run
never ran. Code of the session can also forge the first step's "no interpreter" answer,
which makes plimsoll start the interpreter again: the cell then runs in a fresh one and
says so (`interpreter_started`), the state earlier cells left gone. After the code
is sent, nothing the relay writes can turn the call into a refusal or send the code again.
Every line the relay writes carries the cell's random nonce, and one that does not belong
to the cell ends the interpreter, with the cell's result unknown. So code of the session can
spoil its own later cells' answers, as an interpreter it changed already could, but it
cannot make a call that ran look like one that did not, or run one twice.

A new interpreter gets a new relay; a relay lost during a cell takes the interpreter with
it, since that cell's outcome is unknown; code that kills only the relay between calls
costs a new relay, not the interpreter's state. Python starts in isolated mode (`-I`), so a
module file an earlier call left in the work directory (a `json.py`) does not run as the
interpreter starts; a cell's own `import` still finds the work directory.

The conformance suite checks state surviving calls, an error keeping the state, a deadline ending the interpreter, the interpreter's children dying with the call,
files landing in the work directory, a killed interpreter being started again, a project call
between two cells keeping the interpreter or ending it as stated above for the provider, forged relay
lines neither marking a cell that ran nor running it twice, a forged relay identity not being
kept, and modules in the work directory not running as Python starts.

A single run with no session can run Python too, when the project image has it: a project
whose step is `python3 main.py`.

## A cell for one call

The field is `prefer_warm`. `Run` takes a cell too: code for an interpreter
of its language, its files written into the work directory first, its final expression's
value printed, in a sandbox of its own that keeps nothing after the call (the result
states `interpreter_started` and `interpreter_ended`). With `prefer_warm` set on the
request, a daemon that keeps a warm pool runs it in a waiting pool sandbox, which has run
only plimsoll's own programs and already has the cell's interpreter running, claimed for
this call alone and deleted after it, so the call answers without a sandbox being made for
it. Otherwise, and whenever none fits (no pool, none waiting, a session image that does not
run the language or meet the request's software rule, a cell whose limit
(its `timeout_ms`, at most the daemon's own) is longer than `SANDBOX_SESSION_LIFETIME`), the daemon runs the cell in a
sandbox made for it: as a project of one step, the cell's files (at most 198 of them, since
plimsoll adds two), its code and a runner that starts with the same program text as a session's interpreter, or on a daemon that runs no
projects (`wasm`) as a JavaScript snippet. A miss is never a refusal. A cell that states no `timeout_ms` is not held to that comparison: in
a pool sandbox it ends in an error at `SANDBOX_SESSION_LIFETIME`, when that is shorter than the
provider's own limit for such a cell (30 seconds on docker), where a sandbox made for it would
let it finish. `RunResponse.warm` says which sandbox ran
it. The call goes through everything a `Run` does, before either sandbox is touched: the
isolation floor, the software rule, the ship scan, the caller's limits and, on a provider
billed by the second, the paid-time reservation. A call canceled before its pool sandbox
was claimed is answered as canceled and marked not dispatched, and is not run fresh
instead; one canceled during the cell is unmarked, since the code may have run. The pool
sandbox is deleted on every path. Files under `.plimsoll/`, where a fresh cell's code and
runner go, are refused on both paths, and a cell a daemon has no way to run fresh is
refused whether or not a pool sandbox is waiting, so the pool's state never decides a
refusal. `prefer_warm` on any other payload is refused, not dispatched.

Measured through plimsolld on a laptop (2026-10-29), a cell served by a pool sandbox answered
in 35 ms (Python) and 42 ms (JavaScript) under runc, against 320 to 690 ms for the same call
in a sandbox made for it, and in 51 and 78 ms under gVisor, against 570 to 993 ms. The low
end of each range is a fresh call within 5 seconds of the docker provider's last <dfn>*Preflight*</dfn>,
its check of the docker daemon, the runtime and the images; a fresh call later than that runs
the check first, and a pool sandbox never does. The method, the spread and a call that finds
no pool sandbox free are on the
[warm pool page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/measurements/warm-pool/index.html).

The official clients use it for every call that keeps nothing: the Go client's
`Remote.RunCell(ctx, cell, client.CellOptions{PreferWarm: true})`, the Python client's
`Client.run_cell(..., prefer_warm=True)` (and the async client's), the TypeScript client's
`runCell(cell, { preferWarm: true })`, which `CodeSandboxes` uses for a call that names no
conversation (no key) unless `sessions` is `"never"`, and the
[MCP (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#mcp)
server's `run_code` without a sandbox handle. What it costs: a pool sandbox runs the cell in
the session image (on docker the project image, which a fresh cell uses too), in a sandbox
that waited up to the pool's 30-minute bound with plimsoll's interpreters running in it.
The record is a single run's on either path, with no session fields, and from record
version 5 it covers `warm`: which sandbox ran the call is stated in the answer and signed in
the record.

A deterministic cell answers the same on both paths, its errors included, except for this: by
itself a cell lives and ends as a script does (`python3 file.py`, `node file.js`), and in a pool
sandbox, as in a session, the call ends at the cell's last value.

- **What ends the call.** By itself, what a timer, a thread, an `atexit` function or an object
  Python destroys prints after the last value arrives, and an interval, a server or a thread that
  never stops holds the call to its deadline (exit 124). A pool sandbox drops all that, and waits
  only for a forked child still running ([children](#interpreters-state-between-calls)) and for a
  promise that never settles. By itself such a child holds the call only while it holds the cell's
  output, and such a promise ends it with exit 13 and a line on stderr, also when only something
  Node does not wait for could settle it (an `unref`'d timer, `AbortSignal.timeout`).
- **Exit codes and late errors.** By itself an exit code the cell chose is the answer's, and an
  error in a timer, or a promise that fails with nothing handling it, ends a JavaScript cell with
  exit 1, before its last value too. In a pool sandbox `sys.exit` with any code is 1 after a
  traceback, `process.exitCode` is ignored, and such an error ends nothing. A cell's own
  `sys.excepthook` is called in neither.
- **How much output is kept.** A pool sandbox keeps the first 64 KiB of each output stream, a
  sandbox made for the call 1 MiB; both flag a cut. By itself, more than 32 MiB ends the cell with
  exit 153.
- **How output is written.** By itself, JavaScript that writes more than a pipe holds (64 KiB on
  Linux) and is then ended, by `process.exit`, by an error or by its deadline, can lose the rest
  with no flag. In Python a line printed before a hang or `os._exit` arrives, but a long `print`
  loses its rest when a signal handler stops it by raising, and one to `sys.stderr` can fail and
  lose its rest while a Node program the cell started, which has printed there too, runs, or after
  it was killed; a daemon thread printing to stderr without a pause as the cell ends can abort
  Python (exit 134). By itself `print` follows descriptor 1, so `os.dup2` captures it; in a pool
  sandbox it does not.
- **What plimsoll's program looks like from inside.** A stack the cell reads or prints itself
  (`e.stack`, `traceback.print_stack()`) goes on below the cell with Node's and plimsoll's lines,
  other ones on each path. The cell's file is `cell.js` by itself and `cell1.js` in a pool sandbox,
  `process.execArgv` and the class of `process.stdout` differ, and by itself the environment also
  holds `PLIMSOLL_RUNNER_PID`, `PWD` and `SHLVL`.

By itself too, each line a Python cell prints costs a write, and so does each
`sys.stdout.buffer.write`: 100,000 lines take about 0.4 s under runc and 1.5 s under gVisor
(measured on docker on one laptop, 2026-12-24).

A cell in a session behaves as in a pool sandbox. The Python client's `CodeExecutor` does not
use the path: its fresh run is a script (Python through `runpy`, JavaScript as an ES module),
not a cell.
