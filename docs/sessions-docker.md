# Docker sessions

How docker keeps one container for many calls. The guide to start from is [sessions.md](sessions.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[cell](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell),
[grant](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[runc](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#runc),
[gVisor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

A docker session is the container a project run gets, kept for the session.
A session's snippets run in the project image, not the snippet image,
because one container runs every call. The answer to `OpenSession` and every call's record
state the project image.

- [The container](#the-container), its walls and its main process
- [Calls, and the sweep after each](#calls-and-the-sweep-after-each)
- [A project call](#a-project-call), which ends the session's interpreters
- [Suspend, read-back and refusals](#suspend-read-back-and-refusals)
- [API access](#api-access)
- [Cleanup](#cleanup)
- [A warm pool](#a-warm-pool)

## The container

- **The same walls.** The project image, launched by the content ID the startup checks
  inspected, with the run's flags: a read-only root, no network, every writable directory
  (`/tmp`, `/dev/shm`, `/work`) a size-capped in-memory filesystem on which a stored file
  cannot be started as a program (the session's code cannot mount another without that mark,
  under `runc` or gVisor: the <dfn>*guest guard*</dfn>, plimsoll's own filter in front of every
  command started in the container, refuses it, [seccomp.md](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)),
  all capabilities dropped, the process limit, plimsoll's fixed read-only `/etc/resolv.conf` (so no
  resolver setting of the host, such as its search domains, reaches the session's
  code), and gVisor when `SANDBOX_DOCKER_RUNTIME=runsc`.
- **What that mark means for the session's work.** A program built or written in the
  session is stored under `/work` or `/tmp`, so the kernel refuses to start it. Measured
  2026-11-19: `cargo test` on a Rust crate (a Rust package) with a build script or a derive
  macro (both are small programs Cargo compiles and then starts during the build), a C
  build that runs what it compiled, and `./script.sh` are refused in a docker session. Go
  tests work when they are built to <dfn>*WebAssembly*</dfn> (a portable program format: a runner reads
  the `.wasm` file as data, so the kernel is never asked to start it).
- **A main process that does nothing.** The guest guard runs as process 1, in its process-1
  mode, in place of docker's own init (`--init`), which docker started outside the guest guard
  and which plimsoll no longer uses ([seccomp.md](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)).
  It puts its filter on itself and starts `sleep` as its child, so every process in the
  container runs behind the guest guard. Process 1 matters: a process killed between calls
  whose parent is gone becomes process 1's child, and a process 1 that never collects its dead
  children would keep them, each counting against the process limit, for the session's whole
  life; the guest guard collects every one. It passes no signal on to any process, and it ends
  the container when `sleep` ends or on a signal recorded as coming from outside the container,
  such as the one `docker stop` sends. Code of the session can still end or stall its own
  session, as it always could by ending `sleep`: it can cause a signal recorded as from outside
  (the I/O signal of a descriptor it makes process 1 the owner of, or the signal that follows a
  CPU limit it sets on process 1); under gVisor it can stop process 1, which then collects
  nothing, or end it; and while it keeps sending process 1 a stop signal, an outside `docker
  stop` waits its whole timeout before docker kills the container. plimsoll's own close removes
  the container (`docker rm -f`) and does not wait. A session refuses to open unless process 1
  has exactly the command line plimsoll started it with.

## Calls, and the sweep after each

- **Every call is a `docker exec`** into the container, in `/work`.
- **Over the memory limit.** Under runc the kernel kills the one process over the limit and
  the session goes on; under gVisor the whole sandbox dies, and the session ends
  (`main_process_ended`) naming the limit, except that docker sometimes records no
  out-of-memory kill there (1 container in 40, measured 2026-11-21, [the outside fact](../internal/outsidefacts/facts.json)
  `docker-oomkilled-under-runsc`), so an exit status of 137 with none recorded is reported as
  probably the memory limit, not certainly, since any forced kill gives 137.
- **After every call, the sweep** kills every process the call left behind, by the same
  rule the `openshell` provider runs, and measures the session's files against
  `SANDBOX_SESSION_DISK_MB`. On docker the rule runs as a command of the native helper every
  project image carries (the program that also runs projects and the file commands), not as a
  node program, so a sweep starts no node; the node program stays for the providers whose
  images are not plimsoll's, and a test runs the same leftover cases against both programs and
  requires the same verdict from each. It runs after the answer has gone back: the next call or a
  suspend waits for it (a close does not: it removes the container, sweep and all), and an agent's thinking time between tool calls usually
  hides it (a warm call took about 95 ms under runc instead of about 180 ms, measured
  2026-10-01). So a session that the sweep ends, over its disk budget for instance, is
  reported to the next call rather than in the answer of the call that caused it. Its verdict is its exit status, which another process could
  change only by attaching to the sweep as a debugger does, a request the guest guard refuses
  the session's code; the sweep is also unreadable to it from its start (the helper is
  installed so the kernel makes it so), and in the moment before, only a host whose Yama
  `ptrace_scope` is 0 lets a process attach to one it did not start, and a session does not
  open on such a host (gVisor keeps its own setting, 1, whatever the host's). The setting is
  read when a session opens: an operator who lowers it to 0 while sessions run reopens that
  moment for them, and plimsoll does not watch for it, since a change made to the host after a
  session opened is outside what plimsoll defends against. In that moment
  code of the session can open the sweep's input and output, which carry nothing plimsoll
  reads: the verdict is the exit status alone. That moment is short:
  the helper is installed readable by root alone, so the kernel
  makes it unreadable from its start, and what is open to the session's code is the guest
  guard and `env` before they start it. When it cannot prove the boundary, the session ends: the one
  recovery that kills everything, a restart, would erase the files.

## A project call

- **A project call in a session starts with nothing of the session's running.** Every
  program of plimsoll's starts in the container as the user the session's code runs as,
  and until it has loaded the small library that makes it unreadable, a process of that
  same user can open its input and its output (its memory too, on a host whose Yama
  `ptrace_scope` is 0, where a session does not open); a descriptor opened in that
  moment keeps working afterwards. A project call's input carries the plan, with the key
  the runner signs its report with. So before a project call, plimsoll kills every
  process of the session's, the interpreters it keeps included. **An interpreter is
  killed, not paused: a session that runs cells loses their state at the next project
  call,** and the next cell starts a fresh interpreter and says so
  (`interpreter_started`); files in the work directory are untouched. Pausing them would
  not do, because a paused process can arrange its own resume before it is paused (an
  asynchronous notification on a descriptor of its own, a timer), and no filter can tell
  that use apart from a language runtime's. If a process can be neither killed nor
  accounted for, the project call does not start (nothing is dispatched) and the session
  ends, as it does when the sweep cannot prove the boundary. A session with no
  interpreter alive keeps no process of its own, so a session that runs only project
  calls pays nothing for this and loses nothing.
- **A snippet or a cell in a session is not protected that way,** and does not need to
  be: neither carries a key. What the session's own code can do to its own later calls'
  output is in [what the relay is trusted with](sessions-cells.md#what-the-relay-is-trusted-with). A grader whose verdict the
  graded code must not be able to forge runs as a project call of its own, in a session or
  a single run, never as a later step of the call that runs the graded code. Within one
  call nothing is killed between steps, so a process an earlier step leaves running can
  write into a later step's output, kill it, or stop it until the call's deadline
  (measured 2026-11-24 under `runc` and gVisor, in a run and in a session), and an earlier
  step can rewrite the files a later one runs ([run-results.md](run-results.md#did-anything-run-the-error-says-so)).

## Suspend, read-back and refusals

- **A suspend is a pause.** `docker pause` freezes every process; the files and the
  processes' memory stay. That is why a paused session keeps its concurrency slot.
  Resuming takes about 20 milliseconds (measured 2026-10-01 under runc and gVisor).
  A paused session that ends (closed, at its lifetime, at shutdown) has its container
  removed as any other, in about 0.2 s. Under gVisor plimsoll unpauses it first: docker
  cannot kill a paused gVisor container and waits 10 seconds before ending it another
  way. So under gVisor the session's code runs again for a moment before the kill (about
  22 milliseconds, measured 2026-11-20), after its relays and the socket its host API
  calls went through have been closed, with no network and nothing it writes surviving
  the removal. Under runc
  the kill reaches the paused processes and nothing runs again.
- **A read-back before every call.** Anyone who can reach the docker daemon can change a
  running container, for example raise its memory limit with `docker update`. Before each
  call the session compares the container's security settings (image, resource limits,
  mounts, capabilities, networks, user) with what they were at open, and ends the session
  on any difference. The call is refused, marked not dispatched. A read-back docker does
  not answer refuses the call too (reason `environment`), and the session goes on. After a
  call whose exit status may be docker's rather than the code's, a container found paused,
  stopped or gone ends the session; docker's exit status is never reported as the call's.
  A read-back after a call that docker does not answer ends the session (`boundary_failed`):
  what the code left running cannot be proved contained, so the session is not kept.
- **A command the guest guard refuses.** The guest guard writes one line naming the step that
  failed when it refuses to start a command. At open, plimsoll reads that line from `docker run`,
  which it keeps attached only until the main process has started (the container still keeps no
  output), so a refused open names the guest guard's own step; no code of the caller's exists yet, so
  it is marked not dispatched. In a session a caller holds, a call's own command (the snippet's
  program, or the runner a project's steps run under) that ends as the guest guard ends when it
  refuses ends the session (`boundary_failed`), and the call is not marked: what shows that
  refusal is the command's standard error and exit code, and code of the session can shape
  both (under `runc` a thread left in a kept interpreter can read the start marker off the new
  command's standard error before docker does, and the call's own code then writes the
  guest guard's line), so the end says whether the call ran is not known. Only a call whose own command
  plimsoll refused before docker started is marked (reason `environment`). A refusal after the
  call's code started, such as of the sweep that follows it, leaves the call unmarked, and the
  session's end reaches the next call. A project's steps all run inside
  the runner, so a step that fails after another ran is part of the runner's report, never a
  refusal.

## API access

A grant reaches its API routes through the <dfn>*broker*</dfn>, a part of plimsoll outside the sandbox that adds the
credential, so the credential never enters the sandbox. A running container cannot gain
a mount, so the session mounts the broker's socket at open. It serves a call's grant
only while that call runs; between calls, and in a call without a grant, the socket
answers 503. While it serves a grant it serves anything in the container, so code an
earlier call left running (a timer in an interpreter, a process started after the
sweep) can use a later call's grant. That is why a granted call needs a grant that
allows sessions ([What a session gives up](sessions.md#what-a-session-gives-up)). The socket
takes at most 32 connections at once, so code left running can also hold them all and
delay or block a later call's API requests. Only the session's own calls are affected:
everything in the container is the same caller, and no socket can tell one of its
processes from another.

## Cleanup

The container is removed when the session ends. The session's end, and
with it the return of its concurrency slot and memory share, waits until the removal is
confirmed: a container whose removal fails stays counted, and the daemon retries the
removal on every orphan pass until the container is gone (plimsolld runs the pass,
`ReconcileOrphans`, every minute; a program that embeds the provider and bounds its own
concurrency must call it too, or a session whose removal failed keeps its slot and memory
share for good). The same holds for a one-shot
run's container on docker and for every `openshell` and `agentsandbox` sandbox. A container
a crashed daemon left behind carries its lifetime as a label, and a running daemon removes it once
that lifetime plus 5 minutes has passed. The broker's socket directory on the host is
removed with its session; one a crashed daemon left is removed by a running daemon once
it is a minute old and its socket has no listener. At shutdown the daemon refuses new
sessions, waits for the ones still opening, and ends them all.

## A warm pool

When `SANDBOX_SESSION_POOL` is set, the daemon keeps that many
containers ready. Each is created and read back exactly as a session's container is, with
an interpreter already started and its relay attached for a set of the languages the
image runs: every language, until language hints say otherwise (below). `OpenSession`
hands one over instead of creating a container, so the first cell sends its code at
once. On a laptop (measured 2026-10-02), opening a session and running its first
cell took 22 ms (JavaScript) and 18 ms (Python) under runc instead of 740 and 789 ms, and
51 and 32 ms under gVisor instead of 817 and 891 ms
([warm pool page](https://plimsollmark.github.io/plimsoll/measurements/warm-pool/index.html),
with the data and the programs).

- A waiting container has run only plimsoll's own programs: the guest guard as process 1, `sleep`, and the
  interpreters with their relays. It goes to one session, or to one cell a `Run` asked
  for it ([a cell for one call](sessions-cells.md#a-cell-for-one-call)), and its first cell in each language still says its
  interpreter is new. Closing that session, or that cell's answer, removes the
  container. Nothing goes back into the pool or is reused, so
  [Who may share a session](sessions.md#who-may-share-a-session) holds unchanged.
- A container is handed over only while it matches the image, runtime and isolation the
  daemon last verified, and while its relays are still attached. Any other is removed and
  replaced, and so is one that has waited 30 minutes. Its lifetime label covers those 30
  minutes plus `SANDBOX_SESSION_LIFETIME`, which bounds how long a crashed daemon's waiting
  containers outlive it.
- A claim skips the check of the docker daemon, runtime and images that creating a
  container repeats once its result is 5 seconds old. The container was checked when it
  was made, and it is read back before every call like any session.
- The cost is memory. A waiting container held 39 MiB under runc and 66 MiB under gVisor
  with both interpreters running, against 0.5 and 18 MiB for a bare one. That memory counts
  inside its session's limit, including the interpreter of a language the session never
  uses. A waiting container holds no concurrency slot until it is claimed, but each is
  charged one run's memory against `SANDBOX_TOTAL_MEMORY_MB` (its container's limit is
  one run's), so with a budget set, a pool of 2 leaves room for two runs fewer. A
  container the pool removes (waiting too long, made under an older image, or moved to
  another language) counts toward the pool's size until docker has removed it, so its
  replacement never runs beside it outside that charge.
- **Language hints decide which interpreters wait.** A session opened with a hint is
  handed the waiting container that runs the most of its hinted languages, then the one
  running the fewest others, then the oldest; any waiting container beats creating one,
  since the container is most of the cold cost. A session without a hint counts as
  wanting every language.
- **A pool of 4 or fewer does not split.** Every waiting container warms every
  language the image runs, so every session handed a waiting container finds its
  languages warm whatever callers ask for, as before hints existed. Opens that find no
  container waiting, as a burst larger than the pool can, create their containers as
  they would without a pool. Splitting so few containers cost more than it
  saved: in simulation, a split pool of 1 to 3 found a language fewer than a quarter
  of sessions asked for, or a burst of opens, warm 75 to 91% of the time, to save at
  most a few idle interpreters.
- **A pool of 5 or more divides its size across language sets** by what sessions ask
  for. Each open the daemon does not refuse first shrinks every set's weight by a small
  rate and then adds that rate to its own set; a refused open counts for nothing. The
  rate is 1/(4 x pool size), so one open moves a set's share by about a quarter of a
  container at most and the split follows roughly the last 4 x pool size sessions. A
  set whose weight falls below a quarter of one open's is forgotten.
- Claims and refills follow the split by themselves: a claim takes the waiting container
  closest to its hint, and its replacement warms the set furthest below its share. A
  language fewer than a quarter of recent sessions ask for may wait for its
  interpreter, which starts when the session asks, in a container that is already
  running. Concurrent opens that empty the pool create their containers as they would
  without one.
- A container of a set fewer than a quarter of recent sessions ask for is one claims
  seldom take, so the pool also replaces such containers itself: at most one a minute,
  and only when the shift is clear (what the set furthest below its share lacks and
  what the set furthest above its share holds beyond it add up to more than 1.75
  containers, a share counting fractions of a container). Rebalancing therefore costs
  at most one container start a minute whatever callers ask for, and demand that takes
  turns (two or three sets in turn, or runs of up to five sessions each) costs nothing
  beyond the claimed container's replacement. In simulation at sizes 5 to 32, sessions
  alternating or rotating found their languages warm every time, and random hints (one
  session a second) cost under 0.02 extra container starts per session. Hints move
  containers between sets and never add any: `SANDBOX_SESSION_POOL` still bounds how
  many wait, and so the memory. Callers that send no hints see every container warm
  every language.
- At startup, the session check runs on a container from the pool, so the warm path is
  the one startup proves.
- `openshell` keeps the same pool, with gateway sandboxes for containers
  ([openshell.md](openshell.md#sessions), "A warm pool").
