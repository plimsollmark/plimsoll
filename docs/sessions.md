# Sessions

A <dfn>*session*</dfn> keeps one sandbox open for many calls. The files a call writes
are there for the next call; the processes a call leaves behind are killed by a cleanup
that runs after its answer goes back, and the next call starts only once that cleanup has
finished. The exception is the interpreter a session can keep for code it runs as notebook-style
[cells (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell)
([below](#interpreters-state-between-calls)). An agent that edits,
builds and tests in a loop pays for one sandbox instead of one per step, and its later
steps see what its earlier steps wrote. Each call gets everything a single run gets:

- a typed result, with fixed fields rather than text to parse;
- its <dfn>*floor*</dfn>, the weakest sandbox strength the request accepts, checked
  before <dfn>*dispatch*</dfn>, the moment the code is handed over to start running;
- bounded output;
- one line in the daemon's audit log;
- a <dfn>*run record*</dfn>, the daemon's statement of what was sent, what came back and
  where it ran ([run-records.md](run-records.md)), here chained to the record of the call
  before it.

A working example with a signed chain of records:
[One sandbox, five calls ↗](https://plimsollmark.github.io/plimsoll/examples/sessions/index.html),
written by `go run ./examples/sessions`.

| You want | Read |
|---|---|
| to turn sessions on, or change a limit | [Session settings](sessions-settings.md) |
| to write a client: every call, answer and error, file calls, the repeat hint | [The session API](sessions-api.md) |
| to write code for cells, or run one cell without a session | [Cells](sessions-cells.md) |
| another process to take a session over, or to handle a lost answer | [Carrying a session on](sessions-takeover.md) |
| what one backend does its own way | [`docker`](sessions-docker.md), [`e2b`](sessions-e2b.md), [`openshell`](openshell.md#sessions) |

## The first calls

Sessions are off until the daemon's operator sets `SANDBOX_MAX_SESSIONS`
([below](#turning-them-on)). Then, from Python:

```python
from plimsoll_client import Client
from plimsoll_client import files as fs

with Client(url, token).open_session() as session:
    session.run_cell("import statistics\nrows = [3, 5, 8]")
    r = session.run_cell("statistics.mean(rows)")      # the same interpreter
    print(r.stdout_text)
    session.run_files(fs.FilesWrite("notes.txt", b"hello\n"))
    r = session.run_javascript('console.log(require("fs").readFileSync("notes.txt", "utf8"))')
    print(r.stdout_text)                               # the same files
```

<a id="the-api"></a>A session call is a snippet, a project (files, then build and run steps), a cell or a file call.
Calls run one after another, never at once. The same from Go, and what each call answers:
[the session API](sessions-api.md#the-calls).

## Who may share a session

A session is one trust domain. Everything a call does is there for every later call of
the session: the files it wrote, the functions it redefined, the data it loaded into the
interpreter, a timer it left running. Use a session only where every call in it may see
and change what every earlier call did, because they all act for the same person or job.

- **plimsoll ties a session to the authenticated caller, not to that caller's own
  customers.** Only the credential that opened a session can call it, close it or take it
  over from another process ([below](#carrying-a-session-on-from-another-worker)), and an
  unknown session ID and another caller's get the same refusal. If your service sends many
  customers' code through one plimsoll credential, plimsoll cannot tell those customers
  apart: keeping each customer in a session of their own is your service's job.
- **The credential is the only gate on a takeover.** A session's run records name the
  session and its latest call, so anyone who holds the caller's credential and has a
  session's records can take the session over. An application that
  shares one credential among its users, and shows them run records, must keep the takeover
  behind its own authorization, keyed by identities it verified. Open development mode (no
  callers file, no token) refuses every takeover.
- **Key sessions by identities you verified, never by a string your users or a model
  choose.** Derive the key from the customer and the conversation (or job) your own
  authentication established. A key built from user or model input lets one user's call
  land in another user's sandbox, with that user's files and variables. The TypeScript
  client's `CodeSandboxes` takes the key it is given; its Mastra add-on runs a call that
  has no `resourceId` (Mastra's user) in a fresh sandbox rather than in one shared by every
  user without one.
- **The strongest setup is one plimsoll credential per customer** ([callers.md](callers.md)),
  with `SANDBOX_MAX_SESSIONS_PER_CALLER` bounding each, and one session per conversation or
  job inside it. An app that serves many users on one credential names each session's user
  (`owner`) and sets `SANDBOX_MAX_SESSIONS_PER_OWNER`, so one user cannot take every place
  of the credential.
- **A sandbox that has run code is never used for anyone else.** Closing a session, or its
  end, deletes its sandbox. plimsoll keeps no pool that hands a used sandbox to another
  session, and the cleanup between calls is not a way to make a used sandbox clean.
- **Do not use a session** for code from different customers or users, for code you grade
  whose result must not depend on earlier code (run each check fresh), or before a call
  whose API access the earlier calls must not share ([below](#what-a-session-gives-up)).

## What a session gives up

A session trades the fresh sandbox of every run for speed and kept state. The wall around
the code does not change: the same isolation, no network, and the same memory, CPU and
process limits, all enforced from outside the sandbox. Disk differs on `openshell`: a run's
`/tmp` is capped by `SANDBOX_DISK_MB`, but a session's files are measured against
`SANDBOX_SESSION_DISK_MB` only after each call, so one call can write past that budget
before the session is ended for it ([openshell.md](openshell.md#sessions)). On docker every
writable directory of a session has the same size cap as a run's. What changes is how
separate one call is from the next.

- **Earlier calls shape later ones.** Code a call runs can change the interpreter (replace
  a function, patch a library), leave a timer running, or rewrite files, and every later
  call of the session runs with those changes. A call's result is only as trustworthy as
  every call before it in the session. If one call ran code you do not trust, such as code
  an agent wrote after reading an untrusted web page, treat the rest of the session the same
  way, or open a new one. A run record proves what was sent and what came back, not that
  the interpreter was untouched.
- **API access is shared with what is already running.** A <dfn>*grant*</dfn>, the
  permission that lets a call reach chosen routes of an HTTP API without the credential
  entering the sandbox, can be used while its call runs by anything an earlier call of the
  session left running. So a session refuses a call with a grant, before anything runs,
  unless the grant allows sessions: `allow_in_sessions` on its profile
  ([capability-grants.md](capability-grants.md)), `HostAPIGrant.AllowInSessions` in Go.
  The refusal is `PermissionDenied`, marked not dispatched with reason `permission`
  (`sandbox.ErrGrantNotForSessions`). Turn it on only for an API whose access may be shared
  with every call of the session. The grant ends with its call; a request plimsoll had
  already checked when the call ended can still reach the API, and it is in that call's
  trace. A `route_max_calls` cap counts every granted call of the session together, so a
  cap of two jobs is two jobs per session; the `max_calls` budget is each call's own.
- **A longer foothold.** Code has the session's lifetime (30 minutes by default, 12 hours
  at most) to probe the sandbox, instead of one run's timeout, so for code you do not trust
  choose the strongest sandbox you can run.
- **The cleanup between calls is housekeeping.** It runs inside the sandbox, where the
  session's own code can interfere with it, and the interpreters it keeps run between calls
  by design. It keeps a session tidy; it is not part of the isolation.

## Interpreters: state between calls

A snippet or a project starts its programs fresh on every call. A cell does not: the session
keeps one interpreter per language, Python or Node.js, and a cell sees the variables, functions
and imports of earlier cells of its language. The value of its last expression is printed.

- **An interpreter can end.** A cell stopped at the call's deadline ends it; so does a suspend on
  `e2b` and on `openshell` with the docker driver, and on `docker` any project call. The next cell
  starts a fresh one and says so (`interpreter_started`). Everything that ends one:
  [what ends an interpreter](sessions-cells.md#interpreters-state-between-calls).
- **End your process pools before the cell ends.** A cell is not over while a child forked from
  the interpreter lives: the call runs to its deadline, which ends the interpreter, and what such
  a child prints after the cell's own code ended is dropped, with no flag that says so. A
  `multiprocessing.Pool` whose workers start with `spawn`, left open at a cell's end, can end the
  whole session at the next call or the one after under
  [gVisor (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor). Write
  `with multiprocessing.Pool() as pool:`
  ([children a cell leaves running](sessions-cells.md#interpreters-state-between-calls)).
- **A cell has no API access.** It carries no grant.

## Files

A **file call** reads, writes, lists or renames files of the session, carried out by
plimsoll's own helper program inside the sandbox. It answers typed fields, never text to parse.
The nine operations, the two scopes, which backend takes which, and the limits
(4 MiB a write, 8 MiB a read): [files](sessions-api.md#files).

## Suspend and close

- **A suspend happens by itself.** A session with no call for 5 minutes (the default of
  `SANDBOX_SESSION_IDLE`) is suspended, and its next call resumes it. Its files stay. A session no request has named by
  its first idle timeout is closed instead.
- **Close a session when you are done.** That deletes its sandbox and answers how many calls ran.
  <a id="what-the-daemon-guarantees"></a>It also ends when its lifetime runs out (30 minutes by default, at most 12 hours), when its
  files pass the disk budget, when the cleanup cannot prove the sandbox clean, and in the other
  cases [the session API](sessions-api.md#what-the-daemon-guarantees) lists.
- **A call on an ended session** is refused before anything runs, with an error that says why it
  ended. The daemon keeps that reason for 10 minutes after a session ends by itself, or by a close
  whose caller had stopped waiting; later, and after any other close, the refusal says only that there is no such session.

## Which providers

A <dfn>*provider*</dfn>, the backend that actually runs the code, offers sessions
through the optional `sandbox.SessionProvider` interface, once it passes
[the tests every provider's sessions are held to](sessions-api.md#what-every-providers-sessions-are-tested-for).

| Provider | Sessions |
|---|---|
| `openshell` | Yes. How it keeps the boundary between calls: [docs/openshell.md](openshell.md#sessions). |
| `docker` | Yes, with a project image configured, under either runtime: <dfn>*runc*</dfn>, docker's default, which shares the machine's kernel, or <dfn>*gVisor*</dfn>, which puts a kernel of its own between the code and the machine's. How: [Docker sessions](sessions-docker.md). |
| `e2b` | Yes. <dfn>*E2B*</dfn> is a hosted service that runs each sandbox in a small virtual machine of its own. How it keeps the boundary between calls: [E2B sessions](sessions-e2b.md). |
| `dockercloud` | Not yet. Docker Cloud sessions are held back until the open's check can read every listener inside Docker's machine. |
| `wasm` | No. The engine runs in the daemon's own process, and keeping hostile code's state there between calls is the wrong direction. |
| `wslc` | No. The WSL containers provider runs each snippet or project in a fresh container, in its per-run mode inside a fresh virtual machine as well, and keeps none open between calls ([wslc.md](wslc.md#what-it-does-not-do)). |

## Turning them on

Sessions are off unless the operator enables them, because a session holds a sandbox between
calls. `SANDBOX_MAX_SESSIONS` turns them on: it is how many may be open at once. At startup the
daemon opens one real session and refuses to start when it does not keep what a session
promises. Every setting, its default and why: [session settings](sessions-settings.md).
<a id="the-rate-of-session-calls"></a>One caller may make 600 session calls a minute by default
([the rate of session calls](sessions-settings.md#the-rate-of-session-calls)).

## Carrying a session on from another worker

A session belongs to the worker (a process of your application) that opened it until another
worker of the same caller takes it over. The first one's later calls are then refused. The
second worker needs a <dfn>*session checkpoint*</dfn>, a small record without a secret that the
first one saved after each call.

When a call's answer was lost, its record says whether the daemon answered it. An unanswered
call may have done none, part or all of its work, and no call runs exactly once at any layer:
give an outside service its own
[idempotency key (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#idempotency-key). A takeover does not survive a daemon restart.
All of it: [carrying a session on](sessions-takeover.md).

<a id="what-the-daemon-keeps-of-an-answer"></a>The daemon keeps the last answer in its memory, up
to a size limit and until the next call starts or the session goes idle, so the second worker can
have it back. A session can ask it to keep none
([what the daemon keeps](sessions-takeover.md#what-the-daemon-keeps-of-an-answer)).
<a id="the-repeat-hint"></a>When the operator and the caller both turn it on, an answer can also say
that the session keeps making the same call and getting the same result ([the repeat hint](sessions-api.md#the-repeat-hint)).

## Docker

A docker session is the container a project run gets, kept for the session: no network, a
read-only root, size-capped writable folders. A program the session builds under `/work` or
`/tmp` cannot be started. A project call ends the session's interpreters. A warm pool can keep
containers ready. The rest: [Docker sessions](sessions-docker.md).

## E2B

An E2B session is one E2B virtual machine, paid by the second while it runs. It needs a template
with node v22.14.0 or later (v23.7.0 or later in the 23 line) and util-linux's `setpriv`, both
in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin`, the only folders plimsoll's programs look in; E2B's
own `base` template had no such node when a live check read it on 2026-11-20. A suspend stops the billing and ends the interpreters. The rest: [E2B sessions](sessions-e2b.md).

## What sessions do not do

- **Keep a process running between calls, other than the interpreters.** A development
  server inside a session is not supported: every process a call starts, an interpreter's
  children included, is killed by the cleanup after the call's answer, before the next call
  starts.
- **Run one long job without a break.** A call ends at its time limit, a session at its lifetime,
  and plimsoll does not restart a job that was cut. Split a long job into calls that each save
  their progress to a file.
- **Survive a daemon restart.** Session state lives in one daemon's memory. After a
  restart, the cleanup of leftover sandboxes removes the old sessions' sandboxes once their
  declared lifetime plus the 5-minute margin has passed.
- **Spread across several copies of the daemon.** A session lives in one daemon. Several
  copies behind one address need session affinity: every call of a session must reach the
  daemon that opened it. The <dfn>*guard*</dfn> of the E2B provider has the
  same constraint ([limitations.md](limitations.md)): its guard, the one address an E2B
  machine may call, works only in the daemon process that started the run.
