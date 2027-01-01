# Session settings

For the operator: how to turn them on, what each setting does, and how the rate of calls was
chosen. The guide to start from is [sessions.md](sessions.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[cell](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[gVisor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor),
[runc](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#runc),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

## Turning them on

Sessions are off unless the operator enables them, because a session holds a sandbox
between calls. The daemon refuses to start when they are enabled for a provider that
does not support them, and when one real session, opened at startup, does not keep what a
session promises: a process its first call leaves running is gone by the next call (the
sweep killed it), a file survives calls and a suspend, a cell's interpreter keeps what an
earlier cell defined or says it is new, a call whose code fails comes back as a result with
its exit code rather than an error, and closing ends the session. The provider's own
startup check proves its runs; this one proves what only a session does, on this host.

| Setting | Meaning |
|---|---|
| `SANDBOX_MAX_SESSIONS` | Open sessions at once, daemon-wide. Default 0: sessions off. |
| `SANDBOX_MAX_SESSIONS_PER_CALLER` | Open sessions one caller may hold, suspended ones included. Default 0: no cap beyond `SANDBOX_MAX_SESSIONS`. `PLIMSOLL_HARDENED=1` requires it with sessions on: a suspended session holds no concurrency slot, so without it one caller with a short idle timeout could hold every place. With docker, keep `SANDBOX_MAX_SESSIONS` below `SANDBOX_MAX_CONCURRENT` (the daemon warns otherwise): a paused docker session keeps its slot. |
| `SANDBOX_MAX_SESSIONS_PER_OWNER` | Open sessions one owner of one caller may hold: the end user an open names (`OpenSessionRequest.owner`, an opaque `[A-Za-z0-9._:-]{1,64}` name; anything else is refused, since dropping it would lift the cap). Default 0: no per-owner cap; an open with no owner counts against none. At the cap, the open closes that owner's least recently used session with no call in progress (a suspended one included) and takes its place, so a full daemon still serves it (the closed session stays closed if the new open then fails); the closed session's later calls are refused, not dispatched, with the end `replaced`. When every one is running a call, the open is refused, not dispatched, reason `capacity`. The official clients send hex(HMAC-SHA256(key = SHA-256(`"plimsoll session owner key v2\n"` + the caller's token), message = `"plimsoll session owner v2\n"` + owner)), never the name, and the daemon never logs it. The key is derived rather than the token itself because HMAC replaces a key longer than 64 bytes with its SHA-256, which for a long imported token is exactly the `token_sha256` the daemon's clients file holds; derived, it is 32 bytes and keyed by the token alone. Closing rather than refusing: a refused user would be locked out of new conversations until an old session expired. Counted per daemon, in memory: behind [placement](placement.md) across several daemons, one owner can hold that many on each. The open's rate and concurrency slot are checked before anything is closed, so a refused open closes nothing. `Describe` states the cap as `max_sessions_per_owner` (with `max_sessions_per_caller`), so an app relying on it can check. |
| `SANDBOX_SESSION_POOL` | `docker` and `openshell`: sandboxes kept ready for sessions, each never used and with its interpreters already running ([a warm pool](sessions-docker.md#a-warm-pool); [openshell.md](openshell.md#sessions) for what differs there), and for a `Run` cell that asks for one ([a cell for one call](sessions-cells.md#a-cell-for-one-call)). Default 0: none. At most `SANDBOX_MAX_SESSIONS`; startup fails when it is set for another provider. |
| `SANDBOX_SESSION_LIFETIME` | Absolute lifetime from open. Default `30m`, at most `12h`. A request may ask for less. |
| `SANDBOX_SESSION_IDLE` | A session with no call for this long is suspended: its sandbox is stopped (`openshell` on the docker driver), left running and still counted against memory (`openshell` with a runtime class, whose stop would discard the session's files: [openshell.md](openshell.md#sessions)), or paused (`docker`, `e2b`). Default `5m`; `0` never suspends, which the daemon refuses with a provider billed by the second (`e2b`), since such a session would bill until its lifetime. A request may ask for less, but not under 1 s. A session no request has named by its first idle timeout is closed instead, with the end `unclaimed` ([what the daemon guarantees](sessions-api.md#what-the-daemon-guarantees)). |
| `SANDBOX_SESSION_DISK_MB` | A call that leaves more than this in the session's files ends the session. Default 1024; 0 means no bound, and nothing is measured. It is measured after each call, not enforced during one ([openshell.md](openshell.md#sessions) says why the `openshell` provider's per-run disk cap does not apply to sessions). On docker it is the used space of the session's three size-capped in-memory filesystems, a file deleted while a process holds it open included. On `openshell` and `e2b` it is a walk of the session's files, which stops at 200,000 entries (counted as over the budget) and which code of the session can hide files from (a deleted file still held open, a directory swapped for a link during the walk), so there it is an estimate, not a bound. |
| `SANDBOX_SESSION_CALLS_PER_MIN` | Calls into open sessions one caller may make a minute, sustained: cells, file calls, snippets and projects, in all its sessions together. A bucket of its own: a session call spends nothing of `SANDBOX_RATE_PER_MIN`, which keeps fresh runs, opens and attaches. Default 600; 0 turns the limit off, which `PLIMSOLL_HARDENED=1` refuses. Why 600: [the rate of session calls](#the-rate-of-session-calls). |
| `SANDBOX_SESSION_CALL_BURST` | The most session calls one caller may make at once before the sustained rate applies. Default 60, or the rate when that is lower; 0 under a positive rate is one minute's allowance, as the rate itself, and the startup line logs that number; `PLIMSOLL_HARDENED=1` requires it positive and at most the rate, one minute's allowance. |

`SANDBOX_SESSION_KEPT_ANSWER_BYTES` and `SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES` are in
[what the daemon keeps of an answer](sessions-takeover.md#what-the-daemon-keeps-of-an-answer);
`SANDBOX_SESSION_KEEP_RUNNING` is in
[letting a call finish when its caller leaves](sessions-takeover.md#letting-a-call-finish-when-its-caller-leaves);
`SANDBOX_SESSION_REPEAT_HINT` and `SANDBOX_SESSION_REPEAT_HINT_N` are in
[the repeat hint](sessions-api.md#the-repeat-hint).

The defaults are starting points, not measurements of real use:

- 30 minutes bounds how long a session's sandbox lives after its daemon crashes: a
  running daemon's cleanup of leftover sandboxes deletes it once the lifetime plus a
  5-minute margin has passed.
- 5 minutes is long enough for a slow model's turn between <dfn>*tool*</dfn> calls (a tool is one named action the
  model can call, such as run_code), and short enough
  that an abandoned session gives back its slot soon.
- 1 GiB leaves room for a `node_modules` tree and a build's output.

## The rate of session calls

Each caller has two rates, each a <dfn>*token bucket*</dfn>, a bucket that refills at a steady rate
and holds at most its burst. `SANDBOX_RATE_PER_MIN` (30 a minute) is charged by
whatever starts or takes over a sandbox: a fresh run, a session's open, an attach.
`SANDBOX_SESSION_CALLS_PER_MIN` (600 a minute, a burst of 60) is charged by every call
into an open session. A refusal from either is the same answer, `ResourceExhausted`,
marked not dispatched, reason `capacity`, limit `rate`; its text says which rate was spent
(`runs/min` or `session calls/min`). Until this split one bucket held both, so a closed
loop through a session (a program stepping a simulation, a model's tool calls) stopped
at its 30th call in a minute. Either refusal also states the wait until the caller's next
token (at most 100 ms at 600 a minute), and every official client waits it out and sends the call
again, with the session's head unchanged, since nothing of the refused call ran
([run-results.md](run-results.md#a-rate-refusal-says-when-to-come-back)).

A session call costs the host less than a fresh run, though not by as much as its
latency suggests. On one development machine (24 cores, WSL2, docker under `runc` and
under gVisor, 2026-12-10), counting the CPU of plimsolld and the docker CLI it starts,
dockerd, containerd and the sandbox: a call into a session cost 2.3 to 4.6 times less
host CPU than a fresh run (a snippet the costliest), and a small file read 11 times less,
since no cleanup runs after it; in wall time a call answers 4 to 7 times faster. One session driven back to back, each call waiting
for the last, reached 432 cells a minute under `runc` and 391 under gVisor; every other
call kind but a small file read was slower.

- **600 a minute** is the smallest round number above one closed loop's ceiling under both
  runtimes, with about 40% to spare, so a single loop never meets the limit. Sizing it
  instead to the host CPU of 30 fresh runs a minute would give 66 to 80 a minute, a sixth
  of what one loop makes, which would stop the workload sessions are for. At 600 a minute
  of the costliest kind a caller draws at most about 1.5 cores of host CPU under `runc`
  and 2.5 under gVisor on that machine.
- **A burst of 60** matches the host CPU of the run limit's burst: 60 snippets cost 9 to
  15 CPU-seconds there, 30 fresh runs 12 to 17. A loop has one call in flight per
  session, so 60 also covers four sessions opening and staging their files at once.
- **What it cannot prevent.** Under gVisor, one loop at its own speed slowed another
  caller's fresh runs by 14% at the median on that machine (26% beside four loops); under
  `runc`, 0 to 8%. No rate that lets a loop run avoids that. With a
  [withheld set](ship-scan.md) the scan takes its token from the call's own bucket, once,
  so a scanned session call spends a session-call token; at session-call rates the
  caller's share of the scan's slots, not the rate, bounds the cores its scans hold.

These are one machine's numbers, before the cleanup after each call is made cheaper. A
deployment sets its own: a lower rate for less harm to other callers on a small host, at
the cost of slower loops; a higher one when its callers run several loops each.

## Requests that are refused

A request refused because it is too large, malformed or holds too much spends neither rate above,
and it stops none of its caller's other calls. What bounds the cost of such requests is their size
and how many are read at once: at most 8 MiB of each, compressed or not, and as many of one caller's at a time as
`SANDBOX_MAX_CONCURRENT` (8 by default); one more is refused, limit `queue`. Reading 8 MiB takes
from a few milliseconds, for one large file, to more than half a second, for JSON of millions of
numbers (one machine's figures), so one caller can keep that many cores busy with requests that
are refused, and a small host sets a lower number. The same number bounds the memory. A compiled
simulator's run sent as JSON takes the most: eight at once, about 28 KB each when compressed, took
1.5 GB, and 670 MB with `SANDBOX_MAX_CONCURRENT=4` (one machine's figures). With several
callers, twice that number is read at once in all, and it took up to 2.5 GB. Give the daemon 4 GB of
memory, or 2 GB with `SANDBOX_MAX_CONCURRENT=4`; one caller alone needs 2 GB (at 1 GB it was killed).

One request may hold 100,040 list items and nested messages in all, or that many items in each list
when it is JSON. That is what the largest request holds, a compiled simulator's 100,000 parameter rows
and 32 software identities, and room for the few messages they are nested in. The daemon counts before
it builds the request in memory, and refuses a request with more.

## What `Describe` states

`Describe`, the procedure that reports what a daemon offers, states `supports_sessions`,
the lifetime and the idle timeout.
