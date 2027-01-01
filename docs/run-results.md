# What comes back, and what it means

In short: a failed run is a normal result, an error says whether anything ran, and truncation is a field of the result rather than a note inserted into the output.

Part of the [plimsoll README](../README.md).

Most sandboxes flatten every bad outcome into one error, and the caller then cannot
tell a user's broken code from a refused request from a run that may have half
happened. That distinction is the difference between retrying safely and repeating
something with side effects.

**A non-zero exit code is a normal result, not a Go error.** The user's code failed;
nothing went wrong with the sandbox. Errors cover refusals (`ErrInvalidRequest`,
`ErrUnsupported`, `ErrDisabled`, `ErrAtCapacity`, `ErrInsufficientIsolation`),
cancellation, and infrastructure faults that match none of those. A backend that
crashes with a Go panic in the middle of a run is one: the caller is answered
`Internal`, `internal error <id>`, never marked as refused before it ran (the code may
have run), and the run's audit line says the backend panicked, with where, never what
the panic carried.

### Did anything run? The error says so

An error code alone cannot answer that. `InvalidArgument` is usually a request that
failed validation, but a simulation worker (the program that runs a compiled
simulator once per row of a parameter table) can also refuse a table after its
container started. A capacity refusal can come from the daemon's limiter or from the
<dfn>*provider*</dfn>, the backend that runs the code. So a refusal raised before any
code was <dfn>*dispatched*</dfn>, handed to the provider to run, is **marked**, and the
mark carries a reason:

```go
if reason, ok := sandbox.NotDispatchedReason(err); ok {
	// Nothing ran. Safe to retry, or to send the same request to another daemon
	// when the reason allows it.
}
```

| Reason | Raised when | Worth retrying elsewhere |
|---|---|---|
| `request` | the request is malformed or out of bounds | no, every daemon refuses it |
| `permission` | missing or unknown token, missing scope, or the caller is not allowed the <dfn>*grant*</dfn> it named (permission to call listed routes of one API, stored on the server as a <dfn>*grant profile*</dfn>); or the run's grant could not be issued (an invalid grant, or its credential could not be made) | no, the caller's identity or the daemon's grant setup is the problem |
| `protocol` | the daemon serves another <dfn>*protocol number*</dfn>, the protocol version every request states | only on a daemon that speaks yours |
| `unsupported` | this provider cannot do the operation, or execution is disabled | yes |
| `isolation` | the provider's current isolation is below the request's <dfn>*floor*</dfn>, the weakest isolation it accepts, or not known right now (the provider's last check of it got no answer or did not pass) | yes, on a stronger provider; when it is not known, on any provider the floor allows |
| `environment` | the selected software identity (the exact hash of the image the run would use) is unknown or outside the caller's required set; or, in a [session (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session), the sandbox could not be confirmed (an interpreter could not start, or docker did not answer the read-back before the call); or the check a provider makes right before a run got no answer or did not pass | yes, on a backend with an approved image; a session call can be sent to the same session again, and a run whose check got no answer to the same daemon again |
| `capacity` | <dfn>*admission*</dfn> (the daemon's capacity check just before a run starts) or the rate limit <dfn>*shed*</dfn> the run: refused it at once instead of queueing it | yes, later or elsewhere |

A `capacity` refusal also says which limit shed it, in the same detail (its `limit`
field), so a caller can act on it without reading the refusal's words. In Go,
`sandbox.CapacityLimitOf(err)`; in Python, `err.capacity_limit` (and `AtCapacityError.limit`);
in TypeScript, `err.capacityLimit`.

| Limit | Shed by | Does closing one of the caller's own sessions help? |
|---|---|---|
| `sessions` | the daemon's session places are all taken (`SANDBOX_MAX_SESSIONS`) | yes, it frees one |
| `caller_sessions` | the caller holds as many sessions as one caller may (`SANDBOX_MAX_SESSIONS_PER_CALLER`) | yes, it frees one |
| `owner_sessions` | the open's owner is at its cap (`SANDBOX_MAX_SESSIONS_PER_OWNER`) and every one of that owner's sessions is running a call, or the open was warm-only | no: the daemon already closes the owner's idle session itself |
| `runs` | the daemon's runs in flight are at their cap (`SANDBOX_MAX_CONCURRENT`) | it may: a running session holds one, a suspended one none |
| `caller_runs` | the caller's runs in flight are at their cap (`SANDBOX_PER_KEY_CONCURRENT`) | it may, as for `runs` |
| `rate` | the caller's runs per minute are spent (`SANDBOX_RATE_PER_MIN`, also charged by a session's open and an attach), or its session calls per minute (`SANDBOX_SESSION_CALLS_PER_MIN`); the text says which | no, only time gives them back |
| `paid_seconds` | today's paid seconds are spent, the caller's or the daemon's (`SANDBOX_PAID_SECONDS_PER_DAY`), until 00:00 UTC | no |
| `queue` | a short line is full (requests being decoded, calls waiting for the ship scan, a call already waiting for its session's turn) | no; retry shortly |
| `provider` | the provider's own capacity: a quota, a warm pool with no sandbox waiting, a provider shutting down | no |
| `deadline` | the call's own time ran out (its deadline passed, or its caller canceled it) before any of it was sent: while it waited for its session's turn, or while the sandbox, its grant or the provider's checks were made ready; the error's code is `deadline_exceeded` or `canceled`, not `resource_exhausted` | no; retry with more time |
| `unknown` | a daemon older than the limit field, which does not state it, or a limit this client has no name for | not known |

### A rate refusal says when to come back

A `rate` refusal also states how long until the caller's next token: the time the bucket
takes to refill one, rounded up to the millisecond, so a caller that waits exactly that
long is admitted. It is said the way gRPC and [Connect (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#connect) say it, a `google.rpc.RetryInfo`
error detail beside the mark
([the message's definition, EXTERNAL · source repo ↗](https://github.com/googleapis/googleapis/blob/master/google/rpc/error_details.proto)),
and again as the HTTP header
`Retry-After` in whole seconds, rounded up, for a program that reads only HTTP. No other
refusal states a wait: only a rate knows when a place comes back. The wait is the
daemon's own number; nothing of the request is in it.

Every official client waits it out and sends the request again on its own, but only when
the same answer, bound to its request by the echoed request ID, is marked not dispatched
with reason `capacity`: a wait beside no mark, or beside any other reason, is ignored,
since an unmarked error may have run. Each wait is the stated one plus up to a fifth more
at random, so callers refused together do not come back in the same instant. Each send
is a new request with a fresh request ID. By default a call is sent at most twice more
and waits at most 30 seconds in all; a wait that would pass that, or the call's own
deadline or timeout, is not begun, and the refusal comes back with its wait. Two waits
fit well inside 30 seconds at the defaults: one run every 2 seconds at 30 a minute, one
session call every 100 ms at 600 a minute.

| Client | Setting (0 retries turns it off) | Where the wait is read |
|---|---|---|
| Go | `client.WithRateLimitRetries(retries, maxWait)` | `sandbox.RetryAfterOf(err)` |
| Python | `Client(..., rate_limit_retries=, rate_limit_max_wait=)` (seconds) | `PlimsollError.retry_after` (seconds) |
| TypeScript | `new PlimsollClient({ rateLimitRetries, rateLimitMaxWaitMs })` | `PlimsollError.retryAfterMs` |
| Rust | `Client::with_rate_limit_retries(retries, max_wait)` | `CallError::retry_after()` |

A router across daemons (package `placement`) would rather send a rate refusal to another
daemon at once: build its clients with zero retries.

**No mark means the run may have executed**, whatever the error code, so it is never a
safe automatic retry. That is the conservative default: a refusal path that forgot to
mark its error reads as "may have run", never as "safe to repeat". The same call works
on a local provider and through the Go client: on the wire the mark is the
`plimsoll.v1.NotDispatched` error detail, a typed message attached to the RPC error,
and the client turns it back into the same Go error. A failure while authenticating
that is not a refusal (the caller canceled, the token verifier was unreachable) is not
marked either. An unmarked `deadline_exceeded` with your own deadline still ahead is a time
limit of the provider's (a cluster or a gateway that did not answer in time); the daemon does
not count that run in `plimsoll_runs_failed_total`.

**When the answer matters, use a session.** A one-time run whose answer was lost cannot be
looked up afterwards. A call in a [session](sessions.md) can: another worker takes the session
over, names the lost call, and gets its record, and its output while the daemon still keeps it
([a call whose answer was lost](sessions-takeover.md#a-call-whose-answer-was-lost)). It has to be
set up first: sessions are off until the operator turns them on, and the caller saves the
session's checkpoint before the call. It does not survive a restart of the daemon. A call
whose caller hung up is stopped, and its record says `canceled`, unless the operator
[lets such calls finish](sessions-takeover.md#letting-a-call-finish-when-its-caller-leaves).
For a one-time run, an operator can look for the caller's `trace_id` in the daemon's log.

**On the docker provider, a run's own output never marks it.** A mark there is never
decided from what the run's command wrote or the code it exited with, since the run's code
could have written both. When the <dfn>*guest guard*</dfn>
(plimsoll's own filter in front of every program it starts in a container,
[INTERNAL · the guest guard →](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)) refuses
to start a run's command, it says so on that command's standard error with an exit code of
its own, and the run's own code can write the same line and exit with the same code. So a
fresh run that ends that way is an `Internal` error without the mark, and a session's call
ends its session (`boundary_failed`) without the mark; the words the daemon logs say that
whether the code ran is not known. Only the opening of a session, before any code of the
caller's exists, is marked from it.

A few refusals happen before the daemon's own code sees the request: the RPC library
refuses a body it cannot parse, one over its size cap, or an unsupported content type,
and the HTTP server answers 404 for a procedure it does not serve (501 when callers must
authenticate). Nothing can have run
for any of them, but they carry no error detail, so the daemon marks them with the
`Plimsoll-Not-Dispatched` response header instead (`unsupported` for a 404 or a 501, `request`
otherwise). The clients read the header when the error has no detail. This covers the
Connect protocol, the only one the official clients speak. The daemon also answers gRPC
and gRPC-Web, where a body it cannot parse or one over its size cap is refused with no mark, so it
reads "may have run".

**A mark counts only if the answer is the one to your request.** A proxy or cache that
gets confused and serves one request's answer for another would otherwise make a call
that ran read "nothing ran", and a retry would run it twice. So every official client
sends a fresh random `Plimsoll-Request-Id` (32 lowercase hex digits) with each request,
and the daemon copies it onto every answer. An answer without your ID, or with another
one, is believed in nothing. A success becomes a data-loss error (the code may have run;
Go: `client.ErrAnswerNotBound`), and an error keeps its code but loses its mark, its
session end and anything else it said about the call. A daemon older than protocol 3
does not echo the ID, and protocol 3 is what makes it refuse a newer client before
running anything.

**An error answer whose body is cut short is believed in nothing too:** when the body ends
before the length its headers state, or before the closing line of a body sent in chunks,
every official client returns an error with no mark (code `unavailable`, or the caller's
own deadline or cancellation when that ended the read), whatever the
`Plimsoll-Not-Dispatched` header or the part of the body that arrived says, since the
request was sent and what came back is not the answer the daemon wrote.

**An error whose details list holds a `null` is believed in nothing too.** The daemon writes
each error detail as a JSON object, so such a body did not come from a daemon. Every
official client reads it as an answer it cannot read: the code comes from the HTTP status,
as for any error body in some other shape, and neither the details nor the
`Plimsoll-Not-Dispatched` header is believed, so the call reads "may have run". (The Go
client used to crash on it.)

For projects, per-step failures live in `Steps` and the run's conclusion is a typed
`ProjectResult.Outcome`, a stable value to decide retries on rather than a message to
match with a regular expression:

| Outcome | What happened | Retryable |
|---|---|---|
| `completed` | the steps came to a normal end: all of them ran, or the run stopped at the first that failed and the later ones did not run; read `Steps` for which ran and how each ended | no, the answer is in the result |
| `setup_failed` | preparing the project never got as far as your code: no step began | safe, nothing of yours ran; the same request fails the same way |
| `timed_out` | the run exceeded its deadline | with care; side effects may exist |
| `protocol_error` | the runner (the program inside the sandbox that runs the steps) and the host disagreed | no, this is a bug to report |
| `runner_failed` | the runner (or, on the `e2b` and `dockercloud` providers, which run each step through the platform's own command API, the provider) failed after a step began, reading an artifact or fitting the result into its size budget; `Steps` holds the steps it could still report | with care; your code ran |

A snippet has no outcome; its `TimedOut` field says the deadline passed. On `docker` the deadline
covers starting and removing the container, so a snippet that finished just before it can be
marked `TimedOut` and still carry its whole output. On `e2b` a snippet ended by SIGKILL is a
timeout when its end is read after the deadline, whoever killed it, and exit 137 when it is
read before.

For a grader (code that scores a run), treat `protocol_error` as a failed attempt.
No authenticated step result is available, and the <dfn>*guest*</dfn> (the code in
the sandbox) may already have run. Do not accept the attempt, retry it automatically,
or turn it into a passing score.
Report the protocol error to the operator separately.

A grader should also not trust a check that runs as a later step of the same project.
Every step shares one writable work directory, so an earlier step can rewrite the
files a later one runs, the tests included, and on every provider. Nothing is killed
between steps either, so a process an earlier step leaves running can write into a later
step's output and kill it or stop it: the later step's output, exit code and timed-out
mark are not the check's own (measured 2026-11-24 on `docker`, under `runc` and
[gVisor (INTERNAL · glossary →)](trainers/glossary.html#gvisor),
and on a local stand-in for `dockercloud`). On `dockercloud` every step is a script
uploaded before the first runs, so an earlier step can also replace a later step's
command. Run the check in a run of its own that the graded code never touched: the
graded run's artifacts go in as that run's files.

Read the isolation errors the same way. `ErrInsufficientIsolation` is marked
`isolation`: **no code ran**. `ErrIsolationEvidenceMismatch` is raised by the client
after a run returned weaker evidence than the floor required, so execution **may
already have happened**; it is never marked and never a safe automatic retry.

### A project behaves the same on every provider

The `docker`, `openshell`, `agentsandbox` and `wslc` providers run a project's steps
through a runner inside the sandbox; `e2b` and `dockercloud` run each step through the
platform's own command API.
Both paths keep one contract, and the suite in `sandbox/projecttest` holds every
provider but `wslc` to it, sessions included (`wslc` runs the same runner but is not in
that suite; its own tests: [wslc.md](wslc.md#tests)):

- Steps run in order in the work directory and stop at the first that fails.
- A step the run's deadline ends is reported with exit 124, with what it wrote before
  the deadline, and makes the run `timed_out`; the steps before it, and the artifacts
  the run wrote, still come back
  (an exec-based provider reads them within five seconds past the deadline, the time
  docker gives the runner).
- Artifacts come back after a failed step too. Past the 8 MiB total, the first artifact
  that does not fit and every one after it are dropped and `ArtifactsTruncated` is set.
- A link among the artifacts is followed only if it stays inside the work directory.
- Each step keeps the first 1 MiB of each output stream and flags the rest as cut; the
  step runs on, and its exit code is its own. Only a step that writes past 32 MiB is
  ended, reported as flooded: exit 153 (128 plus SIGXFSZ, the file-size signal) with
  both streams flagged, and the project stops there as after any failed step, also when
  the output came from a program the step left running after its shell exited 0. Two differences remain on `dockercloud`, whose output limits
  run inside the VM: the 32 MiB is counted for each stream separately rather than for
  both together, and past it the step is stopped by its next write to that stream, so
  a step that stops writing may still run to its end (it is reported as flooded all the
  same). And on `docker`, `openshell`, `agentsandbox` and `wslc` the runner reports all of a
  project's steps in one answer of bounded size, so across the whole project it keeps
  about 2 MiB of step output in all; past that, later output is cut and flagged even
  under a step's own 1 MiB.
- A step that kills its own shell with a signal reports 128 plus the signal, as a
  shell does.

### Output comes back exactly as the guest wrote it

Guest output is `bytes` on the wire, not a string, so arbitrary bytes survive verbatim
instead of being lossily repaired into UTF-8. If your agent emits a binary blob, a lone
surrogate (half of a UTF-16 character pair), or invalid UTF-8, you receive what it
actually wrote.

**Truncation is a field, never a marker injected into your data.** Results carry
`StdoutTruncated`, `StderrTruncated` and `ArtifactsTruncated`, and the output that is
kept has no note written into it. Nothing appends `...[truncated]` into a stream you
are about to parse, so a run that produces JSON still produces parseable JSON right up
to the cut. Some adapters that show a run's output to a model are the exception: they write
a line where they left something out.

The flags say what plimsoll dropped, not what a program never wrote. A JavaScript
[cell (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell)
run by itself that writes more than a pipe holds (64 KiB on Linux) and is then ended, by
`process.exit`, by an error or by its deadline, can lose the rest with no flag set, because Node
ends without waiting for output it has not finished writing; the same cell left to end by
itself returns all of it. A cell in a [session](sessions.md) does not lose it: its interpreter writes each line the
cell prints at once and waits for the reader. There a flag also says that plimsoll did not see
the end of the output ([cells](sessions-cells.md#interpreters-state-between-calls) says how to tell the two apart, and what is not
covered).

Flooding is classified as what it is. A project step that pushes its output past the
transfer budget, the 32 MiB a provider reads before it stops listening, is a **failed
user run** (exit 153, both streams flagged truncated) on every provider, as is a snippet
on `e2b` and `dockercloud`; it is not an infrastructure error, so it does not page
anyone and it does not get retried as though the platform failed. A snippet on `docker`
or `openshell` keeps its output to the cap and drops the rest without being ended.

## Why a snippet and a project are separate contracts

`RunJavaScript` and `RunProject` are two operations rather than one with a mode flag,
and the reason is visible in what each one can answer.

- **The answers have different shapes.** A snippet's whole story fits in one exit
  code. A project's story is an ordered list of steps plus a verdict about the list,
  which is what `ProjectResult.Outcome` carries. Forcing both into one response type
  means every caller starts by asking which kind of answer it is holding.
- **Stopping at the first failing step is a contract, not an optimisation.** A caller
  never has to reason about whether a later step ran against a broken artifact.
- **Providers differ in what they can do.** The `wasm` provider is a small interpreter
  with no compiler, no package manager and no useful file system: it genuinely cannot
  build a project, and it says so with `ErrUnsupported` rather than failing halfway.
  `Describe`, the RPC that reports what a daemon can do, reports `supports_project` so
  a gateway can advertise only what it will actually run. A <dfn>*tool*</dfn> (one named
  action a host offers its model) that appears in the menu and then refuses half its requests teaches an agent to distrust the whole menu.
- **They cost differently.** A snippet is small and fast; a project starts a larger
  image, writes files and runs a compiler. Measured through the docker provider on one
  machine (24 cores, Linux 6.6 under WSL2, Docker 29.1.3, local images, median of 20
  runs, 2026-09-29): a one-line snippet took 0.40 s under <dfn>*runc*</dfn> (the program
  Docker uses by default to start containers) and 0.45 s under <dfn>*gVisor*</dfn> (a
  replacement for runc that puts its own kernel between the code and the host's), and a
  one-file TypeScript project (compile with `tsc`, then run with `node`) took 1.95 s and
  4.1 s, five and nine times as long. A bigger build costs more. The number of runs
  that can be in progress at once is the smaller of the concurrency cap and the number
  of per-run memory allowances that fit in the total memory budget, so a heavy
  operation removes admission slots from everyone, not just its own caller.

Merging them would not remove that asymmetry. It would move it into a mode flag and
make every caller rediscover it at runtime.
