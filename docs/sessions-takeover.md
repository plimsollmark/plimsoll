# Carrying a session on from another worker

For a job that moves between processes: how a second worker takes over what the
first one opened, and what happens to a call whose answer was lost.
The guide to start from is [sessions.md](sessions.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[tier](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#isolation-tier),
[floor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#floor),
[digest](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#digest),
[fingerprint](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#fingerprint),
[ownership generation](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#ownership-generation),
[run record](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#run-record),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[checkpoint store](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#checkpoint-store),
[grant](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
[E2B](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#e2b),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

- [Checkpoints](#checkpoints): what the second worker needs, and what is checked
- [A call whose answer was lost](#a-call-whose-answer-was-lost), and [recovery](#recovery-after-a-takeover)
- [Letting a call finish when its caller leaves](#letting-a-call-finish-when-its-caller-leaves)
- [The checkpoint store, and examples](#the-checkpoint-store-and-examples)
- [What taking a session over does not do](#what-taking-a-session-over-does-not-do)
- [What the daemon keeps of an answer](#what-the-daemon-keeps-of-an-answer)

A worker here is any process of your application that sends plimsoll calls:
a job runner, a web server, a durable workflow's step. A session belongs to the worker that
opened it until another worker of the same caller takes it over with `AttachSession`; the
first one's later calls and close are then refused, so two workers never run code in one
session at once. This is for a job that moves: a workflow step retried on another machine,
a conversation picked up by another server.

## Checkpoints

**What the second worker needs: a checkpoint.** A <dfn>*session checkpoint*</dfn>, or
checkpoint for short, is what the first worker saves after each call: the session's fingerprint, its ownership generation, the
number of calls it has seen, the digest of the last call's record, and the policy the
session stated at open (provider, tier, the sentence beside the tier, software, the floor
and software rule the open asked for, the lifetime and idle timeout), plus the
application's own short name for the daemon. The daemon's own count and last digest are the
session's head. A checkpoint holds no secret: not the session ID, not the
credential. Keep it where only your application can write, because a checkpoint someone
else wrote could point your worker at the wrong session. The Go, Python, TypeScript and Rust clients read
and write one JSON form of it, so a checkpoint a Python worker saved can be used by a Go,
TypeScript or Rust worker.

**What the daemon checks.** The attach names the session by its fingerprint and sends the
checkpoint's generation, count and last digest. Under the session's turn (the same one
calls wait for, so an attach waits for a call in flight), the daemon compares them with its
own. An equal generation and head takes the session over: the generation goes up by one,
and the answer returns the session ID, for use in memory only, with the session's policy.
A generation that is not the current one is refused as a stale owner
(`FailedPrecondition`, marked not dispatched, reason `permission`); a head that is not the
checkpoint's is a checkpoint mismatch (`FailedPrecondition`, marked, reason `request`).
Neither moves anything. An unknown session, another caller's, a closed one, an ended one and
one past its lifetime all get the same `NotFound`, with the same text. Every attach costs
one of the caller's starts (`SANDBOX_RATE_PER_MIN`), a refused one included.

**What the client checks.** The answer must repeat the checkpoint exactly: the
fingerprint (and the SHA-256 of the returned session ID), a generation one past the
checkpoint's, the checkpoint's head, and every policy field. Any difference is data loss,
and the client does not close the session: a bad answer gives it no right to destroy a
session another worker may be using. A failed or canceled attach is never retried, since the
daemon may have taken the session over already.

## A call whose answer was lost

An <dfn>*explained gap*</dfn> is a
takeover across one call whose answer never reached its worker, which the attach names. A
worker that sends a call and then
dies, is canceled or times out leaves the daemon one call ahead of its last checkpoint:
the call may have run. A plain attach from that checkpoint is a mismatch, and nothing moves.
If the attach names the call, by the digest of its request (the request digest every run
record carries), the daemon takes the session over when, and only when, the checkpoint is
exactly one call behind, the session's last record follows the checkpoint's last record,
and that record carries the named request digest. It returns that record, and the call's answer
when the daemon still keeps it ([what the daemon keeps of an answer](#what-the-daemon-keeps-of-an-answer)): the call was
dispatched once. The record says whether the daemon answered it: a
result digest when the daemon answered (the answer then never reached the worker), which
does not show that the call ran to its end (a step stopped at its time limit and a setup
that failed are answers too), or an unanswered code when the call ended without an answer
(for example `canceled`, when the worker that sent it went away and the daemon
[stopped the call](#letting-a-call-finish-when-its-caller-leaves)), which does not show that
it started: it may have done none, part or all of its work.
The client checks the record itself (its own digest, its version, that it states a result
digest or an unanswered code and not both, a code from the closed set, the session, its
place right after the checkpoint, the named request digest and the evidence the session
stated at open) and refuses an answer that carries such a record unasked. Every other gap,
a digest named or not, stays a mismatch, so a gap nobody can explain never moves ownership. A digest named when the head equals the checkpoint attaches
as usual: the call never ran.

**A returned answer is checked like any other.** The client refuses, as data loss, an
attach answer that carries an answer with no lost record, and an answer whose record is not
the lost record, whose result's digest is not the record's result digest, or whose evidence
differs from the session's. A checked answer is the call's real output, so the application
can carry on from it instead of guessing whether to run the call again.

## Recovery after a takeover

A session taken over across an explained gap is
<dfn>*recovering*</dfn>: every call is refused before anything is sent (the clients use
the same words: Go `ErrRecovering`, Python and TypeScript `RecoveringError`; the refusal is
marked not dispatched, reason `request`) until the application says it has handled the
lost call. It reads the lost call from the session (Go `Session.LostCall()`, Python
`Session.lost_call`, TypeScript `session.lostCall`, each holding the request digest, the
record and the checked answer when one came back, or nothing when the session is not
recovering) and then resolves it (`Session.ResolveLostCall()` in Go,
`Session.resolve_lost_call()` in Python, awaited on the asynchronous client,
`session.resolveLostCall()` in TypeScript). A Python session that keeps its record in the application's store ([below](#the-checkpoint-store-and-examples))
writes that record ready without the lost call before it resolves, so a worker that
attaches from the store later is not recovering. Carrying on the head does not resolve it,
and neither does any call an adapter or a framework sends of its own, a stat or a
working-directory check included. A checkpoint
saved while recovering carries the lost call's request digest (`recovering_request_sha256`),
so a worker that takes the session over from it is recovering as well, with the digest but
not the record or the answer; every official client saves and reads it so. The PydanticAI and
Deep Agents adapters tell the model on its next tool call, whichever tool it is: that call
is not run, nor is any other of the same turn, and its result tells the model what the lost
call's record says and the lost call's output when the daemon kept its answer (cut to the
adapter's output limit); the tool calls of its next turn run, the lost command sent again on
purpose included. PydanticAI's adapter resolves the session once the model has answered a
request that carried the message, Deep Agents' when it gives the tool call that answer, before
the model has read it, so another caller of the same session meanwhile (the application's own
code, or another adapter given that session) has its calls sent. What
their frameworks read outside a tool call (an AGENTS.md when a run starts, for example) is
the one thing these two adapters send while a session is recovering: those reads run, leave
it recovering, and never count as telling the model, and a change asked for there is refused.
They are sent only as file calls that read (stat, read, list, readmany), and the Python
session refuses any other call meanwhile, whatever the adapter meant by it: a command starts a
shell, which sources the shell's saved exports, a file code in the sandbox can write, so it
could run that code before the model was told. So while a session recovers, plimsoll starts
nothing of the code in the sandbox. On docker plimsoll's helper answers those file calls with no
shell; on E2B and
[OpenShell (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#openshell)
a fixed shell line starts the helper, with nothing that code wrote sourced, and OpenShell's line
makes the work folder again if it is gone. This is a rule about what the client
sends, not a pause of the sandbox: a kept interpreter's threads and timers keep running and can
change files meanwhile ("What survives", under [interpreters](sessions-cells.md#interpreters-state-between-calls)),
and the daemon enforces none of it, since the recovering state is the client's. A read an
adapter makes only with a command is not answered then (Deep Agents' `read`, `grep` and
`glob`; PydanticAI's `realpath` of a path through a symbolic link). Each adapter's own page
says what its telling does not cover.

Such a read can lose its answer too, and the store's record then names two lost calls: the
one its checkpoint is recovering from (perhaps a command that changed files) and the read
after it. A worker that takes the session over from that record keeps recovering from the
first, the one the checkpoint names, and keeps the read's record, checked like any lost
call's, on a field of its own (Go `Session.LostWhileRecovering()`, Python
`Session.lost_while_recovering`, TypeScript `session.lostWhileRecovering`; nothing when there
is none); the session's head follows the read, and resolving the lost call does not clear
the field. The Go, Python and TypeScript clients answer the same shared case for this
(`attach/recovering-across-lost-call` in internal/clientcases). The field is an addition to
the Go client's API and the TypeScript client's exports: nothing in either was removed or
changed.

What the recovering state does not stop: an application that resolves and then sends the
lost call again. That is its choice, made after it has seen the outcome; plimsoll does not
know which calls are safe to repeat. A program that does not use the official clients can
skip the recovering state, since it is the clients' rule; what the daemon enforces on every
caller is the head, so a call sent from a stale view of the session never runs.

## Letting a call finish when its caller leaves

When a caller disconnects or stops waiting, the daemon stops its call. The session stays, but the
work of that call is lost, and a takeover reads `canceled` (or an answer that timed out, when the caller's
own deadline reached the daemon, which the Go client sends). Whoever runs the daemon can choose the
other way with `SANDBOX_SESSION_KEEP_RUNNING=1`: a session call that has started then runs on to its
own end or its time limit. A takeover that names the call waits for it, and gets its record, and its
answer while [the daemon keeps it](#what-the-daemon-keeps-of-an-answer).

| | Switch off (the default) | Switch on |
|---|---|---|
| The caller leaves while the code runs | the code is stopped | the code runs to its end or its time limit |
| The takeover gets | a record that says `canceled`, or a timed-out answer | the record and, while it is kept, the answer |
| The caller leaves while its call still waits for the session's turn | nothing ran | nothing ran |
| The call carries a [grant](capability-grants.md) (it may reach an outside service) | stopped | stopped too, so code nobody waits for cannot go on, say, charging a card |

What to know before you turn it on:

- **It holds for every session of that daemon,** and callers are not told which way it is set. Single
  runs, outside a session, still stop when their caller leaves.
- **Nothing a caller does stops a kept call early.** The end of its session does, and the call's record and
  answer go with it: most often the lifetime ran out, or the host ended the sandbox. So does the daemon's
  own stop. Open the session with a lifetime longer than its calls, and give
  calls a time limit you can live with. Until the call ends its session stays open, so a user already at
  `SANDBOX_MAX_SESSIONS_PER_OWNER` is refused a new one.
- **A call nobody waits for still costs.** It holds its session's place and memory up to its time limit, and a
  provider that bills by the second, such as E2B, bills for it.
- **Closing waits for the call.** A close you stop waiting for is still done when the call ends, unless the
  daemon stops first, and the call's answer goes with the session. While that close waits, a takeover,
  another call and a close sent again are refused at once, and nothing of them runs. For 10 minutes after
  it, a close sent again collects its count.
- **Canceling counts as leaving.** With the switch on, a canceled task, a `CancelHandle` or a framework that
  cancels its tool call no longer stops the code. Leave the switch off where a cancel must stop it.
- **Take the answer soon.** It is dropped when the session's idle timeout passes (5 minutes by default),
  when the next call starts, and when the session closes.
- **Do not close the session on the way out.** In Python, `with client.open_session(...) as s:` closes
  the session when an error leaves the block, a timeout included, and the answer goes with it. Keep the
  session in a variable and take it over as in [the examples below](#the-checkpoint-store-and-examples).
- **It does not survive the daemon.** A daemon that stops or crashes loses its sessions, kept calls included.
  A stop may end a kept call at once or wait for it to finish; its answer cannot be collected either way.
  It may also wait for a close left behind one. A second stop signal ends both.
- **It has been run on the docker provider only.** On E2B and OpenShell it follows from the same code and has
  not been run.

### Both ways at once: two daemons

If some programs want their calls stopped and others want them finished, run two daemons, one with the
switch and one without, and give each program the address of the one it wants:

```sh
# stops a call when its caller leaves
PLIMSOLL_TOKEN="$TOKEN" SANDBOX_PROVIDER=docker SANDBOX_MAX_SESSIONS=4 \
  PLIMSOLL_ADDR=127.0.0.1:8746 plimsolld
# lets it finish (in another terminal)
PLIMSOLL_TOKEN="$TOKEN" SANDBOX_PROVIDER=docker SANDBOX_MAX_SESSIONS=4 \
  PLIMSOLL_ADDR=127.0.0.1:8747 \
  SANDBOX_SESSION_KEEP_RUNNING=1 PLIMSOLL_METRICS_ADDR=127.0.0.1:9465 plimsolld
```

- They may share one docker host. Each leaves the other's live sandboxes alone.
- Each counts its own limits only, so divide what the machine can hold between them
  (`SANDBOX_MAX_SESSIONS`, `SANDBOX_MAX_CONCURRENT`).
- A session belongs to the daemon that opened it. Take it over there, and give the two different
  `daemon_name`s in your clients, so a checkpoint from one is refused by a client of the other before anything is sent.

## The checkpoint store, and examples

**The Python client keeps a store; the Go and TypeScript clients do not.** A Python
session opened or taken over with a <dfn>*checkpoint store*</dfn>, an object of your
application's with `load` and an atomic `compare_and_set`, passes every call through it: before
the call the stored record is marked pending with the call's request digest, after a
checked answer it is set ready at the new head, after a refusal ready as it was. A worker
that dies mid-call leaves a pending record, and the next worker's attach sends its
checkpoint and names its call, so the daemon's comparison decides: the call was never
dispatched (the heads match), or it was dispatched and is the explained gap. No timeout ever clears a pending record.
The Go and TypeScript clients take an explicit checkpoint and the store is the
application's. Their limit: a Go or TypeScript worker can name a lost call only when the
answer was lost in the same process (`Session.LostRequestSHA256` in Go,
`session.lostRequestSha256` in TypeScript), so a worker that died mid-call leaves a gap the
next worker cannot explain unless the application recorded the request digest before
sending.

From Go, two workers:

```go
remote, _ := client.New(url, client.WithToken(token), client.WithDaemonName("prod"))
s, _ := remote.OpenSession(ctx, client.SessionOptions{})
s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: "x = 1"})
cp, _ := s.Checkpoint() // save cp where only the application can write
// In another process, with the same token and daemon name:
t, err := other.AttachSession(ctx, cp, client.AttachOptions{})
```

From Python, with a store:

```python
from plimsoll_client import Client, MemoryCheckpointStore

store = MemoryCheckpointStore()  # for tests only: use storage only your app can write
key = f"{user_id}/{thread_id}"   # from identities your app verified, never model or user text
c = Client(url, token, daemon_name="prod")
s = c.open_session(checkpoint_store=store, checkpoint_key=key)
s.run_cell("x = 1")
# In another process, with the same token, store and daemon name:
t = Client(url, token, daemon_name="prod").attach_session(key, store=store)
t.run_cell("x")  # the same interpreter
```

## What taking a session over does not do

Taking a session over does not survive a daemon restart, or
recover an output the daemon did not keep (an unanswered call has none; see
[what the daemon keeps](#what-the-daemon-keeps-of-an-answer)).

**No call runs exactly once, at plimsoll's layer or any other, when its answer was lost.**
An unanswered call may have done none, part or all of its work, and nothing in the
sandbox can tell which. When a call has an effect outside the sandbox (a charge, a message,
a write to another service), put that service's own <dfn>*idempotency key*</dfn> (a
label sent with the request so the service does the work only once for that label) into the
code or its arguments, chosen by your application for that one operation, for example the
order's ID. A repeat of the call is then byte for byte the same request, and the outside
service does the work once: a granted call that sends a payment provider
`Idempotency-Key: charge-<order ID>` charges once however many times it runs, as long as
the header reaches the provider. On a [grant](capability-grants.md) it does only when the
profile's `pass_headers` names `Idempotency-Key`, since plimsoll drops every header the sandboxed
code sends that is not listed, and only from a client that sends headers: `host.post` and
`plimsoll_host.post` take a path and a body and send none, so use a
[standard client library](capability-grants.md#standard-client-libraries-in-any-language),
or an API that reads the key from the body. Without both, the provider never sees the key,
and a repeated call charges twice.

Do not pass the key through an environment variable: environment variables are a channel
into the sandbox that plimsoll keeps closed.

A takeover also does not
extend the session's lifetime or wake a suspended sandbox (the next call does,
as always), and it does not move a session between copies of the daemon. A client with a
signing recorder cannot take a session over, since the recorder cannot resume a chain it
did not sign from the first call. An attach whose answer was lost (a dropped connection, a
cancel, a timeout) may still have taken the session over, and then no official client can
use or close it: the old worker's calls are refused as stale, and the new worker never
learned the session ID. The attach claimed it, so it is not closed as unclaimed: until its
lifetime runs out (or an open for the same end user at `SANDBOX_MAX_SESSIONS_PER_OWNER`
replaces it) it keeps its place under the session caps, and until a suspend its concurrency
slot and any paid time.

## What the daemon keeps of an answer

After each answered call the daemon keeps that call's answer in its own memory, beside the
last record it already keeps, so a worker that takes the session over across an explained
gap gets the output back. It is never written to disk and never logged (the audit line says
only whether an attach returned one). It is dropped when the next call starts, when the
session's idle timer fires, at close and when the session ends, so no answer outlives the
next call or the idle timeout. A session whose idle timeout is 0 has no idle timer once
claimed, so its answer lives until the next call, close or end.

`SANDBOX_SESSION_KEPT_ANSWER_BYTES` caps one kept answer (default 4 MiB, measured as the
answer's encoded size on the wire; 0 keeps none; at most 16 MiB, so the attach answer that
carries it stays under the clients' 32 MiB limit on an answer read as JSON): above it the
daemon keeps the record only. `SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES` bounds every
session's kept answers together (default 64 MiB; 0 keeps none): an answer that would take
the total past it is not kept, its record still is, and a dropped answer gives its bytes
back. A caller
that promises its users no retention opens the session with `keep_no_answer` (Go
`SessionOptions.KeepNoAnswer`, Python `open_session(keep_no_answer=True)`, TypeScript
`openSession({ keepNoAnswer: true })`), and the daemon keeps none for that session. An answer can
hold whatever the code in the sandbox printed, a secret included, which is why it lives only as long as
it can still be asked for.
