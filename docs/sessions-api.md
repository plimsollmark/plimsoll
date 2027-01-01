# The session API

For the author of a client or of a program that uses one: every call, field, outcome and
error. The guide to start from is [sessions.md](sessions.md). How to turn them on:
[settings](sessions-settings.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[floor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#floor),
[tier](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#isolation-tier),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[cell](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell),
[run record](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#run-record),
[grant](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
[gVisor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor),
[E2B](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#e2b),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

- [The calls](#the-calls)
- [What the daemon guarantees](#what-the-daemon-guarantees): the owner, the order, the end, capacity
- [Files](#files): the nine operations, their scopes and limits
- [The repeat hint](#the-repeat-hint)
- [What every provider's sessions are tested for](#what-every-providers-sessions-are-tested-for)

Cells, the code a session's kept interpreter runs, are in [cells](sessions-cells.md).

## The calls

Four procedures beside `Run`, which also runs a cell by itself
([a cell for one call](sessions-cells.md#a-cell-for-one-call)):

- `OpenSession` returns a session ID (128 random bits), the session's
  <dfn>*fingerprint*</dfn> (the SHA-256 hash of the ID), the tier measured at open, and
  when the session expires. The request's floor is checked twice: against the tier the
  provider states, before anything is made, and against the tier the opened session
  measured, before the open answers. An opened session below the floor is closed and the
  open refused, `FailedPrecondition`, marked not dispatched, reason `isolation`: an open
  carries none of the caller's code, so nothing of the caller's has run in it. The request may name the languages the session's cells will
  use (`languages`), as a hint: a daemon with a warm pool then hands over a
  sandbox with those interpreters already running ([a warm pool](sessions-docker.md#a-warm-pool)). A
  hint changes how fast the first cell answers, never what runs: a cell in any language
  the daemon states still runs, a language the session's image does not run is dropped
  from the hint, and only a name plimsoll does not know (a typo) is refused, marked not
  dispatched. An open may also be `warm_only`: it is handed a waiting pool sandbox or
  nothing. With none it may hand over (no pool, none waiting, or none that may live as
  long as the session asks), it is refused, marked not dispatched, reason `capacity`,
  and no sandbox is made, so a caller that would rather run fresh than wait for a
  session's sandbox to be made can do so; every provider without a pool, the ones
  billed by the second included, refuses it the same way, and it never closes another
  session of the owner to make room. `Describe` states the pool's size
  (`session_pool`, 0 when there is none), so a client knows when a warm-only open can
  succeed. A daemon that predates `warm_only` would ignore it and make a sandbox (on
  `e2b` one billed by the second), so the field came with protocol 5,
  which such a daemon refuses before it reads the open: no client has to ask `Describe`
  first. A session that finishes opening after its caller gave up
  is closed at once, since nobody holds its ID. An answer already on its way when the
  caller gives up is still lost, and that session holds its place until it expires; the
  per-caller session cap bounds how many such places one caller can leave behind.
- `SessionRun` is a `Run` request with the session ID: a snippet, a project, or a
  cell, code for the session's interpreter
  ([cells](sessions-cells.md)). A
  <dfn>*module run*</dfn>, which runs a compiled simulator once per row of a parameter
  table, has no session form; a cell runs by itself through `Run` too
  ([a cell for one call](sessions-cells.md#a-cell-for-one-call)). `SessionRun` answers a `RunResponse` and, when the session
  ended during the call, why. A session that the cleanup after a call ends is reported to
  the next call.
- `CloseSession` ends the session, or collects one that ended by itself. It states how
  many calls ran and the <dfn>*digest*</dfn> (the SHA-256 hash) of the last call's record.
  Closing a session again in any of the official clients, once the daemon has answered a
  close with that count, returns the first close's answer and sends nothing, while a close
  that got no count back (lost on the way, timed out, or refused) is sent again. The daemon forgets a session once
  a close has worked, so a close sent again after its answer was lost gets `not_found`, never
  the count. One exception: a close whose caller had already stopped waiting, on a daemon that
  [lets calls finish](sessions-takeover.md#letting-a-call-finish-when-its-caller-leaves), can be sent again for its count.
- `AttachSession` lets another process take an open session over
  ([carrying a session on](sessions-takeover.md)). It runs no code.

Every `CloseSession` carries the session's <dfn>*ownership generation*</dfn>, a number
that starts at 1 when the session opens and goes up by one each time a process takes the
session over. Every `SessionRun` carries the <dfn>*session head*</dfn> as the client last
saw it: the generation, the number of calls the session has answered or ended, and the
digest of the last call's record. A request with an older generation is refused before
anything runs (`FailedPrecondition`, marked not dispatched, reason `permission`); one with no
head, a zero generation or a malformed head is refused as malformed (`InvalidArgument`,
marked). A call whose count or digest is not the session's is refused under the session's
turn, before anything runs (`FailedPrecondition`, marked, reason `request`), with the
daemon's head attached as a `SessionHeadMismatch` detail; nothing moves. The official
clients track the head exactly, so they take that refusal to mean another writer or a bug,
and stop the session. Because a daemon that predates the head would ignore it and run a
call this one refuses, the head came with protocol 8.

Each request carries the <dfn>*protocol number*</dfn>, the protocol version the client
speaks, and gets the same check as `Run`: a daemon serving a different version refuses it
before reading the payload. A daemon that knows sessions but has none to offer
(its provider keeps none, or `SANDBOX_MAX_SESSIONS` is unset) answers `OpenSession`
`Unimplemented`, marked not dispatched; `SessionRun` and `CloseSession` then name a session
it does not have, and get `NotFound`, also marked. A daemon that predates sessions also answers
`Unimplemented`, since it has no such procedure, and nothing ran, but it cannot attach
the mark, so the client sees an unmarked error. Placement never reaches that case: it
opens a session only on a daemon whose `Describe` states session support, which an
older daemon never does. Session calls use a request message
of their own, so an older daemon can never drop the session ID and run the payload as a
fresh run.

From Go:

```go
remote, _ := client.New(url, client.WithToken(token))
s, err := remote.OpenSession(ctx, client.SessionOptions{MinimumIsolation: sandbox.IsolationContainer})
res, err := s.RunJavaScript(ctx, sandbox.Request{Code: `require("fs").writeFileSync("/tmp/a", "1")`})
res, err = s.RunJavaScript(ctx, sandbox.Request{Code: `console.log(require("fs").readFileSync("/tmp/a", "utf8"))`})
summary, err := s.Close(ctx)
```

## What the daemon guarantees

- **One owner.** The session belongs to the <dfn>*principal*</dfn> that opened it: the
  authenticated caller, as the daemon's clients file names it. An unknown ID and another
  principal's ID get the same `NotFound`, so an ID's existence never leaks. The ID works
  like a password for the session, so it is never logged or recorded; audit lines and
  records carry the fingerprint instead. With no auth configured (open dev mode, which the
  daemon warns about at startup) every caller is the same anonymous principal, so there a
  session is protected by its ID alone.
- **One call at a time, in order.** Calls run one after another, never at once. While
  one runs, one more call (or the close) may wait for its turn; any further one is refused
  at once, `ResourceExhausted` marked not dispatched (reason `capacity`), since a client
  makes one call at a time and a parked request holds a handler and a connection. The daemon
  has 6 minutes 30 seconds to answer a call, its wait for the turn included, so one that waited
  more than about a minute and a half and then ran for its whole 5 minutes can lose its answer. Each
  call's record names the digest of the previous call's record and its own number,
  counting from 1. Every official client checks every record against the
  chain it has seen, so a call made by anyone else holding the ID shows as a gap at the
  next call and at the close (`DataLoss` wrapping `record.ErrChain` in Go). The chain counts
  every call that may have run: one that ended in an error not marked not dispatched gets a
  record with no result and the error's code, and the session goes on
  ([run-records.md](run-records.md#a-session-call-that-may-have-run-but-got-no-result)). A call
  whose answer never arrived leaves the client unable to follow the chain, so it sends
  nothing more on that session.
- **The end has its own error.** A call on an ended session is refused
  `FailedPrecondition`, marked not dispatched, with a `SessionEnded` detail; the Go client
  restores it as `sandbox.SessionEndedError` (`errors.Is(err, sandbox.ErrSessionEnded)`).
  The detail is believed whatever the code: a call answered `Canceled` or
  `DeadlineExceeded` with a `SessionEnded` detail was canceled or ran out of time, and its
  session ended too, and every client reports both (in Go, `errors.Is` matches the context
  error and `sandbox.ErrSessionEnded`).
  A session ends when it is closed, when its lifetime runs out, when its files pass the disk
  budget, when its sandbox's main process ends, when the provider cannot give the next call
  a clean sandbox, when the sandbox changed under it, when the daemon closed it for a newer
  session of its owner (`replaced`) or because nobody claimed it (`unclaimed`, below), or
  when the daemon shuts down. The daemon keeps the final count of a session that ended by
  itself for 10 minutes, so its owner's `CloseSession` still gets it, and a call in that time
  is told why the session ended. Later, and after a daemon restart, a call on it is refused
  `NotFound`, `no such session for this caller`, with no reason.
- **A session nobody claimed is closed.** If no request names a session before its first
  idle timeout (a call, even one refused before it ran, or a close), the daemon closes it
  instead of suspending it, with the end `unclaimed`. That is what a session looks like
  when the answer to its open never reached the client (the connection dropped, the client
  refused an answer that did not carry its request's ID back, the client crashed after
  sending): nobody can then use or close it, and it would hold its place under the session
  caps, and until a suspend its concurrency slot and any paid time, for its whole lifetime.
  The daemon cannot tell that from a client that opened ahead of calls that have not come. A session that
  never suspends (`SANDBOX_SESSION_IDLE=0`) waits 5 minutes, the idle timeout's default.
  The cost falls on a client that opens a session ahead of use and makes its first call
  after the idle timeout: that call is refused, not dispatched, with the end `unclaimed`.
  Nothing ran in the closed session, so a new one loses nothing; `CodeSandboxes` opens it
  by itself, so a `warm` that its conversation does not use within the idle timeout costs
  one more open.
- **A close is tried once and always ends the session.** That holds for a caller's
  `CloseSession` and for the closes the daemon makes by itself: of a session nobody
  claimed, of one it could neither suspend nor pay for ([E2B](sessions-e2b.md#time-crashes-and-the-plan)), of one a newer session
  of its owner replaces, of one its open cannot hand over (the caller gave up, or what
  opened does not meet the floor or the software rule), and of a pool sandbox that has
  served its one call. The session is over at once: every later call is refused, not
  dispatched. Deleting its sandbox can take longer. A `CloseSession` waits for the delete
  within its own deadline; one that timed out may be sent again, and answers with the
  session's count once the sandbox is gone. A provider's error at the close is logged with
  the reason for the close and is not tried again. A provider written outside this
  repository is held to the same rule by the shared provider tests
  ([sandbox/sessiontest](../sandbox/sessiontest/)).
- **Capacity.** A running session holds one of the daemon's concurrency slots (the runs
  allowed at once), and with it its share of the total memory budget,
  `SANDBOX_TOTAL_MEMORY_MB`. A suspended session whose sandbox was stopped holds none; the
  call that resumes it takes a slot first, and a capacity refusal there ran nothing and is
  safe to retry. A paused docker session keeps its slot, because a paused container keeps
  its memory. A session that ends keeps its slot until its sandbox is deleted, since the
  sandbox holds its memory until then; the call that ended it says so in its own answer
  at once. Every call
  is charged to the caller's rate of session calls (`SANDBOX_SESSION_CALLS_PER_MIN`; a call
  naming a session the caller does not hold is refused before it, spending nothing).
  Opening a session is charged like a run, to `SANDBOX_RATE_PER_MIN`. A call
  gets the daemon's own timeout ceiling (five minutes, or `SANDBOX_MAX_RUN_TIMEOUT` on e2b when that is longer), exactly as a run does.

## Files

A **file call** is one operation on a session's files (a read, a write, a
listing), carried out inside the sandbox by plimsoll's own helper program, started as the
[guest (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#guest)'s
own user. It is a session call like a snippet, a project or a cell (`SessionRun` with a
`files` payload), so it gets what every session call gets: the head, the floor, the software
rule and the request ID's echo are checked, it is one call in the session's chain, and it has
a run record. What differs is the answer: typed fields (a kind, a size, the bytes read, an
error code), never text written inside the sandbox, so a client never parses a shell's words to
learn that a file is missing. The helper's side of it (its commands, how it opens each path, its
exit codes) is [session-files.md](session-files.md).

### The nine operations

| Operation | What it does | What it answers |
|---|---|---|
| `stat` | looks at one path; a link at the path is reported as a link, not followed | the kind (`file`, `dir`, `link`, `other`), the size, the permission bits |
| `read` | reads up to `max_bytes` (1 byte to 8 MiB) from `offset` | the bytes, and the file's size as its open saw it, so a reader of many pieces checks each piece against it with no extra call |
| `write` | writes `content` (at most 4 MiB): `replace` (the helper's own file, put at the name in one step: a write answered with an error leaves the name as it was; [what a success proves, and what a call with no answer may leave](session-files.md#writes-how-they-publish-what-a-success-proves-what-a-failure-leaves)), `create_only` (refuses a name already there) or `append`; `make_parents` makes the folders on the way | the bytes written |
| `list` | a folder's entries, or with `recursive` every entry below it, only those matching the glob `match` when one is given; one page per call | per entry its path from the folder, its kind and its size (a folder a recursive listing could not enter is listed with the kind `unreadable`, and the walk goes on); `more` when the page ended at its budget |
| `read_many` | up to 16,384 files in order, each up to `max_bytes_each` | per path its bytes and size at open, or its own error code (one file's error does not fail the call); `more` when the next did not fit |
| `make_dir` | makes a folder; with `parents`, the folders on the way too | nothing |
| `remove` | removes a file or a link (never its target), or with `dir` an empty folder | nothing |
| `rename` | moves `from` to `to` in one step; without `replace`, a name already at `to` is refused by the rename itself | nothing |
| `join` | makes one file of `pieces`, files that `create_only` writes made, in order, and removes them: how a write past 4 MiB ends. `replace` or `create_only`, as `write`; `sha256` is the SHA-256 the pieces' bytes must have. Each piece is opened once and copied through what was opened; pieces that are not the content asked for (one gone, a link, not a regular file of at most 4 MiB, or bytes with another digest) are refused with the error `changed`, and nothing is written. The digest is of the bytes the helper copied, not of what the name holds afterwards, and a join with no answer may have left a changed name ([how](session-files.md#writes-how-they-publish-what-a-success-proves-what-a-failure-leaves)) | the bytes joined |

There is no recursive remove, copy, change of owner or mode, watch, or search of contents: a
session's shell has `rm -r`, `cp` and `grep` for those. A listing's next page is asked for with
`after`, the last path of the page before; entries come sorted by their bytes, folders depth
first. `match` is matched by the helper, part by part: `*`, `?` and `[...]` within one part,
`**` as a whole part for any number of parts, and a leading dot is not special, so `*` matches
`.env` ([the rule and its shared test vectors](session-files.md#glob)).

Every answer carries an `outcome`: `completed` when the helper answered, else `timed_out`,
`protocol_error` (an answer the daemon could not read) or `runner_failed` (the helper ended
without one). A completed call that failed carries an `error` from a closed set (`NOT_FOUND`,
`IS_DIR`, `NOT_DIR`, `EXISTS`, `SYMLINK`, `NOT_REGULAR`, `PERMISSION_DENIED`, `TOO_LARGE`,
`NO_SPACE`, `READ_ONLY`, `NOT_EMPTY`, `SCAN_LIMIT`, `OTHER`) and the name of the system error it
came from (`ENOENT` and so on). A file that is not there is such an answer, as a nonzero exit
code is for a command, not a transport error. Paths are bytes on the wire, not text: a file's name
may hold any byte but `/` and the zero byte, which is not always UTF-8, so a name a listing
returns is named back by the same bytes.

### Scopes, and which providers state them

A file call names its paths in one of two scopes:

- **The work scope**: a path relative to the session's work folder (`/work` on docker and E2B),
  at most 4,096 bytes, its parts separated by `/`, none empty, `.` or `..`. The kernel resolves it
  beneath the work folder in one step, and a symbolic link is followed only while it stays inside
  (a virtual environment's `bin/python`); one that leads out is refused, `SYMLINK`. This promise
  needs a work folder that is a mount of its own, since otherwise a process of the session could
  move a folder out of the work folder while a call holds it open
  ([why](session-files.md#scopes)). For the same reason the work scope never crosses a mount
  below the work folder (an image or template that mounts another folder at `/work/shared`): a
  path across one is refused, `PERMISSION_DENIED`, and a recursive listing lists its folder as
  `UNREADABLE`; the sandbox scope reaches it.
- **The sandbox scope**: an absolute path, resolved as the guest's own shell resolves it, links
  followed. The sandbox's walls, not the work folder, are the boundary.

| Provider | Scopes its sessions state |
|---|---|
| `docker` | both: `/work` is a size-capped in-memory filesystem of its own. The work scope needs Linux 5.8 or later, or gVisor ([why](session-files.md#scopes)); the startup check starts it once, and where the kernel is older the sessions state the sandbox scope alone |
| `e2b` | both: the open bind-mounts the machine's `/work` on itself, as root, before any of the session's code, and puts the helper in the machine, since E2B's templates do not carry it ([E2B](sessions-e2b.md)). No startup check reads E2B's kernel: on one before Linux 5.8 every work-scope call would answer a file error whose errno is `ENOSYS` |
| `openshell` | the sandbox scope alone (below) |
| the rest | none: they keep no sessions, and Docker Cloud's sessions are not offered |

A session states its scopes in `Describe` and in the open's answer (`file_scopes`, beside
`work_dir`, the work folder's absolute path), and the daemon refuses a call in a scope the
session does not state before anything runs (marked
[not dispatched (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
reason `unsupported`), whatever the client believed. The scope is part of the request's
[digest (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#digest),
the hash a run record carries of it, so each call's record states the scope it used and no
record claims the work scope's confinement for a call made in the other. Each provider passes
the conformance suite's file cases for the scopes it states.

**Why the `openshell` provider states the sandbox scope alone.** An
[OpenShell (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#openshell)
session's work folder,
`/tmp/work`, is not a mount of its own, and nothing stops a move out of it. Two measurements on
OpenShell v0.1.2 with its docker driver (2026-11-27): `/tmp/work` is a plain folder on the
container's own writable layer, whose only mounts are `/proc`, `/dev`, `/sys` and a few files and
folders of docker's and OpenShell's own, and the code in the sandbox runs as an ordinary user that
cannot make one; and the sandbox's Landlock policy (a Linux facility that limits which files a
process may reach) grants `/tmp` every right, the right to move a folder to another parent
included, so a process of the session moved a folder out of `/tmp/work`, and `/tmp/work` itself,
with no refusal. The one mount the provider could ask for there, a size-capped in-memory
filesystem through the sandbox's driver settings, is discarded when the sandbox stops, which a
suspend does. So the provider states the sandbox scope alone, and a confined `Workspace` there
checks its paths by name: a path whose `..` or absolute form leads out of the work folder is
refused before any call, but a link inside the work folder that points out of it is followed,
bounded by the sandbox's walls ([openshell.md](openshell.md#sessions)).

### What a call proves, and what one that failed may have left

A completed call proves what the helper did at that call, and its record states the request the
daemon sent and the answer it got: a read's bytes are what the file held when it was read, and a
successful write's bytes were written, synced and published at the name. It does not prove that
the file still holds them later: code in the session owns its files and may change them between
calls or during one, so a sequence of reads is no snapshot of a file at one moment. A call
answered with an error, and one that got no answer (its deadline passed, the helper was killed,
the connection went), may each have left a change behind, which differs by operation; the helper's
contract has the table ([what a success proves, what a failure leaves](session-files.md#writes-how-they-publish-what-a-success-proves-what-a-failure-leaves)).
A call with no answer gets a record with no result, and the session goes on
([run-records.md](run-records.md#a-session-call-that-may-have-run-but-got-no-result)). No
official client repeats a `write`, `join`, `make_dir`, `remove` or `rename` after it got no answer: a
request ID makes an answer trustworthy, not a call repeatable.

### Limits

| Limit | Value | Why |
|---|---|---|
| One write's content | 4 MiB | the files a project call may carry, and well inside the daemon's 8 MiB request cap once base64 makes it a third larger on the wire. `Workspace.write` of more writes each 4 MiB piece as a file of its own and ends with one `join`, which publishes the whole file or, when it answers an error, leaves the name as it was. The pieces are removed only after the file is published, so until then the work folder holds the content twice: on docker's default 128 MiB work folder a write of about 60 MiB or more fails with no space left, the name as it was |
| Pieces in one `join` | 512 | each piece holds an open file in the helper from its check to the join's end, and 512 is half of the 1,024 open files a process gets by default; at 4 MiB a piece that is 2 GiB. The work folder must hold the content twice until the join is done |
| One read, and one `read_many` file | 8 MiB | the most one answer takes; a longer file is read in pieces, each checked against the size its open stated |
| Paths in one `read_many` | 16,384 | the helper's own bound. The 8 MiB request cap bounds the paths' bytes too, since they travel in base64, so `Workspace.read_many` and the Agent Framework file store send at most 4 MiB of path bytes a call |
| A `list` page (`budget_bytes`) | 8 KiB to 6 MiB | the least page (8,192 bytes) holds the largest entry a listing can answer, a path of 4,096 bytes with its kind and size, so a page that ends with `more` always holds at least one entry and asking again always makes progress. The largest is 6 MiB so that every page fits the 32 MiB answer the clients accept: a page of the shortest names is up to 5 times as long in the JSON the Python and TypeScript clients read. Up to v0.39.0 it was 8 MiB, and such a page could be refused |
| A `read_many` page (`budget_bytes`) | 8 KiB to 8 MiB | the most one answer takes; its contents are a third longer in base64, well inside the 32 MiB |
| One path | 4,096 bytes | Linux's own bound on a path |

A recursive listing also stops at bounds of its own (entries read, names held, depth), past which
the call answers `SCAN_LIMIT` rather than a cut list ([paging](session-files.md#paging)); list a
folder further down.

A file call carries no [capability grant (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
so it reaches no network. Every path it names, a write's content, a listing's glob and cursor,
and a rename's target pass the [ship scan](ship-scan.md#what-it-reads-and-when) as a project's
files do. Its audit line names the operation, the scope, the bytes sent in and returned, the
entry count, the error and the outcome, never a path, a name from a listing, a glob or content,
and `/metrics` counts file calls by operation, outcome and error. On every provider the cleanup
between calls is skipped after a call the helper answered that cannot add to the disk (it started
only the helper, which has exited), and runs after any other call: after an answered `write` or
`make_dir` too, since that cleanup is where the session's disk is measured.

### From the clients

- **Python**: `Session.run_files(op)`, `op` one of the classes of `plimsoll_client.files`
  (`FilesStat`, `FilesRead`, `FilesWrite`, `FilesList`, `FilesReadMany`, `FilesMakeDir`,
  `FilesRemove`, `FilesRename`, `FilesJoin`, each with a `scope` of `"work"` or `"sandbox"`), answering a
  `FilesResult` (`outcome`, `error`, `answer`); `AsyncSession.run_files` for the async client;
  `Session.file_scopes` and `Session.work_dir` as the open stated them. `Workspace`
  (`plimsoll_client.workspace`) builds an agent's file tools on them and raises Python's own
  errors (`FileNotFoundError`, `IsADirectoryError`, `PermissionError` and so on): `stat`, `read`,
  `read_pieces`, `read_whole`, `read_head`, `write`, `edit`, `list`, `glob`, `read_many`,
  `make_dir`, `remove` and `rename`, each a file call or a few, never shell text (a `write`
  past 4 MiB is its pieces and one `join`).

  ```python
  from plimsoll_client import files as fs

  session.run_files(fs.FilesWrite("notes.txt", b"hello\n"))
  r = session.run_files(fs.FilesRead("notes.txt"))
  print(r.error, r.answer.content)   # none b'hello\n'
  ```
- **Go**: `(*client.Session).RunFiles(ctx, sandbox.FilesRequest{FilesCall: sandbox.FilesCall{Op: sandbox.FilesRead, Scope: sandbox.FilesScopeWork, Path: []byte("notes.txt"), MaxBytes: 1 << 20}})`,
  answering a `sandbox.FilesResult`; `Session.FileScopes()` and `Session.WorkDir()`.
- **TypeScript**: `session.runFiles(op)`, and one method per operation: `stat`, `readFile`,
  `writeFile`, `list`, `readMany`, `makeDir`, `removeFile`, `rename` and `joinFiles`; `session.fileScopes` and
  `session.workDir`.

Each client recomputes a file call's record like any other call's, follows the chain, checks the
request ID's echo and refuses an answer whose outcome, error and answer disagree
([a file call's answer](run-records.md#a-file-calls-answer)).

## The repeat hint

When a session makes the same call and gets the same result several times in a row, its answer can say so. The hint
is **advice**: it never stops, slows or changes a run, and the run it rides beside is byte for byte the one the
session would have had without it (a test runs one script with the hint on and off and compares the results).

- **What it is.** `SessionRunResponse.repeat_hint`, beside `run` and not inside it, so it is outside the result
  digest. It carries four things: the streak (`count`, this call included), the threshold (`after`), and the two
  digests every call of the streak shares (the request digest and the result digest, as the record states them).
  Nothing the sandboxed code wrote, no code, no output. A call that reaches the threshold carries it, and so does each call
  after it, while the streak lasts.
- **What counts.** Consecutive answered calls with the same request digest and the same result digest. A different
  request, a different result, a call that ended without an answer, or a file call that changes the sandbox (write,
  make directory, remove, rename) ends the streak. A call the daemon refused before running anything is not a
  call and does not touch it. Cells, snippets, projects and the file calls that only read count.
- **Off unless both ask.** The operator enables it with `SANDBOX_SESSION_REPEAT_HINT=1`, and the caller asks per
  session at open (`repeat_hint` in Go's `SessionOptions.RepeatHint`, Python's `open_session(repeat_hint=True)`,
  TypeScript's `openSession({repeatHint: true})`, Rust's `OpenOptions { repeat_hint: true, .. }`). A daemon with the setting off **ignores** the ask rather than
  refusing the open: the ask is a hint about a convenience, and refusing would make a client that always asks
  unusable on the daemons that have not chosen it. The answer to the open says which happened:
  `repeat_hint_after` is the threshold, or 0 for a session without the hint (`Session.RepeatHintAfter`,
  `repeat_hint_after`, `repeatHintAfter`, Rust's `repeat_hint_after()`). A session attached from a checkpoint is not told it was asked, so a client
  that attaches reads no hint on it.
- **The threshold.** `SANDBOX_SESSION_REPEAT_HINT_N`, default 3. It is a convention taken from what comparable agent
  tools use, not a value measured on plimsoll traffic.
- **What the daemon holds.** Per session, in memory, the last request digest, the last result digest and a count,
  freed with the session. Each answer that carries the hint is one audit line (`session repeat hint`: the caller, the
  session fingerprint, the call's kind, the count and the threshold, never a digest) and one count in
  `plimsoll_session_repeat_hints_total{kind}` on `/metrics` (the kind is the call's: javascript, project, cell or files).
  Nothing else is logged or written. An attach that replays a kept answer replays no hint.
- **Reading it.** Go: `Session.LastRepeatHint()` after a call; Python: `session.last_repeat_hint`; TypeScript:
  `session.lastRepeatHint`; Rust: `session.last_repeat_hint()`. A client keeps a hint only if the session asked, and the hint names the call's own
  request and result digests.

**What it does not claim.** It does not say the caller is stuck: a poll that waits for an unchanged state repeats on
purpose. It does not say how many calls or how much money repeating wasted, and no detection rate is measured: a
result that carries a timestamp or a process id never repeats, so the hint stays silent there, as it does for a
`Workspace.run` of the Python client with an environment or a stdin ([why](python-client.md#agent-workspace)). It counts
repeats of one call with one result, nothing else.

## What every provider's sessions are tested for

A provider states that it has sessions only once it passes the shared test suite in
[sandbox/sessiontest](../sandbox/sessiontest/), which every implementation runs. The suite
checks that:

- files persist across calls, including between a snippet call and a project call, and
  every call runs in the same work directory, so a snippet finds a project's files by
  their relative paths;
- sessions share nothing;
- no process a call leaves behind reaches the next call: not a detached child, not a
  `setsid` grandchild, not a background child (the cleanup kills them after the answer,
  before the next call starts);
- a call's deadline ends the call and not the session;
- a call whose output a leftover process holds open still returns (whether at its
  deadline or earlier is the provider's choice, and is logged rather than checked), and
  the process holding the output dies;
- a suspend keeps the files;
- a floor above the session's <dfn>*isolation tier*</dfn> (how strong its sandbox's walls
  are: `process`, `container`, `kernel` or `vm`) is refused before dispatch;
- close and the lifetime end the session.
