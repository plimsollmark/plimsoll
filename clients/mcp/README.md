# plimsoll MCP server

An [MCP](https://modelcontextprotocol.io) server for `plimsolld`. MCP (the Model Context
Protocol) is how an AI agent such as Claude Code, Codex or Claude Desktop calls an outside
tool. With this server the agent can run Python or JavaScript in a plimsoll sandbox and get
back, beside the output, the isolation tier the code ran behind and the digest of a **run
record**: digests of the request as sent and the result as returned, with the provider,
image identity and policy the daemon stated, which the client recomputed before accepting
the answer ([run-records.md](https://github.com/plimsollmark/plimsoll/blob/main/docs/run-records.md)).
`get_record` returns the record itself.

It is a Go program over plimsoll's checked Go client, in a module of its own so the MCP SDK
never enters the daemon's. It runs on your machine over stdio, or in an optional
[INTERNAL · single-owner HTTPS mode →](REMOTE.md), and talks to a `plimsolld` you
can reach. It serves MCP 2026-07-28 and the 2025 revisions (the official Go SDK, v1.8.0).

## Tools

| Tool | What it does |
|------|--------------|
| `run_code` | Runs `code` (`language` `"python"` or `"javascript"`, optional text `files` written first). Without `sandbox` the call is one cell the daemon runs by itself and nothing is kept: it asks for a sandbox the daemon keeps ready (`prefer_warm`), which on a daemon with a warm pool answers at once and is deleted after; with no pool or none waiting the daemon runs it in a sandbox made for it, through a runner that runs it as a session's interpreter does, and the summary says which ran. A pool sandbox runs the code in the session's image (on docker the project image, which a fresh call uses too); the record is a single run's either way, and states which ran ([docs/sessions.md](https://github.com/plimsollmark/plimsoll/blob/main/docs/sessions.md), "A cell for one call"). With `sandbox`, a handle from `open_sandbox`, it runs where that handle's earlier calls ran, so files and interpreter state remain. An optional `trace` (1 to 64 letters, digits or `. _ : -`) ties the run to a log of the caller's, such as a coding session's ID, and is signed into its receipt; [the agent-session example](../../examples/agent-session/README.md) sets it from a hook. A program that fails is a result with its exit code. |
| `open_sandbox` | Opens a sandbox that keeps state and answers once the daemon has opened it, with its handle, languages, tier and when it ends. At most `PLIMSOLL_MAX_SANDBOXES` are open; past that the open is refused (`capacity`) and names the idle sandboxes in `idleSandboxes`. Nothing is ever closed for room: deleting a sandbox's state takes a `close_sandbox` naming it, so `open_sandbox` is not marked destructive. |
| `close_sandbox` | Closes a handle's sandbox; `deleted` says whether the daemon confirmed it. |
| `get_record` | The run record of a call, by the `recordSha256` its result or failure gave. The last 256 are kept in memory until the server restarts, at most 64 KiB each and 16 MiB in all; over the remote transport, for each connection ([REMOTE.md](REMOTE.md)). |
| `server_info` | This server's version, its tools with a digest of their names, descriptions, schemas and annotations, and what the daemon states. If the tools listed differ from those the agent can call, the host's tool list is out of date. |

Installed with a grant (`PLIMSOLL_GRANT_PROFILE`, below), `run_code` without `sandbox` runs
instead as the same cell form in a granted project of its own, never a pooled sandbox, so its
code can call the profile's routes; `server_info`'s summary names the profile in force.

MCP's 2026-07-28 revision has no protocol sessions, so state is a handle the model passes
back. A handle is random and is never the daemon's session ID. A sandbox the daemon ended
(its lifetime, a disk limit, its memory) is replaced on the handle's next call, which says
`freshSandbox` and, in `sandboxReplaced`, why the earlier one ended; a call whose sandbox ended
as it answered says so in `sandboxEnded`.

Each successful result is one JSON value, sent both as `structuredContent` and as the text
of its one content block, because hosts differ in which they give the model. Its `summary`
states in a sentence the facts the model may need to quote; it is a field, not a separate
block, because a host that passes on only the structured value would drop the block.

A failure is a tool error whose text is JSON: `summary`, and `ran`, which is `"no"` when the
daemon or this server refused before any code was sent (with the daemon's `refusal` reason
when it gave one) or when the daemon classified a project run as `setup_failed` (no step
began), and `"maybe"` when the code may have run without an answer that checked, or when the
call reached its tool and the tool's output could not be written as JSON that fits its schema
(a number that is not finite, say): the server writes every tool's output itself, its own
tools' and those an embedder adds with `Extend` and `ExtendRun`. Arguments the tool's input
schema refuses are refused before the tool starts, and are `"no"`.
A `"maybe"` is never retried: running the code again could repeat what it did. A session call
that may have run still has a checked record, whose `recordSha256` the failure carries.

## Long runs: a ticket instead of a wait

Some code takes a while: a simulation, a big test suite. AI apps give up on a tool call that
takes too long, and the answer is lost although the code ran. So when a `run_code` call has
not finished after 45 seconds, this server answers with a ticket, like a coat check: the app
keeps the ticket, is asked to look every 10 seconds whether the answer is ready, and then gets
the exact result the call would have given, run record included. Why 45: an app that gets a
ticket may go on without the output until you ask for it, so shorter runs answer as they always
did, and apps commonly give up at 60 seconds.

This happens only for an app that says, on the request itself, that it understands tickets:
the `io.modelcontextprotocol/tasks` extension of MCP's 2026-07-28 revision. There is nothing
to turn on. Any other app, and any call that finishes sooner, gets the answer it always got.

**To let such runs take longer**, set `PLIMSOLL_TASK_TIMEOUT_MS`, for example `120000` for two
minutes. It is off by default, so a ticketed run has the same 50 s as any other. The daemon's
own ceiling still applies: on docker a run is stopped at 120 s whatever is set here. Set it no
higher than that ceiling, or a call that waits for its sandbox can be refused for lack of time
it would never have used.

What to expect:

- **Who can read a ticket.** Only the connection that made the call. A ticket is a random
  name, and to another app's connection it reads like one that never existed. Revoking a
  connection throws its tickets and their answers away.
- **How long an answer is kept.** 15 minutes past the call's own time limit when nobody
  reads it (`ttlMs` says the total), and 1 minute after it is first read or its canceled run
  ends. After that the ticket is unknown, and the app may report the outcome as unknown: its
  code may have run, so running it again could repeat what it did.
- **How many.** 16 tickets at once, of which one signed-in app holds at most 8. An answer nobody
  has read keeps its place until its time. A call past that waits for its answer, as before
  tickets, with the ordinary time limit. An answer over 8 MiB is not kept: the ticket
  gives an error that says so and names the run record.
- **Closing the app's connection** after the ticket does not stop the run. Canceling the
  ticket (`tasks/cancel`) stops a run without a sandbox, which then reads `cancelled`. A run
  in a sandbox goes on to its end, since cutting it off would cost the sandbox its state.
- **A run that can call your grant's API gets no ticket.** On a server installed with a grant
  (`PLIMSOLL_GRANT_PROFILE`, your permission for code to call one web API), a `run_code` call
  without a sandbox can call that API. It waits for its answer with the ordinary time limit, as
  before tickets. The server cancels it when it learns that its app's request has ended,
  whatever revision of MCP the app speaks, whether the app started this server itself (stdio)
  or reaches it over the remote endpoint. The server looks once more just before it sends
  the code, and sends none of it when it sees that the request is over. A request that ends
  in the instant after that can still have its code start, and the run is then canceled.
  Code nobody waits for must not go on calling your API. The
  server acts on what it sees: a proxy or a tunnel may keep the server's request open after
  the app has left (this was not tested through one), and on HTTP/1 an app that sends more
  bytes before its answer and then closes the connection hides the close. In both cases the
  run can go on to its time limit. A run that is cut off stops partway through its calls:
  those already sent may still take effect, so check what happened before running it again.
  For an app on a revision before 2026-07-28 this departs from the 2025-11-25 specification,
  which says a disconnection "SHOULD NOT be interpreted as the client cancelling its
  request": the remote endpoint keeps no MCP session between requests, so once the request
  is gone the answer cannot be delivered, and such a run gets no ticket to collect it with. Over the
  remote endpoint a cancel message alone (`notifications/cancelled`) does not stop the run,
  at any revision: each request is served by itself, so the message reaches no run, and the
  app has to end the request. Over stdio a cancel stops it. Left alone the run ends at its
  time limit (50 s unless you changed it). On the remote endpoint `plimsoll-mcp disable`
  ends it too: it revokes every app's connection and cancels their granted runs. In a
  program that embeds this server behind an HTTP handler of its own, a granted run is
  canceled with its request, at every revision, only when the handler marks the request
  with `FollowRequest`. Mark requests only in a handler without sessions: with sessions
  every granted run would be refused. A run in a sandbox cannot call the API, so the ticket
  rules above still hold for it.

What it does not do: a ticket does not survive a restart of this server, and a stopping server
ends its runs, ticketed or not, except that a daemon that
[lets calls finish](../../docs/sessions-takeover.md#letting-a-call-finish-when-its-caller-leaves) runs a call in a
sandbox on to its time limit. Over stdio the app starts the server, so closing the app
usually ends both. The server sends no message when an answer is ready, a ticket never asks a
question back, and no other tool gives tickets.

## Receipts

With `PLIMSOLL_SIGNING_KEY_FILE` and `PLIMSOLL_RECEIPTS_DIR` set, every checked exchange is
signed with plimsoll's attest harness into the directory, and each result's `receipt` says
where: `status` (`stored`, written and synced; `failed`, with `reason`; or `unknown`, with
`reason`, when this server knows no line for the record), `file`, `line`,
`lineSha256`, `keyId`, and `session`: `none` for a fresh run, `open` for a sandbox call until
its sandbox's close is signed, then `closed`, or `incomplete` when the server let the sandbox
go without a signed close (the daemon was gone or no longer knew the sandbox, the host killed the server) or a call of the
sandbox could not be stored (its file then never becomes whole). A close is signed only when
the daemon's checked count is the calls the file holds. A call that may have run keeps its
failure and its record digest whatever its receipt did. `close_sandbox` reports `deleted` and, separately, `receipts`: `closed` when the signed close
is stored, or `incomplete` with `receiptsReason`. `get_record` returns the same receipt.
Receipts are refused on Windows for now: the access-control lists that would keep the key and
the receipts private there are neither set nor checked.

Each server process writes only files it created: run segments (`runs-<process>-<n>.jsonl`,
whole after every run, a new one every 500 runs or after a write that failed) and one file
per sandbox session (`session-<fingerprint>-<process>.jsonl`, whole once its close is signed).
One writer per file needs no lock on any platform. To check them, with the public key you
generated (not one found beside the files):

```sh
plimsoll-attest verify-entry -pub harness.pub -line 3 receipts/runs-....jsonl   # one line, any time
plimsoll-attest verify -pub harness.pub receipts/session-....jsonl              # a whole file
```

A receipt proves that this harness checked the exchange against its record and signed it
with your key. It is not an independent audit, and it does not make what the guest printed
true; an unanswered call's receipt proves only that the call may have run. The entries hold
the checked messages as protobuf, not the HTTP bytes. A failed receipt never turns a checked
result into a failure: the code ran, and its result is returned. An embedder can hand the
client its own recorder through `server.Config.Recorder` instead.

A sandbox runs one call at a time and holds at most four, running and waiting; the server
holds at most sixteen `run_code` calls. An open reserves its place first, so opens at once
cannot pass `PLIMSOLL_MAX_SANDBOXES`. A sandbox the server drops (closed, replaced, or left by
a call whose answer could not be checked) is closed on the daemon in the background. On a
signal the server cancels calls in progress and closes its sandboxes at once.

## Configuration

All from the environment. A value left as an unfilled placeholder such as
`${user_config.token}` is refused at startup rather than sent.

| Variable | Default | Meaning |
|----------|---------|---------|
| `PLIMSOLL_URL` | required | The daemon, such as `http://127.0.0.1:8080`. Cleartext HTTP is accepted only to loopback. |
| `PLIMSOLL_TOKEN` | none | A caller token with the `code:run` scope ([callers.md](https://github.com/plimsollmark/plimsoll/blob/main/docs/callers.md)). Omit only for an open development daemon. |
| `PLIMSOLL_MIN_ISOLATION` | `kernel` | The weakest tier a run or sandbox accepts: `vm`, `kernel`, `container` or `process`. `kernel` is a verified gVisor runtime, the weakest fit for code you did not write. A plain docker daemon is `container`, which you must ask for. |
| `PLIMSOLL_SOFTWARE_IDENTITY` | none | Image identities allowed to run code, comma-separated, such as `oci-manifest:linux/amd64@sha256:...`. One is an exact pin, several an approved set. Checked by the daemon before each run and by the client on each answer. |
| `PLIMSOLL_TIMEOUT_MS` | `50000` | Each run's budget in the sandbox. |
| `PLIMSOLL_CALL_TIMEOUT_MS` | `80000` | A whole tool call: the daemon's Describe, opening a sandbox, waiting for its turn and the run. At least 10 s over the run budget, and under the host's own tool timeout. A sandbox call that waited for its turn, or reopened a sandbox the daemon had ended, is refused (`ran: "no"`, call again) when less than the run budget plus 5 s remains, rather than cut off mid-run. The 5 s are for stopping code that ran out of time and for the answer: where that takes longer, such a call is cut off as one that may have run, and its sandbox is given up. |
| `PLIMSOLL_TASK_TIMEOUT_MS` | off | A longer run budget, given only to a call that can answer with a ticket ([Long runs](#long-runs-a-ticket-instead-of-a-wait)): over `PLIMSOLL_TIMEOUT_MS`, at most `300000`. The daemon still cuts every run to its own ceiling, 120 s on docker. |
| `PLIMSOLL_SANDBOX_LIFETIME_MS` | `1800000` | Asked of the daemon for each sandbox. A host may kill the server before it closes its sandboxes (Claude Code allows half a second), so this bounds how long an orphaned sandbox holds the daemon. Each server is its own owner on the daemon (a random name per process, so two editor windows never close each other's sandboxes), which means the daemon's per-owner limit never closes a killed server's sandboxes to make room either: they stay until the daemon ends them, at the latest after this lifetime (one never used is closed at the daemon's idle timeout; a used one is suspended then, which stops an E2B sandbox's billing, while a docker one stays paused and keeps its memory), and where the daemon sets `SANDBOX_MAX_SESSIONS_PER_CALLER` (hardened mode requires it with sessions on) they count against this token's cap, so a restarted server's `open_sandbox` can be refused (`capacity`) for up to this lifetime. A shorter lifetime shortens that wait. A program that embeds the server and sets `Config.Owner` to one name per user gets the per-owner eviction back. |
| `PLIMSOLL_LANGUAGES` | `python,javascript` | The languages `run_code` offers, the first the default; a sandbox offers those its image states. |
| `PLIMSOLL_MAX_SANDBOXES` | `3` | Handles open at once, 1 to 16. Over the remote transport one approved app holds at most one fewer, and at least 2 is required. The daemon's own caps apply too. |
| `PLIMSOLL_MAX_OUTPUT_BYTES` | `16000` | Bytes of stdout and of stderr returned to the model: of a longer one its start and its end, with a line between them that says how many were left out, and a last line when the program wrote more than the 64 KiB the daemon keeps. |
| `PLIMSOLL_SIGNING_KEY_FILE` | none | An Ed25519 key (`plimsoll-attest keygen -out harness` writes `harness.key` and `harness.pub`). With `PLIMSOLL_RECEIPTS_DIR`, turns on signed receipts. Refused if other users can read it. |
| `PLIMSOLL_RECEIPTS_DIR` | none | Where receipts are written: created owner-only (with any missing parents), its name synced to disk before any receipt in it is called stored, and refused if other users can read it, if it is a symbolic link, or if a parent is one this user may write but not open (an entry there could not be synced). |
| `PLIMSOLL_RECEIPTS_MAX_MB` | `1024` | The directory's limit, checked when each call is admitted, and for a sandbox call again once it has its turn: past it, the call is refused before anything runs. This server's own receipts count as they are written. The directory itself (another server's files sharing it, and what you move away) is measured again once the last measurement is 30 s old, counted from when its walk began, and at every check at or past the limit, so moving receipts away lets work in at once; checks that arrive during a walk share it. A file another server wrote more than 30 s before a check is always counted; one written since may not be, and a time bound sets no bound on how many bytes another server writes in that time. A walk costs about 1.4 µs a file (143 ms at 100,000 files on ext4 with a warm cache), so a full measurement at every call would grow with every receipt ever kept. A threshold, not a reservation: a call admitted under it may take the directory past it. Nothing is deleted for you. Over the remote transport each approved app may write at most half of the room the directory had for this server's receipts, and is refused alone past that ([REMOTE.md](REMOTE.md)). |
| `PLIMSOLL_INSECURE_HTTP` | unset | `1` allows cleartext HTTP to a host other than loopback. Development only: the token would cross the network in clear. |
| `PLIMSOLL_GRANT_PROFILE` | none | A grant profile the operator configured on the daemon (`PLIMSOLL_GRANTS_FILE`) that this server's token may use. Every `run_code` call without a sandbox then carries it, so its code can call that profile's routes of one web API through plimsoll's broker, which adds the API's key outside the sandbox. Set with `PLIMSOLL_GRANT_DESCRIPTION_FILE`. The server then asks the daemon's Describe once at startup which languages can call the API there (JavaScript wherever grants run; Python too on docker and openshell, through `import plimsoll_host`), says so in `run_code`'s description, and does not start if the daemon cannot carry the grant or does not answer. |
| `PLIMSOLL_GRANT_DESCRIPTION_FILE` | none | The API's description for the model, as `plimsoll-specgen -only allow.json -emit description api.json` writes it for the profile; `run_code`'s description carries it. At most 32,000 characters. |

## Setup

Run a daemon first. [Getting started](https://github.com/plimsollmark/plimsoll/blob/main/docs/getting-started.md)
starts `plimsolld` and creates a caller token. Use the docker provider and set
`SANDBOX_MAX_SESSIONS` (say 8) so `open_sandbox` works; set `PLIMSOLL_MIN_ISOLATION=container`
here unless docker runs gVisor (`SANDBOX_DOCKER_RUNTIME=runsc`), which is `kernel`.
If you turn sessions on while this server is running, call `server_info` once (or restart the server): it remembers
what the daemon said before and refuses `open_sandbox` until it asks again.

Build the server from this directory (Go 1.26):

```sh
go build -o plimsoll-mcp ./cmd/plimsoll-mcp
```

Claude Code (`-e` writes the token into `~/.claude.json` as given; the plugin below keeps it
in the system's credential store instead):

```sh
claude mcp add plimsoll -e PLIMSOLL_URL=http://127.0.0.1:8080 -e PLIMSOLL_TOKEN="$PLIMSOLL_TOKEN" -- /path/to/plimsoll-mcp
```

Codex (`~/.codex/config.toml`; `env_vars` forwards the token from the environment Codex runs
in rather than writing it into the file, and the tool timeout sits above the server's 80 s
call deadline):

```toml
[mcp_servers.plimsoll]
command = "/path/to/plimsoll-mcp"
env = { PLIMSOLL_URL = "http://127.0.0.1:8080" }
env_vars = ["PLIMSOLL_TOKEN"]
startup_timeout_sec = 30
tool_timeout_sec = 90
```

Mirror 0.1.1 (`~/.mirror/mcp/plimsoll.json`, then `/connect plimsoll`):

```json
{
  "command": "/absolute/path/to/plimsoll-mcp",
  "env": {
    "PLIMSOLL_URL": "PLIMSOLL_URL",
    "PLIMSOLL_TOKEN": "PLIMSOLL_TOKEN"
  },
  "startupTimeoutSeconds": 30,
  "toolTimeoutSeconds": 90
}
```

Mirror treats each `env` value as the **name of an environment variable**, not
its literal value. Supply `PLIMSOLL_URL` and the caller token to the process
that launches Mirror, using your credential manager. For an open development
daemon (it serves loopback only, so `PLIMSOLL_URL` is a loopback address), remove the
`PLIMSOLL_TOKEN` entry. To sign receipts, also forward
`PLIMSOLL_SIGNING_KEY_FILE` and `PLIMSOLL_RECEIPTS_DIR` by name. Keep keys out of
the connection file. Mirror's 90 s deadline sits above this server's default
80 s deadline.

Mirror exposes connected tools through `mcp_search`, `mcp_describe`, and
`mcp_call`. Ask it to find Plimsoll's `run_code`, inspect its schema, and run
code there. The underlying tool names include `mcp__plimsoll__run_code` and
`mcp__plimsoll__get_record`. Select Beam with `/model reflection`, or use
another model that supports tool calls. Model access and charges belong to
that model provider. Connecting this server does not isolate Mirror's other
shell or file tools. Keep approval enabled for normal use. See
[EXTERNAL · Mirror MCP documentation ↗](https://developers.reflection.ai/mirror-mcp)
and [EXTERNAL · Mirror 0.1.1 source ↗](https://github.com/reflection-oss/mirror/tree/80a9fa83c22e6ac2cc630ef907b427c295ffcc84/mirror-cli).

The Claude Code plugin in `marketplace/`, the npm launcher in `npm/` (which picks the
binary for its platform from a package npm installs for it) and the Claude Desktop bundles are
for the published release; until then, use the binary. The plugin installs the pinned package
into its own data directory and starts it from there (`marketplace/plimsoll/launch.mjs`).
Do not start the server as `npx -y @plimsollmark/mcp@<version>` from a project directory you
did not write: npx takes a package of that name and version from the directory's
`node_modules` before fetching one, and reads its `.npmrc`, so the project could run its own
program in the server's place. Install the package (`npm install -g`) and give your host the
installed command's absolute path, as the plugin does. The plugin needs Claude Code v2.1.271 or later, which its isolation setting's
list of choices requires.

## Building a release

`scripts/release.sh` builds, into `dist/`, a static binary for darwin arm64 and x64, linux
arm64 and x64, and windows x64 (`-trimpath`, no build ID: a rebuild with the same Go is
byte-identical), the npm launcher and one npm package per platform as packed tarballs, one
Claude Desktop bundle per desktop platform, and `SHA256SUMS`. A second build gives the same
`SHA256SUMS`: npm packs its tarballs with fixed times, and the bundles' entry times are set to
1980-01-01, since the bundle CLI stamps the time it ran. The bundle CLI is installed with
`npm ci` from `scripts/tools/package-lock.json`, which records a content hash for each of its
packages. It publishes nothing.
`scripts/release-check.sh` then checks `SHA256SUMS` and runs the stdio tests against what a
user gets: `@plimsollmark/mcp` installed by name from a local registry serving only these
tarballs (npm picks the platform package itself, and nothing comes from the public registry),
into a path with spaces; and on WSL the Windows bundle's binary through interop. Claude
Desktop's own install and launch of a bundle, and both macOS builds, are not exercised.

## What it does not do

- It proves what the daemon stated and the client checked, not more: a tier is the daemon's
  configuration and provider evidence plus its startup smoke tests, never hardware
  attestation.
- `get_record` keeps the last 256 records in memory (at most 64 KiB each, 16 MiB in all; over
  the remote transport, for each connection);
  receipts on disk are kept until you delete them.
- No CycloneDX bill of materials yet: the mapping covers answered single project runs only,
  and is not yet a library.
- The sandbox has no network. Installed with a grant (`PLIMSOLL_GRANT_PROFILE`), `run_code`
  without a sandbox can call that profile's routes of one web API and nothing else; a call
  with a sandbox handle, and `open_sandbox`'s sandboxes, never can. The broker, outside the
  sandbox, holds and adds the API's key, but the code can do whatever an allowed route
  permits and read whatever it returns (an answer that holds an exact copy of the key is
  withheld and ends the run's grant; a route that echoes its request is still one not to allow)
  ([capability-grants.md](https://github.com/plimsollmark/plimsoll/blob/main/docs/capability-grants.md#from-an-agent-kits-code-tool)).
  The run record does not list the calls.
- No file comes back out of the sandbox except as stdout and stderr.
- Stdio is the default. Two hosted apps, Claude and ChatGPT, can use the optional
  [INTERNAL · remote HTTP mode →](REMOTE.md), with passkey sign-in and explicit consent;
  each is known there by its own id and return address, and no app signs itself up.
  Not supported there: any other app, and apps that return to an address on the user's
  own machine (desktop and command-line clients), which use stdio.
