# Caller credentials

A **caller** is a program that is allowed to talk to `plimsolld`: for example, an
<dfn>*MCP*</dfn> gateway (a server that offers <dfn>*tools*</dfn>, named actions a model can call, to AI models over the Model
Context Protocol), a program that hosts an AI agent, or a test <dfn>*harness*</dfn> (a
program that drives runs and checks their results). Each caller has an id, a bearer
token (the secret it sends in its `Authorization` header), and a list of scopes, the
permissions it holds. The daemon reads the whole set once, at startup, from the JSON
file named by `PLIMSOLL_CLIENTS_FILE`, and that file holds the **SHA-256
<dfn>*fingerprint*</dfn>** (the hash) of each token rather than the token itself.
Possessing the file does not give anyone a way in.

`plimsoll-clients` is the command that edits that file. It is an offline tool: it
never contacts a daemon, it never writes a token anywhere but the stdout you
explicitly ask for, and it stores only fingerprints. The daemon and the command
validate the file with the same code, so a file the command accepts is a file the
daemon loads.

## Create the first caller

From a clone, with Go 1.26.12 or newer:

```sh
TOKEN="$(go run ./cmd/plimsoll-clients create \
  -file clients.json -id mcp-gateway -token-stdout)"
```

`create` refuses to run without `-token-stdout`, because the generated token is the
only copy that will ever exist: stdout carries exactly that token and one newline,
and nothing else. Capture it straight into your secret manager. The shell variable
above is the local try-out form. Everything else the command says goes to stderr:

```
create saved for caller "mcp-gateway" in clients.json.
Not active in running daemons. Deploy this file and restart EVERY daemon using it; old credentials remain accepted until those daemons stop.
Editing this file does not cancel already admitted work.
```

The file now reads:

```json
{
  "clients": [
    {
      "id": "mcp-gateway",
      "token_sha256": "238a56a2c5dd9e2145e071fbeeb4573d90dac7e1df349fd724d1624a43eed911",
      "scopes": [
        "code:run"
      ]
    }
  ]
}
```

A new file is created with mode `0600` (only its owner can read or write it); an existing
file keeps its mode, while its owner and group become those of whoever ran the command. The daemon judges the file's permissions as it reads it: a callers
file that its group or every other user can write, or that sits in a directory they can
write, could be changed by another user of the machine to add a caller of their own. In
<dfn>*hardened mode*</dfn> (`PLIMSOLL_HARDENED=1`, the setting under which the daemon refuses to start unless every production safeguard is in force) the daemon refuses to start on such a file; otherwise it logs one warning
line naming `PLIMSOLL_CLIENTS_FILE` and the mode bits. The exact rule:
[hardened-mode.md](hardened-mode.md#files-another-user-could-change). The token is
32 random bytes, hex encoded (256 bits of entropy). `code:run` is the default scope
and the one every RPC that runs code requires; pass `-scope` once per additional
scope.

## Start the daemon with it

```sh
SANDBOX_PROVIDER=wasm \
PLIMSOLL_ADDR=127.0.0.1:8746 \
PLIMSOLL_CLIENTS_FILE=clients.json \
PLIMSOLL_LOG_FORMAT=text \
go run ./cmd/plimsolld
```

Two log lines say auth is on:

```
msg="multi-client auth enabled" clients=1
msg="plimsolld listening" addr=127.0.0.1:8746 provider=wasm isolation=process auth=true ...
```

`wasm` is the <dfn>*provider*</dfn> (the backend that runs the code) that runs it inside
the daemon's own process, so it gives the weakest <dfn>*isolation tier*</dfn> (how
strong the wall around a run is), `process`: right for trying the auth path on a
laptop, wrong for hostile code (see [docs/isolation-tiers.md](isolation-tiers.md)).
Nothing about the caller setup changes when you switch to `docker` or `e2b`.

## Call it as that caller

With the Go client, the token goes in one option:

```go
remote, err := client.New("http://127.0.0.1:8746", client.WithToken(token))
```

Plain HTTP to a loopback address (reachable from this machine only) is accepted as
is; plain HTTP to any other address needs the explicit, development-only
`client.WithInsecureHTTP()`. With curl, it is the standard bearer header on a
<dfn>*Connect*</dfn> request. Connect is the RPC framework plimsolld uses, and a call
is an ordinary HTTP POST, here with a JSON body:

```sh
curl -sS -X POST http://127.0.0.1:8746/plimsoll.v1.SandboxService/Describe \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

```
{"sandbox":"wasm", "isolation":"process", "supportsJavascriptGrants":true, "protocol":9, "javascriptEnvironment":{"identity":"quickjs-wasm:sha256:f9258d318b05404d49f635191d2056c30d24ad75f2cb7f1190fdb98a76cd679e", "maxTimeoutMs":30000}, "projectEnvironment":{}, "moduleEnvironment":{}, "resources":{}}
```

The environment fields say what runs each kind of request (`javascript`, `project`,
`module`): an identity only when it is <dfn>*content-addressed*</dfn>, that is, named
by a hash of its own content (here, the hash of the embedded interpreter; empty `{}`
for kinds `wasm` does not run), and the longest a run of that kind may take.
`resources` is the set of per-run limits the operator chose, such as memory and CPU;
an empty one means every limit is the provider's default. All of it is informational:
evidence from configuration and from the provider, not <dfn>*attestation*</dfn>
(cryptographic proof, usually rooted in the hardware, of what software is running).

A wrong token and a missing token are both refused before the body is decoded, with
HTTP 401 and a Connect error body (shown without its `details` array, which carries the
`plimsoll.v1.NotDispatched` mark: nothing ran):

```
{"code":"unauthenticated","message":"invalid or expired token"}
{"code":"unauthenticated","message":"missing bearer token"}
```

A recognized token whose scopes omit `code:run` gets `permission_denied` on every
procedure, `Describe` included, since it describes the code-running boundary. Every run's audit line carries the caller id
(`caller=mcp-gateway`) and never the token. A call refused before anything ran (a scope the token lacks, access by
name to one of your APIs that the caller is not allowed or that does not exist, a minimum isolation or software rule
the provider cannot meet) gets a line too, `call refused before it ran`, at most one per caller every 30 seconds: the
caller id, the procedure, the code, the reason and `refused`, how many refusals the line stands for. It never carries
the name the caller asked for or anything else the caller sent, so a caller trying names shows up as a count, and the
names stay out of the log. A refusal that already has a line of its own (the ship scan's, a refused reattach) is not
written twice.

## The id is what the rest of the system sees

The caller id is the <dfn>*principal*</dfn>, the authenticated identity a request is
attributed to. A run reaches one of your APIs only through a <dfn>*grant*</dfn>,
permission attached to that run to call listed routes of one API. Over RPC a caller
selects a grant by name, from a <dfn>*grant profile*</dfn> stored on the server, and
each profile's `allowed_callers` list names the caller ids that may select it; a name there that no caller has is
not reported, and lets nobody in. So
the `code:run` scope alone never reaches one of your APIs. The id is also what a `jwt` profile stamps
as the `sub` (subject) claim of the <dfn>*minted*</dfn> token, the credential plimsoll
creates for one run, when a run is granted one. Pick ids you are happy to see in an
audit log and in a downstream API's logs. `*` is reserved and refused.
See [credential minting](architecture/credential-minting.md) for where the caller's
token stops and the per-run downstream credential begins.

The caller id is also the one gate on taking a <dfn>*session*</dfn>, one sandbox kept
open for many calls, over from another process
([sessions.md](sessions-takeover.md)): a session belongs to
the caller that opened it, and any holder of that caller's token who has the session's
<dfn>*run records*</dfn>, the daemon's statements of each call, which name the session and
its latest call, can take it over. Give each customer a
caller of their own, or keep the takeover behind your application's own authorization. Open
development mode, with no callers file and no token, refuses every takeover.

## List, rotate, revoke

```sh
go run ./cmd/plimsoll-clients list   -file clients.json            # ids, scopes and allowances; add -json for machines
go run ./cmd/plimsoll-clients limit  -file clients.json -id mcp-gateway -paid-seconds-per-day 3600
go run ./cmd/plimsoll-clients rotate -file clients.json -id mcp-gateway -token-stdout
go run ./cmd/plimsoll-clients revoke -file clients.json -id mcp-gateway
```

`list` shows ids, scopes and allowances only: no fingerprints, and nothing about a
running daemon, since the command does not talk to one. `limit` sets a caller's daily
allowance on a provider billed by the second (<dfn>*E2B*</dfn>, a hosted service that
runs code in small virtual machines, or Docker Cloud: each run creates a virtual machine
the operator pays for by the second): seconds of that machine's wall time per UTC day (a
run that crosses midnight counts in the new day for the part it ran after midnight),
counted by each daemon on its own, so a caller on K daemons sharing this file can spend K
times it. Before a run starts the daemon reserves its timeout (the provider's ceiling when
the call sets none) plus the provider's teardown bound (68 seconds on E2B and Docker
Cloud: up to 30 to start the virtual machine before the run's timeout begins, five to read
a project's artifacts past its deadline, then up to 33 of delete attempts), refusing the
run when that does not fit; at the end it charges what the run took, at most what it reserved,
or the whole reservation when the provider could not delete the virtual machine (its
delete gave up, or the create may have made one with nothing to delete it by: a create
whose answer never came back or was neither a success nor a refusal, or on Docker Cloud
one still running when the run gave up and not found by the cleanup delete; it then
bills until the provider's own lifetime for it ends: the 30-second start allowance, the
run's timeout and 10 seconds on E2B, 30 on Docker Cloud, from the create's answer). When the provider says that lifetime ends after the window the
reservation covered, as it can when a create was slow, the run is charged the seconds
past the window too, and owes them until that time, across a midnight if there is one.
`0` removes the allowance; `create` and `import` take the same `-paid-seconds-per-day`.
`SANDBOX_PAID_SECONDS_PER_DAY` is one allowance for the whole daemon on top. The counts
live in the daemon's memory, so a restart forgets the day's spend, every caller's and the
daemon's (restart it too when the host's clock ran ahead by a day or more and was corrected:
until that wrong date passes, no new day opens): changing an allowance with `limit` takes a restart, which gives every caller a
fresh day. Hardened mode (`PLIMSOLL_HARDENED=1`, which refuses to start unless
every production safeguard is on) requires an allowance on every caller with such a
provider. `rotate` replaces the token and keeps
the id and scopes, so `allowed_callers` lists and audit history stay valid. `revoke`
removes the entry.

**Every change is a file edit, and a running daemon holds a snapshot.** The file is
read at startup and never re-read. Until you deploy the new file and restart every
daemon that loads it, the old token keeps working and the new one does not. A run
the daemon has already accepted is never canceled by editing the file. The command
prints this after every change because it is the step people forget.

**Rotation is a cutover, not an overlap.** One id has one fingerprint, so there is no
window in which both the old and new token are accepted. Plan a rotation as: deploy
the file, switch the caller to the new token, restart the daemon, in that order and
close together. If you need two valid tokens at once, that is two callers, and they
will appear as two identities downstream.

**Revoking the last caller leaves an empty file, which the daemon refuses to load.**
The command says so. A daemon already running keeps accepting the revoked token
until it is stopped, so stop it; do not just restart it, because it will refuse to
start until a caller is added.

## Import a token you already have

When the token is created elsewhere (a secret manager that generates secrets, a
token you are migrating), feed it on stdin; it is never accepted as an argument, so it
never lands in shell history or a process listing:

```sh
printf %s "$EXISTING_TOKEN" | go run ./cmd/plimsoll-clients import -file clients.json -id ci-runner
```

One trailing line ending is tolerated. Three separate rules apply to the token. It must
be one non-empty run of visible ASCII characters, with no spaces or control
characters, because it has to travel as one HTTP bearer value. It must be at least 32
characters: 128 bits when they are hex, as strong as the random IDs plimsoll generates, since a shorter
token falls to guessing against an endpoint anyone can reach (`PLIMSOLL_TOKEN` has the
same minimum, checked at startup). And it may be at most 4096 bytes long: that is a
bound plimsoll chose on how much input the command reads, so that a wrong file piped in
by mistake is refused instead of stored, not a limit HTTP imposes. None of the rules
checks entropy: a token you import is as strong as you made it. Refused requests are
counted, never logged one by one: the daemon logs how many it refused at most every 30
seconds, without the tokens, and a burst that stops is still counted on a line when its 30
seconds end (or when the daemon shuts down, if that comes first). `rotate -token-stdin` takes the same input to replace an existing
caller's token with one created elsewhere.

## What the file enforces

The format is [clients.example.json](clients.example.json): a `clients` array of
`{id, token_sha256, scopes}`, an optional `paid_seconds_per_day` (not negative), and
nothing else. On a provider billed by the second, the daemon also refuses to start when any
caller's `paid_seconds_per_day` is set and no larger than the time each run reserves past
its timeout (68 s on e2b and dockercloud), naming those callers:
such a caller could never run anything. The refusal stops the daemon for every caller, and
the command, which knows no provider, still writes such a value. Both the command and the daemon
reject unknown fields, a key given twice in one object, a key in another letter case
(`"Scopes"` is not `scopes`), trailing data, a missing or duplicate id, a `token_sha256`
that is not 64 hex characters, two callers sharing a fingerprint, and a scope that
is empty, repeated, or contains whitespace. Ids and fingerprints are trimmed and
fingerprints lower-cased on load, so a hand-edited file is normalized the same way
the daemon normalizes it.

The command edits safely. It refuses a path that is a symlink or anything but a
regular file, takes an exclusive lock by creating `clients.json.lock` next to the
file, writes a temporary file, syncs it, and renames it over the original, so a
failure at any point leaves the previous file byte for byte intact. The lock is a
directory; if a command is killed mid-edit it stays behind, and the next run says
so. Remove it only after confirming no other edit is running. Editors that do not
use this command do not take the lock, so do not run them concurrently with it.

## Where this sits among the auth options

The daemon picks how it checks tokens in this order: `PLIMSOLL_CLIENTS_FILE` (this
file, one principal per caller), then `PLIMSOLL_TOKEN` (one shared bearer token for
every caller, with no per-caller identity), then open development mode (no token
checked), which a real provider refuses unless `PLIMSOLL_INSECURE=1` acknowledges it.
Open mode serves this host only: with a real provider the daemon refuses to start unless
its RPC listener is bound to a loopback address, judged from the address it actually bound.
With `PLIMSOLL_ADDR` unset it binds `127.0.0.1:8746`, which passes; an address that every
network the machine is on can reach (`:8746`, `0.0.0.0:8746`) is refused. Open mode also answers only a request addressed to `localhost`
or a loopback address, so a web page that rebinds its own name to 127.0.0.1 is refused: its
requests still name the page's host. That header check is not access control, since any
program that can reach the port can send such a Host; the loopback bind keeps other machines
out, and a token is what lets anyone else in.
Hardened mode (`PLIMSOLL_HARDENED=1`), under which the daemon refuses to
start unless every production safeguard is configured, accepts only the clients file.
Per-caller identity is what makes the `allowed_callers` lists and per-run token
minting mean anything, so treat the shared token as a step on the way to the clients
file.
