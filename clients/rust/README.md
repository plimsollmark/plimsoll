# plimsoll-client (Rust)

A Rust library for talking to [plimsoll](https://github.com/plimsollmark/plimsoll), a service
that runs code an AI wrote inside an isolated box (a *sandbox*) and answers with the output
and a *run record*: a short statement of which kind of box ran the code, the *isolation tier*
the daemon states for it (process, container, kernel or vm, weakest to strongest), and
fingerprints (SHA-256 digests) of what was sent and what came back.

**What the tier and the record are, and are not.** A tier is the daemon's configuration and
its provider's evidence, plus, for a provider whose walls depend on the host or a remote
service, a smoke test the daemon runs at startup; it is never runtime attestation
(cryptographic proof of what a machine runs). The run record is the daemon's own
statement, unsigned. This library recomputes every fingerprint itself and refuses any answer
that does not match what it sent and received, so a program using it never returns output
its record does not match: that catches an answer changed on the way, an intermediary that
mixes answers up, and a daemon whose answer contradicts itself. It does not catch a daemon
that lies consistently; checking a signed record is a verifier's job (see "What is not
built"). It makes the same checks as plimsoll's Go, Python and TypeScript clients, and reads
the same shared test files they read.

It speaks protocol 9 (run record version 6), which plimsolld releases from v0.30.0 speak; a
daemon of another protocol and this library refuse each other before anything runs. It sends
a session's file calls (`Session::run_files`) and checks their records and answers.

## Quick start

1. Run a daemon. With Go installed, from a checkout of the repository, the
   [getting started guide](https://github.com/plimsollmark/plimsoll/blob/main/docs/getting-started.md)
   makes a caller token and starts `plimsolld` on `127.0.0.1:8746` with the `wasm` provider
   (a development provider of the `process` tier: no docker, nothing billed). For hostile
   code, use a `kernel` or `vm` provider
   ([isolation tiers](https://github.com/plimsollmark/plimsoll/blob/main/docs/isolation-tiers.md)).
2. Add the crate: `plimsoll-client = "0.39"` in `[dependencies]`, or
   `plimsoll-client = { version = "0.39", features = ["tls"] }` for `https://` daemons.
3. Run something, and read the tier the record states:

```rust
use plimsoll_client::client::Client;
use plimsoll_client::wire::{Payload, Request};

let client = Client::new("http://127.0.0.1:8746")?.with_token(&token)?;
let req = Request {
    payload: Payload::JavaScript { code: "console.log(1 + 1)".into(), grant_profile: String::new() },
    minimum_isolation: "process".into(),
    ..Request::default()
};
let checked = client.run(&req)?; // returned only once the record matches the request and the answer
println!("{} at {}", checked.record().provider, checked.record().isolation);
```

## What it does

- **Single runs** (`Client::run`): sends a JavaScript snippet, a project (files and build
  steps) or a cell to the daemon (the plimsoll server, `plimsolld`) and returns the answer
  only once its record checks (`Checked`, read through `response()` and `record()`).
- **Sessions** (`Client::open_session`): one box kept for many calls, where files a call
  writes are still there for the next call and a Python or JavaScript interpreter keeps what
  earlier cells defined. Each call's record must continue the session's *chain*: the record
  names the session, its place in the sequence, and the fingerprint of the record before it.
  A gap means someone else holding the session's ID made a call.
- **File calls** (`Session::run_files`): one operation on the session's files (stat, read,
  write, list, read_many, make_dir, remove, rename, join), carried out inside the sandbox. Paths
  and contents are bytes, sent and returned unchanged. The call is in the chain like any other,
  its record is checked against the operation sent, and a file that is not there is an
  answered result (`error` 1), not an `Err`. `Session::file_scopes` and `Session::work_dir`
  say what the open stated.
- **Closing** (`Session::close`): the daemon says how many calls ran and which record was
  last; that must equal the chain this library saw.
- **Handing a session to another process** (`Session::checkpoint`, `Client::attach_session`):
  a checkpoint is the session's public position in its chain (no secret in it), saved as JSON
  where only the application can write. Another process attaches with it and becomes the
  session's owner; the daemon then refuses the first owner's calls before they run. This
  needs a daemon name on the client (`Client::with_daemon_name`), the application's own short
  name for the daemon, so a checkpoint read back from storage can only reach a daemon the
  application configured.
- **A call whose answer was lost**: when a call may have run but ended in an error, the
  daemon attaches the call's record, which this library checks and keeps in the chain
  (`Error::Unanswered`). A process that attaches with the call it believes was lost
  (`AttachOptions::lost_request_sha256`) gets that call's record back, and the call's answer
  too when the daemon kept it (checked against the record: `LostCall::answer`). The session
  is then *recovering*: every call is refused before anything is sent (`Error::Recovering`)
  until the application has read `Session::lost_call` and called
  `Session::resolve_lost_call`. A checkpoint saved while recovering makes the session that
  attaches from it recovering too. Every call states the session's head (ownership number,
  count of calls, last record); a call the daemon refuses for its head stops the session.
- **Describe** (`Client::describe`): what the daemon says it offers (protocol number,
  provider, tier, whether it keeps sessions). This is configuration, not evidence; the record
  of each run is what is checked.

A session needs a daemon whose provider keeps sessions, `docker` for one
([sessions](https://github.com/plimsollmark/plimsoll/blob/main/docs/sessions.md)); the quick
start's `wasm` daemon keeps none and refuses this:

```rust
use plimsoll_client::client::Client;
use plimsoll_client::session::OpenOptions;

let client = Client::new("http://127.0.0.1:8746")?.with_token(&token)?.with_daemon_name("local")?;
let mut s = client.open_session(&OpenOptions { minimum_isolation: "container".into(), ..OpenOptions::default() })?;
s.run_cell("python", "x = 41")?;
let answer = s.run_cell("python", "x + 1")?; // answer.record() is checked and chained
let summary = s.close()?;                     // the daemon's count equals the chain
```

Dropping a `Session` does not close it: one left by an early return (the `?` above) keeps its
place on the daemon until the daemon ends it, at its lifetime at the latest. A program that opens
many runs its calls in a function of their own and calls `close` whatever that returned.

## Encrypted connections (`https://`), with the `tls` feature

Built as it is by default, this library speaks plain `http://` only and has no outside
packages. Built with its `tls` feature
(`plimsoll-client = { version = "0.39", features = ["tls"] }`), it also takes
`https://host:port` addresses:

- **The server's certificate is always checked**: it must chain to a trusted root, carry the
  host's name or IP address as written in the address, and be within its dates. Nothing in
  this library turns any of that off.
- **The trusted roots are the system's** (on Linux, the files OpenSSL reads; when the
  `SSL_CERT_FILE` or `SSL_CERT_DIR` variable is set, the certificates there instead, as Go's
  and Python's clients read them). Those variables choose which roots are trusted; they turn
  no check off. `Client::with_root_certificate_file(path)` adds the certificates in a PEM
  file as roots too, for a daemon whose certificate an operator's own certificate authority
  issued; it adds roots and removes no check.
- **The handshake comes first, inside the call's deadline.** No byte of the request (the
  token included) is written until the handshake has succeeded, so a refused certificate, or
  a handshake that does not end before `with_timeout`'s deadline, is a call that sent
  nothing (`Error::NotSent`, `nothing_ran()` true).
- TLS 1.3 and 1.2, from [rustls](https://docs.rs/rustls) with the [ring](https://docs.rs/ring)
  cryptography; key exchange by X25519, P-256 or P-384 (the hybrid post-quantum exchange
  Go's own client prefers is not offered with ring).

```rust
let client = Client::new("https://plimsoll.internal:8746")?
    .with_root_certificate_file("/etc/plimsoll/ca.pem")? // only for a private authority
    .with_token(&token)?;
```

## Addresses, and cleartext to another machine

An address is `http://host:port` or `https://host:port`; without a port, `http://` takes 80
and `https://` 443, as the Go and Python clients do. An IPv6 address goes in brackets
(`http://[::1]:8746`). A path, a query, a fragment or a user name is refused, and so is a
host name holding anything but letters, digits, `.`, `-` and `_` (Go takes a few more
characters;
[testdata/limits-refused-beyond-go.txt](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/testdata/limits-refused-beyond-go.txt)
lists each address refused here that Go takes).

**Cleartext goes only to this machine** unless asked for by name, as in the Go client:
`Client::new` takes an `http://` address only for `localhost`, an IPv4 address in
`127.0.0.0/8`, `::1`, or an IPv4 loopback address written as `::ffff:127.x.x.x` (Go's
`net.IP.IsLoopback`). Any other host is refused with `Error::InsecureHttp` before anything is
sent, since the token and the code would cross the network unencrypted.
`Client::new_insecure_http` takes it, for a network where nothing else can read or change
the traffic (the Go client's `WithInsecureHTTP`, the Python client's `insecure_http`).

A name's addresses are tried in turn, each given at most 10 seconds to accept a connection.
A session the client refuses as it opens is closed within the same 10 seconds, so behind an address
that never answers that close is not sent, and the session ends at its idle timeout.

## What it refuses

Every refusal says whether any code may have run (`Error::nothing_ran`) and names its Connect
code (`Error::code`). Only a refusal made before anything was sent, or one the daemon marked
"not dispatched" on an answer tied to this request, means nothing ran; anything else may have
run and is never a safe retry.

- **Before sending**, a request the daemon would refuse, with the words the Go client uses:
  the Go package `sandbox`'s `ValidateRequest`, `ValidateCellRequest` and
  `ValidateProjectRequest`, the checks the Go client runs before every call. A floor that is
  not a tier (or is `none`); code that is empty, holds a NUL byte or is over 256 KiB; a cell
  language other than javascript or python; more than 200 files, more than 4 MiB of them
  together, or a repeated file path; no step, more than 20, or one over 16 KiB or holding a
  NUL byte; more than 100 artifacts or a repeated one; and a file or artifact path that is
  over 1,024 bytes, absolute, not already clean (an empty, `.` or `..` segment), or holds a
  backslash or a control character. And a malformed software rule (`SoftwareRule.Validate`).
  Each is `Error::Usage`, nothing sent; the limits come from a table generated from Go's, so
  they follow Go's.
- An answer that does not carry this request's random ID back exactly once.
- A success that is not JSON: a 200 whose one content type is not exactly `application/json`
  or `application/json; charset=utf-8` (`data_loss`, the call may have run), and any other
  2xx (`unknown`), as the other clients read them. An error answer's details (the daemon's
  "not dispatched" mark among them) are read only from such a JSON body, as Go reads them;
  of any other content type only its HTTP status and its headers count.
- An answer cut off on the way (`unavailable`, the call may have run), one whose end is shown
  only by the connection closing, one framed in a way Go's HTTP client would not read it the
  same way (a folded header line, a transfer coding other than chunks, a transfer coding on
  an HTTP/1.0 answer, chunks and a length at once, two lengths), one whose headers are over
  64 KiB or 128 lines, or one that takes longer than the timeout: `Client::with_timeout` is a
  deadline for the whole call, not a limit on each read. The host name's lookup, connecting,
  and every wait and send after a rate refusal are inside it.
- An answer Go's own readers would read differently. Every answer is read as Go's `protojson`
  reads it (a field under either of its two names, `1e2` as 100, base64 exactly as Go decodes
  it), and an error's details as Go's protobuf decoder and the Go client read them. Where
  this library cannot be sure to read a value the way Go does, it refuses the answer rather
  than read another value: an unknown enum name, a number written as "5 6", a key given twice.
- An answer of more than about a million values (`json::MAX_VALUES`); a page listing 200,000
  files, the most a session may hold, is 800,000. With the 32 MiB limit on an answer's size,
  one answer's memory stays near 150 MB beyond its own bytes (152 MB measured at worst, for an
  error answer filled with small details).
- A record whose fingerprints do not match what was sent and received, whose tier is below
  the floor asked for, whose software is outside the rule asked for, or whose version this
  library does not read.
- On a session: an open that states another ownership number than 1, a fingerprint that is
  not the SHA-256 of the session ID, or another floor, rule, tier or software than asked for
  (the session is closed); a call record that breaks the chain or names another session; a
  close whose count or last record differs from the chain; an attach answer that does not
  repeat the checkpoint exactly (the session is left alone, since another process may be
  using it); a lost call's record that is not the call named.
- After a session call ends with no answer this library can check, every later call on that
  session, before anything is sent (`Error::Stopped`): the call may have run and moved the
  daemon's chain. After another process takes the session over, every call and close.
- A checkpoint that is malformed in any field, has a key missing or extra, or names another
  daemon.

## What is not built

- **Reading while sending.** The request is sent whole, then the answer is read. A daemon may
  answer earlier (a refusal needs no payload): once it closes, that answer is read and checked
  as any other. A server or proxy that answers early, reads no more and keeps the connection
  open is waited for until `with_timeout`'s deadline, and that error says the call may have run.
- **Checking a signed record**: the records this library checks are the daemon's own
  unsigned statements. Signing records and verifying signed bundles is a verifier's job
  ([run records](https://github.com/plimsollmark/plimsoll/blob/main/docs/run-records.md)),
  not a client's.
- **HTTP proxies**: `HTTP_PROXY` and variables like it are not read; every connection goes
  straight to the daemon's address.
- **A client certificate** (mutual TLS). plimsolld does not ask for one.
- **An address with a path** (a daemon behind a proxy at `https://host/plimsoll`), which the
  Go client takes.
- **Sending module runs** (a compiled simulator run once per row of a parameter table);
  their fingerprints are computed and tested, but `Client::run` refuses one before sending.
- **Windows**: the random request ID is read from `/dev/urandom`.

## How it is built and tested

Without the `tls` feature, no dependencies outside Rust's standard library: SHA-256, HMAC,
JSON, base64, the protobuf reading of error details and the small HTTP client are written
here, each tested against outside references. `#![forbid(unsafe_code)]`. With it, two:
`rustls` and `rustls-native-certs`, which bring 14 more on Linux (3 of them only to build
ring's C and assembly code); every version is pinned in `Cargo.lock`.

The tests live in the repository, not in the package, since they read the repository's
shared test files; the paths below are links to it.

- `make rust-suite`, from a checkout of the repository, runs in CI as the `rust` job of
  [audit.yml](https://github.com/plimsollmark/plimsoll/blob/main/.github/workflows/audit.yml):
  formatting, the linter at its strictest level with the `tls` feature off and on, the
  outside packages
  ([check-deps.sh](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/check-deps.sh):
  none without the feature; `cargo audit` and `cargo deny` with it), every test built both
  ways, live calls to a daemon it starts with the wasm provider (no docker, nothing billed),
  over `http://` and then over `https://` to a second daemon serving a certificate from a
  throwaway test authority, and the shared cases every client answers, judged by
  [client_test.go](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/client_test.go),
  where a case skipped or answered otherwise fails.
- `make rust-sessions-live`: the live session tests against a daemon it starts with the
  docker provider; it needs plimsoll's docker images and is not part of CI.
- [tests/limits.rs](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/tests/limits.rs)
  holds the checks before sending to what Go's own code says of 237 requests, 24 software
  rules and the base URLs
  ([testdata/limits.go](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/testdata/limits.go)
  writes them): refuse what Go refuses, with Go's words for a request, and refuse nothing Go
  takes unless the list of refusals beyond Go names it.
- [tests/reference.rs](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/tests/reference.rs)
  holds the readers to what Go's own readers made of about ten thousand answers, error
  details and whole error answers
  ([testdata/reference.go](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/testdata/reference.go)
  writes them): refuse what Go refuses, read what Go reads, or refuse.
- [tests/tls.rs](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/tests/tls.rs)
  runs a TLS server of its own with certificates made fresh on each run (none is committed):
  a good one is reached; one for another name, an expired one, a self-signed one and one
  from an unknown authority are each refused with nothing sent; a handshake that stalls or
  trickles ends at the deadline.
- [tests/sessions.rs](https://github.com/plimsollmark/plimsoll/blob/main/clients/rust/tests/sessions.rs)
  scripts a daemon that keeps a real session's state and tells one lie per test.
- The constants (the protocol number, the tiers, the request limits, the record layouts,
  the grammars) are in `src/tables.gen.rs`, written by the same Go program that writes the
  Python and TypeScript clients' tables; its Go test fails when the committed file is stale.
