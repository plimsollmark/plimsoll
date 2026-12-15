# The Docker Cloud Sandboxes provider

`SANDBOX_PROVIDER=dockercloud` runs each snippet or project on <dfn>*Docker Cloud
Sandboxes*</dfn>, Docker's hosted sandbox service, in a <dfn>*microVM*</dfn>: a small
virtual machine made for one run, kept apart from others by the processor's
<dfn>*hardware virtualization*</dfn>. This <dfn>*provider*</dfn> (a provider is the
backend that runs the code) reports it as the `vm` <dfn>*isolation tier*</dfn>, the
strongest of the four levels. The code is
[sandbox/dockercloud.go](../sandbox/dockercloud.go).

## How it was built and verified

It was first written against the API Docker released as `github.com/docker/sandboxes-api`
v0.36.0 (tagged 2026-09-03, before the service launched), a <dfn>*protobuf*</dfn> API
(protobuf is Google's schema format for messages). The provider speaks that API by
hand, as <dfn>*Connect*</dfn> JSON over `net/http` (Connect is an RPC protocol that
carries JSON or protobuf over ordinary HTTP), so it adds no module to the dependency
graph. The live suite (`make audit DOCKERCLOUD=1`) passed against the real service at
`https://sandboxes.connect.docker.com/sbx` on 2026-09-24 and again on 2026-10-04: smoke
test, snippet, project, resource bounds, and listing leftover sandboxes (orphans). "The
published contract" below means that release.

**That contract is no longer the one Docker documents.** When the service launched on
2026-09-24, Docker published an experimental REST API at
`https://connect.docker.com/sandboxes` and documents only that one
([EXTERNAL · official docs ↗](https://docs.docker.com/ai/sandboxes-api/)). Its operations
mirror the protobuf contract's, but the paths, the delete precondition (`If-Match`) and the
network-policy read-back differ. The
`sandboxes-api` repository is no longer public (404 on 2026-10-04), and Docker has stated
neither a deprecation nor a sunset date for the Connect endpoint. Treat the endpoint as
undocumented: it can change without notice. Since 2026-10-04 the provider can also speak
the REST API, kept as the backup while Connect stays the default, as
[Choosing the API](#choosing-the-api) describes; run the live suite (it creates billable microVMs, a few cents' worth) before
relying on either.

## Three things an operator must set up

That live run surfaced three requirements the published contract does not state:

- **Token exchange.** The sandbox API refuses a personal access token. The provider
  exchanges `DOCKER_SBX_USERNAME` plus `DOCKER_SBX_TOKEN` at Docker Hub
  (`SANDBOX_DOCKERCLOUD_AUTH_URL`) for a short-lived bearer token.
- **<dfn>*Deny-all*</dfn> account policy.** The account's cloud network policy, the
  rules for which connections a sandbox may make, must default to deny-all: every
  connection is blocked unless a rule allows it (`sbx --cloud policy init deny-all`).
  It has to be the account's default because a create request carrying a policy of
  its own fails.
- **A single-platform image <dfn>*digest*</dfn>.** A digest is the SHA-256 hash of an
  image's content, used as its name. A <dfn>*pinned*</dfn> `SANDBOX_DOCKERCLOUD_IMAGE`,
  one fixed to an exact version by digest, must name the digest of its linux/amd64
  <dfn>*manifest*</dfn> (the file that lists that one platform's image layers), not the
  digest of a multi-platform index (the list that points to one manifest per
  platform). The cloud reports the manifest it booted, and the provider compares
  against that.

## An image kept in the account's own store

`SANDBOX_DOCKERCLOUD_IMAGE` names an image the service pulls from a registry, and the
service pulls from Docker Hub and Docker Hardened Images alone: on 2026-10-27 a create
naming another registry was refused before any sandbox existed ("image registry not
allowed: ttl.sh (allowed registries: docker.io, registry-1.docker.io, index.docker.io,
dhi.io)"). So a private image needs a Docker Hub repository the account can read. Instead,
`SANDBOX_DOCKERCLOUD_STORE_IMAGE` names an image in the account's own Cloud Sandboxes
image store, as `<image id>@sha256:<manifest digest>`: the service boots it by its ID
with no pull, and nothing outside the account can boot it. Set one of the two, never
both. What was verified live on 2026-10-05, with the Connect API:

- **Putting an image there.** `ImageService.CreateImage` with `from_image` answers a
  push target: a registry reference the service owns and a short-lived token
  that may push to that one reference, logging in with the reference's first path segment (the owning organization) as its
  user name. After the push the image reads `IMAGE_STATUS_COMPLETED` and reports the
  pushed manifest digest. The request must name a size the service offers (Micro, 1 CPU and
  2 GiB, is the smallest) and no platform, which it takes from the push, and it should set
  the start command `tail -f /dev/null`, plimsoll's for raw images, because a sandbox
  booted from the store runs the image's own start command.
- **Booting it.** A create naming the ID boots it (running in 1.4 s), with the run's
  lifetime, delete on timeout, no automatic resume and the linux/amd64 platform honored.
  The service refuses a start command or a size beside an image ID: both are the image's.
  So `SANDBOX_CPUS` and `SANDBOX_MEMORY_MB` only cap the image's size here; a sandbox
  larger than they allow (or than Micro, when they are unset) is refused before any code
  runs. Naming the push target's reference instead is refused ("image not found or access
  denied").
- **Evidence.** The sandbox reports the digest it booted, and every run is refused unless
  it equals the configured one, so the digest is required and no pinning flag is needed,
  in the strict production check either. `Describe` and every [run record](trainers/glossary.html#run-record) state it as the
  environment, `dockercloud-image:sha256:<digest>`, as for a pinned registry image. The
  REST API reports no booted digest, so a store image needs `SANDBOX_DOCKERCLOUD_API=connect`.

Whoever holds the account's token can boot the image and read it, as with any image the
account can boot. So can Docker: the service stores the image and runs it on its own
machines, where the provider can read the image and a running sandbox, and neither a
private store nor encryption at rest changes that (Docker offered no confidential
computing, where hardware hides a run from its host, as of 2026-11-05). Material that
must stay from the provider must stay out of the image; `plimsoll-withheld scan-image`
checks an image against a withheld set before it is pushed
([INTERNAL · the ship scan →](ship-scan.md)).

## What each run does

1. Creates a sandbox from the one configured image, a plain OCI image (the standard
   container image format) or a store image, pinned to linux/amd64. Its name starts with a prefix
   unique to this daemon instance, and the daemon records the sandbox as its own
   before making the create call.
2. Reads back, through the published contract, Docker's own report of the network
   policy on the sandbox, and refuses to run unless it is deny-all with no rule allowing
   anything. Every run is such a run: a run with a <dfn>*grant*</dfn> (permission to call
   listed routes of one API) is refused before any sandbox is made
   ([Host-API grants](#host-api-grants)). This is what
   Docker says is in force, not a test of it: a run tries no connection. The one check of
   behavior, a connection tried from inside a sandbox, is the startup smoke test's, made
   once when the daemon starts, on a sandbox with no rule ([Startup smoke test](#startup-smoke-test)),
   so a change after startup in what Docker enforces is not caught by a run. A public report on
   Docker's tracker says a cloud sandbox reached the internet while the account's default
   and the sandbox's own policy listing both said deny-all
   ([EXTERNAL · issue thread ↗](https://github.com/docker/sbx-releases/issues/758), open
   and unanswered on 2026-11-24); it has not been reproduced here. On 2026-11-25, on three
   sandboxes made with a test account's deny-all default and no rule, every TCP connection
   the code opened completed its handshake, to any address and port, an address no host on
   the internet answers included, and no data came back on any of them: what deny-all
   blocks is the data, not the connection ([Startup smoke test](#startup-smoke-test)).
3. Runs every command of the <dfn>*guest*</dfn>, the code in the sandbox, under a
   wrapper inside the sandbox (`timeout -s KILL`, and each output stream capped by
   `head -c`), because Docker's API for running a command has no timeout and no
   output limit. The host limits the response as well. A guest that floods its output
   is a failed user run with the truncation flags set, not an infrastructure error.
   The wrapper's reading of a step (its exit code, and whether its time limit ended it)
   holds against that step's own command, not against the steps before it: the guest is
   root in the sandbox, every step's script is uploaded before the first runs, and nothing
   is killed between steps. So an earlier step can rewrite a later step's script, and a
   process it leaves running can replace a later step's exit code, end it early, or stop
   it until its time limit (measured 2026-11-24 on a local stand-in that runs the wrapper
   on a shell). A later step of a run may trust nothing an earlier step could touch; a
   check of a run's work runs as a run of its own
   ([INTERNAL · results →](run-results.md#did-anything-run-the-error-says-so)).
4. Deletes the sandbox on every exit path. As a backstop, each sandbox is created with
   a time-to-live (TTL) on Docker's side, after which Docker deletes it, and
   `ReconcileOrphans` deletes any sandbox carrying this instance's prefix that the
   process is not tracking.

A create the service refuses by a code that says it did nothing ran no code, so the run is
refused with the mark that says nothing ran: the account's quota of running sandboxes (10 on 2026-10-05, answered
`resource_exhausted` over HTTP 429, "Maximum running sandboxes quota reached") as reason
`capacity`, answered `ResourceExhausted` as when the daemon itself is full, and not counted as a
fault, which a caller may retry once a sandbox is gone; any other refusal as reason `environment`. Keep `SANDBOX_MAX_CONCURRENT` under that quota, leaving room for sandboxes
still being deleted.

Resources: `SANDBOX_MEMORY_MB` and `SANDBOX_CPUS` (whole CPUs only) are requested at
create and verified after it. `SANDBOX_PIDS` and `SANDBOX_DISK_MB` are rejected,
since the service has no control for them.

Run time: a request's `timeout_ms` is held to `SANDBOX_MAX_RUN_TIMEOUT`, the longest one
run may take. It defaults to 120 s, the ceiling before it could be set, and takes 1 s to
59m20s (a Go duration such as `10m`); anything else, or the setting on any provider but
this one and the other hosted microVM provider, <dfn>*E2B*</dfn>, fails startup. The bound
is E2B's: it lets a sandbox live an hour on its base plan, and its run's sandbox lives the
30 s start allowance and 10 s past the run.
On REST a ceiling above 270 s fails startup ([Choosing the API](#choosing-the-api)).

**A run's timeout starts when its sandbox is ready.** Creating the sandbox and proving its
network (steps 1 and 2) have 30 seconds of their own, so an 8-second snippet gets its 8
seconds of code however long the create took. A start that takes longer than 30 seconds
fails the run before any of its code is sent, with the mark that says nothing ran (reason
`capacity`, answered `ResourceExhausted`), so a caller may retry it; a start cut by the caller's own
deadline is answered as that deadline. Staging the run's files is part of its timeout. The
sandbox's TTL is the start allowance, the run's budget and 30 s, and the wrapper's time
limit is the run's remaining budget less 2 s, so its captured output comes back before the
host gives up.

Above 5 minutes the daemon's own limit on a run, the RPC listener's write timeout and the
shutdown drain rise with the setting; each also carries the 30 s start allowance. A run on
a provider billed by the second reserves its whole timeout plus 68 s (the 30 s start, 5 s
to read its artifacts, 33 s for its delete and two retries) against the paid allowances
before it starts, and one that leaves its timeout to the default (30 s) still reserves the
ceiling, so a long ceiling needs allowances to match. A sandbox whose every delete failed
is charged until its TTL ends. A client's own deadline must be longer than the run: the Go client's
HTTP client (7 minutes; replace it with `WithHTTPClient`), the Python client's
`request_timeout` (420 s), the TypeScript client's `requestTimeoutMs` (7 minutes) and the
Rust client's `with_timeout` (7 minutes); the
<dfn>*MCP*</dfn> server's (the program that lets an assistant call plimsoll)
`PLIMSOLL_TIMEOUT_MS` (50 s) and `PLIMSOLL_CALL_TIMEOUT_MS` (80 s).

## Host-API grants

**Refused.** Docker Cloud runs no code with a grant: a granted run, snippet or project, on
either API, is refused before any sandbox is made, with the mark that says nothing ran and
the reason `unsupported` (another provider may take it). `Describe` states no grant support
for either payload kind, plimsolld serves no <dfn>*guard*</dfn> (the HTTPS endpoint on the
daemon that a granted run's code calls), and a set `SANDBOX_DOCKERCLOUD_GUARD_URL` fails
startup, so a daemon configured for grants does not start without them unnoticed. A daemon
with a <dfn>*grant profile*</dfn>, a named grant an operator defines for callers to select
(`PLIMSOLL_GRANTS_FILE`), does not start on this provider either. Send
granted runs to `docker`, `e2b` or `openshell`. Runs without a grant are unchanged.

Why: Docker Cloud's allow rules cannot hold a sandbox to one server. plimsoll's design gave a
granted run's sandbox a single rule, the guard's `host:443`, set through the call the `sbx` CLI
makes for `--allow-network` and read back before any code ran. Docker's own page on network
rules says a rule matches "the hostname attributed to the connection, such as its TLS Server
Name Indication (SNI)"
([EXTERNAL · official docs ↗](https://docs.docker.com/ai/governance/local/network-rules/)).
The SNI is the server name the code itself puts in the greeting that opens a TLS connection
(TLS is the encryption HTTPS runs on). A rule matched on a name the code chooses does not keep
the code at the guard, so it is no boundary for a granted run.

Two more facts would have applied to granted runs, and still apply if grants return:

- **The network rule is applied outside the published contract.** The rule goes through
  `PUT /sandboxes/{id}/network-policy`, the REST call the `sbx` CLI makes (base URL
  `SANDBOX_DOCKERCLOUD_POLICY_URL`). The read-back in step 2 goes through the published
  contract.
- **The guest would hold its own run's guard credential.** Docker's proxy adds
  credentials to outgoing requests only for its own fixed list of services, so the
  provider cannot keep the guard credential outside the VM the way the proxy of
  E2B does.

Grants return only when Docker offers a rule it enforces on the server a connection actually
reaches, and a startup check under that rule shows that a granted run's code reaches the guard
and nothing else.

## Startup smoke test

First, Docker's `CapabilityService.GetCapabilities`, which reports what the token
may do, must list, when it lists permissions at all, the read, create, delete and
network-policy-read permissions a run needs. Exec and file permissions are not
required: the cloud does not list them for a Cloud Sandboxes token, yet serves them.
Then one throwaway sandbox must come up with a deny-all policy in force, accept a
directory and a file upload, and run a probe the exact way a project step runs (the
command wrapper around `sh <script>`). That proves `node`, `timeout` and `head` are
present, the step's working directory is honored, and <dfn>*egress*</dfn> (network
traffic leaving the sandbox) is denied from inside the guest.

Under deny-all, Docker answers every DNS question the guest sends to port 53, at any
address, with the code REFUSED and no answer, with the outside address as its sender
(measured 2026-11-24). A resolver on the internet never refuses a real name such as
example.com, so the answer comes from Docker's side and no name is resolved on the
internet, which a lookup that carries data out would need. The startup test asks
example.com over UDP, over TCP and through node's resolver, and counts any reply but a
refusal as egress. What Docker's side does with the names it refuses cannot be seen from
inside the sandbox.

Under deny-all with no rule, Docker's side also completes the TCP handshake of every
connection the guest opens, to any address and port, before deciding anything (measured
2026-11-25 on three sandboxes): connections to GitHub, Cloudflare and Google addresses, to a
port nothing listens on, and to 192.0.2.1, an address reserved for documentation that no
host on the internet answers, all completed within 3 ms, where the first byte from a real
server, once a rule allowed one, arrived 34 to 239 ms after the connection began. Then no
data passed: a TLS greeting was answered with an
`access_denied` alert and no certificate, a plain HTTP request was met by the connection
closing with no byte sent, a DNS question got REFUSED, and an NTP time request (a UDP
datagram) got no answer. So a completed connection there is not egress, and the startup test
counts only data that comes back: a request that succeeds, or a DNS answer that is not a
refusal.

plimsoll's startup check shows that code under the deny-all policy, with no rule, gets no
data through an ordinary network connection, which is every run's policy, since granted runs
are refused. It is the only time plimsoll tries the network from inside
a Docker Cloud sandbox: each run reads Docker's report of the policy and tries nothing
(step 2 of [What each run does](#what-each-run-does)). One other connection route inside Docker's virtual
machine has not been measured.

The smoke test creates a billable sandbox, so it runs once at startup and never on
the unauthenticated `/readyz` path, which checks configuration only.

## Choosing the API

`SANDBOX_DOCKERCLOUD_API` chooses the API once, at startup. The provider never falls
back from one to the other: the startup smoke test proves only the API in use, and the
two give different evidence. Connect is the default, because it is the only one with
the booted image's identity, the daemon's strict production check and runs
past 270 s; REST is
kept as the backup until it covers those.

| | `rest` | `connect` (the default) |
|---|---|---|
| What it is | the API Docker documents | the pre-launch API described above |
| Live suite through the provider | passed on 2026-10-04 | passed on 2026-09-24 and 2026-10-04 |
| `SANDBOX_DOCKERCLOUD_API_URL` | defaults to `https://connect.docker.com/sandboxes` | required |
| Pinned image | the API reports no booted digest, so each run checks only that the service recorded the pinned reference; no identity is stated, so a caller's software rule refuses the run | each run checks the digest the sandbox booted, and `Describe` states it as the image's identity |
| The daemon's strict production check, `PLIMSOLL_HARDENED=1` | refused | allowed, and must be named: `SANDBOX_DOCKERCLOUD_API=connect` |
| Host-API grants | refused; a configured `SANDBOX_DOCKERCLOUD_GUARD_URL` fails startup | refused, the same way ([Host-API grants](#host-api-grants)) |
| Longest run | `SANDBOX_MAX_RUN_TIMEOUT` (default 120 s), at most 270 s | `SANDBOX_MAX_RUN_TIMEOUT` (default 120 s), at most 59m20s |
| One sandbox kept for many calls | not offered yet | not offered: no known call keeps a process's input open |

On REST, commands and file transfers go to the sandbox's own endpoint, which refuses
the account's token. The provider creates a separate credential, valid for that one
sandbox, and uses it for the run's calls while it outlives each call's deadline; the
service limits how often one may be created (on 2026-10-04 one per call was answered
"Too Many Requests"). A credential lives at most 300 seconds, and a command still
running when its credential expires is cut off, which is why a REST run is capped at
270 seconds: 30 seconds of margin for staging the run's files and the credential's own
creation (the start, before the run's timeout, uses no credential). REST had a reason of its own to
refuse grants before both APIs did: the call that sets a network rule (see
[Host-API grants](#host-api-grants)) is accepted on a sandbox the REST API created, but the
REST API then refuses to report that sandbox's policy ("installed network policy is
unavailable", 2026-10-04), so a grant run could not prove its network before running
anything. On 2026-12-11 and 2026-12-15 the live suite found the REST API reporting the
policy after a rule; the live test now logs what it reads, and grants stay refused on REST
until that is measured as Connect's was. Keep the account's deny-all default for either API: while it is in force the
REST API refuses a sandbox that carries its own network policy, and the Connect API
cannot send one. On REST a delete's answer proves nothing (it reports success for a
sandbox that does not exist), so the provider reads the sandbox until it is gone.

The startup smoke test also states which languages the image runs (JavaScript, and
Python when `python3` answers), which a project's steps can use.
