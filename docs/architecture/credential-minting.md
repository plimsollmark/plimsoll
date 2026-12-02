# Credential minting

For each run that may call an API, plimsoll does three things. It authenticates the
caller; it checks that the caller may use the requested <dfn>*grant*</dfn> (a permission
for one run to call listed routes of one API, kept on the server as a profile with a
name); and it gets the credential the run's API calls will carry. Getting that credential
is called <dfn>*minting*</dfn>: plimsoll asks for it before the run, and again during the
run when the token it holds nears its expiry. The built-in JWT mode creates a fresh token;
static mode returns the configured bearer token unchanged.

The caller is the program that holds a plimsolld client token, never the model: for
example an <dfn>*MCP*</dfn> server (MCP is the standard protocol an AI application uses
to offer <dfn>*tools*</dfn>, named actions a model can call, to a model), a gateway, or any program built on the Go client. The model
writes the code, the caller submits it, and that code then runs as the
<dfn>*guest*</dfn>, the code inside the sandbox. Guest code gets functions it can call,
not the credential; the <dfn>*broker*</dfn>, the part of plimsoll outside the sandbox that
makes each API call for the guest, holds it.

![How plimsoll authorizes a grant, obtains its credential, and brokers API calls](credential-minting.svg)

[INTERNAL · full-size credential diagram →](credential-minting.svg) ·
[INTERNAL · system topology diagram →](topology.svg)

## What exists today

- **Identity and authority come from the server.** The RPC layer takes the caller's
  identity from authentication and checks it against the profile's allowed callers. A
  JWT grant names the caller as its token's subject, so the RPC layer refuses one when
  there is no authenticated identity to name. The caller can select a profile name, but
  cannot replace its routes, scopes, audience (the API the token is meant for), or
  the secret it is signed with.
- **Mint for the run, and again before the token expires.** `TokenMinter.Mint` receives
  the caller's identity, the allowed routes, the declared scopes, and the run's time
  budget: the whole budget before the run, what is left of it on a later mint. JWT mode
  signs with HS256, meaning HMAC-SHA256 with a secret shared by the issuer and the target
  API. The token carries the caller's identity (`sub`), the audience (`aud`), optional
  scopes, validity times, and a random token ID (`jti`). Issuer (`iss`) and key
  identifier (`kid`) are configurable.
- **The broker carries the credential.** It fixes the grant for the run so nothing can
  change it, checks the exact route and the traffic budgets, and adds the bearer header
  to approved calls to the API. The exact routes are the broker's rule to enforce; the
  built-in JWT does not carry the `Allow` list.
  The target API remains responsible for verifying the JWT and enforcing its own
  permissions. In particular, an audience claim protects the intended recipient
  only when the recipient checks it:
  [EXTERNAL · official JWT security guidance ↗](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.9).
- **Expiry limits how long the token is valid; it is not tied to the run ending.** For
  a run with a positive time budget, the JWT's lifetime is the smaller of the configured
  token lifetime and the run's time budget plus the implementation's five-second grace
  margin. The configured lifetime (`ttl_sec`) defaults to 60 seconds, a fallback ceiling
  on how long a token is valid; neither number was measured as the best one for a
  customer's API. A `ttl_sec` below zero, or one too large to count in seconds, is
  refused when the profiles load. The broker
  rejects a minted token that has already expired; the API must enforce expiry itself.
  Ending the run does not revoke a JWT. Static mode adds no expiry of its own.
- **A run longer than its token gets a fresh one.** Before each call the broker looks at
  how long the token it holds has left. Within 30 seconds of its expiry (or within half
  its life, for a token that lives less than a minute, so a fresh token is never already
  due) it mints a new one for the same caller with what is left of the run's budget, and
  sends that. The 30 seconds allow for a target API whose clock runs ahead of plimsoll's,
  which sees the token as older than it is, and for the moment a request takes to arrive.
  Every token the run has used stays on the broker's list of values no answer may carry
  to the guest, since an earlier token can still be valid for those 30 seconds.
- **A run renews its token at most 256 times.** That list is never shortened during a
  run: an API can echo an earlier token at any time, and a token dropped from the list
  would then reach the guest. So the list grows with every renewal, and so does the work
  of checking each answer, which is read once for every value on the list (measured at
  about 1 millisecond a value for the largest answer, 4 MiB, when it is token-like
  text). The bound keeps both finite. The call that would need renewal number 257 is
  refused with status 503 and "host api credential of this run was renewed 256 times,
  the most a run may; the run's grant has ended", no mint is made for it, and the run's
  grant ends: every later call of the run gets the same answer, and a call in flight
  loses its request to the API, an answer still streaming included. The health request
  a `health_check` route gets carries the run's token too, so it is one more place that
  can find the token due past the bound: the grant ends there the same way, no health
  request is sent, and the call that waited on it is told the words above, not that the
  API is overloaded. Why 256: it is the number of calls a run may make when
  its profile sets no `max_calls`, and only a call starts a renewal, so a run on that
  default could never renew more often; a profile that raises `max_calls` (up to
  100,000) does not raise the bound with it. At the bound, checking the largest answer
  was measured at 0.23 seconds (0.46 with basic authentication, which sends each token
  in a second form), and the list holds at most 5 MiB. Only a long run with short-lived
  tokens reaches the bound, since a token is renewed once in its life: with the default
  `ttl_sec` of 60, after about 2 hours of a run that keeps calling; with a `ttl_sec`
  of 300, after 19 hours; with a `ttl_sec` of 10 (renewed at half its life, every 5
  seconds), after about 21 minutes. For runs longer than that, give the profile a longer
  `ttl_sec`. Where one sandbox is kept for many calls, each call has its own grant and
  its own count.
- **One renewal at a time, with a time limit.** Calls that arrive together when the token
  is due wait for one new token rather than each minting their own, and each stops
  waiting when its own time is up. A renewal has 10 seconds: a minter signs locally or
  asks a token service that answers within a second when it is up, so one silent for 10
  seconds is down, not slow. A custom `TokenMinter` must return when the context it is
  given ends; if it does not, the calls go on without it all the same, no second mint is
  started beside the one still running, and that run gets no fresh token until the minter
  returns.
- **A minter that never returns costs one stuck call for each run, and no more.** Go
  has no way to stop a function from outside, so a `Mint` that ignores its context
  stays where it is. plimsoll bounds what that costs: for each run, at most one `Mint`
  call is outstanding, holding one goroutine (one of the daemon's lightweight threads)
  and whatever the minter itself holds, until it returns, which can be after the run
  has ended. No call of the run waits for it past the 10 seconds. Across many runs
  that is one stuck goroutine for each run whose renewal hung, released only as those
  `Mint` calls return, so a minter that can block for good must watch its context; the
  built-in JWT minter signs locally and cannot block. A test runs 40 runs at once
  against a minter that never returns and counts one outstanding `Mint` call and one
  goroutine for each, with every call of every run answered.
- **A late token is checked again when it is taken.** A `Mint` call that outlasted its
  10 seconds can still return a token. It becomes the run's token only if it can still
  be sent: it must pass the rule for a credential's bytes and have more than its
  last-use margin left (5 seconds, or a twelfth of its life for a token that lives less
  than a minute). Otherwise it is refused and the token the run holds stays in place: a
  late token in its last moments would have replaced a held token that could still be
  sent. The same check applies to a token that returned in time. The daemon's log gets
  one line for a run whose renewed token was refused, with where the credential goes
  and the rule it broke, never the token and nothing the minter said.
- **A token about to expire is not sent.** When a renewal fails or runs out of time, the
  token held is used only while it has more than 5 seconds left by plimsoll's clock (a
  twelfth of its life, for a token that lives less than a minute); with less, the call is
  refused by the broker ("host api credential could not be renewed", status 503). Such a
  call never reached the API, so it does not count against the route's call limit; it
  does count against the run's overall call budget, as every attempt does. The 5
  seconds cover two clocks kept by NTP and the time a request takes to arrive, so a token
  is not sent to die on the way. They do not cover an API whose clock is further ahead
  than that, nor one that reads a long upload before it checks the token: such an API
  can still refuse a call for an expired token. A token's life is counted from when
  plimsoll asked for it, so one that took most of its life to arrive is treated as the
  nearly expired token it is.
- **The minter is called more than once in a long run.** Before the run, then once for
  each renewal: with the default `ttl_sec` of 60 that is about every 30 seconds of a run
  that keeps calling, and each JWT has a new token ID (`jti`) and new times. A run that
  makes no call near a token's end mints nothing then. A token service behind a custom
  minter sees those extra requests.
- **What a minter says when it fails goes no further.** A custom `TokenMinter` can put
  anything in its error: the answer of its token service, a secret it sent there. So
  plimsoll passes none of it on. When `Mint` fails before the run, the run is refused
  before any of its code runs with "host-api grant: the credential for bearer placement
  could not be minted" (the placement is the profile's), and that sentence is what a Go
  caller gets and what the daemon's log holds; the minter's error is neither in it nor
  wrapped by it. A failed renewal already said only "host api credential could not be
  renewed". A minter whose failure should be seen writes its own log line.
- **A credential is at least 8 bytes.** A shorter one is refused: a static token when
  the profiles load (the error names the profile and the variable, never the value), a
  minted one before the run (the run is refused before any of its code runs; the error
  says where the credential would have gone, never the value) or at a renewal (which
  then counts as failed). Why 8: the broker keeps a credential from the guest by
  looking for its copies in every answer
  ([INTERNAL · capability grants →](../capability-grants.md)), and it cannot look for a
  value shorter than that. A short value (`dev`, `1234567`) turns up in ordinary answers
  by accident, and each time it did the answer would be withheld and the run's grant
  ended, so the check has always skipped values under 8 bytes. A credential that short
  was therefore never protected: an API that echoed it handed it to the guest whole.
  Refusing it is the honest form of that limit. 8 is where the check starts, not a
  measure of strength: an 8-byte credential is accepted and is still far too short to
  be a secret (a credential used with a grant must be random, 16 random bytes or more).
  An API that needs no credential takes a profile with no `token` at all; a
  placeholder such as `EMPTY` is no longer accepted as one.
- **A credential is at most 8192 bytes.** A longer one is refused: a static token when
  the profiles load, a minted one before the run (the run is refused before any of its
  code runs) or at a renewal (which then counts as failed). A JWT from the built-in
  minter is a few hundred bytes plus its scopes. The limit exists because a streamed
  answer is checked for the credential by holding back as many bytes as the longest
  credential can have, which needs that length to have a bound
  ([INTERNAL · capability grants →](../capability-grants.md)). 8192 because the
  credential travels as one header line, and common servers as shipped refuse a line
  much longer than 8 KiB: Apache httpd's `LimitRequestFieldSize` is 8190 bytes
  ([EXTERNAL · official docs ↗](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfieldsize))
  and nginx's `large_client_header_buffers` 8k a line
  ([EXTERNAL · official docs ↗](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers)).
- **The token is valid from 30 seconds before it was minted.** JWT mode states the
  not-before time (`nbf`) and the issued-at time (`iat`) 30 seconds early. A verifier
  refuses a token whose `nbf` is later than its own clock, and some refuse one whose `iat`
  is (PyJWT does both, and by default allows no difference at all), so a token stated as
  issued in the very second it was minted is refused by an API whose clock is a fraction
  of a second behind plimsoll's. Stating those times earlier lengthens no one's use of the
  token, which did not exist before it was minted, and the expiry is unchanged. Clocks kept
  by NTP (the standard network time service) agree within a second, so 30 seconds is many
  times that, and still covers a host whose time sync has been off for days, while
  staying small beside the token's life for an API that refuses tokens older than some
  age it reads from `iat`. An API that does limit a token's age by `iat`, or that
  requires a token issued after some moment (after its user last signed in, say), sees
  every token as 30 seconds older than it is: give that check 30 seconds
  of leeway, or it can refuse a token minted just after the moment it compares with.

The random token ID gives an API something to key replay checks on (refusing a token
it has seen before), but plimsoll does not implement those checks. A run legitimately
reuses its token across several API calls, so rejecting every repeated `jti` would break
that flow. See
[EXTERNAL · official JWT claim definitions ↗](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7).

## How a call reaches the broker

The client plimsoll places in the sandbox turns `host.get('/items')` into one small
message, `{method, path, body}`, and sends it through the only channel the
<dfn>*provider*</dfn> (the backend that runs the code) gives the run. Each provider's
adapter is that channel and nothing more; every message arrives at the same broker
code.

- **Docker: a Unix socket, no network.** plimsolld listens on a per-run Unix domain
  socket and mounts it into the container at `/run/host-api.sock`, while the container
  runs with `--network none`. A Unix socket is a file rather than a network interface,
  so it is the one thing reachable with networking off. The client sends an ordinary
  HTTP request over it (Node's `http.request` with `socketPath`). Under
  <dfn>*gVisor*</dfn>, a layer that answers the container's requests to the kernel
  itself, the runtime must be registered to allow sockets from the guest to the host
  (`--host-uds=open`), and the startup smoke test proves the connection works before
  the daemon serves.
  [INTERNAL · source: per-run socket and container mount →](../../sandbox/docker_broker.go)
- **`wasm`: a function call, no sockets at all.** <dfn>*QuickJS*</dfn>, a small
  JavaScript engine, is compiled to <dfn>*WebAssembly*</dfn> (a portable bytecode format
  that can reach only what its host program hands it) with a shim, a small piece of
  glue code that imports one function, `host_call`. plimsolld provides that function from
  Go through <dfn>*wazero*</dfn>, a WebAssembly runtime written in Go. The client calls it
  directly; the request bytes and a size-limited response buffer cross the WebAssembly
  program's memory, and nothing else does. (The identifiers keep the `coderunner` name
  from before the rename, because they are built into the <dfn>*pinned*</dfn>
  WebAssembly file, fixed to one exact version by its hash.)
  [INTERNAL · source: the exported host function →](../../sandbox/wasm.go)
- **`e2b`: HTTPS to one host name, nothing else but that host's port 80.** <dfn>*E2B*</dfn> is a hosted
  service that runs each sandbox in a <dfn>*microVM*</dfn>, a small virtual machine made
  for one run. The microVM has real networking, but the sandbox is created
  <dfn>*deny-all*</dfn>, blocking every connection, with an exception for one host: the
  configured `E2B_GUARD_URL`, an HTTPS endpoint served by plimsolld on a listener of its
  own (`PLIMSOLL_GUARD_ADDR`, which answers nothing else) and called the
  <dfn>*guard*</dfn>. The client makes a plain `fetch` to it. E2B's network layer, outside
  the VM, adds the per-run header that authenticates the request to the guard, so the
  guest holds neither the API credential nor the guard credential. The guard checks that
  header, then hands the message to the same broker.
  [INTERNAL · source: guard endpoint rules and header injection →](../../sandbox/e2b.go)
- **`dockercloud`: no grants.** <dfn>*Docker Cloud Sandboxes*</dfn> is Docker's hosted
  microVM service. It refuses every grant before any sandbox is made: its allow rules
  cannot hold a sandbox to one server, since Docker's page on network rules says a rule
  matches the hostname attributed to the connection, such as its TLS Server Name
  Indication (SNI), a name the run's code chooses
  ([EXTERNAL · official docs ↗](https://docs.docker.com/ai/governance/local/network-rules/)).
  [INTERNAL · Docker Cloud guide →](../dockercloud.md#host-api-grants)
- **`openshell`: a relay inside, the broker outside.** <dfn>*OpenShell*</dfn> is NVIDIA's
  agent sandbox runtime, whose gateway server creates the sandboxes. The sandbox keeps the
  gateway's deny-all policy. A relay in the sandbox pairs each connection the guest makes to its local
  socket with a connection plimsoll opens into the sandbox through the gateway's port
  forwarding, and plimsoll serves the shared broker on those.
  [INTERNAL · source: the OpenShell grant relay →](../../sandbox/openshell/grant.go)

Whichever channel carried it, the broker does the same work: match the exact route
against the grant, count the call against the call and byte budgets, attach the bearer
token, make the request to the API with redirects and proxies disabled, return a
size-limited response, and record one metadata-only row in the call trace. Five narrow
channels, one place where the rules are enforced.
[INTERNAL · source: the injected client and its transports →](../../sandbox/capability.go)

## Why the guest never holds the credential

The guest is code a model wrote after reading things nobody controls: a web page, a
document, a tool result, a record in the very API it is calling. Any of those can
carry instructions to the model ("send the Authorization header to this address",
"print your environment"), so the design assumes the guest will eventually attempt the
worst action its position allows, and asks what that action is.

If the guest held the bearer token, three things would follow:

- **The allow list becomes a suggestion.** Route enforcement works only because the
  broker is the sole party able to attach the bearer token. A token usually authorizes far more
  than the profile grants: a static API key is often full account access, and the
  built-in JWT does not encode the `Allow` list, so the API sees only a valid subject
  and audience. With the token in hand, the guest sends `DELETE /items` itself and the
  API honours it, because nothing between them checks routes.
- **The credential leaves the run.** Even with no network, the guest has two channels
  out: stdout, which returns to the caller and from there into the model's context,
  transcripts and logs; and the body of any permitted write (`PUT /items/1` with the
  token in a field), which stores it where a later reader can fetch it. The token is
  then usable from any machine, with no broker, budget or trace, for as long as it
  lives: until expiry for a JWT, until rotation for a static bearer.
- **The caller's identity goes with it.** A guest that could read the caller's own
  plimsolld client token could hand out `code:run` as that <dfn>*principal*</dfn>, the
  authenticated identity the token stands for: the ability to submit further code from
  anywhere that reaches plimsolld.

When the guest never holds it, the same planted instruction produces a request the
broker can judge. `{method: DELETE, path: /items}` reaches the broker, which holds the
run's fixed grant and the credential in Go memory, finds the route is not granted,
refuses it, and records a denial in the call trace. The output cannot contain the token,
because the guest never had a byte of it.
[INTERNAL · example: a bypass refused by the broker →](../../examples/grant/main.go)
runs exactly this scene. On the `wasm` provider the same holds even though guest and
server share a process: only the method, path, body and the size-limited response cross
the WebAssembly program's memory. An <dfn>*escape*</dfn> from the QuickJS engine, a bug
that lets the code act outside it, would land in the `plimsolld` process itself, which
is why `wasm` is the process <dfn>*isolation tier*</dfn> (the weakest of the four wall
strengths plimsoll reports) and not for hostile code in production.
An escape from a Docker or E2B run finds nothing to steal, and a per-run token with a
60-second life is dead almost as soon as it could be used.

This protects the credential, not the run. A guest can still misuse the routes it is
granted, within the call and byte budgets: read everything `GET /items/*` allows, or
push data it was given into a permitted write. That remaining risk is why a profile's allow
list should be the narrowest set of routes the task needs, and why the trace records
what was called.

Why keep the token away from the guest, rather than use some other permission
mechanism that would make the token not matter? From the API's point of view the bearer
token *is* the permission. The allow
list, the profile's caller list and the caller's own token do not exist to it.
Everything that makes the token matter less is a layer on the same design, not a
replacement for it. A separate credential for sensitive routes must itself be kept out
of the guest. Per-call authorization inside the API is a broker placed on the API
side, which a third party's API rarely offers; plimsoll's broker is that checkpoint
placed in front of any API without changing it. Short lifetimes and narrow scopes,
which the JWT minter already applies, shrink what a leak is worth but do not stop the
holder using everything in scope from anywhere. Channel binding, a token bound to its
sender, which the API rejects unless the request proves it holds the broker's private
key
([EXTERNAL · official RFC 8705, mTLS-bound tokens ↗](https://www.rfc-editor.org/rfc/rfc8705),
[EXTERNAL · official RFC 9449, DPoP ↗](https://www.rfc-editor.org/rfc/rfc9449)),
makes a leaked bearer token useless, but it requires the target API to support the
binding and is listed below as a possible enhancement, not implemented.

## Possible enhancements, not implemented commitments

| Proposal | Benefit and cost |
|---|---|
| **First: a reusable example of checking the token, with contract tests.** | Turn the checks the API must make (signature, audience, time, identity, scope) into runnable code. Requires integration work for each API's permission model. |
| **Public-key signing, when APIs should only verify.** | Give APIs public verification keys without giving them the ability to mint tokens. Requires key distribution, rotation, and a new minter implementation. |
| **Per-run revocation, when expiry is too slow.** | Let the API refuse a revoked token ID while allowing repeated legitimate calls. Requires a shared list of revoked IDs, and a defined policy for caching it and for when it cannot be reached. |
| **Tokens bound to their sender (mTLS or DPoP).** | Make a stolen bearer token useless without the broker's private key. Requires the target API to support the binding, a key per broker process, and a minter that binds the token to it. |

My recommendation is the checking example and contract tests first: they target a
check every API that accepts JWTs already has to make. The other changes depend on deployment
needs; none is necessary just to explain the existing flow.

## Implementation evidence

- [INTERNAL · source: caller identity and grant authorization →](../../internal/rpc/sandbox_service.go)
- [INTERNAL · source: minter contract, static reuse, and setup expiry check →](../../sandbox/capability.go)
- [INTERNAL · source: JWT claims, signing, and lifetime →](../../internal/grants/jwt.go)
- [INTERNAL · source: per-run credential storage and header injection →](../../sandbox/broker.go)
- [INTERNAL · source: existing JWT tests →](../../internal/grants/jwt_test.go)
