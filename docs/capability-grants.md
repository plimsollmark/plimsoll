# Capability grants

How agent-written code calls your API while the credential and the base URL stay with plimsoll outside the sandbox and the code gets no general network access; how the policy and the model-facing <dfn>*tool*</dfn> description (a tool is one named action an AI application offers its model, and its description is what the model reads about it) are generated from one source; and how plimsoll protects the API from the agent.

Part of the [plimsoll README](../README.md).

## In short

- **What it is.** A [grant (INTERNAL · glossary →)](trainers/glossary.html#grant) lets one run's code call the routes you list of one HTTP API.
  Without one, a run has no network at all.
- **Where the key is.** plimsoll makes each call for the code, outside the sandbox. plimsoll never
  gives the code the key or the base URL.
- **Who chooses.** The operator writes named grants in a file the daemon reads at startup. A caller
  selects one by name and cannot send a grant of its own.
- **What a call must match.** Its method and path must match a listed route, in which `*` stands for one
  whole segment. A query string is refused.
- **What your API is spared.** A run gets 256 calls unless its grant raises that. When the API answers
  429 or 503, plimsoll stops forwarding the run's calls for a while.
- **Where it works.** JavaScript on `docker`, `openshell`, `e2b` (with `E2B_GUARD_URL` set) and, for snippets,
  `wasm`; Python on `docker` and `openshell`. On `agentsandbox`, `wslc` and `dockercloud` a run cannot
  have a grant.

What a grant does not do:

- **It does not judge what a call asks for.** Whatever a request's body can ask the API to do is
  granted with the route. On a chat API that includes the API's own web tools
  ([why](#a-grant-to-a-chat-api-is-a-grant-to-the-internet-through-the-apis-own-tools)).
- **It does not read form and upload bodies**
  ([method override](#method-and-path-override)).
- **It does not protect a guessable key.** Use a random one, never a password a person chose.
- **It does not coordinate runs.** The limits are one run's, so many runs at once can still overload
  an API.

## How it works

A <dfn>*grant*</dfn> is permission, attached to one run, for the run's code to call listed
routes of one HTTP API. Without a grant, a run has **no network at all**. A grant is
opt-in twice over: no grant (nil) reaches nothing, and a grant with an empty allow list
also reaches nothing.

A grant belongs to one run, not to the <dfn>*provider*</dfn> (the backend that runs the
code), so each run's permission is chosen separately. It is not tied to any kind of API:
it lets <dfn>*guest*</dfn> code, the code running in the sandbox, call the allowed routes
through a generic client that plimsoll places in the sandbox
(`host.get/put/post/del/call`).

**The credential is supplied per run and never placed in guest code.** A grant carries a
`TokenMinter`, which plimsoll calls to <dfn>*mint*</dfn> the run's credential, that is, to
create it fresh for that run. With the `jwt` token type it issues fresh, expiring tokens
with the caller's identity and any declared scopes; with the `static` type it reuses one
configured bearer token. A run that lasts longer than its token gets a fresh one: plimsoll
mints again when the token it holds is within 30 seconds of expiring (or half
the token's life, for a token that lives less than a minute). If a fresh token cannot be
had, the one held is used until it has 5 seconds left by plimsoll's clock, and from then
on a call is refused rather than sent with a token that is about to expire. The guest sees
neither token. A run may renew its token 256 times; the call that would need one more is
refused and the run's grant ends. Only a long run of short-lived tokens gets there: about 2
hours of calls at the default token life of 60 seconds, about 21 minutes at 10
seconds. Give a profile for longer runs a longer `ttl_sec`.

A credential must be 8 to 8192 bytes long; a shorter or longer one is refused when it
is loaded or minted: a static token when the daemon starts, in an error that names the
profile and the variable and never the value, and a minted token before the run and at
each renewal. Why 8: plimsoll keeps a credential from the code by looking for its
copies in every answer (the point "An allowed route whose answer contains the
credential", further down), and it cannot
look for a value shorter than that, because a short value (`dev`, `1234567`) turns up in
ordinary answers by accident and each time would end the run's grant. A credential under
8 bytes was therefore never protected: an API that echoed it handed it to the code
whole. Such a credential is now refused. The length says nothing of strength: a
credential must also be random (below). See the
[INTERNAL · credential-minting diagram and enhancement notes →](architecture/credential-minting.md).

The checks happen in the <dfn>*broker*</dfn>, the part of plimsoll outside the sandbox
that makes each API call for the guest; every provider uses the same broker code. Docker
runs keep `--network none` (no network inside the container) and send calls over a
per-run Unix socket. Under `wasm`, a JavaScript engine compiled to
<dfn>*WebAssembly*</dfn> (a portable bytecode format) runs inside plimsoll's own process,
and the guest calls a function plimsoll provides directly through <dfn>*wazero*</dfn>,
plimsoll's Go WebAssembly runtime; only `{method, path, body}` and a size-limited
response cross into the engine's memory. In both cases the token stays in Go.

The broker accepts a path only if it is already decoded and in its simplest form (no
doubled slashes or dot segments), and byte-identical to an approved route. Queries,
traversal (`..` segments that climb out of a route), and percent-encoding tricks are
refused before anything is sent to the API, and so are `;` parameters inside a path
segment and segments made only of dots, because some servers reinterpret them after the
match: Tomcat and Spring read `/orgs/..;/repos/x` as `/repos/x`. A `*` matches only a
segment made of letters, digits, `-`, `.`, `_` and `~`, the characters
[RFC 3986 calls unreserved (EXTERNAL · official docs ↗)](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.3),
because servers give other characters meanings of their own. On APIs that follow Google's
[custom-method convention (EXTERNAL · official docs ↗)](https://google.aip.dev/136) and on
gRPC-JSON transcoders, `POST /v1/items/a:setIamPolicy` is a different operation on item
`a`. On an OData service, `POST /odata/$batch` carries a
[batch of other requests (EXTERNAL · official docs ↗)](https://docs.oasis-open.org/odata/odata/v4.01/odata-v4.01-part1-protocol.html#sec_BatchRequests),
and `/odata/Products/$each` acts on every product. A grant of `POST /v1/items/*` or
`DELETE /odata/Products/*` reaches none of them. An ID that contains another character (a
timestamp with a colon, an address with `@`, a `+`) cannot be passed through a wildcard;
grant that segment as a literal route instead.

Over RPC, a caller selects a <dfn>*grant profile*</dfn>, a grant stored on the server
under a name, by that name. Raw grants supplied by the caller are intentionally not
accepted over the network, so the base URL, the routes and the credential all stay on the
server. Every profile carries an `allowed_callers` list: the IDs of the
<dfn>*principals*</dfn>, the authenticated callers, that may use it. The single entry
`"*"` opens a profile to every authenticated caller holding the `code:run` scope, so the
list then permits nothing beyond that scope; it is meant for a profile shared on purpose,
never as a placeholder, and the daemon logs a warning naming each such profile at
startup. No caller can present `*` as its own ID: the daemon's caller check refuses that
ID. A profile's name is 1 to 128 letters, digits, `.`, `_` and `-`, and `none`, in any
case, is reserved: a run's bill of materials writes `none` in `plimsoll:grant` for a run
that named no profile ([the property taxonomy](cyclonedx-properties.md)), so the daemon
refuses to load a profile of that name.

The profiles live in the grants file, named by `PLIMSOLL_GRANTS_FILE`, which the daemon
reads at startup. It refuses a file with a key it does not know, a key given twice in one
object (a profile named twice, `allow` twice) or a key in another letter case (`"Allow"`
is not `allow`), naming the key and where it is, so the file means to the daemon what it
says to its reviewer. It judges the file's permissions as it reads it, and those of each
`preamble_file` a profile names (code placed in every sandbox the profile grants): a file
that its group or every other user can write, or that sits in a directory they can write,
could be changed by another user of the machine to open a profile to themselves. In
<dfn>*hardened mode*</dfn> (`PLIMSOLL_HARDENED=1`, the setting under which the daemon refuses to start unless every production safeguard is in force) the daemon refuses to start on such a file; otherwise it logs one warning
line naming `PLIMSOLL_GRANTS_FILE` and the mode bits
([the rule](hardened-mode.md#files-another-user-could-change)).

A profile is off limits to calls inside a
[session (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
one sandbox kept for many calls, unless it sets `"allow_in_sessions":
true`. In a session, code an earlier call left running can use the grant while a later
call that selected it runs, so a session refuses such a call before anything runs
([sessions.md](sessions.md#what-a-session-gives-up)). Set it only for an API whose access
may be shared with every call of a session.

### The policy and the tool description are generated from one source

Three things describe the same set of API routes, and in every setup where they are kept
up by hand, they drift apart:

- the **allow list**, which is what the broker enforces,
- the **preamble**, the JavaScript client the agent actually calls,
- the **tool description**, the text a gateway (the service between the model and
  plimsoll) shows the model so it knows what exists.

When they disagree the failure is quiet and specific: the model is told about a route
the broker will refuse, or the client offers a method the policy never approved. You
find out at runtime, in an agent transcript.

[`plimsoll-specgen`](../cmd/plimsoll-specgen) builds **all three from one OpenAPI 3.x
document** (the standard machine-readable description of an HTTP API), so they cannot
disagree. Path parameters such as `{id}` become `*` routes, where `*` stands for one
whole segment; operations become typed methods on a global object; and summaries become
the description. The same document always gives the same output, and the tool runs fully
offline: no server is contacted and no credential is needed. It <dfn>*fails
closed*</dfn> on ambiguous input, refusing rather than guessing, and it **reports rather
than silently drops** what it cannot express, so an HTTP method the broker cannot enforce
(`HEAD`, `OPTIONS`, `TRACE`) is a warning rather than a gap you discover later.

```sh
plimsoll-specgen -outdir ./generated api.openapi.json  # every artifact, as files
plimsoll-specgen -emit catalog       api.openapi.json  # every route, for operator advice
plimsoll-specgen -emit health        api.openapi.json  # the recovery probe, if marked
```

**It handles part of OpenAPI, and says so when your document goes beyond that part.** A
grant permits literal path templates only, so an operation that *requires* a query,
header, or cookie parameter cannot be called through the broker at all: it is skipped
with its reason, rather than granted as a route the agent can never use. The path part of
the document's server URL starts every route (`/client/v4` for
`https://api.cloudflare.com/client/v4`), because OpenAPI appends each path to that URL and
a profile's `base_url` is an origin only; servers that disagree on that path, or put a
variable in it, fail generation, and an operation served from servers of its own is
skipped, since a grant reaches one origin. An operation
with optional ones is generated with a warning that the method always calls the bare
route. A path a grant cannot hold (one with a trailing slash, say) is
skipped with its reason too, and a `requestBody` on a `GET` or `DELETE` is left out with a
warning. A `$ref` path item or parameter (a pointer to a definition elsewhere in the
document) is an error, not a silent omission. The project's own tests run the generated
client library in <dfn>*QuickJS*</dfn>, the small JavaScript engine plimsoll embeds, so a
generated method that cannot parse or throws on its first call fails the build rather
than the agent.

**One decision the generator cannot make for you.** The `allow` list it emits is
*every* operation in the document, because a spec describes what an API has, not what
an agent should be able to reach. Pasting it unedited into a profile grants the agent
the whole API. Trim it to the routes you actually want reachable, and keep the
untrimmed list in the profile's `catalog` field. Then run the generator again with
`-only` on the trimmed list (`plimsoll-specgen -only allow.json -emit description
api.openapi.json`), so the preamble and the description name only the routes you grant:
without it they name every operation in the document, and a model is told about routes
the broker refuses. Trimming a route does not close it while a route you kept matches it:
with `GET /users/*` kept and `GET /users/admin-key` trimmed, the broker still lets a call
to `/users/admin-key` through, because the `*` matches that segment. The generator prints
a warning for each operation left off the list that a kept route still matches whole. The
gap between the two lists is what lets
the [efficiency advisor](efficiency-advisor.md), which reads each run's call log and
suggests cheaper call patterns, name the specific missing route to add, instead of
reporting a vague shortfall you still have to diagnose.

Worked example, with the input document and every generated artifact side by side:
[docs/examples/specgen](examples/specgen).

### From an agent kit's code tool

An <dfn>*agent kit*</dfn> is a library people build AI agents with (CrewAI, LangChain), and
its code tool is the tool a model calls with a program it wrote. That tool can carry a
grant, so that one program can call an API many times from inside the sandbox instead of
the model asking for one call at a time: the pattern Cloudflare calls [code mode (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#code-mode).
The tools that can: `plimsoll_run_code` in the CrewAI, Agno, LangChain, Microsoft Agent
Framework and PydanticAI packages, the TypeScript client's `executeCode` (the AI SDK's
`plimsollGrantedCodeTool`, Mastra's `plimsollGrantedExecuteCode`), and the `run_code` tool
of plimsoll's server for the
[Model Context Protocol (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#mcp)
(MCP, the standard by which an AI application calls tools another program serves).

**Your application chooses the grant, never the model.** It names a profile the operator
configured on the daemon, and passes the description `plimsoll-specgen -only` wrote for
that profile; the tool's arguments name no profile, no route and no credential.

```python
executor = CodeExecutor(client, grant_profile="lights",
                        api_description=open("description.txt").read())
tool = PlimsollCodeTool(executor)   # CrewAI; the other Python kits take the same executor
```

```ts
const { executeCode } = await plimsollGrantedCodeTool({ client, grant: { profile: "lights", apiDescription } });
```

The MCP server takes `PLIMSOLL_GRANT_PROFILE` and `PLIMSOLL_GRANT_DESCRIPTION_FILE` from
whoever installs it.

**What a granted call can do, by provider and language.** The tool reads the daemon's
Describe answer when it is built and offers the model only the languages whose code can
call the API there, so the model learns it from the tool's description, not by failing:

| Provider | JavaScript | Python |
|---|---|---|
| docker | yes | yes, through the module `plimsoll_host` the tool writes into the run |
| [OpenShell (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#openshell) | yes | yes, the same way (the same socket, through OpenShell's relay; not run on a live gateway) |
| [E2B (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#e2b) with a [guard (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#guard) URL | yes | no: a Python step there has no route to the broker |
| wasm | the TypeScript tools and the MCP server only, as a snippet without files or top-level `await` | no |
| agentsandbox, wslc, dockercloud | no grants | no grants |

On `wasm` the preamble runs in the snippet's own scope, so a snippet whose top level declares a name
the preamble reads (`globalThis`, in one plimsoll-specgen wrote) breaks it.

The Python column is part of each client release: the daemon's answer does not state it. So an
older client with a newer daemon can leave out Python on a provider that has since gained it.

A call in a language that cannot reach the API, a daemon that cannot carry the grant, and
an unknown profile are refused before anything runs, marked
[not dispatched (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
with what to do instead. Every granted call runs in a sandbox of its own: a session's
[cells (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell)
never carry a grant, so the TypeScript granted tools keep no state between calls, the MCP
server's `run_code` with a sandbox handle cannot call the API, and the smolagents executor,
ADK's code executor and the workspace adapters take no grant at all.

**What the grant protects, and what it does not.**

- The broker, outside the sandbox, holds the API's credential and adds it to each request;
  the guest's environment, files and requests never hold it.
- Each request's method and path are checked against the profile's routes, and the override
  headers and a JSON body's `_method` field, ways a web framework may run a request as another
  method or path, are refused; a form or upload body is not read (see "Method and path
  override" below, with what an operator does about it). That is a list
  of routes, not of operations or arguments: the code can do whatever an allowed route
  permits, with any arguments, and read whatever it returns. The API's own authorization
  is what limits a route.
- An allowed route whose answer contains the credential (an endpoint that echoes request
  headers, say) is still a route not to grant. The broker looks for every exact copy of
  what it sent in an answer before the code reads it, in an ordinary answer and in a
  streamed one. An answer that holds one never reaches the code: it gets the broker's own
  error in its place (502, "host api answer held this run's credential"), or, in a stream
  already begun, the stream ends before the piece that held the copy; the run's grant ends
  there, so every later call of the run is refused; and the run's audit line counts the
  answer (`host_calls_credential_matched`) and names a possible attempt to guess the
  credential (`host_credential_alert`), so the operator learns which grant has such a route.
  Exact means byte for byte: the credential itself and, for basic authentication, the
  header's base64 value. A copy the API re-encoded, split or cut short passes
  as the API sent it. A credential shorter than 8 bytes cannot be looked for at all (a
  value that short would match ordinary words in every answer), so one was never
  protected, and a grant does not take one: it is refused when it is loaded or
  minted. Every token a run has held is looked for, an earlier one as much as the
  current one, and none is dropped while the run lasts; that list is why a run may
  renew its token only 256 times. In a [session](sessions.md) that means one call: an answer
  is checked for the current call's credential, not for an earlier call's, so an API that
  repeats an earlier request's credential can show the code one that may still work.
  In a streamed answer the
  unfinished last word of each piece (its last run of bytes with no space or line end,
  up to 11,608 of them) waits for the next piece; a stream cut at a limit loses that
  word. This holds for every run that sends a credential, from the stream's first byte.
  11,608 bytes is the longest value a credential can be sent as: the 8192-byte limit on
  a credential, as basic authentication encodes it with the longest user name. Holding
  that much is what keeps a token minted while an answer streams from reaching the code
  in two parts, its start (which code can often predict, for a signed token) before it
  was minted and the rest after. An answer made of events, each ended by a blank line,
  is not delayed by this: a piece that ends where an event ends holds nothing back.
- **A credential used with a grant must be random**: a key the API generated, or 16 random
  bytes or more (2^128 possible values, beyond any number of guesses), never a password a
  person chose or a short fixed value. Code under a
  grant whose routes reflect what it sends (a create route that answers with the object, an
  error that quotes the bad value) can send guesses of the credential and see whether the
  answer came back or was withheld. Replacing each copy in place would show which of tens of
  thousands of guesses in one call was the credential, so a match withholds the answer and
  ends the grant instead, so a run learns at most which of its calls met
  the credential, and in a stream about where it was cut; that is enough to search a short
  list of human-chosen passwords over many runs, and nothing against a random key. The
  broker does not judge whether a credential is guessable: no length or form tells it.
- The broker never follows a redirect, so the credential is never sent to another host: a
  `3xx` answer reaches the code as its status, without its `Location`.
- The [run record (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#run-record),
  the daemon's checked statement of what was sent and what came back, does not list the
  calls. The daemon's audit line counts them, and its
  metrics name them by route template; neither holds a path, an argument or an answer.
- A call that changes data takes effect even if the program fails afterwards, and the
  kits never retry a run.

Runnable examples, one per tool, each against a stand-in API:
`clients/python/examples/*_grant.py` and `clients/typescript/examples/granted.ts`.

### The broker also protects the API from the agent

A sandbox usually protects your infrastructure from the agent's code. This one also
protects your API from the agent's behaviour, which is a different failure: **an agent
loop that reacts to a 429 by trying again, faster.**

Nothing in a model's training makes it back off, so the broker backs off for it, outside
the sandbox. When your API returns 429 (too many requests) or 503 (unavailable), a
per-run <dfn>*circuit breaker*</dfn> opens: for a cooldown that honours `Retry-After`
(capped at 30s), the broker stops forwarding the run's calls, to every route and not only the
one that answered so. Further permitted calls are
<dfn>*shed*</dfn>, refused at once with a fast 503, rather than piled onto an API that
has already asked for room.

Recovery depends on which of the two your API sent, because they answer different
questions. A **503** means the service is degraded, and the grant's declared
`health_check` route can speak to that: while shedding, once a second one waiting call is
picked to request that route, and a 2xx closes the breaker early, so recovery does not
wait out the full cooldown or spend an expensive call to discover it. The health request
carries the run's credential, renewed first when it is due as for any call; if the run has
already renewed its token 256 times, its grant ends there and the waiting call is told
so, not shed. A **429** means
*this caller* has used up its allowance, which a healthy service says nothing about, so
that window is never probed and is simply waited out. Reopening it on a cheerful 200
would push the run's traffic straight back into the rate limiter that just asked it to
stop. For the same reason, the generator will not pick a probe because an endpoint is
*named* `/status` or `/healthz`; you mark the one that answers "can this API take traffic
again" with `x-plimsoll-health-check`.

The probe uses the run's credential but is neither recorded in the call trace nor
counted against the call budget. Sheds are counted separately from calls refused by
policy (`CallTrace.Shed` versus `Denied`) and appear on the audit line as
`host_calls_shed`, so "the agent was throttled" and "the agent tried something it was not
allowed to" never look alike.

**The call budget is per profile, with a default and a ceiling.** A run gets 256 calls
through the broker unless its profile sets `max_calls`, and no profile may ask for more
than 100,000. The reason to raise it is a workload that is a loop by design, such as a
<dfn>*controller*</dfn>, a program that steers a simulated machine and calls the API once
per <dfn>*tick*</dfn> (one fixed time step of the simulation); there, 256 calls is a few
seconds of simulated time. The reason there is still a ceiling is that a grant must never
allow an unlimited number of requests to your API. The call trace (the broker's
metadata-only log of the run's calls) stays capped at 256 rows whichever budget applies:
it is limited evidence, not a complete ledger, and the calls past the cap are counted as
`Dropped`, so a finding says "at least" rather than reporting a number it cannot support.

**On E2B a run has two calls at a time.** A third waits for one of them, and a call that has waited
10 seconds gets a 503: a run that makes many slow calls at once loses some of them, so make them a
few at a time. On docker and openshell a run has 16 at a time, and one more gets a 429 at once. On
wasm a run makes one call at a time.

**The scope is one run.** This does not protect your API from overload across all runs,
and runs happening at the same time do not coordinate; it stops a single agent loop from
hammering an endpoint that is already struggling. In a
[session](sessions.md), a run is one call: each granted call gets the full call budget.

**A route whose call spends gets a cap of its own.** `max_calls` bounds all of a run's
routes together. On an API where one route costs money, such as a GPU job service whose
submit route starts a paid job while its status route can be polled for free, a run
allowed to poll 200 times could also start 200 jobs. `route_max_calls` caps one `allow`
entry, written as it is in `allow` (a cap above the run's `max_calls`, 256 when unset, never acts); past the cap the broker answers 429 and the call never
reaches the API. A call counts against every capped entry it matches, in whichever order
they are written, so a capped `POST /v2/*/run` also charges the calls an exact
`POST /v2/abc123/run` beside it allows. The reverse is refused when the profile loads: a
`POST /v2/*/run`, capped or not, beside a capped `POST /v2/abc123/run`. The broker compares
path segments as written, while a server may serve `abc123.json` (Rails reads `.json` as a
response format), `abc123.` or, for a numeric ID, `0123` for `123` as the capped route, so
a call only the wildcard matched would reach it uncounted. Move the cap to the wider route,
or list the routes it should reach in place of the `*`. Two keys that spell one route
differently (`POST /v1/run` and `post /v1/run`) are refused at load too, here and in
`route_max_request_bytes` and `route_content_types`, since only one of the two values could
hold (`TestLoadRefusesTwoSpellingsOfOneRoute`). The run's trace, and the advice and
metrics built from it, name each call by the first `allow` entry it matches; list the
capped route first to see it by name. A capped route is compared without regard to letter
case, so a call to `/v2/ABC123/run`, allowed by an entry spelled that way, also counts
against the cap on `/v2/abc123/run`, since many APIs route both to the same place. In a
[session](sessions.md) the cap spans the whole session, not each call: code a session
keeps can run between its calls and use each call's grant, so a cap that started over with
every call would bound nothing. Two profiles that cap the same route of the same API share
that count within a session.

**A budget bounds what the run is answered, not what your API receives when connections
drop.** The broker keeps connections to the API open between calls. When the API reads a
request on one of them and drops the connection without answering, the broker's HTTP client
sends the request again by itself, once for every kept connection that fails this way. It
does this for a `GET` and for any method that carries an `Idempotency-Key` or
`X-Idempotency-Key` header the profile passes; any other call with neither is not sent
again. `route_max_calls` and `max_calls` count all of that as one call. Measured against an
API that drops every kept connection: with a cap of 6, the run got six answers and the API
received 12 `GET` requests; with a cap of 3 and two connections kept open, 7. Where a
repeated request costs money, have the API recognize a repeat by that header's value, or do
not pass the header.

A profile for a RunPod serverless endpoint, two jobs a run
(or a session):

```json
"gpu-jobs": {
  "base_url": "https://api.runpod.ai",
  "allow": ["POST /v2/abc123/run", "GET /v2/abc123/status/*", "POST /v2/abc123/cancel/*"],
  "route_max_calls": {"POST /v2/abc123/run": 2},
  "allowed_callers": ["agent-a"],
  "token": {"type": "static", "env": "RUNPOD_API_KEY"}
}
```

The endpoint ID is written into each route, so the run reaches that one endpoint, and the
account's API key stays in the daemon. What the cap cannot bound, the service must: a job
keeps running after the run that started it ends, and the broker does not read what a
request body asks for (it looks only for a JSON body's method override field, below), so an API whose
body chooses the machine and its running time can only be bounded on the service's side. A RunPod endpoint fixes its GPU type, its worker count and a job's
execution timeout (10 minutes unless changed) in the endpoint's settings, outside the
run's reach. This profile is tested against a stand-in shaped like RunPod's API
(`TestGrantGPUJobRouteCap`); against RunPod itself (2026-10-08), code in a docker sandbox started one job through the broker, its
second submission in the same run was refused by the cap before it reached RunPod (RunPod counted one
job), and the job's status was polled to completion.

### Standard client libraries, in any language

The injected `host.*` client is JavaScript. A granted run on the docker provider also gets a
**local web address** that any HTTP client can use: inside the sandbox, a process of
plimsoll's own listens on `127.0.0.1:8471` and passes each connection, byte for byte, to the
broker's Unix socket. That process is the container's command itself, delivered with the
daemon, so the image needs no change: it starts the runner of a project, or the node of a
snippet, as its child. An end of stream from either side is passed on to the other as an
end of stream (a half-close), never as a cut, so a client that reads slower than the broker
answers still gets every byte of an answer the broker closed right after sending
(`TestDockerForwarderPassesTheWholeAnswerToASlowReader`). The container still has no network (`--network none` leaves only the loopback interface), the
forwarder checks nothing and adds nothing, and every request on it is checked by the same
broker as before: the route, the budgets, the credential it adds. A Python step that calls
`urllib`, `httpx` or the OpenAI and Anthropic client libraries works unchanged, because both
libraries read their base URL and key from the environment (`OPENAI_BASE_URL` and
`OPENAI_API_KEY`; `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY`; checked against both
libraries' sources, 2026-10-28), and a profile's `sdk_env` puts those variables into the
guest's environment. `{origin}` in a value stands for the local address.

```json
"openai": {
  "base_url": "https://api.openai.com",
  "allow": ["POST /v1/chat/completions", "POST /v1/responses"],
  "sdk_env": {"OPENAI_BASE_URL": "{origin}/v1", "OPENAI_API_KEY": "plimsoll-grant"},
  "allowed_callers": ["agent-a"],
  "token": {"type": "static", "env": "OPENAI_API_KEY"}
}
```

**The address needs its own <dfn>*seccomp*</dfn> profile (seccomp is the kernel's
per-process list of the operations a program may ask it for).** The audited default profile
allows Unix sockets only, so under it no forwarder can listen. A second profile, which the
daemon derives from the default at startup, adds IPv4 TCP sockets and the few socket
options the forwarder and the client libraries set, and nothing else; the daemon applies
it to exactly the runs whose grant sets `sdk_env`, and the default to every other run,
chosen per run from the grant. Ask for it beside `SANDBOX_DOCKER_SECCOMP`:

```sh
SANDBOX_DOCKER_SECCOMP=/etc/plimsoll/seccomp.json \
SANDBOX_DOCKER_SECCOMP_SDK=derived
```

An operator's own profile is never replaced: with a profile file configured and no variant
beside it, a run whose grant sets `sdk_env` is refused before anything starts (marked as a
run in which nothing ran, reason `environment`), and a plain grant keeps the default and
gets no forwarder at all. What the variant adds to a run, and why it is a profile of its own, is in
[docs/seccomp.md](seccomp.md#the-second-profile-runs-whose-grant-sets-sdk_env); setting
`sdk_env` on a profile is the operator's authorization of that exposure for the runs that
select it. Each run's record names the profile it applied (`seccomp:sha256:...`), then one
space and the <dfn>*guest guard*</dfn> its commands started behind (`guest-guard:sha256:...`), plimsoll's
own second filter in front of every program in the container
([seccomp.md](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)). Under
<dfn>*gVisor*</dfn> (`runsc`, the user-space kernel the docker provider can run containers
on) no host profile is applied to any run and the record says
`seccomp:skipped:runsc guest-guard:sha256:...`. If the
forwarder cannot listen, the run fails before any guest code starts: a snippet exits 126
with the forwarder's message on stderr and no output of its own, and a project runs no step
(`TestDockerForwarderThatCannotListenFailsBeforeGuestCode`).

The key in `sdk_env` is a placeholder: both libraries refuse to construct a client without
one, and the broker replaces whatever the guest sends with the credential it minted. Never
put the real key there; the `token` field is where it lives, in the daemon. A profile whose
`sdk_env` values, preamble (inline or from its file), `global` or `set_headers` values hold
its token's secret fails to load, naming the field and never the value: the static token
itself, or for a `jwt` token the signing secret (with it the code could sign any token it
liked; the tokens minted from it are made per run and appear in no profile field). The
secret is found inside a longer value too. A token cannot be a short placeholder: a static
token under 8 bytes (`EMPTY`, say) fails the load, since the broker could not keep it from
the code (see the top of this page). An API that needs no credential, a local one for
example, takes a profile with no `token` at all, and the key in `sdk_env` stays a
placeholder of any length. With `"place": "basic"` the base64 of
`username:token`, which is what the broker sends, is looked for the same way. Nothing else
is: not another encoding of the secret (plain base64, hexadecimal, percent-encoding,
`\x41` for `A` in JavaScript, a value joined from pieces), not another profile's token, not a field
outside these four, and not a token a `jwt` profile mints
(`TestLoadRefusesTheTokenSecretInWhatTheGuestReceives`). A variable name
plimsoll itself sets in the guest environment or the dynamic loader reads (`PATH`, `HOME`,
`HOSTNAME`, `NODE_OPTIONS`, `HOST_API_SOCKET`, `HOST_API_LISTEN`, `LD_*`, `PLIMSOLL_*`) is
refused when the profile loads, since a profile's entry would come later and win, moving the
broker's socket or the forwarder; so is a value with a control character.

What this does and does not reach, stated plainly:

- **Request and response bodies of JSON APIs**, on the routes the profile allows. A client
  library's create calls (`POST /v1/chat/completions`, `POST /v1/responses`,
  `POST /v1/messages`) send no query string and fit.
- **Not a call with a query string.** The broker refuses any target with `?` (the route it
  approves must be the bytes it sends), so list and pagination calls (`files.list`,
  `limit=`, `after=`) and `extra_query` are refused with 403, as they always were.
- **Not WebSockets** (the OpenAI Realtime API): the broker carries requests and responses.
- **Streamed answers, piece by piece.** A `stream: true` call's answer (`text/event-stream`,
  the format both chat APIs stream in) is passed through as it arrives; see the next section
  for its limits.
- **Uploads, on the routes the profile marks for them.** A route listed in
  `route_content_types` takes a body of that type (`multipart/form-data` for a Files or
  transcription route) up to its `route_max_request_bytes`, passed through as it arrives;
  every other route sends its body as `application/json`, as before. See "Large uploads"
  below.
- **Not in sessions, and not on `wasm` or <dfn>*E2B*</dfn> (a hosted service that runs each
  sandbox in a small virtual machine) yet**: the forwarder exists for a run
  on the docker provider (snippets and projects). A grant with `sdk_env` in a session is
  refused before anything runs, marked as unsupported: a session's container
  applies one seccomp profile for its life, and a later call could not change the profile of
  processes already running. The WASM guest has one function to call and no sockets, and
  on E2B the guest's base URL would have to be the <dfn>*guard*</dfn>, the
  HTTPS address outside the virtual machine that stands in for the socket there, which is
  not built.

**The guard has the same door.** On E2B the broker is reached through the
guard, an HTTPS address outside the virtual machine. Beside the JSON envelope the injected
client posts to it, the guard serves a raw route: a request to `<guard URL>/raw/<target>`
reaches the broker as a standard client's request to `<target>`, method, headers and body as
sent, so `<guard URL>/raw` is the base URL a client library on those providers would take.
The same credential (`X-Plimsoll-Guard`), the same per-run limits on requests in flight and
the same body deadline apply, the body is bounded by the matched route's request limit (1 MiB
unless the profile raised it, as "Large uploads" below describes), and the target is cut from
the request line as written, so an encoded or non-canonical target, a query string, a
doubled slash or a trailing slash is refused by the broker exactly as on the socket
(`TestEgressGuardRawRouteCarriesAStandardClientsRequest`,
`TestEgressGuardRawRouteRefusesWhatIsNotTheRoute`). The injected client names the route for
the guest: `host.raw.url` is the base URL, and `host.raw.headers` the headers a client must
add (none on E2B, whose network rule adds the guard credential outside the guest). A
guest's `fetch` with those two reaches the API as a standard client, and the live tests
(`TestE2BGuardLive`, and `TestDockerCloudGuardLive`, from before Docker Cloud refused grants)
make the three raw requests this way. Both passed against the live services on 2026-10-29: upstream saw the broker's credential and only the passed header,
a refused request came back marked not to retry, a request carrying an expired guard
credential was refused, and a streamed answer reached the guest in pieces. What is not built:
`sdk_env` on these providers (a client library in another language would need the base URL
and, on E2B, `SSL_CERT_FILE` pointed at the guest's trust store, which E2B's proxy
certificate is added to). Docker Cloud refuses every grant
([INTERNAL · Docker Cloud guide →](dockercloud.md#host-api-grants)).

The two tests that state this are `TestDockerProjectGrantServesAStandardClientAtLoopback`
(a Python step using the standard library, sending the exact header set the client
libraries send) and `TestDockerSnippetGrantServesAStandardClientAtLoopback` (Node's
`fetch`). Both assert that the API saw the broker's credential and the passed
`anthropic-version`, and none of the client's telemetry or its placeholder key.

### A grant to a chat API is a grant to the internet through the API's own tools

The broker checks the route and never reads the body, so **everything the body can ask the
API to do is granted along with the route**. The chat APIs run tools on their own servers at
the request's asking: on the Claude API, web fetch, web search and the <dfn>*MCP*</dfn>
connector (MCP is the Model Context Protocol, a standard by which a model calls tools
served by another program; the connector lets the API call such a server on the request's
behalf), all server-side tools named in the request's `tools` list; on OpenAI's Responses
API, the hosted tools `web_search`, `mcp` (a remote MCP server of the request's choosing),
code interpreter and the shell tool. A guest that may `POST /v1/messages` can put a URL that
carries data into a user message and ask for web fetch, and Anthropic's own documentation
says what that means: "Enabling the web fetch tool in environments where Claude processes
untrusted input alongside sensitive data poses data exfiltration risks"
([web fetch tool, EXTERNAL · official docs ↗](https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-fetch-tool),
read 2026-10-28). OpenAI says the same of remote MCP: "A malicious server can exfiltrate
sensitive data from anything that enters the model's context"
([remote MCP, EXTERNAL · official docs ↗](https://developers.openai.com/api/docs/guides/tools-remote-mcp),
read 2026-10-28). The byte caps and call budgets bound how much; they do not close the
channel, and neither does any route list, because the tool request is inside an allowed
body.

What an operator does about it, on the API's side, since plimsoll cannot see the body:

- **Claude API:** an organization admin turns web fetch and web search off, or restricts
  their domains, on the Console's Capabilities page
  ([platform.claude.com/settings/capabilities](https://platform.claude.com/settings/capabilities));
  with a tool off, a request that includes it fails with a 400 `invalid_request_error`
  (the web fetch and web search tool pages, read 2026-10-28). Use a key from an
  organization or workspace configured that way for the grant's `token`.
- **OpenAI Responses API:** the tool guides document per-request controls only
  (`web_search` with `external_web_access: false` and `filters.allowed_domains`; `mcp` with
  `require_approval` and `allowed_tools`), which a hostile guest simply does not send. The
  shell and code interpreter guides say hosted containers have no network unless "an admin
  must configure your org allow list in the dashboard", and a request's `allowed_domains`
  must lie within it. Third-party security guides describe a **Hosted tools** tab under
  Settings, Organization, Data controls, where MCP tool usage, web search and file search
  default to "Enabled for all projects" and can be turned off per project; OpenAI's own
  documentation, as read on 2026-10-28, does not describe that tab, so check it in the
  dashboard before relying on it, and prefer a project whose hosted tools are off for the
  grant's key.
- **Either API:** keep the grant's key in a project or workspace that holds nothing else, so
  what a prompt-injected tool call can reach is that project's own data and the request's.

### How long a call may take

The broker waits for the API, and it waits for the program in the sandbox. Each wait has its own
limit. While an answer is on its way, one side's delay never counts against the other. An upload is
different: the API's 60 seconds start at the last piece it took, so when the upload declares no
length, the time the program then takes to say that it has ended (at most 10 seconds) comes out of them.

| Waiting for | Limit | When it passes |
|---|---|---|
| the API's whole answer (any type but an event stream) | 60 seconds from when the call is sent; for an upload, from the last piece the API took before it began to answer | the program gets 502 `host api unavailable` with `X-Should-Retry: false` |
| an event stream's headers, then its next piece | 60 seconds each | 502 for the headers; a stream already begun is broken off |
| the program's next piece of a request body | 10 seconds | the call ends, and an upload the API was receiving breaks off |
| the program to take the next 32 KiB of an answer | 60 seconds; up to 2 minutes for a program that stops reading its whole HTTP/2 connection to the guard | the connection is closed (over HTTP/2, that one call is ended when the program still reads its connection) |

The run's own deadline bounds the first three. The last can outlive the run: when a run (or a
session's call) ends while the program is not reading an answer, the piece being written keeps its
limit, so that call can last that much longer than the run, unless the end of the run
closes its connection.

A call's row in the trace says `Delivered: true` only when the whole answer was written to the
program's connection. When the program left, stopped reading, or the run ended first, it says
`Delivered: false` with the bytes that were written; for an answer still being written when the run
ended, that number can be too low, down to 0. The row does not say that the program read what it
was sent. Over HTTP/2, a program that closes a call just as the last bytes of its answer arrive can
be counted either way, and an answer with nothing in it counts as delivered once the broker has
written it, even when the program had stopped reading or left just before.

The first three limits are the same on the docker and OpenShell socket and on the guard's raw
route. The last holds on the docker socket and on the raw route; on OpenShell, a program that stops
reading an answer holds that call until the run ends. `TestBrokerDeliversALateAnswerWhole`,
`TestBrokerSaysAnAPINeverAnswered`, `TestBrokerCutsAStalledUpload`,
`TestBrokerCutsAGuestThatStopsReading`, `TestBrokerDeliversToASteadySlowReader`,
`TestBrokerGuestsTimeIsNotTheAPIs` and `TestBrokerWriteLimitEndsWithThePiece` hold them
there, and `TestDockerLateAnswersArriveWhole` runs a docker sandbox against an API that takes
35 seconds.

### Streamed answers

Chat APIs send a long answer in pieces, as server-sent events: one HTTP response
of type `text/event-stream` whose body is a series of `event:` and `data:` lines, written as
the model produces them (the OpenAI stream ends with `data: [DONE]`, the Claude stream with a
`message_stop` event, and the Anthropic client library requires streaming for a long answer
to avoid HTTP timeouts). The broker passes such an answer through **piece by piece**: the
status and content type go to the guest as soon as the API sends them, then each piece as it
arrives, over the local address, the injected client's socket, and the guard's raw route alike.
Every other content type is buffered and capped exactly as before, so a JSON API's behavior
is unchanged byte for byte.

The protections work piece by piece too. A stream is cut when it goes past **4 MiB** in all
(the same response cap as a buffered answer; a chat answer is tens of kilobytes), when
**60 seconds** pass with no piece at all (the single 60 s call limit becomes a per-gap limit,
since an answer can take minutes while never pausing that long; the Claude API sends `ping`
events while it works), or when the run's own deadline ends. The first 60 s still bound the
wait for the response headers. Because the status is already with the guest, a cut cannot be
turned into a 502. The broker breaks the connection off instead (over HTTP/2, it resets that one
stream), so the program's read ends in an error and the part it has does not pass for the whole
answer: the OpenAI and Anthropic Python libraries raise, Node's `fetch` rejects, and so does the
injected client. An HTTP/1.0 client cannot see the difference, because in HTTP/1.0 a closed connection
is how such an answer ends; a proxy in front of the guard has to speak HTTP/1.1 or later to it (nginx
before 1.29.7 needs `proxy_http_version 1.1`). The call's row in the trace records the bytes delivered and `Delivered: false` for a
cut stream, so "the guest got a complete answer" stays a question the trace can answer. Memory
per streamed call is one 32 KiB piece, never the answer
(`TestBrokerStreamsEventStreamPieceByPiece`, `TestBrokerStreamIsCutAtTheByteCap`,
`TestBrokerStreamIsCutWhenIdle`, `TestBrokerCutStreamReadsAsABrokenConnection`,
`TestDockerCutAnswerBreaksOffForTheGuest`, `TestEgressGuardStreamsEventStream`). The `wasm` provider's
host function returns one answer, so there a stream is buffered whole within the cap, as it was.

### Large uploads

A chat API's Files route takes a video or a document as `multipart/form-data`, and a
transcription route takes audio the same way; the OpenAI client library's `files.create` and
an `httpx.post(files=...)` send such a body in one request with its length declared. Three
profile fields let a route take one, and each is a number the operator chose:

```json
"checker": {
  "base_url": "https://api.example",
  "allow": ["POST /v1/files", "POST /v1/responses", "POST /v1/asr/transcribe"],
  "route_max_request_bytes": {"POST /v1/files": 16777216, "POST /v1/asr/transcribe": 8388608},
  "route_content_types": {"POST /v1/files": ["multipart/form-data"], "POST /v1/asr/transcribe": ["multipart/form-data"]},
  "max_request_bytes": 50331648,
  "sdk_env": {"OPENAI_BASE_URL": "{origin}/v1", "OPENAI_API_KEY": "plimsoll-grant"},
  "allowed_callers": ["agent-a"],
  "token": {"type": "static", "env": "MODEL_API_KEY"}
}
```

- **`route_max_request_bytes`** sets the request body limit of one `allow` entry, keyed as
  written there (raised for an upload route, or lowered for a route whose bodies are small).
  The default is 1 MiB, and the most a profile may set is 512 MiB, so the Claude Files API's
  500 MB request limit fits under it. The limit is the matched entry's: when two entries
  match the same path, the first in `allow` decides, so an entry with a raised limit goes
  first or stands alone. The same first entry gives the call its `route_content_types` and its
  name in the trace: list `POST /v1/files/upload` before `POST /v1/files/*`.
- **`route_content_types`** names the media types the broker takes from the guest's
  `Content-Type` on that entry. Every route takes `application/json`. On a route that lists
  types, a body of any other type is refused with 415 before a byte is read or sent, and one
  with no `Content-Type` is sent as `application/json`; on a
  route that lists none, every body is sent as `application/json`, as it always was, whatever
  the guest's header said. The `Content-Type` the API receives is the broker's own text: the
  guest's media type, written with only these parameters. A multipart type keeps its
  `boundary` (1 to 70 of the characters RFC 2046, the multipart standard, allows), which the
  API needs to find the parts; a JSON type keeps none; any other type (a form, `text/plain`,
  `application/octet-stream`, XML) keeps a `charset` of `utf-8`, `us-ascii` or `iso-8859-1`,
  written in lowercase. A `charset` of `utf-8` on JSON or multipart is dropped, since every
  parser assumes it; any other charset there, and any other parameter on any type, is
  refused with 415 rather than dropped, since dropping it could change what an honest API
  reads. Last, the header the broker writes holds `/json` or `+json` (the test Laravel uses,
  on the whole header, to decide a body is JSON) exactly when the broker reads the body as
  JSON, so a boundary such as `a+json` is refused too ("Method and path override" below says
  why that matters). A wildcard,
  `application/json`, `multipart/byteranges` or a `message/*` type cannot be listed.
- **`max_request_bytes`** is the run's total: the request body bytes of all its calls,
  uploads and JSON alike, so what a grant lets a run send to the API is a number the
  operator wrote, not the call budget times the body limit. A body counts once its request
  goes to the API: a call the broker refuses before that (a route's `route_max_calls` spent, a
  credential it could not renew, the grant ended) gives its bytes back. 256 MiB when unset, which is
  what the default call budget could send at the default limit (a profile that raised
  `max_calls` could send more before this field existed, and is now bounded here); at most
  1 GiB. A route limit above the run's total is refused when the profile loads, since no
  call could use it.

How a body moves. A body sent as JSON is always read whole and checked before anything of it
is sent ("Method and path override" below), on every route, and at most **32 MiB** of it: on a
route whose limit is higher, a JSON body over 32 MiB is refused with 413 and
`X-Should-Retry: false`, whether its length is declared (before a byte is read) or not (at the
byte past 32 MiB), and is never passed on unread. 32 MiB is the largest JSON request three
cloud platforms take for a chat model (20, 30 and 32 MB); a larger file goes as multipart on a
route that takes it. Any other body within the default limit is read whole and then sent, as
it always was. On a route with a raised limit a body that is not JSON is **passed through** as
it arrives: the broker reads one piece from the guest and writes it to the API, holds one piece
and never the file, and tells the API the length the guest declared (an undeclared, chunked
body is sent chunked). A JSON body on such a route is charged to the run's total before a byte
of it is read (its declared length, or 32 MiB when none is declared, then only what arrived),
must arrive whole within the call's limit of 60 seconds (or the call is refused with 408), and
is sent with its length, a chunked one too. Reading JSON whole costs the daemon memory: Go's
JSON reader takes about 8 times the body while it checks one, so a run checks one body over
1 MiB at a time. On a profile that raises a route, a run can then hold its bodies in flight,
never more than its `max_request_bytes` and at most 16 calls of 32 MiB, each half again while its
buffer grows to the last size (the old buffer and the new one at once), plus one check of up to
256 MiB: about 640 MiB with the default total of 256 MiB (8 bodies at 48 MiB, and the check),
1 GiB at most (16 at 48 MiB, and the check), times the runs in flight. On routes at the default
1 MiB limit a run holds at most 24 MiB of bodies (16 of 1 MiB, each half again while it grows),
and 128 MiB more if all 16 are checked at once. These are what the broker holds; Go's garbage
collector reclaims memory only after the heap has grown past what is live (by default, to about
twice it), so the daemon's resident memory can stand at up to about twice these figures.
Answers are held too: a run with 16 calls in flight, each answered with the 4 MiB an answer read
whole may have, held about 140 MiB when measured. `SANDBOX_TOTAL_MEMORY_MB` counts sandboxes
and none of this. A
declared length over the route's limit or over what is left of the run's total is
refused with 413 and `X-Should-Retry: false` before a byte is read; an undeclared body is cut
at the limit, which the API sees as a request that broke off, and the guest gets the 413. Both
count as denied in the trace, and a passed-through call's row records the bytes that went.
Because a refused declared upload is answered before its body is read, a client still sending
it may see the connection close rather than the 413 (the OpenAI library reports a connection
error there); the API never sees it either way. The run's total is charged before a body is
sent (an undeclared body holds the route's whole limit until its call ends, then gives back what
it did not use), so two uploads in flight cannot both fit the same remainder. An API may answer
before a body is in: the call ends there, and the rest of the body never goes, so the API never
receives a byte the run was not charged for. A body on the local
address or on the guard's raw route takes as long as it needs while it moves: the read
deadline moves out at each piece (10 s between pieces, on the socket and on the raw route), so
it bounds a stall and not the upload. The exception is HTTP/2 to the guard: there the daemon
ends a call whose answer has not begun after at most 6 minutes, also while its upload still
moves. The API has 60 seconds to take each piece and, counted from the last piece it took, 60
seconds to answer. Once it begins to answer, a piece it still takes gives it no more time: the
rest of an answer that is not an event stream is due within what is left of the 60 seconds.
The run's own deadline bounds the whole
(`TestBrokerUploadWaitsForASlowAPI`, `TestBrokerUploadMayOutlastTheCallLimit`,
`TestBrokerCutsAnUploadTheAPIStopsTaking`).

What this is and is not. The upload goes to the operator's API on the operator's key, on a
route the profile allows, within limits the profile states; what the body asks the API to do
with it is the matter of "A grant to a chat API is a grant to the internet through the API's
own tools" above, and the byte budget bounds how much a run can send to the API, not what.
Uploads are for a standard client at the local address or the guard's raw route: the injected
`host.*` client and the `wasm` host function carry JSON envelopes, and a body there keeps the
default limit. The tests: `TestBrokerPassesAnUploadThroughWithinTheRouteLimit` (the API has
the first half of a 3 MiB body before the guest sends the second),
`TestBrokerRefusesADeclaredUploadOverTheRouteLimit`,
`TestBrokerCutsAnUndeclaredUploadAtTheRouteLimit`, `TestBrokerRefusesABodyTypeTheRouteDoesNotTake`,
`TestBrokerChargesEveryBodyToTheRunsRequestBudget`, `TestEgressGuardRawRouteStreamsAnUpload`,
`TestBrokerJSONCeiling`, `TestBrokerLargeJSONIsChargedBeforeItIsRead`,
`TestBrokerLargeJSONReadHasADeadline`, `TestBrokerLargeJSONArrivesWholeWithItsLength`,
`TestBrokerLargeJSONChecksOneAtATime`,
and on docker `TestDockerProjectGrantCarriesTheCheckersUploads`, in which a Python step using
the standard library sends what a video-checking program sends through the OpenAI library and
httpx (a 12 MiB clip as multipart to the Files route, a two-part transcription, a JSON call, a
streamed answer) and then a clip over the route's limit, a body of the wrong type and clips
past the run's total, none of which reaches the API.

### What a standard client's request looks like to the broker

The broker builds the request it sends from scratch: the route it matched, the body (JSON, or
on a route marked for uploads a body of a type it lists), `Accept: application/json`, and the
credential it minted. Nothing the guest put in a header
reaches the API by default, so a client library's telemetry (`User-Agent`, the
`x-stainless-*` headers the OpenAI and Anthropic libraries send), its cookies, and above all
the key it was given are dropped: a guest that sends `Authorization: Bearer sk-dummy` or
`x-api-key: dummy` has them replaced by the run's minted credential, never forwarded
(`TestBrokerCoreForwardsOnlyPassListedHeaders`).

Some APIs require a header the client sends itself: the Claude API refuses a request without
`anthropic-version`. A profile's `pass_headers` names the request headers the broker copies
through, first value only, checked as visible ASCII of at most 1024 bytes; a value with a
line break or a byte outside that range is dropped whole, never cleaned. A name the broker or
the connection owns is refused when the profile loads: `Authorization`, `Cookie`, `Host`,
`Content-Type`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Accept-Encoding`,
`Forwarded` and the `X-Forwarded-*` and `X-Plimsoll-*` families among them. So is a header
a framework reads as the request's method or path (`X-HTTP-Method-Override` and the others
"Method and path override" below lists). So is a header
a model API reads an API key from: `x-api-key` (the Claude API still accepts a key there),
`x-goog-api-key`, `api-key` and `ocp-apim-subscription-key`. Passed through, the guest's own
key would arrive beside the run's credential, and the guest, not the profile, could choose
the account the API acts for. In every name check of a profile `_` counts as `-`, so `X_Api_Key`
and `X-Api-Key` are one name: many web servers hand both to the API's code as the same variable.
HTTP standardizes no credential header besides
`Authorization`, so this list is what the APIs document, the same headers an AI gateway such
as LiteLLM strips from its clients by default.

A profile's `set_headers` gives a header a value of the operator's: the broker sets it on
every request, and whatever the guest sent under that name is dropped. A header has one owner,
so a name is set or passed, never both, and the names `pass_headers` refuses are refused here
too, an API key header among them: the credential belongs in `token`, never as a value in the
grants file. A value is visible ASCII of at most 1024 bytes, not empty and not padded with
spaces.

```json
"claude": {
  "base_url": "https://api.anthropic.com",
  "allow": ["POST /v1/messages"],
  "pass_headers": ["anthropic-version"],
  "allowed_callers": ["agent-a"],
  "token": {"type": "static", "env": "ANTHROPIC_API_KEY"}
}
```

Do not pass `anthropic-beta` or `OpenAI-Beta`: a beta header is how a request switches on
server-side features, tools among them, so passing it hands the guest a lever the route
check cannot see (the next section says why that matters).

**`anthropic-workspace-id`.** The Claude API requires this header on every request made with
a key that is not scoped to a workspace, and refuses such a request without it (400
`invalid_request_error`); a key created for one workspace runs there and needs no header
([authentication, EXTERNAL · official docs ↗](https://platform.claude.com/docs/en/manage-claude/authentication#select-a-workspace),
read 2026-10-28). The handling that keeps the choice of workspace out of the guest's hands:
create the grant's key scoped to the one workspace the grant is for (the Console's API keys
page offers it) and send no header, or, with a key that reaches several workspaces, fix the
workspace in the profile with `"set_headers": {"anthropic-workspace-id": "wrkspc_..."}`.
Do not list `anthropic-workspace-id` in `pass_headers`: the guest would then name the
workspace, and the API runs the request in any workspace that key can reach. The same holds
for `OpenAI-Organization` and `OpenAI-Project`, which pick the organization and project a
request to the OpenAI API counts against
([API overview, EXTERNAL · official docs ↗](https://developers.openai.com/api/reference/overview),
read 2026-10-29): set them, never pass them.

**The broker's own answers carry `X-Should-Retry: false`.** The OpenAI and Anthropic client
libraries retry a 408, 409, 429 or 5xx twice by default and read that header to stop
(checked against both libraries' base clients, 2026-10-28). Every answer the broker makes
itself (a route refused, a body too large, a spent call budget or route cap, a shed while the
circuit breaker is open, an upstream it could not reach) carries it, so a client does not
spend the run's call budget on retries of a refusal; an answer the API gave passes through
bare, and the client's retry policy toward the API stays the client's. A request that names
its own destination, an absolute-form target such as `GET http://other.example/v1/items`, a
`CONNECT` to a host, or a doubled leading slash, is refused before anything is sent: the only
origin the broker ever dials is the profile's `base_url`.

### Method and path override

Some web frameworks let a request name a method or a path other than the one on its request
line, a habit from the days when a browser form could send only GET and POST. This is
called method override. On an API that honors it, a grant of only
`POST /v1/items/*/comments` could let the code delete, and the trace would still say "POST to
the comments route".

What the broker checks:

- **The method and path it sends.** Each request's method and its decoded path, in its one
  canonical spelling, must match a route of the profile. A target with a query string (a `?`)
  is refused, so a `_method` in the query never reaches the API.
- **The override headers.** `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`
  (headers some frameworks read as the method) and `X-Original-URL` and `X-Rewrite-URL`
  (headers some servers read as the path) never reach the API from the code: no header of the
  code's is forwarded unless the profile passes it, and a profile that passes or sets one of
  these, in any letter case and with `_` for any `-`, fails to load with a message that says
  why.
- **A JSON body's top-level `_method`.** A body sent as JSON (any type with `/json` or `+json`
  in it, and the type sent when the code names none) whose top-level object has the key
  `_method`, in any letter case, is refused with 403 before anything of it is sent: the broker
  reads a JSON body whole on every route (at most 32 MiB of it, "Large uploads" above). Every
  top-level value of the body is read, so a body of several values (JSON Lines, one value per
  line) is refused when any of them names `_method`, and two values need white space between
  them. A body sent as JSON that is not JSON, not valid UTF-8 (the byte encoding of text JSON
  uses), or followed by anything but white space and another value, is refused with 400; a
  body of only white space, or only a byte order mark, holds no value and so no `_method`, and
  is sent as written, for the API to answer. A
  value that is not JSON and names `_method` as well is refused with 400 too, since the check
  reads whether each value is JSON before it reads that value's keys (on an upload route this
  answered 403 until 2026-12-02, when such a body was checked as it streamed). So is one whose top-level object has a key holding a control character
  (U+0000 to U+001F) written as an <dfn>*escape*</dfn> (a backslash sequence JSON uses to
  write a character inside a string: `\n`, `\t`, or `\u` and four hex digits), or half of a
  surrogate pair without the other half (JSON writes a character past U+FFFF as two `\u`
  escapes, the first from D800 to DBFF and the second from DC00 to DFFF, and one alone names
  no character): JSON parsers read such a key differently (Go's puts a replacement character
  for the lone half, PHP's refuses the body, and a parser that cuts a key at a NUL would read
  `_method` followed by an escaped NUL as `_method`), and the API reads the bytes the code
  wrote, not the broker's reading of them. A refused JSON body is refused before the request
  is built, so the API receives nothing of it, not even the request's headers: the call counts
  as denied, spends no `route_max_calls`, writes no call row, and keeps none of the run's
  `max_request_bytes`. The `Content-Type` the API receives is the broker's own text (the
  `route_content_types` item of "Large uploads"), so a body the broker did not read as JSON
  never arrives labeled as JSON.

What it does not check: **form and upload bodies.** The broker does not read a form body
(`application/x-www-form-urlencoded`, what an HTML form posts) or a multipart body
(`multipart/form-data`, what a file upload sends). On a route whose `route_content_types`
lists one of those types, such a body is forwarded unread. On an API that honors method
override, a `_method` field in it can make a granted method run as another method on the same
path: a granted upload to `/v1/files` could run as a `DELETE /v1/files`.

What an operator does about it, any one of:

- Turn method override off at the API.
- Grant JSON routes only: list no `route_content_types` for the API's routes, the standard
  setting, so every body is sent as JSON and checked.
- Limit the per-run credential (the key the broker adds to each call of one run) at the API:
  give it only the permissions the grant means, so a delete it was never allowed fails there
  whatever method the body names.

The tests: `TestBrokerOverrideStandInNeverActsOnAnOverride` (a stand-in API that honors the
override headers and a body's `_method` and acts only on the granted method and path),
`TestBrokerOverrideOnARaisedRoute`, `TestBrokerOverrideRefusalSpendsNoCharge`,
`TestBrokerRefusedJSONNeverReachesTheAPI`, `TestGrantRefusesOverrideHeaders`,
`TestHostAPIGrantRequestContentType`, `TestJSONCheckRefusesWhatIsNotUTF8`,
`TestBrokerRefusesUTF16JSONOnARaisedRoute`, `TestJSONKeyThatIsNotPlainIsRefused`,
`TestJSONCheckReadsEveryTopLevelValue`, `TestJSONCheckKeepsTheScannersVerdicts` (the rule's
answers on 20,145 bodies against those of the byte-at-a-time check it replaced, recorded before
that check was removed), and
`TestBrokerForwardsFormAndUploadBodiesUnread`, which holds the limit above as a fact: the
stand-in acts on `DELETE` for a form body and a multipart body that name `_method`.

### Where the credential goes: a named header or basic authentication

By default the broker sends the run's credential as `Authorization: Bearer <token>`. Some
APIs read it elsewhere: the Gemini API from `x-goog-api-key`, Azure OpenAI from `api-key`,
Azure API Management from `ocp-apim-subscription-key`, and many older APIs from HTTP basic
authentication. A profile's `token` says where, with `place`:

```json
"token": {"type": "static", "env": "GEMINI_API_KEY", "place": "header", "header": "x-goog-api-key"}
"token": {"type": "static", "env": "LEGACY_API_KEY", "place": "basic", "username": "svc"}
```

- `"bearer"` (the default when `place` is absent): `Authorization: Bearer <token>`.
- `"header"`: the bare token as the value of the header `header` names.
- `"basic"`: `Authorization: Basic base64(username:token)`; `username` may be empty, and the
  token is the password. An API that wants the key as the user name with an empty password is
  not covered yet.

The value still comes only from the daemon's environment through the token minter (`static`
or `jwt`); no key is ever written in the profile file. A static token that is not all visible
ASCII, such as one read from a file with its final newline, fails at load in every placement,
naming the profile and the variable and never the value: it is the check each run makes on
the credential minted for it, so no run could have used the token
(`TestLoadRefusesAStaticTokenNoRunCouldUse`). The placement applies to the host-side health
probe too, so both places the broker sets the credential agree. A bad setting fails at load: an unknown
`place`, `header` with no name or with a name the broker or the transport owns (`Authorization`
has its own two places; `Host`, `Content-Type`, `Content-Length`, `Cookie`, `Transfer-Encoding`,
`X-Plimsoll-*` and `X-Forwarded-*` are refused), a `username` containing `:` or a byte outside
visible ASCII, a `header` or `username` that does not belong to the chosen `place`, and a
non-bearer place with no token at all. A header named here cannot also be in `pass_headers` or
`set_headers`: a header has one owner. `pass_headers` and `set_headers` still refuse every
API key header. The guest's own copy of the credential header is dropped like every guest
header that is not passed, because the upstream request starts empty
(`TestCredentialPlacementHeader`, `TestCredentialPlacementBasic`); the planted-credential
test (`TestCredentialCanary`) checks the value appears in no answer, trace, log line or
error.

### Prior art, and what differs here

Keeping the credential out of the guest is not a new idea, and two funded platforms
ship a version of it. Vercel Sandbox's **credentials brokering** adds the credential to
traffic leaving the sandbox, outside it, so that "the secrets never enter the sandbox, so
code running inside it cannot exfiltrate them." Cloudflare's <dfn>**Code Mode**</dfn>,
its name for letting an agent write a program that calls tools instead of calling one
tool per step, holds the access tokens in a supervisor outside the isolate (the
lightweight V8 sandbox the code runs in) and makes `fetch()` and `connect()` throw inside
it. Two teams building the same control independently is the best evidence available that
it is the right control.

Checked September 2026 against their current documentation, four things differ here:

- **Route granularity, and denial as the default.** Vercel states plainly that
  "Matchers never block traffic": access is decided per domain from the TLS SNI (the host
  name a client announces when it opens a TLS connection), and a request matching no rule
  still reaches that domain, simply without the credential attached. Restricting a domain
  to particular paths means routing it through a proxy you write and rejecting the rest
  there. plimsoll refuses anything that is not byte-identical to an approved route, and
  that refusal is built into the component rather than left for you to integrate.
- **JWT profiles mint a fresh credential per run.** Their documented examples insert a
  long-lived token from the operator's environment. A grant here carries a `TokenMinter`
  called before each run, and again during it when the token nears its expiry, with that
  run's scopes and the calling principal as the subject;
  static profiles deliberately reuse their bearer token.
- **No parallel path to bypass.** Vercel documents that traffic permitted by
  `subnets.allow` "bypasses SNI filtering, credentials brokering, and requests
  proxying", and that domain fronting (announcing one host name in the SNI and asking for
  another in the request) is possible because matching reads the SNI alone. A plimsoll
  guest has no network at all outside the broker: Docker runs with `--network none`, and
  the WASM guest has one function to call and no sockets.
- **Backing off, and generation.** Neither documents a circuit breaker or backoff when
  the API answers 429 or 503. And while many tools generate a model-facing tool
  description from OpenAPI, generating the *enforced* allow list from the same document
  is not something this project has found elsewhere.

**Where theirs is broader, and it is a real trade.** Vercel's firewall governs whatever
the sandbox runs, so package installs, `git`, and Postgres clients all work with a
credential attached at the boundary. plimsoll's broker serves HTTP clients (the injected
JavaScript client, or any language through the local address above, on the docker
provider), and everything else in the guest has no network access whatsoever: the project
toolchain is built into the image precisely because a run has no network. If your agent
needs to `npm install` mid-run against a private registry, their model covers that case
and this one does not. What this one offers instead is dependencies built into the image
ahead of time, with the registry credential never present in a run:
[docs/guest-dependencies.md](guest-dependencies.md).

Vendor documentation changes; this comparison is dated for that reason. If it is wrong
or has gone stale, open an issue.
