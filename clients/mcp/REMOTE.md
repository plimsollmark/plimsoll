# One owner's remote MCP server

`plimsoll-mcp serve-http` adds authenticated Streamable HTTP to the same five tools
as the default stdio command. An authorization grant owns its sandbox handles and
record lookups. Chats using that grant share its files and interpreter state.
Separate grants cannot use one another's handles or records. Sandbox admission is
shared across the whole process, and the records `get_record` returns and the receipts
quota are shared with a share for each. Each grant keeps its own last 256 records (at
most 16 MiB of their text), so one grant's calls never push out another's; the server
keeps at most twice that in all, and past it, which takes three grants or more, the
oldest record of the grant keeping the most goes. Each approved app, counting all its
grants, may write at most half of the room the receipts directory had for this
process's receipts (`PLIMSOLL_RECEIPTS_MAX_MB`, less what the directory holds that this
process did not write): an app at its share is refused alone, and the others keep at
least as much room. Receipts already on disk when the server starts cannot be told
apart by app, so they count against the limit and against no app's share; a restart
forgets each app's count, so an app may write half of the room left again after each
restart. Moving receipts away gives every share more room once the directory is measured
again.
The grants of one approved app (however many times it was approved)
hold at most one sandbox fewer than `PLIMSOLL_MAX_SANDBOXES` between them (two of the
default three), so one app alone never fills the server against another, which can
neither see nor close its sandboxes; nothing is ever closed for room. A cap of one is
refused, since it would keep nothing back.

This is single-owner hosting, not an account system for multiple customers. A
passkey verifies the owner, followed by an explicit approval of each connection.
An allowed vendor callback does not prove which vendor account started the flow.
Approve only a connection you just initiated. Permission continues after approval;
a model does not need another passkey check for each program it runs.

## Requirements and configuration

HTTP hosting requires a supported Unix host (Linux, macOS or BSD), a fixed HTTPS
origin, a separate trusted TLS reverse proxy forwarding only to the dedicated MCP
loopback listener, an authenticated daemon with verified kernel or VM isolation,
and signed local receipts. Remote HTTP on Windows is not supported: its local
file permissions and writer locking have not been implemented. Stdio remains
available on Windows. Direct native-client OAuth callbacks are not supported;
native clients can keep using stdio.

| Variable | Setting and reason |
| --- | --- |
| `PLIMSOLL_MCP_LISTEN` | Default `127.0.0.1:8750`; a literal loopback address and nonzero port. This prevents direct internet binding. |
| `PLIMSOLL_MCP_PUBLIC_URL` | Required fixed HTTPS origin, for example `https://mcp.example.com`. No path, query or credentials. A port other than 443 is given as written in the browser's address bar (`https://mcp.example.com:8443`); `:443` is refused, because browsers omit the default port from Host and Origin, so it could never match. `/mcp` is appended for the resource. |
| `PLIMSOLL_MCP_STATE_DIR` | Required absolute directory, owner-owned mode 0700, with safe ancestors. State and control files are owner-only; symlinks and multiple writers are refused. |
| `PLIMSOLL_MCP_VISITOR_HEADER` | Unset by default. The header the local reverse proxy sets to the address each request came from, for example `X-Forwarded-For` behind a proxy that overwrites it with the address it received the request from. Per-visitor limits key on its last entry; set it only for a proxy that sets or appends that header on every request, or a visitor's own value becomes their address. Unset, every visitor shares the anonymous places (see Limits). |
| `PLIMSOLL_MCP_EXECUTION` | Default `disabled`; set exactly `enabled` only after public authorization and the network stop have been checked. Disabled execution refuses every authenticated MCP operation, while authorization and enrollment can be exercised. |
| Existing daemon variables | `PLIMSOLL_URL`, a dedicated `PLIMSOLL_TOKEN` with `code:run`, minimum isolation `kernel` or `vm`, `PLIMSOLL_SIGNING_KEY_FILE` and `PLIMSOLL_RECEIPTS_DIR` are required. The insecure transport override is refused. Other tool limits follow [INTERNAL · main configuration →](README.md#configuration). |

The origin is a durable part of the authorization state and passkey identity.
Changing it is refused. Enroll at the final origin, not at localhost first.
Passkey secrets stay in the authenticator. The state file holds public credentials,
verification counters and hashes of OAuth credentials, never raw bearer tokens.
Keep the directory private and backed up with suitable filesystem protection.
Restoring an old state backup can restore old authority; disable and require new
connections after any restore. State written after a failed filesystem sync is
uncertain: the running process refuses further authorization until restarted.

Startup authenticates a checked `Describe` request, checks the isolation floor,
and separately requires an unauthenticated request to be refused. It cannot prove
that a daemon token is dedicated; the operator must provision that caller with
only the intended scope. Keep the daemon, metrics and administrative services out
of the public proxy route.

## Enrollment and operation

Configure the proxy separately for the final HTTPS origin. This binary never
starts a public tunnel or changes another service's mapping. First run
`plimsoll-mcp enroll-http` with the three HTTP variables. It serves enrollment
only, prints one short-lived code to the local operator's console, and exposes no
OAuth or MCP tools. Open the printed enrollment URL, enter that code and approve
passkey creation on the device. A canceled attempt consumes the code: issue a fresh
one with `plimsoll-mcp enroll`. Enroll a second passkey as recovery before relying
on the connection. The local code command is deliberately not an HTTP route.

Stop enrollment-only serving, start `plimsoll-mcp serve-http` with the daemon and
receipt variables, then run `plimsoll-mcp enable`. This enables authorization; code execution still
requires the startup execution opt-in. Initial authorization state is disabled and
stays disabled across restarts until this local action. Add the HTTPS origin plus
`/mcp` to the hosted application's connector settings. Sign in with a passkey,
review the app's name, its id, the return address and the permissions, then click
**Approve this connection**. Until the execution setting is enabled, authenticated MCP requests
receive HTTP 503; unauthenticated requests still receive the OAuth challenge. The code is bound to that browser transaction, client, exact callback,
resource, scope and S256 PKCE verifier (the client's proof of starting the request).

Operator commands need only `PLIMSOLL_MCP_STATE_DIR`; they use a mode-0600 Unix
socket inside the private directory when serving, or the exclusive state lock
offline. Their JSON output is local operator data, not an application log.

| Command | Effect |
| --- | --- |
| `status` | Reports disabled state, enrolled passkey count and active grant count. |
| `enroll` | Authorizes one enrollment attempt for five minutes, limiting abandoned setup windows. The raw local code is returned once. |
| `disable` | Persists disable and revokes all current grants before canceling work and closing sandboxes. A run in a sandbox is not cut off by a daemon that [lets calls finish](../../docs/sessions-takeover.md#letting-a-call-finish-when-its-caller-leaves): it goes on to its own time limit, and its sandbox is then deleted. `cleanup_complete: false` means authority is revoked but deletion was not confirmed within the wait; background cleanup continues. |
| `enable` | Requires a running normal server and an enrolled owner. Permits new authorizations; old grants stay revoked. It cannot override the startup execution setting. |
| `reset-owner` | Disables, revokes, clears public passkeys, and changes the owner identifier. Requires new enrollment; it never bypasses device verification for a connector. |

Network removal is a separate action against the reverse proxy's actual mapping.
A process crash or forced kill can prevent cleanup, so the daemon's independent
sandbox lifetime remains the backstop. A graceful stop waits five seconds for
cleanup, reporting uncertainty rather than claiming a sandbox was deleted.

## Hosted clients and discovery

Two apps can connect, and no other. Each is known by its own id, which is the web
address of a page the app publishes about itself (a client metadata document), and by
one return address:

| App | Id | Return address |
| --- | --- | --- |
| The hosted Claude apps | `https://claude.ai/oauth/mcp-oauth-client-metadata` | `https://claude.ai/api/mcp/auth_callback` |
| ChatGPT | `https://chatgpt.com/oauth/client.json` | `https://chatgpt.com/connector_platform_oauth_redirect` |

The two rows are a table in this server's code. An id that is not one of the two,
letter for letter, is refused as an unknown app and nothing is fetched for it; an app's
id with any return address but its own is refused too. No app signs itself up: there is
no registration route, and discovery names none (it says
`client_id_metadata_document_supported`, the flag by which an app learns to send its
page's address as its id).

**Not supported:** any other app, and any app that returns to an address on the user's
own machine (Claude Code and other desktop and command-line clients). Those use the
[INTERNAL · stdio server →](README.md) on the machine itself.

At a sign-in the server reads the app's page from the app's own site, and refuses the
sign-in unless the page says all of:

- `client_id` equal to the id it was read at;
- a `client_name`;
- the app's return address in `redirect_uris`;
- `none` as a way it asks for a token: the app holds no secret, and the code is bound to
  the proof key the app made when it started (PKCE). Where the page has
  `token_endpoint_auth_methods_supported`, that must be a list holding `none`, and a
  `token_endpoint_auth_method` beside it must be one of the list; where it has no list,
  `token_endpoint_auth_method` must be `none`;
- no shared secret: no `client_secret`, no `client_secret_expires_at`, and no
  `client_secret_...` method, since anyone can read the page.

Nothing else on the page is looked at. Its `grant_types` and `response_types` are not
checked: a page that left out the ones this server uses would still be accepted.

These rules follow version 00 of the client metadata document draft, the version the MCP
specification of 2026-07-28 names
([EXTERNAL · the draft, version 00 ↗](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-00.txt)).
What later versions add is not claimed. That the two method fields must agree is this
server's own rule on top of that version.

The read is narrow. It goes to those two addresses only, over HTTPS, and only to a
public address (a name that resolves to a loopback, private or link-local address is
refused when the connection is made). It follows no redirect, uses no proxy from the
environment, and sends no cookie and no credential. It takes at most 5 seconds in all
(a person is waiting at a browser, and the page is a small file) and at most 64 KiB
(the two pages are under 1 KiB), and the answer must be a 200 served as
`application/json`. When the 5 seconds are up while a connection is still being made, the
sign-in is answered and the attempt ends at limits of its own, 5 seconds to connect and 5
for the handshake. One read of an app's page is in flight at a time, and it is the
server's: a visitor who leaves does not end it.

A sign-in is answered 503 with `Retry-After` and may come back when it arrives during a
read, when the page could not be read, when the app's site answers that it cannot
serve now (429, or 500 to 599), or within 5 seconds of a read that failed or was refused.
It is answered 429 with `Retry-After` when the server had no free place to go on with it
once its page had arrived. Any other answer of the site, or a page that does not say what
it must, refuses it (400).

An accepted page is not read again for 5 minutes. That time is fixed: the page's own cache
headers are not read. So a page that changes for the worse is noticed by the first sign-in
more than five minutes after the last read, and one good read serves every sign-in in
between. A page that was refused, or could not be read, is read again 5 seconds later at the
earliest (the time the 503 names in `Retry-After`); the refusal is not remembered, and a
sign-in that arrives sooner is told to come back. A `disable` forgets both times. It does
not end a read under way, which may keep sign-ins waiting for up to 5 seconds, also after
the next `enable`.

When an app's site is down, new sign-ins of that app are refused once the five minutes of
its last good read are over. Connections already approved go on.

Nothing of a page is kept or shown. The name on the approval page and the return
address are this server's own table's, and an approval and its code record the id and
the return address only. Exchanging a code, renewing and revoking read no page: a
connected app keeps working while its page cannot be read, and a page that has turned
wrong refuses sign-ins once its five minutes are up, not the connections already
approved. That holds even for a page that names another app as its own: if you doubt that
an app's site is still the app's, run `disable`, which ends every connection. Every approved
connection receives its own grant and workspace.

So the host needs an outbound HTTPS path to `claude.ai` and `chatgpt.com`, for sign-ins
only.

**Why a sign-in was refused.** `audit.jsonl` says so in one fixed word, and holds nothing
of the page or of what the caller sent. Refusals share one budget of lines (see Limits):
under a flood of refused requests the line may be counted in a later line's `suppressed=`
instead.

| Word | What happened |
| --- | --- |
| `authorize_refused_unknown_client` | The id is not one of the two apps'. |
| `authorize_refused_redirect_not_the_apps` | A known id, with a return address that is not that app's. |
| `authorize_refused_repeated_parameter`, `authorize_refused_long_parameter` | A known parameter came twice, or one was longer than a sign-in needs. |
| `authorize_refused_page_busy` | Another sign-in's read of the same page was under way; try again. |
| `authorize_refused_page_held` | The page was refused, or could not be read, less than 5 seconds ago, and is not read again yet. The word of that read says why. |
| `authorize_refused_page_stopped` | The server was disabled, reset or stopped while the page was being read. |
| `authorize_refused_page_address` | The app's site resolved, on this machine, to an address that is not public; look at its DNS. |
| `authorize_refused_page_unreachable` | No answer: the name, the connection or the certificate failed. |
| `authorize_refused_page_slow` | No whole answer within 5 seconds. |
| `authorize_refused_page_site_busy` | The app's site answered that it cannot serve now (429, or 500 to 599). |
| `authorize_refused_page_status` | The site answered something else than 200, for example 403 or 404. |
| `authorize_refused_page_redirected` | The site sent the reader to another address; it is not followed. |
| `authorize_refused_page_type` | The answer was not served as JSON. |
| `authorize_refused_page_size` | The page is over 64 KiB. |
| `authorize_refused_page_json` | The page is not one JSON object. |
| `authorize_refused_page_client_id` | The page names another id than its own address. |
| `authorize_refused_page_name` | The page has no `client_name`. |
| `authorize_refused_page_return_address` | The page does not list the app's return address. |
| `authorize_refused_page_method` | The page does not offer `none` as a way to ask for a token, its two fields for it disagree, or it names a shared secret. |
| `authorize_refused_page_secret` | The page carries a `client_secret` or a `client_secret_expires_at`. |
| `token_refused_form` | After the approval: the app's token request was not a form, or held a known field twice. |
| `token_refused_unknown_client` | The token request came with an id that is not one of the two apps', for example one from an old sign-up. |
| `token_refused_code` | The code is unknown, used or over a minute old, or came with another proof key, return address or resource than the approval's. |
| `token_refused_refresh` | The refresh credential is unknown, expired, revoked or the other app's. One used a second time is also recorded as `refresh_reuse`, which ends its connection. |
| `token_refused_scope` | A renewal asked for more than was approved. |
| `token_refused_grant_type` | The request asked for a token in a way this server does not offer. |

An app's token and revocation requests may carry fields this server does not know; they
are ignored, as OAuth 2.0 requires (RFC 6749, section 3.2). A signed `client_assertion` is
one of them: it is not checked, gives no authority and is never taken as proof of who is
asking. What proves
a token request is the code with its proof key, or the refresh credential. A token
request answered 429 or 503 is one to send again, and writes no such word: it did not use
up the code or the refresh credential, and a code stays good until its minute is over. A
renewal still counts toward its connection's limit: four at once, then one every 10
seconds. One case differs: after a fault in
writing the state file the server refuses everything until it is restarted, and a code or
refresh credential sent at that moment may have been spent; if it is then refused, start
the sign-in again. When all 16 places were taken, the connection that a new one was
replacing may have ended too.

Discovery advertises issuer identification and authorization responses include
`iss`, supporting ChatGPT's stable callback.

**Upgrading from a release where an app signed itself up.** The state
file is version 2, and this release does not read version 1: nothing issued under an
old sign-up may stay usable, so both apps are signed out. Start refuses a version 1
file with one line that says what to do: stop the server, move `state.json` out of the
state directory, enroll the owner's passkey again (`enroll-http` and `enroll`, as under
Enrollment and operation above), start `serve-http`, run `enable`, and connect each app
anew. If an app does not ask to sign in again by itself, or its sign-in page shows
`{"error":"invalid_client"}` (it still sends the id its old sign-up gave it), remove the
connector in the app and add it again. Once both apps have connected again, delete the old
`state.json`: started on it, the older release would honor every connection in it until
that connection's own end.

Both apps have signed in to a live server this way, once each, on 1 January 2027, over
Tailscale Funnel with plimsolld on Docker under gVisor. Each sent exactly the id on its
page and got its token from this server, which asks for no secret (a secret or a signed
statement would have been ignored, and the log does not say whether one came). Each then
opened a Python sandbox, ran two calls that shared state and closed it, and the two
signed receipts check. Not tried with the real apps: a
renewal (it was rehearsed with a program playing each app), another tunnel or proxy, and
more than a few minutes of use. This server's reader read both live pages the same day
and accepted them (each answered in about 0.2 seconds, as JSON). Local tests use
the two pages as saved that day and a local stand-in for the two sites; they do not
prove that the apps still behave so, and a deployment needs one live sign-in with each app.

One live verification was made under the earlier sign-up: the hosted Claude web app on
2026-11-19, on port 443. It signed in with the owner's passkey, was
approved, and ran a session of two Python calls that shared interpreter state at the
kernel tier; the session's signed receipt verifies with its chain closed. Its
authorization request carries a parameter outside the eight this server reads; such a
parameter is ignored, as OAuth 2.0 requires (RFC 6749, section 3.1), and before that
fix the request was refused whole.

The hosted Claude apps reach a connector on port 443 only. Anthropic's connector backend
opens no connection to another port, so a public origin that names one (`:8443`,
`:10000`) loads in a browser and is never contacted by Claude, which then reports that it
could not reach the server
([EXTERNAL · Anthropic's connector issue tracker ↗](https://github.com/anthropics/claude-ai-mcp/issues/373),
a collaborator's answer of 7 June 2026, read 19 November 2026). For Claude, give
`PLIMSOLL_MCP_PUBLIC_URL` an origin without a port. Whether ChatGPT reaches other ports
has not been checked.

Sources checked 15 October 2026:
[EXTERNAL · Claude authentication documentation ↗](https://claude.com/docs/connectors/building/authentication),
[EXTERNAL · OpenAI authentication documentation ↗](https://developers.openai.com/plugins/build/auth),
[EXTERNAL · MCP authorization specification ↗](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).
Read 1 January 2027, for an app known by its own page:
[EXTERNAL · MCP client registration specification ↗](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration).

## Limits, revocation and evidence

**The loopback port is not authenticated.** The server listens on a loopback TCP port
(`PLIMSOLL_MCP_LISTEN`), the kind of backend a local reverse proxy forwards to, and nothing
proves to the proxy which local process holds that port. While the server is stopped,
another user of the same machine can bind the port, and a proxy that still forwards public
traffic to it hands that process what connected apps send: their access credentials on
`/mcp`, and refresh credentials on `/oauth/token`, which it could keep and use once the real
server is back. So run the server on a machine no other user can log in to, or keep the public
route on only while the server runs: start the tunnel after the server reports it is listening,
and stop it before the server stops (one service unit owning both does this). A batch of
JSON-RPC messages in one request is refused (400): each request is admitted and rate limited
as one call.

Access credentials last 15 minutes to limit theft. A refresh family lasts at most
30 days, with seven days since its latest refresh as the idle limit, to bound old
and abandoned grants. A refresh rotates its credential atomically and remembers
all consumed hashes for that family, up to 4,096 entries: a family refreshing once
per 15-minute access lifetime uses 2,880 in its 30 days, and one that uses them all
is revoked and must reconnect. Reusing any consumed credential revokes the entire
family, including its current access credentials, with one exception: a client that
lost a refresh's answer may retry with the same credential for 30 seconds (the
default Okta documents for the same window). The retry, like a second refresh racing
the first with the same credential, gets the same answer, which is held in memory
for that window and never written to disk. After a restart the retry rotates again
and retires the credential whose answer was lost, so presenting that one later is
reuse. The window costs some theft detection: inside it, whoever presents the
credential the last rotation consumed gets the client's current answer, so a thief
holding that credential and retrying within 30 seconds of each rotation goes
unnoticed, while a retry outside a window revokes the family. Binding refresh
credentials to a key the client holds would close this, for clients that support it.
A refresh
may omit its scope, or name the granted scope or a subset of it in any order
(RFC 6749 section 6). A fault on the server's side (storage, audit) answers 503,
never `invalid_grant`, so a client keeps a refresh credential that is still valid.
Authorization codes last one minute; approval transactions and local enrollment
codes last five minutes, limiting the time a copied or abandoned request is usable.

State allows 16 grants, 64 authorization codes, 4,096 access credentials and eight
passkeys. These are ceilings for a personal server, not per-token quotas. A grant
without a refresh credential can do nothing once its access credential expires; it is
pruned at the next change to the state, and until then it is still listed and its
sandboxes stay open until their own lifetime ends. When all
16 grants are taken, a new owner approval retires the least recently refreshed grant
holding no live access credential and closes its sandboxes, once the new grant's
workspace is ready and the change is written. A new connection that the tool server
cannot take (it is stopping or full) is answered 503 and retires nothing. So is a new
connection when all 16 hold a live access credential: if none of those has run out before
the new one's code does, a minute after the approval, sign in again. This is retirement for capacity, not proof the client left: a client used
now and then holds no live access credential yet keeps a valid refresh credential.
The server retains at most 256 workspace contexts, including revocation tombstones;
a tombstone revoked at least a minute ago whose cleanup has finished is forgotten
when room is needed. A request's authorization names the workspace it was issued
for, so a request that authenticated before a revocation is never admitted into a
later workspace registered under the same ID. Active credentials
expire at the state check; sandbox cleanup checks expiry every 30 seconds to limit
idle resource retention without continuous filesystem work. Inactive grant rows
are pruned on the next durable transition.

There are 128 network connections; 16 admitted tool calls, of which one approved app
holds at most eight however many grants it has (the same half applies to runs still going
after their call answered with a [ticket](README.md#long-runs-a-ticket-instead-of-a-wait)); for the unauthenticated routes 32
anonymous places (below) and eight processing slots, taken once a request's bounded
body has arrived; and a shared 64 MiB body budget, which a tool body takes as it
arrives and holds until its request is answered (a run that goes on behind a ticket keeps its input in memory
outside this budget), of which one approved app holds at most half, so its
requests cannot refuse another app's. A tool body is at most 32 MiB, allowing the existing
5 MiB decoded input limit even with worst-case JSON escaping. Owner JSON and approval
forms are at most 64 KiB (an approval form carries its sealed approval); token and
revocation forms are at most 8 KiB.

No unauthenticated route draws on a shared rate budget that an anonymous client
could empty, because any such budget would let one client cut off the owner's
token refresh. Metadata, CORS preflights and 401 challenges are static. A token
request is metered against the grant its credential names (a burst of four, then one
per 10 seconds, against one rotation per 15 minutes) only after a read-only lookup
finds that grant, and a request naming no grant changes no state. An approval stores
nothing until a passkey verifies. Failed anonymous attempts are audited up to a
burst of 30 and one per two seconds; the rest are counted onto the next audited
refusal, so a flood cannot rotate earlier audit history away. Authenticated traffic
shares a burst of 64 and two per second, with a burst of 16 and one per second per
grant.

Requests to the OAuth and owner routes, the only ones whose bodies are read before
a credential is checked, each hold an anonymous place from the moment their headers
arrive until they are answered, so through a slow body too, in one of three lanes:
token requests, a connected app renewing its access (8 places); the owner's approval
page and passkey steps (16); revocation (8). A flood of one kind
therefore cannot take the places another needs. Past its lane's places a request is
refused at once (429, `Retry-After: 1`). With `PLIMSOLL_MCP_VISITOR_HEADER` set, one
visitor holds at most two places of the token lane, four of the owner lane and two of
the last: its address is the last in that header, an IPv6 address counted by its /64,
the block one home connection gets. `/mcp` reads no body before its access token checks out, so it
takes no place: an anonymous request there gets its 401 at once, and signed-in calls
are bounded by the tool-call slots and grant meters above. A response sent before
its request body was read closes the connection, so a held-back body cannot keep
it. The listener holds 128 connections, four times the anonymous places.

A sign-in whose app's page is being read keeps its place in the owner lane and holds
no processing slot until the page has arrived, so slow pages delay no renewal and no
revocation. One read for each app is in flight at most, so page reads hold at most two
of that lane's 16 places, and whoever sends sign-in requests can make this server ask
each app's site for its page no more often than once in 5 seconds, and once in five
minutes while the page is good.

What this leaves: without the visitor header, this process sees only the proxy's
address, so one visitor can fill a lane and delay token refreshes or sign-ins (never
calls with a live token) for as long as it keeps sending; set the header when serving
publicly. With it, many visitors at once can still do the same,
and a sustained flood of refused requests costs each one a connection for up to half
a second. Volume from many addresses needs a front door with request limits; some
tunnels offer only a bandwidth cap.

Host and Origin checks use fixed configuration, never forwarded headers. Owner
POSTs additionally require the exact public Origin, a Secure/HttpOnly host-only
cookie named for that approval (two approvals in one browser keep separate
bindings) and the approval's anti-forgery value. An approval is sealed into its page
with a key held only in this process's memory and is stored nowhere, so a restart or
a disable ends every open approval. A passkey challenge is sealed into its options
answer and consumed once it verifies. A failed attempt may be retried until the
approval's five minutes end: recording failures would let anonymous requests fill
memory, and retrying cannot forge an assertion. One approval yields at most one
code: once approved, its page cannot verify again, and once the passkey has verified
it, approving and denying exclude each other, so a denial is final. Concurrent logins never move a
passkey's stored signature counter back. Enrolling another passkey excludes
the enrolled ones, so an authenticator that already holds one refuses instead of
replacing it. Unknown routes, encoded path variants,
method overrides and daemon/admin paths cannot reach the tools.

The audit is two streams, each a file and one preceding file, each rotated on its own,
so tool traffic never pushes the security events out. `audit.jsonl` holds the security
events (sign-in, consent, tokens, grants, enable and disable, refusals), 4 MiB a file:
about 46 hours of a sustained anonymous flood at the refusal budget, about 4.8 days of a
refresh credential used at its grant's refresh limit, and about four weeks of 16 grants
refreshing once an access lifetime. `tools.jsonl` holds the tool traffic (each admitted
request, an app's looks at its tickets included, each checked record, background warnings), 1 MiB a file: about 54 minutes at
the shared limit of two calls a second. The files contain event categories, internal grant
identifiers and checked record digests, never request URLs, credentials, source or
output. An audit write failure blocks new execution. There is no HTTP access log
in this process; configure the reverse proxy to omit credentials, queries and bodies.
Signed receipts remain the evidence of checked exchanges, subject to their separate
quota. They are not hardware attestation or proof that printed output is true.

## Local verification

From the repository root, `make mcp-suite` vets, lints, race-tests the complete
module and runs the vulnerability scanner. Tests use signed virtual passkey
responses, a real RPC handler over a fake sandbox provider, and real HTTPS/MCP
transports. They do not contact hosted clients, start a public proxy, use a paid
provider, or spend AI credits. `make audit` checks the root module and export guards.
