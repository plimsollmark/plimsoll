# What plimsoll does not do

Stated here so you do not have to discover it in review.

Part of the [plimsoll README](../README.md).

Find your question:

- [Isolation](#isolation-what-the-wall-is-and-what-a-tier-proves): what the wall around a run is,
  and what its <dfn>*isolation tier*</dfn>, the reported strength of that wall, proves
- [Runs](#runs-what-the-code-cannot-do): what the code cannot do, and for how long it can run
- [One sandbox for many calls](#sessions-one-sandbox-for-many-calls): what such a kept sandbox, a
  <dfn>*session*</dfn>, does not promise
- One <dfn>*provider*</dfn>, the backend that runs the code: [`wasm`](#wasm), [`docker`](#docker),
  [`e2b`](#e2b), [`dockercloud`](#dockercloud), [`agentsandbox`](#agentsandbox), [`wslc`](#wslc)
- [A run's calls to your API](#grants-a-runs-calls-to-your-api): the limits of a
  <dfn>*grant*</dfn>, permission for a run's code to call listed routes of your API, and of the
  <dfn>*broker*</dfn>, the part of plimsoll outside the sandbox that makes each of those calls for
  the code
- [Running the daemon](#running-the-daemon): readiness, several daemons, restarts, updates
- [The programs beside the daemon](#the-clients-the-mcp-server-and-the-ship-scan): the Go
  client, the <dfn>*MCP*</dfn> server (plimsoll's adapter for the Model Context Protocol) and the
  ship scan

## Isolation: what the wall is, and what a tier proves

- **plimsoll does not build the walls itself.** <dfn>*gVisor*</dfn> (a layer that answers a
  container's requests to the kernel itself) and <dfn>*Firecracker*</dfn> (AWS's
  open-source virtual machine monitor) do that.
- **The isolation tiers are evidence, not <dfn>*attestation*</dfn>.** A tier
  is how strong the wall around a run is; attestation is cryptographic proof from the
  hardware of what software is running. `kernel` and `vm` rest on which provider it is,
  the daemon's and the runtime's configuration, and the startup tests
  ([isolation-tiers.md](isolation-tiers.md)). Nothing here measures a
  <dfn>*hypervisor*</dfn> (the program that runs virtual machines) or checks a kernel wall
  cryptographically. If your <dfn>*threat model*</dfn> (the attacks
  you must hold out against) needs attestation, no tier here supplies it.
- **No tier is proof against a capable attacker, and capable AI models now count as one.**
  A tier says which wall a run had, not that the wall holds: keep the runtime patched, and
  for code written to attack the kernel, do not rest on one wall.
  On 2026-11-04 OpenAI reported that, while testing its own infrastructure, it disclosed and
  patched vulnerabilities in <dfn>*Kata Containers*</dfn> (containers run inside lightweight virtual
  machines), Moby (the open-source engine behind Docker) and gVisor, and that one of its
  research agents found and exploited a flaw in QEMU's software emulator (a flaw already
  fixed upstream but not in the build it tested; plimsoll does not run QEMU itself). Its
  conclusion: "Frontier cyber-capable models can find vulnerabilities in testing
  infrastructure" ([EXTERNAL · article ↗](https://openai.com/index/a-thousand-fewer-paths-to-root/)).
  Those projects are walls some of plimsoll's tiers rest on: Moby under `docker`'s
  `container` tier, gVisor under its `kernel` tier, Kata under `agentsandbox`'s `vm` tier.
- **A hosted provider can read what it stores and runs.** That covers the image and a running
  sandbox: Docker Cloud's store and machines, <dfn>*E2B*</dfn>'s templates (E2B is a hosted
  service that runs each request in a small virtual machine), the
  [OpenShell (INTERNAL · glossary →)](trainers/glossary.html#openshell) gateway or Kubernetes
  cluster that runs the pods. plimsoll has no provider whose hardware hides a run from its host.
  Keep what must stay from the provider out of the image: `plimsoll-withheld scan-image` checks
  an image against a withheld set before a push
  ([INTERNAL · the ship scan →](ship-scan.md)).

## Runs: what the code cannot do

- **No package installation during a run.** A run has no network, so `npm install`
  cannot happen inside it, from a public registry or a private one. Dependencies are
  built into the project image ahead of time, which is also where the registry
  credential lives and the only place it ever exists;
  [docs/guest-dependencies.md](guest-dependencies.md) is the recipe. An agent that must
  install arbitrary packages mid-run is the case general-purpose sandbox virtual machines
  cover and plimsoll does not.
- **One run lasts at most five minutes, or up to 59m20s on e2b and dockercloud.** Each provider
  has its own ceiling under the daemon's five minutes (120 s for a project on docker). On e2b
  and dockercloud `SANDBOX_MAX_RUN_TIMEOUT` sets the ceiling (default 120 s; at most 270 s on
  Docker Cloud's REST API), and the daemon's limit rises to meet it. On e2b, dockercloud,
  openshell and agentsandbox a run's timeout starts when its sandbox is ready, with 30 seconds
  to start before it; a start past the 30 seconds is refused before any code is sent. So a
  client must wait at least the timeout plus 30 seconds plus the teardown
  ([INTERNAL · Docker Cloud guide →](dockercloud.md#what-each-run-does)).
- **An upload has 30 seconds to arrive.** The daemon's read timeout covers the request
  body, up to its 8 MiB limit, so a client slower than about 280 KB/s on a full-size
  project is cut off (8 MiB in 30 seconds); a faster link or a smaller project is the
  remedy.

## Sessions: one sandbox for many calls

- **A session call whose answer was lost does not run exactly once by itself.** A call that ended unanswered may have done none,
  part or all of its work. The daemon refuses any call made from a stale view of the session,
  returns the lost call's record and, when it still keeps it, its answer, and the official
  clients refuse every call until the application handles the lost one
  ([sessions](sessions-takeover.md)). An effect outside the
  sandbox happens once only when the code carries the outside service's own key for doing the
  work once ([sessions](sessions-takeover.md#what-the-daemon-keeps-of-an-answer)).
- **A JavaScript <dfn>*cell*</dfn> cannot use `import`.** A cell is code handed to a Python
  or JavaScript interpreter, its last value printed as a notebook prints it. In a session or
  run by itself, a JavaScript cell is not an ES module: neither the `import` statement nor
  `import()` works in one. Load a module with
  `require()`, which on the project image's Node also loads a package published only as an
  ES module, unless that module uses top-level `await`; that one needs a project call, whose
  files can import it ([sessions](sessions-cells.md#interpreters-state-between-calls)).
- **A `multiprocessing.Pool` left open at a cell's end can end the session,** when its workers
  start with `spawn` and the sandbox runs under gVisor. The session then ends at the next call or
  the one after, with its files and what its interpreters held. Open the pool in a `with` block, or call
  `close()` and then `join()` on it before the cell ends.
- **Code of a docker session can end or stall its own session** through the container's first
  process, called process 1, as it always could by ending the main process. Under gVisor it can
  also stop process 1, which then collects no ended process for the rest of the session, or end
  it. And while it keeps sending process 1 a stop signal, an outside `docker stop` waits its whole
  timeout before docker kills the container; plimsoll's own close removes the container without
  waiting. None of this reaches past the session itself
  ([seccomp.md](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)).
- **A project's files are written through a link that an earlier call left in the work folder,**
  also when it leads out of it, to a place the code could write anyway; a cell's or a file call's
  are refused there. An artifact asked back through such a link is missing from the answer.
- **A docker sandbox's work folder holds about 32,768 files as it is set up by default.** It has
  128 MiB, and a file that holds anything takes at least 4 KiB. Under the gVisor release plimsoll
  installs, empty files, folders and links count toward the same number. The next one fails with
  "No space left on device". For twice as many, set `SANDBOX_DISK_MB=288` and
  `SANDBOX_MEMORY_MB=512`. The disk setting also covers `/tmp` and `/dev/shm`, 16 MiB each, so 160
  is what the default comes to and less makes the work folder smaller.
  This holds for single runs too ([gvisor.md](gvisor.md#notes)).
- **Reading one page of a folder listing can cost the daemon about 175 MB of memory for a moment**
  (a full 6 MiB page of 3-byte names), times the listings
  being read at once.
- **A session's file calls in the work scope need Linux 5.8 or later, or gVisor.** On an
  older kernel a docker session states the sandbox scope alone, so a work-scope call is refused
  before it starts as unsupported, and a work-scope call that reaches the helper anyway answers a
  file error whose errno is `ENOSYS`, never an answer
  ([session-files.md](session-files.md#scopes)).

What a session needs and refuses on E2B is under [`e2b`](#e2b).

## By provider

### `wasm`

- **It runs snippets only.** It runs JavaScript on <dfn>*QuickJS*</dfn>, a small engine compiled to
  <dfn>*WebAssembly*</dfn> (a portable bytecode), inside the daemon. It has no multi-file
  projects, so a project grant is rejected on it outright.
- **It does not format numbers by language or currency.** `toLocaleString()` on a number,
  a BigInt or a list of them (an array, or a typed array such as `Float64Array`), and
  `Intl.NumberFormat`, stop with an error that names the
  `wasm` provider, since QuickJS would print `1234.5` where Node prints `1,234.5`: format the
  number by hand (`n.toFixed(2)`, say), or use the `docker` provider, where Node formats it.
  - A list given a language or options stops too, whatever it holds.
  - The stop covers calls made by name: a snippet that takes the engine's own list method out
    of a stack frame (through `Error.prepareStackTrace`) and calls it with a language is not
    stopped, and that method hands no language to what the list holds.
- **`Intl` there holds `NumberFormat` alone.** `Intl.DateTimeFormat`, `Intl.Collator` and its
  other parts are absent, so a call to one stops with the engine's
  `TypeError: not a function`, and a test such as `typeof Intl !== 'undefined'` passes
  although they are missing. Dates, sorting with `localeCompare` and changing case are the
  engine's own: they ignore a language and options, so their text can differ from Node's. Use a
  provider that runs Node, such as `docker`, for those.
- **It has no timers.** `setTimeout` and `setInterval` do not exist there, so a call to one stops
  with a `ReferenceError`.
- **Its clock counts whole milliseconds.** `Date` reads the machine's own time, in UTC, and
  `performance.now()` has no fraction there, where Node's does.
- **Its `Math.random` is for chance, never for a secret.** It has 1,000 starting points in each
  millisecond, so whoever knows about when a run began can try them all, and two runs that begin
  in the same millisecond draw the same numbers about one time in 1,000.
- **It prints some values differently from Node.** `console.log` there prints each value
  as text, without the structure Node shows; print `JSON.stringify(value)` when the structure
  matters.
  - `console.log(-0, [1, 2], 1234n, {a: 1})` prints `0 1,2 1234 [object Object]` where Node
    prints `-0 [ 1, 2 ] 1234n { a: 1 }`.
  - A format such as `%d` is printed as written, and a symbol prints as `<exception>`.
  - A value whose own `toString` throws prints as its kind's plain text (`[object Object]`,
    `[object Array]`, `[object Function]`, `[object Date]`) while the run goes on, the
    number-format error above included when the formatting call sits inside that `toString`.
    An Error value is different: one whose own `toString` throws prints its message alone, the
    rest of the snippet runs, and the run then ends with exit code 1 and the thrown error on
    stderr (the number-format error, when the formatting call sits there). Print
    `JSON.stringify(value)` when the structure matters.
  - `toString` with a radix other than 2, 4, 8, 10, 16 or 32 (3, 7, 12 or 36, say) can
    differ from Node's in the last digits, for a fraction and for a whole number of 2^53 or
    more, the size past which a number no longer holds every whole number exactly:
    `(0.2).toString(36)` is `0.77777777778` in Node and `0.77777777779` on `wasm`.

### `docker`

- **A program built or written in a run or session cannot be started there.** The writable
  folders `/tmp`, `/dev/shm` and `/work` are mounted <dfn>*noexec*</dfn> (a file stored there
  cannot be started as a program). Measured 2026-11-19 in a docker session: `cargo test` on a
  Rust crate (a Rust package) with a build script or a derive macro, a C build that runs what
  it compiled, and `./script.sh` are refused; Go tests work when built to WebAssembly
  ([sessions](sessions-docker.md)).
- **That mark is a second layer, not a wall.** The code cannot add a folder without the mark,
  under `runc` and gVisor alike: that needs a <dfn>*namespace*</dfn> of its own (a private view
  of the system in which it acts as administrator), which the <dfn>*guest guard*</dfn>, plimsoll's
  own <dfn>*seccomp*</dfn> filter (the kernel's filter on which requests a process may make),
  refuses. But code that can run Python or Node can still put a program in memory (an in-memory
  file, `memfd_create`) and start it from there
  ([seccomp.md](seccomp.md#the-guest-guard-a-second-filter-in-front-of-every-program)).
- **No debugger works in a docker sandbox.** The guest guard stands in front of every program
  the docker provider starts, and it refuses tracing, so `gdb`, `strace` and other debuggers
  fail (under docker's built-in profile and under gVisor they worked before it). It also refuses
  the `unshare` command and every program that builds a sandbox of its own from namespaces.
- **It starts on x86-64 only.** The guest guard is built for that machine type alone; on
  another the docker provider does not start, and it refuses a docker daemon,
  `DOCKER_DEFAULT_PLATFORM` or image for another machine than plimsolld's own, emulated ones
  included.
- **It does not start on a server where the Linux `ipip` add-on is on**, which Calico, a network
  program for Kubernetes, turns on: each new container then gets a switched-off network device
  (`tunl0`) beside loopback, and the startup check allows loopback alone. Run plimsoll on a server
  without it, or with another provider.
- **Most other providers run without the guest guard.** `wslc` and `openshell` do not start
  their commands behind it yet, and `e2b` and `dockercloud`, whose wall is a virtual machine, do
  not apply it. `agentsandbox` does
  ([agentsandbox.md](agentsandbox.md#every-command-starts-behind-the-guest-guard)).
- **It needs a temporary directory (`TMPDIR`) of at most 62 bytes on Linux.**
  It makes its host Unix sockets (a run's and a session's broker, the startup check's, its
  own liveness socket) under `TMPDIR`, and Linux binds a socket path of at most 107 bytes;
  the longest of plimsoll's adds 45 to the directory. The daemon refuses at startup a longer
  `TMPDIR`, in a sentence that names the limit and the variable, rather than starting and then
  failing some runs and sessions.

### `e2b`

A *template* is the machine image an operator chooses for E2B to start each virtual
machine from. E2B's own is named `base`; plimsoll's recipe is [e2b/README.md](../e2b/README.md).

- **The code of a single run can be root inside its own <dfn>*microVM*</dfn>**, a small virtual
  machine made for one run. E2B's base template gives its default user `sudo` without a password,
  and a single run starts as that user. The VM is the boundary: root inside it reaches nothing
  outside, and the VM is deleted after the run. In a session the code runs as a user that cannot
  become root ([sessions](sessions-e2b.md)).
- **A session does not open on `base`; a single run works there.** plimsoll's own programs in a
  session need these of a template, and a session without them is refused at its open, marked
  as never run, in words that say what is missing:
  - node v22.14.0 or later (v23.7.0 in the 23 line, every release from 24). `base` carried node
    v20.9.0 when a live check read it on 2026-11-20, and E2B no longer publishes its recipe
    (removed on 2026-10-13). A daemon with sessions on stops at startup instead of serving them
    on a node that old.
  - that node in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin`, the only folders plimsoll's programs
    look in. E2B's template build leaves `/usr/local` writable by every user in the machine,
    and `base` and node's own images keep node there.
  - util-linux's `setpriv`, in the same folders.

  plimsoll's recipe has node 24, with a copy in `/usr/bin`. Building it is one command on E2B's
  side; E2B's pages do not say whether a build is billed.
- **A session's code cannot install into `/usr/local`** (`npm install -g`, for one). The open
  takes that write permission back before any of the session's code runs, because E2B's own
  programs that run as root live there, and a template where it cannot is refused at the open
  ([sessions](sessions-e2b.md)). A single run's code still can install there.
- **A program written in a session's work folder can be started,** unlike in a docker session: the
  folder is on the machine's own disk, with no no-execute mark (measured 2026-11-20 on a template
  built from plimsoll's recipe). That recipe has no Rust or C toolchain, so such builds need a
  template of the operator's own with one; plimsoll has not measured one.
- **A template's system files are the operator's to trust.** Use E2B's base template or one built
  from a base you trust. In a session plimsoll's own programs run as root beside `/work`. It
  closes from its side the routes by which they could load a file the session wrote, and refuses
  a template with a setting that would lead a program started as root into what the session can
  change ([sessions](sessions-e2b.md)). That finds a mistake in a template, not a trap:
  - The check runs inside the machine, on the template's own programs, so a template made to
    hide such a setting passes it.
  - It does not read a library that was replaced, a link in a library folder that the loader's
    cache does not list (the loader is the part of the system that loads the libraries a program
    needs), the folders written into a program itself, or the settings file of a library other
    than OpenSSL. One of those that points into `/work` would let a session's code run inside
    plimsoll's programs as root.
  - A single run makes none of these checks.

What a grant needs on E2B is under [Grants](#grants-a-runs-calls-to-your-api).

### `dockercloud`

- **The no-network statement rests on a check of ordinary connections;** one other route has not
  been measured. Under the <dfn>*deny-all*</dfn> account policy
  (the account setting that allows nothing a rule does not name) every TCP connection completes its
  handshake on Docker's side and then no data passes (measured 2026-11-25), so the check
  counts data that comes back, never a completed connection
  ([INTERNAL · Docker Cloud guide →](dockercloud.md#startup-smoke-test)).
- **It refuses host-API grants.** A granted run, on either of its APIs, is
  refused before any sandbox is made, marked as not run with the reason `unsupported`;
  `Describe` states no grant support, and a set `SANDBOX_DOCKERCLOUD_GUARD_URL` fails
  startup. The reason: Docker Cloud's allow rules match a name the code itself announces, so
  they cannot hold a sandbox to one server. Use docker, E2B or OpenShell for granted runs
  ([INTERNAL · Docker Cloud guide →](dockercloud.md#host-api-grants)).

### `agentsandbox`

- **The [agent-sandbox (INTERNAL · glossary →)](trainers/glossary.html#agent-sandbox)
  provider trusts every node, and whoever may have a certificate signed in the warm pool's
  [namespace (INTERNAL · glossary →)](trainers/glossary.html#namespace).** Each sandbox pod
  proves itself to plimsolld with a certificate of its own, so a party on the pod network cannot
  redirect one caller's run into another pod, and code that broke out to root in one pod holds
  that pod's key alone. But root on any node, or anyone holding the credentials of the node
  plugin that requests those certificates, can pass for any sandbox pod; so can any account that
  may create certificate requests in the pool's namespace while the issuer signs every request
  made there ([how, and what it proves](agentsandbox.md#the-control-channel-is-tls)). The
  operator guide says who must not hold that right
  ([agentsandbox.md](agentsandbox.md#what-the-operator-sets-up)).
- **It requires cert-manager and its CSI driver** (the certificate manager and the node plugin
  above) in every cluster it runs on.

### `wslc`

- **It is not a security sandbox by its own vendor's account.** Microsoft states that WSL, the
  Windows Subsystem for Linux that the provider's WSL containers run in, is "not a security
  sandbox for running untrusted code". The per-run mode gives each run its own Hyper-V VM and
  reports the `container` tier for that reason; an operator who accepts that statement sets
  `SANDBOX_WSLC_ACCEPT_VM_TIER=1`, and it then reports `vm` with that statement attached.
  <dfn>*Hardened mode*</dfn> (the daemon's strict production check, `PLIMSOLL_HARDENED=1`)
  refuses the provider in both modes ([INTERNAL · WSL containers →](wslc.md)).
- **Five controls the docker provider applies are missing inside its virtual machines:** a
  read-only root filesystem, a seccomp profile beyond docker's default, no-new-privileges, a
  per-run process limit and user namespaces (which map a container's root user to a powerless one
  outside it). Its process count, `--ulimit nproc`, counts every process of the code's user in
  the virtual machine, so the shared mode, whose runs share one, runs one run at a time
  ([INTERNAL · WSL containers →](wslc.md#controls)).
- **The per-run mode relies on a command Microsoft has not documented,** `wslc system session
  enter`. With gVisor on inside that mode's virtual machines, a run is occasionally refused
  because its session was lost, cause not yet known
  ([INTERNAL · WSL containers →](wslc.md#known-limitation-a-lost-session-with-gvisor-on)).
- **It is tested by hand, on one machine and one WSL release.** CI runs on hosted Linux runners,
  which have no WSL, so it tests the provider against a stand-in only
  ([INTERNAL · WSL containers →](wslc.md#how-it-was-built-and-verified)).

## Grants: a run's calls to your API

- **Form and upload bodies are forwarded unread.** Some web frameworks run a POST as the
  method a `_method` field of its body names (this is called method override). The
  broker refuses the override headers and a JSON body whose top level names `_method`, but
  forwards a form body or a multipart (file upload) body unread on a route the profile opened
  for that type. On an API that honors method override, such a body can make a granted method
  run as another method on the same path. To close it, turn method override off at the API,
  grant JSON routes only (the standard setting), or give the per-run credential (the key the
  broker adds to a run's calls) only the permissions the grant means
  ([INTERNAL · capability grants →](capability-grants.md#method-and-path-override)).
- **A JSON request body is read whole, at most 32 MiB of it,** on a route whose profile raised the
  body limit for uploads too: the broker checks it before anything of it reaches the API. A JSON
  body over 32 MiB is refused with 413 there (send a larger file as multipart on a route that
  takes it).
- **Checking JSON bodies costs the daemon memory.** What the broker can hold, times the runs in
  flight:
  - on routes at the default 1 MiB limit, at most 24 MiB for each run, and 128 MiB more if all
    16 of its calls are checked at once;
  - on a profile that raises a route, about 640 MiB for each run with the default total of
    256 MiB, and 1 GiB at most.

  The daemon's resident memory can stand at up to about twice these figures
  ([INTERNAL · where they come from →](capability-grants.md#large-uploads)).
- **E2B grants need `E2B_GUARD_URL`.** With a grant, the VM's one permitted connection goes to
  the <dfn>*guard*</dfn>, an address on the plimsoll server that checks each call, so the
  credential and the route checks stay outside the hostile VM. Without a grant, an E2B run has no
  <dfn>*egress*</dfn>: nothing leaves the VM.
- **The guard needs an address of its own, `PLIMSOLL_GUARD_ADDR`.** plimsolld serves the guard on
  a listener that answers the guard path (`/v1/e2b/guard`) and nothing else, never on the address
  callers use for the RPC procedures, `/healthz` and `/readyz`. Setting a guard URL without
  `PLIMSOLL_GUARD_ADDR` fails startup, and the public guard URL must reach that address,
  so a deployment with grants publishes two addresses: the guard to the provider's
  network, and the RPC address to its callers.
- **Serve nothing else on ports 80 and 443 of the guard's host name.** E2B's network rule names a
  host, never an address (E2B refuses an address, so `E2B_GUARD_URL` must use a name): it sends
  port 443 connections from code in a granted run to that name's own host, whatever address the
  code asked for, and lets the code reach port 80 of the same host.
- **The guard cannot sit behind an ordinary load balancer.** It only works in the daemon process
  that started the run: a run's guard credential lives in that process's memory, so a guard
  request sent to a second copy of the daemon is rejected as an unknown credential, even though it
  is valid. Running more than one copy needs a separate guard address for each daemon (a distinct
  hostname or path), not requests spread across the copies in turn.

## Running the daemon

- **`/readyz` reports configuration and reachable dependencies, not a working run.** For
  `docker` it checks the docker daemon and runtime it is configured to use. For `e2b` it
  checks settings only, and does not prove the API is reachable, the key is valid, or the
  guard can be reached: a green `/readyz` there means "configured", not "working". The proof of
  behavior is the startup `SmokeTest`, which runs once and creates a real microVM that costs
  money, so it deliberately does not run on `/readyz`, which anyone can poll without logging in.
  A red one says only `not ready`; why is in the daemon's log, since a poller without a login has
  no business reading host or image names.
- **A stop can take up to 10 minutes 30 seconds, so allow it that long.** A quiet plimsolld stops
  in about a second. After a stop signal (`SIGTERM`, Ctrl+C, or `SIGHUP` from a terminal that
  closed) it takes no new calls, and the runs in flight have 6 minutes 30 seconds to finish: the
  longest one run may take, 5 minutes, with its start and its cleanup (`SANDBOX_MAX_RUN_TIMEOUT`
  above 5 minutes adds its difference). A run still going then is ended, and it has 1 minute to
  remove its own sandbox. Then the provider has 3 minutes of its own to remove the sandboxes
  that are left. A start that is refused or stopped cleans up in those 3 minutes too; a refused
  one exits 1, with its reason in the log before the cleanup's lines, and a stopped one exits 0. On `docker`,
  a container whose removal failed three times is left as well, before the 3 minutes are up,
  unless it is an open session's. What the provider still holds when its time is up is named in
  the log, in the line that says its cleanup did not finish. After a refused start nothing
  tries a failed removal again, so on `openshell` the start can take the whole 3 minutes to
  end and still leave the sandbox it names.
- **A second stop signal ends the runs in flight; a third leaves their sandboxes.** From the
  second one on, plimsolld has 15 seconds in all to end the runs and remove every sandbox, since
  one try at a removal takes at most 10 seconds on `docker`, `e2b` and `dockercloud`. The callers
  of those runs get an error that says nothing about how far their code got. A third signal ends
  plimsolld at once and leaves its sandboxes running, and so does being killed; send `SIGTERM`,
  since a third Ctrl+C does not end a plimsolld that a script started in the background (`plimsolld &`). A
  closed terminal (`SIGHUP`) only ever asks for the first stop: it never counts as the second or
  third. Whatever runs plimsolld for you (a service manager, a container platform) has a limit of
  its own on a stop, often far shorter than 10 minutes: raise it, or have it send the second signal.
- **plimsolld goes on without a reader for its log.** When what reads its output has gone (the
  `tee` in `plimsolld | tee log`), it keeps serving and still stops as above, and the log lines it
  writes from then on are lost. A reader that is still there but has stopped reading is another
  matter: once the pipe is full, calls wait for it and so does the stop, and only a third stop
  signal, or a kill, ends plimsolld.
- **Some sandboxes a stopped daemon left end by themselves, others wait for a later plimsolld.** On
  `docker` and in `wslc`'s shared mode, a single run's container ends when the run's program does.
  E2B and Docker Cloud end a running sandbox at the time limit plimsolld gave it, and on
  `agentsandbox` the cluster deletes it 5 minutes after its run's time is up. These stay until a
  later plimsolld removes them: a `docker` container whose snippet never ends, since plimsolld
  itself kept the snippet's time limit; a `docker` container made for a session, open or waiting in
  the pool; every `openshell` sandbox; an `e2b` session that was suspended, even if it was resumed
  since; and a `wslc` run's own virtual machine, which only a plimsolld with the same run folder
  removes.
- **There is no single control point across several daemons.** Each daemon is configured
  and controlled on its own.
- **A restarted daemon forgets the sandboxes it was still removing.** When a sandbox's
  removal is not confirmed, the daemon keeps counting it against its capacity until it
  is gone. That count lives in the daemon's memory: after a restart, such a leftover is
  removed once the lifetime label it was started with has passed, but until then it does
  not count against the new process's limits. Several daemons may share one docker host,
  and a leftover names no daemon, so a restarted daemon cannot tell its own leftovers from
  another daemon's live sandboxes.
- **Nothing updates itself.** Updates are manual. What is <dfn>*pinned*</dfn>, fixed to one exact
  version, and what is not:
  - The QuickJS build is pinned by its SHA-256, and gVisor by a SHA-512 of its release recorded
    for each architecture the installer supports (x86_64 and aarch64); the installer refuses
    any other architecture. Code generators are pinned by `go.mod` `tool` directives and
    the gate's programs by `gate-tools.versions`.
  - Every base image the recipes build on is pinned by its <dfn>*digest*</dfn> (a hash of its
    content), but the packages they install are not: apk takes version ranges (`python3~3.14`)
    and apt the distribution's current release, so rebuilding an image can change its installed
    software.
  - Launch-time image digest pinning is opt-in through `SANDBOX_REQUIRE_PINNED_IMAGES=1`.

## The clients, the MCP server and the ship scan

- **The Go client reports a call canceled mid-connection as one that may have run.** A
  call whose context had already ended before it started is marked as never sent. One
  canceled while its connection was being made, with nothing written yet, comes back
  without that mark, so a session treats it as possibly run and takes no more calls.
- **The time limit `run_code` states is the adapter's, not the daemon's.** The MCP server offers AI
  models <dfn>*tools*</dfn>, named actions a model can call. Its `run_code` tool tells the
  model each call may run for `PLIMSOLL_TIMEOUT_MS` (50 seconds
  unless set), written when the server starts and before it has asked the daemon
  anything. A daemon whose own cap is shorter stops the code at that cap (the `wasm`
  provider stops it at 30 seconds), so set `PLIMSOLL_TIMEOUT_MS` no larger than the
  daemon's cap. It takes up to an hour, but the adapter waits 7 minutes for the daemon's answer:
  a run longer than about 5 minutes 50 seconds can end with no answer, as one that may have run.
- **The ship scan finds exact values and files, and unpacks nothing.** A file that is an
  archive, compressed, a picture, a PDF or encoded text is named as not read, and a set with
  a `refuse` entry refuses a call carrying one. A form it does not know (a value in hex, base64 in the
  middle of a file, a brotli stream) is searched as plain bytes and passes unseen. An
  operator who counted on it reading inside a zip unpacks the files before sending or
  scanning them
  ([INTERNAL · what it does not read →](ship-scan.md#what-it-does-not-read)).
