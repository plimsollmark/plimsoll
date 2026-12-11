# Contributing

Thanks for looking. Two things to know before you spend time on a change.

**Do not report security vulnerabilities here.** See [SECURITY.md](SECURITY.md) for
private disclosure through GitHub Security Advisories.

**CI runs the gate on your pull request, and you should still run it locally.** The
gate is the project's full check, `make audit`. In CI:

- The [audit workflow](.github/workflows/audit.yml) runs `make audit`: build, vet,
  race tests, golangci-lint, `buf lint` plus a check that the generated code still
  matches its source, and <dfn>*govulncheck*</dfn>, Go's vulnerability scanner.
- Its other jobs start at the same time as `audit`, each on its own runner.
- Its `clients` job runs `make clients-suite`: `npm ci` in
  `clients/typescript`, then the Python and TypeScript Go test packages in
  required mode. A green check means the Python client, the TypeScript client
  and its add-ons ran, and none of the selected Go tests skipped; a missing
  runtime or dependency fails the job.
- Its `rust` job runs `make rust-suite`: the Rust client (`clients/rust`) on the toolchain
  its `rust-toolchain.toml` names, with rustfmt, clippy, the crate's outside-package checks and
  its tests, the live ones against a daemon the suite starts on 127.0.0.1 (no docker, nothing
  billed). It downloads its packages from crates.io, by the checksums `Cargo.lock` holds.
- Its `capsule` job runs `make capsule-suite`: the capsule example
  (`examples/capsule`, its own Go module, outside the root build) is vetted and
  race-tested with the capsule project's Python reference verifier installed from the
  example's lockfile, which names each package's exact version and content hash, so
  the public capsule page's checks run on every push. A missing verifier or a skipped
  test fails the job.
- Its `sbom` job runs `make sbom-suite`: the
  [INTERNAL · CycloneDX example guide →](examples/sbom/README.md), outside the root build,
  is vetted and race-tested against the published evidence and embedded schemas
  offline. CycloneDX is a standard for bills of materials (parts lists); this
  example converts signed execution records into that format. No sandbox or
  paid service is used; a skipped test fails the job. Run this additional target
  locally when changing the example or its published outputs.
- Its `mcp` job runs `make mcp-suite`: the server that lets AI assistants run
  code through plimsoll (`clients/mcp`, its own Go module, outside the root build) is vetted,
  linted and race-tested, through the real RPC handler with stand-in backends and the built
  program over its standard input and output, then scanned with govulncheck.
  A skipped test fails the job.
- Its `docker` jobs run the two parts of `make docker-suite`, `docker-go-suite` and
  `docker-py-suite`, each as a job of its own
  ([docker-suite workflow](.github/workflows/docker-suite.yml)) with the images
  prepared, so the docker,
  <dfn>*seccomp*</dfn>, <dfn>*broker*</dfn> and smoke tests, which need a real docker
  daemon, and the Python client's checks that run real docker sandboxes (its agent
  workspace, its verifiers runtime, its Deep Agents, Agent Framework, smolagents, PydanticAI and Google ADK
  environment adapters, and its example programs), run on every push to `main` and every pull request under
  <dfn>*runc*</dfn>, docker's default runtime. A push to another branch runs nothing
  until it has a pull request. Seccomp
  is the kernel feature that limits which requests a process may make to the kernel;
  the broker is the part of plimsoll that makes API calls for sandboxed code. Each
  part is in required mode: a missing image or a skipped test fails its job rather
  than passing quietly.
  The same suite also runs the small programs plimsoll sends into sandboxes it does not
  run itself (on a Kubernetes cluster, and on the services described below): their startup
  checks, and the relay that carries a sandbox's permitted API calls out. Those sandboxes
  are reached only by live tests, so here each program runs in docker's locked-down
  container instead, and a test fails the gate when one is sent with no docker test that
  runs it.
- The same suite also runs under <dfn>*runsc*</dfn>, the runtime of
  <dfn>*gVisor*</dfn> (a stand-in kernel that runs as an ordinary program), in the
  [gvisor workflow](.github/workflows/gvisor.yml), through the same job definition.
- Once a week, on no pull request, the
  [newest-frameworks workflow](.github/workflows/newest-frameworks.yml) runs the CrewAI and LangChain suites on each
  framework's newest release inside the range its package accepts
  ([docs/releasing.md](docs/releasing.md#the-client-packages)).

Race tests run in the plain audit job, and the `docker-go-suite` jobs run their
isolation tests under the race detector too. The `clients` and `docker-py-suite`
jobs run without it.
Locally, `make audit DOCKER=1` runs each docker test once: its race pass leaves the
docker suite's tests to `make docker-suite`.

The docker-suite jobs run on the hosted runners' classic image store, where docker
states no software identity, so there the identity tests check only that a required
software rule is refused. The half that compares the identity with the one docker
itself reports for the image needs the containerd image store and Docker Engine 28.1 or later
([docs/placement.md](docs/placement.md)). The runners have neither, so that half runs
only in a local `make audit DOCKER=1` on a machine that has both.

What CI does not run is <dfn>*E2B*</dfn>, a hosted service that runs each sandbox in a
<dfn>*microVM*</dfn> (a small virtual machine made for one run). That suite needs a
live paid account, and no automated run in this project is permitted to spend money,
so no CI run checks that a microVM denies <dfn>*egress*</dfn> (network traffic
leaving it). If your change touches the E2B <dfn>*provider*</dfn>, the backend that
runs code on E2B, run the live suite locally and paste the result into the pull
request.

The maintainer still runs the full gate by hand before merging, so expect merges to be
slower than on a project where the automated checks are the whole story.

## The gate

One command, and it must pass:

```sh
make audit
```

That runs build, vet, race tests, golangci-lint, `buf lint` plus a check that the
generated code still matches its source, and `govulncheck`. Run it before you open a
pull request and paste the result into the description.

Run `make clients-suite` to install the TypeScript client's npm dependencies and require
the Python, TypeScript client and add-on suites locally, as CI does.

It refuses to start unless buf, golangci-lint and govulncheck are the exact versions
in [gate-tools.versions](gate-tools.versions), because those three are not Go
dependencies and nothing else fixes their versions. `make tools` installs exactly
those versions into Go's bin directory (`GOBIN`, or `bin` under `go env GOPATH`) and
then runs the comparison, which `make tools-check` also runs on its own. That
directory has to come first on your PATH: a different copy found earlier wins, and
the check says so and names the directory. If your run reports a mismatch, that is
the gate working: a lint result from a different linter is not the same result.

The suites that need real infrastructure (a docker daemon, a paid cloud account) are
opt-in:

```sh
make docker-images                   # pull node:22-alpine, build the four plimsoll/sandbox images
make audit DOCKER=1                  # adds the docker suite; skips are failures
E2B_API_KEY=... make audit E2B=1     # adds the live E2B microVM suite; a missing key or a skip fails
DOCKER_SBX_TOKEN=... DOCKER_SBX_USERNAME=... SANDBOX_DOCKERCLOUD_API_URL=... \
  SANDBOX_DOCKERCLOUD_IMAGE=... make audit DOCKERCLOUD=1  # adds the live Docker Cloud Sandboxes suite
SANDBOX_OPENSHELL_GATEWAY_URL=... make audit OPENSHELL=1  # adds the live OpenShell suite (plus its other SANDBOX_OPENSHELL_* settings)
```

The E2B and <dfn>*Docker Cloud Sandboxes*</dfn> (Docker's hosted microVM service)
suites create billable microVMs, so the ordinary targets strip both credentials from
the environment and no CI job runs either suite. Every paid test also skips unless the
flag only its make target sets is `1` (`E2B_LIVE_REQUIRED`, `E2B_GUARD_LIVE_REQUIRED`,
`E2B_SESSION_LIVE`, `DOCKERCLOUD_LIVE_REQUIRED`), so a key in your shell does not make a
plain `go test ./...` spend. The <dfn>*OpenShell*</dfn> suite
(NVIDIA's agent sandbox runtime) is free but needs a running OpenShell gateway, so no CI
job runs it either; its settings are in [docs/openshell.md](docs/openshell.md).

`make help` lists individual targets. The docker suite needs all five images `make
docker-images` produces: `node:22-alpine` for snippets, `plimsoll/sandbox` for
projects, and the `-python`, `-sim` and `-wasm-cc` images derived from it. Without them
those tests skip in an ordinary `make audit` and fail under `make audit DOCKER=1`.
Run the gate as a non-root user: two runner tests skip as root, because they check
that a project step cannot open the runner's descriptors and memory, and root can open
any process's.

Generated code in `gen/` is committed, and the gate checks that it still matches its
source. If you touch `proto/`, run `make generate` and commit the result, or the gate
fails.

## What this project is

A <dfn>*trusted computing base*</dfn> (TCB) for running untrusted code written by AI agents:
code that has to be correct for a security promise to hold. That shapes what gets
merged more than style preferences do.

- **All executed code is hostile.** Every change is read that way.
- **Dependencies are close to non-negotiable.** The direct dependency set is
  <dfn>*Connect*</dfn> (the RPC library the daemon and its Go client use),
  <dfn>*protobuf*</dfn> (the message format of those RPCs), <dfn>*wazero*</dfn> (a Go
  library that runs the `wasm` provider's JavaScript engine inside the daemon), and
  `golang.org/x/net`. A pull request adding a dependency needs to argue why the TCB
  should grow. `github.com/fastschema/qjs` is permanently banned: its `MemoryLimit` is
  a no-op (setting it limits nothing), which is the story this project started from.
- **Never weaken a boundary for convenience.** Network, filesystem, and capability
  restrictions on every provider are load-bearing.
- **Telemetry is metadata-only by construction.** Telemetry here is what plimsoll
  records about runs. `CallTrace` (each run's list of the calls its code made through
  its <dfn>*grant*</dfn>, the permission to call listed routes of one API) and
  everything derived from it carry route templates (the allowed route patterns, such
  as `/orders/*`), counts, timings, and trusted labels. A change that makes it
  possible for a raw path, query, body, or credential to enter that stream will be
  rejected regardless of how useful the data would be. See
  [docs/efficiency-advisor.md](docs/efficiency-advisor.md).
- **Advice never changes a run.** The efficiency advisor's analysis runs after
  <dfn>*dispatch*</dfn> (the moment a request is handed to the provider to run), over a
  result that is already final. It must not gate <dfn>*admission*</dfn>, the daemon's
  capacity check just before a run starts, and must not alter exit codes, output, or
  isolation, or slow a run down.
- **No backward compatibility.** This is pre-1.0. Prefer a clean break and a deleted
  field over code kept only for old callers: a compatibility shim, a deprecated alias,
  or a branch where nil means the old behavior.

## Style

Match the surrounding code. `golangci-lint` settles the rest, and it must report zero
issues.

Two conventions worth stating because they are easy to get wrong:

- A non-zero exit code is a **normal result**, not a Go `error`. Errors are for typed
  failures before dispatch, context cancellation, and infrastructure failures that
  match none of those types. Do not turn a failed user program into an `error`.
- Never describe the `wasm` provider as an OS or VM boundary. It runs inside the
  daemon's own process, so it is at the `process` <dfn>*isolation tier*</dfn>, the
  weakest of the four levels of isolation strength (`process`, `container`, `kernel`,
  `vm`). This applies to code comments, docs, and error strings alike.

## Pull requests

Small and single-purpose. Explain what the change does to the <dfn>*threat
model*</dfn>, the attackers and attacks plimsoll is designed to hold out against, even
if the answer is "nothing". Include the `make audit` result. If a change affects an
isolation boundary, a capability grant, or the telemetry surface, say so explicitly
in the description rather than leaving it to be discovered in review.
