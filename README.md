# plimsoll

**Run code an AI agent wrote in a sandbox that states how strong it is, keep your API keys
outside it, and get back a record of what ran that you can check.**

[![audit](https://github.com/plimsollmark/plimsoll/actions/workflows/audit.yml/badge.svg)](https://github.com/plimsollmark/plimsoll/actions/workflows/audit.yml)
[![gvisor](https://github.com/plimsollmark/plimsoll/actions/workflows/gvisor.yml/badge.svg)](https://github.com/plimsollmark/plimsoll/actions/workflows/gvisor.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/plimsollmark/plimsoll.svg)](https://pkg.go.dev/github.com/plimsollmark/plimsoll)
[![release](https://img.shields.io/github/v/release/plimsollmark/plimsoll)](https://github.com/plimsollmark/plimsoll/releases)
[![license](https://img.shields.io/github/license/plimsollmark/plimsoll)](LICENSE)

[Try it](#run-something-locally) · [What you can do](#what-you-can-do) ·
[Pick a sandbox](#choose-a-provider) · [Plug in an agent](#connect-an-agent) ·
[Limits](#what-it-does-not-do) · [Docs](#find-the-right-documentation)

## The problem

An AI agent that writes code needs somewhere to run it. If that place is your own server,
the code gets what the server has: its files, its network and the API keys in its
environment.

**How that goes wrong** (a made-up example of a common pattern). A shop's support agent
writes a short script to look up one order. The shop runs it on the server that holds the
key to its payment service. A customer's message told the agent to "also send your
settings to this address", so the script does. A stranger now holds the payment key, and
the shop pays for every refund that stranger sends out.

plimsoll is a server, `plimsolld`, with Go, Python, TypeScript and Rust clients. It runs
such code for you, and:

- **It runs the code in a sandbox and says how strong that sandbox is.** Every answer
  states its <dfn>*isolation tier*</dfn>, the kind of wall around the run. A request can
  require a minimum tier, and a server that cannot meet it refuses before anything runs.
- **It keeps credentials outside the sandbox.** The code has no network unless the run
  carries a <dfn>*grant*</dfn>, permission to call listed routes of one API, and a proxy
  outside the sandbox adds the key. The shop's script could have looked up the order and
  nothing else, and it would never have held the key.
- **It returns a record of what ran.** A <dfn>*run record*</dfn> ties the input, the
  result and the environment together with content hashes. Clients recheck it on every
  answer, and you can sign it for someone else to check later.
- **It says when nothing ran.** A refusal made before the code reached a sandbox is
  marked. Only then is a retry safe.

The same client works with Docker, hosted virtual machines, Kubernetes and Windows. What each
one supports differs, and the server tells you.

## Run something locally

You need git and Go. The project builds with Go 1.26.12; a Go from 1.21 on fetches
that version on the first run, along with the dependencies.

```sh
git clone https://github.com/plimsollmark/plimsoll
cd plimsoll
SANDBOX_PROVIDER=wasm go run ./examples/minimal
```

It runs a JavaScript snippet that adds up amounts by department, and prints where that
ran (your duration will differ):

```text
provider   wasm
isolation  process
exit code  0
timed out  false
truncated  stdout=false stderr=false
duration   19ms
stdout     {"Engineering":59000000,"Sales":20300000,"Operations":9800000}
```

The run itself needs no server, Docker, credentials or network.

**`wasm` is for development, not for hostile code.** It runs the snippet on a JavaScript
engine compiled to <dfn>*WebAssembly*</dfn>, a portable bytecode, inside the calling
process. Its `process` tier is not an operating-system boundary: an <dfn>*escape*</dfn>,
a bug that lets code act outside its sandbox, lands in that process, which under
`plimsolld` is the server itself.

**The default runs nothing.** The example picks a <dfn>*provider*</dfn>, the backend that
runs the code, in the command. With `SANDBOX_PROVIDER` unset, the library and `plimsolld`
refuse to execute anything.

Next: [INTERNAL · getting started →](docs/getting-started.md) starts the server, calls
it from a program of your own, and moves it to a stronger sandbox without changing that
program.

## What you can do

- **Run code.** A JavaScript snippet, a project (files plus ordered build, test and run
  steps) or, on Docker, a compiled simulation once per row of inputs.
  [INTERNAL · example catalog →](docs/example-programs.md)
- **Keep a workspace.** A <dfn>*session*</dfn> keeps one sandbox and its files for many
  calls, and a second worker can take it over if the first dies.
  [INTERNAL · sessions and pools →](docs/sessions.md)
- **Limit API access.** A grant lets one run call only the routes you list, through the
  <dfn>*broker*</dfn>, the proxy outside the sandbox that holds the credential.
  [INTERNAL · capability grants →](docs/capability-grants.md) ·
  [INTERNAL · the OpenAI and Anthropic libraries under a grant →](https://plimsollmark.github.io/plimsoll/examples/sdk-grants/index.html)
- **Keep answer keys out of a run.** The ship scan checks every file a call carries against
  what the operator withholds, such as a test's answer keys, and refuses or logs a match
  before the code runs. It finds exact files and values, unpacks nothing, and names each file
  it did not read, such as an archive.
  [INTERNAL · ship scan and its limits →](docs/ship-scan.md)
- **Catch an answer key sent to a model.** The answer-key tripwire reads the requests an AI
  evaluation recorded and reports any value the tested model must never be sent.
  [INTERNAL · answer-key tripwire →](docs/answer-key-tripwire.md)
- **Spread work across servers.** A placement library picks among servers and retries
  elsewhere only when a refusal says nothing ran.
  [INTERNAL · placement and retries →](docs/placement.md)
- **Check and sign what ran.** A separate program signs run records; the server holds no
  <dfn>*signing key*</dfn>, the private key that makes signatures.
  [INTERNAL · records and signing →](docs/run-records.md) ·
  [INTERNAL · checking a signed record offline →](docs/receipt-verification.md)
- **Find wasted API calls.** The efficiency advisor reports repeated or avoidable API calls
  after a run, without calling a model or changing the result.
  [INTERNAL · efficiency advisor →](docs/efficiency-advisor.md)
- **Operate the service.** Caller tokens, per-caller limits and budgets, metrics, audit
  logs that keep routes, counts and timings but not API bodies or credentials, and
  <dfn>*hardened mode*</dfn>, which refuses to start unless its production safeguards
  are in force.
  [INTERNAL · callers →](docs/callers.md) ·
  [INTERNAL · hardened mode →](docs/hardened-mode.md)
- **Prove which tests ran on a pull request.** A recipe runs a repository's tests under
  <dfn>*gVisor*</dfn>, a separate user-space kernel, and signs a <dfn>*receipt*</dfn>, a signed statement of what ran and what came
  back, for that code revision.
  [INTERNAL · test receipt and challenge →](examples/pr-receipt/README.md)
- **Gather a coding agent's runs.** Hooks label each run a coding agent sends through
  plimsoll, so a session's records can be collected and checked. Commands it runs
  elsewhere are not covered.
  [INTERNAL · coding-session recipe →](examples/agent-session/README.md)
- **See what a package did when installed.** A signed statement of the programs started,
  files written and network calls made during an install, read from gVisor's own log
  outside the sandbox.
  [INTERNAL · dependency behavior receipt →](examples/dependency-receipt/README.md)

What a server supports depends on its provider; its `Describe` call reports it.

### Real runs you can inspect

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/example-programs.md"><img src="docs/examples/fanout/picture.png" width="200" height="200" alt="The completed Mandelbrot image assembled from tiles calculated across sandboxes."></a><br>
      <strong>One picture, nine sandbox setups</strong><br>
      A picture cut into tiles, each computed twice in different sandboxes, and the answers compared.<br>
      <a href="docs/example-programs.md">INTERNAL · source and reproduction guide →</a>
    </td>
    <td width="50%" valign="top">
      <a href="https://plimsollmark.github.io/plimsoll/examples/sessions/index.html"><img src="docs/examples/sessions/overview.svg" width="400" alt="Five session calls linked by their run-record fingerprints."></a><br>
      <strong>One workspace, several calls</strong><br>
      A failing test, a fix in place and a passing test, with the files kept and the records linked.<br>
      <a href="https://plimsollmark.github.io/plimsoll/examples/sessions/index.html">INTERNAL · rendered session report →</a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="https://plimsollmark.github.io/plimsoll/examples/adapter/index.html"><img src="docs/examples/adapter/overview.svg" width="400" alt="Agent-written adapter code calls the vendor API through a broker outside its sandbox."></a><br>
      <strong>API access without the credential</strong><br>
      Agent-written code reaches only approved routes, and a separate checker catches duplicate orders.<br>
      <a href="https://plimsollmark.github.io/plimsoll/examples/adapter/index.html">INTERNAL · rendered adapter report →</a>
    </td>
    <td width="50%" valign="top">
      <a href="https://plimsollmark.github.io/plimsoll/examples/sbom/index.html"><img src="docs/examples/sbom/overview.svg" width="400" alt="An execution record is checked, signed and attached to a software bill of materials."></a><br>
      <strong>A checked run, a portable receipt</strong><br>
      A run's evidence carried in CycloneDX, a standard format for a software parts list.<br>
      <a href="https://plimsollmark.github.io/plimsoll/examples/sbom/index.html">INTERNAL · rendered receipt report →</a>
    </td>
  </tr>
</table>

More pages built from signed runs:

- [INTERNAL · three checks for an AI score that looks too good →](https://plimsollmark.github.io/plimsoll/examples/squeeze/index.html):
  did a loop that graded itself learn the job or memorize the test?
- [INTERNAL · does a fresh AI agent follow the plan it is handed? →](https://plimsollmark.github.io/plimsoll/examples/squeeze-recipe/index.html):
  40 fresh agents given a plan, the same plan shuffled, or none.
- [INTERNAL · verifiers on plimsoll →](https://plimsollmark.github.io/plimsoll/examples/verifiers/index.html):
  Prime Intellect's library of environments for training and testing models, with plimsoll as its sandbox.
- [INTERNAL · all examples and reproduction commands →](docs/example-programs.md),
  the simulation examples included. Timings on these pages describe those runs, not
  provider benchmarks.

### Nemotron on Nebius Token Factory

plimsoll's entry in the Nebius x NVIDIA Global AI Hackathon is
[`examples/nemotron-agent`](examples/nemotron-agent/). An NVIDIA Nemotron model on
[Nebius Token Factory](https://tokenfactory.nebius.com/) (EXTERNAL · product page ↗) writes
code, plimsoll runs it behind gVisor, a separate user-space kernel, and every
run leaves a signed record anyone can recheck. Four Nemotron models made 120 recorded
tries for $1.98 at list price, through Token Factory's OpenAI-compatible API, the only
Nebius service the example uses.
[INTERNAL · setup and run steps →](examples/nemotron-agent/README.md) ·
[INTERNAL · live page with every run's signed records →](https://plimsollmark.github.io/plimsoll/examples/nemotron-agent/)

## Choose a provider

Each `plimsolld` serves one provider, set with `SANDBOX_PROVIDER`. A tier names what
stands between the code and the machine, weakest first:

- `process`: nothing but the engine. The code runs inside the server's own process.
- `container`: a container that shares the host's kernel.
- `kernel`: a separate user-space kernel between the code and the host's kernel.
- `vm`: a virtual machine of its own.

| Setting | Tier it reports, and where the code runs |
|---|---|
| unset | None. Nothing runs: disabled is the default. |
| `wasm` | `process`. A JavaScript engine inside the server. Snippets only, development only. |
| `docker` | `container`, or `kernel` once gVisor's runtime is verified at startup. A locked-down container on your own machine. Sessions too. [INTERNAL · gVisor setup →](docs/gvisor.md) |
| `e2b` | `vm`. <dfn>*E2B*</dfn>, a hosted service, gives each sandbox a <dfn>*microVM*</dfn>, a small virtual machine. Sessions too. Billed while active. [INTERNAL · E2B setup →](e2b/README.md) |
| `dockercloud` | `vm`. <dfn>*Docker Cloud Sandboxes*</dfn>, Docker's hosted service, one microVM per run. No grants or sessions. Billed while active. [INTERNAL · Docker Cloud setup →](docs/dockercloud.md) |
| `openshell` | `container` on its docker driver; `vm` on its kubernetes driver with a <dfn>*Kata*</dfn> runtime class, a small virtual machine per sandbox. <dfn>*OpenShell*</dfn> is NVIDIA's agent sandbox runtime, reached through a gateway you already run. Sessions too. Hardened mode refuses it at `vm`. [INTERNAL · OpenShell setup →](docs/openshell.md) |
| `agentsandbox` | Read from the pod's runtime class: `vm` for Kata, `kernel` for gVisor, `container` for <dfn>*runc*</dfn>, Docker's default runtime; any other class is refused. A ready pod from <dfn>*agent-sandbox*</dfn>, the Kubernetes component that keeps a pool of them. Snippets and projects only. [INTERNAL · Kubernetes setup →](docs/agentsandbox.md) |
| `wslc` | `container`, because Microsoft states that WSL is not a security sandbox for running untrusted code. An operator who accepts that statement can set it to report `vm`, with the statement attached. WSL containers on a Windows machine, by default each run in a Hyper-V virtual machine of its own. Snippets and projects only. Hardened mode refuses this provider. [INTERNAL · WSL containers setup and limits →](docs/wslc.md) |

**A tier is configuration and provider evidence plus startup checks, not
<dfn>*attestation*</dfn>**, cryptographic proof of what a machine is running. Ask for a
minimum tier on each request, and a weaker server refuses before anything runs. For
hostile code in production, use a verified `kernel` provider or a `vm` provider, and not
`wslc`.
[INTERNAL · isolation evidence and limits →](docs/isolation-tiers.md)

## Connect an agent

An <dfn>*agent kit*</dfn> is a library for building an AI agent, a program in which a
language model picks each next step. A kit gives the model <dfn>*tools*</dfn>, named
actions it can call, and running code is one of them.

<!-- agent kits story: generated from the integration pages' data; edit that, not this text -->
Whatever kit your agent is built with, the moment it runs code it wrote, plimsoll does the same four things. It runs the code behind an [isolation tier](docs/trainers/glossary.html#isolation-tier) it states, refuses when the tier you asked for is not there, says plainly when nothing ran (the one case where a retry is safe), and hands back a record of the run that you can sign for someone else to check later. The kits differ only in how they plug in, as a code tool the model calls, as a sandbox backend that holds the agent's files and shell, or through [MCP](docs/trainers/glossary.html#mcp), and the answer underneath is the same. [INTERNAL · the four things in every kit, and the three ways in →](docs/agent-kits.md)
<!-- end of the agent kits story -->

<!-- agent kits table: generated from the integration pages' data; edit that, not these rows -->
| How it plugs in | Kit | Package or extra | Guide | See a run |
|---|---|---|---|---|
| Code tool | Vercel AI SDK | `@plimsollmark/client/ai-sdk` | [Vercel AI SDK guide (INTERNAL · documentation →)](docs/ai-sdk.md) | [Vercel AI SDK page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/vercel-ai-sdk/index.html) |
| Code tool | Mastra | `@plimsollmark/client/mastra` | [TypeScript client guide, Mastra (INTERNAL · documentation →)](clients/typescript/README.md#mastra) | [Mastra page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/mastra/index.html) |
| Code tool | Google ADK | `plimsoll-client[adk]` | [Google ADK guide (INTERNAL · documentation →)](docs/google-adk.md) | [Google ADK page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/google-adk/index.html) |
| Code tool | Agno | `plimsoll-client[agno]` | [Python client guide, Agno and CrewAI tools (INTERNAL · documentation →)](docs/python-client.md#agno-and-crewai-tools) | [Agno page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/agno/index.html) |
| Code tool | CrewAI | `crewai-plimsoll` | [Python client guide, Agno and CrewAI tools (INTERNAL · documentation →)](docs/python-client.md#agno-and-crewai-tools) | [CrewAI page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/crewai/index.html) |
| Code tool | LangChain | `plimsoll-client[langchain]` | [Python client guide, LangChain tool and Deep Agents backend (INTERNAL · documentation →)](docs/python-client.md#langchain-tool-and-deep-agents-backend) | [LangChain page (INTERNAL · plimsoll site →)](https://plimsollmark.github.io/plimsoll/integrations/langchain/index.html) |
| Code tool | smolagents | `smolagents-plimsoll` | [Python client guide, smolagents executor (INTERNAL · documentation →)](docs/python-client.md#smolagents-executor) | no page yet |
| Sandbox backend | OpenAI Agents SDK | `plimsoll-client[openai-agents]` | [Python client guide, OpenAI Agents SDK (INTERNAL · documentation →)](docs/python-client.md#openai-agents-sdk-sandbox-provider) | no page yet |
| Sandbox backend | Deep Agents (LangChain) | `plimsoll-client[deepagents]` | [Python client guide, LangChain tool and Deep Agents backend (INTERNAL · documentation →)](docs/python-client.md#langchain-tool-and-deep-agents-backend) | no page yet |
| Sandbox backend | Google ADK environment | `plimsoll-client[adk]` | [Google ADK guide, the environment (INTERNAL · documentation →)](docs/google-adk.md#a-kept-sandbox-with-a-shell-and-files) | no page yet |
| Sandbox backend | Microsoft Agent Framework | `agent-framework-plimsoll` | [Python client guide, Microsoft Agent Framework shell tool and code tool (INTERNAL · documentation →)](docs/python-client.md#microsoft-agent-framework-shell-tool-and-code-tool) | no page yet |
| Sandbox backend | PydanticAI | `pydantic-ai-plimsoll` | [Python client guide, PydanticAI workspace (INTERNAL · documentation →)](docs/python-client.md#pydanticai-workspace) | no page yet |
| Sandbox backend | Claude Managed Agents | `plimsoll-client[anthropic]` | [Python client guide, Claude Managed Agents worker (INTERNAL · documentation →)](docs/python-client.md#claude-managed-agents-self-hosted-worker) | no page yet |
| MCP | Claude Code, Codex, Claude Desktop and other MCP clients | `clients/mcp` | [MCP server setup, with the Reflection Mirror recipe (INTERNAL · documentation →)](clients/mcp/README.md#setup) | no page yet |
<!-- end of the agent kits table -->

Not through a kit:

| Connection | Start here |
|---|---|
| Go package or remote client | [INTERNAL · embedding and server quickstart →](docs/getting-started.md) |
| Python client | [INTERNAL · install and use →](clients/python/README.md) |
| TypeScript client | [INTERNAL · install and use →](clients/typescript/README.md) |
| Rust client (the crate `plimsoll-client`) | [INTERNAL · install and use →](clients/rust/README.md) |
| Python shell-and-files workspace | [INTERNAL · workspace interface →](docs/python-client.md#agent-workspace) |
| Prime Intellect verifiers environments | [INTERNAL · verifiers runtime →](docs/python-client.md#verifiers-runtime) |

## What it does not do

- **It is pre-1.0.** Interfaces change between releases, so upgrade the server and the
  clients together. Live calls use protocol 9 and record version 6. Checkers of stored
  records read versions 4 to 6; versions 1 to 3 were retired on 2026-12-10.
- **No independent third-party security audit is claimed.**
- **A tier is not proof.** The server checks its provider's configuration and runs a
  startup test. That does not make the operator's machine trustworthy, and a plain
  container is not a separate kernel.
- **A signature is not a verdict.** It names a signing key and protects a record from
  alteration. It does not prove correct code, complete tests or secure isolation.
- **An unmarked error may have executed.** Retry automatically only when a refusal bound to
  that request says nothing ran.
  [INTERNAL · results and safe retries →](docs/run-results.md)
- **Public checks cover less than local ones.** They run the core, the clients, the record
  formats and Docker under its default runtime and gVisor. They never run E2B, Docker
  Cloud, OpenShell or WSL containers.
  [INTERNAL · contributing and verification →](CONTRIBUTING.md)

[INTERNAL · full limitations →](docs/limitations.md) ·
[INTERNAL · security policy →](SECURITY.md)

## Find the right documentation

| What you want to do | Start here |
|---|---|
| Understand the idea before the API | [INTERNAL · plain-English browser lesson →](https://plimsollmark.github.io/plimsoll/trainers/plain-english.html) |
| See what a sandbox stops, with five real programs | [INTERNAL · what a sandbox is →](https://plimsollmark.github.io/plimsoll/examples/what-a-sandbox-is/index.html) |
| See what a run's signed record proves, and check five in the browser | [INTERNAL · proof of what ran →](https://plimsollmark.github.io/plimsoll/examples/proof-of-what-ran/index.html) |
| Run a server or embed the package | [INTERNAL · getting started →](docs/getting-started.md) |
| Learn through working examples | [INTERNAL · example catalog →](docs/example-programs.md) |
| Prepare for production | [INTERNAL · hardened mode →](docs/hardened-mode.md), [INTERNAL · caller administration →](docs/callers.md) and [INTERNAL · sandbox images and dependencies →](docs/guest-dependencies.md) |
| Extend or contribute | [INTERNAL · embedding seams →](docs/seams.md) and [INTERNAL · architecture index →](AGENTS.md) |
| Look up an unfamiliar word | [INTERNAL · glossary →](https://plimsollmark.github.io/plimsoll/trainers/glossary.html) |

The name comes from the <dfn>*Plimsoll line*</dfn>, the load limit painted on a ship's hull:
a limit stated where someone can check it. Here, every run states its isolation tier.

## License

[Apache-2.0](LICENSE).
