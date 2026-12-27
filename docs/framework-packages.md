# The CrewAI, LangChain, PydanticAI and Agent Framework packages: what they share

Four Python packages put plimsoll behind an agent framework's own tools:

| Package | What it adds |
|---|---|
| [`crewai-plimsoll`](../clients/python/crewai-plimsoll/README.md) | a code tool |
| [`langchain-plimsoll`](../clients/python/langchain-plimsoll/README.md) | a code tool, and a Deep Agents sandbox backend |
| [`pydantic-ai-plimsoll`](../clients/python/pydantic-ai-plimsoll/README.md) | a code tool, a workspace, and a shell tool in it |
| [`agent-framework-plimsoll`](../clients/python/agent-framework-plimsoll/README.md) | a code tool, a shell tool, and a file store beside it |

Each package's own page has its install line, its example and what only it does. This page holds what is the same in
all four. [Agent kits](agent-kits.md) compares every framework plimsoll plugs into.

## What you need

A running `plimsolld`, the plimsoll daemon, that the agent can reach ([getting started](getting-started.md)). Then,
by what you use:

- **The code tool** runs Python by default. On docker that needs a project image with `python3` in it
  (`SANDBOX_DOCKER_PROJECT_IMAGE=plimsoll/sandbox-python:latest`): on the default image every Python call comes back
  refused.
- **A backend, workspace or shell that keeps its files** runs in a session, one sandbox kept for many calls. It needs a
  provider with sessions ([which providers](sessions.md#which-providers)), and sessions are off until the daemon is
  started with `SANDBOX_MAX_SESSIONS` set (for example `SANDBOX_MAX_SESSIONS=4`).

## The floor, and no fallback

The <dfn>*floor*</dfn> is the weakest isolation tier you accept (`process`, `container`, `kernel` or `vm`, weakest
first: [isolation tiers](isolation-tiers.md)). There is no fallback: against a daemon that states a weaker tier, none of
your agent's code runs.

`CodeExecutor`, which every code tool runs through, requires the `kernel` tier by default (gVisor, a user-space kernel,
or a virtual machine). Against a daemon that states less, it refuses before any code is sent. Lowering the floor is a
choice you make in code: `CodeExecutor(client, minimum_isolation="container")`.

Each package's page says what the floor is for its sandbox kept in a session.

## What the code tool answers

The model passes code and optional input files. The CrewAI and LangChain tools offer it Python and JavaScript; the
PydanticAI and Agent Framework tools offer Python alone, unless you pass `languages=("python", "javascript")`. Each call runs in a fresh sandbox. It gets back
JSON: whether the code ran, the output, the exit code, whether anything was cut short or timed out, the isolation tier
the code ran behind, and the SHA-256 of the run's record.

| `ran` | What it means |
|---|---|
| `true` | The code ran. A non-zero exit code is an ordinary result. |
| `false` | None of the code ran. When plimsoll refused the call before handing it to a sandbox, `refused` gives the reason. With no `refused` field, `outcome` is `setup_failed`: the daemon took the run and the code's step never began, so a sandbox may have started on the daemon's machine. |
| `"unknown"` | The code may have run: there was an error, or the run ended without its report. It was not retried. |

## A checked record of every run

Each answer carries a [run record](run-records.md), the daemon's statement of what was sent, what came back and where it
ran. The client recomputes its digests before handing the result on.

## One web API, if you grant one

The code tool's code can call one web API, through a <dfn>*grant*</dfn>:
`CodeExecutor(client, grant_profile="lights", api_description=...)`, with a profile the operator configured on the daemon
and the description `plimsoll-specgen` wrote for it.

- The code can call that profile's routes, and nothing else, through plimsoll's broker, which adds the API's key outside
  the sandbox.
- JavaScript works on every provider that gives a project run a grant. Python works too on docker and openshell, through
  `import plimsoll_host`.
- The tool reads the daemon's answer when it is built, offers only the languages that can call the API there, and tells
  the model the routes. The model never names a profile.
- With `plimsoll_code_tool` (the PydanticAI and Agent Framework packages), pass `languages=("javascript",)` for a daemon
  on any other provider: the default, Python, is refused there when the tool is built.
- The code can do whatever an allowed route permits and read whatever it returns.

A sandbox kept in a session takes no grant: the Deep Agents backend, the PydanticAI workspace and `plimsoll_shell`, and
the Agent Framework shell. More: [capability grants](capability-grants.md#from-an-agent-kits-code-tool).

## Which errors may be retried

Every plimsoll error says whether anything ran: a refusal raised before any code was handed to the sandbox carries a
reason, and an error without one may have followed execution
([what comes back, and what it means](run-results.md)). `plimsoll_client.retry_on(error)` turns that into a rule for a
framework's automatic retry.

- **Yes** to `capacity` (the daemon was full or over a rate limit and turned the run away) and `environment` (the daemon
  or its token check could not be reached before anything was sent, or a session's sandbox could not be read back before
  the call). One `environment` cause, an image outside your software rule, fails the same way each time; a retry of it
  costs the policy's few attempts and runs nothing.
- **No** to `request`, `permission`, `protocol`, `unsupported` and `isolation`, since the same daemon answers them the
  same way.
- **No** to an error with no reason: the code may have run, and a second run could repeat what it did.
- **No** to every exception that is not plimsoll's (every plimsoll error is a `plimsoll_client.PlimsollError`).

## The labels plimsoll puts on a call

Where the framework has a place for data about a tool call that is not the model's text (a trace, a result's metadata),
the LangChain, PydanticAI and Agent Framework packages put these there. Each package's page says where. None holds the code or its output, and each value is
checked against the values plimsoll can state and left out if it does not match, so nothing the code printed can reach
them.

| Label | What it holds |
|---|---|
| `plimsoll_dispatched` | `yes`, `no` or `unknown`: whether the run reached the provider, or an error left that open |
| `plimsoll_refused` | the reason, when it did not |
| `plimsoll_outcome` | how the run ended: `completed`, `setup_failed`, `timed_out`, `protocol_error` or `runner_failed` |
| `plimsoll_isolation` | the tier the code ran behind |
| `plimsoll_isolation_qualification` | the sentence a provider states beside its tier, when it states one |
| `plimsoll_record_sha256` | the run record's digest, which the client checked |

## What is read before the model hears of a lost call

This applies to the two packages whose sandbox another worker can take over, the Deep Agents backend and the PydanticAI
workspace ([carrying a session on](sessions-takeover.md)). When a worker died in the
middle of a call, the next worker's model is told of that lost call before any tool call of its own runs, but for the
cases below. Until then the framework itself may still read files. Those reads go through plimsoll's file calls, and the
session itself sends nothing else while it recovers.

Where that worker's model is not told:

- **A sub-agent makes the first tool call.** The sub-agent's model is told instead.
- **A process ends too early.** For Deep Agents: between the tool result that tells of the lost call and the model
  reading it. For PydanticAI: after its model answered and before you kept that run's messages.
- **Another caller of the same Deep Agents session** (your own code, or another adapter given the session) makes a call
  before the model is told. Its calls are sent.
- **A PydanticAI agent given a backend without the `PlimsollWorkspace` capability.** Its reads are answered and its
  changes refused until you resolve the session.

Each package's page says more:
[Deep Agents](../clients/python/langchain-plimsoll/README.md) and
[PydanticAI](../clients/python/pydantic-ai-plimsoll/README.md).

- **So plimsoll starts nothing of the code in the sandbox before the model is told.** A command starts a shell, which
  could run something that code left behind for it. On E2B and OpenShell a fixed shell line that sources nothing of the
  guest's starts plimsoll's file helper, and OpenShell's makes the work folder again if it is gone.
- **That is a rule about what is sent, not a pause.** A Python cell interpreter the session keeps can still change files
  from a thread or a timer, and the rule is the Python client's, which the daemon does not enforce.

## What the packages are not

- **Not a hosted service.** You run `plimsolld` on your own machine or cluster, with a provider you pick: docker under
  gVisor, an E2B or Docker Cloud microVM, a Kubernetes agent-sandbox pod, and others
  ([isolation tiers](isolation-tiers.md)). A sandbox kept in a session needs a provider with sessions.
- **Not attestation.** A reported tier is the daemon's configuration and provider evidence plus a startup check, not
  hardware proof.

## Versions

Each package's version moves with plimsoll's releases, and each version requires the `plimsoll-client` release of the same
number, which holds the code. The names a package exports are plimsoll-client's own, gathered so an agent imports from
one place.

- **`pydantic-ai-plimsoll` and `agent-framework-plimsoll`** each install exactly the framework version they are tested
  with.
- **`crewai-plimsoll` and the tool of `langchain-plimsoll`** accept a range of framework versions. pip installs the newest
  release in the range, which may not have been tested with the package yet. Once a week, a run installs the newest one
  and runs the package's tests on it ([the workflow](../.github/workflows/newest-frameworks.yml)), and a failure is fixed
  in the next plimsoll release, not before it.

Each package's page names its versions.
