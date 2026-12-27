# plimsoll-client for Python

A Python client for `plimsolld`, the plimsoll sandbox daemon: it sends the daemon code you do not trust (an AI agent's,
say) and checks what comes back. It runs JavaScript snippets, multi-file projects and compiled simulators (module runs),
opens sessions, and makes every check the Go client in
[client/](https://github.com/plimsollmark/plimsoll/tree/main/client/) makes on the answers. It needs Python 3.10 or
later and one package beyond the standard library,
[h11 (EXTERNAL · official docs ↗)](https://h11.readthedocs.io/en/latest/).

This page is the start: install, the first call and five common jobs. Every option, adapter, check and error is in
[the reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md).

## Install

From PyPI ([plimsoll-client (EXTERNAL · package index ↗)](https://pypi.org/project/plimsoll-client/)):

```sh
pip install plimsoll-client
```

Or from a checkout of this repository: `pip install ./clients/python`.

The distribution is `plimsoll-client`; the import package is `plimsoll_client`.

Either install brings h11 with it (`h11>=0.16.0`, the release that fixed h11's one security advisory, CVE-2025-43859).
The client reads a daemon's answers with it, and checks it before the first request
([how the client talks to the daemon (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#how-it-talks-to-the-daemon)).

## Use

This runs on the daemon that
[docs/getting-started.md](https://github.com/plimsollmark/plimsoll/blob/main/docs/getting-started.md) starts
(`SANDBOX_PROVIDER=wasm`, JavaScript snippets at the `process` tier). For `token`, put the one
`go run ./cmd/plimsoll-clients create -file clients.json -id tutorial -token-stdout` printed in its step 2: a caller
created that way gets the `code:run` scope, which is all these calls need.

```python
from plimsoll_client import Client

c = Client("http://127.0.0.1:8746", token="...")  # the token needs the code:run scope
info = c.describe()
print(info.provider, info.isolation)

r = c.run_javascript("console.log(6*7)", timeout=10.0, minimum_isolation="process")
print(r.exit_code, r.stdout_text, r.record.sha256)
```

A non-zero `exit_code` is a normal result: the guest's code failed. `minimum_isolation` is the floor, the weakest tier
the request accepts: `process`, `container`, `kernel` or `vm`, weakest first. A tier is the daemon's configuration and
provider evidence plus a startup smoke test, never runtime attestation (cryptographic proof of what a machine runs).
`r.record` is the run record, the daemon's statement of the run. Before you see an answer the client has checked its
protocol number, that it carries this request's own ID, that its tier meets your floor, that the record's digests are
those of what was sent and received, and, in a session, that the record follows the one before it.

A plain `http` address works for a local daemon only: for any other host the client refuses it unless you pass
`insecure_http=True`, since your token and your code would cross the network unencrypted.

## Five common jobs

The jobs below need a daemon that runs projects, and some need sessions. The WASM daemon above runs snippets only and
refuses them before anything runs. Start the daemon with `SANDBOX_PROVIDER=docker` (getting started, step 5, "Change the
tier, not the program"), with sessions on (`SANDBOX_MAX_SESSIONS=4`; they are off by default), and for Python with
`python3` in the project image (`SANDBOX_DOCKER_PROJECT_IMAGE=plimsoll/sandbox-python:latest`).

### Run a project

```python
p = c.run_project(
    files={"main.js": "console.log(require('./lib.js'))", "lib.js": "module.exports = 42"},
    steps=["node main.js"],
    artifacts=[],
    minimum_isolation="container",
)
print(p.outcome, [s.stdout_text for s in p.steps])
```

Files are text, and nothing is installed when a run starts: a program can import what the daemon's image holds
([guest dependencies (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/guest-dependencies.md)).
To hand over one piece of Python or JavaScript and get a checked result, `CodeExecutor` builds the project for you, with
a floor of `kernel` unless you set another and a budget of 30 seconds:

```python
from plimsoll_client import Client
from plimsoll_client.execution import CodeExecutor

executor = CodeExecutor(Client("http://127.0.0.1:8746"))
result = executor.execute_code("print(sum([1, 2, 3]))", language="python")
print(result.steps[0].stdout_text)
```

On docker under runc, the `container` tier, that call is refused until the daemon runs gVisor.
`CodeExecutor(client, minimum_isolation="container")` lowers the floor, which is for development on your own code only.

More:
[CodeExecutor (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#a-bounded-code-call-codeexecutor).

### Keep one sandbox for many calls

```python
with c.open_session(minimum_isolation="container") as s:
    s.run_javascript("require('fs').writeFileSync('/tmp/a', '1')")
    s.run_javascript("console.log(require('fs').readFileSync('/tmp/a', 'utf8'))")
    # Cells run in an interpreter the session keeps alive, so state survives calls.
    s.run_cell("import csv\nrows = list(csv.reader(open('data.csv')))", files={"data.csv": "a,b\n1,2\n"})
    print(s.run_cell("len(rows)").stdout_text)  # 2: the last expression is printed
summary = s.close()  # the call count and the last record's digest; closing again is harmless
```

A *session* keeps its files between calls, and no process but the interpreter its cells run in. It is one trust domain:
a service that runs many users' code gives each user (and each conversation or job) a session of their own
([who may share a session (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/sessions.md#who-may-share-a-session)).

More:
[cells and their options (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#projects-sessions-and-cells),
[a cap per user (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#one-owner-per-user),
[async and canceling (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#async-and-canceling),
and
[taking a session over from another process (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#carrying-a-session-on-from-another-process).

### Give an agent framework a sandbox

| Framework | Install | Section |
|---|---|---|
| Google ADK | `pip install 'plimsoll-client[adk]'` | [below](#google-adk-executor-and-environment) |
| Agno | `pip install 'plimsoll-client[agno]'` | [below](#agno-and-crewai-tools) |
| CrewAI | `pip install crewai-plimsoll` | [below](#agno-and-crewai-tools) |
| LangChain, LangGraph | `pip install 'plimsoll-client[langchain]'` | [below](#langchain-tool-and-deep-agents-backend) |
| Deep Agents | `pip install 'plimsoll-client[deepagents]'` | [below](#langchain-tool-and-deep-agents-backend) |
| Microsoft Agent Framework | `pip install agent-framework-plimsoll` | [below](#microsoft-agent-framework-shell-tool-and-code-tool) |
| smolagents | `pip install smolagents-plimsoll` | [below](#smolagents-executor) |
| PydanticAI | `pip install pydantic-ai-plimsoll pydantic-ai-harness` | [below](#pydanticai-workspace) |
| Claude Managed Agents | `pip install 'plimsoll-client[anthropic]'` | [below](#claude-managed-agents-self-hosted-worker) |
| OpenAI Agents SDK | `pip install 'plimsoll-client[openai-agents]'` | [below](#openai-agents-sdk-sandbox-provider) |
| verifiers | `pip install 'plimsoll-client[verifiers]'` | [below](#verifiers-runtime) |

Each adapter is imported only when used, so the client itself requires no framework. The sandbox has no network unless a
call carries a grant, which lets a code tool's code call one web API
([a grant (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#a-grant-the-tools-code-calls-one-web-api)).

### Give an agent a shell and files

`Workspace` puts a shell, files and search over one session. See [Agent workspace](#agent-workspace).

### Tell whether it ran, and retry safely

A failed call raises a `PlimsollError`, and `err.not_dispatched` answers the question that decides a retry:

- **Set** (`capacity`, `isolation` and so on): nothing ran. Sending the same request again cannot run it twice.
- **`None`**: the run may have executed, whatever the class or code. It is never a safe automatic retry of a request
  that is not idempotent.

Some errors of a `Workspace` call and of a checkpoint store are not a `PlimsollError`, so catch them by name. `WorkspaceCallError`: the daemon answered a
`Workspace` call with a result the workspace cannot use, and the code may have run; `err.result` says how it ended.
`CheckpointStoreError`: your checkpoint store could not be written; `err.sent` says whether the call had been sent.

`retry_on(err)` is the rule to give a framework's automatic retry: true only for `capacity` and `environment`, the two
reasons where another try may pass. Every class and its meaning:
[what each error means (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#what-each-error-means).
What the client verifies on each answer:
[what the client checks (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#what-the-client-checks).

## Google ADK executor and environment

`plimsoll_client.adk.PlimsollCodeExecutor` runs each Python block the model writes in a new sandbox.
`PlimsollEnvironment` is a kept sandbox with a shell and files, behind ADK's own `EnvironmentToolset`; register
`PlimsollEnvironmentGuard` with it, which stops the agent after a call that may have run without an answer. Both require
the `kernel` tier by default.
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#google-adk-executor-and-environment)
and
[the Google ADK guide (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/google-adk.md).

## Agno and CrewAI tools

One code tool, `plimsoll_run_code`, for each: `plimsoll_client.agno.PlimsollTools(executor)` and
`plimsoll_client.crewai.PlimsollCodeTool(executor)`, both over a `CodeExecutor`. Every call is a fresh sandbox. The
answer's `ran` is `true`, `false` or `"unknown"` (the code may have run; it is not retried).
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#agno-and-crewai-tools);
the CrewAI package has
[its page (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/crewai-plimsoll).
Recorded calls you can replay:
[Agno: see a run, INTERNAL · plimsoll site →](https://plimsollmark.github.io/plimsoll/integrations/agno/index.html) and
[CrewAI: see a run, INTERNAL · plimsoll site →](https://plimsollmark.github.io/plimsoll/integrations/crewai/index.html).

## LangChain tool and Deep Agents backend

`plimsoll_client.langchain.PlimsollCodeTool(executor)` is the same tool for LangChain and LangGraph.
`plimsoll_client.deepagents.PlimsollSandbox` is a Deep Agents backend over one session; it needs `python3` in the
sandbox. Give `RetryPolicy` or `ToolRetryMiddleware` the rule `retry_on`: the frameworks' own default rules retry a call
that may already have run.
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#langchain-tool-and-deep-agents-backend);
the package has
[its page (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/langchain-plimsoll).
Recorded calls you can replay:
[LangChain: see a run, INTERNAL · plimsoll site →](https://plimsollmark.github.io/plimsoll/integrations/langchain/index.html).

## Microsoft Agent Framework shell tool and code tool

`plimsoll_client.agent_framework` has a shell tool and a file store over one session, and a code tool. The shell tool
asks nobody to approve a command by default (`approval_mode="never_require"`), where Microsoft's own shell tools do.
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#microsoft-agent-framework-shell-tool-and-code-tool);
the package has
[its page (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/agent-framework-plimsoll).

## smolagents executor

`plimsoll_client.smolagents.PlimsollExecutor` runs each step of a `CodeAgent` as one cell of a session. Build the agent
with `code_agent`, so that a failure of the sandbox stops the run.
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#smolagents-executor);
the package has
[its page (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/smolagents-plimsoll).

## PydanticAI workspace

`plimsoll_client.pydantic_ai.PlimsollWorkspace` makes one session the run's workspace, for PydanticAI's `FileSystem`
tools, and adds `plimsoll_shell`. PydanticAI's own `Coder` and `Shell` add no shell tool on it, with no error saying so.
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#pydanticai-workspace);
the package has
[its page (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/pydantic-ai-plimsoll).

## Agent workspace

```python
from plimsoll_client import Client, Workspace

client = Client("http://127.0.0.1:8080")  # a daemon whose project image carries python3
with Workspace(client.open_session(minimum_isolation="kernel")) as w:
    w.write("src/app.py", "print('hello')\n")
    out = w.exec("cd src && python3 app.py")
    print(out.exit_code, out.stdout_text, out.cwd)  # 0 hello /work/src
    print(w.grep("print", "src"))                    # src/app.py:1:print('hello')
    w.edit("src/app.py", "hello", "goodbye")
    snapshot = w.persist()                           # a tar of the tree, to hydrate elsewhere
```

File operations are calls of the session, carried out by plimsoll's helper as the sandbox's own user: one each, but two
for `edit` and several for a read past 8 MiB, a write past 4 MiB or a listing of a very large folder. `grep`, `persist` and `hydrate` run a program in the
sandbox. Every call has a run record. In a confined workspace (the default) a path names a file in the work directory, and a symbolic
link is followed only while it stays inside it. **On OpenShell a confined workspace follows a link that points out of
the work directory**, to whatever the sandbox's user may reach there.

Commands are project calls, and every step is one of the module's fixed scripts: the command and
every argument travel as files in the work directory beside the state folder `.plimsoll-shell`
(names that begin `.plimsoll-shell.` and end in digits only an earlier call of the same command can
know, and none when it has an environment or a stdin), which the daemon writes before the step runs
and the step removes, with any that a command whose step never ran left there. Nothing an agent writes becomes a step. The shell's working directory and its exported
variables persist between commands through two files in the state folder (`cwd`, `env`), which
the step writes only after going into the folder and checking that it is the guest's own folder,
not a symbolic link: code in the sandbox that makes it a link gets the link removed and a fresh
folder (the saved directory and exports lost), and one that puts anything else there gets the
command refused with exit 125, so no call writes through it. The state folder and every name
beside it that begins `.plimsoll-shell.` are plimsoll's: refused as paths by name, and left out of
`persist` and of a listing or search that starts at the work directory. One that starts above it (at `/`,
with `confined=False`) or at a link that leads back to it shows them. Files persist as in any session. What does not
persist: a process a command leaves running (the session's sweep ends it with the call), and `exit` in a command ends the step before its state is
saved. Output limits are the daemon's, reported by the truncation flags on the outcome. Paths are
resolved against the work directory, not the shell's current directory; an absolute path inside
the work directory is accepted, and `root` is the work directory as the session's open stated it.

Reads, writes, size limits, what a write proves, `persist` and `hydrate`, and the errors:
[Reference (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#agent-workspace).

## Claude Managed Agents, self-hosted worker

`plimsoll_client.anthropic_worker.PlimsollTools` serves a self-hosted worker's six tools (`bash`, `read`, `write`,
`edit`, `glob`, `grep`) from a plimsoll session instead of the worker's host. The environment key stays on the worker
host. Memory stores are not supported.
[Reference, with an example (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#claude-managed-agents-self-hosted-worker).

## OpenAI Agents SDK, sandbox provider

`plimsoll_client.openai_sandbox.PlimsollSandboxClient` is a sandbox provider for the SDK's `SandboxAgent`. It gives no
PTY and no exposed ports.
[Reference, with an example (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#openai-agents-sdk-sandbox-provider).

## verifiers runtime

`plimsoll_client.verifiers_runtime.PlimsollBackend` is a runtime plugin for verifiers, Prime Intellect's library of
reinforcement-learning environments. No network in any phase, and one image, the daemon's.
[Reference, with its config (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#verifiers-runtime).

## Answer-key tripwire and canary run

`python3 -m plimsoll_client.tripwire` looks for a test's answers in the requests an AI evaluation sent to the model it
tests, offline, with no daemon and the standard library only. Exit 0 means it found nothing and read every entry; exit 3
means it found nothing but some entry was not read, or there was nothing to read.
[The commands and exit codes (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#answer-key-tripwire-and-canary-run),
and
[what it does not check (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/answer-key-tripwire.md).

## Limits and tests

Project files are text only, an HTTP/1.0 server or proxy in front of the daemon is refused, and this client checks
records but does not sign or store them:
[limits (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#limits).
How the client is tested, and the runnable programs in
[examples/ (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/examples):
[tests (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/python-client.md#tests).
