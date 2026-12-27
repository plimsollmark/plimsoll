# crewai-plimsoll

A CrewAI agent that writes and runs code needs a sandbox, and CrewAI no longer brings one. Its Code Interpreter tool
was removed after CVE-2026-2275: in CERT/CC's words, "The CrewAI CodeInterpreter tool falls back to SandboxPython when
it cannot reach Docker", which let an attacker who could steer the agent through a prompt injection run code outside the
intended Docker isolation
([CERT/CC VU#221883 (EXTERNAL · advisory ↗)](https://www.kb.cert.org/vuls/id/221883)). CrewAI's documentation now says
"Use a dedicated sandbox service"
([CrewAI docs (EXTERNAL · official docs ↗)](https://docs.crewai.com/en/tools/ai-ml/codeinterpretertool)).

This package is a CrewAI tool that runs an agent's code in plimsoll, a sandbox service you run yourself, and it has no
fallback: if the sandbox is weaker than you asked for, nothing runs.

## Install

```sh
pip install crewai-plimsoll
```

It needs a running `plimsolld`, the plimsoll daemon, reachable from the crew
([getting started (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/getting-started.md)).
The tool's default language is Python, which on docker needs a project image with `python3` in it
(`SANDBOX_DOCKER_PROJECT_IMAGE=plimsoll/sandbox-python:latest`): on the default image every Python call comes back
refused. CrewAI itself supports Python 3.10 to 3.13.

## Use

```python
from crewai import Agent
from crewai_plimsoll import Client, CodeExecutor, PlimsollCodeTool

executor = CodeExecutor(Client("https://plimsoll.internal:8746", token=TOKEN))
agent = Agent(
    role="Analyst",
    goal="Answer with numbers you computed",
    backstory="You check your arithmetic by running it.",
    tools=[PlimsollCodeTool(executor)],
)
```

The tool is named `plimsoll_run_code`. The agent passes it code (Python or JavaScript) and optional input files, and
gets back JSON with the output, the exit code, the isolation tier and the SHA-256 of the run's record. `ran` is `true`
(the code ran), `false` (none of it did) or `"unknown"` (the code may have run; it was not retried). Every field:
[what the code tool answers (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/framework-packages.md#what-the-code-tool-answers).

### What the model sees of a long output

CrewAI 1.15.47 keeps a tool answer longer than a quarter of the model's usable context window in a file and shows the model
only its first 2,000 characters. For a program's output that is where it hurts: the end, often where the error is, is the
part left out. So the tool sizes its whole answer to stay under that quarter, and CrewAI hands the model all of it:

- **Start and end kept, middle left out.** A stream too long for the room keeps its first and last characters, about half
  the room each. A field beside the facts says where the cut is: `"stdout_cut": {"at": 3100, "chars": 41234}` means 41,234
  characters were left out of `stdout` at position 3,100 of the text shown. `stderr_cut` is the same for `stderr`, and
  `truncated` is `true`. The text itself carries no marker, but for one last line when the
  program wrote more than the 64 KiB of a stream that plimsoll keeps: the end shown is then not the program's own end.
- **Short output whole.** When one stream is short (a one-line error, say), it is kept whole and the other gets the rest of
  the room.
- **Sized for the agent's model.** The tool registers a hook with CrewAI, once per process, that reads the window of the
  calling agent's model just before each call of this tool (it reads nothing for other tools and never blocks a call).
  With a model of 128,000 tokens, the room is far larger than `max_output_chars` (16,000 characters per stream), so
  nothing changes. For a model CrewAI does not know, a local one for example, CrewAI assumes 8,192 tokens, 85% of them
  usable, and the whole answer is kept to about 6,960 characters; state the real window with
  `LLM(..., context_window_size=...)` and the tool uses it. A model class of your own that states no window gets CrewAI's
  4,096 tokens, and 4,096 characters. Called outside an agent (`tool.run(...)` in your own code), the tool sizes for
  the 8,192-token assumption.
- **Characters, not tokens.** CrewAI counts a model with no token counter of its own as one token per four characters,
  and the tool sizes the same way. A model class that counts tokens itself (OpenAI's, Anthropic's, Gemini's) can count
  more for text that is not English, and then a long answer can still go to the file. What plimsoll states (`ran`,
  `exit_code`, `truncated`, `isolation`, `record_sha256`) comes before the output, so it is in the part shown even then.

`max_output_chars` keeps its meaning, a limit per stream, and it too keeps each stream's start and end.

## What it does, and what it refuses to do

- **Every call runs in a fresh sandbox.** Nothing a call writes or starts is there for the next one.
- **One web API, if you grant one.** `CodeExecutor(client, grant_profile="lights", api_description=...)` lets the tool's
  code call the routes your operator listed for that profile, and nothing else, with the API's key added outside the
  sandbox. The code can do whatever an allowed route permits and read whatever it returns
  ([how a grant works (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/framework-packages.md#one-web-api-if-you-grant-one)).
- **No fallback.** `CodeExecutor` requires the `kernel` isolation tier by default (gVisor, a user-space kernel, or a
  virtual machine). Against a daemon that states less, it refuses before any code is sent, and the refusal says nothing
  ran. `minimum_isolation="container"` lowers the floor. A test makes refused calls (the daemon down, below the floor
  and three other refusals) on Linux and fails if it sees the crew's process start another, change a file or run the
  call's code itself.
- **A checked record of every run.** The client recomputes the digests of the daemon's record before handing the result
  to the crew
  ([what a record says (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/framework-packages.md#a-checked-record-of-every-run)).
- **CrewAI's tool cache never answers for it.** A cached answer would carry no checked record, so the tool makes the cache
  miss for its name. A cache handler of your own that overrides `read` is not covered: keep `cache=False` for such a
  crew.

## What it is not

- **Not a hosted service, and not attestation.** You run `plimsolld` yourself, with a provider you pick. A reported tier
  is the daemon's configuration and provider evidence plus a startup check, not hardware proof
  ([what the packages are not (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/framework-packages.md#what-the-packages-are-not)).

## Versions

Each version requires the `plimsoll-client` release of the same number, which holds the tool's code
(`plimsoll_client.crewai`).

It accepts crewai from 1.15.47 up to, not including, 1.16, and was tested at 1.15.47 before it was released. pip
installs the newest release in that range, which may not have been tested with this package yet; a weekly run tests it
([how, and when a failure is fixed (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/blob/main/docs/framework-packages.md#versions)).
The range stops at 1.16 because the guard that keeps CrewAI's tool cache from answering for this tool was checked on
1.15. To install the version the tests ran on before the release: `pip install crewai-plimsoll crewai==1.15.47`.

Licensed under the Apache License 2.0. Source:
[plimsoll on GitHub (EXTERNAL · source repo ↗)](https://github.com/plimsollmark/plimsoll/tree/main/clients/python/crewai-plimsoll).
