# A Nemotron coding agent whose every run is signed

`go run ./examples/nemotron-agent` gives an NVIDIA Nemotron model on
[Nebius Token Factory](https://tokenfactory.nebius.com/) (EXTERNAL · product page ↗) a
task and one tool, `run_code`, which runs code in a plimsoll session behind gVisor. The
model writes code, the code runs, the real output goes back to the model, and it fixes and
reruns until it answers. Every run leaves a signed run record, and the page the program
writes shows the conversation, each run with its record, and the verifier's verdict on the
bundle beside it.

What this proves: which code ran, what came back, in which sandbox at which tier, in what
order, signed by a key the daemon never held, and checkable offline by anyone with the
public key. What it does not prove: that the guest's output is true, or anything about
hardware (the tier is configuration and provider evidence plus the daemon's startup checks).

## Run it

From the repository root, with docker and gVisor (`runsc`) installed and the images from
`make docker-images`:

```sh
NEBIUS_API_KEY=... go run ./examples/nemotron-agent -task "Write and test a function that ..."
```

The key is read from the environment and never written. Flags: `-model` (default
`nvidia/Nemotron-3_5-Lightning`), `-base` (the OpenAI-compatible API,
`https://api.tokenfactory.nebius.com/v1`), `-runtime` (`runsc` or `runc`), `-image` (the
session image, default `plimsoll/sandbox-python:latest`), `-max-turns` (8), `-daemon` (a
running plimsolld to use instead of starting one, its token in `PLIMSOLL_TOKEN`), `-out`.

It writes `docs/examples/nemotron-agent/index.html` and, beside it, `bundle.jsonl` (the
signed records), `harness.pub` (the public key) and `transcript.json`. Check the bundle:

```sh
go run ./cmd/plimsoll-attest verify -pub docs/examples/nemotron-agent/harness.pub docs/examples/nemotron-agent/bundle.jsonl
```

## What the model is given

The model sees the task and the tool's description; after each run it sees the exit code,
stdout and stderr (8 KiB each at most), whether the run timed out, and the SHA-256 of the
signed record. The system prompt asks it to run its code, read the output, and never claim a
result it did not run. The page states nothing about a run on the model's say-so: every
number comes from the daemon's answer, checked by the client and signed.

## How a batch is graded

`-suite examples/nemotron-agent/suite/tasks.json` gives every task to several models. When
the agent has finished, one more run in its session calls the function it left behind with
each hidden case's arguments and prints what came back. That run shares an interpreter with
the agent's code, so its output is treated as the agent's word: the cell is not given the
expected answers, and the program compares the returned values with them outside the sandbox
(`judge` in `suite.go`). Code that prints a result line of its own needs every right answer
in it to pass, and a second line refuses the grade.

Two rules to know when reading a grade:

- `True` is not an answer where 1 is expected, nor 1 where `True` is. The published batch's
  grader took `True` for 1.
- What the cell prints is the agent's word. Whether a call left its input unchanged, and that an
  exception was Python's `ValueError` and not a class of the agent's own with that name, are not
  checked outside the sandbox.

The published batch (`docs/examples/nemotron-agent/batch`, October 2026) was graded by an
earlier cell that compared inside the interpreter and printed its count. In each of its 120
grading runs the output holds exactly one score line, for the task's full number of cases,
and no agent's code names the line's marker or the grader's function.

## Tests

`go test ./examples/nemotron-agent` runs the loop against a scripted model and an in-memory
daemon with sessions, and verifies the bundle the program wrote, then refuses it with one
byte of a response changed. It spends nothing and needs no key.

## Verify in the browser

The page carries the same verification compiled to WebAssembly (`verifier/`, built by
`make nemotron-verifier` into `docs/examples/nemotron-agent/verify.wasm.gz`, about 3.7 MB,
decompressed in the page). Its two buttons verify the bundle beside the page and verify a
copy with one byte of a response changed, which is refused. The bundle and the key never
leave the browser.
