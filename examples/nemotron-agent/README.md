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

## What a batch may spend

A batch (`-suite`) runs many sessions on your key, so it needs `-budget`, a limit in dollars:

```sh
NEBIUS_API_KEY=... go run ./examples/nemotron-agent -suite examples/nemotron-agent/suite/tasks.json -budget 2
```

Before each session the program adds up what the batch has spent, a worst-case reserve for
each session still running, and one for the new session. If that passes the limit, the new
session waits until a running one ends. If it would not fit even with nothing else running, it
is not started; the batch then says how many were left out and exits 1.

- **A model with no known price is refused** before anything runs, because its cost cannot be
  counted. The program knows the list prices (read October 27, 2026) of its four default models.
  For any other model, or a changed price, state it in dollars per million prompt and completion
  tokens: `-price-per-million some/model=0.30,0.90`. The batch prints the prices it counts with
  and the reserve before its first session, and refuses a price for a model it does not run.
- **A new batch makes a folder of its own** under `tmp`, named by the time, and prints it. To go
  on with an earlier one, name its folder with `-suite-out`. What every earlier session cost
  counts, those that ended in an error included, at the prices this run uses. Ctrl-C, or closing
  the terminal, ends the batch with a row for each session it had running. A program that was
  killed leaves none, so their cost is not counted. Two batches cannot use one folder at once.
- **If the results cannot be saved**, no further session starts. The batch lets the running ones
  end, says how many dollars the file is missing, and exits 1.
- **The page shows the dollars the batch counted**, as saved in `results.json`. `-render` never
  works them out again at other prices.
- **A request whose tokens are not known** is counted at the most it can have used: a dropped
  connection, a server error (HTTP 5xx), an answer that leaves out the prompt count, the completion
  count or the total, or gives one as zero. Where a provider leaves reasoning tokens out of the
  completion count, they are taken from the total; tokens left out of the total too are not
  counted. Any other error answer (HTTP 3xx or 4xx) is counted as free, even one that states tokens.
- **The reserve** is `-token-cap` (400,000 tokens, at most 10 million) at the dearer price, plus
  one more request. A session costs at most that, unless a dropped connection or a server error
  is retried, or one prompt alone is longer than the cap. It is this program's
  arithmetic, not a limit at the provider; set one there too if it offers one.

A single task (`-task`) has no spending limit beyond `-max-turns`, so `-budget` and `-token-cap`
are refused without `-suite`.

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
