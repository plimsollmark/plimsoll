# Module identity and versions

## The module path

The module path is `github.com/plimsollmark/plimsoll`. The GitHub organization
`plimsollmark` was registered on 2026-09-09, so the name cannot be taken by someone
else and used to serve a substitute module.

That changed how the name is protected, not just what it is. The path used to be a
private module path under `.localhost`, a top-level domain reserved by an internet
standard (an RFC), which means it could never resolve publicly: no registration, no
ownership, and nothing to keep renewed. The public path swapped that built-in
guarantee for one that rests on holding an account. It is the right trade for a module people are meant to `go get`,
but it is a weaker kind of guarantee, and it is only as good as the organization
staying registered and its owning account staying secure.

## Resolution and checksums

Outside a Go workspace (`go mod tidy`, `go mod vendor`, Docker builds), Go fetches
this module's versions from `proxy.golang.org`, the public module proxy, and checks
them against `sum.golang.org`, the public checksum database, like any other public
module. There is nothing to configure.

## Why public releases start at v0.2.0

Versions v0.1.0 through v0.1.7 were tagged on this module before publication and
resolve only from a local file proxy; the code they name is not this code. A module version
is global and immutable, so those numbers are spent: reusing one publicly would mean
one version string naming two different artifacts, and any consumer holding the older
hash would hit a checksum mismatch. The first public tag is therefore numbered above
the whole retired line.

## Which number a changed Go interface takes

While the module is 0.x, a release that changes an exported Go interface takes a new minor number, never a
patch, and its notes name the change. Go's [module reference](https://go.dev/ref/mod#versions) keeps patch numbers for a
change that "does not affect the module's public interface", and says that `v0.2.0` "may not be compatible with `v0.1.0`".

## Why there is no checksum exemption

While consumers still required a pre-publication v0.1.x, this module had to be
exempted from `sum.golang.org` (a `GONOSUMDB` entry): a checksum lookup for a version
with no public tag behind it returns `not found`, so enforcing verification would
have made every `go mod tidy` fail for no real reason. The exemption was always
temporary.

It was removed on 2026-09-10, once every consumer required v0.2.0. `sum.golang.org`
now holds v0.2.0 (entry 62818162 in its transparency log, a public record that can
only be appended to) and verifies every later fetch against the hash it recorded, which is what replaces the guarantee the `.localhost`
path gave for free. Re-adding the exemption would leave this module, whose job is
running hostile code, as the one dependency in a consumer's graph that nothing
cross-checks. If a future pre-publication tag ever needs the file proxy again, scope
the exemption to that work and remove it with the tag.

## The client packages

The TypeScript client (`@plimsollmark/client` on npm) and the Python client
(`plimsoll-client` on PyPI, first uploaded at 0.19.0 on 2026-10-05) carry the version of
the plimsoll release they ship in, without the `v`. `TestClientVersionsAgree` in
`clients/typescript` fails when `package.json`, its lockfile, `pyproject.toml`, the
Python client's `_version.py`, each adapter package's version and the client version it requires, and the Rust crate's
`Cargo.toml` and `Cargo.lock` disagree, so a release sets all of them before its tag.

The npm package is published by
[publish-npm.yml](../.github/workflows/publish-npm.yml) when a GitHub release is
published, from the commit the release tag names, so the package and the tagged source
are the same code. It uses npm's trusted publishing: npm accepts the workflow's
short-lived GitHub identity token, so no npm access token exists to store or expire, and
npm attaches a <dfn>*provenance*</dfn> statement, a signed record naming the repository,
commit and workflow run that built the package. Its
checks match the Python workflow's (the release's tag is `v` plus the client's version,
and `clients/typescript` is the same as at that tag). One job runs the compiler and packs
the package; a second job, the only one holding the identity token, publishes that packed
file after checking its SHA-256.

npm's side is a trusted publisher on the package (owner `plimsollmark`, repository
`plimsoll`, workflow `publish-npm.yml`, environment `npm`). Its allowed actions must include
`npm publish`: npm always allows a trusted publisher `npm stage publish`, which waits for a
maintainer's approval, and the workflow publishes directly. npm expires a trusted
publisher whose first publish has not succeeded within 2 days, so add it shortly before
the first release that uses it. Once a publish has gone through it, npm recommends setting
the package's publishing access to "Require two-factor authentication and disallow
tokens", which leaves trusted publishing working.

The Python client is published by
[publish-python.yml](../.github/workflows/publish-python.yml) when a GitHub release is
published. It uses PyPI's trusted publishing: PyPI accepts the workflow's short-lived
GitHub identity token, so no PyPI password or API token exists to store, and PyPI records
which repository and workflow run uploaded each file. The workflow publishes only a tagged version: the
release's tag must be `v` plus the client's version, and `clients/python` must be the same
as at that tag. A release made before the workflow existed is published by running the
workflow by hand on `main`.

The CrewAI package `crewai-plimsoll` (clients/python/crewai-plimsoll, which gives a CrewAI agent a function that runs code in plimsoll) carries the same version and requires
the `plimsoll-client` of the same number. It is published by its own workflow,
[publish-crewai.yml](../.github/workflows/publish-crewai.yml), with the same checks, and its PyPI trusted publisher
names that workflow. A project's trusted-publishing token covers only the projects of the publisher its workflow
matched, so sharing `publish-python.yml` left this package's uploads refused.

The LangChain package `langchain-plimsoll` (clients/python/langchain-plimsoll, which gives a LangChain agent a function that
runs code in plimsoll, and a Deep Agents agent one sandbox kept for its whole run) works the same way: the same version, the
`plimsoll-client` of the same number, and its own workflow, [publish-langchain.yml](../.github/workflows/publish-langchain.yml),
which its PyPI trusted publisher names.

The Microsoft Agent Framework package `agent-framework-plimsoll` (clients/python/agent-framework-plimsoll, which gives an
Agent Framework agent a shell in one plimsoll sandbox kept for its conversation, and a function that runs code in
plimsoll) works the same way: the same version, the `plimsoll-client` of the same number, and its own workflow,
[publish-agent-framework.yml](../.github/workflows/publish-agent-framework.yml), which its PyPI trusted publisher names
(environment `pypi`, as the others). It also requires one exact version of `agent-framework-tools`, the Agent Framework
package that holds its shell support, which is a beta released about weekly, so each release checks the newest beta
first: its framework suite runs against that version, and a test fails when the package and the suite's lock name
different ones.

The smolagents package `smolagents-plimsoll` (clients/python/smolagents-plimsoll, which runs the Python a smolagents
`CodeAgent` writes in one plimsoll sandbox kept for the agent's run) works the same way: the same version, the
`plimsoll-client` of the same number, and its own workflow,
[publish-smolagents.yml](../.github/workflows/publish-smolagents.yml), which its PyPI trusted publisher names
(environment `pypi`, as the others). It requires exactly the smolagents its suite is locked to (`smolagents==1.26.0`),
and its framework suite holds the SHA-256 of the source of each part of smolagents the executor's final-answer protocol
is copied from, so requiring a newer smolagents starts with that suite: a smolagents that changed any of them
fails it. One test, `TestAdaptersPinTheVersionTheirLockInstalls`, fails when a framework package under
`clients/python/*-plimsoll` declares a framework version other than exactly the one its suite's lock file installs, with
two exceptions. `crewai-plimsoll` and `langchain-plimsoll` accept a range, so a user's project can take the framework's
patch releases without waiting for a plimsoll release: from the locked version up to, not including, the next minor
release (`crewai>=1.15.47,<1.16`, `langchain-core>=1.9.2,<1.10`). The same test fails when the range starts anywhere but
the locked version, ends anywhere but the next minor release, or has no end. Raising either lock moves the range with it.

What is newer than the lock inside a range is not tested before a release. Every Monday the
[newest-frameworks workflow](../.github/workflows/newest-frameworks.yml) installs each framework's newest release inside its
range and runs the same suite on it, and fails when the suite fails, when a case is skipped or none runs, when pip settles
on another version, or when the newest release of all is outside the range. Its one report is the failed run. Before a
release, look at its last run; `make py-newest py-newest-suite py-newest-range` is the same run by hand, and since it
installs packages without hashes and runs their code, it belongs in a throwaway container or machine that holds no
credentials. GitHub disables a scheduled workflow in a public repository after 60 days with no repository activity, and
sends a scheduled run's notification to whoever last changed the schedule line.

The same workflow has a job for h11, the HTTP/1.1 library the Python client reads every answer with and its one
dependency (`h11>=0.16.0`: 0.16.0 is the oldest release it accepts, so a user's install takes the newest). The gate runs
the client's suite on one h11 release, named with its hashes in `clients/python/gate-requirements.txt` (`make py-client`
builds the environment, and `make py-vuln`, part of `make audit`, fails when the package index lists a security advisory
for that release). The weekly job runs the raw-answer cases, through the reader and through the transport, on the newest
h11 release and fails when the newest is another release than the one named there, so a new release is read and adopted
on purpose instead of met by surprise; `make py-newest-h11 py-newest-h11-suite py-newest-h11-locked` is the same run by
hand, with the same caution.

The PydanticAI package `pydantic-ai-plimsoll` (clients/python/pydantic-ai-plimsoll, which gives a PydanticAI agent
the files of one plimsoll sandbox kept for its conversation, a shell in that sandbox, and a function that runs code in
plimsoll) works the same way: the same version, the `plimsoll-client` of the same number, and its own workflow,
[publish-pydantic-ai.yml](../.github/workflows/publish-pydantic-ai.yml), which its PyPI trusted publisher names
(environment `pypi`, as the others). It requires one exact version of `pydantic-ai-slim`, because PydanticAI's guide
says new or stricter rules for workspace backends may come in minor releases, so each release checks the newest
PydanticAI first: PydanticAI's conformance suite runs against that version in real docker sandboxes
(`TestPydanticAIDocker`), with every rule it skips compared with the list the package does not promise, and a test
fails when the package and the suite's lock name different versions.

## The Rust crate

The Rust client is the crate `plimsoll-client` in `clients/rust` (the name was free on
crates.io on 2026-12-06), published from v0.33.0 on by
[publish-crate.yml](../.github/workflows/publish-crate.yml). It carries the version of the
release it ships in, without the `v`, as the other clients do: a release sets it in
`Cargo.toml` and runs `cargo update --offline -w` in `clients/rust` so `Cargo.lock` names the
new version (every cargo command of the suite passes `--locked`, which refuses a lock file
that names another). `TestClientVersionsAgree` checks both, and fails on a `publish = false`
line. `check-deps.sh` reads the version from `Cargo.toml`; the README's dependency line names
the release line (`version = "0.38"`) and is updated with each new minor version. docs.rs builds the documentation with the `tls`
feature (`[package.metadata.docs.rs]` in `Cargo.toml`). `make rust-suite` is the crate's whole suite (rustfmt, clippy with every
warning an error, `cargo audit` and `cargo deny`, the tests with a live daemon over http and
https, and the shared cases judged by `go test ./clients/rust`); it needs the
toolchain version `clients/rust/rust-toolchain.toml` names. It runs in the maintainer's gate and in CI, as the
`rust` job of [audit.yml](../.github/workflows/audit.yml) (read-only, no secret; it downloads the packages
`Cargo.lock` lists from crates.io, by checksum, and installs `cargo-audit` and `cargo-deny` at the versions
`clients/rust/check-deps.sh` names).

**Pushing that job needs the maintainer's `workflow`-scope login.** GitHub refuses a push that adds or changes a
file under `.github/workflows/` unless the token carries the `workflow` scope, so the release that first
publishes the `rust` job (and `publish-crate.yml`) runs `gh auth refresh -h github.com -s workflow` first, an
interactive step only the maintainer can take, and the job's first run is read on the pushed commit before the
release is tagged.

Before a release, check what would ship: `cargo package --locked` in `clients/rust` (what the
workflow's first job runs) packs only `src/`, `Cargo.toml`, `README.md` and `LICENSE` (the
`include` list; the tests read the repository's shared test files, so they run
from a checkout and not from the package) and builds the package.

**The first version is published once by hand.** crates.io's trusted publishing is added
to a crate that already exists: its documentation lists as a prerequisite that "your crate
must already be published to crates.io (initial publish requires an API token)", and a
proposal to allow trusted publishing of a first version was still only a proposal on
2026-11-21. So the first release does this, in a terminal that is not a workflow:

1. On crates.io, create an API token with the scope `publish-new`, limited to the crate name
   `plimsoll-client`, expiring in a day.
2. `cargo login` and paste the token at its prompt (never in a command line, a file in the
   repository or a repository secret), then, in `clients/rust` at the release's tagged
   commit, `cargo publish --locked`, then `cargo logout`, and revoke the token on crates.io.
3. In the crate's Settings, Trusted Publishing, add a GitHub publisher: owner `plimsollmark`,
   repository `plimsoll`, workflow `publish-crate.yml`, environment `crates` (create that
   environment in the repository's settings, with a required reviewer if wanted). Turn on
   "Require trusted publishing" for the crate once a publish has gone through it.

Every later version is published by the workflow when a GitHub release is published: its
first job checks that the crate's version is the release's tag and that `clients/rust` is the
tag's, and that `publish = false` is gone; its second job, the only one holding the identity
token, exchanges it with `rust-lang/crates-io-auth-action` for a token that expires in 30
minutes and runs `cargo publish --locked`. The crate has no dependency in its default build,
so no third-party code runs beside that token (`clients/rust/check-deps.sh` enforces it).

Sources: crates.io's [trusted publishing documentation](https://crates.io/docs/trusted-publishing)
(its source: [the page](https://github.com/rust-lang/crates.io/blob/main/svelte/src/routes/docs/trusted-publishing/%2Bpage.svelte)),
[rust-lang/crates-io-auth-action](https://github.com/rust-lang/crates-io-auth-action), and the
[proposal to allow a first version](https://internals.rust-lang.org/t/pre-pre-rfc-allow-trusted-publishing-of-first-version-on-crates-io/24829).

## Freezing the record vectors at a release

A <dfn>*run record*</dfn> (the daemon's signed statement of what it ran and where, which
comes back with every result) is worth keeping only if it can be checked later, so every
record version a release has written stays readable until a dated decision retires it
(AGENTS.md, the one exception to no backward compatibility; versions 1 to 3 were retired on
2026-12-10), and each is tied to what its own release produced. The first
release that writes a new record version freezes its vectors: copy that release's
`record/testdata/golden.json` to `record/testdata/published/<tag>-golden.json` and a
bundle it wrote to `attest/testdata/published/<tag>-<name>/`, with the public key that
signed it, and run
`go test ./record ./attest`: `TestPublishedVectors` requires a frozen vector for every
published version below the live one. Until then the
live version's only vector is `golden.json`, which changes with the encoding.
