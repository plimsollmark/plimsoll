# E2B sessions

How one hosted machine is kept for many calls, what its template needs, and what is billed
for it. The guide to start from is [sessions.md](sessions.md).

Words this page uses, each linked to its plain definition (INTERNAL · trainer site →):
[E2B](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#e2b),
[session](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#session),
[provider](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#provider),
[cell](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#cell),
[grant](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#grant),
[broker](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#broker),
[not dispatched](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#dispatch),
[guest](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#guest),
[gVisor](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#gvisor),
[tool](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#tool).

- [The template](#the-template)
- [Making the machine safe before any code runs](#making-the-machine-safe-before-any-code-runs)
- [How plimsoll's own programs run](#how-plimsolls-own-programs-run)
- [Suspend and read-back](#suspend-and-read-back)
- [Grants](#grants)
- [Time, crashes and the plan](#time-crashes-and-the-plan)
- [The tests](#the-tests)

## The template

An E2B session is one E2B sandbox, booted from the configured template, kept for the
session. **It needs a template whose node is v22.14.0 or later** (v23.7.0 or later in the
23 line, or any v24): plimsoll's own programs in the session start with node's
`--disable-sigusr1` option, so the session's code cannot open their debugger (the part of
node that runs whatever code it is sent to it) with a signal, and an older node refuses
the option. E2B's own `base` template carried node v20.9.0 when a live check read it on
2026-11-20; on a template whose node is that old a session is refused at its open as
unsupported, marked as never run, in words that name the version needed, before any of the
session's code runs; when
the daemon's startup check has already read the version, no sandbox is made for the
refused open. Single runs, which start none of plimsoll's own programs inside the machine,
work on `base`. **It also needs a node outside `/usr/local`.** E2B's template build leaves
`/usr/local` and everything in it writable by every user in the machine (measured on
2026-11-20, on `base` and on a template built from plimsoll's recipe), and node's own
images and `base` keep node there, so the session's code could replace it. plimsoll's own
programs in an E2B session therefore look for `node`, `sh`, `setpriv` and `python3` only in
`/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`; on a template with no node there (`base` is
one) a session is refused at its open as unsupported, marked as never run, in words that
say so.
[e2b/README.md](../e2b/README.md) builds a template that serves both single runs and
sessions, with node 24 (and a copy of it in `/usr/bin`), util-linux's `setpriv` and
`python3`.

## Making the machine safe before any code runs

E2B's base template gives its default user `sudo` without a password and leaves
root reachable, so before any of the session's code runs, the open makes the machine one
where that code cannot become root:

- **The code runs as a user no account has.** Every call's code runs as uid and gid
  61000, which the template's account files must not name (the open refuses one that
  does), through util-linux's `setpriv` with the kernel's no-new-privileges flag set, under
  which no setuid program, `sudo` and `su` included, can raise its privileges. The
  open also locks the template's empty passwords, stops and masks its ssh server, refuses
  the machine if anything still listens on port 22, and then proves from inside, as that
  user, that `sudo`, `su` and an ssh login to root all fail, and that E2B's agent inside
  the machine, through which plimsoll's own programs run as root, refuses that user a
  process start and a reset of its access token at every address the machine has (or
  listens at none of them). A template whose `setpriv` is not util-linux's is refused at
  open (BusyBox's cannot change user).
  These checks close the ways to root a user of the machine is given. They do not cover a
  flaw in the guest kernel E2B boots: plimsoll loads no system-call filter in an E2B machine,
  as it does in a docker container, and does not read that kernel's settings. The virtual
  machine stays the boundary either way.
- **The session's code cannot write `/usr/local`.** E2B's template build ends by making
  `/usr/local` and everything in it writable by every user in the machine (mode 777, the
  permission setting that lets any user write a file or a folder), and programs that run
  as root live and look there: E2B's own helper programs are in `/usr/local/bin`, and the
  system's usual search path (the list of folders a program's name is looked up in)
  starts with `/usr/local`. Code that could replace such a program could make itself root
  in its machine. So the open, as root and before any of the session's code runs, takes
  the write permission for each file's group and for every other user off every file and
  folder under `/usr/local` (the reverse of E2B's step; a link is left as it is, since the
  folder that holds a link decides whether it can be replaced). Then a process dropped
  exactly as the session's code is asks the kernel, for each of those and for every folder
  above `/usr/local`, whether it may write it. If it may write any, because the template
  made something there that a permission change cannot close (a file owned by the
  session's uid, a mount that ignores permissions), the session is refused at its open as
  unsupported, marked as never run, in words that name the first such path. The session's
  code still reads and runs everything there (node, the TypeScript tools of plimsoll's
  recipe); what it can no longer do is install into it (`npm install -g`, a `pip install`
  that writes there): install into `/work` instead. What it costs per open, measured
  2026-11-20 on containers of plimsoll's recipe image with its 4,605 files and folders
  under `/usr/local`: about 70 ms where a permission change is written in place (28 ms
  for the changes, 40 to 90 ms for the check), and 4.4 to 5.2 s on a fresh container under
  docker's ordinary runtime, whose storage copies each file whole the first time its
  permissions change (0.5 to 0.8 s under gVisor). E2B's own time is not measured yet: the
  open reports it, and the paid live suite logs it. plimsoll's own
  programs still never look in `/usr/local` (below), so they do not rest on this alone.
  A single run is not a session and is left as E2B builds it: its code runs as E2B's own
  default user, `user`, which can write `/usr/local`, and its machine is deleted after it.
- **A program the session writes can be started.** An E2B session's work folder `/work` is
  on the machine's own disk, which carries no no-execute mark (the mark that makes the
  kernel refuse to start any file stored in a folder, as on a docker session's `/work`),
  so a program the session builds or writes there can be started. Measured 2026-11-20 on a
  template built from plimsoll's recipe: as the session's user, a program copied into
  `/work` and a shell script written there both ran. plimsoll's recipe carries no Rust or C
  toolchain (the compilers and build tools for those languages), so such builds need a
  template of the operator's own that has one, and plimsoll has not measured such a build.

## How plimsoll's own programs run

- **plimsoll's own programs run as root.** The process lister, the sweep after every call
  and the check of each relay's identity run as root through the agent E2B runs
  inside each machine, out of reach of the session's code. The sweep spares every
  process the machine had when the session opened (its system services, E2B's agent included;
  the open refuses a listing with a process already running as the session's user) and
  the interpreters the session keeps, kills the rest, and skips kernel threads. It reads the
  session's folders to measure them, whatever their mode, and changes nothing in them.
- **plimsoll's own programs start where the session's files cannot reach them.** On
  E2B the work folder `/work` carries no no-execute mark (a mark on a folder that stops
  the kernel from running or loading any file in it), so a program that goes looking for
  a file to load could find one the session's code put there. So every program of
  plimsoll's in the machine (the open, the stager, the process lister, the sweep, the
  identity check, the relays, the artifact reader, the interpreter launcher, and the
  `setpriv` that drops to the session's user) is started three ways. It starts in `/`,
  which the session's user cannot write, so a library folder a template names
  relatively (`lib` rather than `/usr/lib`, read against the folder a program starts in)
  is a folder of the root, never one of `/work`. It starts with an empty environment
  (the variables a program reads when it starts): E2B's agent hands every process its
  own `PATH`, `HOME`, `USER`, `LOGNAME`, the sandbox's environment variables and the
  request's, and plimsoll's programs start through `/usr/bin/env -i`, which clears all of
  them and sets only plimsoll's fixed `PATH`, plus `OPENSSL_CONF=/dev/null`, an empty
  settings file for OpenSSL (the cryptography library node uses, whose settings file can
  name a module, a library it then loads, by its path). And it is named by its full
  path, never found through a search: before any of the session's code runs, the open
  finds `node`, `sh`, `setpriv` and, where the template has it, `python3` in the root's
  system folders (`/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`; never `/usr/local`, which E2B's
  template build leaves writable by every user), follows every link on the way to each, and refuses the session when
  any folder, link or file on the way is one the session's user could change, so a link
  into a folder the session writes is refused, not followed later. Every later start
  names the path the open found. The session's own code still runs with the template's
  environment: the open reads the agent's environment once, and each call's processes
  are handed it and change into `/work` themselves, as the session's user. The docker
  suite writes two such routes into its stand-in for E2B as a template could carry them
  (a library folder named relatively, and an OpenSSL settings file naming a module in
  `/work`), puts the session's own library where they lead, shows each route is taken by
  the session's own `node`, and fails if any program of plimsoll's takes one;
  `make e2b-session-live`, which is paid, has the same check for E2B itself. The
  open refuses a template, as not dispatched with the reason `environment`, when its
  environment holds a variable the loader reads (`LD_LIBRARY_PATH`, for one), when its
  loader settings name a folder or library the session's user could change, or when that
  user could change `ionice` or `nice`, which E2B's agent runs ahead of every command, or
  a folder searched for them. After a resume the environment and those two programs are checked again, since
  E2B can replace its agent there. What plimsoll does not check is the rest of the template
  ([limitations.md](limitations.md)).
- **Files are written as the session's user.** A call's files go into a staging
  directory only root can read, and a helper that has dropped to the session's user
  writes them under `/work`, refusing a path that leads out of it through a link, as
  docker's runner does. A project's artifacts are read back as that user too. Because the
  helper is the session's user while it writes, code of the session can read a call's
  files as they land, stop the helper and run them; so a call is marked not dispatched only
  when it failed before the helper started, and never for anything the helper did or
  suffered.
- **A relay belongs to root until it drops.** A cell's relay starts as root and changes
  to the session's user itself; the kernel then marks it as a process another process of
  the same user cannot inspect, so the session's code cannot open its pipes or read its
  memory. Its identity is kept only when its parent is E2B's agent.

## Suspend and read-back

- **A suspend is a pause, and it ends the interpreters.** E2B saves the machine, memory
  included, and stops billing it, so the session gives back its concurrency slot. A pause
  cuts every connection into the machine, the relays' included, so the session forgets
  its interpreters first and the sweep after the resume kills them: files survive a
  suspend, a cell's state does not, and the next cell says its interpreter is new.
  Measured on 2026-10-07 on E2B's base template: an open took about 2.2 s, a call on a
  running session about 0.4 to 0.5 s, a pause about 0.3 s, and the call that resumed a
  paused session about 0.8 s.
- **A read-back before every call.** Before each call the session reads the sandbox's
  record from E2B and compares it, apart from its state, with the record at open: network
  traffic out denied, no public traffic in, no proxy, and no allowed addresses or rules
  other than, with `E2B_SESSION_GRANTS=session`, exactly the host and header rule a granted
  call needs; no automatic resume. A difference, or a sandbox E2B no longer has, ends the session.

## Grants

**Grants are off unless chosen; both ways pass against the live service.** With
`E2B_GUARD_URL` and `E2B_SESSION_GRANTS` set, a granted call reaches its grant through
the [guard (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#guard),
as a run's does. `session` creates the sandbox with the guard's rule and one
credential for the session's life that serves only the grant of the call in progress:
between calls the guard is reachable and refuses, as docker's broker socket answers 503.
`call` creates it [deny-all (INTERNAL · trainer site →)](https://plimsollmark.github.io/plimsoll/trainers/glossary.html#deny-all) and, for each granted call, puts the rule on with a fresh
credential through E2B's network update and takes it off after: between calls the guard
is unreachable, and each granted call costs two more requests to E2B. Unset, a call with
a grant is refused, not dispatched, reason `unsupported`. The live run (2026-10-08)
showed that a rule made at create survives a pause and that E2B's record of a sandbox
shows the rule's header.

## Time, crashes and the plan

- **Its time is paid.** E2B bills a running sandbox by the second, so a session draws on
  the daily paid allowances (`SANDBOX_PAID_SECONDS_PER_DAY`, and a caller's
  `paid_seconds_per_day`) for the time its sandbox runs: from the open, or the call that
  resumes it, to its next suspend or its end. It reserves ahead the call's timeout, the
  idle timeout and the time a delete takes; a call the allowances cannot cover is refused,
  not dispatched, reason `capacity`, and the session goes on; a session that can neither
  suspend nor pay for another idle period is closed, and its calls are refused from then
  on, not dispatched, with the end `closed`. The reservation is also the most that is
  charged, so a resume or a pause that E2B answers slowly (each may take up to 60 s; the
  times measured above are under a second) can bill more than the allowances count: up to
  about a minute, or up to about a minute and a half when the pause fails after its 60 s
  and the session's delete then takes the 33 s it is allowed (three tries of 10 s and the
  waits between them). Both figures are for a slow resume and a slow pause only, are read
  from the code's time limits and were never run; another slow answer, such as the check
  of the sandbox before each call, can add more. A sandbox E2B did not delete goes on
  billing, so its time to the end of E2B's own limit for it is charged to the caller, past
  the allowance if need be.
- **What a crash leaves.** Each session's sandbox declares its lifetime in its metadata,
  and E2B's own timeout for it is that lifetime plus a minute. E2B kills a running
  sandbox at its timeout, but never expires a paused one, and a sandbox that was paused
  and then resumed goes back to its paused copy at its timeout instead of going away
  (seen 2026-10-07). So a running daemon's cleanup deletes any plimsoll session sandbox
  more than 5 minutes past its declared lifetime, paused ones included, whichever daemon
  opened it.
- **The account's plan can be shorter.** E2B caps how long a sandbox may run at a stretch
  by plan (an hour on its Hobby plan when this was written). A session lifetime longer than
  the cap was not tested: the open may be refused, or the sandbox may stop at the cap, and
  then the session ends at its next call, which finds the sandbox gone.

## The tests

The conformance suite runs against E2B itself with `make e2b-session-live`, which spends
money (it opens about 30 short-lived machines), and, for free, against a
stand-in for E2B's agent that runs processes in a local container, in the docker suite.
