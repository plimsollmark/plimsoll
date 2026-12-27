# The ship scan

How plimsolld checks every call for material its operator has declared must never enter a sandbox (a test harness's source, hidden answers, held-out seeds) before the call runs, and what it tells the caller and the operator when it finds some.

Part of the [plimsoll README](../README.md). To see it work first, the example page runs five calls against a daemon with a withheld set and shows what the caller and the operator each saw: [INTERNAL · the ship scan, five calls →](https://plimsollmark.github.io/plimsoll/examples/ship-scan/index.html).

## In short

- **What it is.** You give plimsolld a file of digests of what must never enter a sandbox. It checks
  every call against that file before the call runs.
- **What it finds.** Exact files, exact values written as they are, and the distinctive lines of a
  file.
- **What it does on a find.** In `refuse` mode the call does not run, and the caller is told the entry's
  label. In `audit` mode the call runs, and only the operator is told. Use `audit` for hidden answers
  and held-out seeds, since a refusal would confirm a guess.
- **What it does not open.** An archive, compressed data, a picture, a PDF or encoded text is named as
  not read. A set with any `refuse` entry refuses a call that carries one.
- **What it misses without a word.** Material written another way: hex, encoded text in the middle of
  a file, a value split in two. It catches mistakes, not material disguised on purpose, and "not
  found" never means clean.
- **What it does not check.** What a run fetches through a grant, the parameter rows of a module run,
  and the calls of a caller you exempt.
- **Images.** The daemon scans the docker provider's images when it starts. For an image a hosted
  provider keeps, run `plimsoll-withheld scan-image` before you push it.
- **Keep the set private when its values are short.** A 6-digit seed can be recovered from its digest.
  The digest of the whole set, which logs state, gives nothing away: `build` puts a random number in the set.
- **Where the result is.** On the operator's audit line. The run record does not state it.

To start: build the set with `plimsoll-withheld build`, check it with `plimsoll-withheld check`, and name
it in `PLIMSOLL_WITHHELD_FILE` ([the withheld set](#the-withheld-set)).
With the docker provider the first start is then refused, since plimsoll's own images hold some
files the scan does not open. Look at the files the refusal names, record them with
`plimsoll-withheld known-unreadable`, and name that list in `PLIMSOLL_WITHHELD_KNOWN_FILE`
([Images](#images)).

## Why

When agent-written code is graded, the grader's inputs must stay out of the agent's
reach. The usual leak is not an escape from the sandbox but a mistake in what is put
into it: the harness (the program that builds each run and grades it) ships its own
simulator source as a helper file, and the agent rebuilds the hidden cases from it; or a
held-out <dfn>*seed*</dfn> (the number that generates a hidden test case) is left in an
example URL in a file the agent can read. UC Berkeley's audit of 13 widely used AI
benchmarks found that "the most common pattern we exploited was submissions running in the
same process, container, or filesystem as the evaluator"
([EXTERNAL · article ↗](https://rdi.berkeley.edu/blog/trustworthy-benchmarks/)). The
ship scan checks the payload of every call against a list the operator writes, so that
mistake is caught on the call that makes it.

Both mistakes happened in the did-it-learn hackathon entry
([EXTERNAL · source repo ↗](https://github.com/carrollco/did-it-learn), 2026-10-25). The second
is checked on the entry's real files: an example link in the replay viewer,
`tasks/drone/view.mjs`, named one of the 16 practice seeds until 12:55, and the viewer was one of
the 13 files the harness put into every rebuild's sandbox; the harness's own check had looked
for the first practice seed in the task file alone. `examples/squeeze/argon-scan.sh` rebuilds
those 13 files from the public repository at 12:44 and at 12:55 and scans both offline against
the 16 seeds: at 12:44 the scan flags the viewer for `seeds.txt:2`, the second seed, and at 12:55
it finds nothing in the 13 files. Its transcript is `examples/squeeze/argon-scan.txt`. It is an offline scan
of rebuilt files, not a replay of the hackathon's sandboxes. The squeeze example's page tells it
with the entry's other mistakes, beside the squeeze test and the canary run, which tests a harness for the leak the
[INTERNAL · answer-key tripwire →](answer-key-tripwire.md) looks for:
[INTERNAL · three checks for an AI score, the ship scan →](https://plimsollmark.github.io/plimsoll/examples/squeeze/index.html#ship-scan).

## The three answers

The scan looks for <dfn>*exact values*</dfn> and <dfn>*exact files*</dfn>: the bytes of a
file, a value written as it is, or the lines of a file. It opens no archive and decodes
nothing. So it has three answers, and each part of a call has one of them:

| Answer | What it means |
|---|---|
| **found** | an entry of the set is in the call |
| **not found in what was read** | no entry is in the call as the set states it, and no part was one the scan knows it does not read |
| **not read** | a part is a file the scan does not open or decode (an archive, compressed data, a picture, a PDF, encoded text); each is named, with what it is |

The scan never says a call is clean. "Not found" speaks of exact values and exact files in
the parts it read; "What it does not read" below lists what it names as not read, and what it
cannot tell from ordinary bytes and so misses without a word.

**If you relied on the scan reading inside a zip, a tar or base64 (releases before this
one): unpack and decode first.** Send a call's files as they are, not as an archive a step
unpacks; run `plimsoll-withheld scan` over the unpacked folder; and withhold the archive
itself, too, as a file entry, if a copy of it exists that could be shipped whole. A call that
still carries a packed file is refused by a set with any `refuse` entry. Material encoded in
the middle of a file is the case that changes without a word: earlier releases decoded some of
it, this one does not.

## The withheld set

The operator declares a <dfn>*withheld set*</dfn>: a JSON file of SHA-256 digests,
named by `PLIMSOLL_WITHHELD_FILE`. plimsolld loads it at startup and refuses to start if
the file is malformed (an unknown field, a key given twice or in another letter case, a
bad digest, an unknown mode), since a set that
loads with a typo scans for less than its author believes. It is read before the startup
smoke test, and its permissions are judged as it is read: a set file that its group or
every other user can write, or that sits in a directory they can write, could be emptied
by another user of the machine. In hardened mode the daemon refuses to start on such a
file; otherwise it logs one warning line naming `PLIMSOLL_WITHHELD_FILE` and the mode bits
([the rule](hardened-mode.md#files-another-user-could-change)). The set holds digests, not
values: the daemon keeps no withheld value, and its log lines and refusals name an entry by
its label, never by what it holds. It does read each call's content, to compare it, and an
audit-mode find leaves the run unchanged, so code that prints a value it was given returns
that value. A set of files and long values can be committed or published as a statement of
exactly what was scanned for.

```json
{
  "version": 2,
  "mode": "refuse",
  "nonce": "<32 random hex>",
  "exempt_callers": ["judge"],
  "entries": [
    {"kind": "file",  "sha256": "<64 hex>", "label": "harness/sim.py"},
    {"kind": "value", "sha256": "<64 hex>", "length": 6, "label": "seeds.txt:3", "mode": "audit"}
  ]
}
```

Build it with `plimsoll-withheld`, which reads the files and values, writes only their
digests, and refuses a value the scan could never find. Each file is labeled by its path
from the named directory's parent (`-file /srv/harness` labels `/srv/harness/sim.py` as
`harness/sim.py`), so a label never shows a caller where the operator keeps the harness;
each value by its file's name and line. Symbolic links are skipped, and said so, and so
is an empty file (or one of blank lines), whose entry would match every empty file a
caller ships, such as an `__init__.py`; the daemon refuses a set holding one:

```sh
plimsoll-withheld build -mode refuse -values-mode audit -exempt judge \
  -file harness/ -source harness/ -values seeds.txt -values answers.txt > withheld.json
plimsoll-withheld check -set withheld.json harness/ seeds.txt answers.txt   # exit 1: an entry never found
plimsoll-withheld scan -set withheld.json task/   # the same scan, offline; exit 1 on a find
```

**A set written or edited by hand is checked with `plimsoll-withheld check`.** A digest
cannot say what it was taken of, so the daemon cannot tell an entry that will never match
from one that will, and loads both. `check` scans the files and values files the set was
made from as the daemon scans a call, and lists each label none of them holds (entries that share a label and a mode count
as one, and one of them found is enough, so give each value its own label), such as a
value hashed with `echo`, whose newline is part of the digest, or in capitals. Such an entry
is never found in a call either. It also lists each file entry that is a file's digest as
written, as `sha256sum` takes it (`as written:`): that entry finds the file shipped byte for
byte, but not the same file with other line endings, trailing whitespace or no final
newline, which the builder's entry finds. Exit status 1 when one is listed.

There are three kinds of entry.

- A **file** entry is the SHA-256 of a whole file after <dfn>*normalization*</dfn>: the
  spaces, tabs and carriage returns at the end of each line, and the newlines at the end
  of the file, are dropped first. A copy with Windows line endings or trailing
  whitespace still matches. It is found as any file of a call, under any name, and as a
  snippet's or cell's code. The scan also matches each file's digest as written, so an
  entry written by hand with `sha256sum`, which hashes the file as it is, finds that file
  shipped byte for byte. Earlier releases matched the normalized digest alone: nearly
  every text file ends in a newline that normalization drops, so such an entry loaded
  without a word and found nothing, not even its own file. A hand-written digest still
  finds only the copy it was taken of; a copy with other line endings or trailing
  whitespace is found by the builder's entry. The second match adds no find to a
  builder's entry: a file's digest as written equals a normalized digest only when the
  file is already in normalized form, which the first match finds. A digest of blank
  content as written, up to 4 bytes (`\n`, `\r\n`), is refused as the empty file is.
- A **value** entry is the SHA-256 of a short string (a seed, an answer, a key) with its
  ASCII letters lowercased, and its length in bytes. It is found in any letter case
  (`KESTREL-42`, `Kestrel-42`, `kEsTrEl-42`) where it is written as it is and occupies whole runs of ASCII letters and digits:
  its first byte starts such a run and its last byte ends one. So the seed `731904` is
  found in `viewer.html?seed=731904&case=2` and in `seed_731904`, and not inside
  `1731904` or `731904a`, which are other numbers or names. A value must begin and end
  with a letter or digit, span at most 8 such runs (a date is 3, a UUID 5), and be 4 to
  256 bytes long; the builder's default floor is 6 bytes, because a random 6-digit number
  turns up as a whole run of digits in about one unrelated number in 900,000, and a
  4-digit one in one in 9,000.
- A **source** entry is the SHA-256 of each distinctive line of a file, and how many of
  them a shipped file must hold to be a find. It finds the copies a file entry misses:
  the harness file shipped edited, reformatted, or bundled into a larger file. "Source
  entries" below says how lines are compared and what it costs.

**Digests do not keep a short value secret.** A 6-digit seed is recovered from its
SHA-256 by trying all million candidates. Treat a set of short values as being as
sensitive as the values themselves. Lowercasing before hashing makes a mixed-case value
cheaper to guess, too: a random 10-character token of letters and digits has about 60
bits of guessing work before and about 52 after.

**The digest of the whole set tells nothing of its values, because of the set's nonce.** The
command's last line and the daemon's log state that digest, and others may read a log. A
<dfn>*nonce*</dfn> is a random number used once: `build` writes a new one of 16 bytes into
each set (128 bits, the length RFC 9901 recommends for the same purpose,
[EXTERNAL · official docs ↗](https://www.rfc-editor.org/rfc/rfc9901.html#section-9.3)), and
it is part of what the digest is taken of. Without it, a reader who knows the values file's
name could write the set for each of the million 6-digit seeds and see which one has the
digest in the log. So two sets built of the same material have different digests. The nonce is
no secret from whoever holds the set, whose entries can be guessed at directly.

A set written by hand may state a `nonce` of its own, at least 16 bytes in hex
(`openssl rand -hex 16`). A set without one still loads, and its digest gives its short
values away as described: rebuild a set that an earlier release built, or keep every log that
states its digest as private as the values. The daemon at startup, `scan`, `scan-image` and
`check` warn once about a set with no nonce that holds a value under 20 characters (19 digits
are under 64 bits of guessing). A release before v0.38.0 refuses a set that holds a nonce, as
it refuses any field it does not know, so update the daemon before the set; a daemon put back
to an earlier release does not start on a rebuilt set, so keep the old file until you are
sure.

Form encoding writes a space as `+`, so the builder withholds a value holding a space twice,
as written and with `+` for each space, under one label. Entries of one label and one mode are
one entry to the scan: a refusal or an audit line names the label once.

## What it does not read

A whole file of a call (a file's content, a snippet's or cell's code, a file call's write)
whose start marks it as one of these is stated not read, with the word in the last column:

| What | How it is known | Stated as |
|---|---|---|
| gzip, bzip2, xz, zstd, lz4, Unix `compress` | the bytes each format starts with (bzip2: its first block's mark too; zstd: also the skippable frame `pzstd` writes first) | `gzip`, `bzip2`, `xz`, `zstd`, `lz4`, `compress` |
| zlib | `x` and one of the four bytes the usual compressors write after it (`x^` only when what follows is not text) | `zlib` |
| zip, 7z, rar | the bytes each starts with | `zip`, `7z`, `rar` |
| tar, POSIX and GNU | `ustar` at byte 257 | `tar` |
| PNG, JPEG, GIF and WebP pictures | the bytes each starts with | `png`, `jpeg`, `gif`, `webp` |
| PDF | `%PDF-` | `pdf` |
| <dfn>*base64*</dfn> text (bytes written as letters, digits and two signs) | a data URL that says `;base64`; or the first 64 characters are all base64 characters, with letters of both cases; or the first 16 decode to the start of a format above | `base64` |
| escape codes | two in a row at the start: `%HH%HH`, `\xHH\xHH` or `\uHHHH\uHHHH` | `percent_codes`, `backslash_codes` |

- **Only the first 512 bytes are looked at,** since the furthest mark, a tar's, ends at byte
  263. Naming a file costs the same whatever its size, and nothing in a file can make it cost
  more. A byte-order mark and blank space before encoded text are skipped.
- **64 characters,** because that is the shortest line the usual base64 writers put out before
  they break it (PEM's; the `base64` command's is 76).
- **A part not read is still searched as the bytes it holds.** A withheld archive shipped as it
  is, is found as that file, and a value written plainly in a tar's text or a PDF is found. So
  one part can be both found and not read.
- **A file name is never used:** it is the caller's choice.
- **No repository file is named by mistake.** Over 548 files of this module's own text and
  source, none was (`TestOrdinaryFilesAreRead`). A text file that begins with 64 letters
  and digits in both cases, such as a key kept alone in a file, is named as base64. So is a text
  whose first 16 characters are all base64 characters (`-` and `_` count) and happen to decode to
  the start of a format above: a file that begins `eNodeB_configuration notes` is named as base64,
  since `eNod` decodes to zlib's mark.

**Anything else is searched as plain bytes, and what is written in it another way is missed
without a word.** Among those:

- A value joined to an escape code: in `next=viewer.html%3Fseed%3D731904` the seed follows the
  letters `3D`, and in a string's `\n731904` it follows an `n`, so it is no whole run. The same
  goes for a value with a character an encoder escaped (`12%3A30%3A45`).
- Base64 or escape codes after anything else in a file: a data URL in a page, a byte string in
  code (`b"\x1f\x8b..."`), a blob in a JSON field, a `base64 -d` step with its text beside it.
- Hex, UTF-16 text, and base64 whose first line is under 64 characters and holds no known
  format.
- An archive that does not start the file (a self-extracting program, a Python `.pyz` with a first
  line that names its interpreter), a tar from before POSIX, and formats with no mark here:
  raw deflate, brotli, `.lzma`, Parquet, `.rpm` and `.deb` packages, and TIFF, BMP and ICO
  pictures. (A `.docx` or `.xlsx` is a zip, and is named.)
- Anything hidden on purpose: a value split in two, reversed or enciphered.

So a `refuse` entry stops what a harness ships by mistake as it is, and packed files as such.
It does not stop material disguised on purpose, and no scan of this kind does. Unpack and
decode what you want scanned, and give long, distinctive values, which appear as they are more
often than they appear encoded.

**A call with a part not read** is refused by a set with any `refuse` entry
(`PermissionDenied`, reason `permission`), because a `refuse` entry promises that a call
carrying it does not run, and the unread part could carry one. The refusal names the part and
what it is (`files[0].content: base64 text, which the scan does not decode`), the first eight
of them, and tells the caller nothing about the set, since whether a part is read depends on
the call alone. A set of `audit` entries only lets the call run and names each part on the
operator's audit line. A harness that must send a picture or an archive under a `refuse` set
sends it as a caller listed in `exempt_callers`, or uses an `audit` set.

## Source entries

A file entry matches only an exact copy, so a harness file shipped with a function
renamed, reindented by a formatter, pasted into a larger file or kept as a notebook's
cells is not found by it. A source entry is found by the file's lines instead:

- **A line is compared** with every space, tab and line ending removed (so reindented
  and respaced copies match), then with the quotes, comma and `\n` escape that wrap a
  line of code quoted as a string trimmed from its ends (as a notebook's JSON and a
  list of lines hold it; a line with a quote or a backslash of its own is escaped there and
  does not match). A <dfn>*distinctive*</dfn> line is 24 bytes or longer after that, and
  is not a comment (it does not start with `#`, `//`, `/*`, `*`, `--` or `;`): shorter
  lines (`return x`, a closing brace) and comments (a license header, a generated
  banner) are what unrelated files share.
- **The entry** holds the digest of each distinctive line of the file, each once, and
  `min_lines`, the number a shipped file must hold. The builder (`-source PATH`) sets it
  to a third of the entry's lines, and never fewer than 8, and skips a file with fewer
  than 8 distinctive lines. A third, because an edited copy keeps most of a file's lines
  and a bundled one all of them, while files of one codebase share more than one might
  expect: across this module's own code, the closest pair (two session providers
  written to one pattern) shared 83 of one's 362 lines, 69 percent of what a third needs
  and 91 percent of what a quarter would.
- **The scan** reads the distinctive lines of every whole file a call carries (a file's
  content, a snippet's or cell's code), as written, and finds the entry when that file holds at least `min_lines` of the entry's lines. It costs one
  pass over each file and one SHA-256 per distinctive line: the most a call carries, of
  ordinary source, took 0.01 s against 20 entries (`BenchmarkScanSource`, 2026-12-23).

A source entry misses a copy of a few lines (a single function from a long file is under
a third of it) and code rewritten line by line, and a line's digest is only as secret as
the line: a line common enough to guess (an import, a standard call) can be confirmed
from the set by hashing it.

**The builder puts source entries in `audit` mode** unless `-source-mode refuse` says
otherwise. In `refuse` mode a refusal tells the caller that its file holds enough of the
harness's lines, so an agent that already holds one fewer than `min_lines` of them can
add one guessed line at a time and learn from each refusal whether the guess is in the
harness. Refuse mode suits calls whose content only the harness's developer writes.

## Images

What is built into a provider's image reaches every sandbox without passing through a
call, so the call scan cannot see it: the harness's source copied into the image, or a
held-out seed left in its environment. Two checks read images.

- **Before an image goes anywhere,** `plimsoll-withheld scan-image -set FILE IMAGE` (or
  `-archive PATH` for one `docker save` already wrote) reads the image as `docker save`
  writes it. An image is a stack of layers, each a set of files added or deleted; the
  command scans every regular file of every layer on its own, with its path, and the
  image's configuration (its environment, labels and build history) whole, as the daemon
  scans a call. A layer is itself a tar, plain or gzipped, and is opened, since it is the form
  every image has; nothing inside a layer is opened. Every layer it opens is read, not only the files the image ends up with, so a file
  a later layer deletes is still found: it is still in the image's bytes, and whoever
  holds the image can read it. It exits 1 on a find, 3 when nothing was found but some
  part was not read, and 0 when nothing was found and no part was one the scan knows it does
  not read; its last line states the layers read of the layers the image lists, the image's
  ID and the set's digest, the evidence to keep beside a push.
- **At startup,** plimsolld with the docker provider and a set scans each image it runs,
  by the content ID it verified, and refuses to serve while a refuse-mode entry is in one;
  an audit-mode find is logged. Measured on one machine (24 cores, a 922 MB image of
  13,492 files in 26 layers, 2026-11-05): 12 s alone and 33 s beside other work, with at
  most 294 MB of memory.

**The layers read are counted against the layers the image lists.** `docker save` writes a
`manifest.json` that lists every layer, and the last line says how many of them were opened
and read:

```text
not read: blobs/sha256/5635...: zstd data, which the scan does not open
not found in what was read; not read: 1 parts; read 6 files and 0 of the 1 layers the manifest lists, of archive image.tar against set ...
```

The files counted are those searched as the bytes they hold, so the layer stated not read is
one of the 6; a layer listed twice counts once. The count rests on `manifest.json` alone: an
image it lists with no layers counts as 0 of 0 and is not stated not read, whatever its
configuration or `index.json` names. Data after the archive's own end mark is not looked at and
not stated; Docker ignores it too.

So a layer in a form the scan does not know is never passed over: it opens a tar, plain or
gzipped, with the POSIX or GNU mark, and states any other layer not read (exit 3; at startup,
a refusal). A plain tar whose first bytes are also the mark of bzip2 (`BZh`), xz or zstd, as when
its first file is named `BZhello.txt`, is one of those: some Docker versions unpack such a layer
as that format, so the scan does not open it and states it `tar`, `bzip2`, `xz` or `zstd`, though
it opens other tars.

**A layer built to be a tar and a gzip at once can be read one way and unpacked another.** The
scan goes by a layer's first bytes; Docker on its containerd image store goes by the layer's media
type, the label the image's manifest gives it. Such a layer is counted as read, while Docker can
unpack from it files the scan never saw. The parts of an image stated not read are:

| What | Stated as |
|---|---|
| a file that is one of the forms in "What it does not read" (any real image holds some: compressed manual pages, pictures, wheels), and a layer or other member of the archive in one of them, such as a zstd layer | that form's word |
| a file over 64 MiB, whose first 64 MiB are searched | `image_file_bytes` |
| any other member of the archive that is neither a layer the scan opens nor JSON, as the image's configuration and manifests are: a layer in the old Unix V7 tar form, or compressed in a form with no mark here | `image_member` |
| a layer the manifest lists that the archive does not hold as a tar under that name (a symbolic link to one is followed, a hard link is not) | `no_layer` |
| an archive with no `manifest.json` that lists its image's layers, such as an OCI archive another tool wrote with `index.json` alone: `docker load` it and scan the image | `no_manifest` |
| a member of a tar that carries content and is not a regular file (a contiguous file, an old GNU sparse file) | `tar_member` |
| a layer with data after its tar's end mark | `layer_tail` |

Of a tar member the scan reads the path, a link's target and a regular file's content, and not
its other header fields (owner names, extended attributes, comments), which are missed without
a word. Withheld material packed inside a part not read would not be found.

**Startup refuses any part not read that is not on that image's known-unreadable list,
including with an audit-only withheld set.** An audit-mode find still only logs the find; it does not waive this check on unread bytes.

After reviewing the unreadable files, record them with one command per image:

```sh
plimsoll-withheld known-unreadable -set withheld.json -known known-images.json plimsoll/sandbox
```

Set `PLIMSOLL_WITHHELD_KNOWN_FILE=known-images.json` for plimsolld. The command
inspects the image's content ID and reads the image by that ID, so moving a tag during
the scan cannot approve another image. It creates the list or replaces that image's
entries, preserving other images. Each entry holds the file's path, the reason it was
unreadable, and its whole size in bytes from the archive header, even when only part
was read. A layer's size is its stored size, and what the archive does not hold has size 0.
The paths include the layer name, so two layers' copies of a file are separate entries. Control characters,
invalid UTF-8 bytes, literal backslashes and separator colons are escaped in the keys
so different names remain distinct; diagnostic names use the scan's existing safe
escaping. A file has one entry; a repeated
path and reason is an error, including repeated unreadable members in an image archive.

**Listing unread bytes acknowledges a gap, not that they are free of withheld
material.** A matching image ID, path, reason and size lets startup log the unreadable
file as before. A changed size or reason is unknown. Rebuilding the image changes its
content ID and needs a new list. Actual refuse-mode finds
still refuse startup, even in a listed file.

With no list configured, no unreadable file is known: startup refuses an image with
any such file. An image read completely can start without a list. A configured list
that is missing or malformed refuses startup. The JSON format is version 2 (a version 1 list, written by a release that opened archives,
names other files for other reasons and is refused: run the command again), with an
`images` array of objects holding `image_id` and `files`; each file has `path`, `reason`
(the scan's reason name, such as `zstd`) and `size`. Unknown or repeated JSON
fields, duplicate image IDs, duplicate path/reason pairs, missing fields, unknown
reasons and trailing data are errors. Lists are limited to 16 MiB to bound startup's
memory use while leaving room for many images' file lists.

The command writes a private temporary file beside the destination, then replaces it
atomically after a complete scan and successful `docker save`. A `FILE.lock` directory
covers the read, merge and replacement; a concurrent writer refuses instead of losing
another image's update. After a killed writer, confirm it has stopped before removing
that lock directory and retrying the command. A failed scan or save leaves the old
list intact. A replaced list keeps its mode, while its owner and group become those of
whoever ran the command: give the daemon's user read access to it. A withheld value found in
what was read is printed, with exit status 1.

A daemon whose image a hosted provider keeps (Docker Cloud's image store, an E2B
template, an OpenShell or agent-sandbox cluster) cannot scan it: run `scan-image` before
the push. A scan catches the mistake of shipping withheld material; it does not hide an
image from its host, which can read what it stores and runs, scanned or not
([INTERNAL · Docker Cloud →](dockercloud.md)).

## Before an upload

Some uploads never pass through plimsoll: a Kaggle dataset, a Hugging Face Space, the
folder a Modal function mounts. The daemon never sees them, so no call scan can. Run the
same scan over what is about to go, as a step before the upload command, or as a git hook:

```sh
plimsoll-withheld scan -set withheld.json dataset/ && kaggle datasets version -p dataset/ -m "v2"
```

| Exit | Meaning |
|---|---|
| 0 | nothing found, and no file was one the scan knows it does not read (`not found in what was read: N files against set ...`); the last line names the set's digest |
| 1 | an entry was found, in either mode; each find names the entry's label and the file |
| 3 | nothing was found, but a file was not read ("What it does not read"), each on a `not read:` line; the last line counts them and names the set |
| 2 | the scan could not run (a bad set, a path that does not exist) |

The codes are `scan-image`'s. A step that tests for exit 0, as the line above does, stops
the upload on a find and on a file it did not read, as a set with a `refuse` entry would
refuse such a call. A dataset that holds archives or pictures on purpose always exits 3: scan
the folder it was packed from, and read the `not read:` lines for a file you did not expect. The scan never says what the upload's destination may do with what it
holds: exit 0 means the listed material was not found in what was read, and the
host still reads everything sent to it.

How it reads a folder:

- **Each file is its own call.** Each file is scanned with its path as the daemon scans a
  call carrying that one file, and memory holds one file at a time.
  A file is read up to 1 GiB; a larger one is scanned up to there and stated not read (exit
  3). The scan of one file peaked at twice its size in memory
  (the file and its normalized copy): a text file of 1 GiB less 268 KB took 2.1 GB and 9 s, one of 300 MB
  took 609 MB (one development machine, 2026-12-23). A folder of twenty 10 MiB files peaked at 49 MB.
- **Symbolic links are followed**, because uploaders send a linked file's bytes:
  Hugging Face's `upload_folder` lists `folder.glob("**/*")` and keeps each `is_file()`,
  which follows links
  ([EXTERNAL · source repo ↗](https://github.com/huggingface/huggingface_hub/blob/main/src/huggingface_hub/hf_api.py));
  the Kaggle CLI tests each entry with `os.path.isfile` and `os.path.isdir`, which follow
  links ([EXTERNAL · source repo ↗](https://github.com/Kaggle/kaggle-api/blob/main/src/kaggle/api/kaggle_api_extended.py));
  Modal's mounts upload each file's resolved path, its target, even one outside the
  folder ([EXTERNAL · source repo ↗](https://github.com/modal-labs/modal-client/blob/main/py/modal/mount.py)).
  A link to a file is scanned as that file under the link's path; a link to a directory is
  walked; a directory reached a second time (two links to it, or a link to a folder above
  it) is walked once. Each link's target text is scanned too, as `scan-image` scans a
  layer's links. A link to nothing, or to anything but a file or a directory (a named pipe,
  a device), is skipped and said on stderr. Secret scanners for git, which see a link as
  its target's path, skip links by default; an upload is not a commit. A scan that follows
  a link an upload does not (git sends a link's target path, not its bytes) reads more than
  is sent, which can add a find, never hide one.
- **What a git push sends is history**, not the working tree. A Hugging Face Space or any
  repository pushed with git carries every commit's files and messages, so a file the
  latest commit deleted still goes. A scan of the folder misses it, and a scan of `.git`
  reads loose objects with a header before the content, which a file entry does not
  match. This pre-push hook writes every file version and commit message the push sends
into a temporary folder and scans that:

```sh
#!/bin/sh
# .git/hooks/pre-push: scan every file version and commit message this push sends.
set -eu
set_file=/path/to/withheld.json # outside the repository: short values are as secret as the set
remote=$1
zero=0000000000000000000000000000000000000000
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
trap 'exit 1' HUP INT TERM # so a stopped hook removes its copies too
mkdir "$dir/blobs"
: > "$dir/commit-messages"
: > "$dir/objects"
while read -r _ local_sha _ remote_sha; do
  [ "$local_sha" = "$zero" ] && continue # a deleted branch sends nothing
  if git cat-file -e "$remote_sha^{commit}" 2>/dev/null; then
    held=$remote_sha # the remote's branch, a commit held here
  else
    held=--remotes=$remote # a new branch: what no branch of this remote held when last fetched
  fi
  git log --format=%B "$local_sha" --not "$held" >> "$dir/commit-messages"
  git rev-list --objects "$local_sha" --not "$held" >> "$dir/objects"
done
git cat-file --batch-check='%(objecttype) %(objectname) %(rest)' < "$dir/objects" > "$dir/paths"
rm "$dir/objects"
while read -r type sha path; do
  [ "$type" = blob ] || continue
  case "/$path/" in
  *//* | */./* | */../*)
    echo "pre-push: refused: a file path with an empty, '.' or '..' part: $path" >&2
    exit 1 ;;
  esac
  git cat-file blob "$sha" > "$dir/blobs/$sha"
done < "$dir/paths"
plimsoll-withheld scan -set "$set_file" "$dir"
```

Each file version is written under its object's ID alone, so a find names the object
(`git log --all --find-object=ID` lists the commits that hold it), and the file `paths`
lists each object's ID beside its path in the commits, scanned with the rest, so a value
in a path is found there. A file's path in a commit is never part of a path the hook
writes: the commits' author chooses those names, and git does not check a fetch by
default (`fetch.fsckObjects`,
[EXTERNAL · official docs ↗](https://git-scm.com/docs/git-config#Documentation/git-config.txt-fetchfsckObjects)),
so a pushed commit can hold a folder named `..`, which joined into a path would leave the
temporary folder and could overwrite `.git/config`. The hook refuses such a path
outright. A path with a line break reaches the hook cut at the break (`git rev-list`
prints each name up to its first line feed, measured with git 2.43), and since no path is
written to disk, the cut loses nothing but part of the name in `paths`.

A new branch is scanned less what a branch of the same remote held when last fetched,
because git sends what that remote lacks: a branch another remote holds is still scanned
in full. A remote branch at a commit this repository does not hold (someone pushed it
since the last fetch) is read the same way, so a forced push over it is scanned and not
refused for the unknown commit. Every git command writes to a file before the scan, so
one that fails stops the push (`set -e`) instead of leaving a file version out.

It is the scan by whole file a file entry needs: secret scanners such as gitleaks read
`git log -p`, the changed lines, which suits a pattern, not a digest of a whole file or a
third of its lines. The hook blocks the push on exit 1 or 3; `git push --no-verify` skips
it, so it guards against a mistake, as the scan does. A test runs this hook, as printed
here, against a repository whose pushed history holds a harness file deleted in a later
commit and a seed in a commit message, against a push of that history to a second remote,
a forced push over a commit the repository does not hold, a commit whose tree holds
folders named `..`, and a stop part way (Ctrl-C), after which no copy is left behind: a
trap on `EXIT` alone does not run on a signal in dash, the `/bin/sh` of Debian and Ubuntu.

- **An image** is scanned with `scan-image` before it is pushed ("Images" above); a
  `docker save` archive given to `scan` is a tar, and stated not read.

## SARIF output

`plimsoll-withheld scan` and `scan-image` take `-format sarif` and write their result as a
SARIF file instead of text. <dfn>*SARIF*</dfn> (the Static Analysis Results Interchange
Format, version 2.1.0) is a standard JSON layout for "a checker found this, in this file, at
this line, this serious", published by the standards body OASIS
([EXTERNAL · official docs ↗](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)).
Uploaded from an automated build to GitHub, each result becomes an alert on the repository's
code scanning page, with GitHub's own dismiss-and-track workflow; GitLab reads the format from
its release 18.11, behind its `sarif_ingestion` feature flag
([EXTERNAL · official docs ↗](https://docs.gitlab.com/user/application_security/detect/sarif/)).

- **One result per find**, rule `find`, level `error`: the entry's label and mode, the file's
  path, and the line when the entry is a value found within one line of a scanned file. A file
  or source entry matches a whole file, and a value that spans lines has no single line, so those results name the file alone; so does every result of an image, whose files'
  lines the command does not keep. In an image's report the file is an artifact nested in its
  layer's, which is nested in the image's (SARIF's way of naming a file inside an archive), and
  the message names the layer. A layer's name is the archive author's text, and a name such as
  `[Open the report](https://...)` would be a link in a message, so it is written
  percent-encoded there (`%5BOpen%20the%20report%5D...`), as in the file's address, and so is
  the archive's path. An ordinary layer name (`blobs/sha256/...`) looks the same either way.
- **One result per file not read**, rule `unreadable`, level `warning`, with the reason in
  words (xz data, a file over 64 MiB).
- **The exit status is the text output's**: 1 on a find; 3 when nothing was found but a file
  was not read; 0 when nothing was found and no file was one the scan knows it does not read.

**What it never holds**, since it is made to be uploaded: a withheld value, a file's content,
or any text of a scanned file but its path. A path in which the scan finds a withheld value (a
directory named after a seed) is not named either: the results for its file point at the
nearest directory above it whose path holds none, and say that the path is withheld. The set's
digest is not stated, because a set of a few short values that holds no nonce can be recovered
from its digest just as the values can ("The withheld set"); the text output's last line is the
evidence of which set was scanned for. Before writing, the command scans the whole SARIF file
against the set, and writes nothing, naming the entry, if anything is found there: a label, an
image layer's name or a path given on the command line that holds a value.
`TestSARIFCanaryHoldsNoWithheldValue` plants fresh values in every place a scanned file or image
can carry one (its text in another letter case, its name,
its directory's name, a symbolic link's target, the image's environment), checks that both
commands report each of them, and fails if either report holds any;
`TestSARIFCanaryCatchesAPlantedLeak` puts a leak back on purpose and checks that the canary
sees it and that the scan before writing refuses it.

Upload it from a GitHub Actions workflow:

```yaml
permissions:
  security-events: write
steps:
  - run: plimsoll-withheld scan -set withheld.json -format sarif task/ > withheld.sarif
    continue-on-error: true # it exits 1 on a find, and the upload must still run
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: withheld.sarif
```

Paths are reported as given on the command line, so scan with paths relative to the
repository's root for GitHub to place each alert on its file. The workflow needs the set, and a
set of short values is as sensitive as the values, so keep such a set out of a public
repository (a repository secret, for instance). **Code scanning on a private or internal
GitHub repository needs GitHub Code Security enabled, a paid license**
([EXTERNAL · official docs ↗](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github)).

## What a find does

Each entry has a <dfn>*mode*</dfn>, the set's unless the entry states its own:

| Mode | The call | The caller is told | The operator's audit line |
|---|---|---|---|
| `refuse` | refused, not dispatched (`PermissionDenied`, reason `permission`) | the entries' labels and where they sit | a `withheld material refused` line naming every entry found |
| `audit` | runs | nothing | a `withheld material found` line when the find is made, and the run's line names every entry found |

Two modes, because a refusal is an answer. When the content was built by the harness,
its developer should be told, and `refuse` stops the mistake on the spot. When the
content was written by the agent being graded, telling the caller that a string is
withheld answers a question the agent should not be able to ask: an agent that guesses
an answer, sees the call refused and so learns the guess was right has found the answer
key. Use `audit` for hidden answers and held-out seeds: a find then means the answer
reached the agent, the operator voids the score, and the agent learns nothing.

A refusal names each entry by its label and its place in the request (`files[2].content`,
`files[2].path`, `steps[0]`, `artifacts[1]`, `code`), never the caller's path or content.
A label in `refuse` mode is shown to the caller, so it should say which entry, not what
it holds: `seeds.txt:3`, never `seed-731904`.

## What it reads, and when

The scan reads everything a call carries into its sandbox: a snippet's code; a project's
file paths, file contents, steps and artifact paths; a session cell's code, file paths
and contents; a session's [file call](sessions-api.md#files) (one operation on the session's
files): every path it names (each of a `read_many`'s paths, a `rename`'s target and each of
a `join`'s pieces too), a listing's glob and cursor, and a write's content, the content as a
whole file. A file call's parts are
named `path`, `paths[3]`, `pieces[3]`, `from_path`, `to_path`, `match`, `after` and `content`
in a refusal. A `join` carries no content: its pieces' bytes went in with the writes that
made them, each scanned then. Session
calls are scanned one by one like runs, and a refused one is not chained into the
session's records.

A module run carries parameter rows into a compiled simulator and no file; its scan is
stated as `not_scanned`. A caller listed in `exempt_callers` (by its ID in
`PLIMSOLL_CLIENTS_FILE`) is not scanned, and its calls state `exempt`: that is the judge,
which ships the hidden cases into runs of its own. An unauthenticated caller is never
exempt, and neither is a caller holding the `*` scope unless it is listed.

The scan is the last check before admission, after the request's validation, its grant,
its isolation floor and its software rule. A call it reads takes its rate token
first, from the bucket of its kind (`SANDBOX_RATE_PER_MIN` for a run,
`SANDBOX_SESSION_CALLS_PER_MIN` for a session call), because the scan is work the daemon does whatever
happens next: with the token taken at admission instead, a call the scan refused never
paid one, and a caller whose rate was spent could still have every call scanned, so the
rate would bound none of the scan's work. A caller whose rate is spent is refused before
the scan, at constant cost (`ResourceExhausted`, reason `capacity`). A call the scan
refuses has spent its token and taken nothing else: no slot, no session turn and no paid
time. Admission takes no second token, so a call that runs costs one, as without a set.
Its work is bounded by the request alone, not by the set and not by what a file says it
unpacks to, because nothing is unpacked: two SHA-256 per whole file (one when normalization
leaves it as it is), one per distinctive line when the set has source entries, and for values
at most 8 per run of letters and digits. A part of L bytes has at most L/2 runs, so at most 4
hashes a byte. The most a call carries (about 4.4 MiB: a project's files, steps and artifact
paths at their limits), scanned against a set declaring every value length:

| The call | One core, seconds |
|---|---|
| one-letter words (`a.a.a.`), 4.4 MiB, the slowest input found: 3 hashes a byte | 0.93 |
| ordinary source, 4.4 MiB | 0.45 |
| a gzip of 5,400 headers over one 3 MiB body, 4.1 MiB | 0.36 |
| a zip whose directory names one 2 MiB member 20,000 times, 3.8 MiB | 0.27 |

(`BenchmarkScanLargeInputs`, a 24-core laptop, load average 4, 2026-12-23.) The two archives
are there because releases that opened archives took 25 s and more than 40 s on them;
`TestLargeInputsAreScannedInBoundedTime` holds these and three more to a bound counted in
hashes, and to a loose limit of one minute. At most half the
daemon's cores scan at once, and any one caller at most a quarter of those, so such
requests cannot take every core, and one caller's stream of them does not make every
other caller's calls wait behind it.

A call waiting for a scan holds its decoded request, up to about 4.4 MiB, and nothing
before admission frees it, so the calls that may wait are bounded too: beyond those
scanning, as many as admission runs at once, `SANDBOX_MAX_CONCURRENT` in all and
`SANDBOX_PER_KEY_CONCURRENT` of one caller's. A call past that is refused at once, not
dispatched (`ResourceExhausted`, reason `capacity`), as admission would refuse it. The
numbers are admission's so that a caller within what the daemon would run is never
refused for having to wait, and they keep the waiting requests to half of what the
daemon may be decoding at once (twice `SANDBOX_MAX_CONCURRENT`): at the default of 8,
the scan holds at most 8 waiting requests, about 35 MiB, plus one for each scan
running.

Since each scanned call spends a rate token, one caller's scans cost at most about 1 s of
a core per token: through fresh runs, at the default `SANDBOX_RATE_PER_MIN` of 30, half a
core over a minute. Session calls have a rate of their own, 600 a minute by
default, which at that worst case would be ten cores; so for a
caller scanning session calls back to back, its share of the scan slots (a quarter of
them) bounds the cores its scans hold, at any moment and over the minute.

## What it states

Every call's audit line carries `withheld_scan`, one word, the strongest answer that holds:

| `withheld_scan` | Meaning |
|---|---|
| `found` | an entry was found, in either mode (some part may be unread as well) |
| `not_read` | nothing was found, and a part was not read |
| `not_found` | nothing was found, and no part was one the scan knows it does not read |
| `exempt`, `not_scanned` | the caller is exempt; a module run |

Beside it: `withheld_set` (the SHA-256 of the set file as loaded), `withheld_found` when
anything was found (labels, whatever their mode), and `withheld_not_read` when a part was not
read, whatever the first word says (each part and why, such as `files[0].content: base64`).
A find, or a part not read, also gets a line of its
own the moment the scan ends (`withheld material refused`, `withheld material found` or
`withheld scan did not read every part`, with `withheld_refused`, the caller, the request's sizes, its
`trace_id` and, for a session call, the session), so a find in a call that admission
then refuses (the caller's concurrency, no free slot) is still written down. A daemon without a
set states nothing.

A caller learns of an unread part when its call is refused for one. The refusal carries, beside
its text, an error detail a program can read, `plimsoll.v1.ShipScanNotRead`: each part's place
(`files[0].content`) and the word from the table of "What it does not read", for the first
eight, and how many more there are. A client that does not know the detail ignores it.

## Limits

- Neither the response nor the run record states the scan yet: a signed record shows
  what ran, not that it was scanned. Until it does, the audit line is the operator's
  evidence, and a caller learns of a find, or of a part not read, only through a refusal.
- An image a hosted provider keeps is scanned only if its operator runs
  `plimsoll-withheld scan-image` before pushing it ("Images"); the daemon scans the
  docker provider's images alone.
- What a run fetches through a [INTERNAL · capability grant →](capability-grants.md) is not
  scanned, nor is the client a grant places in the sandbox.
- Nothing is opened or decoded. A file that starts as one of the listed packed or encoded
  forms is stated not read; any other form is searched as plain bytes, and withheld material in
  it is missed and not stated ("What it does not read").
- A file entry written by hand with `sha256sum` finds only the bytes it was taken of; a
  copy with other line endings or trailing whitespace passes it. A value entry written by
  hand finds nothing unless its digest is of the value in lowercase with no newline
  (`printf '%s' 731904 | sha256sum`, not `echo`). The daemon loads both without a word, since
  a digest does not say what was hashed; `plimsoll-withheld check`, run with the files the set
  was made from, lists a value entry that can never match and a file entry taken as written.
- A write split across several file calls is scanned one piece at a time, each piece as
  a whole file of its own. A file call carries at most 4 MiB, so `Workspace.write` of a
  larger file writes it in pieces, and a client can split a smaller one too: a file entry
  for the whole file then matches no piece, so a withheld file shipped that way, even by
  mistake, is not found by it. A source entry still finds a piece that holds enough of the
  file's distinctive lines, and a value entry a value that lies whole inside one piece.
- A file entry matches the whole file: an edited copy, or the harness's code pasted into
  a larger file, is not found by it. A source entry finds those when a third of the
  file's distinctive lines are there; it misses a few copied lines and code rewritten
  line by line. A distinctive value withheld from the code (a constant table, an unusual
  name) catches some of those.
- A value is found only as whole runs of letters and digits, written as it is.
