// Command plimsoll-withheld builds a withheld set for plimsolld's ship scan
// (PLIMSOLL_WITHHELD_FILE) from the files and values that must never enter a sandbox,
// and scans a directory, or a container image, against a set offline. It writes digests,
// never a value, and never contacts a plimsoll daemon. docs/ship-scan.md is the
// operator's account.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/plimsollmark/plimsoll/internal/boundedfile"
	"github.com/plimsollmark/plimsoll/internal/printable"
	"github.com/plimsollmark/plimsoll/internal/withheld"
)

const usage = `Usage:
  plimsoll-withheld build -mode MODE [-exempt ID ...] [-file PATH ...] [-source PATH ...]
                          [-values PATH ...] [-files-mode MODE] [-source-mode MODE]
                          [-values-mode MODE] [-min-length N]
      Write a withheld set to stdout. A -file PATH is a file, or a directory whose
      regular files are each added, matched whole (after line endings and trailing
      whitespace are normalized); each is labeled by its path from PATH's parent
      (-file /srv/harness labels /srv/harness/sim.py as harness/sim.py), since a
      refusal shows the caller the label. Symbolic links are not followed, and an
      empty file is skipped (it would match every empty file). A -source PATH is
      labeled the same way, and each of its files is found when a shipped file holds
      a third of its distinctive lines (24 bytes or longer with spaces removed, not
      a comment; at least 8 of them), so an edited, reformatted or bundled copy is
      found; a file with fewer than 8 such lines is skipped. Its entries are in audit
      mode unless -source-mode says otherwise: in refuse mode a refusal tells the
      caller its file holds enough of the harness's lines, which an agent holding
      some of them could use to test guesses at the rest. A -values PATH holds
      one value per line (a seed, a hidden answer, a key; blank lines and lines
      starting with # are skipped), each found where it occupies whole runs of
      letters and digits, in any letter case, as written; a value holding a space is
      also withheld with + for the space, as form encoding writes it. MODE is refuse (the
      call is refused and the caller told) or audit (the call runs and only the
      operator's audit line names the find): -mode is the set's, -files-mode and
      -values-mode override it for those entries. -exempt names a caller (from PLIMSOLL_CLIENTS_FILE) that is not
      scanned, such as the judge that ships the hidden cases. -min-length is the
      shortest value accepted (default 6, at least 4).

  plimsoll-withheld scan -set FILE [-format text|sarif] PATH ...
      Scan files, or directories of them, against a set, each file as the daemon
      would scan a call carrying that one file: as the bytes it holds, with nothing
      opened or decoded. List what was found, and each file not read: an archive, a
      compressed file, a picture, a PDF, or a file that starts as base64 or as escape
      codes (the daemon refuses a call carrying one when the set has a refuse entry),
      and one larger than the 1 GiB read of one file. To have what is in an archive
      scanned, unpack it and scan the folder. Run it before an upload plimsoll does
      not drive (a dataset, a mount, a Space). Symbolic links are followed, as
      uploaders send a linked file's bytes, and each link's target text is scanned; a
      directory reached twice is walked once. Exit status 1 when anything was found, 3
      when nothing was found but a file was not read, 0 when nothing was found and
      no file was one the scan knows it does not read.

  plimsoll-withheld check -set FILE PATH ...
      Scan the files and values files a set was made from, and list each entry
      none of them holds: an entry the daemon could never find, such as a value's
      digest taken with echo, whose newline is part of the digest, or of the value
      in capitals; and each file entry that is a file's digest as written (taken
      with sha256sum), which finds only that copy byte for byte, not the file with
      other line endings, trailing whitespace or no final newline. Run it on any set
      written or edited by hand, with every file and values file its entries came
      from. Exit status 1 when an entry is never found or is taken as written, 0 when
      every entry is found as the builder writes it. When an entry is not found, the
      files that were not read (an archive, encoded text) are listed as well.

  plimsoll-withheld scan-image -set FILE [-format text|sarif] IMAGE
  plimsoll-withheld scan-image -set FILE [-format text|sarif] -archive PATH
      Scan a container image against a set, as docker save writes it (from the
      docker CLI, or a saved archive): every regular file of every layer on its own,
      with its path, so a file a later layer deletes is still found (it is still in
      the image's bytes), and the image configuration (its environment, labels and
      build history) whole. Run it before an image is pushed anywhere a sandbox
      provider stores it: whoever stores and runs an image can read it. A file
      larger than 64 MiB, and a file that is itself an archive, compressed, a picture,
      a PDF or encoded text (any real image has some) is listed as not read. So is
      every layer the image's manifest lists that the scan does not open as a tar, plain
      or gzipped (one compressed with zstd, say, or in the old Unix V7 tar form), and an
      archive with no manifest.json that lists its layers. Exit status 1 when anything
      was found, 3 when nothing was found but something was not read, 0 when nothing was
      found and no part was one the scan knows it does not read; the last line states
      how many files were searched (one listed as not read is searched as the bytes it
      holds), how many of the layers listed were read, the image ID and the set's digest.

  -format sarif writes either scan's result as a SARIF 2.1.0 file instead, for
  GitHub code scanning and other readers of the standard: one result per find
  (rule find) and per file not read (rule unreadable), each naming the
  entry's label, the file's path (in an image, the layer and the path) and, for a
  value found in a line of a scanned file, the line. It holds no withheld value
  and no file content, and does not name a path the scan finds a value in; it is
  scanned against the set before it is written, and nothing is written when a
  label, a layer's name or a path given on the command line holds a value. The
  exit status is the same as the text output's.

  plimsoll-withheld known-unreadable -set FILE -known FILE IMAGE
      Create or update the known-unreadable list for this image's inspected content
      ID, keeping every other image's list. Records each unreadable file's path,
      reason and whole size. Run after reviewing what scan-image did not read.
      This acknowledges unread bytes; it does not prove they hold no withheld
      material. A rebuilt image has a new ID and needs a new list. The daemon reads
      it through PLIMSOLL_WITHHELD_KNOWN_FILE and refuses any unreadable file not
      listed with the same ID, path, reason and size, for audit-only sets too.
      Updates are atomic; concurrent writers refuse while FILE.lock exists. After
      an interrupted writer, check it has stopped before removing that directory.

The set holds SHA-256 digests and labels (a file's path, a values file's name and
line), never a value. A short value is still recovered from its digest by trying
every candidate, so a set of short seeds is as sensitive as the seeds. The set's own
digest, which a scan's last line and the daemon's log state, tells nothing of them:
build writes a random nonce into each set. A set without one (written by hand, or by an
earlier release) gives its short values away to whoever reads its digest: rebuild it.
`

// maxScanFileBytes is withheld.MaxFileBytes, a variable so a test can lower it.
var maxScanFileBytes int64 = withheld.MaxFileBytes

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func main() {
	code, err := run(os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		// An error can carry a file's name or content, an image's or a set's words: none may
		// rewrite the operator's screen.
		fmt.Fprintln(os.Stderr, "plimsoll-withheld:", printable.Text(err.Error()))
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprint(os.Stderr, "\n"+usage)
		}
		if code == 0 {
			code = 2
		}
	}
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		return 2, usageError("a command is required")
	}
	switch args[0] {
	case "build":
		return 0, build(args[1:], stdout, stderr)
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "check":
		return check(args[1:], stdout, stderr)
	case "known-unreadable":
		code, err := knownUnreadable(args[1:], stdout, stderr)
		if err != nil {
			err = errors.New(withheld.CleanWhere(err.Error()))
		}
		return code, err
	case "scan-image":
		return scanImage(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0, nil
	}
	return 2, usageError(fmt.Sprintf("unknown command %q", args[0]))
}

// usageError is an error main follows with the usage text, which it prints apart, since
// an error's own text is printed with its line breaks escaped.
type usageError string

func (e usageError) Error() string { return string(e) }

type setFile struct {
	Version       int      `json:"version"`
	Mode          string   `json:"mode"`
	Nonce         string   `json:"nonce"`
	ExemptCallers []string `json:"exempt_callers,omitempty"`
	Entries       []entry  `json:"entries"`
}

type entry struct {
	Kind     withheld.Kind `json:"kind"`
	SHA256   string        `json:"sha256,omitempty"`
	Length   int           `json:"length,omitempty"`
	Lines    []string      `json:"lines,omitempty"`
	MinLines int           `json:"min_lines,omitempty"`
	Label    string        `json:"label"`
	Mode     string        `json:"mode,omitempty"`
}

func build(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("build", flag.ContinueOnError)
	var files, sources, values, exempt listFlag
	mode := fl.String("mode", "", "the set's mode: refuse or audit")
	filesMode := fl.String("files-mode", "", "mode for -file entries (default: -mode)")
	sourceMode := fl.String("source-mode", string(withheld.ModeAudit), "mode for -source entries")
	valuesMode := fl.String("values-mode", "", "mode for -values entries (default: -mode)")
	minLength := fl.Int("min-length", withheld.DefaultMinValueBytes, "shortest value accepted")
	fl.Var(&files, "file", "a file, or a directory of files, to withhold whole (repeatable)")
	fl.Var(&sources, "source", "a file, or a directory of files, whose lines to withhold (repeatable)")
	fl.Var(&values, "values", "a file of values, one per line (repeatable)")
	fl.Var(&exempt, "exempt", "a caller ID that is not scanned (repeatable)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fl.Arg(0))
	}
	if len(files) == 0 && len(sources) == 0 && len(values) == 0 {
		return errors.New("name at least one -file, -source or -values")
	}
	nonce := make([]byte, withheld.NonceBytes)
	_, _ = rand.Read(nonce) // crypto/rand's never fails
	out := setFile{Version: withheld.Version, Mode: *mode, Nonce: hex.EncodeToString(nonce), ExemptCallers: exempt}
	seen := map[string]string{} // kind/digest -> label
	// add adds e unless an entry already holds its digest; quiet is for a value's
	// extra form, which may equal another value without that being worth a line.
	add := func(e entry, quiet bool) {
		key := string(e.Kind) + "/" + e.SHA256 + strings.Join(e.Lines, "")
		if first, dup := seen[key]; dup {
			if !quiet {
				same := "the same content as"
				if e.Kind == withheld.KindValue {
					same = "the same value (in any letter case) as"
				}
				fmt.Fprintln(stderr, printable.Text(fmt.Sprintf("plimsoll-withheld: %s is %s %s; kept once", e.Label, same, first)))
			}
			return
		}
		seen[key] = e.Label
		out.Entries = append(out.Entries, e)
	}
	for _, root := range files {
		err := eachFile(root, stderr, func(path, name string, content []byte) error {
			if len(withheld.Normalize(content)) == 0 {
				fmt.Fprintf(stderr, "plimsoll-withheld: %s is empty (or only blank lines); skipped, since it would match every empty file\n", withheld.CleanWhere(path))
				return nil
			}
			d := withheld.FileDigest(content)
			add(entry{Kind: withheld.KindFile, SHA256: hex.EncodeToString(d[:]), Label: label(name), Mode: *filesMode}, false)
			return nil
		})
		if err != nil {
			return err
		}
	}
	for _, root := range sources {
		n := 0
		err := eachFile(root, stderr, func(path, name string, content []byte) error {
			digests := withheld.SourceDigests(content)
			if len(digests) < withheld.MinSourceLines {
				fmt.Fprintf(stderr, "plimsoll-withheld: %s has %d distinctive lines, fewer than the %d a source entry needs; skipped\n", withheld.CleanWhere(path), len(digests), withheld.MinSourceLines)
				return nil
			}
			lines := make([]string, len(digests))
			for i, d := range digests {
				lines[i] = hex.EncodeToString(d[:])
			}
			// A third of the lines: an edited copy keeps most of them, an unrelated
			// file shares few.
			minLines := withheld.DefaultMinLines(len(lines))
			add(entry{Kind: withheld.KindSource, Lines: lines, MinLines: minLines, Label: label(name), Mode: *sourceMode}, false)
			n++
			return nil
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%s holds no file with %d distinctive lines", root, withheld.MinSourceLines)
		}
	}
	for _, path := range values {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for n := 1; sc.Scan(); n++ {
			v := bytes.TrimSpace(sc.Bytes())
			if len(v) == 0 || v[0] == '#' {
				continue
			}
			// The value is never in an error: it is the secret.
			if err := withheld.CheckValue(v, *minLength); err != nil {
				return fmt.Errorf("%s line %d: %w", path, n, err)
			}
			name := label(fmt.Sprintf("%s:%d", filepath.Base(path), n))
			// The value, and with + for each space (form encoding, which the scan does
			// not decode, since in code + is a plus): one entry to the scan, by label.
			for i, form := range [][]byte{v, bytes.ReplaceAll(v, []byte(" "), []byte("+"))} {
				if i > 0 && bytes.Equal(form, v) {
					break
				}
				sum := withheld.ValueDigest(form)
				add(entry{Kind: withheld.KindValue, SHA256: hex.EncodeToString(sum[:]), Length: len(form), Label: name, Mode: *valuesMode}, i > 0)
			}
		}
		if err := sc.Err(); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	// What the daemon would refuse to load is never written.
	if _, err := withheld.Parse(raw); err != nil {
		return err
	}
	_, err = stdout.Write(printable.JSON(raw))
	return err
}

// formatFlag adds -format to fl: text (the default) or sarif.
func formatFlag(fl *flag.FlagSet) *string {
	return fl.String("format", "text", "the output: text, or sarif (SARIF 2.1.0, for GitHub code scanning)")
}

func checkFormat(format string) error {
	if format != "text" && format != "sarif" {
		return fmt.Errorf("-format must be text or sarif, not %q", format)
	}
	return nil
}

// loadSet loads the set a command scans for, whose digest its last line states, and says
// on stderr when that digest gives a value away.
func loadSet(path string, stderr io.Writer) (*withheld.Set, error) {
	set, err := withheld.Load(path)
	if err != nil {
		return nil, err
	}
	if w := set.DigestWarning(); w != "" {
		fmt.Fprintln(stderr, "plimsoll-withheld:", printable.Text(w))
	}
	return set, nil
}

// scannedFile is one file scan read, by its index i in the files: its parts are named
// "fi", "fi (path)" and "fi (link target)" for SARIF, its path otherwise.
type scannedFile struct {
	path string
	// lines holds, for SARIF, the first line each entry found in the file's content is
	// found on (firstLines); nil when nothing was found there or no SARIF is written.
	lines map[string]int
}

func scan(args []string, stdout, stderr io.Writer) (int, error) {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	setPath := fl.String("set", "", "the withheld set file")
	format := formatFlag(fl)
	if err := fl.Parse(args); err != nil {
		return 2, err
	}
	if *setPath == "" || fl.NArg() == 0 {
		return 2, errors.New("scan needs -set FILE and at least one PATH")
	}
	if err := checkFormat(*format); err != nil {
		return 2, err
	}
	set, err := loadSet(*setPath, stderr)
	if err != nil {
		return 2, err
	}
	ctx := context.Background()
	sarif := *format == "sarif"
	t := newTreeScan(ctx, set, sarif)
	for _, root := range fl.Args() {
		if err := eachUploadFile(root, stderr, t.link, t.file); err != nil {
			return 2, err
		}
	}
	res := t.m.result()
	code := 0
	switch {
	case len(res.Found) > 0:
		code = 1
	case len(res.NotRead) > 0:
		code = 3
	}
	if sarif {
		raw, err := scanSARIF(ctx, set, t.files, res)
		if err != nil {
			return 2, err
		}
		_, err = stdout.Write(printable.JSON(raw))
		return code, err
	}
	for _, f := range res.Found {
		fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("%s (%s): %s", f.Label, f.Mode, strings.Join(f.Where, ", "))))
	}
	unread := map[string]bool{}
	for _, in := range res.NotRead {
		fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("not read: %s: %s", in.Where, in.Reason.Text())))
		unread[in.Where] = true
	}
	// A find is its own evidence; the two outcomes without one name the set scanned for.
	switch code {
	case 3:
		fmt.Fprintf(stdout, "not found in what was read; not read: %d of %d files, against set %s\n", len(unread), t.read, printable.Text(set.Digest()))
	case 0:
		fmt.Fprintf(stdout, "not found in what was read: %d files against set %s\n", t.read, printable.Text(set.Digest()))
	}
	return code, nil
}

// treeScan scans a folder's files one by one, each as the daemon scans a call carrying
// that one file (its path and its content), so memory holds one file at a time; and
// merges what each scan found.
type treeScan struct {
	ctx   context.Context
	set   *withheld.Set
	sarif bool
	m     *merged
	files []scannedFile
	read  int // files whose content was read
}

func newTreeScan(ctx context.Context, set *withheld.Set, sarif bool) *treeScan {
	return &treeScan{ctx: ctx, set: set, sarif: sarif, m: newMerged(set)}
}

// name is the part name of file i's part (suffix "", " (path)" or " (link target)").
func (t *treeScan) name(i int, path, suffix string) string {
	if t.sarif {
		return "f" + strconv.Itoa(i) + suffix
	}
	return path + suffix
}

// link scans a symbolic link's target text, as the image scan scans a link's: a path
// into the operator's tree can name a seed. withPath scans the link's own path too, for
// a link not followed to a file (whose scan would scan that path).
func (t *treeScan) link(path, target string, withPath bool) error {
	i := len(t.files)
	t.files = append(t.files, scannedFile{path: path})
	parts := []withheld.Part{{Where: t.name(i, path, " (link target)"), Data: []byte(target)}}
	if withPath {
		parts = append(parts, withheld.Part{Where: t.name(i, path, " (path)"), Data: []byte(path)})
	}
	res, err := t.set.Scan(t.ctx, parts)
	if err != nil {
		return err
	}
	t.m.add(res)
	return nil
}

// file scans one file: content is the file's first bytes, the whole file unless cut.
func (t *treeScan) file(path string, content []byte, cut bool) error {
	i := len(t.files)
	t.files = append(t.files, scannedFile{path: path})
	t.read++
	where := t.name(i, path, "")
	res, err := t.set.Scan(t.ctx, []withheld.Part{
		{Where: t.name(i, path, " (path)"), Data: []byte(path)},
		{Where: where, Data: content, Whole: true}})
	if err != nil {
		return err
	}
	if cut {
		res.NotRead = append(res.NotRead, withheld.NotRead{Where: where, Reason: withheld.ReasonFileBytes})
	}
	if t.sarif {
		for _, f := range res.Found {
			if slices.Contains(f.Where, where) {
				if t.files[i].lines, err = firstLines(t.ctx, t.set, content); err != nil {
					return err
				}
				break
			}
		}
	}
	t.m.add(res)
	return nil
}

// merged gathers the results of many scans into one: each entry found once, in the
// set's order, as one scan lists them, with every place it was found.
type merged struct {
	order   map[string]int // label and mode -> the entry's place in the set
	at      map[string]int // label and mode -> its index in found
	found   []withheld.Finding
	notRead []withheld.NotRead
}

func newMerged(set *withheld.Set) *merged {
	m := &merged{order: map[string]int{}, at: map[string]int{}}
	for i, e := range set.Entries() {
		if _, ok := m.order[e.Label+"\x00"+string(e.Mode)]; !ok {
			m.order[e.Label+"\x00"+string(e.Mode)] = i
		}
	}
	return m
}

func (m *merged) add(r withheld.Result) {
	for _, f := range r.Found {
		key := f.Label + "\x00" + string(f.Mode)
		i, ok := m.at[key]
		if !ok {
			i = len(m.found)
			m.at[key] = i
			m.found = append(m.found, withheld.Finding{Label: f.Label, Mode: f.Mode})
		}
		m.found[i].Where = append(m.found[i].Where, f.Where...)
	}
	m.notRead = append(m.notRead, r.NotRead...)
}

func (m *merged) result() withheld.Result {
	found := slices.Clone(m.found)
	slices.SortStableFunc(found, func(a, b withheld.Finding) int {
		return m.order[a.Label+"\x00"+string(a.Mode)] - m.order[b.Label+"\x00"+string(b.Mode)]
	})
	return withheld.Result{Found: found, NotRead: m.notRead}
}

// check scans the material a set was made from and lists each label (with its mode) it never
// finds: entries that share a label and a mode are one here. The
// daemon cannot tell from a digest whether it was taken of what the scan hashes, so an
// entry written by hand that never matches (a value hashed with its newline, or in
// capitals) loads without a word and scans for nothing; this is where that is caught.
func check(args []string, stdout, stderr io.Writer) (int, error) {
	fl := flag.NewFlagSet("check", flag.ContinueOnError)
	setPath := fl.String("set", "", "the withheld set file")
	if err := fl.Parse(args); err != nil {
		return 2, err
	}
	if *setPath == "" || fl.NArg() == 0 {
		return 2, errors.New("check needs -set FILE and at least one PATH: the files and values files the set was made from")
	}
	set, err := loadSet(*setPath, stderr)
	if err != nil {
		return 2, err
	}
	// Each file on its own, as scan reads them, over the walk build made the set with
	// (symbolic links skipped), since what is checked is what build read.
	t := newTreeScan(context.Background(), set, false)
	var asWritten []string
	for _, root := range fl.Args() {
		err := eachFile(root, stderr, func(path, _ string, content []byte) error {
			// A file entry hashed by hand finds its file, so the scan passes it, but only
			// byte for byte: a copy with other line endings, trailing whitespace or no
			// final newline passes it in a call. The daemon cannot see that; the file is here.
			if e, ok := set.AsWrittenOnly(content); ok {
				asWritten = append(asWritten, fmt.Sprintf("as written: %s (%s) is the digest of %s as written, so it finds only that copy byte for byte; a copy with other line endings, trailing whitespace or no final newline passes it", e.Label, e.Mode, path))
			}
			return t.file(path, content, false)
		})
		if err != nil {
			return 2, err
		}
	}
	res := t.m.result()
	found := map[withheld.Entry]bool{}
	for _, f := range res.Found {
		found[withheld.Entry{Label: f.Label, Mode: f.Mode}] = true
	}
	code := 0
	for _, e := range set.Entries() {
		if !found[e] {
			code = 1
			fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("never found: %s (%s)", e.Label, e.Mode)))
		}
	}
	for _, line := range asWritten {
		code = 1
		fmt.Fprintln(stdout, printable.Text(line))
	}
	if code != 0 {
		// A file not read is why an entry may be missing, and nothing to report otherwise:
		// an archive that is an entry itself is found as that file.
		for _, in := range res.NotRead {
			fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("not read: %s: %s", in.Where, in.Reason.Text())))
		}
		fmt.Fprintln(stdout, "an entry these files do not hold is never found in a call either, and one taken as written misses every other copy: rebuild them with plimsoll-withheld build")
		return code, nil
	}
	fmt.Fprintf(stdout, "every label found: %d in %d files, set %s\n", len(set.Entries()), t.read, printable.Text(set.Digest()))
	return 0, nil
}

// scanSARIF is scan's result as a SARIF file: each part is named by its file's index
// ("f3", "f3 (path)").
func scanSARIF(ctx context.Context, set *withheld.Set, files []scannedFile, res withheld.Result) ([]byte, error) {
	place := func(where string) (sarifPlace, int, error) {
		part := withheld.PartContent
		name, isPath := strings.CutSuffix(where, " (path)")
		if isPath {
			part = withheld.PartPath
		} else if n, isLink := strings.CutSuffix(where, " (link target)"); isLink {
			name, part = n, withheld.PartLinkTarget
		}
		i, err := strconv.Atoi(strings.TrimPrefix(name, "f"))
		if err != nil || !strings.HasPrefix(name, "f") || i < 0 || i >= len(files) {
			return sarifPlace{}, 0, fmt.Errorf("internal: a part named %q", where)
		}
		return sarifPlace{path: files[i].path, part: part}, i, nil
	}
	w := newSARIF(set)
	for _, f := range res.Found {
		for _, at := range f.Where {
			pl, _, err := place(at)
			if err != nil {
				return nil, err
			}
			if pl.part == withheld.PartPath {
				if err := w.hide(ctx, "", pl.path); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, f := range res.Found {
		for _, at := range f.Where {
			pl, i, err := place(at)
			if err != nil {
				return nil, err
			}
			if pl.part == withheld.PartContent {
				pl.line = files[i].lines[f.Label+"\x00"+string(f.Mode)]
			}
			w.find(f, pl)
		}
	}
	for _, in := range res.NotRead {
		pl, _, err := place(in.Where)
		if err != nil {
			return nil, err
		}
		w.unreadable(in, pl)
	}
	return w.bytes(ctx)
}

// imageSARIF is scan-image's result as a SARIF file, the image read (what) its root
// artifact, each layer nested in it and each file in its layer.
func imageSARIF(ctx context.Context, set *withheld.Set, what string, res withheld.ImageResult) ([]byte, error) {
	place := func(where string) sarifPlace {
		if p, ok := res.Places[where]; ok {
			return sarifPlace{layer: p.Layer, path: p.Path, part: p.Part}
		}
		return sarifPlace{path: where, part: withheld.PartContent}
	}
	w := newSARIF(set)
	w.forImage(what)
	for _, f := range res.Found {
		for _, at := range f.Where {
			if pl := place(at); pl.part == withheld.PartPath {
				if err := w.hide(ctx, pl.layer, pl.path); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, f := range res.Found {
		for _, at := range f.Where {
			w.find(f, place(at))
		}
	}
	for _, in := range res.NotRead {
		w.unreadable(in, place(in.Where))
	}
	return w.bytes(ctx)
}

// scanImage scans one image, from the docker CLI or a saved archive, against a set.
func scanImage(args []string, stdout, stderr io.Writer) (int, error) {
	fl := flag.NewFlagSet("scan-image", flag.ContinueOnError)
	setPath := fl.String("set", "", "the withheld set file")
	archivePath := fl.String("archive", "", "an image archive docker save wrote, instead of IMAGE")
	format := formatFlag(fl)
	if err := fl.Parse(args); err != nil {
		return 2, err
	}
	if *setPath == "" || (*archivePath == "") == (fl.NArg() == 0) || fl.NArg() > 1 {
		return 2, errors.New("scan-image needs -set FILE and one IMAGE, or -set FILE and -archive PATH")
	}
	if err := checkFormat(*format); err != nil {
		return 2, err
	}
	set, err := loadSet(*setPath, stderr)
	if err != nil {
		return 2, err
	}
	ctx := context.Background()
	var (
		archive io.Reader
		what    string
		wait    = func() error { return nil }
	)
	if *archivePath != "" {
		f, err := os.Open(*archivePath)
		if err != nil {
			return 2, err
		}
		defer f.Close()
		archive, what = f, "archive "+*archivePath
	} else {
		// The ID first, and the save by that ID, so a tag moved meanwhile cannot make the
		// last line name an image that was not the one read.
		inspect := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", fl.Arg(0))
		inspect.Stderr = stderr
		out, err := inspect.Output()
		if err != nil {
			return 2, fmt.Errorf("docker image inspect %s: %w", fl.Arg(0), err)
		}
		id := strings.TrimSpace(string(out))
		save := exec.CommandContext(ctx, "docker", "save", id)
		save.Stderr = stderr
		pipe, err := save.StdoutPipe()
		if err != nil {
			return 2, err
		}
		if err := save.Start(); err != nil {
			return 2, fmt.Errorf("docker save: %w", err)
		}
		archive, what = pipe, "image "+id+" ("+fl.Arg(0)+")"
		// After the scan: what follows the archive's end marker is drained, so docker save
		// is not left blocked writing it; after a failed scan docker save is stopped.
		wait = func() error {
			if _, err := io.Copy(io.Discard, pipe); err != nil {
				_ = save.Process.Kill()
			}
			return save.Wait()
		}
	}
	res, err := set.ScanImage(ctx, archive)
	if err != nil {
		if c, ok := archive.(io.Closer); ok && *archivePath == "" {
			_ = c.Close() // docker save then stops on a broken pipe
		}
	}
	if werr := wait(); err == nil && werr != nil {
		err = fmt.Errorf("docker save: %w", werr)
	}
	if err != nil {
		return 2, err
	}
	if *format == "sarif" {
		code := 0
		switch {
		case len(res.Found) > 0:
			code = 1
		case len(res.NotRead) > 0:
			code = 3
		}
		raw, err := imageSARIF(ctx, set, what, res)
		if err != nil {
			return 2, err
		}
		_, err = stdout.Write(printable.JSON(raw))
		return code, err
	}
	for _, f := range res.Found {
		fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("%s (%s): %s", f.Label, f.Mode, strings.Join(f.Where, ", "))))
	}
	for _, in := range res.NotRead {
		fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("not read: %s: %s", in.Where, in.Reason.Text())))
	}
	read := fmt.Sprintf("read %d files and %d of the %d layers the manifest lists, of %s against set %s", res.Files, res.Layers, res.Listed, printable.Text(what), printable.Text(set.Digest()))
	switch {
	case len(res.Found) > 0:
		fmt.Fprintf(stdout, "found: %d entries; %s\n", len(res.Found), printable.Text(read))
		return 1, nil
	case len(res.NotRead) > 0:
		fmt.Fprintf(stdout, "not found in what was read; not read: %d parts; %s\n", len(res.NotRead), printable.Text(read))
		return 3, nil
	}
	fmt.Fprintf(stdout, "not found in what was read; %s\n", printable.Text(read))
	return 0, nil
}

// eachFile calls fn on root, or on every regular file under it, in lexical order,
// with the file's path and its name from root's parent. Anything else it meets (a
// symbolic link, a device) is skipped and said on stderr, and a root with no regular
// file is an error: a set built from it would withhold less than its author named.
func eachFile(root string, stderr io.Writer, fn func(path, name string, content []byte) error) error {
	parent := filepath.Dir(filepath.Clean(root))
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			fmt.Fprintf(stderr, "plimsoll-withheld: %s is not a regular file (%s); skipped\n", withheld.CleanWhere(path), printable.Text(d.Type().String()))
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(parent, path)
		if err != nil {
			return err
		}
		n++
		return fn(filepath.ToSlash(path), filepath.ToSlash(name), content)
	})
	if err == nil && n == 0 {
		err = fmt.Errorf("%s holds no regular file", root)
	}
	return err
}

// eachUploadFile calls file on root, or on every regular file under it, in lexical
// order, as an uploader reads a folder: a symbolic link is followed, to a file (its
// target's bytes, under the link's path) or to a directory (walked), and link is called
// with each link's target text first, and withPath when the link is not followed to a
// file, whose call would carry the link's path. Hugging Face's upload_folder, the Kaggle CLI and
// Modal's mounts all send a linked file's bytes (docs/ship-scan.md, "Before an upload").
// A directory reached a second time, through a link or a loop, is not walked again; a
// link to nothing, and anything but a file or a directory, is skipped; each is said on
// stderr. A file is read up to maxScanFileBytes; cut says the bound was reached. A root
// with no regular file is an error, as for eachFile.
func eachUploadFile(root string, stderr io.Writer, link func(path, target string, withPath bool) error, file func(path string, content []byte, cut bool) error) error {
	seen := map[string]bool{}
	n := 0
	skip := func(p, why string) {
		fmt.Fprintf(stderr, "plimsoll-withheld: %s %s; skipped\n", withheld.CleanWhere(p), printable.Text(why))
	}
	var visit func(p string) error
	visit = func(p string) error {
		slash := filepath.ToSlash(p)
		li, err := os.Lstat(p)
		if err != nil {
			return err
		}
		isLink := li.Mode()&fs.ModeSymlink != 0
		fi, err := os.Stat(p)
		if isLink {
			target, rerr := os.Readlink(p)
			if rerr != nil {
				return rerr
			}
			if lerr := link(slash, target, err != nil || !fi.Mode().IsRegular()); lerr != nil {
				return lerr
			}
		}
		if err != nil && isLink {
			if errors.Is(err, fs.ErrNotExist) {
				skip(p, "points at nothing")
			} else {
				skip(p, "cannot be followed (a loop of links, or no permission)")
			}
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			real, err := filepath.EvalSymlinks(p)
			if err != nil {
				return err
			}
			if seen[real] {
				skip(p, "is a directory already scanned")
				return nil
			}
			seen[real] = true
			entries, err := os.ReadDir(p)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if err := visit(filepath.Join(p, e.Name())); err != nil {
					return err
				}
			}
			return nil
		case fi.Mode().IsRegular():
			content, cut, err := readBounded(p)
			if err != nil {
				return err
			}
			if content == nil {
				skip(p, "is not a regular file")
				return nil
			}
			n++
			return file(slash, content, cut)
		}
		skip(p, "is not a regular file ("+fi.Mode().Type().String()+")")
		return nil
	}
	err := visit(root)
	if err == nil && n == 0 {
		err = fmt.Errorf("%s holds no regular file", root)
	}
	return err
}

// readBounded reads the regular file at p up to maxScanFileBytes, cut when there is more,
// and nil content when what was opened is not a regular file (it changed since its stat).
// boundedfile opens without waiting, so a named pipe put in the file's place is refused,
// not waited on, and holds no more than the bound plus one byte.
func readBounded(p string) ([]byte, bool, error) {
	content, cut, err := boundedfile.Read(p, maxScanFileBytes)
	if errors.Is(err, boundedfile.ErrNotRegular) {
		return nil, false, nil
	}
	return content, cut, err
}

// label is s as a label: every byte a label may not hold becomes _, and a long one
// keeps its end, where a path's file name is.
func label(s string) string {
	b := []byte(s)
	for i, c := range b {
		if withheld.CheckLabel(string(c)) != nil {
			b[i] = '_'
		}
	}
	if len(b) > withheld.MaxLabelBytes {
		b = b[len(b)-withheld.MaxLabelBytes:]
	}
	return string(b)
}
