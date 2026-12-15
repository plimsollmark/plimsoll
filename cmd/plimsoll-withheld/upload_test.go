package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/withheld"
)

// The scan before an upload plimsoll does not drive (a dataset, a mount, a Space):
// docs/ship-scan.md, "Before an upload". Measured gaps of 2026-12-13, each pinned here.

// uploadSet writes a refuse-mode set withholding one harness file and two values, and
// returns its path and the harness's content.
func uploadSet(t *testing.T, dir string) (string, string) {
	t.Helper()
	var sim strings.Builder
	for i := range 12 {
		fmt.Fprintf(&sim, "def hidden_case_%d(state, params):\n    return state.position * %d + params.offset\n", i, i)
	}
	write(t, filepath.Join(dir, "src", "harness", "sim.py"), sim.String())
	write(t, filepath.Join(dir, "src", "seeds.txt"), "731904\nkestrel-42\n")
	var set bytes.Buffer
	if _, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "src", "harness"),
		"-values", filepath.Join(dir, "src", "seeds.txt")}, &set, io.Discard); err != nil {
		t.Fatal(err)
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())
	return setPath, sim.String()
}

func gzipped(t *testing.T, b []byte) string {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	if _, err := gz.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// A dataset's parts are each scanned as a call of their own: three gzip parts that each
// decompress to well inside the per-call archive bound, and together pass it, still have
// the seed in the last one found. Scanned as one call (before 2026-12-13) the bound was
// reached in the second part and the seed in the third was never read.
func TestScanReadsEachFileAsItsOwnCall(t *testing.T) {
	dir := t.TempDir()
	setPath, _ := uploadSet(t, dir)
	part := bytes.Repeat([]byte("17,0.25,row\n"), (withheld.MaxArchiveBytes/2)/12)
	ds := filepath.Join(dir, "dataset")
	write(t, filepath.Join(ds, "part0.csv.gz"), gzipped(t, part))
	write(t, filepath.Join(ds, "part1.csv.gz"), gzipped(t, part))
	write(t, filepath.Join(ds, "part2.csv.gz"), gzipped(t, append(append([]byte{}, part...), "99,0.5,731904\n"...)))
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, ds}, &out, io.Discard)
	if want := "seeds.txt:1 (refuse): " + filepath.ToSlash(filepath.Join(ds, "part2.csv.gz")); err != nil || code != 1 ||
		!strings.Contains(out.String(), want) || strings.Contains(out.String(), "incomplete") {
		t.Fatalf("scan: %d, %v; want %q and no incomplete part in:\n%s", code, err, want, out.String())
	}
}

// Uploaders send a linked file's bytes (Hugging Face's upload_folder, the Kaggle CLI,
// Modal's mounts), so the scan follows symbolic links: a link to the harness outside the
// folder, a link to a directory, a link's own target text; a loop ends, a link to nothing
// is skipped and said. Before 2026-12-13 every link was skipped and the folder was clean.
func TestScanFollowsSymbolicLinks(t *testing.T) {
	dir := t.TempDir()
	setPath, _ := uploadSet(t, dir)
	write(t, filepath.Join(dir, "elsewhere", "config.json"), `{"seed": "731904"}`)
	up := filepath.Join(dir, "upload")
	write(t, filepath.Join(up, "README.md"), "a dataset\n")
	for _, l := range []struct{ target, link string }{
		{filepath.Join(dir, "src", "harness", "sim.py"), filepath.Join(up, "model.py")},
		{filepath.Join(dir, "elsewhere"), filepath.Join(up, "conf")},
		{up, filepath.Join(up, "loop")},                                   // a directory linking to its own parent
		{filepath.Join(dir, "missing"), filepath.Join(up, "gone")},        // a link to nothing
		{"/opt/kestrel-42/data", filepath.Join(up, "named")},              // its target text holds a value
		{filepath.Join(dir, "nowhere"), filepath.Join(up, "seed-731904")}, // a link to nothing, named after a seed
	} {
		if err := os.Symlink(l.target, l.link); err != nil {
			t.Skip("symbolic links:", err)
		}
	}
	var out, errs bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, up}, &out, &errs)
	at := func(name string) string { return filepath.ToSlash(filepath.Join(up, name)) }
	for _, want := range []string{
		"harness/sim.py (refuse): " + at("model.py"),
		"seeds.txt:1 (refuse): " + at("conf/config.json"),
		"seeds.txt:2 (refuse): " + at("named") + " (link target)",
		at("seed-731904") + " (path)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in:\n%s", want, out.String())
		}
	}
	if err != nil || code != 1 {
		t.Fatalf("scan: %d, %v\n%s", code, err, out.String())
	}
	if !strings.Contains(errs.String(), at("gone")+" points at nothing") || !strings.Contains(errs.String(), at("loop")+" is a directory already scanned") {
		t.Errorf("stderr:\n%s", errs.String())
	}
	if strings.Count(out.String(), at("loop")) != 0 {
		t.Errorf("the loop was walked:\n%s", out.String())
	}
}

// A link to something that is not a regular file is skipped, never opened: reading a
// named pipe would wait for a writer that never comes.
func TestScanSkipsALinkToANamedPipe(t *testing.T) {
	dir := t.TempDir()
	setPath, _ := uploadSet(t, dir)
	up := filepath.Join(dir, "upload")
	write(t, filepath.Join(up, "README.md"), "a dataset\n")
	fifo := filepath.Join(dir, "fifo")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skip("mkfifo:", err)
	}
	if err := os.Symlink(fifo, filepath.Join(up, "pipe")); err != nil {
		t.Skip("symbolic links:", err)
	}
	var out, errs bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, up}, &out, &errs)
	if err != nil || code != 0 || !strings.Contains(errs.String(), "pipe is not a regular file") {
		t.Fatalf("scan: %d, %v\n%s\nstderr:\n%s", code, err, out.String(), errs.String())
	}
}

// scan's exit status is scan-image's: 1 on a find, 3 when nothing was found but a file
// was not read whole (before 2026-12-13, 1), 0 when clean; the last line of the two
// without a find names the set.
func TestScanExitStatusIsScanImages(t *testing.T) {
	dir := t.TempDir()
	setPath, _ := uploadSet(t, dir)
	digest := func() string {
		set, err := withheld.Load(setPath)
		if err != nil {
			t.Fatal(err)
		}
		return set.Digest()
	}()
	bomb := filepath.Join(dir, "bomb")
	write(t, filepath.Join(bomb, "zeros.gz"), gzipped(t, make([]byte, withheld.MaxArchiveBytes+1)))
	write(t, filepath.Join(bomb, "ok.txt"), "nothing here\n")
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, bomb}, &out, io.Discard)
	if want := "nothing found, 1 of 2 files not read whole, against set " + digest + "\n"; err != nil || code != 3 || !strings.HasSuffix(out.String(), want) {
		t.Fatalf("scan: %d, %v; want the last line %q in:\n%s", code, err, want, out.String())
	}
	found := filepath.Join(dir, "found")
	write(t, filepath.Join(found, "a.txt"), "seed=731904\n")
	write(t, filepath.Join(found, "b.txt"), "nothing\n")
	out.Reset()
	code, err = run([]string{"scan", "-set", setPath, found}, &out, io.Discard)
	if want := "seeds.txt:1 (refuse): " + filepath.ToSlash(filepath.Join(found, "a.txt")) + "\n"; err != nil || code != 1 || out.String() != want {
		t.Fatalf("scan: %d, %v; want %q, got:\n%s", code, err, want, out.String())
	}
	out.Reset()
	code, err = run([]string{"scan", "-set", setPath, filepath.Join(found, "b.txt")}, &out, io.Discard)
	if want := "clean: 1 files against set " + digest + "\n"; err != nil || code != 0 || out.String() != want {
		t.Fatalf("scan: %d, %v; want %q, got:\n%s", code, err, want, out.String())
	}
}

// A file larger than the scan reads of one file is scanned up to the bound and stated
// not read whole, so its exit status is 3, not 0.
func TestScanStatesAFileOverTheBound(t *testing.T) {
	old := maxScanFileBytes
	maxScanFileBytes = 1 << 10
	t.Cleanup(func() { maxScanFileBytes = old })
	dir := t.TempDir()
	setPath, _ := uploadSet(t, dir)
	big := filepath.Join(dir, "big")
	write(t, filepath.Join(big, "rows.csv"), strings.Repeat("17,0.25,row\n", 200)+"seed 731904\n")
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, big}, &out, io.Discard)
	if want := "incomplete: " + filepath.ToSlash(filepath.Join(big, "rows.csv")) + ": " + withheld.BoundFileBytes.Text(); err != nil || code != 3 || !strings.Contains(out.String(), want) {
		t.Fatalf("scan: %d, %v; want %q in:\n%s", code, err, want, out.String())
	}
	write(t, filepath.Join(big, "rows.csv"), "seed 731904\n"+strings.Repeat("17,0.25,row\n", 200))
	out.Reset()
	code, err = run([]string{"scan", "-set", setPath, big}, &out, io.Discard)
	if err != nil || code != 1 || !strings.Contains(out.String(), "seeds.txt:1 (refuse)") {
		t.Fatalf("a find in the part read: %d, %v\n%s", code, err, out.String())
	}
}

// hookRepo is a repository with the pre-push hook docs/ship-scan.md prints installed as
// written, its remote "origin", and git run with plimsoll-withheld on PATH.
type hookRepo struct {
	t      *testing.T
	dir    string // the test's folder; TMPDIR of every git command, so the hook's temporary folder is in it
	repo   string
	set    string
	sim    string // the withheld harness's content
	bin    string
	tmpdir string
	hook   string // the hook as installed
}

func newHookRepo(t *testing.T) *hookRepo {
	t.Helper()
	for _, tool := range []string{"git", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool, "not found")
		}
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "ship-scan.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```sh\n(#!/bin/sh\n# \\.git/hooks/pre-push.*?)```").FindSubmatch(page)
	if m == nil {
		t.Fatal("docs/ship-scan.md holds no pre-push hook")
	}
	h := &hookRepo{t: t, dir: t.TempDir()}
	h.set, h.sim = uploadSet(t, h.dir)

	// plimsoll-withheld on PATH is this test binary, through TestMain.
	h.bin = filepath.Join(h.dir, "bin")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(h.bin, "plimsoll-withheld"), "#!/bin/sh\nPLIMSOLL_WITHHELD_TEST_MAIN=1 exec '"+self+"' \"$@\"\n")
	if err := os.Chmod(filepath.Join(h.bin, "plimsoll-withheld"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.tmpdir = filepath.Join(h.dir, "tmp")
	if err := os.MkdirAll(h.tmpdir, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := strings.ReplaceAll(string(m[1]), "/path/to/withheld.json", h.set)
	h.hook = hook

	h.newRemote("space-origin.git")
	h.repo = filepath.Join(h.dir, "space")
	if out, err := exec.Command("git", "init", "-q", "-b", "main", h.repo).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	h.git("config", "user.email", "test@example.invalid")
	h.git("config", "user.name", "test")
	h.git("remote", "add", "origin", filepath.Join(h.dir, "space-origin.git"))
	write(t, filepath.Join(h.repo, ".git", "hooks", "pre-push"), hook)
	if err := os.Chmod(filepath.Join(h.repo, ".git", "hooks", "pre-push"), 0o755); err != nil {
		t.Fatal(err)
	}
	return h
}

// newRemote makes an empty bare repository in the test's folder and returns its path.
func (h *hookRepo) newRemote(name string) string {
	h.t.Helper()
	remote := filepath.Join(h.dir, name)
	if out, err := exec.Command("git", "init", "-q", "--bare", remote).CombinedOutput(); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	return remote
}

// gitIn runs git in repo; a push answers "pushed" or "refused" and git's output.
func (h *hookRepo) gitIn(repo string, args ...string) string {
	h.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"TMPDIR="+h.tmpdir, "PATH="+h.bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if args[0] == "push" {
		if err != nil {
			return "refused\n" + string(out)
		}
		return "pushed\n" + string(out)
	}
	if err != nil {
		h.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (h *hookRepo) git(args ...string) string { h.t.Helper(); return h.gitIn(h.repo, args...) }

// commit writes files (path to content) into the working tree and commits them.
func (h *hookRepo) commit(msg string, files map[string]string) {
	h.t.Helper()
	for p, c := range files {
		write(h.t, filepath.Join(h.repo, p), c)
	}
	h.git("add", ".")
	h.git("commit", "-qm", msg)
}

// The pre-push hook docs/ship-scan.md gives, run as written against a repository whose
// working tree is clean and whose pushed history holds the harness (deleted in a later
// commit) and, in a commit message, a seed. A scan of the working tree passes it; the
// hook refuses the push. A new branch pushes only what no branch of that remote holds.
func TestPrePushHookOfTheDocs(t *testing.T) {
	h := newHookRepo(t)
	h.commit("first", map[string]string{"app.py": "print('hello')\n"})
	if out := h.git("push", "-q", "origin", "main"); !strings.HasPrefix(out, "pushed") {
		t.Fatalf("a clean first push: %s", out)
	}

	h.commit("add the model", map[string]string{"vendor/model.py": h.sim})
	h.git("rm", "-q", "vendor/model.py")
	h.git("commit", "-qm", "tune for seed 731904")
	var out bytes.Buffer
	if code, err := run([]string{"scan", "-set", h.set, filepath.Join(h.repo, "app.py")}, &out, io.Discard); err != nil || code != 0 {
		t.Fatalf("the working tree: %d, %v\n%s", code, err, out.String())
	}
	got := h.git("push", "origin", "main")
	if !strings.HasPrefix(got, "refused") || !strings.Contains(got, "harness/sim.py (refuse)") || !strings.Contains(got, "seeds.txt:1 (refuse)") {
		t.Fatalf("the push of the harness's history:\n%s", got)
	}
	if strings.Contains(got, "731904") || strings.Contains(got, "hidden_case") {
		t.Fatalf("the hook printed a withheld value:\n%s", got)
	}

	// History the remote already holds is not scanned again: once main is pushed past the
	// hook, a new branch with one clean commit on it passes.
	if got := h.git("push", "-q", "--no-verify", "origin", "main"); !strings.HasPrefix(got, "pushed") {
		t.Fatalf("a push past the hook: %s", got)
	}
	h.git("checkout", "-q", "-b", "clean")
	h.commit("notes", map[string]string{"notes.md": "ok\n"})
	if got := h.git("push", "origin", "clean"); !strings.HasPrefix(got, "pushed") {
		t.Fatalf("a clean new branch:\n%s", got)
	}

	// A second remote holds none of it: main pushed there for the first time sends the whole
	// history, the harness's included, though origin holds all of it. The hook as printed
	// before 2026-12-15 skipped every commit any remote held, and passed this push unscanned.
	h.git("remote", "add", "space", h.newRemote("space.git"))
	if got := h.git("push", "space", "main"); !strings.HasPrefix(got, "refused") || !strings.Contains(got, "harness/sim.py (refuse)") {
		t.Fatalf("main pushed to a second remote:\n%s", got)
	}
}

// A remote branch at a commit this repository does not hold (someone else pushed it) is
// overwritten by a forced push of clean history: the hook scans what that remote's branches
// held when last fetched does not, and passes. Before 2026-12-15 its git log of
// REMOTE..LOCAL failed on the unknown commit and refused every such push.
func TestPrePushHookOverAnUnknownRemoteCommit(t *testing.T) {
	h := newHookRepo(t)
	other := filepath.Join(h.dir, "other")
	h.gitIn(h.dir, "clone", "-q", filepath.Join(h.dir, "space-origin.git"), other)
	h.gitIn(other, "-c", "user.email=o@example.invalid", "-c", "user.name=o", "commit", "-q", "--allow-empty", "-m", "theirs")
	if got := h.gitIn(other, "push", "-q", "origin", "HEAD:main"); !strings.HasPrefix(got, "pushed") {
		t.Fatalf("the other clone's push: %s", got)
	}
	h.commit("first", map[string]string{"app.py": "print('hello')\n"})
	if got := h.git("push", "--force", "origin", "main"); !strings.HasPrefix(got, "pushed") {
		t.Fatalf("a clean forced push over a commit not held here:\n%s", got)
	}
}

// A tree entry's name is the commits' author's to choose, and git's own checks of a fetch
// are off by default, so a pushed tree can hold entries named "..". git rev-list --objects
// joins the names into the path "../../../outside.txt". The hook as printed before
// 2026-12-15 wrote each blob to its temporary folder joined with that path, which put the
// author's bytes outside the folder (on a real machine, over .git/config). The hook now
// writes each blob under its object ID alone and refuses such a path.
func TestPrePushHookRefusesADotDotTreeEntry(t *testing.T) {
	h := newHookRepo(t)
	b := strings.TrimSpace(h.gitStdin("payload from the commits' author\n", "hash-object", "-w", "--stdin"))
	tree := h.literalTree("100644", "outside.txt", b)
	for range 3 {
		tree = h.literalTree("40000", "..", tree)
	}
	c := strings.TrimSpace(h.git("commit-tree", "-m", "dot dot", tree))
	h.git("update-ref", "refs/heads/main", c)

	got := h.git("push", "origin", "main")
	escaped := filepath.Join(h.dir, "outside.txt")
	if _, err := os.Stat(escaped); err == nil {
		t.Fatalf("the hook wrote a blob outside its folder, at %s:\n%s", escaped, got)
	}
	if !strings.HasPrefix(got, "refused") || !strings.Contains(got, "../../../outside.txt") {
		t.Fatalf("a push whose tree holds \"..\" entries:\n%s", got)
	}
	left, err := os.ReadDir(h.tmpdir)
	if err != nil || len(left) != 0 {
		t.Fatalf("the hook left %v behind in TMPDIR (%v)", left, err)
	}
}

// gitStdin runs git in the repository with input on its standard input.
func (h *hookRepo) gitStdin(input string, args ...string) string {
	h.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", h.repo}, args...)...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatalf("git %v: %v", args, err)
	}
	return string(out)
}

// literalTree writes a tree object of one entry, unchecked (git mktree refuses a ".." name),
// and returns its ID.
func (h *hookRepo) literalTree(mode, name, id string) string {
	h.t.Helper()
	raw, err := hex.DecodeString(id)
	if err != nil {
		h.t.Fatal(err)
	}
	entry := append([]byte(mode+" "+name+"\x00"), raw...)
	cmd := exec.Command("git", "-C", h.repo, "hash-object", "-w", "--literally", "-t", "tree", "--stdin")
	cmd.Stdin = bytes.NewReader(entry)
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatalf("hash-object --literally: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestMain lets the pre-push hook's test run this binary as plimsoll-withheld.
func TestMain(m *testing.M) {
	if os.Getenv("PLIMSOLL_WITHHELD_TEST_MAIN") == "1" {
		main()
	}
	os.Exit(m.Run())
}
