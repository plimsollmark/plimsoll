package sessionkit

import (
	"bytes"
	"context"
	"errors"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These tests join the two halves of the session file commands on this host, with no
// container: the daemon's half (FileCall.Check, RunFile and the answer's reader, in Go) and
// the committed native helper (Rust), whose rules for a malformed call are written twice.

// hostHelper runs the committed helper as a plain process of this host. tree is a scratch
// folder of names that sort, match and print awkwardly.
func hostHelper(t *testing.T) (run FileExec, tree []byte) {
	t.Helper()
	helper, root := testNativeHelper(t), filepath.Join(t.TempDir(), "tree")
	names := []string{"a", "a-", "a-b", "a.b", "a b", "a\nb", "a\x01", "a\xff", "ab", "A", "-", ".x", "!", "\xfe\xff", strings.Repeat("x", 255), "0"}
	var fill func(dir string, depth int)
	fill = func(dir string, depth int) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for i, name := range names {
			path, err := filepath.Join(dir, name), error(nil)
			switch {
			case depth < 2 && i%5 == 0:
				fill(path, depth+1)
			case i%5 == 1:
				err = os.Symlink("a", path)
			default:
				err = os.WriteFile(path, bytes.Repeat([]byte("z"), i), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	fill(root, 0)
	return func(ctx context.Context, argv []string, stdin []byte, outCap, _ int) (ExecResult, error) {
		cmd := exec.CommandContext(ctx, helper, argv[1:]...)
		cmd.Stdin = bytes.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		res := ExecResult{Stdout: out.String(), Stderr: errb.String(), Exited: true}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			res.ExitCode = exit.ExitCode()
		} else if err != nil {
			return res, err
		}
		if len(res.Stdout) > outCap {
			res.Stdout, res.StdoutTruncated = res.Stdout[:outCap], true
		}
		return res, nil
	}, []byte(root)
}

// The pages of a listing, joined by the cursor the daemon's own check accepts, are the
// whole listing, through the daemon's own reader.
func TestRealHelperListingPagesAreTheWholeListing(t *testing.T) {
	run, tree := hostHelper(t)
	list := func(budget uint32, recursive bool, match []byte) ([]FileEntry, int) {
		var all []FileEntry
		var after []byte
		for pages := 1; ; pages++ {
			c := FileCall{Scope: FileScopeSandbox, Op: FileList, Path: tree, Recursive: recursive, Budget: budget, Match: match, After: after}
			if err := c.Check(); err != nil {
				t.Fatalf("the daemon's check refuses a cursor the helper answered (%d bytes): %v", len(after), err)
			}
			ans, end, res, err := RunFile(context.Background(), run, c)
			if err != nil || end != FileAnswered || ans.Error != 0 {
				t.Fatalf("budget %d page %d: end %v, error %v %s, exit %d, %v", budget, pages, end, ans.Error, ans.Errno, res.ExitCode, err)
			}
			all = append(all, ans.Entries...)
			if !ans.More {
				return all, pages
			}
			after = ans.Entries[len(ans.Entries)-1].Path
		}
	}
	same := func(a, b []FileEntry) bool {
		return slices.EqualFunc(a, b, func(x, y FileEntry) bool { return bytes.Equal(x.Path, y.Path) && x.Type == y.Type && x.Size == y.Size })
	}
	for _, recursive := range []bool{true, false} {
		for _, match := range [][]byte{nil, []byte("**/a*"), []byte("**/[!a]*/?")} {
			whole, _ := list(MaxFileListBudget, recursive, match)
			for _, budget := range []uint32{MinFileBudget, 8300, 65536} {
				paged, pages := list(budget, recursive, match)
				if !same(whole, paged) {
					t.Errorf("recursive %v match %q budget %d: %d entries whole, %d in %d pages", recursive, match, budget, len(whole), len(paged), pages)
				}
			}
			if recursive && len(whole) == 0 {
				t.Errorf("match %q: the tree has nothing it matches, so this proved nothing", match)
			}
		}
	}
}

// One rule, two copies: what FileCall.Check passes the helper does not call malformed (its
// exit 2), and what Check refuses the helper refuses as malformed too, but for two calls Check
// alone refuses (its comment says so): a read_many of at most 0 bytes a file, and a list whose
// budget is over MaxFileListBudget and within the helper's own bound.
func TestRealHelperAgreesWhatIsMalformed(t *testing.T) {
	run, tree := hostHelper(t)
	rng := rand.New(rand.NewSource(20261227))
	alphabet := []byte("a/.*[]\\!^-?x\xff\n ") // no NUL: a word on stdin ends at one, so it cannot be sent
	random := func(max int) []byte {
		b := make([]byte, rng.Intn(max+1))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return b
	}
	path := func() []byte {
		switch rng.Intn(12) {
		case 0:
			return random(6) // any, absolute or not
		case 1:
			return []byte("/")
		case 2:
			return append(append(slices.Clone(tree), '/'), bytes.Repeat([]byte("a/"), (MaxFilePath-len(tree)-1)/2+rng.Intn(3)-1)...)
		case 3:
			p := append(append(slices.Clone(tree), '/'), bytes.Repeat([]byte("b"), MaxFilePath-len(tree)-1+rng.Intn(3)-1)...)
			return p
		}
		return append(append(slices.Clone(tree), '/'), random(8)...)
	}
	budgets := []uint32{0, 1, MinFileBudget - 1, MinFileBudget, MinFileBudget + 1, MaxFileListBudget, MaxFileListBudget + 1, MaxFileBudget, MaxFileBudget + 1, 1 << 31}
	lengths := []uint32{0, 1, MaxFileRead, MaxFileRead + 1}
	offsets := []uint64{0, 1, 1<<63 - 1, 1 << 63, 1<<64 - 1}
	const calls = 800
	passedBoth, refusedBoth, differ := 0, 0, 0
	for range calls {
		var c FileCall
		c.Scope = FileScopeSandbox
		switch rng.Intn(4) {
		case 0:
			c.Op, c.Path = FileStat, path()
		case 1:
			c.Op, c.Path, c.Offset, c.MaxBytes = FileRead, path(), offsets[rng.Intn(len(offsets))], lengths[rng.Intn(len(lengths))]
		case 2:
			c.Op, c.Path, c.Recursive, c.Budget = FileList, path(), rng.Intn(2) == 0, budgets[rng.Intn(len(budgets))]
			if rng.Intn(2) == 0 {
				c.Match = random(7)
			}
			if rng.Intn(2) == 0 {
				c.After = random(7)
			}
		case 3:
			c.Op, c.MaxBytes, c.Budget = FileReadMany, lengths[rng.Intn(len(lengths))], budgets[rng.Intn(len(budgets))]
			for n := rng.Intn(3); n >= 0; n-- {
				c.Paths = append(c.Paths, path())
			}
		}
		checked := c.Check() == nil
		res, err := run(context.Background(), c.Argv(), c.Stdin(), fileOutCap, fileErrCap)
		if err != nil {
			t.Fatal(err)
		}
		malformed := res.ExitCode == HelperExitMalformed
		switch {
		case checked && !malformed:
			passedBoth++
		case !checked && malformed:
			refusedBoth++
		case !checked && c.Op == FileReadMany && c.MaxBytes == 0:
		case !checked && c.Op == FileList && c.Budget > MaxFileListBudget && c.Budget <= MaxFileBudget:
		default:
			if differ++; differ <= 8 {
				t.Errorf("the daemon's check says %v, the helper exits %d: %s path %q match %q after %q budget %d max %d offset %d paths %q",
					c.Check(), res.ExitCode, c.Op, c.Path, c.Match, c.After, c.Budget, c.MaxBytes, c.Offset, c.Paths)
			}
		}
	}
	if passedBoth < calls/10 || refusedBoth < calls/10 {
		t.Errorf("of %d calls %d passed both and %d were refused by both: too few of one to compare the rule", calls, passedBoth, refusedBoth)
	}
	t.Logf("%d calls: %d passed by both, %d refused by both, %d differ", calls, passedBoth, refusedBoth, differ)
}
