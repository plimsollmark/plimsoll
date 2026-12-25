package sessionkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The sweep kills every process but its own ancestors, so it is run here only inside a PID
// namespace of its own, where it can see nothing else: unshare makes one (with a user
// namespace mapping this user to itself, so node runs as this user with no capability, and
// the kernel checks the folders' modes against it as it does against the guest). A machine
// that refuses unprivileged user namespaces skips; the docker suite runs the same case in a
// container (sandbox's TestDockerSweepWalkKeepsAFolderModeTheGuestSet).
func sweepWalk(t *testing.T, maxEntries int, dirs ...string) (exit int, out sweepSummary) {
	t.Helper()
	return sweepWalkAs(t, "--map-current-user", "", maxEntries, dirs...)
}

// sweepWalkAs is sweepWalk as the user mapping names (unshare's --map-root-user makes this user
// root in the namespace, which reads a folder of any mode, as the sweep does on E2B), with
// before, JavaScript, run ahead of the sweep in the same node.
func sweepWalkAs(t *testing.T, mapping, before string, maxEntries int, dirs ...string) (exit int, out sweepSummary) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare (util-linux) on this machine's PATH")
	}
	argv := []string{"--user", mapping, "--pid", "--fork", "--mount-proc", node}
	argv = append(argv, NodeArgv("-e", before+SweepScript, strconv.Itoa(1<<30), strconv.Itoa(maxEntries), string(MeasureWalk))[1:]...)
	argv = append(argv, strings.Join(dirs, ","))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, unshare, argv...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr) && exitErr.Exited():
		exit = exitErr.ExitCode()
	default:
		t.Fatalf("unshare: %v (%s)", err, stderr.String())
	}
	if exit == 1 && bytes.Contains(stderr.Bytes(), []byte("unshare")) {
		t.Skipf("this machine refuses a user and PID namespace of this user's: %s", bytes.TrimSpace(stderr.Bytes()))
	}
	if exit == 0 {
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("the sweep's summary %q: %v", stdout.String(), err)
		}
	}
	return exit, out
}

type sweepSummary struct {
	Entries int   `json:"entries"`
	Bytes   int64 `json:"bytes"`
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// A folder the guest closed (mode 000), and one inside it, are measured, their entries counted
// as before (the walk opens each to read it), and both are mode 000 again after the sweep: the
// next call meets them as the guest left them (OpenShell's conformance case
// FileListingNamesAFolderItCannotEnter failed when the walk left them 0700). A folder that is
// readable but not searchable (644) is read but its entries cannot be looked at, so they are not
// counted, and it keeps its mode too.
func TestSweepWalkMeasuresAClosedFolderAndLeavesItClosed(t *testing.T) {
	w := t.TempDir()
	for _, d := range []string{"shut/inner", "nosearch/d", "open"} {
		if err := os.MkdirAll(filepath.Join(w, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"shut/b": "bee", "shut/inner/c": "sea", "open/x": "ex"} {
		if err := os.WriteFile(filepath.Join(w, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	modes := map[string]os.FileMode{"shut/inner": 0, "shut": 0, "nosearch": 0o644}
	for _, d := range []string{"shut/inner", "shut", "nosearch"} {
		if err := os.Chmod(filepath.Join(w, d), modes[d]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{"shut", "shut/inner", "nosearch"} {
			_ = os.Chmod(filepath.Join(w, d), 0o755)
		}
	})
	exit, out := sweepWalk(t, MaxDiskEntries, w)
	if exit != SweepClean {
		t.Fatalf("the sweep exited %d; want %d", exit, SweepClean)
	}
	// shut, nosearch, open; shut/b, shut/inner; shut/inner/c; open/x. nosearch/d is read but
	// cannot be looked at, so it is not counted.
	if out.Entries != 7 {
		t.Errorf("the sweep counted %d entries; want 7 (every entry beneath the closed folders included)", out.Entries)
	}
	if out.Bytes <= 0 {
		t.Errorf("the sweep counted %d bytes", out.Bytes)
	}
	if _, err := os.ReadDir(filepath.Join(w, "shut")); err == nil {
		t.Error("the closed folder is readable after the sweep")
	}
	// shut/inner can be looked at only once shut is opened, so it is checked last.
	for _, d := range []string{"shut", "nosearch", "shut/inner"} {
		if d == "shut/inner" {
			if err := os.Chmod(filepath.Join(w, "shut"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if got := modeOf(t, filepath.Join(w, d)); got != modes[d] {
			t.Errorf("%s is mode %#o after the sweep; want %#o, as the guest set it", d, got, modes[d])
		}
	}
}

// A file whose name is not UTF-8 counts, as every ordinary file does, and so does one in a
// folder with such a name, closed by the guest or not. Read as UTF-8, both names came back as
// others, nothing was found under them, and a session could fill the disk uncounted
// (hunt-security-127).
func TestSweepWalkCountsNamesThatAreNotUTF8(t *testing.T) {
	w := t.TempDir()
	const size = 1 << 20
	folder := filepath.Join(w, "d\xe9")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Skipf("this filesystem refuses a name that is not UTF-8: %v", err)
	}
	for _, name := range []string{"n\xe9", "d\xe9/plain", "d\xe9/\xff", "caf\u00e9"} {
		if err := os.WriteFile(filepath.Join(w, name), bytes.Repeat([]byte("x"), size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []os.FileMode{0o755, 0} {
		if err := os.Chmod(folder, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })
		exit, out := sweepWalk(t, MaxDiskEntries, w)
		if exit != SweepClean || out.Entries != 5 || out.Bytes < 4*size {
			t.Errorf("the folder at mode %#o: exit %d, %d entries, %d bytes; want %d, 5 and at least %d", mode, exit, out.Entries, out.Bytes, SweepClean, 4*size)
		}
		if got := modeOf(t, folder); got != mode {
			t.Errorf("the folder is mode %#o after the sweep; want %#o", got, mode)
		}
	}
}

// A walk that ends inside closed folders (here past the entry bound, at the fourth entry, two
// closed folders deep) puts every folder it opened back before it exits: the verdict is the
// bound's, and both folders are mode 000 again.
func TestSweepWalkPutsBackWhatItOpenedWhenItStopsInside(t *testing.T) {
	w := t.TempDir()
	if err := os.MkdirAll(filepath.Join(w, "shut", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shut/b", "shut/inner/c"} {
		if err := os.WriteFile(filepath.Join(w, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"shut/inner", "shut"} {
		if err := os.Chmod(filepath.Join(w, d), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(w, "shut"), 0o755)
		_ = os.Chmod(filepath.Join(w, "shut", "inner"), 0o755)
	})
	// shut, then shut/b and shut/inner in either order, then shut/inner/c: the fourth.
	if exit, _ := sweepWalk(t, 3, w); exit != SweepOverBudget {
		t.Fatalf("the sweep exited %d; want %d (past the entry bound)", exit, SweepOverBudget)
	}
	if got := modeOf(t, filepath.Join(w, "shut")); got != 0 {
		t.Errorf("shut is mode %#o after the sweep stopped inside it; want 0", got)
	}
	_ = os.Chmod(filepath.Join(w, "shut"), 0o700)
	if got := modeOf(t, filepath.Join(w, "shut", "inner")); got != 0 {
		t.Errorf("shut/inner is mode %#o after the sweep stopped inside it; want 0", got)
	}
}

// A process the sweep keeps can put a link where a folder was while the walk runs. The walk must
// never change the mode of what the link names: it did, by path, and on E2B, where the sweep is
// root, a session could give any folder of the machine a mode it chose. The swaps are made here
// from inside the sweep's own node, at the moments a racing thread has to hit: as root, the
// folder is a file for the one read that fails; as the guest, the folder is closed (mode 000);
// it becomes a link right after the read that follows, or right before the walk opens it.
func TestSweepWalkChangesNoModeThroughALink(t *testing.T) {
	const swap = `{const f=require("node:fs"),read=f.readdirSync,D=%[1]q,V=%[2]q;let n=0;f.readdirSync=(p,o)=>{
if(String(p)!==D&&!String(p).startsWith("/proc/self/fd/"))return read(p,o);
if(++n===1&&%[3]t){f.renameSync(D,D+".away");f.writeFileSync(D,"");try{return read(p,o)}finally{f.unlinkSync(D);f.renameSync(D+".away",D)}}
const names=read(p,o);if(!%[4]t&&!%[5]t)link();return names};
const open=f.openSync,link=()=>{f.renameSync(D,D+".away");f.symlinkSync(V,D)};f.openSync=(p,...a)=>{if(%[4]t&&String(p)===D)link();const h=open(p,...a);if(%[5]t&&String(p)===D)link();return h}}
`
	for _, c := range []struct {
		name, mapping string
		mode          os.FileMode
		root          bool
		beforeOpen    bool
		afterOpen     bool
		exit          int
	}{
		{"as root", "--map-root-user", 0o777, true, false, false, SweepUnmeasurable},
		{"as the guest", "--map-current-user", 0, false, false, false, SweepClean},
		{"as the guest before the folder is opened", "--map-current-user", 0, false, true, false, SweepUnmeasurable},
		{"as the guest between the open and the change", "--map-current-user", 0, false, false, true, SweepClean},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, victim := t.TempDir(), filepath.Join(t.TempDir(), "victim")
			d := filepath.Join(w, "d")
			for _, p := range []string{d, victim} {
				if err := os.Mkdir(p, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(d, c.mode); err != nil {
				t.Fatal(err)
			}
			exit, _ := sweepWalkAs(t, c.mapping, fmt.Sprintf(swap, d, victim, c.root, c.beforeOpen, c.afterOpen), MaxDiskEntries, w)
			if got := modeOf(t, victim); got != 0o755 {
				t.Errorf("the folder the link names is mode %#o after the sweep; want 0755, untouched", got)
			}
			if exit != c.exit {
				t.Errorf("the sweep exited %d; want %d", exit, c.exit)
			}
			if c.root {
				return // the walk stops at the read that failed, before the swap for the link
			}
			if got := modeOf(t, d+".away"); got != c.mode {
				t.Errorf("the folder itself is mode %#o after the sweep; want %#o, as the guest set it", got, c.mode)
			}
		})
	}
}

// A folder a kept interpreter deletes between the walk's reading its name and its reading the
// folder holds nothing: a program that makes and deletes temporary folders ended its session.
func TestSweepWalkPassesAFolderThatIsGone(t *testing.T) {
	for _, mapping := range []string{"--map-root-user", "--map-current-user"} {
		w := t.TempDir()
		d := filepath.Join(w, "d")
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		gone := fmt.Sprintf(`{const f=require("node:fs"),read=f.readdirSync;f.readdirSync=(p,o)=>{if(String(p)===%q)f.rmdirSync(p);return read(p,o)}}
`, d)
		if exit, out := sweepWalkAs(t, mapping, gone, MaxDiskEntries, w); exit != SweepClean || out.Entries != 2 {
			t.Errorf("%s: the sweep exited %d having counted %d entries; want %d and 2", mapping, exit, out.Entries, SweepClean)
		}
		if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the folder is still there (%v)", mapping, err)
		}
	}
}
