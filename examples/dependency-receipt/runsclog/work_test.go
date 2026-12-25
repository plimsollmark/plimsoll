package runsclog

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// readWithin reads a log of the given entries and fails if that takes longer than within. A reader
// that never returns fails here too, instead of holding the package's tests until their timeout.
func readWithin(t *testing.T, within time.Duration, msgs ...string) *Trace {
	t.Helper()
	done := make(chan *Trace, 1)
	log := logOf(msgs...)
	start := time.Now()
	go func() {
		tr, err := Read(strings.NewReader(string(log)))
		if err != nil {
			t.Error(err)
		}
		done <- tr
	}()
	select {
	case tr := <-done:
		t.Logf("%d bytes read in %v", len(log), time.Since(start))
		return tr
	case <-time.After(within):
		t.Fatalf("a log of %d bytes was not read in %v", len(log), within)
		return nil
	}
}

// underRace says whether the race checker was built into this test.
func underRace() bool {
	info, ok := debug.ReadBuildInfo()
	return ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

// A range of descriptors to close is one entry whatever numbers it names: it neither runs for as
// long as the numbers say (the last may be the highest a 64-bit number can be) nor keeps an
// entry for each.
func TestCloseRangeCostsOneEntry(t *testing.T) {
	readWithin(t, 10*time.Second, sx(1, 1, "sh", "E close_range(0x7ffffffffffffff0 /a, 0x7fffffffffffffff /b, 0x0)"))

	var ranges []string
	for i := range 5000 {
		ranges = append(ranges, sx(1, 1, "sh", fmt.Sprintf("E close_range(0x%x /a, 0x%x /b, 0x0)", i*4097, i*4097+4096)))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	readWithin(t, 60*time.Second, ranges...)
	runtime.ReadMemStats(&after)
	// Under 100 MiB, about 240 with the race checker on, which is how the gate runs this; one
	// entry for each number would be 20 million of them.
	if took := (after.TotalAlloc - before.TotalAlloc) >> 20; took > 500 {
		t.Errorf("%d ranges allocated %d MiB", len(ranges), took)
	}
}

// After a close_range no earlier open is tied to a descriptor number, since the number may name
// another file by then.
func TestCloseRangeUntiesAnOpen(t *testing.T) {
	open := []string{
		sx(1, 1, "sh", "E openat(AT_FDCWD /work, 0x10000 link, O_WRONLY|O_CREAT, 0o644)"),
		sx(1, 1, "sh", "X openat(AT_FDCWD /work, 0x10000 link, O_WRONLY|O_CREAT, 0o644) = 3 (0x3) (1us)"),
	}
	use := sx(1, 1, "sh", "E close(0x3 /etc/target)")
	if tr := read(t, logOf(append(open, use)...)); len(tr.Opened) != 1 || tr.Opened[0].Reached != "/etc/target" {
		t.Fatalf("with no close_range: %+v", tr.Opened)
	}
	between := sx(2, 2, "sh", "E close_range(0x3 /etc/target, 0x3 /etc/target, 0x0)")
	if tr := read(t, logOf(append(open, between, use)...)); len(tr.Opened) != 1 || tr.Opened[0].Reached != "" {
		t.Fatalf("after a close_range: %+v", tr.Opened)
	}
}

// Whatever an entry holds, reading it costs time in proportion to its length, and an entry that
// would cost more is unclear, never read one way. Each case is near the longest entry the reader
// takes, 1 MiB.
func TestAnEntrysCostGrowsWithItsLength(t *testing.T) {
	// At most 1 s here. The race checker makes the reader about 20 times slower, so under it the
	// entries are shorter and the time says little: run this without -race after changing the reader.
	size, within := 900<<10, 5*time.Second
	if underRace() {
		size, within = 100<<10, 30*time.Second
	}
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	for name, line := range map[string]string{
		"separators in a directory's name": "E mkdirat(AT_FDCWD " + fill(", ") + ", 0x20000 b, 0x1ff)",
		"addresses in a directory's name":  "E openat(AT_FDCWD /a" + fill(", 0x1 ") + ", 0x20000 b, O_WRONLY, 0o644)",
		"addresses and no reading":         "E renameat(AT_FDCWD /a" + fill(", 0x1 ") + ")",
		"open brackets":                    "E sendmsg(0x3 /a" + fill(", 0x1 {") + ", 0x20000 {}, 0x0)",
		"quotes that never close":          "E execve(0x1 /a" + strings.Repeat(`, 0x1 [\"`, size/10) + ", 0x1 [])",
		"open brackets that close":         "E sendmsg(0x3 /a" + fill(", 0x1 {") + fill("}") + ", 0x0)",
	} {
		t.Run(name, func(t *testing.T) {
			if len(line) > 1<<20 {
				line = strings.Replace(line, fill(", 0x1 {")+fill("}"), strings.Repeat(", 0x1 {", 100_000)+strings.Repeat("}", 100_000), 1)
			}
			tr := readWithin(t, within, sx(1, 1, "sh", line))
			// Commas alone leave one reading, which is read; the others have too many.
			if want := map[bool]int{true: 0, false: 1}[strings.HasPrefix(name, "separators")]; len(tr.Unclear) != want {
				t.Errorf("%d unclear entries, want %d", len(tr.Unclear), want)
			}
		})
	}
}

// A relative path is kept with its directory's name in front, so one line of the log can name a
// directory that every later line holds again. Those bytes count against the log's limit, however
// the process got there, and a log that passes it is refused.
func TestDirectoryNamesJoinedToPathsAreCounted(t *testing.T) {
	const limit = 1 << 20
	mkdir := sx(1, 1, "sh", "X mkdir(0x1 a, 0o755) = 0 (0x0) (1us)")
	for name, enter := range map[string][]string{
		"one fchdir":                     {sx(1, 1, "sh", "X fchdir(0x3 /"+strings.Repeat("a", 20_000)+") = 0 (0x0) (1us)")},
		"one chdir":                      {sx(1, 1, "sh", "X chdir(0x1 /"+strings.Repeat("a", 20_000)+") = 0 (0x0) (1us)")},
		"one directory deeper at a time": slices.Repeat([]string{sx(1, 1, "sh", "X chdir(0x1 abcdefgh) = 0 (0x0) (1us)")}, 600),
	} {
		t.Run(name, func(t *testing.T) {
			start := []string{sx(1, 1, "sh", "X chdir(0x1 /w) = 0 (0x0) (1us)")}
			log := logOf(append(append(start, enter...), slices.Repeat([]string{mkdir}, 200)...)...)
			if len(log) > limit/2 {
				t.Fatalf("the log holds %d bytes, too near the limit of %d to show anything", len(log), limit)
			}
			if _, err := readLimited(bytes.NewReader(log), limit, limit); !errors.Is(err, ErrTooLarge) {
				t.Errorf("a log of %d bytes: %v, want ErrTooLarge", len(log), err)
			}
		})
	}
}

// A program that steps into 500 directories and back out by relative names has every one of its
// files listed with its directory, though the name the reader holds for it only grows (it cannot
// drop "x/..", since x may be a symlink).
func TestStepsDownAndUpKeepEveryDirectory(t *testing.T) {
	msgs := []string{sx(1, 1, "perl", "X chdir(0x1 /w/node_modules) = 0 (0x0) (1us)")}
	for i := range 500 {
		msgs = append(msgs, sx(1, 1, "perl", fmt.Sprintf("X chdir(0x1 pkg%04d) = 0 (0x0) (1us)", i)),
			sx(1, 1, "perl", "X unlink(0x1 x.tmp) = 0 (0x0) (1us)"), sx(1, 1, "perl", "X chdir(0x1 ..) = 0 (0x0) (1us)"))
	}
	tr := read(t, logOf(msgs...))
	if len(tr.Changes) != 500 || len(tr.Unclear) != 0 {
		t.Fatalf("%d changes and %d unclear entries, want 500 and none", len(tr.Changes), len(tr.Unclear))
	}
	for i, c := range tr.Changes {
		if !strings.HasPrefix(c.Path, "/w/node_modules/pkg0000/") && i > 0 || !strings.HasSuffix(c.Path, fmt.Sprintf("/pkg%04d/x.tmp", i)) {
			t.Fatalf("change %d is %q", i, c.Path)
		}
	}
}

// A null path is a whole field: what follows it is never read as part of it.
func TestANullPathIsAWholeField(t *testing.T) {
	tr := read(t, logOf(sx(1, 1, "sh", "X rename(<null>, 0x1 /a, 0x2 /b) = -1 errno=14 (bad address) (1us)")))
	if len(tr.Changes) != 1 || tr.Changes[0].Path != "" || tr.Changes[0].Path2 != "/a, 0x2 /b" {
		t.Errorf("changes %+v, unclear %+v", tr.Changes, tr.Unclear)
	}
}
