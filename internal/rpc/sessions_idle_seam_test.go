package rpc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This file is the one place the tests of this package touch how the registry keeps a
// session's idle deadline (today a timer per session, numbered by idleGen, and a parked
// callback, idleDue). Every other test says what it means through the helpers below: "the
// idle timer fires now", "the deadline did not move", "a firing waits for the turn". A
// change of the mechanism then changes this file's bodies, and the tests' meaning stays
// where it was. TestIdleInternalsAreNamedOnlyInTheSeam holds the other test files to it.

// idleMark is what the registry holds about a session's idle deadline at one moment:
// when it is due, and which arming of it that is. Two marks are equal when nothing
// stopped, moved or re-armed the deadline between them.
type idleMark struct {
	at  time.Time
	gen uint64
}

// idleMarkOf reads the session's idle deadline as it is now.
func idleMarkOf(e *sessionEntry) idleMark {
	e.mu.Lock()
	defer e.mu.Unlock()
	return idleMark{at: e.idleAt, gen: e.idleGen}
}

// fire runs the idle action of the deadline m was read from, on the caller's goroutine,
// as the timer armed then would run it: now, however long ago m was read. A mark read
// before something moved the deadline is a firing that comes late.
func (m idleMark) fire(svc *SandboxService, e *sessionEntry) {
	svc.suspend(e, m.gen)
}

// fireIdle is the session's idle deadline arriving now: the idle action of the deadline
// in force runs on the caller's goroutine and has returned when fireIdle does. (What it
// started may not have: a close the daemon makes by itself, or a firing parked for a
// busy turn.)
func fireIdle(t *testing.T, svc *SandboxService, e *sessionEntry) {
	t.Helper()
	idleMarkOf(e).fire(svc, e)
}

// idleDueAt makes at the session's idle deadline, as a call ending one idle timeout
// before at would: the idle action runs at at, or at once when at has passed.
func idleDueAt(svc *SandboxService, e *sessionEntry, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.armIdleAt(svc, at)
}

// idleDeadline is when the session is next due for its idle action; the zero time when
// none was ever set.
func idleDeadline(e *sessionEntry) time.Time { return idleMarkOf(e).at }

// idleParked reports whether an idle action that found the session's turn busy is
// waiting for that turn to come back.
func idleParked(e *sessionEntry) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.idleDue != nil
}

// TestIdleInternalsAreNamedOnlyInTheSeam fails when a test file of this package other
// than this one names the registry's idle fields or calls its idle action directly: such
// a test would have to be rewritten, not just re-pointed, when the mechanism changes,
// and a rewritten test can come to prove less than it did.
func TestIdleInternalsAreNamedOnlyInTheSeam(t *testing.T) {
	const seam = "sessions_idle_seam_test.go"
	internals := map[string]bool{"idleGen": true, "idleAt": true, "idleDue": true, "idle": true, "suspend": true, "stopIdle": true, "armIdle": true, "armIdleAt": true}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 10 {
		t.Fatalf("found %d test files; the check is looking in the wrong place", len(files))
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if name == seam {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			// A field or method of some value: e.idleGen, svc.suspend(...). A test's own
			// variable named idleAt is not one.
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !internals[sel.Sel.Name] {
				return true
			}
			line := strings.TrimSpace(strings.Split(string(src), "\n")[fset.Position(sel.Pos()).Line-1])
			t.Errorf("%s names .%s (%q): say it through a helper of %s", fset.Position(sel.Pos()), sel.Sel.Name, line, seam)
			return true
		})
	}
}
