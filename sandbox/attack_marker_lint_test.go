package sandbox

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// attackMarkerCalls are the helpers whose call in a test body is its positive control: the attack's own
// start marker was seen, so a verdict of "not accepted" cannot mean the attack never ran
// (two such tests once passed for that reason). AttackMarkerSeen
// is attackMarkerSeen exported to the external test package.
var attackMarkerCalls = map[string]bool{"attackStarted": true, "attackMarkerSeen": true, "AttackMarkerSeen": true}

// hostileTestNames picks the tests the lint holds to a marker: a name with "Attack" or "Forged", and the
// tests the open-wall twin audit of 2026-12-09 found running hostile code under other names (finding
// hunt-security-52): the guard's Uninspectable tests, the debugger-signal tests, the window before the
// guard loads, and three named tests. The selection is by name because a test's body does not say, in a
// form the parser can read, that it runs guest code and expects a wall to hold; a new hostile test gets a
// name the pattern matches, or a line here.
var hostileTestNames = regexp.MustCompile(`Attack|Forged|Uninspectable$|CannotOpen\w*Debugger$|^TestDockerGuardWindow` +
	`|^TestDockerProjectArtifactsDoNotFollowSymlinks$|^TestDockerShowerLingeringChildCannotForgeFingerprint$` +
	`|^TestDockerSessionInterpreterCannotWatchACallStart$`)

// callName is the name a call goes by in the lint's graph: f for f(...); ".M" for x.M(...), a method; and
// a marker's own name for pkg.Marker(...) (sandbox.AttackMarkerSeen from the external test package).
func callName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if attackMarkerCalls[f.Sel.Name] {
			return f.Sel.Name
		}
		return "." + f.Sel.Name
	}
	return ""
}

// hostileTestsWithoutMarker returns, as "file: Test", the hostile tests (hostileTestNames, less the honest
// control, a name with "HonestControl": a test about a controller or a control program is held to it) of
// one package's test files that reach no marker helper: neither call one nor call a function or method of
// the same files that does, at any depth. A call x.M(...) counts as a call of the package's own method M
// only, never of a function M, so t.Run reaches no marker unless a method Run of the package marks.
func hostileTestsWithoutMarker(t *testing.T, srcs map[string]any) []string {
	t.Helper()
	fset := token.NewFileSet()
	type test struct{ file, name string }
	var tests []test
	calls := map[string]map[string]bool{} // function or method name -> names it calls
	names := make([]string, 0, len(srcs))
	for name := range srcs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, filename := range names {
		f, err := parser.ParseFile(fset, filename, srcs[filename], 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := fn.Name.Name
			switch {
			case fn.Recv != nil:
				key = "." + key
			case strings.HasPrefix(key, "Test"):
				key = filename + ": " + key
				tests = append(tests, test{filename, fn.Name.Name})
			}
			if calls[key] == nil {
				calls[key] = map[string]bool{}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if name := callName(c); name != "" {
						calls[key][name] = true
					}
				}
				return true
			})
		}
	}
	marking := map[string]bool{}
	for name := range attackMarkerCalls {
		marking[name] = true
	}
	for changed := true; changed; {
		changed = false
		for fn, callees := range calls {
			if marking[fn] {
				continue
			}
			for c := range callees {
				if marking[c] {
					marking[fn], changed = true, true
					break
				}
			}
		}
	}
	var missing []string
	for _, tc := range tests {
		if !hostileTestNames.MatchString(tc.name) || strings.Contains(tc.name, "HonestControl") {
			continue
		}
		if !marking[tc.file+": "+tc.name] {
			missing = append(missing, tc.file+": "+tc.name)
		}
	}
	return missing
}

// TestHostileTestsAssertAStartMarker: every hostile test of this package and of every package below it
// (hostileTestNames) asserts that its attack started or met its target, by reaching attackStarted or
// attackMarkerSeen (a package below keeps its own helper of that name). A test that checks only that the
// attack was refused passes just as well when the attack never ran.
func TestHostileTestsAssertAStartMarker(t *testing.T) {
	byDir := map[string]map[string]any{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, "_test.go") {
			dir := filepath.Dir(path)
			if byDir[dir] == nil {
				byDir[dir] = map[string]any{}
			}
			byDir[dir][path] = nil
		}
		return err
	})
	if err != nil || len(byDir) == 0 {
		t.Fatalf("no test files (%v)", err)
	}
	checked := 0
	for _, files := range byDir {
		if missing := hostileTestsWithoutMarker(t, files); len(missing) > 0 {
			t.Errorf("hostile tests with no start marker (reach attackStarted or attackMarkerSeen): %v", missing)
		}
		checked += len(files)
	}
	t.Logf("checked %d test files", checked)
}

// TestStartMarkerLintSeesAMissingMarker is the lint's own positive control: it fails on a test with the
// marker removed, accepts the same test with it (directly, through a helper, or through a method), skips
// the honest control, and picks the tests the audit named under names without Attack or Forged.
func TestStartMarkerLintSeesAMissingMarker(t *testing.T) {
	bare := "package x\nfunc TestFooAttackBar(t *T) { run(); assertNotAccepted() }\nfunc TestFooHonestControlAttack(t *T) {}\nfunc helperAttack() {}\n"
	if got := hostileTestsWithoutMarker(t, map[string]any{"bare_test.go": bare}); len(got) != 1 || got[0] != "bare_test.go: TestFooAttackBar" {
		t.Fatalf("a test with no marker: got %v", got)
	}
	marked := "package x\nfunc TestFooForged(t *T) { run(); attackMarkerSeen(t, n, \"w\") }\n"
	if got := hostileTestsWithoutMarker(t, map[string]any{"marked_test.go": marked}); len(got) != 0 {
		t.Fatalf("a test with its marker: got %v", got)
	}
	named := "package x\nfunc TestDockerGuardKeepsTheSweepUninspectable(t *T) { judge(t) }\nfunc TestDockerProjectStepCannotOpenTheRunnerDebugger(t *T) { w.report(t) }\n" +
		"func TestDockerGuardWindowSweep(t *T) { w.report(t) }\nfunc TestDockerSessionInterpreterCannotWatchACallStart(t *T) { sandbox.AttackMarkerSeen(t, n, \"w\") }\n"
	helpers := "package x\nfunc judge(t *T) { deeper(t) }\nfunc deeper(t *T) { attackMarkerSeen(t, n, \"w\") }\n"
	got := hostileTestsWithoutMarker(t, map[string]any{"named_test.go": named})
	if strings.Join(got, ",") != "named_test.go: TestDockerGuardKeepsTheSweepUninspectable,named_test.go: TestDockerProjectStepCannotOpenTheRunnerDebugger,named_test.go: TestDockerGuardWindowSweep" {
		t.Fatalf("the audit's tests with no marker: got %v", got)
	}
	method := "package x\nfunc (w *tally) report(t *T) { attackMarkerSeen(t, w.seen, \"w\") }\n"
	got = hostileTestsWithoutMarker(t, map[string]any{"named_test.go": named, "helpers_test.go": helpers, "method_test.go": method})
	if len(got) != 0 {
		t.Fatalf("markers reached through a helper in another file and through a method: got %v", got)
	}
	// A function that marks is not reached by a method call of its name (t.Run is not Run), and a
	// controller's test is not the honest control.
	loose := "package x\nfunc Run(t *T) { attackMarkerSeen(t, n, \"w\") }\nfunc TestDockerControllerCannotOpenTheTrialRunnerDebugger(t *T) { t.Run(\"a\", nil) }\n"
	if got := hostileTestsWithoutMarker(t, map[string]any{"loose_test.go": loose}); len(got) != 1 {
		t.Fatalf("a controller's test reaching a marker only through a method call of a function's name: got %v", got)
	}
}
