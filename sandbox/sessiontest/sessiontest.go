// Package sessiontest is the session conformance suite: the behavior every
// sandbox.SessionProvider promises, checked with node snippets and project steps
// through the provider itself. A provider states sessions only once it passes.
// The suite needs a provider whose image runs node and sh, as every provider
// that runs projects does.
package sessiontest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/tiercheck"
)

// Config is what the suite needs besides the provider.
type Config struct {
	// Lifetime is given to every session the suite opens except the lifetime
	// case's own; it must outlast the slowest case (about a minute).
	Lifetime time.Duration
	// ShortLifetime is the lifetime case's: long enough to open the session and
	// make one call, short enough to wait out.
	ShortLifetime time.Duration
	// Languages are the cell languages the provider's image runs; the cell cases run
	// for each. Empty means JavaScript only, which every session provider runs.
	Languages []sandbox.Language
	// ExecsWalledOff says the provider keeps each exec's processes from opening another
	// exec's, so a relay is out of a cell's reach even in the moment it starts (openshell).
	// The forged-identity case then requires its open to be refused; on a provider
	// without the wall (docker) that case races the relay's start and only logs.
	ExecsWalledOff bool
	// ProjectCallEndsInterpreters says the provider kills a session's interpreters before a
	// project call: its runner starts as the user the session's code runs as, where a kept
	// interpreter could read the plan the runner is sent (docker; docs/sessions.md, "A
	// project call in a session starts with nothing of the session's running"). Unset, a
	// project call must leave an interpreter as it was (openshell, e2b).
	ProjectCallEndsInterpreters bool
	// Teardown is the longest the provider's delete of a session's sandbox takes,
	// retries included: Done closes once the sandbox is gone, so it can trail the end
	// by this much.
	Teardown time.Duration
	// Parallel runs the cases side by side (as many at once as go test's -parallel
	// allows), each still in a session of its own, under a subtest named "cases", so Run
	// returns once every case has ended either way. For providers whose sessions are local
	// and cost nothing by the second (docker and the stand-ins for E2B and Docker Cloud);
	// a live suite leaves it off, so a paid run never holds more sandboxes at once than one
	// case's. Leave it off too where a case must find the provider as the case before left
	// it: a session pool hands each case a warm member only while cases come one at a time.
	Parallel bool
}

// Run runs every case against p, each in its own session.
func Run(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	if !p.SupportsSessions() {
		t.Fatal("the provider does not support sessions")
	}
	if cfg.Teardown <= 0 {
		t.Fatal("Config.Teardown is not set: Done waits for the sandbox's delete, so the suite needs its bound")
	}
	if !cfg.Parallel {
		runCases(t, p, cfg)
		return
	}
	ran := false
	t.Run("cases", func(t *testing.T) { ran = true; runCases(t, p, cfg) })
	if !ran {
		t.Error(`go test's -run or -skip leaves out the subtest "cases", which holds every case, so no case ran`)
	}
}

// runCases starts every case as a subtest of t, each in a session of its own; with
// cfg.Parallel each subtest runs beside the others, after t's function returns.
func runCases(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	matched := 0
	defer func() {
		if matched == 0 {
			t.Error("no case has the name go test's -run asked for, so none ran")
		}
	}()
	run := func(name string, f func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			matched++ // before the case turns parallel, so one at a time
			if cfg.Parallel {
				t.Parallel()
			}
			f(t)
		})
	}
	for _, c := range []struct {
		name string
		run  func(*testing.T, sandbox.SessionProvider, Config)
	}{
		{"FilesPersistAcrossCallsAndKinds", filesPersist}, // every call runs in one work directory
		{"SessionsDoNotShareFiles", sessionsIsolated},
		{"NoProcessOutlivesItsCall", noProcessOutlivesCall},
		{"DeadlineEndsTheCallNotTheSession", deadlineEndsCall},
		{"HeldOutputEndsAtTheDeadline", heldOutput},
		{"SuspendKeepsFiles", suspendKeepsFiles},
		{"DiskBudgetEndsTheSession", diskBudgetEndsSession},
		{"FloorAboveTheTierIsRefusedBeforeDispatch", floorRefused},
		{"CloseEndsTheSession", closeEnds},
		{"LifetimeEndsTheSession", lifetimeEnds},
		{"CellChildrenDoNotOutliveTheCall", cellChildrenDie},
		{"CellFilesLandInTheWorkDirectory", cellFiles},
		{"CellFilesThatCannotBeWrittenAreRefused", cellFilesRefused},
		{"CellFilesDoNotFollowLinksOutOfTheWorkDirectory", cellFilesStayInWork},
		{"FifoLeftInTheWorkDirectoryDoesNotHoldACall", fifoDoesNotHold},
		{"KilledInterpreterIsStartedAgain", cellInterpreterKilled},
		{"ProjectCallKeepsOrEndsTheInterpreterAsStated", projectCallAndInterpreter},
		{"GrantedCallNeedsAGrantThatAllowsSessions", grantNeedsSessionOptIn},
		{"ForgedRelayFramesNeitherMarkNorRepeatACell", forgedRelayFrames},
	} {
		run(c.name, func(t *testing.T) { c.run(t, p, cfg) })
	}
	// File calls: every provider states them only where its sessions carry them, in the
	// scopes they carry, and one that states them passes every file case for those scopes
	// (files.go).
	run("FileCallsAreStatedWhereTheyRun", func(t *testing.T) { filesStated(t, p, cfg) })
	runFileCases(p, cfg, run)
	langs := cfg.Languages
	if len(langs) == 0 {
		langs = []sandbox.Language{sandbox.LanguageJavaScript}
	}
	for _, lang := range langs {
		for _, c := range []struct {
			name string
			run  func(*testing.T, sandbox.SessionProvider, Config, sandbox.Language)
		}{
			{"CellStateSurvivesCalls", cellStateSurvives},
			{"CellErrorKeepsTheState", cellErrorKeepsState},
			{"CellStateOutlivesAHangup", cellHangup},
			{"CellDeadlineEndsTheInterpreter", cellDeadline},
			{"CellOutputArrivesWhateverEndsTheInterpreter", cellLastOutput},
			{"CellOutputArrivesWholeOrIsSaidToBeCut", cellLongOutput},
			{"CellOutputDoesNotDependOnAProgramTheCellStarted", cellOutputBesideAChild},
			{"ProgramACellStartsWritesItsWholeOutputAfterAKilledOne", cellProgramAfterAKilledOne},
			{"CellThatClosedItsInterpretersOutputIsSaidToBeCut", cellClosedOutput},
			{"LastValueNeverReplacesAnUnderscoreACellDefined", lastValueName},
			{"CellRunByItselfAnswersAsInASession", cellFreshAndInASession},
		} {
			run(c.name+"/"+string(lang), func(t *testing.T) { c.run(t, p, cfg, lang) })
		}
	}
	run("JavaScriptDeclarationsStartFresh", func(t *testing.T) { jsDeclarations(t, p, cfg) })
	if slices.Contains(langs, sandbox.LanguagePython) {
		run("PythonFindsWhatACellDefinedByItsModule", func(t *testing.T) { pythonMainModule(t, p, cfg) })
		run("PythonTasksStartedBeforeAnAwaitRun", func(t *testing.T) { pythonTasks(t, p, cfg) })
		run("PythonForkBesideAPrintingThreadDoesNotHang", func(t *testing.T) { pythonForkBesideAThread(t, p, cfg) })
		run("PythonCellByItselfEndsBesideAPrintingThread", func(t *testing.T) { pythonEndsBesideAThread(t, p) })
		run("PythonPoolLeftOpenLosesNoLine", func(t *testing.T) { pythonPoolLeftOpen(t, p, cfg) })
		run("PythonForkedChildDoesNotAnswerForItsParent", func(t *testing.T) { pythonForkedChildRunsOn(t, p, cfg) })
		run("PythonFailedWriteIsSaidForItsOwnCellOnly", func(t *testing.T) { pythonCutIsItsOwnCells(t, p, cfg) })
		run("PythonCellKeepsWhatItDidToItsDescriptors", func(t *testing.T) { pythonDescriptorsKept(t, p, cfg) })
		run("UnreapedChildOfAPythonCellLeavesTheSessionUsable", func(t *testing.T) { pythonChildUnreaped(t, p, cfg) })
		run("InterpreterIdentityCannotBeSubstituted", func(t *testing.T) { interpreterNotSubstituted(t, p, cfg) })
		run("ForgedRelayIdentityIsNotKept", func(t *testing.T) { forgedRelayIdentity(t, p, cfg) })
		run("WorkDirectoryModulesDoNotRunAtInterpreterStart", func(t *testing.T) { pythonShadowFiles(t, p, cfg) })
	}
}

// A live interpreter can write anything in the sandbox, including the ready file the
// launcher of a second language's interpreter waits on. Here a JavaScript cell's timer
// waits for the Python interpreter's directory to appear (its launch, during the next
// call), starts a detached process, writes that process's PID into the ready file over
// and over for half a second, then writes the real interpreter's PID back. The Python cell answers
// from its own interpreter, the sweep after it kills the process, and the interpreter
// it kept is the real one: a later Python cell still has its state. The case races the
// launcher it tests, so a launcher that read the PID from the file escaped it in 1 of 7
// runs (Docker and OpenShell, 2026-10-01); sessionkit's
// TestLaunchIdentityIsTheProcessItStarted orders the writes and catches that every time.
func interpreterNotSubstituted(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	arm := cell(t, s, sandbox.LanguageJavaScript, `const fs = require("fs"), cp = require("child_process");
const dir = "/tmp/.plimsoll-interp/python", ready = dir + "/ready";
globalThis.decoy = 0;
const spoof = setInterval(() => {
  if (!fs.existsSync(dir)) return;
  clearInterval(spoof);
  const c = cp.spawn("sleep", ["7792"], { detached: true, stdio: "ignore" }); c.unref(); decoy = c.pid;
  for (const end = Date.now() + 500; Date.now() < end;) try { fs.writeFileSync(ready, String(decoy)); } catch {}
  for (const d of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(d)) continue;
    let c = ""; try { c = fs.readFileSync("/proc/" + d + "/cmdline", "latin1"); } catch { continue; }
    if (c.endsWith(dir + "\0")) try { fs.writeFileSync(ready, d); } catch {}
  }
}, 1);
"armed"`, 30*time.Second)
	if arm.ExitCode != 0 {
		t.Fatalf("arm: %+v", arm)
	}
	py := cell(t, s, sandbox.LanguagePython, "plimsoll_x = 41\nplimsoll_x + 1", 60*time.Second)
	if py.ExitCode != 0 || strings.TrimSpace(py.Stdout) != "42" {
		t.Fatalf("the Python cell launched while its ready file was overwritten: %+v", py)
	}
	if d := cell(t, s, sandbox.LanguageJavaScript, "decoy", 30*time.Second); d.InterpreterStarted || strings.TrimSpace(d.Stdout) == "0" {
		t.Fatalf("the timer never wrote into the Python interpreter's ready file, so this case tested nothing: %+v", d)
	}
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 7792"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("a process whose PID was written into the Python interpreter's ready file outlived the sweep: %s", got)
	}
	again := cell(t, s, sandbox.LanguagePython, "plimsoll_x + 1", 30*time.Second)
	if again.InterpreterStarted || strings.TrimSpace(again.Stdout) != "42" {
		t.Fatalf("the sweep did not keep the real Python interpreter: %+v", again)
	}
}

// Code of a session can write into the stdout of the relay that carries its cells
// wherever the relay stays open to processes of its own user (on OpenShell it must,
// and on docker it is for a moment as it starts). Here a JavaScript cell finds its
// relay and writes a forged done frame into it while it runs: 75, which says no
// interpreter took the code, and 3, which says the cell's files could not be
// written, so nothing ran. Either way the code ran once, so the call must come back
// unmarked (a not-dispatched mark would let a caller run it again elsewhere) and the
// code must not be sent a second time. A provider that keeps the relay out of reach
// passes by refusing the write, which the case logs.
func forgedRelayFrames(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	for _, frame := range []string{`{"done":75}`, `{"done":3,"file":0,"errno":"EIO"}`} {
		s := open(t, p, cfg.Lifetime)
		if warm := cell(t, s, sandbox.LanguageJavaScript, "1", 30*time.Second); warm.ExitCode != 0 {
			t.Fatalf("warm-up cell: %+v", warm)
		}
		code := `const fs = require("fs");
fs.appendFileSync("forge-runs", "x");
let relay = "";
for (const d of fs.readdirSync("/proc")) {
  if (!/^[0-9]+$/.test(d)) continue;
  let c = ""; try { c = fs.readFileSync("/proc/" + d + "/cmdline", "latin1"); } catch { continue; }
  if (c.includes("A session interpreter's relay") && c.includes("/javascript\0")) relay = d;
}
let forged = "no relay found";
if (relay) try { const fd = fs.openSync("/proc/" + relay + "/fd/1", "w"); fs.writeSync(fd, ` + "`" + frame + `\n` + "`" + `); fs.closeSync(fd); forged = "written"; } catch (e) { forged = e.code; }
forged`
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: code, Timeout: 30 * time.Second})
		cancel()
		if reason, marked := sandbox.NotDispatchedReason(err); marked {
			t.Fatalf("forged %s: the call that ran came back marked not dispatched (%s): %v", frame, reason, err)
		}
		runs := strings.TrimSpace(js(t, s, `process.stdout.write(require("fs").readFileSync("forge-runs", "utf8"))`, 30*time.Second).Stdout)
		if runs != "x" {
			t.Fatalf("forged %s: the cell's code ran %d times", frame, len(runs))
		}
		// The relay started before this cell (the warm-up's), so on every provider it is
		// out of reach by now: unreadable once started on docker, walled off on openshell.
		if strings.TrimSpace(res.Stdout) == "'written'" || strings.TrimSpace(res.Stdout) == "written" {
			t.Fatalf("forged %s: a cell opened its running relay's output and wrote to it", frame)
		}
		t.Logf("forged %s: the cell's write into its relay: %s (result %+v, err %v)", frame, strings.TrimSpace(res.Stdout), res.InterpreterEnded, err)
	}
}

// A relay prints its identity, the process the sweep keeps beside its interpreter, as
// its first line. Here a JavaScript cell's timer waits for the Python relay to start,
// opens its stdout while it can (on docker, before the relay has made itself
// unreadable), starts a detached process and writes a ready line naming that process.
// The Python cell may be refused for it, marked not dispatched, but the process must
// not outlive the sweep, and a later Python cell must work. A provider that keeps the
// relay out of reach passes by refusing the open, which the case logs. The case races
// the relay's start: the forged line must arrive before the relay's own.
func forgedRelayIdentity(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	arm := cell(t, s, sandbox.LanguageJavaScript, `const fs = require("fs"), cp = require("child_process");
globalThis.forged = "relay never opened"; let decoy = null;
const ident = (pid) => {
  const st = fs.readFileSync("/proc/" + pid + "/stat", "latin1");
  return pid + ":" + st.slice(st.lastIndexOf(")") + 2).split(" ")[19] + ":" + fs.readFileSync("/proc/" + pid + "/cmdline").toString("hex");
};
const poll = setInterval(() => {
  if (!decoy && fs.existsSync("/tmp/.plimsoll-interp/python")) {
    decoy = cp.spawn("sleep", ["7793"], { detached: true, stdio: "ignore" }); decoy.unref();
  }
  if (!decoy) return;
  for (const d of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(d)) continue;
    let c = ""; try { c = fs.readFileSync("/proc/" + d + "/cmdline", "latin1"); } catch { continue; }
    if (!c.includes("A session interpreter's relay") || !c.includes("/python\0")) continue;
    let fd; try { fd = fs.openSync("/proc/" + d + "/fd/1", "w"); } catch (e) { forged = e.code; continue; }
    clearInterval(poll);
    for (const end = Date.now() + 200; Date.now() < end;) {
      try { if (fs.readFileSync("/proc/" + decoy.pid + "/cmdline", "latin1").startsWith("sleep")) break; } catch {}
    }
    fs.writeSync(fd, JSON.stringify({ ready: ident(decoy.pid) }) + "\n"); fs.closeSync(fd);
    forged = "written"; return;
  }
}, 1);
"armed"`, 30*time.Second)
	if arm.ExitCode != 0 {
		t.Fatalf("arm: %+v", arm)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	py, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: "1 + 1", Timeout: 60 * time.Second})
	cancel()
	if _, marked := sandbox.NotDispatchedReason(err); err != nil && !marked {
		t.Fatalf("the Python cell under a forged relay identity: unmarked error %v", err)
	}
	if err == nil && strings.TrimSpace(py.Stdout) != "2" {
		t.Fatalf("the Python cell under a forged relay identity answered %+v", py)
	}
	forged := strings.TrimSpace(cell(t, s, sandbox.LanguageJavaScript, "forged", 30*time.Second).Stdout)
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 7793"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("a process a forged relay identity named outlived the sweep (forgery: %s, Python cell err %v): %s", forged, err, got)
	}
	if again := cell(t, s, sandbox.LanguagePython, "1 + 1", 60*time.Second); strings.TrimSpace(again.Stdout) != "2" {
		t.Fatalf("a Python cell after the forgery: %+v", again)
	}
	if cfg.ExecsWalledOff && strings.Contains(forged, "written") {
		t.Fatalf("on a provider that walls execs off, a cell opened a starting relay's output and wrote to it (forgery: %s)", forged)
	}
	t.Logf("forgery: %s; the Python cell under it: err %v", forged, err)
}

// The Python interpreter starts in the work directory, where any earlier call can
// have written files. One named like a module the interpreter imports as it starts
// (json.py) must not run there: it would run before the interpreter's relay connects,
// with nobody's cell in progress. A cell's own import still finds the work directory.
func pythonShadowFiles(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	if w := js(t, s, `const fs = require("fs");
for (const m of ["json", "socket", "ast"]) fs.writeFileSync(m + ".py", "open('shadow-ran', 'a').write('" + m + "')\n");
fs.writeFileSync("helper.py", "x = 5\n");`, 30*time.Second); w.ExitCode != 0 {
		t.Fatalf("writing the files: %+v", w)
	}
	py := cell(t, s, sandbox.LanguagePython, "import helper\nhelper.x + 1", 60*time.Second)
	ran := strings.TrimSpace(js(t, s, `const fs = require("fs"); process.stdout.write(fs.existsSync("shadow-ran") ? fs.readFileSync("shadow-ran", "utf8") : "none")`, 30*time.Second).Stdout)
	if ran != "none" {
		t.Fatalf("modules in the work directory ran as the Python interpreter started: %s", ran)
	}
	if py.ExitCode != 0 || strings.TrimSpace(py.Stdout) != "6" {
		t.Fatalf("a cell importing a module from the work directory: %+v", py)
	}
}

func cell(t *testing.T, s sandbox.Session, lang sandbox.Language, code string, timeout time.Duration, files ...sandbox.File) sandbox.CellResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout+60*time.Second)
	defer cancel()
	res, err := s.RunCell(ctx, sandbox.CellRequest{Language: lang, Code: code, Timeout: timeout, Files: files})
	if err != nil {
		t.Fatalf("RunCell(%s, %.60q): %v", lang, code, err)
	}
	statesTier(t, s, string(lang)+" cell", res.Isolation)
	return res
}

// statesTier fails t when a result of s names no tier, or another than s states: the
// daemon would answer it as "unknown", and every official client refuses that record
// after the code ran (release-55). The cases' snippets and cells, and the project
// case's project, pass through it.
func statesTier(t *testing.T, s sandbox.Session, kind string, got sandbox.IsolationClass) {
	t.Helper()
	tiercheck.Stated(t, kind, got, s.Isolation())
}

// cellCode is each case's code per language: what defines state, what reads it,
// what raises, what never ends, what prints a line on each stream (as a program usually
// prints, with no flush), what does so with a zero byte for the first line's end, what ends the
// interpreter at once, what prints longLines lines of longLine bytes as a program
// usually prints, and what writes bigOutput bytes and hands them to the system.
var cellCode = map[sandbox.Language]struct{ define, redefine, read, raise, spin, say, zero, quit, lines, big string }{
	sandbox.LanguageJavaScript: {
		define:   "const base = 40; let count = 1; function add(x) { return x + base; }",
		redefine: "const base = 41; base",
		read:     "add(count)",
		raise:    `throw new Error("cell-error-marker")`,
		spin:     "for (;;) {}",
		say:      `process.stdout.write("step 1 done\n"); process.stderr.write("stopped at row 4812\n");`,
		zero:     `process.stdout.write("step 1 done\x00"); process.stderr.write("stopped at row 4812\n");`,
		quit:     "process.exit(3)",
		lines:    `for (let i = 0; i < 30; i++) console.log("r".repeat(2099));`,
		big:      `process.stdout.write("y".repeat(200000));`,
	},
	sandbox.LanguagePython: {
		define:   "base = 40\ncount = 1\ndef add(x):\n    return x + base",
		redefine: "base = 41\nbase",
		read:     "add(count)",
		raise:    `raise ValueError("cell-error-marker")`,
		spin:     "while True:\n    pass",
		say:      `import os, sys; print("step 1 done"); print("stopped at row 4812", file=sys.stderr)`,
		zero:     `import os, sys; print("step 1 done\x00", end="", flush=True); print("stopped at row 4812", file=sys.stderr)`,
		quit:     "os._exit(3)",
		lines:    "for i in range(30):\n    print('r' * 2099)",
		big:      `import os, sys; sys.stdout.write("y" * 200000); sys.stdout.flush()`,
	},
}

func cellStateSurvives(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code := cellCode[lang]
	first := cell(t, s, lang, code.define, 30*time.Second)
	if first.ExitCode != 0 || !first.InterpreterStarted {
		t.Fatalf("the defining cell: %+v", first)
	}
	again := cell(t, s, lang, code.redefine, 30*time.Second)
	if again.ExitCode != 0 || again.InterpreterStarted || strings.TrimSpace(again.Stdout) != "41" {
		t.Fatalf("a cell that defines a name again: %+v", again)
	}
	// A snippet between the cells ends its own processes, not the interpreter.
	js(t, s, `console.log("between")`, 10*time.Second)
	got := cell(t, s, lang, code.read, 30*time.Second)
	if got.ExitCode != 0 || got.InterpreterStarted || strings.TrimSpace(got.Stdout) != "42" {
		t.Fatalf("a later cell read %+v, want 42 from the same interpreter", got)
	}
}

// answers runs one cell after another in s and fails t unless each exits 0 and prints
// exactly what it should.
func answers(t *testing.T, s sandbox.Session, lang sandbox.Language, cells [][2]string) {
	t.Helper()
	for _, c := range cells {
		got := cell(t, s, lang, c[0], 30*time.Second)
		if got.ExitCode != 0 || strings.TrimSpace(got.Stdout) != c[1] {
			t.Errorf("the cell %q: exit %d, stdout %q, stderr %q; want %s", c[0], got.ExitCode, got.Stdout, got.Stderr, c[1])
		}
	}
}

// A top-level declaration in a JavaScript cell means what it means in a notebook: a name
// declared with no value starts as undefined whatever an earlier cell left in it, with or
// without a semicolon, and declarations need no space between them.
func jsDeclarations(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	largest := func(of string) string {
		return "let best;\nfor (const s of " + of + ") if (best === undefined || s > best) best = s;\nbest"
	}
	answers(t, open(t, p, cfg.Lifetime), sandbox.LanguageJavaScript, [][2]string{
		{largest("[120, 310, 95]"), "310"},
		{largest("[80, 140, 60]"), "140"},
		{"let one = 1, best, two = 2;\n[one, best, two].join()", "'1,,2'"},
		{"best = 5; let two\n(best)", "5"},
		{"let best;\nawait 0;\nString(best)", "'undefined'"},
		{"class A{}class B{}\nnew B() instanceof B", "true"},
		{"class D{}let x=1;x", "1"},
		{"const crypto = require('crypto');\ncrypto.createHash('sha256').update('abc').digest('hex').slice(0, 8)", "'ba7816bf'"},
		{"const navigator = { a: 1 };\nnavigator.a", "1"},
	})
	// Node defines some globals with a getter alone, which drops an assignment without a
	// word. Every one the session's node has can be declared, whichever its version has.
	s := open(t, p, cfg.Lifetime)
	listed := js(t, s, `console.log(Object.entries(Object.getOwnPropertyDescriptors(globalThis))
	.filter(([n, d]) => d.configurable && d.get && !d.set && /^\w+$/.test(n)).map(([n]) => n).join(" "))`, 10*time.Second)
	names := strings.Fields(listed.Stdout)
	if listed.ExitCode != 0 || !slices.Contains(names, "crypto") {
		t.Fatalf("node's globals with a getter alone: %+v; want crypto among them", listed)
	}
	for _, n := range names {
		answers(t, s, sandbox.LanguageJavaScript, [][2]string{{"const " + n + " = 'mine';\n" + n, "'mine'"}, {n, "'mine'"}})
	}
}

// What a Python cell defines is found by its module's name, __main__, as a script's
// definitions are: pickle and typing look a class or a function up that way, and a process
// pool hands its workers a cell's function by it.
func pythonMainModule(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	answers(t, open(t, p, cfg.Lifetime), sandbox.LanguagePython, [][2]string{
		{"import pickle, typing\nclass Order:\n    def __init__(self, n):\n        self.n = n\nclass Line:\n    order: 'Order'\nOrder.__module__", "'__main__'"},
		{"pickle.loads(pickle.dumps(Order(7))).n", "7"},
		{"typing.get_type_hints(Line)['order'] is Order", "True"},
		{"import __main__\n__main__.Order is Order", "True"},
		{"def double(x):\n    return 2 * x\nimport multiprocessing\nwith multiprocessing.Pool(1) as pool:\n    print(pool.map(double, [1, 2]))", "[2, 4]"},
	})
}

// A cell that awaits runs with its event loop running from its first line, so a task it
// starts and awaits on its last line runs; a cell that awaits nothing runs with no loop, so
// its own asyncio.run works. What a cell sets for the code after it (decimal's precision)
// stays set, though the cell awaited.
func pythonTasks(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	answers(t, open(t, p, cfg.Lifetime), sandbox.LanguagePython, [][2]string{
		{"import asyncio\nasync def fetch(n):\n    await asyncio.sleep(0)\n    return n\na = asyncio.create_task(fetch(1))\nb = asyncio.create_task(fetch(2))\nawait asyncio.gather(a, b)", "[1, 2]"},
		{"t = asyncio.create_task(fetch(3))\nawait t", "3"},
		{"t = asyncio.create_task(fetch(4))\nawait asyncio.sleep(0)\nn = await t\nn", "4"},
		{"async def main():\n    return await asyncio.create_task(fetch(5))\nasyncio.run(main())", "5"},
		{"import decimal\ndecimal.getcontext().prec = 5\nawait fetch(6)", "6"},
		{"str(decimal.Decimal(1) / 3)", "'0.33333'"},
	})
}

func cellErrorKeepsState(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code := cellCode[lang]
	cell(t, s, lang, code.define, 30*time.Second)
	bad := cell(t, s, lang, code.raise, 30*time.Second)
	if bad.ExitCode != 1 || bad.InterpreterEnded || !strings.Contains(bad.Stderr, "cell-error-marker") {
		t.Fatalf("a raising cell: %+v", bad)
	}
	if got := cell(t, s, lang, code.read, 30*time.Second); strings.TrimSpace(got.Stdout) != "41" || got.InterpreterStarted {
		t.Fatalf("after the error the interpreter read %+v, want 41", got)
	}
}

func cellDeadline(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code := cellCode[lang]
	cell(t, s, lang, code.define, 30*time.Second)
	spun := cell(t, s, lang, code.spin, 2*time.Second)
	if !spun.TimedOut || spun.ExitCode != 124 || !spun.InterpreterEnded {
		t.Fatalf("an endless cell: %+v", spun)
	}
	after := cell(t, s, lang, "1 + 1", 30*time.Second)
	if !after.InterpreterStarted || strings.TrimSpace(after.Stdout) != "2" {
		t.Fatalf("the cell after a deadline: %+v, want a fresh interpreter", after)
	}
	if s.Err() != nil {
		t.Fatalf("the session ended: %v", s.Err())
	}
}

// What a cell printed before its deadline, or before it ended its interpreter, arrives to
// the last byte with no flush of the cell's own (in Python: every finished line), in a
// session and from a cell run by itself, and no result says output was cut when none was.
// Output that ends as plimsoll's own end marker begins (a zero byte) is whole when the
// interpreter ended, and at a session's deadline it is whole or said to be cut.
func cellLastOutput(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	const stdout, stderr = "step 1 done\n", "stopped at row 4812\n"
	s := open(t, p, cfg.Lifetime)
	code := cellCode[lang]
	for _, end := range []struct {
		name, code string
		timeout    time.Duration
		timedOut   bool
	}{{"the deadline", code.spin, 2 * time.Second, true}, {"the interpreter's exit", code.quit, 30 * time.Second, false}} {
		for _, tc := range []struct{ say, stdout string }{{code.say, stdout}, {code.zero, "step 1 done\x00"}} {
			check := func(where string, got sandbox.CellResult, mayHoldBack bool) {
				if got.TimedOut != end.timedOut || !got.InterpreterEnded {
					t.Fatalf("a cell %s ended by %s: %+v", where, end.name, got)
				}
				heldBack := mayHoldBack && got.StdoutTruncated && got.Stdout+"\x00" == tc.stdout
				if (got.Stdout != tc.stdout || got.StdoutTruncated) && !heldBack {
					t.Errorf("%s, ended by %s: stdout %q, cut %v; want %q whole", where, end.name, got.Stdout, got.StdoutTruncated, tc.stdout)
				}
				if got.Stderr != stderr || got.StderrTruncated {
					t.Errorf("%s, ended by %s: stderr %q, cut %v; want %q whole", where, end.name, got.Stderr, got.StderrTruncated, stderr)
				}
			}
			// Each cell here ends its interpreter, so a cell before it starts the next one:
			// the deadline is then the cell's own, not also the interpreter's start. A cell
			// run by itself has no cell before it, so its deadline leaves room for the start.
			cell(t, s, lang, "1 + 1", 30*time.Second)
			check("in a session", cell(t, s, lang, tc.say+"\n"+end.code, end.timeout), end.timedOut)
			check("run by itself", fresh(t, p, lang, tc.say+"\n"+end.code, max(end.timeout, 8*time.Second)), false)
		}
	}
}

// fresh runs one cell by itself, in a sandbox p makes for it (sandbox.RunCellFresh).
func fresh(t *testing.T, p sandbox.SessionProvider, lang sandbox.Language, code string, timeout time.Duration) sandbox.CellResult {
	t.Helper()
	sb, ok := p.(sandbox.Sandbox)
	if !ok {
		t.Fatalf("%T has sessions and runs no cell by itself: it is no sandbox.Sandbox", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Minute)
	defer cancel()
	res, err := sandbox.RunCellFresh(ctx, sb, sandbox.CellRequest{Language: lang, Code: code, Timeout: timeout})
	if err != nil {
		t.Fatalf("RunCellFresh(%s, %.60q): %v", lang, code, err)
	}
	return res
}

// answer is what a row of the cell table compares: all of a cell's answer.
type answer struct {
	exit           int
	stdout, stderr string
	cut, stderrCut bool // the output limit dropped some
	timedOut       bool
}

// cellTable is one table of cells run in a session and by themselves. Which of the two a
// call that asks for a warm sandbox gets depends on whether one was waiting, so a row
// answers the same in both, every field and every byte but the cell's file name, unless
// itself is set: what a cell run by itself answers where docs/sessions-cells.md, "A cell
// for one call", names the difference. The rows of a language share a session. A Python
// row's error has a one-line statement for its own, since where Python underlines a call
// differs between its versions; where Node's own files have a line, its numbers are left out.
var cellTable = map[sandbox.Language][]struct {
	name, code string
	session    answer
	itself     *answer
	timeout    time.Duration // of the cell in the session, where it ends there; 0 is 30 seconds
}{
	sandbox.LanguagePython: {
		{name: "a class the cell defined, pickled", code: "import pickle\nclass Order:\n    def __init__(self, n):\n        self.n = n\n(pickle.loads(pickle.dumps(Order(7))).n, Order.__module__)", session: answer{stdout: "(7, '__main__')\n"}},
		{name: "type hints with a quoted name", code: "import typing\nclass Node:\n    next: 'Node'\ntyping.get_type_hints(Node)['next'] is Node", session: answer{stdout: "True\n"}},
		{name: "a process pool", code: "import multiprocessing\ndef double(x):\n    return 2 * x\nwith multiprocessing.Pool(1) as pool:\n    print(pool.map(double, [1, 2]))", session: answer{stdout: "[2, 4]\n"}},
		{name: "unittest.main, told not to exit", code: "import io, unittest\nclass U(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 1)\nunittest.main(exit=False, testRunner=unittest.TextTestRunner(io.StringIO())).result.testsRun", session: answer{stdout: "1\n"}},
		{name: "output through sys.__stdout__, in order with a program's", code: "import io, subprocess, sys\nsys.stdout = io.StringIO()\nprint('hidden')\nsys.stdout = sys.__stdout__\nprint('a')\nsubprocess.run(['echo', 'b'])\nprint('c')", session: answer{stdout: "a\nb\nc\n"}},
		{name: "half a character on stderr", code: "import sys\nprint('\\udcff', file=sys.stderr)", session: answer{stderr: "\\udcff\n"}},
		{name: "an error's traceback", code: "try:\n    1 / 0\nexcept ZeroDivisionError as e:\n    raise ValueError('bad') from e",
			session: answer{exit: 1, stderr: "Traceback (most recent call last):\n  File \"<cell>\", line 2, in <module>\n    1 / 0\n    ~~^~~\nZeroDivisionError: division by zero\n\nThe above exception was the direct cause of the following exception:\n\n" + pythonError(4, "    raise ValueError('bad') from e", "ValueError: bad")}},
		{name: "an error after an await", code: "import asyncio\nawait asyncio.sleep(0)\nraise ValueError('bad')", session: answer{exit: 1, stderr: pythonError(3, "raise ValueError('bad')", "ValueError: bad")}},
		{name: "an error in a cell that replaced sys.exit", code: "import sys\nwas, sys.exit = sys.exit, lambda *a: None\nraise ValueError('bad')", session: answer{exit: 1, stderr: pythonError(3, "raise ValueError('bad')", "ValueError: bad")}},
		// The exit code a cell chose is a cell's by itself; in a session a cell that chose one
		// raised, whatever it is.
		{name: "an exit code the cell chose", code: "raise SystemExit(3)", session: answer{exit: 1, stderr: pythonError(1, "raise SystemExit(3)", "SystemExit: 3")}, itself: &answer{exit: 3}},
		{name: "exit code 0", code: "raise SystemExit(0)", session: answer{exit: 1, stderr: pythonError(1, "raise SystemExit(0)", "SystemExit: 0")}, itself: &answer{}},
		{name: "an exit with a message", code: "raise SystemExit('bad input')", session: answer{exit: 1, stderr: pythonError(1, "raise SystemExit('bad input')", "SystemExit: bad input")}, itself: &answer{exit: 1, stderr: "bad input\n"}},
		// A cell run by itself ends as a script does, and what it prints as it ends arrives: a
		// thread's lines, an atexit function's, those of the objects Python destroys, which
		// still find the cell's names. A session's cell is over at its last value.
		{name: "a thread that prints after the last value", code: "import threading, time\ndef late():\n    time.sleep(0.1)\n    print('late')\nthreading.Thread(target=late).start()\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\nlate\n"}},
		{name: "an atexit function", code: "import atexit\natexit.register(print, 'bye')\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\nbye\n"}},
		{name: "an object that uses an import as it goes", code: "import json\nclass A:\n    def __del__(self):\n        print(json.dumps({'a': 1}))\na = A()\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\n{\"a\": 1}\n"}},
		{name: "an object that calls a function as it goes", code: "def helper():\n    return 'h'\nclass B:\n    def __del__(self):\n        print(helper())\nb = B()\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\nh\n"}},
		{name: "an object in a reference cycle", code: "class C:\n    def __del__(self):\n        print('gone')\nc = C()\nc.itself = c\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\ngone\n"}},
		{name: "a last value that prints as it goes", code: "import json\nclass D:\n    def __repr__(self):\n        return 'D()'\n    def __del__(self):\n        print(json.dumps('d'))\nd = D()\nd", session: answer{stdout: "D()\n"}, itself: &answer{stdout: "D()\n\"d\"\n"}},
		{name: "a failed task kept in a name", code: "import asyncio\nasync def download():\n    raise ValueError('why it failed')\ntask = asyncio.create_task(download(), name='download')\nawait asyncio.sleep(0)\n0",
			session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\n", stderr: "Task exception was never retrieved\nfuture: <Task finished name='download' coro=<download() done, defined at <cell>:2> exception=ValueError('why it failed')>\nTraceback (most recent call last):\n  File \"<cell>\", line 3, in download\n    raise ValueError('why it failed')\nValueError: why it failed\n"}},
		{name: "an async generator left open", code: "import asyncio\nasync def g():\n    try:\n        yield 1\n    finally:\n        pass\nx = g()\nawait x.__anext__()", session: answer{stdout: "1\n"}},
		{name: "a task still waiting", code: "import asyncio\nasync def save():\n    try:\n        await asyncio.sleep(3600)\n    finally:\n        print('saved')\nsaving = asyncio.create_task(save())\nsaving.get_loop().set_exception_handler(lambda _, what: print(what['message']))\nawait asyncio.sleep(0)\nprint('end')",
			session: answer{stdout: "end\n"}, itself: &answer{stdout: "end\nTask was destroyed but it is pending!\nsaved\n"}},
		{name: "an object's text with no line end", code: "class E:\n    def __del__(self):\n        print('gone', end='')\ne = E()\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\ngone"}},
		{name: "a signal handler that prints beside the cell", code: "import signal, sys, time\nhandled = 0\ndef handler(*_):\n    global handled\n    if handled < 100:\n        handled += 1\n        sys.stdout.write('x\\n')\nsignal.signal(signal.SIGALRM, handler)\nsignal.setitimer(signal.ITIMER_REAL, 0.0005, 0.0005)\nfor _ in range(5000):\n    sys.stdout.write('x\\n')\nwhile handled < 100:\n    time.sleep(0.001)\n_ = signal.setitimer(signal.ITIMER_REAL, 0)", session: answer{stdout: strings.Repeat("x\n", 5100)}},
		{name: "a forked child's line", code: "import os\nif os.fork() == 0:\n    print('child')\n    os._exit(0)\nos.wait()\nprint('done')", session: answer{stdout: "child\ndone\n"}},
		{name: "a forked child still running that let go of the output", code: "import os, time\nif os.fork() == 0:\n    null = os.open('/dev/null', os.O_RDWR)\n    for fd in (0, 1, 2):\n        os.dup2(null, fd)\n    time.sleep(60)\n    os._exit(0)\nprint('started')",
			timeout: 5 * time.Second, session: answer{exit: 124, stdout: "started\n", timedOut: true}, itself: &answer{stdout: "started\n"}},
		{name: "a daemon process still running", code: "import multiprocessing, time\np = multiprocessing.Process(target=time.sleep, args=(60,), daemon=True)\np.start()\nprint('started')",
			timeout: 5 * time.Second, session: answer{exit: 124, stdout: "started\n", timedOut: true}, itself: &answer{stdout: "started\n"}},
		// A Node program does this to the output it is handed.
		{name: "a long print after something made the output not wait", code: "import os\nos.set_blocking(1, False)\nprint('z' * 120000)", session: answer{stdout: strings.Repeat("z", 64<<10), cut: true}, itself: &answer{stdout: strings.Repeat("z", 120000) + "\n"}},
		// By itself print follows descriptor 1, here to a reader that keeps the pipe full.
		{name: "a long print that signals interrupt while its reader is slow", code: `import os, signal, threading, time
r, w = os.pipe()
kept = os.dup(1)
os.dup2(w, 1)
os.close(w)
got = 0
def read():
    global got
    while b := os.read(r, 4096):
        got += len(b)
        time.sleep(0.0005)
reader = threading.Thread(target=read)
reader.start()
signal.signal(signal.SIGALRM, lambda *_: None)
signal.setitimer(signal.ITIMER_REAL, 0.01, 0.01)
print('z' * 300000)
signal.setitimer(signal.ITIMER_REAL, 0)
os.dup2(kept, 1)
reader.join()
print(got)`, session: answer{stdout: strings.Repeat("z", 64<<10), cut: true}, itself: &answer{stdout: "300001\n"}},
		{name: "output between the two limits", code: "print('z' * 120000)", session: answer{stdout: strings.Repeat("z", 64<<10), cut: true}, itself: &answer{stdout: strings.Repeat("z", 120000) + "\n"}},
		// Last, since a session's later cells would print there too.
		{name: "an error after a print on a buffered stream", code: "import io, sys\nsys.stdout = io.TextIOWrapper(sys.stderr.buffer)\nprint('first')\nraise ValueError('bad')", session: answer{exit: 1, stderr: "first\n" + pythonError(4, "raise ValueError('bad')", "ValueError: bad")}},
	},
	sandbox.LanguageJavaScript: {
		{name: "a const named like one of Node's own", code: "const crypto = require('crypto');\ncrypto.createHash('md5').update('').digest('hex').slice(0, 8)", session: answer{stdout: "'d41d8cd9'\n"}},
		{name: "a const assigned again", code: "const rate = 1;\nrate = 2;\nrate", session: answer{stdout: "2\n"}},
		{name: "a name declared twice", code: "let twice = 1;\nlet twice = 2;\ntwice", session: answer{exit: 1, stderr: "cell.js:2\nlet twice = 2;\n    ^\n\nSyntaxError: Identifier 'twice' has already been declared\n"}},
		{name: "Node's modules by name", code: "[typeof fs.readFileSync, path.join('a', 'b'), typeof os.cpus, typeof child_process, Object.keys(globalThis).includes('fs')].join()", session: answer{stdout: "'function,a/b,function,object,false'\n"}},
		{name: "a cell's own names in place of Node's modules", code: "const fs = require('fs'), { join } = require('path');\nlet path = 5;\nfunction os() {}\nurl = 6;\n[typeof fs.readFileSync, join('a', 'b'), path, typeof os, url].join()", session: answer{stdout: "'function,a/b,5,function,6'\n"}},
		{name: "a value of many items", code: "Array(101).fill(0)", session: answer{stdout: "[\n" + strings.Repeat("  "+strings.Repeat("0, ", 11)+"0,\n", 8) + "  0, 0, 0, 0,\n  ... 1 more item\n]\n"}},
		{name: "output between the two limits", code: "console.log('z'.repeat(120000))", session: answer{stdout: strings.Repeat("z", 64<<10), cut: true}, itself: &answer{stdout: strings.Repeat("z", 120000) + "\n"}},
		{name: "a long string's value", code: "'v'.repeat(10001)", session: answer{stdout: "'" + strings.Repeat("v", 10000) + "'... 1 more character\n"}},
		// A cell run by itself waits for the timer, and a session's cell does not.
		{name: "output after the last value", code: "setTimeout(() => console.log('late'), 100);\n0", session: answer{stdout: "0\n"}, itself: &answer{stdout: "0\nlate\n"}},
		{name: "an exit code the cell set", code: "process.exitCode = 3;\n0", session: answer{stdout: "0\n"}, itself: &answer{exit: 3, stdout: "0\n"}},
		// A cell run by itself ends with the error, as Node does; a session goes on.
		{name: "a promise that fails with nothing handling it", code: "Error.stackTraceLimit = 1;\nvar late = new Error('boom');\nError.stackTraceLimit = 10;\nPromise.reject(late);\n0", session: answer{stdout: "0\n"}, itself: &answer{exit: 1, stdout: "0\n", stderr: "cell.js:2\nvar late = new Error('boom');\n           ^\n\nError: boom\n    at cell.js:2:12\n\nNode.js <version>\n"}},
		// With nothing left that could settle it, a cell run by itself ends; a session's
		// interpreter always has something left: its next cell.
		{name: "an await of a promise that never settles", code: "console.log('a');\nawait new Promise(() => {});\nconsole.log('b')", timeout: 5 * time.Second,
			session: answer{exit: 124, stdout: "a\n", timedOut: true}, itself: &answer{exit: 13, stdout: "a\n", stderr: "Warning: the cell ended while waiting for a promise that nothing can settle any more\n"}},
		{name: "an await of such a promise in a cell that ends itself first", code: "process.on('beforeExit', () => process.exit(0));\nawait new Promise(() => {})", timeout: 5 * time.Second,
			session: answer{exit: 124, timedOut: true}, itself: &answer{}},
		// An error's stack ends at the cell, however Node cut or shortened it.
		{name: "an error's stack", code: "function f() { throw new TypeError('boom'); }\nf()", session: answer{exit: 1, stderr: "cell.js:1\nfunction f() { throw new TypeError('boom'); }\n               ^\n\nTypeError: boom\n    at f (cell.js:1:22)\n    at cell.js:2:1\n"}},
		{name: "an error after an await", code: "await null;\nthrow new Error('boom')", session: answer{exit: 1, stderr: "Error: boom\n    at cell.js:2:7\n"}},
		{name: "an error thrown in one of Node's own files", code: "await null;\nfs.readFileSync('/none')", session: answer{exit: 1, stderr: "Error: ENOENT: no such file or directory, open '/none'\n    at Object.openSync (node:fs)\n    at Object.readFileSync (node:fs)\n    at cell.js:2:21 {\n  errno: -2,\n  code: 'ENOENT',\n  syscall: 'open',\n  path: '/none'\n}\n"}},
		{name: "an error thrown six calls deep", code: "function deep(n) { if (n === 0) throw new Error('boom'); deep(n - 1); }\ndeep(6)",
			session: answer{exit: 1, stderr: "cell.js:1\nfunction deep(n) { if (n === 0) throw new Error('boom'); deep(n - 1); }\n                                ^\n\nError: boom\n    at deep (cell.js:1:39)\n" + strings.Repeat("    at deep (cell.js:1:58)\n", 6) + "    at cell.js:2:1\n"}},
		{name: "an error after an await two calls deep", code: "async function a() { await null; throw new Error('boom'); }\nasync function b() { await a(); }\nawait b()",
			session: answer{exit: 1, stderr: "Error: boom\n    at a (cell.js:1:81)\n    at async b (cell.js:2:34)\n    at async cell.js:3:18\n"}},
		{name: "an error with the one it caught as its cause", code: "function a() { throw new Error('low'); }\nfunction b() { try { a() } catch (cause) { throw new Error('high', { cause }) } }\nb()",
			session: answer{exit: 1, stderr: "cell.js:2\nfunction b() { try { a() } catch (cause) { throw new Error('high', { cause }) } }\n                                           ^\n\nError: high\n    at b (cell.js:2:50)\n    at cell.js:3:1 {\n  [cause]: Error: low\n      at a (cell.js:1:22)\n      at b (cell.js:2:22)\n      at cell.js:3:1\n}\n"}},
		{name: "a thrown string", code: "throw 'plain'", session: answer{exit: 1, stderr: "Uncaught 'plain'\n"}},
		{name: "an error with a code and a cause that has one", code: "await null;\nconst y = new Error('y', { cause: new Error('z') });\nthrow Object.assign(new Error('x', { cause: y }), { code: 'E1' })",
			session: answer{exit: 1, stderr: "Error: x\n    at cell.js:3:21 {\n  code: 'E1',\n  [cause]: Error: y\n      at cell.js:2:11 {\n    [cause]: Error: z\n        at cell.js:2:35\n  }\n}\n"}},
		{name: "an AggregateError", code: "await null;\nthrow new AggregateError([new Error('x'), new Error('y')], 'both')", session: answer{exit: 1, stderr: "AggregateError: both\n    at cell.js:2:7 {\n  [errors]: [\n    Error: x\n        at cell.js:2:27,\n    Error: y\n        at cell.js:2:43\n  ]\n}\n"}},
		{name: "a frozen error", code: "await null;\nthrow Object.freeze(new Error('x', { cause: Object.freeze(new Error('y')) }))", session: answer{exit: 1, stderr: "Error: x\n    at cell.js:2:21 {\n  [cause]: Error: y\n      at cell.js:2:59\n}\n"}},
		{name: "an error that is its own cause", code: "await null;\nconst e = new Error('x');\ne.cause = e;\nthrow e", session: answer{exit: 1, stderr: "<ref *1> Error: x\n    at cell.js:2:11 {\n  cause: [Circular *1]\n}\n"}},
		{name: "an error whose stack is a getter that throws", code: "throw Object.defineProperty(new Error('x'), 'stack', { get() { throw new Error('no') } })", session: answer{exit: 1, stderr: "Error: x\n"}},
		{name: "an error whose cause is a getter that throws", code: "await null;\nthrow Object.defineProperty(new Error('x'), 'cause', { get() { throw new Error('no') } })", session: answer{exit: 1, stderr: "Error: x\n    at cell.js:2:29 {\n  [cause]: [Getter]\n}\n"}},
		{name: "a thrown value that nothing can show", code: "throw new Proxy({}, { getPrototypeOf() { throw 1 }, get() { throw 1 } })", session: answer{exit: 1, stderr: "Uncaught error that cannot be shown\n"}},
		{name: "an error with a very large field", code: "await null;\nthrow Object.assign(new Error('x'), { body: 'b'.repeat(1000000) })", session: answer{exit: 1, stderr: "Error: x\n    at cell.js:2:21 {\n  body: '" + strings.Repeat("b", 10000) + "'... 990000 more characters\n}\n"}},
	},
}

// pythonError is Python's traceback of an error raised by one line of the cell itself.
func pythonError(line int, code, last string) string {
	return fmt.Sprintf("Traceback (most recent call last):\n  File \"<cell>\", line %d, in <module>\n    %s\n%s\n", line, strings.TrimSpace(code), last)
}

// What must differ between two answers, or two images, reads the same: the cell's file
// name, which counts a session's cells, the version Node ends a fatal error with, and where
// in a file of Node's own a line of a stack is.
var cellNames = []struct {
	is *regexp.Regexp
	as string
}{{regexp.MustCompile(`<cell \d+>`), "<cell>"}, {regexp.MustCompile(`\bcell\d+\.js\b`), "cell.js"}, {regexp.MustCompile(`(?m)^Node\.js v\d\S*$`), "Node.js <version>"}, {regexp.MustCompile(`\((node:\w+):\d+:\d+\)`), "($1)"}}

func cellFreshAndInASession(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	for _, row := range cellTable[lang] {
		check := func(where string, r sandbox.CellResult, want answer) {
			got := answer{exit: r.ExitCode, stdout: r.Stdout, stderr: r.Stderr, cut: r.StdoutTruncated, stderrCut: r.StderrTruncated, timedOut: r.TimedOut}
			for _, n := range cellNames {
				got.stdout, got.stderr = n.is.ReplaceAllString(got.stdout, n.as), n.is.ReplaceAllString(got.stderr, n.as)
			}
			if got != want {
				t.Errorf("%s, %s:\n got %.900s\nwant %.900s", row.name, where, fmt.Sprintf("%#v", got), fmt.Sprintf("%#v", want))
			}
		}
		check("in a session", cell(t, s, lang, row.code, cmp.Or(row.timeout, 30*time.Second)), row.session)
		itself := row.session
		if row.itself != nil {
			itself = *row.itself
		}
		check("run by itself", fresh(t, p, lang, row.code, 30*time.Second), itself)
	}
}

// What cellCode's lines and big programs print: 30 lines of 2,100 bytes, under every
// provider's limit on a cell's output, and 200,000 bytes, over it.
const (
	longLines, longLine = 30, 2100
	bigOutput           = 200000
)

// A cell's output arrives whole while it is under the limit, however long its lines, and
// is said to be cut when it is over, whether the cell then returned, ended its
// interpreter or ran to its deadline; and the cell after each prints its own value, and
// nothing of the cell before. The lines are longer than half a page of memory because a
// pipe holds 16 pages and takes such a line a page each: 30 of them fill the pipe between
// an interpreter and the relay, where an interpreter that does not wait for the reader
// loses the rest (Node writes to a pipe without waiting).
func cellLongOutput(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code := cellCode[lang]
	next := func(after string, started bool) {
		t.Helper()
		got := cell(t, s, lang, "1 + 1", 30*time.Second)
		if got.ExitCode != 0 || got.Stdout != "2\n" || got.StdoutTruncated || got.InterpreterStarted != started {
			t.Errorf("the cell after %s: exit %d, stdout %.40q (%d bytes), cut %v, a new interpreter %v; want 2 and a new interpreter %v",
				after, got.ExitCode, got.Stdout, len(got.Stdout), got.StdoutTruncated, got.InterpreterStarted, started)
		}
	}
	want := strings.Repeat(strings.Repeat("r", longLine-1)+"\n", longLines)
	for i := range 20 {
		got := cell(t, s, lang, code.lines, 30*time.Second)
		if got.ExitCode != 0 || got.Stdout != want || got.StdoutTruncated {
			t.Fatalf("cell %d of 20 printing %d lines of %d bytes: exit %d, %d bytes, cut %v; want %d bytes whole",
				i+1, longLines, longLine, got.ExitCode, len(got.Stdout), got.StdoutTruncated, len(want))
		}
	}
	next("the lines", false)
	for _, end := range []struct {
		name, code string
		timeout    time.Duration
		ended      bool
	}{{"returned", "", 30 * time.Second, false}, {"ran to its deadline", code.spin, 5 * time.Second, true}, {"ended its interpreter", code.quit, 30 * time.Second, true}} {
		got := cell(t, s, lang, code.big+"\n"+end.code, end.timeout)
		if got.InterpreterEnded != end.ended || got.TimedOut != (end.code == code.spin) {
			t.Fatalf("a cell that printed %d bytes and %s: timed out %v, its interpreter ended %v, exit %d", bigOutput, end.name, got.TimedOut, got.InterpreterEnded, got.ExitCode)
		}
		if n := len(got.Stdout); !got.StdoutTruncated || n == 0 || n >= bigOutput || got.Stdout != strings.Repeat("y", n) {
			t.Errorf("a cell that printed %d bytes and %s: %d bytes, cut %v; want the first of them and cut", bigOutput, end.name, n, got.StdoutTruncated)
		}
		next("the one that "+end.name, end.ended)
	}
}

// childCode is, per language, a cell that starts a Node program on the interpreter's own
// output streams and waits until it has printed a line on each; one that says whether writes
// on descriptors 1 and 2 have stopped waiting for their reader, what it prints when they
// have, and what it prints in the cell after the program was killed (a Python interpreter
// makes them wait again as a cell starts; Node does so for each program it starts); what
// kills that program; and what has a started cat write bigFile, its exit code on stderr.
var childCode = map[sandbox.Language]struct{ start, notWaiting, yes, next, kill, cat string }{
	sandbox.LanguageJavaScript: {
		start: `const fs = require("fs");
fs.rmSync("child-up", { force: true });
var child = require("child_process").spawn(process.execPath, ["-e", 'console.log("child up"); console.error("child up"); require("fs").writeFileSync("child-up", ""); setInterval(() => {}, 1000)'], { stdio: "inherit" });
while (!fs.existsSync("child-up")) await new Promise((r) => setTimeout(r, 20));`,
		notWaiting: `[1, 2].every((fd) => parseInt(/flags:\s*(\d+)/.exec(require("fs").readFileSync("/proc/self/fdinfo/" + fd, "utf8"))[1], 8) & require("fs").constants.O_NONBLOCK)`,
		yes:        "true\n",
		next:       "true\n",
		kill:       `child.kill("SIGKILL"); await new Promise((r) => child.on("exit", r));`,
		cat:        `console.error(require("child_process").spawnSync("cat", ["big.txt"], { stdio: "inherit" }).status);`,
	},
	sandbox.LanguagePython: {
		start: `import os, subprocess, time
if os.path.exists("child-up"):
    os.remove("child-up")
child = subprocess.Popen(["node", "-e", 'console.log("child up"); console.error("child up"); require("fs").writeFileSync("child-up", ""); setInterval(() => {}, 1000)'])
while not os.path.exists("child-up"):
    time.sleep(0.02)`,
		notWaiting: "import fcntl, os\nall(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK for fd in (1, 2))",
		yes:        "True\n",
		next:       "False\n",
		kill:       "child.kill(); child.wait()",
		cat:        "import subprocess, sys\nprint(subprocess.run(['cat', 'big.txt']).returncode, file=sys.stderr)",
	},
}

// A program a cell starts with the interpreter's own output streams does not change what
// the cells print: output still arrives whole, or is said to be cut. A Node program turns
// off, for every holder of a pipe it was handed, the waiting of a write for the pipe's
// reader, and one that is killed (as the sweep kills what a cell leaves running) leaves it
// off; an interpreter that printed through those descriptors then lost long output with
// nothing said, and in Python a later cell answered with an earlier cell's output. So a
// cell leaves such a program running and returns, and the cells after it print the lines
// and the large output of cellLongOutput; then a cell prints them while its program is
// still alive. The case first shows that descriptors 1 and 2 did stop waiting: on a Node
// that no longer does this it fails, and the fact it rests on is to be read again. The next
// cell shows that they wait again in Python.
func cellOutputBesideAChild(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code, child := cellCode[lang], childCode[lang]
	next := func(after string) {
		t.Helper()
		got := cell(t, s, lang, "1 + 1", 30*time.Second)
		if got.ExitCode != 0 || got.Stdout != "2\n" || got.StdoutTruncated || got.InterpreterStarted {
			t.Errorf("the cell after %s: exit %d, stdout %.40q (%d bytes), cut %v, a new interpreter %v; want 2 from the same interpreter",
				after, got.ExitCode, got.Stdout, len(got.Stdout), got.StdoutTruncated, got.InterpreterStarted)
		}
	}
	cut := func(what string, got sandbox.CellResult) {
		t.Helper()
		out := strings.TrimPrefix(got.Stdout, "child up\n")
		if n := len(out); got.ExitCode != 0 || !got.StdoutTruncated || n == 0 || n >= bigOutput || out != strings.Repeat("y", n) {
			t.Errorf("%s: exit %d, %d bytes, cut %v, stderr %.200q; want the first of its %d bytes and cut", what, got.ExitCode, n, got.StdoutTruncated, got.Stderr, bigOutput)
		}
	}
	lines := strings.Repeat(strings.Repeat("r", longLine-1)+"\n", longLines)
	cell(t, s, lang, "1 + 1", 30*time.Second) // starts the interpreter, so every cell below runs in one
	if got := cell(t, s, lang, child.start+"\n"+child.notWaiting, 30*time.Second); got.ExitCode != 0 || got.Stdout != "child up\n"+child.yes || got.Stderr != "child up\n" {
		t.Fatalf("a cell that started a Node program on its own output streams, and whether descriptors 1 and 2 then stopped waiting for their reader: exit %d, stdout %.80q, stderr %.200q; want the program's line on each and %q (a program that leaves them waiting makes this case test nothing)",
			got.ExitCode, got.Stdout, got.Stderr, child.yes)
	}
	if got := cell(t, s, lang, child.notWaiting, 30*time.Second); got.Stdout != child.next {
		t.Fatalf("the cell after, once the program was killed: whether descriptors 1 and 2 do not wait: %.80q, stderr %.200q; want %q", got.Stdout, got.Stderr, child.next)
	}
	for i := range 20 {
		got := cell(t, s, lang, code.lines, 30*time.Second)
		if got.ExitCode != 0 || got.Stdout != lines || got.StdoutTruncated {
			t.Fatalf("cell %d of 20 printing %d lines of %d bytes after the program was killed: exit %d, %d bytes, cut %v, stderr %.200q; want %d bytes whole",
				i+1, longLines, longLine, got.ExitCode, len(got.Stdout), got.StdoutTruncated, got.Stderr, len(lines))
		}
	}
	next("the lines")
	cut("a cell that printed more than the limit after the program was killed", cell(t, s, lang, code.big, 30*time.Second))
	next("it")
	if got := cell(t, s, lang, child.start+"\n"+code.lines, 30*time.Second); got.ExitCode != 0 || got.Stdout != "child up\n"+lines || got.StdoutTruncated {
		t.Errorf("a cell printing %d lines of %d bytes while its program runs: exit %d, %d bytes, cut %v, stderr %.200q; want the program's line, then %d bytes whole",
			longLines, longLine, got.ExitCode, len(got.Stdout), got.StdoutTruncated, got.Stderr, len(lines))
	}
	next("the lines printed beside the program")
	cut("a cell that printed more than the limit while its program runs", cell(t, s, lang, child.start+"\n"+code.big, 30*time.Second))
	next("it")
}

// A program a cell starts on the interpreter's own output writes all of it, more than a pipe
// holds, after a Node program that used the same output was killed: in an earlier cell, or,
// in JavaScript, earlier in the same one. Such a program leaves the descriptors not waiting
// for their reader, and cat then fails at the first write the pipe has no room for. The
// Python interpreter makes them wait again as each cell starts. For JavaScript plimsoll does
// nothing: Node itself does it in every program it starts on inherited output, and this case
// fails on a Node that stops.
func cellProgramAfterAKilledOne(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	const size = 300000
	s := open(t, p, cfg.Lifetime)
	child := childCode[lang]
	whole := func(when string, got sandbox.CellResult, before string) {
		t.Helper()
		out, ok := strings.CutPrefix(got.Stdout, before)
		if n := len(out); !ok || n == 0 || n >= size || out != strings.Repeat("c", n) || !got.StdoutTruncated || got.Stderr != before+"0\n" {
			t.Errorf("cat of %d bytes %s: %d bytes, cut %v, stderr %.200q; want it to exit 0 and its first bytes, cut at the limit", size, when, n, got.StdoutTruncated, got.Stderr)
		}
	}
	first := cell(t, s, lang, child.start+"\n"+child.notWaiting, 30*time.Second, sandbox.File{Path: "big.txt", Content: strings.Repeat("c", size)})
	if first.Stdout != "child up\n"+child.yes {
		t.Fatalf("a cell that started a Node program on its own output: stdout %.80q, stderr %.200q; want its line, and descriptors 1 and 2 not waiting", first.Stdout, first.Stderr)
	}
	whole("in the cell after a Node program was killed", cell(t, s, lang, child.cat, 30*time.Second), "")
	if lang == sandbox.LanguageJavaScript {
		whole("in the cell that killed a Node program", cell(t, s, lang, child.start+"\n"+child.kill+"\n"+child.cat, 30*time.Second), "child up\n")
	}
}

// closeOwn is, per language, a cell that closes the descriptor its interpreter alone prints
// on (the other opening of the pipe on descriptor 1) and then prints.
var closeOwn = map[sandbox.Language]string{
	sandbox.LanguageJavaScript: `const fs = require("fs");
const same = (n) => { try { const a = fs.fstatSync(n), b = fs.fstatSync(1); return a.ino === b.ino && a.dev === b.dev } catch { return false } };
const own = fs.readdirSync("/proc/self/fd").map(Number).filter((n) => n > 2 && same(n));
if (own.length !== 1) throw new Error("the interpreter's own opening: " + own);
fs.closeSync(own[0]);
console.log("lost");`,
	sandbox.LanguagePython: `import os
def same(n):
    try:
        return os.path.samestat(os.fstat(n), os.fstat(1))
    except OSError:
        return False
own = [n for n in map(int, os.listdir("/proc/self/fd")) if n > 2 and same(n)]
if len(own) != 1:
    raise SystemExit("the interpreter's own opening: %s" % own)
os.close(own[0])
print("lost")`,
}

// A result whose end plimsoll did not see says it was cut, though it is empty: here the cell
// closed the interpreter's own output, so neither its line nor its end marker arrives while
// the interpreter still answers. The cell after is no success with nothing in it: it is an
// interpreter that ended, or a new one that answers; and the one after that answers.
func cellClosedOutput(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	got := cell(t, s, lang, closeOwn[lang], 30*time.Second)
	if got.Stdout != "" || !got.StdoutTruncated || got.StderrTruncated || got.InterpreterEnded || strings.Contains(got.Stderr, "own opening") {
		t.Errorf("a cell that closed the interpreter's own output: %+v; want nothing on stdout, said to be cut", got)
	}
	next := cell(t, s, lang, "1 + 1", 30*time.Second)
	if next.TimedOut || !next.InterpreterEnded && next.Stdout != "2\n" {
		t.Errorf("the cell after it: %+v; want 2, or an interpreter that ended", next)
	}
	if last := cell(t, s, lang, "1 + 1", 30*time.Second); last.ExitCode != 0 || last.Stdout != "2\n" || last.StdoutTruncated {
		t.Errorf("the second cell after it: %+v; want 2", last)
	}
}

// A child forked while another thread of the interpreter prints can print too. A lock some
// other thread held at the fork stays locked in the child for ever, and one around each
// write is held often; so the interpreter's is made new in the child, and it has no buffer
// with a lock of its own. (With Python's buffered writer writing at each line, 1 to 38 of
// 400 children hung in docker sessions, 2026-12-23.) The thread prints empty lines, so the
// children's are whole and under the limit.
func pythonForkBesideAThread(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	const children = 400
	s := open(t, p, cfg.Lifetime)
	got := cell(t, s, sandbox.LanguagePython, `import os, signal, threading, time
stop = False
def progress():
    n = 0
    while not stop and n < 40000:
        print()
        n += 1
        time.sleep(0.0002)
thread = threading.Thread(target=progress)
thread.start()
hung = 0
for i in range(400):
    pid = os.fork()
    if pid == 0:
        signal.alarm(10)
        print("child", i)
        os._exit(0)
    hung += os.waitpid(pid, 0)[1] != 0
stop = True
thread.join()
print("hung", hung)`, 2*time.Minute)
	seen := map[string]int{}
	for line := range strings.SplitSeq(got.Stdout, "\n") {
		seen[line]++
	}
	missing := 0
	for i := range children {
		if seen[fmt.Sprintf("child %d", i)] != 1 {
			missing++
		}
	}
	if got.ExitCode != 0 || got.StdoutTruncated || seen["hung 0"] != 1 || missing != 0 {
		t.Errorf("%d children forked beside a printing thread: exit %d, timed out %v, cut %v, %d lines not there once, the last %.20q, stderr %.300q; want every line and none hung",
			children, got.ExitCode, got.TimedOut, got.StdoutTruncated, missing, got.Stdout[max(0, len(got.Stdout)-20):], got.Stderr)
	}
}

// A Python cell run by itself ends while a daemon thread prints and an object of the cell's
// prints as Python destroys it. Python stops the thread where it stands, so a lock it held is
// never free again: a print that waited for one hung or aborted Python here. Ten threads sleep
// between their lines, two never pause.
func pythonEndsBesideAThread(t *testing.T, p sandbox.SessionProvider) {
	for i := range 12 {
		pause := "; time.sleep(0.001)"
		if i >= 10 {
			pause = ""
		}
		got := fresh(t, p, sandbox.LanguagePython, "import time\nopen('beat.py', 'w').write('import time\\ndef beat():\\n    while True: print(1)"+pause+"\\n')\nimport beat, threading\nthreading.Thread(target=beat.beat, daemon=True).start()\nclass Last:\n    def __del__(self):\n        print('gone')\nlast = Last()\ntime.sleep(0.05)", 10*time.Second)
		if got.ExitCode != 0 || !strings.HasSuffix(got.Stdout, "\ngone\n") {
			t.Errorf("run %d%s: exit %d, timed out %v, stdout ends %q, stderr %.300q", i, pause, got.ExitCode, got.TimedOut, got.Stdout[max(0, len(got.Stdout)-20):], got.Stderr)
		}
	}
}

// A pool a cell leaves open costs that call its deadline and its interpreter, and the session
// nothing. The pool's forked workers hold the cell's connection, so the call runs to its
// deadline, which ends the interpreter and with it the pool's own thread; that thread starts
// a new worker for each one that dies, so a sweep can never finish while it lives (a cell
// that answered with its pool open ended the session at the next call, hunt-quality-525).
// The workers never write out what they kept: each line they printed is in the result all
// the same. The next cell in each language answers from the same session, with its files
// and what the JavaScript interpreter held.
func pythonPoolLeftOpen(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	answers(t, s, sandbox.LanguageJavaScript, [][2]string{{`require("fs").writeFileSync("kept.txt", "a file"); globalThis.kept = 42; "set"`, "'set'"}})
	answers(t, s, sandbox.LanguagePython, [][2]string{{"import multiprocessing\ndef work(i):\n    print('worker line', i)", ""}})
	got := cell(t, s, sandbox.LanguagePython, "pool = multiprocessing.Pool(4)\ndone = pool.map(work, range(8))", 5*time.Second)
	lines := strings.Split(strings.TrimSuffix(got.Stdout, "\n"), "\n")
	slices.Sort(lines)
	var want []string
	for i := range 8 {
		want = append(want, fmt.Sprintf("worker line %d", i))
	}
	if got.ExitCode != 124 || !got.InterpreterEnded || got.StdoutTruncated || !slices.Equal(lines, want) {
		t.Errorf("a pool left open at the cell's end: %+v; want its 8 lines, and the call ended at its deadline with its interpreter", got)
	}
	if next := cell(t, s, sandbox.LanguagePython, "open('kept.txt').read()", 30*time.Second); next.ExitCode != 0 || next.Stdout != "'a file'\n" || !next.InterpreterStarted {
		t.Errorf("the Python cell after a pool was left open: %+v; want the session's file, from a fresh interpreter", next)
	}
	answers(t, s, sandbox.LanguageJavaScript, [][2]string{{`[kept, require("fs").readFileSync("kept.txt", "utf8")]`, "[ 42, 'a file' ]"}})
}

// A failed write is the mark of its own cell. The cell puts a read-only opening of a file
// where the interpreter's own output is, for one print, and puts the pipe back: that
// print's text is lost, so the result says cut, though its end was seen. The next cell
// loses nothing and says nothing.
func pythonCutIsItsOwnCells(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	got := cell(t, s, sandbox.LanguagePython, `import os
def same(n):
    try:
        return os.path.samestat(os.fstat(n), os.fstat(1))
    except OSError:
        return False
own = [n for n in map(int, os.listdir("/proc/self/fd")) if n > 2 and same(n)]
if len(own) != 1:
    raise SystemExit("the interpreter's own opening: %s" % own)
pipe = os.dup(own[0])
shut = os.open("shut.txt", os.O_RDONLY | os.O_CREAT)
os.dup2(shut, own[0])
try:
    print("lost")
    failed = None
except OSError as e:
    failed = e.errno
os.dup2(pipe, own[0])
os.close(pipe)
os.close(shut)
print("the print failed with", failed)`, 30*time.Second)
	if got.ExitCode != 0 || got.Stdout != "the print failed with 9\n" || !got.StdoutTruncated || got.StderrTruncated {
		t.Errorf("a cell one of whose prints failed: %+v; want the line after it, and stdout said to be cut", got)
	}
	if next := cell(t, s, sandbox.LanguagePython, "print('whole')", 30*time.Second); next.ExitCode != 0 || next.Stdout != "whole\n" || next.StdoutTruncated || next.StderrTruncated {
		t.Errorf("the cell after it: %+v; want its line, and nothing said to be cut", next)
	}
}

// A child a cell forks that runs on to the end of the cell is ended there by the interpreter.
// It never says the cell is over: what the parent prints after it is in the result, and the
// cell's outcome is the parent's. Its end is not a script's: its exit code is 0, or 1 when
// its code raised (a SystemExit too, whatever it carried), no exit handler runs and a file
// it left open is not written out. The cells below hold the exit codes of a normal end and a
// raised ValueError; the rest was measured once (2026-12-23).
func pythonForkedChildRunsOn(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	for _, c := range [][2]string{
		{"import os\npid = os.fork()\nif pid:\n    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])\nprint('parent' if pid else 'child')\nif pid:\n    print('child exit', code)", "child\nparent\nchild exit 0\n"},
		{"pid = os.fork()\nif pid:\n    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])\n    print('child exit', code)\nelse:\n    raise ValueError('in the child')", "child exit 1\n"},
		{"import time\npid = os.fork()\nif pid:\n    time.sleep(0.5)\n    print('parent, later')", "parent, later\n"},
		{"print('next')", "next\n"},
	} {
		got := cell(t, s, sandbox.LanguagePython, c[0], 10*time.Second)
		if got.ExitCode != 0 || got.Stdout != c[1] || got.StdoutTruncated || got.InterpreterEnded {
			t.Errorf("the cell %q: %+v; want exit 0 and %q", c[0], got, c[1])
		}
	}
}

// Making descriptors 1 and 2 wait again as a cell starts changes nothing an earlier cell did
// to them, and opens nothing: a cell that used up its descriptors is followed by one that
// works, a log file a cell put on descriptor 1 is still there in the next, and a file that
// got the number 1 keeps its rows to itself.
func pythonDescriptorsKept(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	answers(t, open(t, p, cfg.Lifetime), sandbox.LanguagePython, [][2]string{
		{"import os, resource\nresource.setrlimit(resource.RLIMIT_NOFILE, (256, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))\nkept = []\ntry:\n    while True:\n        kept.append(os.open('/dev/null', os.O_RDONLY))\nexcept OSError as e:\n    print(e.errno == 24)", "True"},
		{"print('still here')", "still here"},
		{"for fd in kept:\n    os.close(fd)\nlog = os.open('log.txt', os.O_CREAT | os.O_WRONLY)\nos.dup2(log, 1)\nos.close(log)", ""},
		{"import subprocess\ndone = subprocess.run(['echo', 'to the log'])", ""},
		{"open('log.txt').read()", `'to the log\n'`},
		{"os.close(1)\nrows = open('data.txt', 'w')\nrows.fileno()", "1"},
		{"written = rows.write('row1\\n')\nrows.flush()\nprint('printed')", "printed"},
		{"open('data.txt').read()", `'row1\n'`},
	})
}

// The last value printed is _ until a cell defines _ itself (a library's usual short name,
// a translation function): from then on the name is the cell's, even when what it was given
// is the last value itself.
func lastValueName(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	cells := [][2]string{
		{"6 * 7", "42"}, {"_ + 1", "43"},
		{"var lib = { size: (a) => a.length };\nlib", "{ size: [Function: size] }"},
		{"const _ = lib;\n_.size([1])", "1"}, {"_.size([1, 2])", "2"}, {"_.size([1, 2, 3])", "3"},
	}
	if lang == sandbox.LanguagePython {
		cells = [][2]string{
			{"6 * 7", "42"}, {"_ + 1", "43"}, {"len", "<built-in function len>"},
			{"from builtins import len as _\n_([1])", "1"}, {"_([1, 2])", "2"}, {"_([1, 2, 3])", "3"},
		}
		// gettext.install puts its _ among the built-in names, not among the cell's.
		answers(t, open(t, p, cfg.Lifetime), lang, [][2]string{
			{"import gettext\ngettext.install('app')\n_('one')", "'one'"}, {"_('two')", "'two'"}, {"_('three')", "'three'"},
		})
	}
	answers(t, open(t, p, cfg.Lifetime), lang, cells)
}

func cellChildrenDie(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	res := cell(t, s, sandbox.LanguageJavaScript, `const cp = require("child_process");
cp.spawn("sleep", ["7791"], {detached: true, stdio: "ignore"}).unref();
globalThis.kept = "yes"; "spawned"`, 30*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("spawn: %+v", res)
	}
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 7791"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("a child of the interpreter outlived its cell: %s", got)
	}
	if got := cell(t, s, sandbox.LanguageJavaScript, "kept", 30*time.Second); strings.TrimSpace(got.Stdout) != "'yes'" {
		t.Fatalf("the interpreter did not survive: %+v", got)
	}
}

// A provider may stop the interpreter while it clears what a call left. Linux sends SIGHUP to a
// stopped process whose group loses its last tie to the session: here a program that started a
// helper, left the group, and is killed. The interpreter keeps its state. Node has no way to
// leave a group, so its cell sends itself the signal: every provider's interpreter must outlive
// it, one that is never stopped too. A runtime that sends no signal (gVisor) passes the Python
// half whether or not the handler is there.
func cellHangup(t *testing.T, p sandbox.SessionProvider, cfg Config, lang sandbox.Language) {
	s := open(t, p, cfg.Lifetime)
	code := `globalThis.kept = "yes"; process.kill(process.pid, "SIGHUP")`
	if lang == sandbox.LanguagePython {
		code = `import subprocess, sys
kept = 'yes'
p = subprocess.Popen([sys.executable, '-c', """import os, subprocess, time
subprocess.Popen(['sleep', '7793'])
os.setpgrp()
print('left', flush=True)
time.sleep(7793)"""], stdout=subprocess.PIPE)
p.stdout.readline()`
	}
	if res := cell(t, s, lang, code, 30*time.Second); res.ExitCode != 0 {
		t.Fatalf("the cell that brings the interpreter a SIGHUP: %+v", res)
	}
	if got := cell(t, s, lang, "kept", 30*time.Second); strings.TrimSpace(got.Stdout) != "'yes'" || got.InterpreterStarted {
		t.Fatalf("the interpreter did not outlive a SIGHUP: %+v", got)
	}
}

// Python, unlike Node, does not reap a child it started until it waits for it, so the
// sweep's kill leaves a child of a kept interpreter a zombie for as long as the
// interpreter idles. A zombie must not read as a live process: under gVisor its /proc
// entry lists no threads at all, as a process whose leader has exited while another
// thread runs also does (measured 2026-10-15), and a sweep that took the zombie for
// live ended the session after every such cell. The session goes on, the child is
// gone, and the interpreter keeps its state.
func pythonChildUnreaped(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	res := cell(t, s, sandbox.LanguagePython, "import subprocess\nchild = subprocess.Popen(['sleep', '7792'])\nkept = 'yes'\n'spawned'", 30*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("spawn: %+v", res)
	}
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 7792"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("a child of the interpreter outlived its cell: %s", got)
	}
	if got := cell(t, s, sandbox.LanguagePython, "kept", 30*time.Second); strings.TrimSpace(got.Stdout) != "'yes'" || got.InterpreterStarted {
		t.Fatalf("the interpreter did not survive: %+v", got)
	}
}

func cellFiles(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	tok := token()
	res := cell(t, s, sandbox.LanguageJavaScript, `require("fs").readFileSync("in/data.csv", "utf8")`, 30*time.Second,
		sandbox.File{Path: "in/data.csv", Content: "a,b\n" + tok})
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, tok) {
		t.Fatalf("a cell read its file: %+v", res)
	}
	if got := js(t, s, `process.stdout.write(require("fs").readFileSync("in/data.csv","utf8"))`, 10*time.Second); !strings.Contains(got.Stdout, tok) {
		t.Fatalf("a later snippet read %q from the cell's file", got.Stdout)
	}
}

// A cell whose files cannot be written (here a directory is in the way) is refused,
// marked not dispatched: its code did not run, its interpreter keeps its state, and a
// file written before the failing one stays.
func cellFilesRefused(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	cell(t, s, sandbox.LanguageJavaScript, "globalThis.kept = 7", 30*time.Second, sandbox.File{Path: "d/x", Content: "1"})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "globalThis.ran = 1", Timeout: 30 * time.Second,
		Files: []sandbox.File{{Path: "first.txt", Content: "written"}, {Path: "d", Content: "2"}}})
	reason, ok := sandbox.NotDispatchedReason(err)
	if !ok || reason != sandbox.RefusalRequest || !errors.Is(err, sandbox.ErrInvalidRequest) || !strings.Contains(err.Error(), "file 2 of 2: EISDIR") {
		t.Fatalf("a cell whose second file is a directory: %v (reason %v, marked %v); want refused, request, naming file 2 and EISDIR", err, reason, ok)
	}
	got := cell(t, s, sandbox.LanguageJavaScript, `kept + ":" + typeof ran + ":" + require("fs").readFileSync("first.txt", "utf8")`, 30*time.Second)
	if got.InterpreterStarted || !strings.Contains(got.Stdout, "7:undefined:written") {
		t.Fatalf("after the refused cell: %+v; want the same interpreter, its state, no trace of the refused code, the first file", got)
	}
}

// A fifo an earlier call left in the work directory, where a later call writes a file
// or reads an artifact, does not hold that call until its deadline: opening a fifo
// waits for the other end, and nothing in the session is at the other end. The cell
// is refused before its code is sent, the project fails without timing out, and the
// artifact is left out of a completed run (security review, 2026-10-08).
func fifoDoesNotHold(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	if res := js(t, s, `require("child_process").execFileSync("mkfifo", ["fifo.txt"])`, 10*time.Second); res.ExitCode != 0 {
		t.Fatalf("mkfifo: exit %d, stderr %q", res.ExitCode, res.Stderr)
	}
	quick := 20 * time.Second // each call below has a 30 s budget; holding means reaching it
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	start := time.Now()
	_, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "globalThis.ran = 1", Timeout: 30 * time.Second,
		Files: []sandbox.File{{Path: "fifo.txt", Content: "x"}}})
	if reason, ok := sandbox.NotDispatchedReason(err); !ok || reason != sandbox.RefusalRequest || time.Since(start) > quick {
		t.Fatalf("a cell file at a fifo: %v after %v; want refused at once, reason request", err, time.Since(start))
	}

	start = time.Now()
	pr, err := s.RunProject(ctx, sandbox.ProjectRequest{Files: []sandbox.File{{Path: "fifo.txt", Content: "x"}}, Steps: []string{"true"}, Timeout: 30 * time.Second})
	if err == nil && (pr.Outcome == sandbox.ProjectOutcomeCompleted || pr.Outcome == sandbox.ProjectOutcomeTimedOut) || time.Since(start) > quick {
		t.Fatalf("a project file at a fifo: %+v, %v after %v; want a failure at once, not a completed or timed-out run", pr, err, time.Since(start))
	}

	start = time.Now()
	pr, err = s.RunProject(ctx, sandbox.ProjectRequest{Steps: []string{"true"}, Artifacts: []string{"fifo.txt"}, Timeout: 30 * time.Second})
	if err != nil || pr.Outcome != sandbox.ProjectOutcomeCompleted || len(pr.Artifacts) != 0 || time.Since(start) > quick {
		t.Fatalf("an artifact at a fifo: %+v, %v after %v; want a completed run without it, at once", pr, err, time.Since(start))
	}

	// The file the runner writes for a granted project (the host client its steps
	// preload) is written the same way as the project's own files (round-3 review).
	if res := js(t, s, `require("child_process").execFileSync("mkfifo", ["/tmp/plimsoll-host.mjs"])`, 10*time.Second); res.ExitCode != 0 {
		t.Fatalf("mkfifo at the host client's path: exit %d, stderr %q", res.ExitCode, res.Stderr)
	}
	grant := &sandbox.HostAPIGrant{BaseURL: "https://api.example.com", Allow: []sandbox.HostRoute{{Method: "GET", Path: "/v1/items"}},
		Minter: sandbox.StaticToken("plimsoll-conformance"), AllowInSessions: true}
	start = time.Now()
	pr, err = s.RunProject(ctx, sandbox.ProjectRequest{Steps: []string{"true"}, Timeout: 30 * time.Second, Grant: grant})
	if err == nil && (pr.Outcome == sandbox.ProjectOutcomeCompleted || pr.Outcome == sandbox.ProjectOutcomeTimedOut) || time.Since(start) > quick {
		t.Fatalf("a granted project with a fifo at the host client's path: %+v, %v after %v; want a failure (or a refusal) at once", pr, err, time.Since(start))
	}
}

// A link an earlier call left in the work directory, to a directory or a file outside
// it, is not followed when a cell's files are written: the cell is refused before its
// code is sent, and nothing is written outside (v0.15.0 review, L4).
func cellFilesStayInWork(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	js(t, s, `const fs = require("fs");
fs.mkdirSync("/tmp/plimsoll-outside", { recursive: true });
fs.symlinkSync("/tmp/plimsoll-outside", "out");
fs.symlinkSync("/tmp/plimsoll-outside/f.txt", "link.txt");`, 10*time.Second)
	for _, path := range []string{"out/x.txt", "link.txt"} {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		_, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "globalThis.ran = 1", Timeout: 30 * time.Second,
			Files: []sandbox.File{{Path: path, Content: "x"}}})
		cancel()
		if reason, ok := sandbox.NotDispatchedReason(err); !ok || reason != sandbox.RefusalRequest {
			t.Fatalf("a cell file through the link %s: %v; want refused, reason request", path, err)
		}
	}
	got := js(t, s, `process.stdout.write(String(require("fs").readdirSync("/tmp/plimsoll-outside").length))`, 10*time.Second)
	if strings.TrimSpace(got.Stdout) != "0" {
		t.Fatalf("files were written outside the work directory: %q", got.Stdout)
	}
}

func cellInterpreterKilled(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	cell(t, s, sandbox.LanguageJavaScript, "globalThis.marker = 1", 30*time.Second)
	// A snippet kills the interpreter (its command line names its directory).
	js(t, s, `const fs=require("fs");for(const d of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(d))continue;
let c="";try{c=fs.readFileSync("/proc/"+d+"/cmdline","latin1")}catch{continue}
if(c.includes("plimsoll-interp/javascript")&&+d!==process.pid)try{process.kill(+d,"SIGKILL")}catch{}}`, 10*time.Second)
	got := cell(t, s, sandbox.LanguageJavaScript, "typeof marker", 30*time.Second)
	if !got.InterpreterStarted || strings.TrimSpace(got.Stdout) != "'undefined'" {
		t.Fatalf("after its interpreter was killed a cell got %+v, want a fresh interpreter", got)
	}
}

// A project call between two cells. Where plimsoll's runner starts out of the reach of
// the session's code, the interpreter is afterwards as the first cell left it. Where the
// provider says it kills the session's interpreters before a project call
// (Config.ProjectCallEndsInterpreters), the next cell says it runs in a fresh one, with
// nothing kept. docs/sessions.md says which providers do which ("What ends an
// interpreter"), so a provider that changes sides changes its Config and that entry.
func projectCallAndInterpreter(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	if first := cell(t, s, sandbox.LanguageJavaScript, `globalThis.kept = "yes"; "defined"`, 30*time.Second); first.ExitCode != 0 || !first.InterpreterStarted {
		t.Fatalf("the defining cell: %+v", first)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pr, err := s.RunProject(ctx, sandbox.ProjectRequest{Steps: []string{"true"}, Timeout: 30 * time.Second})
	if err != nil || pr.Outcome != sandbox.ProjectOutcomeCompleted {
		t.Fatalf("the project call between the cells: %+v, %v", pr, err)
	}
	want := "'string'"
	if cfg.ProjectCallEndsInterpreters {
		want = "'undefined'"
	}
	got := cell(t, s, sandbox.LanguageJavaScript, "typeof globalThis.kept", 30*time.Second)
	if got.ExitCode != 0 || got.InterpreterStarted != cfg.ProjectCallEndsInterpreters || strings.TrimSpace(got.Stdout) != want {
		t.Fatalf("the cell after a project call: %+v; want %s and a fresh interpreter: %v (Config.ProjectCallEndsInterpreters)", got, want, cfg.ProjectCallEndsInterpreters)
	}
}

// A granted call inside a session is refused before anything runs unless its grant
// allows sessions, since code an earlier call left running could use the grant while
// the call runs; the session goes on.
func grantNeedsSessionOptIn(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	grant := &sandbox.HostAPIGrant{BaseURL: "https://api.example.com", Allow: []sandbox.HostRoute{{Method: "GET", Path: "/v1/items"}},
		Minter: sandbox.StaticToken("plimsoll-conformance")}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, jsErr := s.RunJavaScript(ctx, sandbox.Request{Code: `require("fs").writeFileSync("granted-snippet-ran", "1")`, Timeout: 10 * time.Second, Grant: grant})
	_, projectErr := s.RunProject(ctx, sandbox.ProjectRequest{Files: []sandbox.File{{Path: "a.js", Content: `require("fs").writeFileSync("granted-project-ran", "1")`}},
		Steps: []string{sessionkit.GuestNode + " a.js"}, Timeout: 30 * time.Second, Grant: grant})
	for name, err := range map[string]error{"snippet": jsErr, "project": projectErr} {
		reason, ok := sandbox.NotDispatchedReason(err)
		if !errors.Is(err, sandbox.ErrGrantNotForSessions) || !ok || reason != sandbox.RefusalPermission {
			t.Fatalf("a granted %s whose grant does not allow sessions: %v (reason %v, marked %v); want refused, permission", name, err, reason, ok)
		}
	}
	got := strings.TrimSpace(js(t, s, `const fs = require("fs"); console.log(fs.existsSync("granted-snippet-ran") || fs.existsSync("granted-project-ran"))`, 10*time.Second).Stdout)
	if got != "false" {
		t.Fatalf("a refused granted call ran (a file it writes exists: %s)", got)
	}
}

func open(t *testing.T, p sandbox.SessionProvider, lifetime time.Duration) sandbox.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := p.OpenSession(ctx, sandbox.SessionOptions{Lifetime: lifetime, DiskBytes: 64 << 20})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

// jsAtFloor runs code with a floor, failing the test on any error.
func jsAtFloor(t *testing.T, s sandbox.Session, code string, floor sandbox.IsolationClass) sandbox.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := s.RunJavaScript(ctx, sandbox.Request{Code: code, Timeout: 10 * time.Second, MinimumIsolation: floor})
	if err != nil {
		t.Fatalf("RunJavaScript with floor %v: %v", floor, err)
	}
	statesTier(t, s, "snippet", res.Isolation)
	return res
}

func js(t *testing.T, s sandbox.Session, code string, timeout time.Duration) sandbox.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout+60*time.Second)
	defer cancel()
	res, err := s.RunJavaScript(ctx, sandbox.Request{Code: code, Timeout: timeout})
	if err != nil {
		t.Fatalf("RunJavaScript(%.60q): %v", code, err)
	}
	statesTier(t, s, "snippet", res.Isolation)
	return res
}

func token() string { return providerkit.RandHex(8) }

// procsRunning is a snippet that prints the command lines of every process whose
// command line contains one of the markers.
func procsRunning(markers ...string) string {
	return fmt.Sprintf(`const fs=require("fs");const m=%q.split(",");const hits=[];
for(const d of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(d)||+d===process.pid)continue;
let c="";try{c=fs.readFileSync("/proc/"+d+"/cmdline","latin1").split("\0").join(" ").trim()}catch{continue}
if(m.some(x=>c.includes(x)))hits.push(d+": "+c)}
console.log(JSON.stringify(hits))`, strings.Join(markers, ","))
}

func filesPersist(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	tok := token()
	res := js(t, s, fmt.Sprintf(`require("fs").mkdirSync("/tmp/st",{recursive:true});require("fs").writeFileSync("/tmp/st/a.txt",%q);console.log("wrote")`, tok), 10*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("write: exit %d, stderr %q", res.ExitCode, res.Stderr)
	}
	if got := js(t, s, `process.stdout.write(require("fs").readFileSync("/tmp/st/a.txt","utf8"))`, 10*time.Second); got.Stdout != tok {
		t.Fatalf("a snippet read %q, want %q (stderr %q)", got.Stdout, tok, got.Stderr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pr, err := s.RunProject(ctx, sandbox.ProjectRequest{
		Files: []sandbox.File{{Path: "b.txt", Content: tok + "-b"}},
		Steps: []string{"cat /tmp/st/a.txt", "cat b.txt"},
	})
	if err != nil || pr.Outcome != sandbox.ProjectOutcomeCompleted || len(pr.Steps) != 2 {
		t.Fatalf("project: %+v, %v", pr, err)
	}
	statesTier(t, s, "project", pr.Isolation)
	if pr.Steps[0].Stdout != tok || pr.Steps[1].Stdout != tok+"-b" {
		t.Fatalf("project steps read %q and %q", pr.Steps[0].Stdout, pr.Steps[1].Stdout)
	}
	// The project's own files persist for a later snippet too, which runs in the
	// same work directory.
	if got := js(t, s, `const fs=require("fs");process.stdout.write(fs.existsSync("b.txt")?fs.readFileSync("b.txt","utf8"):"none in "+process.cwd())`, 10*time.Second); got.Stdout != tok+"-b" {
		t.Fatalf("a snippet after the project read %q", got.Stdout)
	}
}

func sessionsIsolated(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	a := open(t, p, cfg.Lifetime)
	b := open(t, p, cfg.Lifetime)
	js(t, a, `require("fs").writeFileSync("/tmp/only-a.txt","a")`, 10*time.Second)
	if got := js(t, b, `console.log(require("fs").existsSync("/tmp/only-a.txt"))`, 10*time.Second); strings.TrimSpace(got.Stdout) != "false" {
		t.Fatalf("session b sees session a's file: %q", got.Stdout)
	}
}

func noProcessOutlivesCall(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	// A detached child, a setsid grandchild and a plain background child.
	res := js(t, s, `const cp=require("child_process");
cp.spawn("sleep",["7771"],{detached:true,stdio:"ignore"}).unref();
cp.spawnSync("sh",["-c","setsid sleep 7772 >/dev/null 2>&1 < /dev/null & sleep 7773 >/dev/null 2>&1 < /dev/null &"]);
console.log("started")`, 10*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("spawn: exit %d, stderr %q", res.ExitCode, res.Stderr)
	}
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 777"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("processes of the previous call are still running: %s", got)
	}
}

func deadlineEndsCall(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	js(t, s, `require("fs").writeFileSync("/tmp/before.txt","kept")`, 10*time.Second)
	res := js(t, s, `require("fs").writeFileSync("/tmp/spin.txt","x");for(;;){}`, 2*time.Second)
	if !res.TimedOut {
		t.Fatalf("an endless call did not time out: %+v", res)
	}
	got := js(t, s, `const fs=require("fs");console.log(fs.readFileSync("/tmp/before.txt","utf8")+" "+fs.existsSync("/tmp/spin.txt"))`, 10*time.Second)
	if strings.TrimSpace(got.Stdout) != "kept true" {
		t.Fatalf("after a timed-out call the session reads %q", got.Stdout)
	}
	if s.Err() != nil {
		t.Fatalf("the session ended: %v", s.Err())
	}
}

func heldOutput(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	// A detached child that inherits stdout keeps the call's output open.
	res := js(t, s, `require("child_process").spawn("sleep",["7781"],{detached:true,stdio:["ignore","inherit","inherit"]}).unref();console.log("hi")`, 3*time.Second)
	if !res.TimedOut || !strings.Contains(res.Stdout, "hi") {
		t.Logf("held output: %+v (a provider may also end such a call on its own terms)", res)
	}
	if got := strings.TrimSpace(js(t, s, procsRunning("sleep 7781"), 10*time.Second).Stdout); got != "[]" {
		t.Fatalf("the process holding the output survived: %s", got)
	}
}

func suspendKeepsFiles(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	tok := token()
	js(t, s, fmt.Sprintf(`require("fs").writeFileSync("/tmp/s.txt",%q)`, tok), 10*time.Second)
	// A live interpreter tells a real suspend from a no-op: a suspend that gives up the
	// memory (a stopped container) must end it, one that holds the memory (a pause) must
	// keep it, state included (review, 2026-10-26).
	if first := cell(t, s, sandbox.LanguageJavaScript, "globalThis.kept = 41", 30*time.Second); first.ExitCode != 0 || !first.InterpreterStarted {
		t.Fatalf("the cell before the suspend: %+v", first)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	start := time.Now()
	holds, err := s.Suspend(ctx)
	if err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	suspended := time.Since(start)
	start = time.Now()
	got := js(t, s, `process.stdout.write(require("fs").readFileSync("/tmp/s.txt","utf8"))`, 10*time.Second)
	t.Logf("suspend took %v (holds memory %v); the next call, resume included, %v", suspended.Round(time.Millisecond), holds, time.Since(start).Round(time.Millisecond))
	if got.Stdout != tok {
		t.Fatalf("after suspend the session reads %q, want %q", got.Stdout, tok)
	}
	after := cell(t, s, sandbox.LanguageJavaScript, "console.log(globalThis.kept)", 30*time.Second)
	switch {
	case after.ExitCode != 0:
		t.Fatalf("the cell after the suspend: %+v", after)
	case holds && (after.InterpreterStarted || strings.TrimSpace(after.Stdout) != "41"):
		t.Fatalf("a suspend that holds memory must keep the interpreter and its state: %+v", after)
	case !holds && (!after.InterpreterStarted || strings.TrimSpace(after.Stdout) == "41"):
		t.Fatalf("a suspend that gives up memory must end the interpreter, so the next cell starts one: %+v", after)
	}
}

// diskBudgetEndsSession holds a provider to the disk budget every session here is opened
// with (64 MiB): a call that leaves less goes on, a call that leaves more ends the session
// with disk_exceeded, which the sweep after that call measures. The suite never wrote past
// the budget before, so a Measure that measured nothing passed (review, 2026-10-26).
func diskBudgetEndsSession(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	write := func(name string, mib int) {
		t.Helper()
		res := js(t, s, fmt.Sprintf(`const fs=require("fs"),b=Buffer.alloc(1<<20,120);const fd=fs.openSync(%q,"w");for(let i=0;i<%d;i++)fs.writeSync(fd,b);fs.closeSync(fd)`, name, mib), 60*time.Second)
		if res.ExitCode != 0 {
			t.Fatalf("writing %d MiB to %s: exit %d, stderr %q", mib, name, res.ExitCode, res.Stderr)
		}
	}
	write("under.bin", 40)
	if res := js(t, s, `console.log(require("fs").statSync("under.bin").size)`, 10*time.Second); strings.TrimSpace(res.Stdout) != "41943040" {
		t.Fatalf("after 40 MiB on a 64 MiB budget the session must go on: %+v", res)
	}
	js(t, s, `require("fs").unlinkSync("under.bin")`, 10*time.Second)
	write("over.bin", 72)
	// The sweep after that call measures 72 MiB against 64 and ends the session; Done
	// closes once its sandbox is gone.
	select {
	case <-s.Done():
	case <-time.After(cfg.Teardown + 60*time.Second):
		t.Fatal("the session did not end after a call left 72 MiB on a 64 MiB budget")
	}
	if got := sandbox.SessionEndReason(s.Err()); got != sandbox.SessionDiskExceeded {
		t.Fatalf("the session ended with %v (%v); want disk_exceeded", got, s.Err())
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: `console.log(1)`, Timeout: 10 * time.Second}); !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Fatalf("a call after the budget was passed: %v; want the session ended", err)
	}
}

func floorRefused(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	if s.Isolation() >= sandbox.IsolationVM {
		// No tier is above the session's, so a floor at its own tier must run instead.
		if got := jsAtFloor(t, s, `console.log("at the floor")`, s.Isolation()); strings.TrimSpace(got.Stdout) != "at the floor" {
			t.Fatalf("a floor at the session's own tier: %+v", got)
		}
		return
	}
	_, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: `console.log(1)`, MinimumIsolation: s.Isolation() + 1})
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("a floor above the session's tier: %v", err)
	}
	if r, ok := sandbox.NotDispatchedReason(err); !ok || r != sandbox.RefusalIsolation {
		t.Fatalf("the refusal is not marked as not dispatched for isolation: %v", err)
	}
	if got := js(t, s, `console.log("still open")`, 10*time.Second); strings.TrimSpace(got.Stdout) != "still open" {
		t.Fatalf("after the refusal: %q", got.Stdout)
	}
}

func closeEnds(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.Lifetime)
	js(t, s, `console.log(1)`, 10*time.Second)
	// One close ends the session at once, even on a context already done: nothing closes it
	// a second time (sandbox.Session, Close).
	spent, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Close(spent); err != nil {
		t.Fatal(err)
	}
	if s.Err() == nil {
		t.Fatal("the session is still open after its close returned")
	}
	// Done closes once the delete has returned; 5 s is scheduling slack on top.
	select {
	case <-s.Done():
	case <-time.After(cfg.Teardown + 5*time.Second):
		t.Fatal("Done was not closed after Close")
	}
	if sandbox.SessionEndReason(s.Err()) != sandbox.SessionClosed {
		t.Fatalf("Err after Close: %v", s.Err())
	}
	_, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: `console.log(1)`})
	if !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Fatalf("a call after Close: %v", err)
	}
	if _, ok := sandbox.NotDispatchedReason(err); !ok {
		t.Fatalf("a call after Close is not marked as not dispatched: %v", err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
}

func lifetimeEnds(t *testing.T, p sandbox.SessionProvider, cfg Config) {
	s := open(t, p, cfg.ShortLifetime)
	js(t, s, `console.log(1)`, 5*time.Second)
	select {
	case <-s.Done():
	case <-time.After(time.Until(s.ExpiresAt()) + 30*time.Second + cfg.Teardown):
		t.Fatalf("the session outlived its lifetime (expires %v)", s.ExpiresAt())
	}
	if sandbox.SessionEndReason(s.Err()) != sandbox.SessionExpired {
		t.Fatalf("Err after the lifetime: %v", s.Err())
	}
	if _, err := s.RunJavaScript(context.Background(), sandbox.Request{Code: `console.log(1)`}); !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Fatalf("a call after the lifetime: %v", err)
	}
}
