package python

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/clientsuite"
)

// TestPythonFrameworks runs each framework adapter's suite, frameworks/<name>/, with
// that framework installed: a virtual environment per framework at
// tmp/py-frameworks/<name> (make clients-suite builds it from the directory's
// requirements.txt), since the frameworks' own dependencies conflict (the client's one,
// h11, every lock carries). A framework is a directory, so adding one needs no change here.
//
// The suites call each tool through the framework's own tool-call path, with no model,
// against the daemons of internal/clientsuite's table, the ones every client driver
// serves (P7b of the refactor plan of 2026-11-18; until then this driver served three of
// its own, one under the name the table gives another daemon). The suites read three:
// tool-echo, a container-tier provider that runs nothing and answers each project with
// what it was asked to run, or with the failure a marker in the code names, whose handler
// can hold a Describe or a Run until a test releases it; wasm, the real wasm provider,
// which runs no projects; and sessions, the in-memory session provider.
// frameworksDeclined says why they use no other.
func TestPythonFrameworks(t *testing.T) {
	dirs, err := filepath.Glob("frameworks/*/requirements.txt")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no framework suites under frameworks/: %v", err)
	}
	env := frameworkSuiteEnv(t)
	for _, req := range dirs {
		dir := filepath.Dir(req)
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			python, err := filepath.Abs(filepath.Join("..", "..", "tmp", "py-frameworks", name, "bin", "python"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(python); err != nil {
				clientSkipOrFail(t, "no environment for %s at %s: run make clients-suite", name, python)
			}
			runFrameworkSuite(t, dir, python, env)
		})
	}
}

// TestPythonFrameworksAtNewest runs the suites of the frameworks PLIMSOLL_FRAMEWORKS_NEWEST
// names, as TestPythonFrameworks does, in the environments make py-newest built: the newest
// release of the framework inside the range its package accepts, with whatever pip resolves
// beside it, instead of the lock. make py-newest-suite sets the variable and is the only way
// it runs (.github/workflows/newest-frameworks.yml, weekly); every other run skips it, and
// clients-suite leaves it out.
func TestPythonFrameworksAtNewest(t *testing.T) {
	names := strings.Fields(os.Getenv("PLIMSOLL_FRAMEWORKS_NEWEST"))
	if len(names) == 0 {
		t.Skip("runs a framework's newest release from the package index: make py-newest py-newest-suite")
	}
	env := frameworkSuiteEnv(t)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join("frameworks", name)
			if _, err := os.Stat(filepath.Join(dir, "requirements.in")); err != nil {
				t.Fatalf("no framework suite %q: %v", name, err)
			}
			python, err := filepath.Abs(filepath.Join("..", "..", "tmp", "py-frameworks-newest", name, "bin", "python"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(python); err != nil {
				t.Fatalf("no environment for %s at %s: run make py-newest", name, python)
			}
			runFrameworkSuite(t, dir, python, env)
		})
	}
}

// frameworkSuiteEnv is what a framework suite runs in: the daemons of internal/clientsuite,
// plimsoll-client and every framework package (<name>-plimsoll/src) from this checkout, and
// no tracing.
func frameworkSuiteEnv(t *testing.T) []string {
	t.Helper()
	return append(append(withoutTracing(os.Environ()), clientsuite.Env(t)...),
		"PLIMSOLL_INTEGRATION_REQUIRED=1",
		"PYTHONPATH="+strings.Join(append([]string{"src"}, frameworkPackages(t)...), string(os.PathListSeparator)),
		"PYTHONDONTWRITEBYTECODE=1",
	)
}

// runFrameworkSuite runs the suite in dir with python, and fails when the suite fails, skips
// a case or runs none.
func runFrameworkSuite(t *testing.T, dir, python string, env []string) {
	t.Helper()
	name := filepath.Base(dir)
	// A suite whose directory has a pytest.ini runs under pytest (LangChain's
	// standard tests are pytest classes); every other under unittest.
	args, runner, skipped, ran := []string{"-B", "-m", "unittest", "discover", "-s", dir, "-t", ".", "-v"}, "unittest", pythonSkip, unittestRan
	if _, err := os.Stat(filepath.Join(dir, "pytest.ini")); err == nil {
		args, runner, skipped, ran = []string{"-B", "-m", "pytest", "-p", "no:cacheprovider", "-v", "-rsxX", dir}, "pytest", pytestSkip, pytestRan
	}
	cmd := exec.Command(python, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("%s: python -m %s: %v", name, runner, err)
	}
	if fault := suiteFault(out, skipped, ran); fault != "" {
		t.Fatalf("the %s suite %s", name, fault)
	}
}

// suiteFault is what is wrong with the report of a suite that exited 0, or "": under these
// tests every case must run, so a skipped case is a fault and so is a suite of none.
func suiteFault(out []byte, skipped, ran *regexp.Regexp) string {
	switch {
	case skipped.Match(out):
		return "skipped a case; under this test every case must run"
	case !ran.Match(out):
		return "ran no case, by its own report"
	// The environment holds no LangSmith key (withoutTracing), so an upload a suite
	// set off fails, and LangSmith's client logs the failure with its URL.
	case bytes.Contains(out, []byte("api.smith.langchain.com")):
		return "tried to send runs to LangSmith; no test may"
	}
	return ""
}

// The runners' own count of cases, from 1: unittest's last lines, and pytest's.
var (
	unittestRan = regexp.MustCompile(`(?m)^Ran [1-9][0-9]* tests? in `)
	pytestRan   = regexp.MustCompile(`(?m)\b[1-9][0-9]* passed\b`)
)

// TestAFrameworkSuiteThatSkipsOrRunsNothingIsAFault: the reports a suite can end with and
// exit 0, each judged.
func TestAFrameworkSuiteThatSkipsOrRunsNothingIsAFault(t *testing.T) {
	for _, c := range []struct {
		report, want string
		skipped, ran *regexp.Regexp
	}{
		{"test_a ... ok\n\nRan 2 tests in 0.1s\n\nOK\n", "", pythonSkip, unittestRan},
		{"Ran 1 test in 0.1s\n\nOK\n", "", pythonSkip, unittestRan},
		{"Ran 0 tests in 0.0s\n\nOK\n", "ran no case", pythonSkip, unittestRan},
		{"", "ran no case", pythonSkip, unittestRan},
		{"Ran 2 tests in 0.1s\n\nOK (skipped=1)\n", "skipped a case", pythonSkip, unittestRan},
		{"==== 12 passed in 1.0s ====\n", "", pytestSkip, pytestRan},
		{"==== 11 passed, 1 skipped in 1.0s ====\n", "skipped a case", pytestSkip, pytestRan},
		{"==== no tests ran in 0.0s ====\n", "ran no case", pytestSkip, pytestRan},
		{"==== 1 passed in 1.0s ====\nhttps://api.smith.langchain.com/runs\n", "LangSmith", pytestSkip, pytestRan},
	} {
		got := suiteFault([]byte(c.report), c.skipped, c.ran)
		if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%q: %q; want %q", c.report, got, c.want)
		}
	}
}

// frameworkPackages is the src directory of every framework package beside plimsoll-client
// (clients/python/<name>-plimsoll, each a thin package over a module of plimsoll-client), so a
// suite imports the package it tests, and a package is added by adding its directory. It
// fails when it finds none: crewai-plimsoll and langchain-plimsoll are always there.
func frameworkPackages(t *testing.T) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join("*-plimsoll", "src"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no framework package under clients/python/*-plimsoll/src (%v)", err)
	}
	return dirs
}

// TestAdaptersPinTheVersionTheirLockInstalls: every framework package beside plimsoll-client
// (clients/python/<name>-plimsoll, found by listing them) requires exactly the version of
// each framework package that its suite's lock file installs
// (frameworks/<name>/requirements.txt), and each of its extras exactly what the extra's own
// suite installs (frameworks/<extra>/requirements.txt). So what pip installs beside an
// adapter is what the adapter was tested with: a range, a different version, or a
// requirement its lock does not install fails here. Each adapter is pinned to the exact
// version it is tested at since 2026-11-20 (finding hunt-quality-65: four of the five
// declared a range of framework versions and were tested at one). plimsoll-client's own
// extras (clients/python/pyproject.toml, one per framework adapter it carries) are held
// the same way, each to its extra's suite, since the same day (hunt-quality-74: they still
// declared ranges, and five adapters are installed only through them). Two packages accept
// a range since 2026-12-01 (rangedAdapters): from the locked version up to, not including,
// the next minor release, no more and no less; what is newer than the lock inside it is
// tested weekly (.github/workflows/newest-frameworks.yml), not by this gate. It reads the
// files as text and needs no Python.
func TestAdaptersPinTheVersionTheirLockInstalls(t *testing.T) {
	dirs, err := filepath.Glob("*-plimsoll")
	if err != nil || len(dirs) < 5 {
		t.Fatalf("found %d framework packages under clients/python/*-plimsoll, fewer than the five there were (%v)", len(dirs), err)
	}
	// "." is plimsoll-client itself: one dependency, h11, and an extra per framework adapter.
	for _, dir := range append(dirs, ".") {
		pkg := dir
		deps, extras := pyprojectRequirements(t, filepath.Join(dir, "pyproject.toml"))
		switch {
		case dir == ".":
			pkg = "plimsoll-client"
			if !slices.Equal(deps, []string{"h11>=0.16.0"}) {
				t.Errorf("plimsoll-client declares the dependencies %q; it has one, h11>=0.16.0, and each framework comes through its extra", deps)
			}
			if len(extras) < 8 {
				t.Errorf("plimsoll-client declares %d extras, fewer than the eight there were: is the scan reading clients/python/pyproject.toml?", len(extras))
			}
		case len(deps) == 0:
			t.Errorf("%s declares no dependencies: is the scan reading its pyproject.toml?", dir)
		}
		pinned := 0
		check := func(what, suite string, reqs []string) {
			lockFile := filepath.Join("frameworks", strings.ReplaceAll(suite, "-", "_"), "requirements.txt")
			lock := lockedVersions(t, lockFile)
			for _, req := range reqs {
				m := pyRequirement.FindStringSubmatch(req)
				if m == nil {
					t.Errorf("%s: %s: cannot read the requirement %q", pkg, what, req)
					continue
				}
				name, spec := pyName(m[1]), strings.ReplaceAll(m[2], " ", "")
				if name == "plimsoll-client" {
					continue // the client itself, pinned to the package's own version (each suite checks it)
				}
				locked, ok := lock[name]
				switch {
				case !ok:
					t.Errorf("%s: %s requires %s, which its suite's lock file %s does not install", pkg, what, name, lockFile)
				default:
					if fault := pinFault(spec, locked, acceptsRange(pkg, what, name)); fault != "" {
						t.Errorf("%s: %s declares %q, which its suite's lock file %s installs at %s: %s", pkg, what, req, lockFile, locked, fault)
						continue
					}
					pinned++
				}
			}
		}
		if len(deps) > 0 && dir != "." {
			check(ownDependencies, strings.TrimSuffix(dir, "-plimsoll"), deps)
		}
		for extra, reqs := range extras {
			check("its extra "+extra, extra, reqs)
		}
		if pinned == 0 && !t.Failed() {
			t.Errorf("%s pins no framework: is the scan reading its pyproject.toml?", pkg)
		}
	}
	// A range named here is declared: a package renamed or dropped leaves no exception behind.
	for pkg, name := range rangedAdapters {
		deps, _ := pyprojectRequirements(t, filepath.Join(pkg, "pyproject.toml"))
		if !slices.ContainsFunc(deps, func(req string) bool {
			m := pyRequirement.FindStringSubmatch(req)
			return m != nil && pyName(m[1]) == name
		}) {
			t.Errorf("rangedAdapters names %s's %s, which it does not require", pkg, name)
		}
	}
}

// ownDependencies is how TestAdaptersPinTheVersionTheirLockInstalls names a package's
// [project] dependencies, as opposed to an extra's.
const ownDependencies = "its dependencies"

// rangedAdapters is each package that accepts a range of its framework's versions, with the
// framework. Every other package, every extra and plimsoll-client's own extras require
// exactly the locked version. The ceiling is the next minor release for both. CrewAI's
// adapter guards CrewAI's tool cache, and the guard was checked on one minor line. LangChain
// says only a major release breaks its API, and its minor releases have all the same changed
// what a user sees: langchain-core 1.7.0's notes say to pin below 1.7 to keep the old
// streamed tool-call arguments, and 1.8.0 dropped Python 3.10.
var rangedAdapters = map[string]string{
	"crewai-plimsoll":    "crewai",
	"langchain-plimsoll": "langchain-core",
}

// acceptsRange: pkg's own dependency on its framework, and nothing an extra names.
func acceptsRange(pkg, what, name string) bool {
	return what == ownDependencies && rangedAdapters[pkg] == name
}

func TestOnlyTwoPackagesAcceptARange(t *testing.T) {
	for _, c := range []struct {
		pkg, what, name string
		want            bool
	}{
		{"crewai-plimsoll", ownDependencies, "crewai", true},
		{"langchain-plimsoll", ownDependencies, "langchain-core", true},
		{"langchain-plimsoll", "its extra deepagents", "langchain-core", false},
		{"langchain-plimsoll", "its extra deepagents", "deepagents", false},
		{"crewai-plimsoll", ownDependencies, "langchain-core", false},
		{"plimsoll-client", "its extra crewai", "crewai", false},
		{"pydantic-ai-plimsoll", ownDependencies, "pydantic-ai-slim", false},
		{"smolagents-plimsoll", ownDependencies, "smolagents", false},
		{"agent-framework-plimsoll", ownDependencies, "agent-framework-tools", false},
	} {
		if got := acceptsRange(c.pkg, c.what, c.name); got != c.want {
			t.Errorf("acceptsRange(%q, %q, %q) = %v", c.pkg, c.what, c.name, got)
		}
	}
	// The weekly run (make py-newest and the workflow's jobs) tests these and no others.
	var names []string
	for pkg := range rangedAdapters {
		names = append(names, strings.TrimSuffix(pkg, "-plimsoll"))
	}
	slices.Sort(names)
	for file, want := range map[string]string{
		filepath.Join("..", "..", "Makefile"):                                      "\nNEWEST_FRAMEWORKS ?= " + strings.Join(names, " ") + "\n",
		filepath.Join("..", "..", ".github", "workflows", "newest-frameworks.yml"): "\n        framework: [" + strings.Join(names, ", ") + "]\n",
	} {
		b, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s does not hold %q (%v): the weekly run must test every package that accepts a range", file, want, err)
		}
	}
	if len(rangedAdapters) != 2 {
		t.Errorf("%d packages accept a range; want crewai-plimsoll and langchain-plimsoll alone", len(rangedAdapters))
	}
}

// TestEveryLockInstallsTheClientsDependency: the suites run the client from this checkout
// (PYTHONPATH=src), with nothing resolved at install time, so what the client requires must be
// in every lock that runs it: each framework's, and the client's own gate lock. The client
// requires h11 at a floor (h11>=0.16.0, clients/python/pyproject.toml); each lock must install
// h11 at that release or a later one. Most frameworks bring h11 through httpx; one that
// installs no HTTP client names it in its requirements.in.
func TestEveryLockInstallsTheClientsDependency(t *testing.T) {
	deps, _ := pyprojectRequirements(t, "pyproject.toml")
	if len(deps) != 1 {
		t.Fatalf("plimsoll-client declares the dependencies %q; this test knows one, h11", deps)
	}
	m := regexp.MustCompile(`^h11>=([0-9]+)\.([0-9]+)\.([0-9]+)$`).FindStringSubmatch(deps[0])
	if m == nil {
		t.Fatalf("plimsoll-client's dependency %q is not h11 at a floor, h11>=MAJOR.MINOR.PATCH", deps[0])
	}
	floor := [3]int{}
	for i := range floor {
		floor[i], _ = strconv.Atoi(m[i+1])
	}
	locks, err := filepath.Glob(filepath.Join("frameworks", "*", "requirements.txt"))
	if err != nil || len(locks) < 11 {
		t.Fatalf("found %d framework locks, fewer than the eleven there were (%v)", len(locks), err)
	}
	gate, err := os.ReadFile("gate-requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	pinned := lockedH11.FindSubmatch(gate)
	if pinned == nil {
		t.Fatal("gate-requirements.txt pins no h11 release")
	}
	installed := map[string]string{"gate-requirements.txt": string(pinned[1])}
	for _, lock := range locks {
		installed[lock] = lockedVersions(t, lock)["h11"]
	}
	for lock, version := range installed {
		v := regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`).FindStringSubmatch(version)
		if v == nil {
			t.Errorf("%s installs h11 at %q: the client requires %s, and its suite there could make no call", lock, version, deps[0])
			continue
		}
		for i := range floor {
			n, _ := strconv.Atoi(v[i+1])
			if n != floor[i] {
				if n < floor[i] {
					t.Errorf("%s installs h11 %s, below the client's floor (%s)", lock, version, deps[0])
				}
				break
			}
		}
	}
}

// pinFault is what is wrong with a requirement's version rule (spec, without spaces) beside
// the version the suite's lock installs, or "". Exact: == that version. Ranged: that version
// or later, below the next minor release.
func pinFault(spec, locked string, ranged bool) string {
	if !ranged {
		if spec != "=="+locked {
			return "want exactly the locked version, ==" + locked
		}
		return ""
	}
	minor := regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.[0-9]+$`).FindStringSubmatch(locked)
	if minor == nil {
		return "the locked version is not MAJOR.MINOR.PATCH, so it has no next minor release"
	}
	n, err := strconv.Atoi(minor[2])
	if err != nil {
		return err.Error()
	}
	floor, ceiling, _ := strings.Cut(spec, ",")
	if floor != ">="+locked {
		return "its range must start at the locked version, >=" + locked
	}
	if want := fmt.Sprintf("<%s.%d", minor[1], n+1); ceiling != want {
		return "its range must end before the next minor release, " + want
	}
	return ""
}

func TestPinFault(t *testing.T) {
	for _, c := range []struct {
		spec, locked string
		ranged       bool
		want         string
	}{
		{"==1.15.47", "1.15.47", false, ""},
		{">=1.15.47,<1.16", "1.15.47", false, "exactly the locked version"}, // another package becomes a range
		{"==1.15.46", "1.15.47", false, "exactly the locked version"},
		{">=1.15.47,<1.16", "1.15.47", true, ""},
		{">=1.9.3,<1.10", "1.9.3", true, ""},
		{"==1.15.47", "1.15.47", true, "start at the locked version"},
		{">=1.15.46,<1.16", "1.15.47", true, "start at the locked version"},
		{">=1.15.48,<1.16", "1.15.47", true, "start at the locked version"},
		{">1.15.47,<1.16", "1.15.47", true, "start at the locked version"},
		{">=1.15.47", "1.15.47", true, "end before the next minor release, <1.16"}, // no ceiling
		{">=1.15.47,<1.17", "1.15.47", true, "end before the next minor release"},
		{">=1.15.47,<2", "1.15.47", true, "end before the next minor release"},
		{">=1.15.47,<=1.16", "1.15.47", true, "end before the next minor release"},
		{">=1.15.47,<1.16,!=1.15.48", "1.15.47", true, "end before the next minor release"},
		{">=1.15,<1.16", "1.15", true, "MAJOR.MINOR.PATCH"},
	} {
		got := pinFault(c.spec, c.locked, c.ranged)
		if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("pinFault(%q, %q, %v) = %q; want %q", c.spec, c.locked, c.ranged, got, c.want)
		}
	}
}

// TestCrewAIRangeIsTheGuardsLine: the CrewAI releases crewai-plimsoll accepts are the ones
// the adapter's cache guard says it was checked on (_CHECKED_CREWAI), so nothing pip may
// install beside it makes the adapter warn, and raising the lock past the line needs both.
func TestCrewAIRangeIsTheGuardsLine(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("src", "plimsoll_client", "crewai.py"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^_CHECKED_CREWAI = "([0-9]+\.[0-9]+\.)"$`).FindSubmatch(src)
	if m == nil {
		t.Fatal("crewai.py has no _CHECKED_CREWAI naming a minor line")
	}
	if locked := lockedVersions(t, filepath.Join("frameworks", "crewai", "requirements.txt"))["crewai"]; !strings.HasPrefix(locked, string(m[1])) {
		t.Errorf("the lock installs crewai %s, outside the %sx line the cache guard was checked on", locked, m[1])
	}
}

// pyRequirement is a requirement as these packages write one: a name, extras or none, and
// the version rule (no environment marker).
var pyRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*([^;]*)$`)

// pyName is a package name as pip compares names: lowercase, with each run of "-", "_"
// and "." one "-".
func pyName(name string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(name), "-")
}

// pyprojectRequirements reads a pyproject.toml's [project] dependencies (an empty list
// included) and each list of its [project.optional-dependencies], as these packages
// write them: one quoted requirement per line, or a list on one line.
func pyprojectRequirements(t *testing.T, path string) (deps []string, extras map[string][]string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`"([^"]+)"`)
	extras = map[string][]string{}
	section, inDeps, sawDeps := "", false, false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		code, _, _ := strings.Cut(trimmed, "#")
		switch {
		case strings.HasPrefix(trimmed, "[") && !inDeps:
			section = trimmed
		case section == "[project]" && strings.HasPrefix(code, "dependencies"):
			inDeps, sawDeps = !strings.Contains(code, "]"), true
			for _, m := range quoted.FindAllStringSubmatch(code, -1) {
				deps = append(deps, m[1])
			}
		case inDeps:
			for _, m := range quoted.FindAllStringSubmatch(code, -1) {
				deps = append(deps, m[1])
			}
			inDeps = !strings.Contains(code, "]")
		case section == "[project.optional-dependencies]" && strings.Contains(code, "="):
			key, list, _ := strings.Cut(code, "=")
			if !strings.Contains(list, "]") {
				t.Fatalf("%s: the extra %s is not a list on one line, which this reader takes", path, strings.TrimSpace(key))
			}
			for _, m := range quoted.FindAllStringSubmatch(list, -1) {
				extras[strings.TrimSpace(key)] = append(extras[strings.TrimSpace(key)], m[1])
			}
		}
	}
	// An empty list is read (plimsoll-client's own is empty); a missing one is not.
	if !sawDeps {
		t.Fatalf("%s: found no [project] dependencies", path)
	}
	return deps, extras
}

// lockedVersions reads a pip-compile lock file: each package it installs, by pip's form of
// its name, with the one version it is locked to.
func lockedVersions(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no lock file for the suite: %v", err)
	}
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)`).FindAllStringSubmatch(string(raw), -1) {
		out[pyName(m[1])] = m[2]
	}
	if len(out) == 0 {
		t.Fatalf("%s locks no package", path)
	}
	return out
}

// withoutTracing drops LangSmith's and LangChain's settings from the environment the
// suites run in: with LANGSMITH_TRACING set, LangChain would upload every traced test
// call, the model-free tool calls of these suites included, to LangSmith. The LangSmith
// cases (frameworks/langchain/test_langsmith.py) keep their tracer's runs in memory.
// OpenAI's settings go too: the OpenAI Agents SDK exports its traces to OpenAI whenever
// OPENAI_API_KEY is set, and its suites keep their spans in memory.
func withoutTracing(environ []string) []string {
	out := environ[:0:0]
	for _, kv := range environ {
		if !strings.HasPrefix(kv, "LANGSMITH_") && !strings.HasPrefix(kv, "LANGCHAIN_") && !strings.HasPrefix(kv, "OPENAI_") {
			out = append(out, kv)
		}
	}
	return out
}

// pytestSkip finds a skipped, expected-to-fail or unexpectedly passing case in a pytest
// run's report: under this test every case must run and pass.
var pytestSkip = regexp.MustCompile(`(?m)\b(SKIPPED|XFAIL|XPASS)\b|\b[0-9]+ (skipped|xfailed|xpassed)\b`)

// The reasons the framework suites decline a daemon of the table: an adapter calls
// plimsoll through the client, so what the client checks of an answer, a session or a
// connection is the client suite's (tests/), and an adapter's suite tests what the adapter
// does with what the client returned or raised.
const (
	declinedClientsCheck = "a check the client makes of a hostile or broken answer, tested in the client's suite (tests/); an adapter gets what the client raised, which the tool-echo daemon's markers produce"
	declinedSessionEdge  = "a session edge case the client handles (tests/); the adapters' unanswered and ended-session paths are tested against fakes and the tool-echo daemon"
	declinedPool         = "no adapter sends a Run cell that prefers a pool member (prefer_warm is the client's alone)"
)

// frameworksDeclined names the daemons of internal/clientsuite's table the framework
// suites do not use, and why; TestPythonFrameworksUseOrDeclineEveryDaemon fails a daemon
// they neither read nor name here.
var frameworksDeclined = map[string]string{
	"PLIMSOLL_AUTH_URL":           "authentication is the client's (tests/); no adapter takes a token of its own",
	"PLIMSOLL_AUTH_TOKEN":         "authentication is the client's (tests/); no adapter takes a token of its own",
	"PLIMSOLL_TAMPER_URL":         declinedClientsCheck,
	"PLIMSOLL_SCRIPTED_URL":       "values a JSON client is likely to get wrong are the client's to read (tests/); no adapter parses an answer",
	"PLIMSOLL_SCRIPTED_SOFTWARE":  "values a JSON client is likely to get wrong are the client's to read (tests/); no adapter parses an answer",
	"PLIMSOLL_LIAR_URL":           declinedClientsCheck,
	"PLIMSOLL_OWNER_CAP_URL":      declinedSessionEdge,
	"PLIMSOLL_BREAKING_URL":       declinedSessionEdge,
	"PLIMSOLL_LOSSY_URL":          declinedSessionEdge,
	"PLIMSOLL_QUICK_IDLE_URL":     declinedSessionEdge,
	"PLIMSOLL_POOLED_URL":         declinedPool,
	"PLIMSOLL_DRAINED_URL":        declinedPool,
	"PLIMSOLL_ONE_CALL_URL":       declinedPool,
	"PLIMSOLL_NO_POOL_URL":        declinedPool,
	"PLIMSOLL_CLAIM_MISS_URL":     declinedPool,
	"PLIMSOLL_ECHO_URL":           "the plan echo of an executeCode call, for the TypeScript tools; a framework tool is checked against tool-echo, whose answer carries the files' contents and the budget",
	"PLIMSOLL_REPLAY_REFUSAL_URL": declinedClientsCheck,
	"PLIMSOLL_REPLAY_SUCCESS_URL": declinedClientsCheck,
	"PLIMSOLL_REPLAY_RUNS_URL":    declinedClientsCheck,
	"PLIMSOLL_UNBOUND_URL":        declinedClientsCheck,
	"PLIMSOLL_EARLY_REFUSAL_URL":  declinedClientsCheck,
	"PLIMSOLL_NO_PROCEDURE_URL":   declinedClientsCheck,
	"PLIMSOLL_CUT_URL":            declinedClientsCheck,
	"PLIMSOLL_NETWORK":            declinedClientsCheck,
	"PLIMSOLL_TLS_URL":            "TLS is the client's transport (tests/); no adapter opens a connection of its own",
	"PLIMSOLL_TLS_CA":             "TLS is the client's transport (tests/); no adapter opens a connection of its own",
	"PLIMSOLL_RATE_URL":           "waiting out a rate refusal is the client's transport (tests/test_rate_retry.py); an adapter calls the client and gets it",
	"PLIMSOLL_REATTACH_URL":       declinedAttach,
	"PLIMSOLL_REATTACH_TOKEN":     declinedAttach,
	"PLIMSOLL_ATTACH_LIAR_URL":    declinedAttach,
	"PLIMSOLL_FILES_URL":          "the shared file-call cases run through the client's Session.run_files (tests/), the one call every adapter's file operations end in",
}

// declinedAttach: the one adapter that attaches, the Deep Agents backend, is checked over a
// fake client here and on a real docker session (TestDeepAgentsDocker); the client's attach
// against these daemons is checked in tests/.
const declinedAttach = "the Deep Agents attach is checked over a fake client here and on docker; the client's attach in tests/"

func TestPythonFrameworksUseOrDeclineEveryDaemon(t *testing.T) {
	clientsuite.CheckDeclined(t, frameworksDeclined, filepath.Join("frameworks", "*.py"), filepath.Join("frameworks", "*", "*.py"))
}
