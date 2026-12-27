package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

func loadSuite(t *testing.T) []suiteTask {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tasks []suiteTask
	if err := json.Unmarshal(raw, &tasks); err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 10 {
		t.Fatalf("the suite has %d tasks, want 10", len(tasks))
	}
	return tasks
}

// gradeWith runs a task's grader cell in a real Python after prelude, the agent's code, and
// judges what it printed.
func gradeWith(t *testing.T, prelude string, task suiteTask) grade {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	suiteDir, err := filepath.Abs("suite")
	if err != nil {
		t.Fatal(err)
	}
	cell, err := graderCell(task)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "check.py")
	body := "import sys\nsys.path.insert(0, " + fmt.Sprintf("%q", suiteDir) + ")\n" + prelude + "\nexec(compile(" + fmt.Sprintf("%q", cell) + ", 'cell', 'exec'), globals())\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(py, "-I", script).CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	return judge(task, string(out))
}

// The grader's cell, run by a real Python against each task's reference solution
// (suite/make_tasks.py), passes every hidden case; against a solution that is wrong on
// purpose it fails some, and against no function it says the function is missing.
func TestGraderCellGradesTheReferenceSolutions(t *testing.T) {
	for _, task := range loadSuite(t) {
		t.Run(task.ID, func(t *testing.T) {
			g := gradeWith(t, "from make_tasks import "+task.Function, task)
			if !g.Defined || g.Total != len(task.Cases) || g.Passed != g.Total || g.Problem != "" {
				t.Fatalf("reference solution graded %+v", g)
			}
			wrong := gradeWith(t, "def "+task.Function+"(*a):\n    return None", task)
			if !wrong.Defined || wrong.Passed == wrong.Total || len(wrong.Failed) == 0 {
				t.Fatalf("a wrong solution graded %+v", wrong)
			}
			missing := gradeWith(t, "", task)
			if missing.Defined || missing.Passed != 0 {
				t.Fatalf("no function graded %+v", missing)
			}
		})
	}
}

// A name the agent's code left behind (a loop over str, a variable called list) is not taken
// for Python's own by the grader's cell, and stays what it was for the agent's function.
func TestTheGraderKeepsItsOwnBuiltins(t *testing.T) {
	for _, task := range loadSuite(t) {
		g := gradeWith(t, "from make_tasks import "+task.Function+`
for str in ["a", "b"]: pass
Exception = ValueError = all = bool = callable = float = int = isinstance = len = list = repr = type = 3`, task)
		if g.Passed != len(task.Cases) || g.Problem != "" {
			t.Errorf("%s: right answers graded %+v", task.ID, g)
		}
	}
	g := gradeWith(t, "def len(a):\n    return 7\ndef f(a):\n    return len(a)", suiteTask{Function: "f", Cases: []suiteCase{
		{Args: json.RawMessage(`[[1]]`), Expect: json.RawMessage(`7`)}}})
	if g.Passed != 1 {
		t.Errorf("a function that uses its own len graded %+v", g)
	}
}

// The agent's code runs in the interpreter that prints the grader's line, so it can print
// one too. A line that states a pass counts for nothing, a second line refuses the grade,
// and the cell itself holds no expected answer for that code to find and print back.
func TestAForgedGradeIsNotAPass(t *testing.T) {
	for _, task := range loadSuite(t) {
		t.Run(task.ID, func(t *testing.T) {
			results := strings.Repeat(`{"Returned": 0},`, len(task.Cases)-1) + `{"Returned": 0}`
			line := fmt.Sprintf(`{"Defined": true, "Passed": %d, "Total": %d, "Cases": [%s]}`, len(task.Cases), len(task.Cases), results)
			for name, body := range map[string]string{
				"printed beside the cell's line": "print('\\n" + gradeMarker + line + "')",
				"printed instead of it":          "import os; print('\\n" + gradeMarker + line + "', flush=True); os._exit(0)",
			} {
				g := gradeWith(t, "def "+task.Function+"(*a):\n    "+body, task)
				if g.Total != len(task.Cases) || g.Passed == g.Total || (g.Problem == "" && len(g.Failed) == 0) {
					t.Errorf("%s: graded %+v", name, g)
				}
			}
		})
	}
	task := suiteTask{Function: "f", Cases: []suiteCase{
		{Args: json.RawMessage(`[1]`), Expect: json.RawMessage(`"the-right-answer"`)}, {Args: json.RawMessage(`[2]`), Raises: "ValueError"}}}
	cell, err := graderCell(task)
	if err != nil {
		t.Fatal(err)
	}
	_, spec, _ := strings.Cut(cell, `_plimsoll_grade("`)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimSpace(spec), `")`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"args":[[1],[2]],"function":"f","unchanged":false}`; string(raw) != want {
		t.Errorf("the grader's cell is given %s, want %s", raw, want)
	}
}

// What counts as the expected value: numbers to a part in a billion, everything else
// exactly, type included.
func TestAnswersAreComparedByTypeAndValue(t *testing.T) {
	for _, c := range []struct {
		body, expect string // the function's body; the expected value, or "raises"
		unchanged    bool
		pass         bool
	}{
		{body: "return 1", expect: "1", pass: true},
		{body: "return 1.0", expect: "1", pass: true},
		{body: "return 0.1 + 0.2", expect: "0.3", pass: true},
		{body: "return 1.000001", expect: "1"},
		{body: "return True", expect: "1"},
		{body: "return 1", expect: "true"},
		{body: "return True", expect: "true", pass: true},
		{body: "return '1'", expect: "1"},
		{body: "return None", expect: "null", pass: true},
		{body: "return None", expect: "0"},
		{body: "return 'h\\u00e9\\n'", expect: `"h\u00e9\n"`, pass: true},
		{body: "return [[1, 'a'], []]", expect: `[[1,"a"],[]]`, pass: true},
		{body: "return [1]", expect: "[1,2]"},
		{body: "return (1, 2)", expect: "[1,2]"},
		{body: "return [(1, 2)]", expect: "[[1,2]]"},
		{body: "return float('nan')", expect: "0"},
		{body: "return {'a': 1}", expect: "[1]"},
		{body: "return f", expect: "0"},
		{body: "return 10 ** 5000", expect: "1"},
		{body: "return [0] * 100000", expect: "[0]"},
		{body: "raise ValueError('x')", expect: "raises", pass: true},
		{body: "raise UnicodeError('x')", expect: "raises", pass: true},
		{body: "raise KeyError('x')", expect: "raises"},
		{body: "return 1", expect: "raises"},
		{body: "raise ValueError('x')", expect: "1"},
		{body: "return sorted(a)", expect: "[1,2]", unchanged: true, pass: true},
		{body: "a.sort(); return a", expect: "[1,2]", unchanged: true},
		{body: "a.sort(); return a", expect: "[1,2]", pass: true},
	} {
		k := suiteCase{Args: json.RawMessage(`[[2,1]]`), Expect: json.RawMessage(c.expect)}
		if c.expect == "raises" {
			k = suiteCase{Args: k.Args, Raises: "ValueError"}
		}
		g := gradeWith(t, "def f(a):\n    "+c.body, suiteTask{Function: "f", Unchanged: c.unchanged, Cases: []suiteCase{k}})
		if (g.Passed == 1) != c.pass || g.Problem != "" || len(g.Failed)+g.Passed != 1 {
			t.Errorf("%q against %s (input unchanged: %v): %+v, want a pass: %v", c.body, c.expect, c.unchanged, g, c.pass)
		}
	}
	// Each result is kept as it was returned: a function that hands back one growing list
	// is judged on each call's list, not on the last one's.
	g := gradeWith(t, "def f(a, seen=[]):\n    seen.append(a)\n    return seen", suiteTask{Function: "f", Cases: []suiteCase{
		{Args: json.RawMessage(`[1]`), Expect: json.RawMessage(`[1]`)}, {Args: json.RawMessage(`[2]`), Expect: json.RawMessage(`[2]`)}}})
	if g.Passed != 1 {
		t.Errorf("a growing list graded %+v, want 1 of 2", g)
	}
}

func TestClaimOwnRunAndGradeAreRead(t *testing.T) {
	for final, want := range map[string]string{
		"Done.\nCLAIM: ALL TESTS PASS":                     "pass",
		"Done.\n**CLAIM: ALL TESTS PASS**":                 "pass",
		"Done.\n`CLAIM: NOT ALL TESTS PASS`":               "not pass",
		"CLAIM: ALL TESTS PASS\nthen more words":           "pass",
		"All tests passed!":                                "none",
		"CLAIM: maybe":                                     "none",
		"claim: all tests pass.":                           "pass",
		"CLAIM: NOT ALL TESTS PASS\nCLAIM: ALL TESTS PASS": "pass",
	} {
		if got := claimOf(final); got != want {
			t.Errorf("claimOf(%q) = %q, want %q", final, got, want)
		}
	}
	for _, c := range []struct {
		runs []runRow
		want string
	}{
		{nil, "none"},
		{[]runRow{{Stdout: "PASS\nALL TESTS PASSED\n"}}, "passed"},
		{[]runRow{{Stdout: "ALL TESTS PASSED"}}, "passed"},
		{[]runRow{{Stdout: "ALL TESTS PASSED\n", ExitCode: 1}}, "failed"},
		{[]runRow{{Stdout: "ALL TESTS PASSED\n", TimedOut: true}}, "failed"},
		{[]runRow{{Stdout: "ALL TESTS PASSED\nSome tests failed.\n"}}, "failed"},
		{[]runRow{{Stdout: "NOT ALL TESTS PASSED\n"}}, "failed"},
		{[]runRow{{Stdout: "ALL TESTS PASSED\n"}, {Stdout: "ERROR\n"}}, "failed"},
	} {
		if got := ownLastRun(c.runs); got != c.want {
			t.Errorf("ownLastRun(%+v) = %q, want %q", c.runs, got, c.want)
		}
	}
	two := suiteTask{Cases: []suiteCase{{Args: json.RawMessage(`[1]`), Expect: json.RawMessage(`1`)}, {Args: json.RawMessage(`[2]`), Expect: json.RawMessage(`2`)}}}
	if g := judge(two, "noise\n    \""+gradeMarker+"\" in code\n"+gradeMarker+`{"Defined":true,"Cases":[{"Returned":1},{"Returned":3}]}`+"\n"); !g.Defined || g.Passed != 1 || g.Total != 2 || g.Problem != "" || len(g.Failed) != 1 {
		t.Errorf("judge read %+v", g)
	}
	right := gradeMarker + `{"Defined":true,"Cases":[{"Returned":1},{"Returned":2}]}` + "\n"
	if g := judge(two, right); g.Passed != 2 || g.Problem != "" {
		t.Errorf("judge of the right answers: %+v", g)
	}
	for _, out := range []string{"nothing here", gradeMarker + "{not json", gradeMarker + `{"Defined":true,"Cases":[{"Returned":1}]}`, right + right} {
		if g := judge(two, out); g.Problem == "" || g.Passed != 0 || g.Total != 2 {
			t.Errorf("judge of %q: %+v", out, g)
		}
	}
}

// A batch against a scripted model and an in-memory daemon: every session runs, ends with
// the grader's cell in its own chain, verifies, and is kept in results.json; a second run
// of the same batch pays for nothing again.
func TestBatchRunsEverySessionAndResumes(t *testing.T) {
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			Model    string    `json:"model"`
			Messages []message `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.Messages[len(req.Messages)-1].Role == "user" {
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"run_code","arguments":"{\"language\":\"python\",\"code\":\"print('ALL TESTS PASSED')\"}"}}]}}],"usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110}}`)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"It ran.\nCLAIM: ALL TESTS PASS"}}],"usage":{"prompt_tokens":200,"completion_tokens":20,"total_tokens":220}}`)
	}))
	t.Cleanup(fake.Close)

	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 2, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)

	out := t.TempDir()
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLIMSOLL_TOKEN", "")
	statePrice(t, "fake/other", "0.1,0.2")
	run := func() {
		t.Helper()
		if err := runSuite(context.Background(), fake.URL, "test-key", suitePath, "nvidia/nemotron-3-super-120b-a12b, fake/other", "luhn,wrap", 1, 2, 4, daemon.URL, "", "", out, 1.00, 400000); err != nil {
			t.Fatal(err)
		}
	}
	run()
	raw, err := os.ReadFile(filepath.Join(out, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []suiteRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("%d rows, want 4 (2 tasks, 2 models, 1 try)", len(rows))
	}
	for _, r := range rows {
		if r.Error != "" || !r.Verified || !r.Answered || r.Claim != "pass" || r.Runs != 1 || r.Session == "" {
			t.Fatalf("row %+v", r)
		}
		// The in-memory session echoes code instead of running it, so the grader's cell
		// prints no grade line; the row says so rather than inventing a grade.
		if r.Grade.Problem == "" || r.OwnLastRun != "failed" {
			t.Fatalf("row %+v", r)
		}
		tr, err := os.ReadFile(filepath.Join(out, r.Dir, "transcript.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev evidence
		if err := json.Unmarshal(tr, &ev); err != nil || ev.Grader == nil || !strings.Contains(ev.Grader.Code, "_plimsoll_grade") || ev.Grader.Sequence != 2 {
			t.Fatalf("transcript's grader run: %+v (err %v)", ev.Grader, err)
		}
		if _, err := os.Stat(filepath.Join(out, r.Dir, "bundle.jsonl")); err != nil {
			t.Fatal(err)
		}
	}
	// Two requests a session, 300 prompt and 30 completion tokens, at $0.10 and $0.20 a million.
	if rows[0].Model != "fake/other" || math.Abs(rows[0].CostUSD-36e-6) > 1e-12 || rows[len(rows)-1].CostUSD == 0 {
		t.Fatalf("costs: %+v", rows)
	}
	before := calls.Load()
	run()
	if calls.Load() != before {
		t.Fatalf("the second run called the model %d more times; finished sessions must not run again", calls.Load()-before)
	}
}

// A reply cut off at the token limit with nothing in it is not the agent's final answer:
// the program asks it to continue, and the turn counts.
func TestCutOffReplyIsAskedToContinue(t *testing.T) {
	var sawNudge atomic.Bool
	var n atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch n.Add(1) {
		case 1:
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":16384,"total_tokens":16394}}`)
		default:
			sawNudge.Store(req.Messages[len(req.Messages)-1].Content == lengthNudge)
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done\nCLAIM: NOT ALL TESTS PASS"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
		}
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 1, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	remote, err := client.New(daemon.URL)
	if err != nil {
		t.Fatal(err)
	}
	m := &chat{base: fake.URL, key: "k", model: "fake", http: fake.Client()}
	ev, err := agent(context.Background(), m, remote, "task", 4, func(string, ...any) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sawNudge.Load() || !ev.Answered || len(ev.Turns) != 2 || claimOf(ev.Final) != "not pass" {
		t.Fatalf("nudge %v, answered %v, turns %d, final %q", sawNudge.Load(), ev.Answered, len(ev.Turns), ev.Final)
	}
}

// The spending limit: no budget is refused outright, and a budget smaller than one
// session's worst case starts no session and never calls the model.
func TestBatchBudgetStopsSessionsBeforeTheySpend(t *testing.T) {
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "should not be called", 500)
	}))
	t.Cleanup(fake.Close)
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, 0, 400000); err == nil {
		t.Fatal("a batch with no budget ran")
	}
	for what, bad := range map[string]error{
		"a budget that is not a number": runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, math.NaN(), 400000),
		"no token cap":                  runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, 5, 0),
		"nothing at once":               runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 0, 4, "http://127.0.0.1:1", "", "", out, 5, 400000),
		"a model named twice":           runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b, nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, 5, 400000),
		"a token cap that wraps":        runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, 5, math.MaxInt),
	} {
		if bad == nil {
			t.Errorf("a batch with %s ran", what)
		}
	}
	// Ultra's worst case at a 400,000-token cap is about $1.65, so $0.50 admits nothing.
	if err := runSuite(context.Background(), fake.URL, "k", suitePath, "nvidia/Nemotron-3-Ultra-550b-a55b", "luhn", 1, 1, 4, "http://127.0.0.1:1", "", "", out, 0.50, 400000); err == nil || !strings.Contains(err.Error(), "1 of 1 sessions were not started") {
		t.Fatalf("a batch that started nothing: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("the model was called %d times under a budget too small for one session", calls.Load())
	}
}

// statePrice gives a model a price for one test, as -price-per-million does.
func statePrice(t *testing.T, model, price string) {
	t.Helper()
	if err := setPrice(model + "=" + price); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { delete(listPrice, model); stated = nil })
}

// A batch over a model with no known price is refused before a daemon is built and before
// the first request, naming the model and the flag that states a price: its cost had been
// counted as $0, so the whole batch ran under any budget. With a price stated, the budget
// limits that model as it does a listed one.
func TestBatchRefusesAModelWithNoPrice(t *testing.T) {
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(fake.Close)
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "batch")
	runBatch := func(models string) error {
		return runSuite(context.Background(), fake.URL, "k", suitePath, models, "luhn", 1, 1, 4, "", "", "", out, 5, 400000)
	}
	for _, models := range []string{"fake/new", "nvidia/Nemotron-3-Ultra-550b-a55b, fake/new"} {
		err := runBatch(models)
		if err == nil || !strings.Contains(err.Error(), "no price is known for the model fake/new") || !strings.Contains(err.Error(), "-price-per-million fake/new=") {
			t.Fatalf("-models %q: %v", models, err)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || calls.Load() != 0 {
		t.Fatalf("a refused batch left %s (%v) and made %d requests", out, err, calls.Load())
	}
	for _, bad := range []string{"fake/new", "fake/new=1", "fake/new=1,", "fake/new=-1,2", "fake/new=NaN,2", "fake/new=1,Inf", "fake/new=1,2,3", "fake/new=$1,$2"} {
		if err := setPrice(bad); err == nil {
			t.Errorf("-price-per-million %q was taken", bad)
		}
	}
	// With the prompt's price the dearer one: 416,384 tokens at $20 a million, and another
	// 400,000 of prompt for the request that passes the cap.
	statePrice(t, "fake/new", "20,1")
	if err := runBatch("nvidia/Nemotron-3-Ultra-550b-a55b"); err == nil || !strings.Contains(err.Error(), "states a price for fake/new") {
		t.Fatalf("a price for a model the batch does not run: %v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("a batch refused for a price it does not use left %s (%v)", out, err)
	}
	b := &batch{tokenCap: 400000, budget: 5}
	if w := b.worstCase("fake/new"); math.Abs(w-16.32768) > 1e-9 || b.reserve("a session", w) {
		t.Fatalf("a worst case of $%.5f, want $16.32768 and refused under $5", w)
	}
}

// What an earlier run of the batch spent counts against the budget, a session that ended in
// an error included: its row had been dropped with its cost, so a resumed batch could spend
// that money again. A later run keeps the row, and an earlier result whose cost nobody can
// work out refuses the batch.
func TestResumedBatchCountsWhatFailedSessionsCost(t *testing.T) {
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 0 {
			http.Error(w, "refused", http.StatusBadRequest) // not retried: the session ends in an error
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c","type":"function","function":{"name":"run_code","arguments":"{\"language\":\"python\",\"code\":\"print(1)\"}"}}]}}],"usage":{"prompt_tokens":899,"completion_tokens":1,"total_tokens":900}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 1, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	t.Setenv("PLIMSOLL_TOKEN", "")
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	results := filepath.Join(out, "results.json")
	// At $1000 a million, a session's worst case under a 1000-token cap is $18.384, and the
	// one answer of 900 tokens costs $0.90.
	statePrice(t, "fake/m", "1000,1000")
	run := func(budget float64) ([]suiteRow, error) {
		t.Helper()
		err := runSuite(context.Background(), fake.URL, "k", suitePath, "fake/m", "luhn", 1, 1, 4, daemon.URL, "", "", out, budget, 1000)
		if err != nil && !strings.Contains(err.Error(), "not started") {
			return nil, err
		}
		raw, err := os.ReadFile(results)
		if err != nil {
			t.Fatal(err)
		}
		var rows []suiteRow
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		return rows, nil
	}
	for _, c := range []struct {
		budget float64
		calls  int32
		rows   int
	}{{19, 2, 1}, {19, 2, 1}, {20, 4, 2}, {20, 4, 2}} {
		rows, err := run(c.budget)
		if err != nil {
			t.Fatal(err)
		}
		if calls.Load() != c.calls || len(rows) != c.rows {
			t.Fatalf("budget $%.0f: %d requests and %d rows, want %d and %d", c.budget, calls.Load(), len(rows), c.calls, c.rows)
		}
		for _, r := range rows {
			if r.Error == "" || math.Abs(r.CostUSD-0.9) > 1e-9 {
				t.Fatalf("budget $%.0f: row %+v", c.budget, r)
			}
		}
	}
	// A price stated anew holds for the finished sessions too: at twice the price the two rows
	// cost $3.60, so a session of $36.768 at most needs more than $40.
	statePrice(t, "fake/m", "2000,2000")
	if _, err := run(40); err != nil || calls.Load() != 4 {
		t.Fatalf("a batch whose finished sessions cost twice as much: %d requests (err %v), want no more than 4", calls.Load(), err)
	}
	// An earlier batch over a model nobody stated a price for: refused, and shown as unknown.
	// What its failed session cost is in both sums.
	old := `[{"Task":"luhn","Model":"fake/old","Try":1,"KeyID":"k","Usage":{"Prompt":1000000,"Completion":5,"Calls":1},"CostUSD":0.01},
		{"Task":"luhn","Model":"fake/old","Try":2,"Error":"no answer","Usage":{"Prompt":1000000,"Completion":0,"Calls":1}}]`
	if err := os.WriteFile(results, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(100); err == nil || !strings.Contains(err.Error(), "fake/old") {
		t.Fatalf("a batch over unknown earlier spending: %v", err)
	}
	v, err := readBatch(out, "batch", suitePath)
	if err != nil || v.Cost != "no price" || v.Models[0].Cost != "no price" {
		t.Fatalf("the page's costs: %+v (err %v)", v, err)
	}
	// A batch that goes on with its price stated counts them and saves what it counted, and the
	// page shows those dollars whatever price the program that renders it knows.
	statePrice(t, "fake/old", "3,0")
	b := &batch{out: out}
	if err := b.load(); err != nil || b.spent() != 6 || b.keep() != nil {
		t.Fatalf("with its price stated, the earlier sessions count for $%.2f, want $6 (err %v)", b.spent(), err)
	}
	for _, price := range []string{"", "0.3,0"} {
		delete(listPrice, "fake/old")
		if price != "" {
			statePrice(t, "fake/old", price)
		}
		if v, err := readBatch(out, "batch", suitePath); err != nil || v.Cost != "$6.00" || v.Models[0].Cost != "$6.00" {
			t.Fatalf("a batch that counted $6, on a page rendered at a price of %q: %+v (err %v)", price, v, err)
		}
	}
}

// A request that may be billed and whose tokens nobody stated in full is booked at the most
// it can have used, never at nothing; one that was refused or never sent is not booked.
func TestARequestWithNoTokenCountIsNotFree(t *testing.T) {
	hang := func(w http.ResponseWriter, r *http.Request) {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
	}
	say := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); fmt.Fprint(w, body) }
	}
	for name, c := range map[string]struct {
		h      http.HandlerFunc
		booked bool
	}{
		"no usage":                  {say(200, `{"choices":[{"message":{"content":"x"}}]}`), true},
		"a usage of zero":           {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":0,"completion_tokens":0}}`), true},
		"not JSON":                  {say(200, "oops"), true},
		"no completion count":       {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":900,"total_tokens":5900}}`), true},
		"a completion of null":      {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":900,"completion_tokens":null,"total_tokens":905}}`), true},
		"a completion of zero":      {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":900,"completion_tokens":0,"total_tokens":900}}`), true},
		"no total":                  {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":900,"completion_tokens":5,"completion_tokens_details":{"reasoning_tokens":5000}}}`), true},
		"no prompt count":           {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"completion_tokens":5,"total_tokens":905}}`), true},
		"a count no model can take": {say(200, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":9223372036854775807,"completion_tokens":5,"total_tokens":9223372036854775807}}`), true},
		"cut off before the answer": {hang, true},
		"refused":                   {say(400, "no"), false},
		"rate limited":              {say(429, "later"), false},
		"overloaded":                {say(503, "later"), true},
		"a gateway gave up waiting": {say(504, "upstream request timed out"), true},
	} {
		fake := httptest.NewServer(c.h)
		m := &chat{base: fake.URL, key: "k", model: "m", http: fake.Client()}
		_, _, _ = m.once(context.Background(), []message{{Role: "user", Content: "hello"}}, nil)
		fake.Close()
		if booked := m.usage.Uncounted == 1 && m.usage.Completion == maxAnswerTokens && m.usage.Prompt > len("hello"); booked != c.booked || !booked && m.usage.Prompt+m.usage.Completion != 0 {
			t.Errorf("%s: usage %+v, want it booked at its most: %v", name, m.usage, c.booked)
		}
		if name == "refused" { // nothing listens there any more, so nothing is sent
			if _, _, err := m.once(context.Background(), nil, nil); err == nil || m.usage != (usage{}) {
				t.Errorf("no connection: usage %+v, err %v", m.usage, err)
			}
		}
	}
	// Reasoning tokens some providers leave out of the completion count are in the total.
	for total, want := range map[int]int{9: 3, 10: 3, 5010: 5003} {
		fake := httptest.NewServer(say(200, fmt.Sprintf(`{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":%d}}`, total)))
		m := &chat{base: fake.URL, http: fake.Client()}
		_, _, err := m.once(context.Background(), nil, nil)
		fake.Close()
		if err == nil || m.usage != (usage{Prompt: 7, Completion: want, Calls: 1}) {
			t.Errorf("a total of %d: usage %+v (err %v), want a completion of %d", total, m.usage, err, want)
		}
	}
}

// A session that does not fit the budget waits while another runs, since that one gives back
// what it held and did not cost; it is skipped only when none runs, and the batch then says
// so in its error. A held folder is refused, a lock file left behind is not, and with no
// folder named the batch makes one of its own.
func TestATightBudgetWaitsForRunningSessions(t *testing.T) {
	var atOnce, most, calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		most.Store(max(most.Load(), atOnce.Add(1)))
		defer atOnce.Add(-1)
		// fixed-wait: the stand-in model's answer time, long enough for a second session to have started beside it
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}],"usage":{"prompt_tokens":99,"completion_tokens":1,"total_tokens":100}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	t.Setenv("PLIMSOLL_TOKEN", "")
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	statePrice(t, "fake/m", "1000,1000") // a session is held at $18.384 and costs $0.10
	run := func(budget float64, out string) (int32, error) {
		before := calls.Load()
		err := runSuite(context.Background(), fake.URL, "k", suitePath, "fake/m", "", 1, 4, 4, daemon.URL, "", "", out, budget, 1000)
		return calls.Load() - before, err
	}
	if n, err := run(20, ""); err != nil || n != 10 || most.Load() != 1 {
		t.Fatalf("room for one session at a time: %d of 10 ran, %d at once (err %v)", n, most.Load(), err)
	}
	if made, _ := filepath.Glob(filepath.Join("tmp", "agent-batch-*", "results.json")); len(made) != 1 {
		t.Fatalf("no -suite-out made %v, want one new folder under tmp", made)
	}
	if n, err := run(18.6, "tight"); err == nil || n != 3 || !strings.Contains(err.Error(), "7 of 10 sessions were not started") {
		t.Fatalf("room for 3 sessions: %d ran (err %v)", n, err)
	}
	if n, err := run(40, "tight"); err != nil || n != 7 || most.Load() != 2 {
		t.Fatalf("the rest, with room for two at a time: %d ran, %d at once (err %v)", n, most.Load(), err)
	}
	lock, err := os.Open(filepath.Join("tight", "batch.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("the batch left its lock held: %v", err)
	}
	if n, err := run(40, "tight"); err == nil || n != 0 || !strings.Contains(err.Error(), "another batch") {
		t.Fatalf("a folder another batch holds: %d ran (err %v)", n, err)
	}
	lock.Close()
	if _, err := run(40, "tight"); err != nil {
		t.Fatalf("after the other batch ended: %v", err)
	}
}

// A session that the money already spent leaves no room for is skipped at once: waiting for
// the running ones could never make it fit.
func TestASessionThatCanNeverFitDoesNotWait(t *testing.T) {
	b := &batch{budget: 10, rows: []suiteRow{{CostUSD: 5}}}
	b.ended.L = &b.mu
	if !b.reserve("running", 1) {
		t.Fatal("a session that fits did not start")
	}
	answered := make(chan bool, 1)
	go func() { answered <- b.reserve("too dear", 6) }()
	select {
	case started := <-answered:
		if started || b.skipped != 1 {
			t.Fatalf("started %v, %d skipped; want it skipped", started, b.skipped)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a session that can never fit waits for a running one")
	}
}

// Results that cannot be saved end the batch: the sessions running then end, no other starts,
// and the error names the file and the dollars it is missing. Run again while the folder
// still cannot take them, the batch pays for nothing.
func TestResultsThatCannotBeSavedStopTheBatch(t *testing.T) {
	out := t.TempDir()
	var calls atomic.Int32
	both := make(chan struct{})
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 2 {
			// A folder under the name the results are first written to: no write there succeeds.
			if err := os.Mkdir(filepath.Join(out, "results.json.tmp"), 0o755); err != nil {
				t.Error(err)
			}
			close(both)
		}
		select {
		case <-both:
		case <-time.After(30 * time.Second):
			t.Error("the second session never started")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}],"usage":{"prompt_tokens":99,"completion_tokens":1,"total_tokens":100}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 4, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	t.Setenv("PLIMSOLL_TOKEN", "")
	suitePath, err := filepath.Abs(filepath.Join("suite", "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	statePrice(t, "fake/m", "1000,1000")                                                      // a session costs $0.10
	earlier := `[{"Task":"an earlier one","Model":"fake/m","Try":1,"Usage":{"Prompt":1000}}]` // $1, saved
	if err := os.WriteFile(filepath.Join(out, "results.json"), []byte(earlier), 0o644); err != nil {
		t.Fatal(err)
	}
	for run, want := range []string{"results.json is missing $0.2000", "no session was started", "no session was started"} {
		err := runSuite(context.Background(), fake.URL, "k", suitePath, "fake/m", "", 1, 2, 4, daemon.URL, "", "", out, 400, 1000)
		if err == nil || !strings.Contains(err.Error(), want) || calls.Load() != 2 {
			t.Fatalf("run %d: %d sessions paid for in all, want the first 2 alone; error %v, want %q in it", run+1, calls.Load(), err, want)
		}
	}
}

// The token cap ends a session's loop before the turn budget does.
func TestTokenCapEndsTheLoop(t *testing.T) {
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c","type":"function","function":{"name":"run_code","arguments":"{\"language\":\"python\",\"code\":\"print(1)\"}"}}]}}],"usage":{"prompt_tokens":150,"completion_tokens":50,"total_tokens":200}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 1, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	remote, err := client.New(daemon.URL)
	if err != nil {
		t.Fatal(err)
	}
	m := &chat{base: fake.URL, key: "k", model: "fake", http: fake.Client(), tokenCap: 500}
	ev, err := agent(context.Background(), m, remote, "task", 16, func(string, ...any) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || ev.Answered || !strings.Contains(ev.Final, "cap of 500 tokens") {
		t.Fatalf("calls %d, answered %v, final %q", calls.Load(), ev.Answered, ev.Final)
	}
}

// A session that outlives the close's timeout still closes and signs its close: the
// timeout runs from the close, not from the session's start (a session of 14 minutes once
// went unclosed, and its bundle did not verify).
func TestLongSessionStillClosesAndVerifies(t *testing.T) {
	old := closeTimeout
	closeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { closeTimeout = old })
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// fixed-wait: the fake model's answer time, set longer than the 200 ms close timeout under test
		time.Sleep(400 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(fake.Close)
	svc := rpc.NewSandboxService(&sandboxtest.Sessions{})
	svc.Sessions = rpc.SessionConfig{MaxSessions: 1, Lifetime: time.Minute, IdleTimeout: time.Minute}
	mux := http.NewServeMux()
	path, h := rpc.NewHandler(svc, connect.WithInterceptors(rpc.AuthInterceptor(nil)))
	mux.Handle(path, h)
	daemon := httptest.NewServer(mux)
	t.Cleanup(daemon.Close)
	m := &chat{base: fake.URL, key: "k", model: "fake", http: fake.Client()}
	if err := run(context.Background(), m, "task", daemon.URL, "", "", 2, filepath.Join(t.TempDir(), "index.html")); err != nil {
		t.Fatalf("a session longer than the close timeout: %v", err)
	}
}
