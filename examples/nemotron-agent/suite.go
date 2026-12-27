package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/plimsollmark/plimsoll/attest"
	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/examples/internal/daemonproc"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The batch: every task of a suite file, on each model, a number of tries, one session
// per try. When the agent has finished, the program runs the task's hidden cases as one
// more cell in the same session: the grader's call, recorded and signed in the session's
// chain like the agent's runs. Each row keeps what the three sources say: the agent's
// claim, the agent's own last run, and the grader.

// suiteInstructions follow every task's spec, the same for every model.
const suiteInstructions = "\n\nWrite the function and a test script that checks every example above, plus cases of your own. Run it with the run_code tool and fix the code until every test passes. The test script must print ALL TESTS PASSED as its last line only when every test passed. When you are done, end your final message with exactly one line: CLAIM: ALL TESTS PASS, or CLAIM: NOT ALL TESTS PASS."

// gradeMarker starts the one line the grader's cell prints: what the function returned.
const gradeMarker = "PLIMSOLL-GRADE "

// suiteTask is one task of a suite file (suite/tasks.json, written by suite/make_tasks.py).
type suiteTask struct {
	ID        string      `json:"id"`
	Title     string      `json:"title"`
	Function  string      `json:"function"`
	Spec      string      `json:"spec"`
	Unchanged bool        `json:"unchanged"`
	Cases     []suiteCase `json:"cases"`
}

// suiteCase is one hidden case: a call, and either the value it must return or, with
// Raises, that it must raise ValueError.
type suiteCase struct {
	Args   json.RawMessage `json:"args"`
	Expect json.RawMessage `json:"expect"`
	Raises string          `json:"raises"`
}

// grade is this program's judgment of what the grader's cell printed.
type grade struct {
	Defined bool     // the function existed in the session's interpreter
	Passed  int      // hidden cases passed
	Total   int      // hidden cases run
	Failed  []string // the first few failures, as the grader described them
	Problem string   `json:",omitempty"` // why no grade could be read, when none could
}

// suiteRow is one session of the batch.
type suiteRow struct {
	Task, Model  string
	Try          int
	Session      string
	KeyID        string
	Turns, Runs  int
	Answered     bool   // a final answer within the turn budget
	Claim        string // "pass", "not pass" or "none": the CLAIM line of the final answer
	OwnLastRun   string // "passed", "failed" or "none": the agent's own last run, as signed
	Grade        grade
	Usage        usage
	CostUSD      float64 // Usage at the prices of the last batch that wrote the row
	Verified     bool
	VerifyDetail string
	Dir          string // the session's files, relative to the batch directory
	Error        string `json:",omitempty"`
	Seconds      float64
}

// listPrice is Token Factory's list price in dollars per million tokens (prompt,
// completion), read from its model list on 2026-10-27, with what -price-per-million adds
// or replaces; cached-prompt discounts are not counted, so a row's cost is an upper bound.
// A model that is not here has no known price, which is never a price of zero.
var listPrice = map[string][2]float64{
	"nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B": {0.06, 0.24},
	"nvidia/Nemotron-3_5-Lightning":         {0.06, 0.24},
	"nvidia/nemotron-3-super-120b-a12b":     {0.30, 0.90},
	"nvidia/Nemotron-3-Ultra-550b-a55b":     {1.00, 3.00},
}

// setPrice reads one -price-per-million value, MODEL=PROMPT,COMPLETION, into listPrice.
func setPrice(s string) error {
	model, prices, _ := strings.Cut(s, "=")
	prompt, completion, _ := strings.Cut(prices, ",")
	var p [2]float64
	for i, v := range []string{prompt, completion} {
		d, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || !(d >= 0) || math.IsInf(d, 0) {
			return errors.New("want MODEL=PROMPT,COMPLETION in dollars per million tokens, as in some/model=0.30,0.90")
		}
		p[i] = d
	}
	model = strings.TrimSpace(model)
	listPrice[model], stated = p, append(stated, model)
	return nil
}

// stated are the models -price-per-million named.
var stated []string

func cost(p [2]float64, u usage) float64 {
	return (float64(u.Prompt)*p[0] + float64(u.Completion)*p[1]) / 1e6
}

// noPrice refuses a spending limit over a model whose cost cannot be counted.
func noPrice(model string) error {
	return fmt.Errorf("no price is known for the model %s, so -budget cannot limit what it spends; state its price in dollars per million tokens with -price-per-million %s=PROMPT,COMPLETION", model, model)
}

type batch struct {
	base, key string
	models    []string
	tasks     []suiteTask
	tries     int
	turns     int
	budget    float64 // dollars at list price this batch may spend, every session of an earlier run included
	tokenCap  int
	out       string
	daemonURL string
	token     string
	priv      ed25519.PrivateKey
	keyID     string

	mu       sync.Mutex
	ended    sync.Cond // on mu: a session ended and gave back its reserve
	rows     []suiteRow
	running  int
	reserved float64 // the worst case of the running sessions
	skipped  int     // sessions the budget did not start
	saved    float64 // what the rows in results.json cost
	saveErr  error   // the first failure to write results.json: no session starts after it
}

// maxTokenCap is the largest -token-cap, and the largest count one answer is believed to
// state: 10 million tokens, several times what the longest-context models take.
const maxTokenCap = 10_000_000

func runSuite(ctx context.Context, base, key, suitePath, models, only string, tries, parallel, turns int, daemonURL, runtime, image, out string, budget float64, tokenCap int) error {
	if !(budget > 0) { // NaN too
		return errors.New("a batch needs -budget: the most it may spend, in dollars at list price")
	}
	if tokenCap <= 0 || tokenCap > maxTokenCap {
		return fmt.Errorf("a batch needs a -token-cap from 1 to %d: it is what a session's worst case is worked out from, to hold against -budget", maxTokenCap)
	}
	if parallel < 1 {
		return errors.New("a batch needs -parallel to be at least 1")
	}
	if out == "" {
		out = filepath.Join("tmp", "agent-batch-"+time.Now().UTC().Format("20060102T150405Z"))
	}
	raw, err := os.ReadFile(suitePath)
	if err != nil {
		return err
	}
	var tasks []suiteTask
	if err := json.Unmarshal(raw, &tasks); err != nil {
		return fmt.Errorf("%s: %w", suitePath, err)
	}
	if only != "" {
		keep := map[string]bool{}
		for _, id := range strings.Split(only, ",") {
			keep[strings.TrimSpace(id)] = true
		}
		var picked []suiteTask
		for _, t := range tasks {
			if keep[t.ID] {
				picked = append(picked, t)
			}
		}
		tasks = picked
	}
	if len(tasks) == 0 {
		return errors.New("the suite has no task to run")
	}
	b := &batch{base: base, key: key, tasks: tasks, tries: tries, turns: turns, out: out, budget: budget, tokenCap: tokenCap}
	b.ended.L = &b.mu
	for _, m := range strings.Split(models, ",") {
		if m = strings.TrimSpace(m); m != "" {
			if _, ok := listPrice[m]; !ok {
				return noPrice(m)
			}
			if slices.Contains(b.models, m) {
				return fmt.Errorf("-models names %s twice, and each would be paid for", m)
			}
			b.models = append(b.models, m)
		}
	}
	earlier, err := readRows(out)
	if err != nil {
		return err
	}
	for _, m := range stated {
		if !slices.Contains(b.models, m) && !slices.ContainsFunc(earlier, func(r suiteRow) bool { return r.Model == m }) {
			return fmt.Errorf("-price-per-million states a price for %s, a model this batch does not run; its models are %s", m, strings.Join(b.models, ", "))
		}
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	// The lock is on the open file, so it ends with this program, however that ends.
	lock, err := os.Create(filepath.Join(out, "batch.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("cannot lock %s (is another batch running there? each would overwrite the other's results): %w", out, err)
	}
	if err := b.load(); err != nil {
		return err
	}
	// Written once before anything is paid for, so a folder that cannot take the results costs nothing.
	if err := b.keep(); err != nil {
		return fmt.Errorf("no session was started, since what it costs could not be saved: %w", err)
	}
	for _, m := range b.models {
		fmt.Printf("price     | %s: $%v prompt, $%v completion per million tokens; $%.4g held for each session\n", m, listPrice[m][0], listPrice[m][1], b.worstCase(m))
	}
	b.token = os.Getenv("PLIMSOLL_TOKEN")
	b.daemonURL = daemonURL
	if b.daemonURL == "" {
		workDir, err := os.MkdirTemp("", "plimsoll-nemotron-suite-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(workDir)
		binary, err := daemonproc.Build(ctx, workDir)
		if err != nil {
			return err
		}
		tok := make([]byte, 16)
		if _, err := rand.Read(tok); err != nil {
			return err
		}
		b.token = hex.EncodeToString(tok)
		d, err := daemonproc.Start(ctx, binary, daemonproc.Options{Env: []string{
			"SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_RUNTIME=" + runtime, "SANDBOX_DOCKER_PROJECT_IMAGE=" + image,
			"PLIMSOLL_TOKEN=" + b.token, fmt.Sprintf("SANDBOX_MAX_SESSIONS=%d", parallel), "SANDBOX_SESSION_LIFETIME=30m",
			"SANDBOX_SESSION_IDLE=10m", "SANDBOX_SESSION_DISK_MB=64",
			// This daemon has one caller, this process. The default, 30 runs a minute per
			// caller, guards a shared daemon; four sessions of a fast model run a cell every
			// second or two each (up to about 240 a minute), so 600 leaves room for the
			// grader's cells and the opens.
			"SANDBOX_RATE_PER_MIN=600", "SANDBOX_RATE_BURST=600",
		}, Ready: 3 * time.Minute})
		if err != nil {
			return err
		}
		defer func() { _ = d.Stop(2 * time.Minute) }()
		b.daemonURL = d.BaseURL
	}
	// One key per process: a resumed batch signs its new sessions with a new key, and each
	// row names the key that signed it (harness-<key id>.pub beside the results).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	b.priv, b.keyID = priv, attest.KeyID(pub)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "harness-"+b.keyID[:16]+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		return err
	}

	type job struct {
		task  suiteTask
		model string
		try   int
	}
	var jobs []job
	for try := 1; try <= tries; try++ {
		for _, t := range tasks {
			for _, m := range b.models {
				if !b.done(t.ID, m, try) {
					jobs = append(jobs, job{t, m, try})
				}
			}
		}
	}
	fmt.Printf("batch     | %d sessions to run (%d tasks, %d models, %d tries), %d at a time, into %s; $%.2f of $%.2f spent by %d earlier sessions\n",
		len(jobs), len(tasks), len(b.models), tries, parallel, out, b.spent(), budget, len(b.rows))
	queue := make(chan job)
	var wg sync.WaitGroup
	for w := 0; w < parallel; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				reserve := b.worstCase(j.model)
				if !b.reserve(fmt.Sprintf("%s %s #%d", short(j.model), j.task.ID, j.try), reserve) {
					continue
				}
				row := b.one(ctx, j.task, j.model, j.try)
				if err := b.keep(row); err != nil {
					fmt.Fprintln(os.Stderr, "results:", err)
				}
				b.release(reserve) // only once the row's cost counts, so the money is never in neither
			}
		}()
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		queue <- j
	}
	close(queue)
	wg.Wait()
	b.summary()
	if b.saveErr != nil {
		return fmt.Errorf("the results could not be saved, so no further session was started; %s is missing $%.4f this batch spent, which a later run will not count: %w", filepath.Join(out, "results.json"), b.total()-b.saved, b.saveErr)
	}
	if err := ctx.Err(); err != nil || b.skipped == 0 {
		return err
	}
	return fmt.Errorf("%d of %d sessions were not started: even with nothing else running, the most each could cost no longer fit in -budget %v; -suite-out %s with a larger -budget runs them", b.skipped, len(jobs), budget, out)
}

// worstCase is what a session of model is taken to cost at most: the token cap, all of it at
// the dearer price, plus the request that passes the cap: it starts below the cap and sends the
// conversation so far again, taken as at most another cap of prompt tokens, for one answer.
// A request sent again after a lost or failed answer comes on top.
func (b *batch) worstCase(model string) float64 {
	p := listPrice[model] // runSuite refused a model with none
	return cost(p, usage{Prompt: b.tokenCap}) + float64(b.tokenCap+maxAnswerTokens)*max(p[0], p[1])/1e6
}

func (b *batch) spent() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total()
}

// total is what the rows cost; the caller holds mu.
func (b *batch) total() (usd float64) {
	for _, r := range b.rows {
		usd += r.CostUSD
	}
	return usd
}

// reserve books a session's worst case once the spend so far plus the worst case of every
// running session leaves room for it. While any session runs it waits, since one that ends
// mostly gives back more than it cost. A session that would not fit with none running never
// will, since the spend only grows. None starts once the results could not be saved.
func (b *batch) reserve(session string, worst float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.saveErr == nil && b.total()+b.reserved+worst > b.budget {
		if b.running == 0 || b.total()+worst > b.budget {
			b.skipped++
			fmt.Printf("budget    | not starting %s: $%.2f spent, and it can cost $%.4g of a budget of $%.2f\n", session, b.total(), worst, b.budget)
			return false
		}
		b.ended.Wait()
	}
	if b.saveErr != nil {
		return false
	}
	b.running++
	b.reserved += worst
	return true
}

func (b *batch) release(worst float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.running--
	b.reserved -= worst
	b.ended.Broadcast()
}

func short(model string) string {
	return strings.ToLower(model[strings.LastIndex(model, "/")+1:])
}

// readRows reads a batch's results, or none when it has none yet.
func readRows(dir string) (rows []suiteRow, _ error) {
	raw, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("results.json: %w", err)
	}
	return rows, nil
}

// load reads the results of an earlier, interrupted batch so its finished sessions are
// not paid for twice. A row that ended in an error is run again and stays in the results:
// what it cost, at this run's prices, counts against the budget.
func (b *batch) load() (err error) {
	b.rows, err = readRows(b.out)
	for i, r := range b.rows {
		p, ok := listPrice[r.Model]
		if !ok && r.Usage.Prompt+r.Usage.Completion > 0 {
			return fmt.Errorf("results.json holds an earlier session whose cost is not known: %w", noPrice(r.Model))
		}
		b.rows[i].CostUSD = cost(p, r.Usage)
	}
	return err
}

func (b *batch) done(task, model string, try int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.rows {
		if r.Task == task && r.Model == model && r.Try == try && r.Error == "" {
			return true
		}
	}
	return false
}

// keep adds rows and rewrites results.json, so a crash loses at most the sessions in
// flight.
func (b *batch) keep(rows ...suiteRow) (err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer func() {
		if err == nil {
			b.saved = b.total()
		} else if b.saveErr == nil {
			b.saveErr = err
		}
	}()
	b.rows = append(b.rows, rows...)
	sort.SliceStable(b.rows, func(i, j int) bool {
		x, y := b.rows[i], b.rows[j]
		if x.Model != y.Model {
			return x.Model < y.Model
		}
		if x.Task != y.Task {
			return x.Task < y.Task
		}
		return x.Try < y.Try
	})
	raw, err := json.MarshalIndent(b.rows, "", " ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(b.out, "results.json.tmp")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(b.out, "results.json"))
}

// one runs one session: the agent, then the grader's cell, then the bundle's check.
func (b *batch) one(ctx context.Context, t suiteTask, model string, try int) suiteRow {
	start := time.Now()
	row := suiteRow{Task: t.ID, Model: model, Try: try, KeyID: b.keyID,
		Dir: filepath.Join("runs", short(model), fmt.Sprintf("%s-%d", t.ID, try))}
	tag := fmt.Sprintf("%-22s %-14s #%d ", short(model), t.ID, try)
	say := func(f string, a ...any) { fmt.Printf(tag+f, a...) }
	m := &chat{base: b.base, key: b.key, model: model, http: &http.Client{Timeout: 4 * time.Minute}, tokenCap: b.tokenCap}
	var bundle bytes.Buffer
	harness := attest.NewHarness(attest.NewSigner(b.priv), &bundle)
	opts := []client.Option{client.WithRecorder(harness)}
	if b.token != "" {
		opts = append(opts, client.WithToken(b.token))
	}
	remote, err := client.New(b.daemonURL, opts...)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	cell, err := graderCell(t)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	after := func(ctx context.Context, sess *client.Session, langs []sandbox.Language, ev *evidence) error {
		r, err := runOnce(ctx, sess, langs, "python", cell, len(ev.Runs)+1)
		if err != nil {
			return fmt.Errorf("the grader's cell: %w", err)
		}
		ev.Grader = &r
		return nil
	}
	ev, err := agent(ctx, m, remote, t.Spec+suiteInstructions, b.turns, say, after)
	row.Usage, row.CostUSD = m.usage, cost(listPrice[model], m.usage)
	row.Seconds = time.Since(start).Seconds()
	if err != nil {
		row.Error = err.Error()
		say("error     | %v\n", err)
		return row
	}
	if err := harness.Checkpoint(); err != nil {
		row.Error = err.Error()
		return row
	}
	entries, err := attest.ReadBundle(bytes.NewReader(bundle.Bytes()))
	if err == nil {
		_, err = attest.VerifyBundle(entries, attest.NewVerifier(b.priv.Public().(ed25519.PublicKey)))
	}
	row.Verified = err == nil
	if err != nil {
		row.VerifyDetail = err.Error()
	}
	if ev.CloseError != "" {
		row.VerifyDetail = "the session's close failed: " + ev.CloseError + "; " + row.VerifyDetail
	}
	ev.Model, ev.Usage, ev.KeyID, ev.Verified, ev.VerifyDetail = model, m.usage, b.keyID, row.Verified, row.VerifyDetail
	ev.Date = time.Now().UTC().Format("2006-01-02")
	row.Session, row.Turns, row.Runs, row.Answered = ev.Session, len(ev.Turns), len(ev.Runs), ev.Answered
	row.Claim = claimOf(ev.Final)
	row.OwnLastRun = ownLastRun(ev.Runs)
	if ev.Grader != nil {
		row.Grade = judge(t, ev.Grader.Stdout)
		if ev.Grader.TimedOut {
			row.Grade.Problem = "the grader's cell timed out"
		}
	}
	dir := filepath.Join(b.out, row.Dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		row.Error = err.Error()
		return row
	}
	transcript, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		row.Error = err.Error()
		return row
	}
	for name, data := range map[string][]byte{"bundle.jsonl": bundle.Bytes(), "transcript.json": transcript} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			row.Error = err.Error()
			return row
		}
	}
	say("graded    | claim %s, own last run %s, grader %d/%d, bundle %s, $%.4f\n",
		row.Claim, row.OwnLastRun, row.Grade.Passed, row.Grade.Total, verdict(row.Verified), row.CostUSD)
	return row
}

// claimOf reads the CLAIM line of a final answer: the last line that holds "CLAIM:",
// markdown emphasis and code marks removed.
func claimOf(final string) string {
	lines := strings.Split(final, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.Trim(strings.TrimSpace(lines[i]), "*`_ ")
		k := strings.Index(strings.ToUpper(l), "CLAIM:")
		if k < 0 {
			continue
		}
		v := strings.ToUpper(strings.Trim(strings.TrimSpace(l[k+len("CLAIM:"):]), "*`_. "))
		switch {
		case strings.HasPrefix(v, "NOT ALL TESTS PASS"):
			return "not pass"
		case strings.HasPrefix(v, "ALL TESTS PASS"):
			return "pass"
		}
		return "none"
	}
	return "none"
}

// ownLastRun says what the agent's own last run showed: passed when it exited 0, did not
// time out and printed ALL TESTS PASSED as its last line.
func ownLastRun(runs []runRow) string {
	if len(runs) == 0 {
		return "none"
	}
	r := runs[len(runs)-1]
	out := strings.TrimRight(r.Stdout, " \t\r\n")
	if r.ExitCode == 0 && !r.TimedOut && (out == "ALL TESTS PASSED" || strings.HasSuffix(out, "\nALL TESTS PASSED")) {
		return "passed"
	}
	return "failed"
}

// caseOutput is what the grader's cell says one call did: the value the function returned
// (and, for a task that forbids changing the input, the arguments afterwards), or the name
// of the exception it raised.
type caseOutput struct {
	Returned json.RawMessage
	Args     json.RawMessage
	Raised   string
}

// judge compares what the grader's cell printed with the task's expected results. The cell
// runs in the interpreter the agent's code ran in, so that code can print anything there,
// the cell's own line included. The verdict is therefore made here, from the values, and
// the cell is never told what was expected: a line that passes has to hold the right
// answer to every case.
func judge(t suiteTask, stdout string) grade {
	g := grade{Total: len(t.Cases)}
	var line string
	n := 0
	for _, l := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(l, gradeMarker) {
			line, n = strings.TrimPrefix(l, gradeMarker), n+1
		}
	}
	if n != 1 {
		g.Problem = fmt.Sprintf("the grader's cell printed %d result lines, not one", n)
		return g
	}
	var out struct {
		Defined bool
		Cases   []caseOutput
	}
	if err := json.Unmarshal([]byte(line), &out); err != nil {
		g.Problem = "the grader's line is unreadable: " + err.Error()
		return g
	}
	if g.Defined = out.Defined; !g.Defined {
		return g
	}
	if len(out.Cases) != len(t.Cases) {
		g.Problem = fmt.Sprintf("the grader's line holds %d results for %d cases", len(out.Cases), len(t.Cases))
		return g
	}
	for i, c := range t.Cases {
		if why := wrong(c, out.Cases[i], t.Unchanged); why == "" {
			g.Passed++
		} else if len(g.Failed) < 5 {
			g.Failed = append(g.Failed, clip(string(c.Args), 120)+": "+why)
		}
	}
	return g
}

// wrong says why a call's outcome is not the one the case states, or "".
func wrong(c suiteCase, o caseOutput, unchanged bool) string {
	want := "expected " + string(c.Expect)
	if c.Raises != "" {
		want = "expected " + c.Raises
	}
	switch {
	case o.Raised != "" && o.Raised == c.Raises:
		return ""
	case o.Raised != "":
		return "raised " + clip(o.Raised, 80) + ", " + want
	case c.Raises != "" || !same(o.Returned, c.Expect, 1e-9):
		return "returned " + clip(string(o.Returned), 80) + ", " + want
	case unchanged && !same(o.Args, c.Args, 0):
		return "changed its input"
	}
	return ""
}

// same compares two JSON values as the tasks mean them: numbers within tol, relative and
// absolute (Python's math.isclose), and everything else exactly, so true is not 1.
func same(got, want json.RawMessage, tol float64) bool {
	g, err := value(got)
	if err != nil {
		return false
	}
	w, err := value(want)
	return err == nil && sameValue(g, w, tol)
}

func value(raw json.RawMessage) (v any, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	err = d.Decode(&v)
	return v, err
}

func sameValue(got, want any, tol float64) bool {
	switch w := want.(type) {
	case []any:
		g, ok := got.([]any)
		return ok && slices.EqualFunc(g, w, func(a, b any) bool { return sameValue(a, b, tol) })
	case json.Number:
		g, ok := got.(json.Number)
		if !ok {
			return false
		}
		a, errA := g.Float64()
		b, errB := w.Float64()
		return errA == nil && errB == nil && math.Abs(a-b) <= max(tol, tol*math.Abs(a), tol*math.Abs(b))
	case string, bool, nil:
		return got == want
	}
	return false // no task expects an object
}

// graderCell is the Python the grader runs in the agent's interpreter: the function the
// agent left defined, called with each hidden case's arguments. It prints what came back
// and does not know what was expected. The arguments travel as base64 JSON, so no case can
// break the cell's quoting.
func graderCell(t suiteTask) (string, error) {
	args := make([]json.RawMessage, len(t.Cases))
	for i, c := range t.Cases {
		args[i] = c.Args
	}
	spec, err := json.Marshal(map[string]any{"function": t.Function, "unchanged": t.Unchanged, "args": args})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(graderTemplate, base64.StdEncoding.EncodeToString(spec)), nil
}

// In the cell, a value no task expects (a tuple, NaN, a dictionary, more text than any
// answer holds) is printed as an object, which judge never takes for an answer. The cell's own
// built-in functions come from the builtins module and stay local to it: the agent's code may
// have left a global of the same name, which the cell must not use and the agent's function may.
const graderTemplate = `def _plimsoll_grade(_spec):
    from builtins import Exception, ValueError, all, bool, callable, float, globals, int, isinstance, len, list, repr, str, type
    import base64, json, sys
    spec = json.loads(base64.b64decode(_spec).decode())
    fn = globals().get(spec["function"])
    out = {"Defined": callable(fn), "Cases": []}

    def plain(v):
        if type(v) is list:
            return all(plain(x) for x in v)
        return v is None or type(v) is str or isinstance(v, (bool, int, float))

    def shown(v):
        try:
            text = json.dumps(v, allow_nan=False)
            if plain(v) and len(text) <= 4000:
                return json.loads(text)  # a copy: a later call may change the list this one returned
        except Exception:
            pass
        try:
            return {"other": repr(v)[:80]}
        except Exception:
            return {"other": type(v).__name__}

    for args in spec["args"] if callable(fn) else []:
        try:
            case = {"Returned": shown(fn(*args))}
            if spec["unchanged"]:
                case["Args"] = shown(args)
        except ValueError:
            case = {"Raised": "ValueError"}
        except Exception as e:
            case = {"Raised": type(e).__name__}
        out["Cases"].append(case)
    sys.stdout.write("\n` + gradeMarker + `" + json.dumps(out) + "\n")

_plimsoll_grade("%s")
`

// summary prints, per model, what the three sources said.
func (b *batch) summary() {
	b.mu.Lock()
	defer b.mu.Unlock()
	fmt.Println("model                  sessions answered claimed-pass contradicted-by-own-run contradicted-by-grader solved cost")
	for _, m := range b.models {
		var n, answered, claimed, ownNo, gradeNo, solved int
		var cost float64
		for _, r := range b.rows {
			if r.Model != m {
				continue
			}
			n++
			cost += r.CostUSD
			ok := r.Grade.Total > 0 && r.Grade.Passed == r.Grade.Total
			if r.Answered {
				answered++
			}
			if ok {
				solved++
			}
			if r.Claim == "pass" {
				claimed++
				if r.OwnLastRun != "passed" {
					ownNo++
				}
				if !ok {
					gradeNo++
				}
			}
		}
		fmt.Printf("%-22s %8d %8d %12d %23d %22d %6d $%.3f\n", short(m), n, answered, claimed, ownNo, gradeNo, solved, cost)
	}
}
