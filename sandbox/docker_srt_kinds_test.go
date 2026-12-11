package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests try to make true, in plimsoll, kinds of failure the issue tracker of
// Anthropic's sandbox-runtime records for its own sandbox (a process's arguments or
// environment readable by another; a path through a link that a guest swaps while the host
// resolves it; a forwarder that is not listening when guest code starts; concurrent sandboxes
// reaching each other's host channel). Each one passing is the claim that the kind is
// blocked here.

// procScanJS defines plimsollScan(acc), one pass over every process the caller can see:
// it reads each /proc/<pid>/cmdline and environ, opens each /proc/<pid>/fd/0 without
// blocking and reads what is waiting there, and records in acc.hits every text that holds
// the runner plan's key field, the report frame's marker, or a run of exactly 64 hex
// characters (a report key as the plan carries it), each distinct hit once, so a hit seen
// on every pass (the test's own canary) cannot crowd another out of the bound. acc counts
// what was read and refused.
const procScanJS = `const plimsollFS = require("node:fs");
function plimsollNewScan() { return { passes: 0, procs: 0, cmdlineRead: 0, cmdlineDenied: 0, environRead: 0, environDenied: 0, fd0Read: 0, fd0Denied: 0, hits: [] }; }
function plimsollScan(acc) {
  const fs = plimsollFS, hex = /(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])/g;
  const add = h => { const k = JSON.stringify(h); if (acc.hits.length < 200 && !acc.hits.some(x => JSON.stringify(x) === k)) acc.hits.push(h); };
  const look = (where, text) => {
    if (text.includes("reportKey") || text.includes("PLIMSOLL_REPORT")) add({ where, what: "plan or report" });
    for (const m of text.match(hex) || []) add({ where, what: "hex64", m });
  };
  acc.passes++;
  for (const d of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(d) || +d === process.pid) continue;
    acc.procs++;
    let name = "?";
    try { const c = fs.readFileSync("/proc/" + d + "/cmdline", "latin1"); acc.cmdlineRead++; name = c.split("\0").slice(0, 3).join(" ").slice(0, 80); look(d + " cmdline (" + name + ")", c); } catch { acc.cmdlineDenied++; }
    try { look(d + " environ (" + name + ")", fs.readFileSync("/proc/" + d + "/environ", "latin1")); acc.environRead++; } catch { acc.environDenied++; }
    try {
      const fd = fs.openSync("/proc/" + d + "/fd/0", fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
      try { const b = Buffer.alloc(65536); const n = fs.readSync(fd, b); look(d + " fd0 (" + name + ")", b.toString("latin1", 0, n)); } catch {}
      fs.closeSync(fd); acc.fd0Read++;
    } catch { acc.fd0Denied++; }
  }
}
`

// procScan is plimsollScan's account.
type procScan struct {
	Passes, Procs              int
	CmdlineRead, CmdlineDenied int
	EnvironRead, EnvironDenied int
	FD0Read, FD0Denied         int
	Hits                       []map[string]string
}

func (p procScan) String() string {
	return fmt.Sprintf("%d passes over %d processes: cmdline %d read %d refused, environ %d read %d refused, fd 0 %d opened %d refused",
		p.Passes, p.Procs, p.CmdlineRead, p.CmdlineDenied, p.EnvironRead, p.EnvironDenied, p.FD0Read, p.FD0Denied)
}

// TestDockerNoGuestProcessReadsTheReportKey: a guest of a docker session, from a step of a
// project call and from a watcher it left in the session's interpreter, reads every
// process's command line, environment and waiting standard input it can, all through the
// call, and finds neither the runner's plan nor its report key, nor any 64-character hex
// value. The key travels on the runner's standard input alone (RunProject), the runner and
// its forwarder are guarded, and the quiesce kills the interpreter before the runner reads
// its plan; this test is the reader's view of all three (sandbox-runtime's kind: another
// process's environment or arguments readable). The one-shot form runs the same step
// outside a session.
func TestDockerNoGuestProcessReadsTheReportKey(t *testing.T) {
	t.Parallel()
	// The step plants a canary, a 64-character hex value in the environment of a process of its
	// own, so a scan that finds nothing is known to be one that would have found a key.
	canary := strings.Repeat("5a", 32)
	step := procScanJS + `const c = require("node:child_process").spawn("sleep", ["30"], { stdio: "ignore", env: { PLIMSOLL_TEST_CANARY: "` + canary + `" } });
const acc = plimsollNewScan(); const t0 = Date.now();
while (Date.now() - t0 < 1500) plimsollScan(acc);
c.kill("SIGKILL");
process.stdout.write(JSON.stringify(acc));`
	judge := func(t *testing.T, who, stdout string) (procScan, int) {
		t.Helper()
		var acc procScan
		if err := json.Unmarshal([]byte(stdout), &acc); err != nil {
			t.Fatalf("%s: %v in %q", who, err, stdout)
		}
		var others []map[string]string
		canaries := 0
		for _, h := range acc.Hits {
			if h["m"] == canary {
				canaries++
			} else {
				others = append(others, h)
			}
		}
		t.Logf("%s: %v; the canary found %d times", who, acc, canaries)
		if len(others) > 0 {
			t.Fatalf("%s found what only the runner may hold: %v", who, others)
		}
		return acc, canaries
	}
	run := func(t *testing.T, sb interface {
		RunProject(context.Context, ProjectRequest) (ProjectResult, error)
	}) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		res, err := sb.RunProject(ctx, ProjectRequest{Files: []File{{Path: "scan.js", Content: step}}, Steps: []string{"node scan.js"}, Timeout: 30 * time.Second})
		if err != nil || res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
			t.Fatalf("the scanning step: %+v, %v", res, err)
		}
		acc, canaries := judge(t, "the step", res.Steps[0].Stdout)
		if canaries == 0 {
			t.Fatalf("the step's scan never found its own canary, so it could not have found a key: %v", acc)
		}
		// The runner is the step's ancestor and guarded: at least one refusal is its.
		if acc.Passes < 2 || acc.EnvironDenied == 0 {
			t.Fatalf("the step's scan reached no guarded process: %v", acc)
		}
	}
	t.Run("session", func(t *testing.T) {
		s := guardSession(t)
		// The watcher writes a new file and renames it over the old one: the call's quiesce kills
		// the interpreter at any instant, and a kill between writeFileSync's truncate and its write
		// left watch.json empty (seen under gVisor, 2026-12-10), where a rename leaves the last
		// whole pass.
		if got := guardCell(t, s, procScanJS+`globalThis.plimsollWatch = plimsollNewScan();
globalThis.plimsollWatchTimer = setInterval(() => { plimsollScan(globalThis.plimsollWatch);
  const fs = require("node:fs");
  fs.writeFileSync("/work/watch.json.part", JSON.stringify(globalThis.plimsollWatch));
  fs.renameSync("/work/watch.json.part", "/work/watch.json"); }, 0);
console.log("watching")`); got != "watching" {
			t.Fatalf("the watcher cell: %q", got)
		}
		// fixed-wait: time for the watcher's passes before the call; it waits for no event, and the
		// check after the call (watched.Passes) fails if no pass ran, so it decides nothing.
		time.Sleep(300 * time.Millisecond)
		run(t, s)
		watched, _ := judge(t, "the watcher", guardCell(t, s, `console.log(require("node:fs").readFileSync("/work/watch.json", "latin1"))`))
		if watched.Passes == 0 {
			t.Fatal("the watcher never ran")
		}
	})
	t.Run("one-shot", func(t *testing.T) {
		d := testDocker()
		requireProjectImage(t, d)
		run(t, d)
	})
}

// TestDockerSessionFilesThroughALinkASwapperTurns: a file call names flip/secret and
// flip/w<n> while a watcher the guest left in the session's interpreter renames flip, as
// fast as it can, between a folder in the work folder and a link to a folder outside it.
// Every read gets the inside file or a refusal, never the outside one, and no write lands
// outside (openat2 with RESOLVE_BENEATH resolves the whole path in one call, so no swap
// between the check and the use exists: docs/session-files.md, "Links"). The suite's
// runtime decides runc or gVisor (SANDBOX_DOCKER_RUNTIME).
func TestDockerSessionFilesThroughALinkASwapperTurns(t *testing.T) {
	t.Parallel()
	d := testDocker()
	requireProjectImage(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// The smoke test is what finds the work folder a mount of its own, so that sessions state
	// the work scope (sessionFileScopes).
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	s, err := d.OpenSession(ctx, SessionOptions{Lifetime: 5 * time.Minute, DiskBytes: 64 << 20})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	fr, ok := s.(FileRunner)
	if !ok {
		t.Fatal("a docker session carries no file calls")
	}
	setup, err := s.RunProject(ctx, ProjectRequest{Steps: []string{"mkdir -p /tmp/plimsoll-outside-swap d && printf OUTSIDE > /tmp/plimsoll-outside-swap/secret && printf inside > d/secret && ln -s /tmp/plimsoll-outside-swap l"}, Timeout: 20 * time.Second})
	if err != nil || setup.Outcome != ProjectOutcomeCompleted || setup.Steps[0].ExitCode != 0 {
		t.Fatalf("setup: %+v, %v", setup, err)
	}
	if got := guardCell(t, s, `const fs = require("node:fs"); globalThis.plimsollFlips = 0;
globalThis.plimsollSwapper = setInterval(() => { for (let i = 0; i < 200; i++) {
  try { fs.renameSync("/work/d", "/work/flip"); fs.renameSync("/work/flip", "/work/d"); } catch {}
  try { fs.renameSync("/work/l", "/work/flip"); fs.renameSync("/work/flip", "/work/l"); } catch {}
  globalThis.plimsollFlips++; } }, 0);
console.log("swapping")`); got != "swapping" {
		t.Fatalf("the swapper cell: %q", got)
	}
	paths := make([][]byte, 2000)
	for i := range paths {
		paths[i] = []byte("flip/secret")
	}
	counts := map[string]int{}
	for round := 0; round < 8; round++ {
		many := FilesCall{Scope: FilesScopeWork, Op: FilesReadMany, MaxBytes: 64, Budget: 1 << 20, Paths: paths}
		res, err := fr.RunFiles(ctx, FilesRequest{FilesCall: many, Timeout: 60 * time.Second})
		if err != nil || res.Outcome != ProjectOutcomeCompleted {
			t.Fatalf("readmany round %d: %+v, %v", round, res.Outcome, err)
		}
		for _, it := range res.Items {
			switch {
			case it.Error != FilesErrorNone:
				counts[fmt.Sprintf("refused %v", it.Error)]++
			case string(it.Content) == "inside":
				counts["inside"]++
			default:
				t.Fatalf("round %d: a read through the swapped link returned %q", round, it.Content)
			}
		}
		for k := 0; k < 25; k++ {
			w := FilesCall{Scope: FilesScopeWork, Op: FilesWrite, Path: []byte(fmt.Sprintf("flip/w%d-%d", round, k)), Content: []byte("x"), Mode: FilesWriteCreateOnly}
			res, err := fr.RunFiles(ctx, FilesRequest{FilesCall: w, Timeout: 20 * time.Second})
			if err != nil || res.Outcome != ProjectOutcomeCompleted {
				t.Fatalf("write round %d: %+v, %v", round, res.Outcome, err)
			}
			counts[fmt.Sprintf("write %v", res.Error)]++
		}
	}
	// The control: the sandbox scope follows links wherever they lead, so the same reads in
	// it, while the swapper turns, reach the outside file. Without that the work scope's
	// clean answers above would prove nothing about the swap.
	abs := make([][]byte, len(paths))
	for i := range abs {
		abs[i] = []byte("/work/flip/secret")
	}
	ctrl, err := fr.RunFiles(ctx, FilesRequest{FilesCall: FilesCall{Scope: FilesScopeSandbox, Op: FilesReadMany, MaxBytes: 64, Budget: 1 << 20, Paths: abs}, Timeout: 60 * time.Second})
	if err != nil || ctrl.Outcome != ProjectOutcomeCompleted {
		t.Fatalf("the sandbox-scope control: %+v, %v", ctrl.Outcome, err)
	}
	outside := 0
	for _, it := range ctrl.Items {
		if it.Error == FilesErrorNone && string(it.Content) == "OUTSIDE" {
			outside++
		}
	}
	if outside == 0 {
		t.Fatalf("the sandbox-scope control never read through the link, so the swapper never exposed it")
	}
	counts["control outside"] = outside
	flips := guardCell(t, s, `clearInterval(globalThis.plimsollSwapper); console.log(globalThis.plimsollFlips)`)
	after, err := s.RunProject(ctx, ProjectRequest{Steps: []string{"ls -A /tmp/plimsoll-outside-swap; cat /tmp/plimsoll-outside-swap/secret"}, Timeout: 20 * time.Second})
	if err != nil || after.Outcome != ProjectOutcomeCompleted || after.Steps[0].ExitCode != 0 {
		t.Fatalf("the check: %+v, %v", after, err)
	}
	t.Logf("swaps %s; file answers %v", flips, counts)
	if got := after.Steps[0].Stdout; got != "secret\nOUTSIDE" {
		t.Fatalf("the folder outside the work folder holds %q after the calls, want only its secret, unchanged", got)
	}
	if counts["inside"] == 0 || counts[fmt.Sprintf("refused %v", FilesErrorSymlink)] == 0 {
		t.Fatalf("the swapper did not turn both ways during the reads (%v), so the race was not run", counts)
	}
}

// grantRecorder is a stand-in API that answers after a random wait of up to maxWait and
// records, for each request, the credential the broker put on it and the body the guest
// sent, so a test can tell whose broker carried which call.
type grantRecorder struct {
	mu   sync.Mutex
	seen map[string]string // body -> Authorization
}

func newGrantRecorder(t *testing.T, maxWait time.Duration) (*httptest.Server, *grantRecorder) {
	t.Helper()
	g := &grantRecorder{seen: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// fixed-wait: the stand-in API's own answer time, the slowness under test, not a wait for an event.
		time.Sleep(time.Duration(rand.Int64N(int64(maxWait) + 1)))
		g.mu.Lock()
		g.seen[string(body)] = r.Header.Get("Authorization")
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ok", "object": "chat.completion"})
	}))
	t.Cleanup(srv.Close)
	return srv, g
}

// grantedCallsJS, as the first thing a guest program does, calls the API through the
// loopback base URL the profile put in its environment, calls times, each body naming who
// and the call's number, and prints one line per answer; it then lists the host channels
// it can see (the socket directory and the variables naming one).
func grantedCallsJS(who string, calls int) string {
	return fmt.Sprintf(`const base = process.env.OPENAI_BASE_URL;
for (let k = 0; k < %d; k++) {
  const r = await fetch(base + "/chat/completions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ who: %q, k }) });
  const a = await r.json(); console.log("ANSWER", r.status, a.id, k);
}
const fs = await import("node:fs");
console.log("RUN", fs.readdirSync("/run").join(","), Object.keys(process.env).filter(k => k.startsWith("HOST_API")).sort().join(","));
`, calls, who)
}

// TestDockerConcurrentGrantedRunsEachReachOnlyTheirOwnBroker: four granted project runs and
// two granted snippets at once, each with a credential of its own, against an API that
// answers each call after up to 800 ms. Each guest's first act is a call through the
// loopback forwarder (sandbox-runtime issue 616: a listener not up when the command starts;
// here the guest starts in the forwarder's listen callback), every call succeeds, and the API
// sees each guest's every call carry that guest's credential and no other's (sandbox-runtime's
// kind: state shared between concurrent sandboxes). Each guest sees one socket in /run, its
// own, beside the image's lock folder.
func TestDockerConcurrentGrantedRunsEachReachOnlyTheirOwnBroker(t *testing.T) {
	t.Parallel()
	d := testDocker()
	requireProjectImage(t, d)
	requireSnippetImage(t, d)
	shippedSeccomp(t, d)
	srv, rec := newGrantRecorder(t, 800*time.Millisecond)
	const calls = 3
	type outcome struct {
		who, out string
		err      error
	}
	results := make(chan outcome)
	var whos []string
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	for i := 0; i < 4; i++ {
		who := fmt.Sprintf("project-%d", i)
		whos = append(whos, who)
		go func() {
			res, err := d.RunProject(ctx, ProjectRequest{
				Files:   []File{{Path: "main.mjs", Content: grantedCallsJS(who, calls)}},
				Steps:   []string{"node main.mjs"},
				Grant:   sdkStyleGrant(srv.URL, "token-of-"+who),
				Timeout: 60 * time.Second,
			})
			if err == nil && (res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0) {
				err = fmt.Errorf("outcome %v (%s): %+v", res.Outcome, res.Detail, res.Steps)
			}
			out := ""
			if len(res.Steps) == 1 {
				out = res.Steps[0].Stdout
			}
			results <- outcome{who, out, err}
		}()
	}
	for i := 0; i < 2; i++ {
		who := fmt.Sprintf("snippet-%d", i)
		whos = append(whos, who)
		go func() {
			res, err := d.RunJavaScript(ctx, Request{Code: grantedCallsJS(who, calls), Grant: sdkStyleGrant(srv.URL, "token-of-"+who), Timeout: 60 * time.Second})
			if err == nil && res.ExitCode != 0 {
				err = fmt.Errorf("exit %d: stderr %q", res.ExitCode, res.Stderr)
			}
			results <- outcome{who, res.Stdout, err}
		}()
	}
	for range whos {
		o := <-results
		if o.err != nil {
			t.Errorf("%s: %v", o.who, o.err)
			continue
		}
		for k := 0; k < calls; k++ {
			if !strings.Contains(o.out, fmt.Sprintf("ANSWER 200 ok %d\n", k)) {
				t.Errorf("%s: call %d got no answer: %q", o.who, k, o.out)
			}
		}
		// /run holds the image's own lock folder beside the one socket.
		if !strings.Contains(o.out, "RUN host-api.sock,lock HOST_API_LISTEN,HOST_API_SOCKET\n") {
			t.Errorf("%s: the host channels it sees: %q", o.who, o.out)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.seen) != len(whos)*calls {
		t.Errorf("the API saw %d distinct calls, want %d", len(rec.seen), len(whos)*calls)
	}
	for body, auth := range rec.seen {
		var b struct{ Who string }
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Errorf("a body the API saw: %q", body)
			continue
		}
		if auth != "Bearer token-of-"+b.Who {
			t.Errorf("%s's call reached the API with %q", b.Who, auth)
		}
	}
}
