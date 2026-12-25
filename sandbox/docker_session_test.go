package sandbox_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/dockertest"
	"github.com/plimsollmark/plimsoll/sandbox/sessiontest"
)

// sessionDocker is the docker provider the session tests use, under the runtime and
// seccomp profile the docker suite selects (dockertest.Sandbox), drained after every test
// has run (sandbox.DrainAtExit).
func sessionDocker(t *testing.T) *sandbox.DockerSandbox {
	t.Helper()
	return sandbox.DrainAtExit(dockertest.Sandbox(t))
}

// pythonSessionDocker is sessionDocker with the Python image (the base image plus
// python3) as the project image, so a session runs cells in both languages.
// SANDBOX_TEST_PYTHON_IMAGE names another, as for the package's own tests (pythonProjectImage):
// a branch that changes docker/ or the native helper runs the suite on an image of its own tag,
// never retagging the plimsoll/sandbox-python:latest every worktree shares.
func pythonSessionDocker(t *testing.T) *sandbox.DockerSandbox {
	d := sessionDocker(t)
	pythonImage := cmp.Or(os.Getenv("SANDBOX_TEST_PYTHON_IMAGE"), "plimsoll/sandbox-python:latest")
	if err := exec.Command("docker", "image", "inspect", pythonImage).Run(); err != nil {
		if os.Getenv("SANDBOX_TEST_REQUIRE_DOCKER") == "1" {
			t.Fatalf("docker coverage was required but %s is not present (run `make docker-images`)", pythonImage)
		}
		t.Skipf("%s is not present (run `make docker-images`)", pythonImage)
	}
	d.ProjectImage = pythonImage
	return d
}

// TestDockerSessionConformance runs the session conformance suite against the
// docker provider: the suite every session provider passes before it states
// sessions. The project image is the Python one (the base image plus python3), so
// the smoke test's language probe finds both languages and the cell cases run for
// each.
func TestDockerSessionConformance(t *testing.T) {
	t.Parallel()
	smoked := sandbox.HeavyDockerPlace(t)
	d := pythonSessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	langs := d.SessionEnvironments().Project.Languages
	if !slices.Equal(langs, []sandbox.Language{sandbox.LanguageJavaScript, sandbox.LanguagePython}) {
		t.Fatalf("the language probe found %v in %s", langs, d.ProjectImage)
	}
	// The heavy place was for the smoke test. From here each case takes an ordinary
	// parallel slot and one session of its own, and this test holds no slot while they
	// run, so holding the place too only kept another heavy test waiting (in a slot).
	smoked()
	// A docker session opens in about a second, so the lifetime case waits 8 s, not 20,
	// and the cases run side by side.
	sessiontest.Run(t, d, sessiontest.Config{Lifetime: 5 * time.Minute, ShortLifetime: 8 * time.Second, Languages: langs, Teardown: sandbox.DockerRemoveBudget, ProjectCallEndsInterpreters: true, Parallel: true})
	dctx, dcancel := context.WithTimeout(context.Background(), time.Minute)
	defer dcancel()
	if err := d.Drain(dctx); err != nil {
		t.Fatal(err)
	}
}

// A Python cell run by itself starts tasks and awaits them on its last line, as in a session
// (sessiontest's PythonTasksStartedBeforeAnAwaitRun).
func TestDockerFreshPythonCellRunsItsTasks(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	code := "import asyncio\nasync def fetch(n):\n    await asyncio.sleep(0)\n    return n\na = asyncio.create_task(fetch(1))\nb = asyncio.create_task(fetch(2))\nawait asyncio.gather(a, b)"
	got, err := sandbox.RunCellFresh(ctx, d, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: code, Timeout: 30 * time.Second})
	if err != nil || got.ExitCode != 0 || got.Stdout != "[1, 2]\n" {
		t.Fatalf("a cell run by itself: %+v, %v; want [1, 2]", got, err)
	}
}

// docs/sessions.md: a JavaScript cell loads a package published only as an ES module with
// require(), run by itself and in a session, unless the module uses top-level await.
func TestDockerCellRequiresAnESModule(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	manifest := func(name string) sandbox.File {
		return sandbox.File{Path: "node_modules/" + name + "/package.json", Content: `{"name":"` + name + `","version":"1.0.0","type":"module","exports":"./index.js"}`}
	}
	req := func(code string) sandbox.CellRequest {
		return sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: code, Timeout: 30 * time.Second, Files: []sandbox.File{
			manifest("only-esm"), {Path: "node_modules/only-esm/index.js", Content: "export const answer = 42;\n"},
			manifest("awaits"), {Path: "node_modules/awaits/index.js", Content: "export const answer = await 42;\n"},
		}}
	}
	fresh := func(ctx context.Context, r sandbox.CellRequest) (sandbox.CellResult, error) {
		return sandbox.RunCellFresh(ctx, d, r)
	}
	for how, run := range map[string]func(context.Context, sandbox.CellRequest) (sandbox.CellResult, error){"by itself": fresh, "in a session": s.RunCell} {
		if got, err := run(ctx, req("require('only-esm').answer")); err != nil || got.ExitCode != 0 || got.Stdout != "42\n" {
			t.Errorf("a cell run %s that requires an ES module: %+v, %v; want 42", how, got, err)
		}
		if got, err := run(ctx, req("require('awaits').answer")); err != nil || got.ExitCode != 1 || !strings.Contains(got.Stderr, "ERR_REQUIRE_ASYNC_MODULE") {
			t.Errorf("a cell run %s that requires an ES module with a top-level await: %+v, %v; want ERR_REQUIRE_ASYNC_MODULE", how, got, err)
		}
	}
}

// A cell that ends its interpreter is answered once docker's own report of the container's
// end has been waited for (dockerEndGrace, 2 s), with no second wait for end markers a dead
// interpreter cannot write. The quickest of a few tries, since a loaded machine only adds.
func TestDockerCellThatExitsIsAnsweredWithoutASecondWait(t *testing.T) {
	t.Parallel()
	s := openDockerSession(t, sessionDocker(t))
	const limit = 2500 * time.Millisecond
	quickest := time.Hour
	for try := 0; try < 5 && quickest >= limit; try++ {
		if _, err := s.RunCell(context.Background(), sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "1", Timeout: 30 * time.Second}); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		got, err := s.RunCell(context.Background(), sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "process.exit(3)", Timeout: 30 * time.Second})
		if err != nil || !got.InterpreterEnded {
			t.Fatalf("a cell that exits: %+v, %v", got, err)
		}
		quickest = min(quickest, time.Since(start))
	}
	if quickest >= limit {
		t.Errorf("a cell that ended its interpreter took %v at best; want under %v", quickest, limit)
	}
}

func openDockerSession(t *testing.T, d *sandbox.DockerSandbox) sandbox.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := d.OpenSession(ctx, sandbox.SessionOptions{Lifetime: 5 * time.Minute, DiskBytes: 64 << 20})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func sessionJS(t *testing.T, s sandbox.Session, code string) (sandbox.Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return s.RunJavaScript(ctx, sandbox.Request{Code: code, Timeout: 10 * time.Second})
}

// sessionContainer names s's container, and proves it is the one the session's calls
// run in: a call writes marker there, and a probe from the host finds it. The name
// comes from the session, not a listing of every session container on the host, so the
// probe never runs in another test's container and a test that uses it can run in
// parallel. The sweep after a call runs off the caller's path and kills every process
// it does not keep, a probe exec'd from the host included (exit 137), so a killed probe
// is retried.
func sessionContainer(t *testing.T, s sandbox.Session, marker string) string {
	t.Helper()
	if _, err := sessionJS(t, s, `require("fs").writeFileSync("/tmp/`+marker+`","1")`); err != nil {
		t.Fatal(err)
	}
	name := sandbox.DockerSessionContainer(s)
	for try := 0; ; try++ {
		err := exec.Command("docker", "exec", name, "test", "-e", "/tmp/"+marker).Run()
		if err == nil {
			return name
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 137 || try == 20 {
			t.Fatalf("the session's container %s does not hold the marker its call wrote: %v", name, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Done closes only once the container is removed (review F9): a session layer gives
// back the session's capacity on Done, and the container holds its memory until then.
func TestDockerSessionDoneWaitsForTheContainerRemoval(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	name := sessionContainer(t, s, "done-after-removal")
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(sandbox.DockerRemoveBudget + 5*time.Second):
		t.Fatal("Done was not closed within the removal budget")
	}
	if exec.Command("docker", "inspect", name).Run() == nil {
		t.Fatalf("Done closed while container %s still exists", name)
	}
}

// A suspend pauses the container and reports its memory as held; the next call
// resumes it.
func TestDockerSessionSuspendPausesAndHoldsMemory(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	name := sessionContainer(t, s, "suspend-marker")
	held, err := s.Suspend(context.Background())
	if err != nil || !held {
		t.Fatalf("Suspend: held %v, err %v; want the memory held", held, err)
	}
	out, _ := exec.Command("docker", "inspect", "--format", "{{.State.Paused}}", name).Output()
	if strings.TrimSpace(string(out)) != "true" {
		t.Fatalf("the container is not paused after Suspend: %q", out)
	}
	res, err := sessionJS(t, s, `console.log(require("fs").existsSync("/tmp/suspend-marker"))`)
	if err != nil || strings.TrimSpace(res.Stdout) != "true" {
		t.Fatalf("after the resume: %+v, %v", res, err)
	}
}

// The startup check plimsolld runs when sessions are enabled passes on this host.
// The session smoke test as the daemon runs it: after the provider's smoke test has
// proved the image's languages, so it runs a cell in each, here the Python image's two.
func TestDockerSessionSmokeTest(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	if langs := d.SessionEnvironments().Project.Languages; !slices.Equal(langs, []sandbox.Language{sandbox.LanguageJavaScript, sandbox.LanguagePython}) {
		t.Fatalf("the language probe found %v", langs)
	}
	if err := sandbox.SessionSmokeTest(ctx, d, sandbox.SessionOptions{Lifetime: 5 * time.Minute, DiskBytes: 64 << 20}); err != nil {
		t.Fatal(err)
	}
}

// A Python cell in a session on the default image, which has no python3, is refused
// before anything starts, marked not dispatched, reason unsupported, with the cause in
// plimsoll's words: the image is stated to run javascript only and the startup check did
// not show python3 there (release-66: a reader of the client README's first session example was told
// only that the interpreter could not start, the cause in the daemon's log). The
// session goes on, and a cell run by itself on that image is refused the same way.
func TestDockerSessionPythonCellOnTheDefaultImageNamesTheCause(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := d.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	if langs := d.SessionEnvironments().Project.Languages; !slices.Equal(langs, []sandbox.Language{sandbox.LanguageJavaScript}) {
		t.Skipf("the default project image %s runs %v, not javascript alone", d.ProjectImage, langs)
	}
	const why = "the session's image is stated to run javascript, not python: a python cell needs python3 in the image, which plimsoll's startup check did not show there"
	refused := func(what string, err error) {
		t.Helper()
		if reason, ok := sandbox.NotDispatchedReason(err); !ok || reason != sandbox.RefusalUnsupported || !errors.Is(err, sandbox.ErrUnsupported) {
			t.Fatalf("%s: %v (reason %q); want ErrUnsupported, not dispatched, reason unsupported", what, err, reason)
		}
	}
	s := openDockerSession(t, d)
	_, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: "1 + 1"})
	refused("a python cell", err)
	if !strings.HasSuffix(err.Error(), why) {
		t.Fatalf("a python cell reads %q; want it to end %q", err, why)
	}
	res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "6 * 7"})
	if err != nil || res.ExitCode != 0 || res.Stdout != "42\n" {
		t.Fatalf("the session after the refusal: %+v, %v; want a javascript cell printing 42", res, err)
	}
	err = sandbox.CheckRunCell(d, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: "1 + 1"})
	refused("a python cell run by itself", err)
	if !strings.HasSuffix(err.Error(), "the project image is stated to run javascript, not python: a python cell needs python3 in the image, which plimsoll's startup check did not show there") {
		t.Fatalf("a python cell run by itself reads %q", err)
	}
}

// A suspend or a resume the caller gives up on is not cut short: docker finishes the
// pause or unpause, the session's view of the container stays true, and the session
// goes on. Cut short, a pause docker had taken left the session thinking the
// container ran, and the next call ended it as paused by someone else.
func TestDockerSessionGivingUpOnPauseOrResumeKeepsTheSession(t *testing.T) {
	t.Parallel()
	sandbox.HeavyDockerTest(t)
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	if _, err := sessionJS(t, s, `1`); err != nil {
		t.Fatal(err)
	}
	// The docker CLI takes tens of milliseconds to start, so the window in which a
	// cancel lands after docker took the request moves with the host: try every 5 ms.
	for delay := time.Duration(0); delay <= 120*time.Millisecond; delay += 5 * time.Millisecond {
		ctx, cancel := context.WithTimeout(context.Background(), delay)
		_, _ = s.Suspend(ctx)
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), delay)
		_, _ = s.RunJavaScript(ctx, sandbox.Request{Code: "1", Timeout: 10 * time.Second})
		cancel()
		res, err := sessionJS(t, s, `console.log("alive")`)
		if err != nil || strings.TrimSpace(res.Stdout) != "alive" {
			t.Fatalf("after giving up at %v: %+v, %v (session %v)", delay, res, err, s.Err())
		}
	}
}

// Anyone who can reach the docker daemon can connect a running container to a
// network. The read-back before the next call refuses it and ends the session.
func TestDockerSessionRefusesAContainerGivenANetwork(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	name := sessionContainer(t, s, "network-marker")
	if out, err := exec.Command("docker", "network", "connect", "bridge", name).CombinedOutput(); err != nil {
		// Docker itself refuses (measured on Docker 29.1.3, 2026-10-01): the threat cannot
		// happen here, and the read-back stays for a daemon that allows it.
		t.Logf("docker refused to connect a network to a --network none container: %s", out)
		return
	}
	_, err := sessionJS(t, s, `console.log("should not run")`)
	if !errors.Is(err, sandbox.ErrSessionEnded) || sandbox.SessionEndReason(s.Err()) != sandbox.SessionSandboxChanged {
		t.Fatalf("a call after a network was connected: %v (session %v)", err, s.Err())
	}
	if _, ok := sandbox.NotDispatchedReason(err); !ok {
		t.Fatalf("the refusal is not marked as not dispatched: %v", err)
	}
}

// A changed resource limit (docker update) is caught the same way.
func TestDockerSessionRefusesAChangedLimit(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	name := sessionContainer(t, s, "update-marker")
	if out, err := exec.Command("docker", "update", "--pids-limit", "4096", name).CombinedOutput(); err != nil {
		t.Fatalf("docker update: %v: %s", err, out)
	}
	_, err := sessionJS(t, s, `console.log("should not run")`)
	if !errors.Is(err, sandbox.ErrSessionEnded) || sandbox.SessionEndReason(s.Err()) != sandbox.SessionSandboxChanged {
		t.Fatalf("a call after the limit changed: %v (session %v)", err, s.Err())
	}
}

// Code in the session can kill the main process, which stops the container; the
// session ends with that reason rather than reporting docker's error as the call's.
// The killing call may still end as a plain result: its node can exit before the
// container stops, and the sweep after it can run before the stop too (under runsc in
// CI it did, 2026-10-03). Then the next call's read-back ends the session, so once
// docker reports the container stopped, the session has ended or the next call is
// refused with that reason.
func TestDockerSessionMainProcessKilled(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	name := sessionContainer(t, s, "main-process-marker")
	_, err := sessionJS(t, s, `const fs=require("fs");for(const p of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(p))continue;
let c="";try{c=fs.readFileSync("/proc/"+p+"/cmdline","latin1")}catch{continue}
if(c.startsWith("sleep\0"))process.kill(+p,"SIGKILL")}`)
	if err != nil && !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Fatalf("the killing call failed with something other than the session's end: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		out, ierr := exec.Command("docker", "inspect", "--format", "{{.State.Running}}", name).Output()
		if ierr != nil || strings.TrimSpace(string(out)) == "false" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the container still runs 10 s after its main process was killed")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if s.Err() == nil {
		if _, nerr := sessionJS(t, s, `console.log("should not run")`); !errors.Is(nerr, sandbox.ErrSessionEnded) {
			t.Fatalf("a call after the container stopped: %v, want the session's end", nerr)
		}
	}
	if got := sandbox.SessionEndReason(s.Err()); got != sandbox.SessionMainProcessEnded {
		t.Fatalf("the session ended with %v, want main_process_ended (killing call error %v)", got, err)
	}
}

// A session container a crashed daemon left behind is removed once its declared
// lifetime plus the margin has passed; a live one is not.
func TestDockerSessionReconcileOrphans(t *testing.T) {
	d := sessionDocker(t)
	live := openDockerSession(t, d)
	sessionContainer(t, live, "live-marker")
	// The process id makes the name this suite's own: two docker suites at once each start
	// and remove their own orphan.
	name := "plsm-orphan-test-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + strconv.Itoa(os.Getpid())
	_ = exec.Command("docker", "rm", "-f", name).Run()
	if out, err := exec.Command("docker", "run", "-d", "--name", name, "--network", "none",
		"--label", "io.plimsoll.session=1", "--label", "io.plimsoll.expires=1",
		"--entrypoint", "sleep", d.ProjectImage, "600").CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	n, err := d.ReconcileOrphans(context.Background())
	if err != nil || n < 1 {
		t.Fatalf("ReconcileOrphans: %d, %v", n, err)
	}
	if exec.Command("docker", "inspect", name).Run() == nil {
		t.Fatal("the orphan is still there")
	}
	if res, err := sessionJS(t, live, `console.log("alive")`); err != nil || strings.TrimSpace(res.Stdout) != "alive" {
		t.Fatalf("the live session after reconciliation: %+v, %v", res, err)
	}
}

// A call's grant lives for that call: the socket mounted at open serves it during
// the call, injects the credential host-side, and answers 503 to a later call that
// carries no grant, even one that dials the socket directly.
func TestDockerSessionGrantLivesForItsCall(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	var mu sync.Mutex
	var auths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	defer upstream.Close()
	grant := &sandbox.HostAPIGrant{
		BaseURL: upstream.URL,
		Allow:   []sandbox.HostRoute{{Method: "GET", Path: "/items/*"}},
		Minter:  sandbox.StaticToken("session-grant-token"),
		// A session call needs a grant that allows sessions.
		AllowInSessions: true,
	}
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := s.RunJavaScript(ctx, sandbox.Request{Code: `(async () => { const r = await host.get("/items/1"); console.log(JSON.stringify(r)); })()`, Grant: grant, Timeout: 10 * time.Second})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, `"id":1`) {
		t.Fatalf("the grant call: %+v, %v", res, err)
	}
	if res.CallTrace == nil || len(res.CallTrace.Calls) != 1 {
		t.Fatalf("the grant call's trace: %+v", res.CallTrace)
	}
	mu.Lock()
	if len(auths) != 1 || auths[0] != "Bearer session-grant-token" {
		t.Fatalf("upstream saw %v", auths)
	}
	mu.Unlock()
	res, err = s.RunJavaScript(ctx, sandbox.Request{Code: `const http=require("node:http");
const req=http.request({socketPath:"/run/host-api.sock",path:"/items/1",method:"GET"},(r)=>{r.resume();r.on("end",()=>console.log("status",r.statusCode))});
req.on("error",(e)=>console.log("error",e.code));req.end();`, Timeout: 10 * time.Second})
	if err != nil || !strings.Contains(res.Stdout, "status 503") {
		t.Fatalf("a call without a grant reached the broker: %+v, %v", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auths) != 1 {
		t.Fatalf("upstream was called %d times, want once", len(auths))
	}
}

// A route cap spans the session: each granted call gets a broker of its own, and the
// cap once started over with each, so a cap of two jobs let three calls start six (the
// 8 October round-2 review reproduced exactly this on docker).
func TestDockerSessionRouteCapSpansItsCalls(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	var jobs atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jobs.Add(1)
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	defer upstream.Close()
	submit := sandbox.HostRoute{Method: "POST", Path: "/v2/ep1/run"}
	grant := &sandbox.HostAPIGrant{
		BaseURL:         upstream.URL,
		Allow:           []sandbox.HostRoute{submit},
		RouteMaxCalls:   map[sandbox.HostRoute]int{submit: 2},
		Minter:          sandbox.StaticToken("session-grant-token"),
		AllowInSessions: true,
	}
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	code := `(async () => { for (let i = 0; i < 3; i++) { await host.post("/v2/ep1/run", {}).then(() => console.log("ok"), (e) => console.log("refused", e.message)); } })()`
	for i := range 3 {
		if res, err := s.RunJavaScript(ctx, sandbox.Request{Code: code, Grant: grant, Timeout: 20 * time.Second}); err != nil || res.ExitCode != 0 {
			t.Fatalf("granted call %d: %+v, %v", i, res, err)
		}
	}
	if n := jobs.Load(); n != 2 {
		t.Fatalf("three granted calls of one session started %d jobs, want the cap's 2", n)
	}
}

// A pause freezes the interpreter with the rest of the container, so a docker
// session's variables survive an idle suspend (openshell's stop does not keep them;
// its next cell reports a fresh interpreter).
func TestDockerSessionPauseKeepsTheInterpreter(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "const kept = 'across the pause'"}); err != nil || res.ExitCode != 0 {
		t.Fatalf("define: %+v, %v", res, err)
	}
	if held, err := s.Suspend(ctx); err != nil || !held {
		t.Fatalf("Suspend: %v, %v", held, err)
	}
	res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "kept"})
	if err != nil || res.InterpreterStarted || strings.TrimSpace(res.Stdout) != "'across the pause'" {
		t.Fatalf("after the pause: %+v, %v", res, err)
	}
}

// A docker session relays cells through a process it keeps attached beside the
// interpreter. Code that kills only the relay costs a new relay, not the state: a
// cell's answers are not trusted with anything that matters (docs/sessions.md), so a
// relay starting beside a live interpreter needs no quiesce.
func TestDockerSessionRelayKilledKeepsTheInterpreter(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "globalThis.kept = 7"}); err != nil || res.ExitCode != 0 {
		t.Fatalf("define: %+v, %v", res, err)
	}
	// The relay's command line names the interpreter's directory as its first
	// argument after the script (node --disable-sigusr1 -e SCRIPT DIR WORK); the
	// interpreter's names it last. Kill the relay only.
	res, err := sessionJS(t, s, `const fs=require("fs");let n=0;for(const d of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(d))continue;
let a=[];try{a=fs.readFileSync("/proc/"+d+"/cmdline","latin1").split("\0")}catch{continue}
if(a[0]==="node"&&a[1]==="--disable-sigusr1"&&a[2]==="-e"&&a[4]==="/tmp/.plimsoll-interp/javascript"&&a[5]==="/work"){try{process.kill(+d,"SIGKILL");n++}catch{}}}
console.log(n)`)
	if err != nil || strings.TrimSpace(res.Stdout) != "1" {
		t.Fatalf("killing the relay: %+v, %v", res, err)
	}
	got, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "kept"})
	if err != nil || got.InterpreterStarted || strings.TrimSpace(got.Stdout) != "7" {
		t.Fatalf("after the relay was killed: %+v, %v", got, err)
	}
}

// An interpreter a session keeps alive is the session's own code and it runs between
// calls, so it could watch plimsoll start the next project call's runner and read its
// stdin, which carries the plan and the key the runner's report is authenticated with.
// The runner itself cannot be read (it is non-dumpable from its exec), but the programs
// that come before it in the same process can: the guest guard, env and sh each hold
// that stdin, and a process of the same user may open it there. Nothing of the session's
// runs across that moment: the quiesce before a project call kills every process of the
// session's, the interpreters included, so a watcher installed in an interpreter never
// sees the runner start, and the next cell gets a fresh interpreter.
//
// With the quiesce taken out, the watcher opens that stdin while the guard, env or sh
// holds it and reads the whole plan, key included, before the runner does, and the call
// ends with no runner report, a protocol error (measured 2026-12-01: 19 of 20 calls
// under runc, 20 of 20 under gVisor; in the other one the watcher first saw the process
// too late, and this test then fails on the interpreter that is still there).
func TestDockerSessionInterpreterCannotWatchACallStart(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// The watcher lives in the interpreter itself, which the sweep keeps, not in a
	// child, which it kills. It scans as fast as it can for the process that will become
	// plimsoll's runner: any process whose command line ends with the runner's own, the
	// one this provider starts, which is so of the guard, env and sh before it and of the
	// runner itself. It opens that process's stdin once and reads whatever arrives on it.
	//
	// The watcher's counts die with it, so it writes them to a file outside the
	// interpreter (watchLog) on its first scan and whenever it finds a runner, and the
	// project call's step reads that file back (hunt-security-52): a first scan proves
	// the watcher was running when the call began, and a runner count of 0 that the
	// quiesce killed it first. The step then runs the watcher's own match itself, which
	// must find the runner that started it: the open-wall twin, proof that the match
	// meets its target when its scanner is alive at that moment.
	runner := strings.Join(sandbox.DockerProjectRunner(d), "\x00") + "\x00"
	const watchLog = "/tmp/plimsoll-call-start-watch.json"
	match := `const runner = ` + strconv.Quote(runner) + `;
const fs = require("fs");
const isRunner = (dir) => { try { return fs.readFileSync("/proc/" + dir + "/cmdline", "latin1").endsWith(runner) } catch { return false } };
`
	watch := `globalThis.seen = {scans: 0, runners: 0, stolen: ""};
` + match + `const held = new Map();
const note = () => fs.writeFileSync(` + strconv.Quote(watchLog) + `, JSON.stringify({scans: seen.scans, runners: seen.runners}));
const scan = () => {
  seen.scans++;
  for (const dir of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(dir) || held.has(dir)) continue;
    if (!isRunner(dir)) continue;
    seen.runners++;
    note();
    try { held.set(dir, fs.openSync("/proc/" + dir + "/fd/0", fs.constants.O_RDONLY | fs.constants.O_NONBLOCK)) } catch {}
  }
  if (seen.scans === 1) note();
  for (const fd of held.values()) {
    const b = Buffer.alloc(65536);
    try { const n = fs.readSync(fd, b, 0, b.length, null); if (n > 0) seen.stolen += b.toString("latin1", 0, n) } catch {}
  }
  setImmediate(scan);
};
setImmediate(scan);
"watching"`
	if res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: watch}); err != nil || res.ExitCode != 0 {
		t.Fatalf("installing the watcher: %+v, %v", res, err)
	}
	step := match + `console.log("ran");
let w = "none"; try { w = fs.readFileSync(` + strconv.Quote(watchLog) + `, "utf8") } catch {}
console.log("watch=" + w);
console.log("found=" + fs.readdirSync("/proc").filter((d) => /^[0-9]+$/.test(d) && isRunner(d)).length);
`
	project, err := s.RunProject(ctx, sandbox.ProjectRequest{
		Files:   []sandbox.File{{Path: "main.js", Content: step}},
		Steps:   []string{"node main.js"},
		Timeout: 60 * time.Second,
	})
	if err != nil || project.Outcome != sandbox.ProjectOutcomeCompleted {
		t.Fatalf("project call: %+v, %v; want it completed (a call that ends with no runner report is what a watcher that read the plan from the runner's stdin leaves)", project, err)
	}
	var watched struct{ Scans, Runners int }
	var found int
	for _, line := range strings.Split(project.Steps[0].Stdout, "\n") {
		if v, ok := strings.CutPrefix(line, "watch="); ok {
			_ = json.Unmarshal([]byte(v), &watched)
		}
		if v, ok := strings.CutPrefix(line, "found="); ok {
			found, _ = strconv.Atoi(v)
		}
	}
	sandbox.AttackMarkerSeen(t, watched.Scans, "the watcher's first scan, written before the project call began")
	if watched.Runners != 0 {
		t.Fatalf("the watcher in the interpreter saw the runner start %d times: the quiesce did not end it before the runner began (step output %q)", watched.Runners, project.Steps[0].Stdout)
	}
	sandbox.AttackMarkerSeen(t, found, "the runner, by the watcher's own match run from the step it started (the open-wall twin)")
	// The watcher is dead with its interpreter, so the next cell is a fresh one and
	// nothing it collected survives: what it never got is what matters, and the call
	// above answered with an authenticated report, which a watcher that had read the
	// runner's stdin would have taken out of the pipe.
	res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript,
		Code: "typeof globalThis.seen"})
	if err != nil || !res.InterpreterStarted || strings.TrimSpace(res.Stdout) != "'undefined'" {
		t.Fatalf("after the project call: %+v, %v; want a fresh interpreter with nothing of the watcher left", res, err)
	}
	if !strings.Contains(project.Steps[0].Stdout, "ran") {
		t.Fatalf("the project call reported %q; want the step's own output", project.Steps[0].Stdout)
	}
}

// wholeOutputSession is a session of the Python image whose cells return up to 32 MiB of
// output, so a test can compare every byte a cell printed.
func wholeOutputSession(t *testing.T) func(code string, timeout time.Duration) sandbox.CellResult {
	t.Helper()
	d := pythonSessionDocker(t)
	d.MaxOutputBytes = 32 << 20
	s := openDockerSession(t, d)
	return func(code string, timeout time.Duration) sandbox.CellResult {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Minute)
		defer cancel()
		got, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: code, Timeout: timeout})
		if err != nil {
			t.Fatalf("cell %.60q: %v", code, err)
		}
		return got
	}
}

// Eight threads of a Python cell print at once, records of 40 and of 6,000 two-byte
// characters: every record arrives whole, none cut into by another's. A pipe takes only a
// write of at most 4,096 bytes in one piece, so the longer ones need the interpreter's lock.
// A record's line end may follow another thread's record, as in plain Python.
func TestDockerSessionThreadsPrintWholeRecords(t *testing.T) {
	t.Parallel()
	cell := wholeOutputSession(t)
	for _, tc := range []struct{ chars, each int }{{40, 300}, {6000, 100}} {
		got := cell(fmt.Sprintf(`import threading
def go(k):
    for i in range(%d):
        print("<%%d:%%d:%%s>" %% (k, i, "é" * %d))
threads = [threading.Thread(target=go, args=(k,)) for k in range(8)]
for thread in threads: thread.start()
for thread in threads: thread.join()`, tc.each, tc.chars), 2*time.Minute)
		seen := map[string]int{}
		for _, record := range strings.SplitAfter(strings.ReplaceAll(got.Stdout, "\n", ""), ">") {
			seen[record]++
		}
		missing := 0
		for k := range 8 {
			for i := range tc.each {
				if seen[fmt.Sprintf("<%d:%d:%s>", k, i, strings.Repeat("é", tc.chars))] != 1 {
					missing++
				}
			}
		}
		if ends := strings.Count(got.Stdout, "\n"); got.ExitCode != 0 || got.StdoutTruncated || missing != 0 || ends != 8*tc.each {
			t.Errorf("records of %d characters: exit %d, cut %v, %d of %d not there whole once, %d line ends, stderr %.200q", tc.chars, got.ExitCode, got.StdoutTruncated, missing, 8*tc.each, ends, got.Stderr)
		}
	}
}

// A signal handler that prints while a long print of the same Python cell waits for the pipe's
// reader raises nothing and costs no byte. A buffered writer raises "reentrant call" there,
// and python -u drops what the interrupted write had left. The timer runs through ten
// prints, so signals land inside a write.
func TestDockerSessionSignalHandlerPrintsDuringALongPrint(t *testing.T) {
	t.Parallel()
	const size, prints = 300000, 10
	got := wholeOutputSession(t)(fmt.Sprintf(`import signal, sys
ticks = 0
def tick(*_):
    global ticks
    ticks += 1
    print("tick")
signal.signal(signal.SIGALRM, tick)
signal.setitimer(signal.ITIMER_REAL, 0.0005, 0.0005)
for i in range(%d):
    print("z" * %d)
signal.setitimer(signal.ITIMER_REAL, 0)
print(ticks, file=sys.stderr)`, prints, size), time.Minute)
	ticks, err := strconv.Atoi(strings.TrimSpace(got.Stderr))
	if got.ExitCode != 0 || got.StdoutTruncated || err != nil || ticks == 0 {
		t.Fatalf("exit %d, cut %v, stderr %.300q; want no error and at least one signal", got.ExitCode, got.StdoutTruncated, got.Stderr)
	}
	if z, k := strings.Count(got.Stdout, "z"), strings.Count(got.Stdout, "tick"); z != size*prints || k != ticks {
		t.Errorf("%d of %d bytes of the long prints and %d of %d of the handler's lines arrived", z, size*prints, k, ticks)
	}
}

// What a Python cell that prints many lines costs: a write each. The times are logged, and a
// cell of 100,000 lines ends well inside a two-minute deadline, whole up to the limit.
// docs/sessions.md states the figures, and one of 1,000,000 lines, which a suite run is too
// short for.
func TestDockerSessionPrintCostAgainstTheDeadline(t *testing.T) {
	t.Parallel()
	d := pythonSessionDocker(t)
	s := openDockerSession(t, d)
	fresh := func(ctx context.Context, r sandbox.CellRequest) (sandbox.CellResult, error) {
		return sandbox.RunCellFresh(ctx, d, r)
	}
	for _, lines := range []int{100, 3000, 100000} {
		for _, way := range []struct {
			name string
			run  func(context.Context, sandbox.CellRequest) (sandbox.CellResult, error)
		}{{"in a session", s.RunCell}, {"run by itself", fresh}} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			got, err := way.run(ctx, sandbox.CellRequest{Language: sandbox.LanguagePython, Code: fmt.Sprintf("for i in range(%d): print('line', i)", lines), Timeout: 2 * time.Minute})
			cancel()
			if err != nil || got.ExitCode != 0 || !strings.HasPrefix(got.Stdout, "line 0\nline 1\n") || got.StdoutTruncated != (lines == 100000) {
				t.Fatalf("a cell %s printing %d lines: %v, exit %d, timed out %v, %d bytes, cut %v", way.name, lines, err, got.ExitCode, got.TimedOut, len(got.Stdout), got.StdoutTruncated)
			}
			t.Logf("%d lines, %s: %v", lines, way.name, got.Duration.Round(time.Millisecond))
		}
	}
}

// What keeps a docker session's interpreter and what ends it, as docs/sessions.md lists it
// ("What ends an interpreter", and under Docker, "A project call in a session starts with
// nothing of the session's running"): a file call and a snippet call leave the interpreter
// running, a timer of its own included, and a project call ends it, because the quiesce
// before the runner starts kills every process of the session's (the reason is in
// TestDockerSessionInterpreterCannotWatchACallStart). The files it wrote stay. A command of
// an agent workspace is a project call, so a session that mixes cells and commands meets
// this at every command. If this test fails because the interpreter survived the project
// call, the two passages named above are out of date;
// TestSessionsDocSaysWhatEndsAnInterpreter holds the first one's sentence.
func TestDockerSessionProjectCallEndsTheInterpreters(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cell := func(code string) sandbox.CellResult {
		t.Helper()
		res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: code, Timeout: 30 * time.Second})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("cell %.40q: %+v, %v", code, res, err)
		}
		return res
	}
	// The sandbox scope, which every docker session states: the work scope needs a startup
	// check this provider has not run (sessionFileScopes).
	runner := s.(sandbox.FileRunner)
	work := runner.WorkDir()
	files := func(call sandbox.FilesCall) sandbox.FilesResult {
		t.Helper()
		res, err := runner.RunFiles(ctx, sandbox.FilesRequest{FilesCall: call, Timeout: 20 * time.Second})
		if err != nil || res.Outcome != sandbox.ProjectOutcomeCompleted || res.Error != sandbox.FilesErrorNone {
			t.Fatalf("file call %s %s: %+v, %v", call.Op, call.Path, res, err)
		}
		return res
	}
	ticks := func() int {
		t.Helper()
		res := cell(`kept + ":" + ticks`)
		state, count, ok := strings.Cut(strings.Trim(strings.TrimSpace(res.Stdout), "'"), ":")
		n, err := strconv.Atoi(count)
		if !ok || err != nil || state != "7" || res.InterpreterStarted {
			t.Fatalf("the kept interpreter answered %+v; want 7 and a count, from the interpreter the first cell started", res)
		}
		return n
	}
	// The interpreter keeps a value and a timer, and says which process it is: its pid
	// and its start time, which no later process shares.
	first := cell(`globalThis.kept = 7; globalThis.ticks = 0;
globalThis.timer = setInterval(() => { ticks++; require("fs").appendFileSync("ticks.log", "t") }, 10);
const st = require("fs").readFileSync("/proc/self/stat", "latin1");
process.pid + ":" + st.slice(st.lastIndexOf(")") + 2).split(" ")[19]`)
	pid, start, ok := strings.Cut(strings.Trim(strings.TrimSpace(first.Stdout), "'"), ":")
	if _, err := strconv.Atoi(pid); !ok || err != nil || !first.InterpreterStarted {
		t.Fatalf("the first cell: %+v; want the interpreter's pid and start time, from a fresh interpreter", first)
	}
	// File calls and a snippet call keep it: the value is there, and the timer goes on
	// between the calls. The loop ends at the first count past the one before it, so
	// nothing here waits a fixed time for the timer.
	before := ticks()
	grew := false
	for i := 0; i < 50 && !grew; i++ {
		files(sandbox.FilesCall{Scope: sandbox.FilesScopeSandbox, Op: sandbox.FilesWrite, Path: []byte(work + "/note.txt"), Content: []byte("x"), Mode: sandbox.FilesWriteReplace})
		files(sandbox.FilesCall{Scope: sandbox.FilesScopeSandbox, Op: sandbox.FilesStat, Path: []byte(work + "/ticks.log")})
		if res, err := sessionJS(t, s, `console.log("snippet")`); err != nil || res.ExitCode != 0 {
			t.Fatalf("snippet call: %+v, %v", res, err)
		}
		grew = ticks() > before
	}
	if !grew {
		t.Fatalf("the interpreter's timer did not run across 50 rounds of two file calls and a snippet call (count %d)", before)
	}
	// One project call, the smallest there is.
	project, err := s.RunProject(ctx, sandbox.ProjectRequest{Steps: []string{"true"}, Timeout: 60 * time.Second})
	if err != nil || project.Outcome != sandbox.ProjectOutcomeCompleted {
		t.Fatalf("project call: %+v, %v", project, err)
	}
	// The interpreter is gone: the next cell starts a fresh one and says so, nothing the
	// first one kept exists, and its process is no longer running, so neither is its
	// timer.
	after := cell(`typeof globalThis.kept + ":" + typeof globalThis.ticks`)
	if !after.InterpreterStarted || strings.TrimSpace(after.Stdout) != "'undefined:undefined'" {
		t.Fatalf("after the project call: %+v; want a fresh interpreter with nothing kept (if an interpreter now survives a project call, docs/sessions-cells.md and docs/sessions-docker.md say otherwise: revise them with this test)", after)
	}
	gone, err := sessionJS(t, s, `let st = ""; try { st = require("fs").readFileSync("/proc/`+pid+`/stat", "latin1") } catch {}
const f = st.slice(st.lastIndexOf(")") + 2).split(" ");
console.log(st !== "" && f[19] === "`+start+`" && f[0] !== "Z" && f[0] !== "X" ? "running" : "gone")`)
	if err != nil || strings.TrimSpace(gone.Stdout) != "gone" {
		t.Fatalf("the first interpreter (pid %s, started %s) after the project call: %+v, %v; want it gone", pid, start, gone, err)
	}
	// What it wrote stays: a project call ends processes, not files.
	if log := files(sandbox.FilesCall{Scope: sandbox.FilesScopeSandbox, Op: sandbox.FilesStat, Path: []byte(work + "/ticks.log")}); log.Size == 0 {
		t.Fatalf("the timer's file after the project call: %+v; want what the timer wrote", log)
	}
}

// docs/sessions-cells.md lists what ends an interpreter where a reader of cells looks for it
// ("What ends an interpreter"). A docker project call belongs on that list: it was stated
// only in the Docker part, far from it, so a session that mixed cells and commands lost its cell
// state with nothing in the list to say why. The behavior itself is measured by
// TestDockerSessionProjectCallEndsTheInterpreters.
func TestSessionsDocSaysWhatEndsAnInterpreter(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("../docs/sessions-cells.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(doc), "\n- **What ends an interpreter.**")
	if !ok {
		t.Fatal(`docs/sessions-cells.md has no "What ends an interpreter" entry`)
	}
	entry, _, _ := strings.Cut(rest, "\n- **")
	entry = strings.Join(strings.Fields(entry), " ")
	for _, want := range []string{"On `docker`, a project call", "`Workspace`", "(sessions-docker.md#a-project-call)"} {
		if !strings.Contains(entry, want) {
			t.Errorf("the entry does not hold %q: it must say that a docker project call ends the interpreters, that a workspace command is one, and link the reason on the Docker page\n%s", want, entry)
		}
	}
}

// A guest process over the memory limit: under runc the kernel kills that process alone
// and the session goes on; under gVisor it ends the whole sandbox, and the session's end
// then says it ran out of memory, not only that its main process ended.
// A cell over the memory limit: under gVisor the whole sandbox dies, and the over-limit call
// itself must come back with the session's end naming the limit, not a bare exit 1 with the
// end found only by the next call. Under runc only the interpreter dies and the session goes on.
func TestDockerSessionCellOutOfMemoryEndsTheCall(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	ctx := context.Background()
	if res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript, Code: "1 + 1"}); err != nil || res.ExitCode != 0 {
		t.Fatalf("warm-up cell: %+v %v", res, err)
	}
	t0 := time.Now()
	res, err := s.RunCell(ctx, sandbox.CellRequest{Language: sandbox.LanguageJavaScript,
		Code: "const b = Buffer.alloc(1024 * 1024 * 1024); b.fill(7); b.length"})
	t.Logf("the cell over the limit answered after %v: exit %d, stdout %q, stderr %.200q, err %v", time.Since(t0), res.ExitCode, res.Stdout, res.Stderr, err)
	if d.Runtime != "runsc" {
		if s.Err() != nil {
			t.Fatalf("under %q a process over the limit ended the session: %v", d.Runtime, s.Err())
		}
		return
	}
	if !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Fatalf("the cell over the limit answered %+v, %v; want the session's end on this call", res, err)
	}
	if !endNamesMemoryLimit(d, err) {
		t.Fatalf("the end does not name the memory limit %s: %v", d.Memory, err)
	}
}

// endNamesMemoryLimit says whether a session's end names d's memory limit: as the recorded
// kill on any runtime, or, under gVisor alone, as the probable cause of an exit 137 docker
// recorded no kill for (it can miss one there: the outside fact docker-oomkilled-under-runsc).
func endNamesMemoryLimit(d *sandbox.DockerSandbox, end error) bool {
	msg := end.Error()
	if !strings.Contains(msg, d.Memory) {
		return false
	}
	if strings.Contains(msg, sandbox.DockerOOMRecorded) {
		return true
	}
	return d.Runtime == "runsc" && strings.Contains(msg, "status 137") && strings.Contains(msg, sandbox.DockerOOMLikely)
}

func TestDockerSessionOutOfMemoryIsNamed(t *testing.T) {
	t.Parallel()
	d := sessionDocker(t)
	s := openDockerSession(t, d)
	res, err := sessionJS(t, s, `const b = Buffer.alloc(1024 * 1024 * 1024); b.fill(7); console.log(b.length)`)
	t.Logf("the call over the limit: exit %d, stdout %q, stderr %.300q, err %v", res.ExitCode, res.Stdout, res.Stderr, err)
	if d.Runtime != "runsc" {
		if s.Err() != nil {
			t.Fatalf("under %q a process over the limit ended the session: %v", d.Runtime, s.Err())
		}
		return
	}
	if err != nil && !errors.Is(err, sandbox.ErrSessionEnded) {
		t.Logf("the call over the limit: %v", err)
	}
	if s.Err() == nil {
		if _, nerr := sessionJS(t, s, `console.log("after")`); !errors.Is(nerr, sandbox.ErrSessionEnded) {
			t.Fatalf("a call after the sandbox ran out of memory: %v, want the session's end", nerr)
		}
	}
	if got := sandbox.SessionEndReason(s.Err()); got != sandbox.SessionMainProcessEnded || !endNamesMemoryLimit(d, s.Err()) {
		t.Fatalf("the session ended with %v: %v; want main_process_ended naming the memory limit", got, s.Err())
	}
}
