package sessionkit

import (
	"context"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// A session may keep one interpreter per language alive between its calls, so what
// a cell defines is there for the next cell. The four programs below run in the
// sandbox:
//
//   - launch.sh starts an interpreter in its own process session, with its stdout and
//     stderr on two FIFOs it holds open, and prints the identity the sweep keeps it
//     by. It runs before any of the cell's code is sent, but not always right after a
//     sweep (a cell that finds its interpreter gone starts it again in the same call),
//     so code of the session's other interpreters, and anything they started since
//     the last sweep, can have run and can write anything in the sandbox.
//   - kernel.js and kernel.py are the interpreters: one cell per connection to a Unix
//     socket, in one global namespace, the final expression's value printed. Each is the
//     second part of its program: cell.js and cell.py, before it, say what a cell is, and
//     are also the first part of the programs that run a cell by itself (package
//     sandbox's cellrunner).
//   - relay.js (relay.go) runs beside each interpreter, attached to the provider: for
//     each cell it writes the cell's files, hands the code to the interpreter, and
//     streams back what the interpreter writes between the cell's markers. Output an
//     interpreter writes between cells is dropped.
//
// The interpreter is the one process the sweep keeps besides the sandbox's own; its
// children die with the call like any other process. While it lives, code can run
// between calls (a timer, a thread), inside the session's own limits.

var (
	//go:embed interp/kernel.js
	kernelJS string
	// CellJavaScript is what a JavaScript cell is, wherever it runs: the first part of
	// every program that runs one, inside a function.
	//go:embed interp/cell.js
	CellJavaScript string
	//go:embed interp/kernel.py
	kernelPy string
	// CellPython is what a Python cell is, wherever it runs: the first part of every
	// program that runs one.
	//go:embed interp/cell.py
	CellPython string
	//go:embed interp/launch.sh
	launchScript string
)

// A cell's statuses, as the relay reports them.
const (
	cellRan           = 0
	cellRaised        = 1
	cellFilesFailed   = 3
	cellNoInterpreter = 75
	cellEnded         = 76
)

// ErrLaunch is an interpreter that could not start in a sandbox that runs its
// language (or whose environment states no languages, Cell.Stated): its launch, its
// relay or the identity check failed or could not run, or it exited at once. A
// failed command of the provider's (one docker exec) gives it as well as the
// session's own code can, so it says nothing about whether the image runs the
// language; that is ErrNoInterpreter. No code of the cell ran.
var ErrLaunch = errors.New("the interpreter could not start")

// ErrNoInterpreter is a cell in a language the sandbox runs no interpreter for: its
// environment's smoke test found none (Cell.Stated lacks the language), or the open
// found no program for it on the sandbox's root (Interpreters.Bins). It is decided
// before anything is started for the cell, so no command's failure can give it, and no
// code of the cell ran.
var ErrNoInterpreter = errors.New("the sandbox runs no interpreter for the language")

// ErrFiles is a cell whose files could not all be written into the work directory
// (a directory in the way, a full disk). Its code did not run and its interpreter is
// as the previous cell left it; files written before the failing one stay.
var ErrFiles = errors.New("the cell's files could not be written")

// ErrUnsent is a cell whose deadline passed before its code was sent: while its
// interpreter or relay was starting, or its files were being written. None of its
// code ran, so it is a refusal, not a timed-out cell.
var ErrUnsent = errors.New("the deadline passed before the cell's code was sent")

// filesError states which file failed and why, from the relay's done frame. The
// relay is the session's on OpenShell, so it states only an index into the request
// and a name shaped like an errno, never text of its own.
func filesError(f frame, n int) error {
	which := "a file"
	if f.File != nil && *f.File >= 0 && *f.File < n {
		which = fmt.Sprintf("file %d of %d", *f.File+1, n)
	}
	why := "an unnamed error"
	if errnoShaped(f.Errno) {
		why = f.Errno
	}
	return fmt.Errorf("%w: %s: %s; the code did not run", ErrFiles, which, why)
}

func errnoShaped(s string) bool {
	if len(s) < 2 || len(s) > 16 || s[0] != 'E' {
		return false
	}
	for _, c := range s[1:] {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// interpRoot holds one directory per language: the control socket and the FIFOs.
const interpRoot = "/tmp/.plimsoll-interp/"

// command is how each language's interpreter starts. Package sandbox's LanguageSpecs
// names the languages; a test there requires one entry here for each, and no other.
var command = map[string][]string{
	"javascript": GuestNodeArgv("--expose-internals", "-e", "(() => {\n"+CellJavaScript+kernelJS+"})();\n"),
	"python":     {"python3", "-I", "-c", CellPython + kernelPy},
}

// Program is the program lang's interpreter runs as (python3, node), "" for a language
// with none: what a refusal names when the image lacks it.
func Program(lang string) string {
	if argv, ok := command[lang]; ok {
		return argv[0]
	}
	return ""
}

// NoInterpreter is the refusal's sentence for a cell in lang where image (the session's
// image, the project image) is stated to run only stated, a comma-separated list. Every
// word is plimsoll's: lang passed the known-language check, and stated holds known names
// only (a startup probe's, or a provider's own), never a probe's output. It says what the
// cell needs and that the startup check did not show it, which is true both where a probe
// looked and found nothing (docker) and where a provider states its languages without one
// (wslc states JavaScript alone): "found no python3" would be false on the second.
func NoInterpreter(image, lang, stated string) string {
	return fmt.Sprintf("%s is stated to run %s, not %s: a %s cell needs %s in the image, which plimsoll's startup check did not show there",
		image, stated, lang, lang, Program(lang))
}

// LaunchLanguages are the languages a session can start an interpreter for, sorted.
func LaunchLanguages() []string {
	out := make([]string, 0, len(command))
	for l := range command {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// ExecResult is one command's outcome in the sandbox, as the provider's exec reports it.
type ExecResult struct {
	Stdout, Stderr                   string
	StdoutTruncated, StderrTruncated bool
	ExitCode                         int
	Exited                           bool // the command exited by itself, with ExitCode
}

// ExecFunc runs argv in the session's sandbox, in its work directory, with env and
// stdin, keeping at most outCap and errCap bytes of output.
type ExecFunc func(ctx context.Context, argv []string, env map[string]string, stdin []byte, outCap, errCap int) (ExecResult, error)

// File is one file a cell writes into the work directory.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Cell is one cell's request.
type Cell struct {
	Language string
	Code     string
	Files    []File
	// Work is the session's work directory: where the files go and where the
	// interpreter starts.
	Work           string
	OutCap, ErrCap int
	// Stated are the languages the sandbox's environment states, as its smoke test
	// found them: a cell in another is ErrNoInterpreter before anything starts. Empty
	// when the environment states none, and then every language is tried, so an image
	// without the interpreter answers ErrLaunch.
	Stated []string
}

// CellOutcome is what one cell produced.
type CellOutcome struct {
	ExecResult
	// Raised: the code raised, or the interpreter ended under it.
	Raised   bool
	TimedOut bool
	Started  bool // a fresh interpreter was started for this call
	Ended    bool // the interpreter ended during this call
}

// Interpreters is a session's live interpreters, by language, with the identity
// the sweep keeps each by.
type Interpreters struct {
	// Checker, where the provider has one, runs a command as a user the session's
	// code is not; identities reported from inside the sandbox are kept only once
	// CheckScript confirms them through it. Docker has one (a second uid). OpenShell
	// has none: its exec takes no user, and it walls each exec's processes off from
	// the others' (a cell could not open its relay's stdout, measured 2026-10-01;
	// sandbox.SessionSmokeTest refuses sessions where a call can).
	Checker ExecFunc
	// Start, when set, is put before an interpreter's command: how the provider starts
	// a guest-facing process with the guest's environment, while the launcher, one of
	// plimsoll's own programs, starts with none of it. It must exec the command
	// without forking, so the process the launcher started is the interpreter.
	Start []string
	// RelayParent is the PID the Checker requires as every relay's parent: 0, the
	// default, for one docker exec started; envd's on E2B.
	RelayParent int
	// Bins, when set, names each program an interpreter or a relay starts with
	// ("node", "python3") by the full path the provider found for it on the sandbox's
	// root, so no search path chooses it; a language whose program it lacks cannot
	// start. Unset, the programs are named as command has them, found through the
	// launcher's PATH, as on the providers whose root is plimsoll's own image. E2B
	// sets it: its machine image is the operator's (e2b_session.go).
	Bins map[string]string

	mu   sync.Mutex
	live map[string]string
	// stale: an interpreter was given up while its process may still be running, so
	// the sandbox can hold a process of the session's that nothing keeps. The next
	// quiesce or sweep kills it, and says so by settling.
	stale  bool
	relays map[string]*relay // only for a provider that relays (RunRelayed)
	// unreported: languages whose interpreter was started for a cell that answered
	// with an error (its files failed), so no result has said it is new.
	unreported map[string]bool
}

func (in *Interpreters) markUnreported(lang string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.unreported == nil {
		in.unreported = map[string]bool{}
	}
	in.unreported[lang] = true
}

func (in *Interpreters) takeUnreported(lang string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	was := in.unreported[lang]
	delete(in.unreported, lang)
	return was
}

// Keep is baseline plus every live interpreter and relay: what the sweep spares. An
// interpreter is marked "interp:", so the sweep stops it, and it alone, while it looks (clearFn).
func (in *Interpreters) Keep(baseline []string) []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	keep := append([]string(nil), baseline...)
	for _, id := range in.live {
		keep = append(keep, "interp:"+id)
	}
	for _, r := range in.relays {
		keep = append(keep, r.id)
	}
	return keep
}

// Guests is every live interpreter's identity: the session's own processes, the only
// ones a sweep keeps that its code controls. The quiesce before a call kills these.
func (in *Interpreters) Guests() []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	guests := make([]string, 0, len(in.live))
	for _, id := range in.live {
		guests = append(guests, id)
	}
	return guests
}

// Own is baseline plus every relay: the processes in the sandbox that are plimsoll's
// own, which the quiesce leaves alone (a relay holds a stream the host is reading).
func (in *Interpreters) Own(baseline []string) []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	own := append([]string(nil), baseline...)
	for _, r := range in.relays {
		own = append(own, r.id)
	}
	return own
}

// DropAll forgets every interpreter, keeping the relays the host holds: the quiesce
// killed the interpreters, so the next cell of each language starts one, gives up the
// relay that was attached to the dead one, and reports a fresh interpreter.
func (in *Interpreters) DropAll() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.live) > 0 {
		in.stale = true
	}
	in.live = nil
}

// Clear forgets every interpreter and relay: the sandbox was stopped or restarted,
// which killed them.
func (in *Interpreters) Clear() { in.Close() }

// Stale reports whether an interpreter was given up whose process may still run, so
// a quiesce has something to do even with no interpreter left to stop.
func (in *Interpreters) Stale() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.stale
}

// Settled records that everything of the session's but its live interpreters is gone:
// a clean quiesce or a clean sweep proved it.
func (in *Interpreters) Settled() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.stale = false
}

func (in *Interpreters) drop(lang string) {
	in.mu.Lock()
	if _, was := in.live[lang]; was {
		in.stale = true
	}
	delete(in.live, lang)
	in.mu.Unlock()
}

func (in *Interpreters) set(lang, id string) {
	in.mu.Lock()
	if in.live == nil {
		in.live = map[string]string{}
	}
	in.live[lang] = id
	in.mu.Unlock()
}

func (in *Interpreters) alive(lang string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	_, ok := in.live[lang]
	return ok
}

// identityPattern is the launcher's output: pid:starttime:cmdline-hex. The start
// time can be negative: gVisor reported -146 for a process started just after its
// sandbox booted (measured 2026-10-01), and the sweep compares it as text, as read.
var identityPattern = regexp.MustCompile(`^[0-9]+:-?[0-9]+:[0-9a-f]+$`)

// launch starts lang's interpreter and records it. It runs where the sweep has just
// run, but another live interpreter of the same session can still write anything in
// the sandbox, so the launcher takes the identity from the process it started and
// trusts no file for it: a PID read from a writable file let a cell make the sweep
// keep a process of its choosing.
func (in *Interpreters) launch(ctx context.Context, exec ExecFunc, lang, work string) error {
	interp, err := in.interpArgv(lang)
	if err != nil {
		return err
	}
	argv := append(append([]string{"sh", "-c", launchScript, "sh"}, in.Start...), interp[:len(interp)-1]...)
	env := map[string]string{"PLIMSOLL_INTERP_DIR": interpRoot + lang, "PLIMSOLL_WORK": work}
	out, err := exec(ctx, argv, env, nil, 1<<20, 4096)
	if err != nil {
		return err
	}
	if !out.Exited || out.ExitCode != 0 {
		// The launcher's sentence and what the interpreter wrote before it ended, quoted: the
		// session's other interpreters can write there too. At most the 4,096 bytes above.
		return fmt.Errorf("%w (%s, exit %d): %q", ErrLaunch, lang, out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	if !identityPattern.MatchString(out.Stdout) {
		return fmt.Errorf("%w: the launcher printed no identity", ErrLaunch)
	}
	if reportedCmd(out.Stdout) != argvHex(interp) {
		return fmt.Errorf("%w: the launcher reported a process that is not the %s interpreter", ErrLaunch, lang)
	}
	if err := in.check(ctx, "interp:"+out.Stdout); err != nil {
		return err
	}
	in.set(lang, out.Stdout)
	return nil
}

// interpArgv is lang's interpreter as the launcher starts it: its command, its program
// named as Bins has it, then its directory.
func (in *Interpreters) interpArgv(lang string) ([]string, error) {
	return in.pinned(append(append([]string(nil), command[lang]...), interpRoot+lang))
}

// pinned is argv with its program named as Bins has it; argv itself when Bins is unset.
func (in *Interpreters) pinned(argv []string) ([]string, error) {
	if in.Bins == nil {
		return argv, nil
	}
	bin, ok := in.Bins[argv[0]]
	if !ok || !strings.HasPrefix(bin, "/") {
		return nil, fmt.Errorf("%w: the sandbox has no %s plimsoll found on its root", ErrNoInterpreter, argv[0])
	}
	return append([]string{bin}, argv[1:]...), nil
}

// argvHex is a command line as /proc/<pid>/cmdline holds it, in hex: each argument
// followed by a zero byte. A reported identity's command line must be the one
// plimsoll started, so an identity naming another live process (the container's
// init, which also has parent 0; the other language's relay; a decoy with a unique
// command line) is refused before the check that it is live.
func argvHex(argv []string) string {
	var b []byte
	for _, a := range argv {
		b = append(append(b, a...), 0)
	}
	return hex.EncodeToString(b)
}

// reportedCmd is the command-line part of an identity (pid:starttime:cmdline-hex).
func reportedCmd(id string) string {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 {
		return ""
	}
	return parts[2]
}

// check confirms identities a launcher or relay reported (kind:identity, see
// CheckScript) through the provider's Checker; with none, the reports stand. A
// failed check is ErrLaunch: it runs before any of the cell's code is sent.
func (in *Interpreters) check(ctx context.Context, ids ...string) error {
	if in.Checker == nil {
		return nil
	}
	out, err := in.Checker(ctx, CheckArgv(ids), nil, nil, 4096, 4096)
	if err != nil {
		return fmt.Errorf("%w: the identity check could not run: %v", ErrLaunch, err)
	}
	if !out.Exited || out.ExitCode != 0 {
		return fmt.Errorf("%w: a reported identity is not the process plimsoll started (check exit %d)", ErrLaunch, out.ExitCode)
	}
	return nil
}
