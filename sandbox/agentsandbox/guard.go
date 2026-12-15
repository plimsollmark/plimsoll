package agentsandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/plimsollmark/plimsoll/sandbox/internal/guestguard"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// The guest guard on agent-sandbox: every command plimsoll sends to a pod's sandboxd starts behind plimsoll's guest guard
// (sandbox/internal/guestguard), which puts its filter on (no namespace, no mount, no new root,
// no clone3, no tracing, no other entry) before anything else runs, and every process that
// command starts keeps it. The docker provider mounts the guard file into each container; a pod
// cannot take a mount from plimsolld's machine, so the agent-sandbox image carries the guard,
// built into it at guardPath (docker/agentsandbox.Dockerfile, from the committed build at its
// pin), root's and mode 0711, and the startup smoke test holds that file to the bytes inside
// plimsolld (smokeGuardAsRoot) and proves its filter on a program started as a guest's program
// is started (smokeGuestGuard).
//
// Two shapes reach sandboxd, both built here and nowhere else, and exec refuses any other
// (guarded): a guest command, setpriv dropping to the guest with no_new_privs, then the guard,
// then env -i and the program (guestArgv); and plimsoll's own command as root, the guard, then
// env -i and the program (rootArgv). The guard runs once per command.

// guardPath is where the agent-sandbox image carries the guard: the path the guard's design names
// for a guard built into an image.
const guardPath = "/usr/local/libexec/plimsoll-guard"

// guardFilters is how many seccomp filters the guard puts on a process: one. A guest process
// behind it shows one more filter than the runtime gave it (Seccomp_filters in its status), and
// Seccomp: 2 whatever the runtime did, so the container tier's check counts filters
// (checkSeccompMode).
const guardFilters = 1

// guardGOARCH is the machine the guard is checked for: the one guard built (x86-64), as the
// project runner is (a pod runs on a cluster node, not plimsolld's machine).
const guardGOARCH = "amd64"

// guardBytes is the guard program inside plimsolld for guardGOARCH.
var guardBytes = sync.OnceValues(func() ([]byte, error) { return guestguard.Program(guardGOARCH) })

// setprivPrefix is the head of every guest command: setpriv drops to guestUID with no
// supplementary groups and no_new_privs, then starts what follows "--".
func setprivPrefix() []string {
	uid := strconv.Itoa(guestUID)
	return []string{setprivPath, "--reuid=" + uid, "--regid=" + uid, "--clear-groups", "--no-new-privs", "--"}
}

// guardedTail is the guard and its "--" in front of argv.
func guardedTail(argv []string) []string { return append([]string{guardPath, "--"}, argv...) }

// rootArgv runs argv, one of plimsoll's own programs, as root (sandboxd's user) behind the guard,
// with sessionkit.ControlArgv's empty environment.
func rootArgv(argv ...string) ([]string, error) {
	c, err := sessionkit.ControlArgv(nil, argv...)
	if err != nil {
		return nil, err
	}
	return guardedTail(c), nil
}

// guarded is exec's refusing point: argv must be a guest command (setpriv's prefix, exactly as
// guestArgv writes it, then the guard, "--" and a command) or a root one (the guard, "--" and a
// command), and must not name the guard again. Anything else never reaches sandboxd, so a later
// caller that builds its own command cannot start a program outside the guard.
func guarded(argv []string) error {
	rest := argv
	if pre := setprivPrefix(); len(rest) >= len(pre) && slices.Equal(rest[:len(pre)], pre) {
		rest = rest[len(pre):]
	} else if len(rest) > 0 && rest[0] == setprivPath {
		return errors.New("agentsandbox: a setpriv command not in guestArgv's shape; every command plimsoll sends starts behind the guest guard (guard.go)")
	}
	if len(rest) < 3 || rest[0] != guardPath || rest[1] != "--" {
		return errors.New("agentsandbox: a command that does not start behind the guest guard; plimsoll sends a pod only commands built by guestArgv or rootArgv (guard.go)")
	}
	if slices.Contains(rest[2:], guardPath) {
		return errors.New("agentsandbox: a command that names the guest guard twice; it is put first once (guard.go)")
	}
	return nil
}

// guardRootScript runs as root, behind the guard, on a pod in which nothing of a guest's has
// run: the guard file's mode, owner, group, size and kind, then its SHA-256 (BusyBox's stat and
// sha256sum, which the image's base carries).
const guardRootScript = `stat -c '%a %u %g %s %F' ` + guardPath + ` && sha256sum ` + guardPath

// checkGuardFile reads guardRootScript's two lines and holds them to the guard inside plimsolld.
func checkGuardFile(stdout string) error {
	prog, err := guardBytes()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(prog)
	want := hex.EncodeToString(sum[:])
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 2 {
		return fmt.Errorf("the guest guard check as root printed %q, not two lines", truncate(stdout, 200))
	}
	f := strings.SplitN(lines[0], " ", 5)
	if len(f) != 5 || f[4] != "regular file" || f[1] != "0" || f[2] != "0" || f[0] != "711" {
		return fmt.Errorf("the guest guard at %s reads %q: it must be a regular file, root's, mode 711 (run by the guest, read by root alone)", guardPath, lines[0])
	}
	if f[3] != strconv.Itoa(len(prog)) {
		return fmt.Errorf("the guest guard at %s is %s bytes, not the %d of the guard inside plimsolld", guardPath, f[3], len(prog))
	}
	h := strings.Fields(lines[1])
	if len(h) != 2 || h[1] != guardPath || h[0] != want {
		return fmt.Errorf("the guest guard at %s has SHA-256 %q, not %s, the guard inside plimsolld", guardPath, truncate(lines[1], 120), want)
	}
	return nil
}

// guardCheckScript runs as the guest, started exactly as a guest's program is (setpriv, the
// guard, env -i), with the guard check (guestguard.CheckProgram) on its standard input and a
// writable root as its one argument: it requires the guard file to be unreadable to it, writes
// the check there and becomes it, so the check is the same guest-started process. Its exits of
// its own are 90 (the guard is readable) and 91 (the check could not be written); 126 is the
// shell's when the folder does not let a program start.
const guardCheckScript = `if head -c 1 ` + guardPath + ` >/dev/null 2>&1; then echo 'the guard is readable'; exit 90; fi
f="$1/.plimsoll-guard-check-$$"
{ cat > "$f" && chmod 0500 "$f"; } || exit 91
exec "$f"`

// Exits of guardCheckScript's own.
const (
	guardCheckReadable  = 90
	guardCheckUnwritten = 91
	guardCheckNoExec    = 126
)

// guardCheckResult judges the guard check's end: exit 0 and the check's line, or a refusal worded
// by what the exit says (as the docker provider's guestGuardCheckFailed words it).
func guardCheckResult(code int, stdout string) error {
	const after = "; the guard refuses namespaces, mounts, clone3 and tracing to guest code, and nothing is served until the guard check passes"
	switch code {
	case 0:
		if stdout == guestguard.CheckOK {
			return nil
		}
		return fmt.Errorf("the guard check exited 0 but wrote %q, not its line, so whether the guest guard's filter is on is not known%s", truncate(stdout, 120), after)
	case guardCheckReadable:
		return fmt.Errorf("the guest's read of the guest guard at %s was not refused: it must be readable by root alone (mode 0711)%s", guardPath, after)
	case guardCheckUnwritten:
		return fmt.Errorf("the guard check could not be written to %s, a folder the guest must be able to write%s", workDir, after)
	case guardCheckNoExec:
		return fmt.Errorf("the guard check could not be started from %s (exit 126): the folder does not let a program start, so this smoke test cannot run its check there%s", workDir, after)
	}
	table, err := guestguard.Load()
	if err != nil {
		return err
	}
	attempts, err := table.CheckAttempts(guardGOARCH)
	if err != nil {
		return err
	}
	for i, a := range attempts {
		if a.Exit != code {
			continue
		}
		if i == 0 {
			return fmt.Errorf("a program started as a guest's program is started is not behind the guest guard's filter: %s (exit %d)%s", table.CheckExitSays(guardGOARCH, code), code, after)
		}
		return fmt.Errorf("a program started as a guest's program is started is behind the guest guard's filter, but the filter does not answer as its table says: %s (exit %d)%s", table.CheckExitSays(guardGOARCH, code), code, after)
	}
	if code == guestguard.CheckExitOrdinary {
		return fmt.Errorf("the guest guard's filter gave every answer the guard check requires, but %s, so something in front of the check refuses more than the guard's table says (exit %d)%s", table.CheckExitSays(guardGOARCH, code), code, after)
	}
	return fmt.Errorf("the guard check ended with exit %d, a code it never uses, so something outside the check ended it (above 128 is 128 plus a signal: 159 is SIGSYS, 137 SIGKILL) and whether the guest guard's filter is on is not known%s", code, after)
}
