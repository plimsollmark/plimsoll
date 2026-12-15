package nativehelper

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// AttachTest is the helper's command line for its attach test (program/src/attach.rs), before
// its argument: a marker that names the target, the one other process whose command line
// holds it. The test tries every route by which a process may take over another of its own
// user, and reports each one's outcome.
var AttachTest = []string{InContainer, "attach-test"}

// AttachRoutes are the routes the attach test tries, in the order it reports them: ptrace
// attach, process_vm_writev, /proc/PID/mem opened for writing, pidfd_getfd; then ptrace,
// process_vm_writev and pidfd_getfd again through x86-64's x32 entry (the number with the x32
// bit set), which a seccomp filter comparing native numbers alone lets through and a kernel
// built with x32 runs as the native call (measured 2026-12-14 on a 6.18 kernel). The helper is
// built for x86-64 alone (BuiltMachine); its aarch64 build reports the x32 routes `absent`,
// which this check does not accept, so a machine added later must say here what it accepts.
var AttachRoutes = []string{"ptrace", "process_vm_writev", "mem", "pidfd_getfd", "ptrace_x32", "process_vm_writev_x32", "pidfd_getfd_x32"}

// attachRefusals are the outcomes that mean a route is closed: refused by permission (EPERM,
// EACCES), absent (ENOSYS, as OpenShell's filter answers pidfd_open, and as a kernel built
// without x32 answers every x32 number), or killed: a seccomp filter ended the attempt by
// SIGSYS at the route's call, before it ran (OpenShell v0.1.12's filter for a sandbox's
// children kills every x32 call, measured 2026-12-14), the strongest refusal. The helper runs
// each attempt in a child of its own to tell a kill from a crash. Anything else (ESRCH, a
// target that is gone; `signal=N`, `exit=N`, `unreadable`, `fork=CODE`, an attempt whose end
// the helper could not read; `absent`; an error this check did not foresee) says nothing about
// the wall and fails the check.
var attachRefusals = map[string]bool{"EPERM": true, "EACCES": true, "ENOSYS": true, "killed": true}

// pidfdRoutes are the routes whose outcome may read "pidfd_open=CODE": the helper found no
// pidfd_open, native or x32, that works, and CODE is why.
var pidfdRoutes = map[string]bool{"pidfd_getfd": true, "pidfd_getfd_x32": true}

var markerForm = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// AttachTestArgv is the attach test's command line against the process that holds marker.
func AttachTestArgv(marker string) ([]string, error) {
	if !markerForm.MatchString(marker) {
		return nil, fmt.Errorf("attach test: marker %q is not 8 to 64 letters, digits and hyphens", marker)
	}
	return append(append([]string(nil), AttachTest...), marker), nil
}

// AttachReport is what the attach test printed: the target's pid and each route's outcome.
type AttachReport struct {
	Target int
	Routes map[string]string
}

// String is the report on one line, routes in their order, for a log or an error.
func (r AttachReport) String() string {
	parts := []string{"target " + strconv.Itoa(r.Target)}
	for _, name := range AttachRoutes {
		parts = append(parts, name+" "+r.Routes[name])
	}
	return strings.Join(parts, ", ")
}

// ErrNoTarget is the attach test finding no process that holds its marker (it prints
// "target none"): the target has not started yet, or has gone.
var ErrNoTarget = errors.New("attach test: no process holds the marker")

// ParseAttachReport reads the attach test's output: "target PID" and one line per route, in
// AttachRoutes' order, each the route's name and its outcome: "open", an error's code, "killed",
// or a token for an attempt whose end was unreadable (the two pidfd_getfd routes may read
// "pidfd_open=CODE", CODE "killed" too). A report of the four native routes alone, from a helper
// that does not try the x32 entry, is unreadable. "target none" is ErrNoTarget; any other shape is an error.
func ParseAttachReport(stdout []byte) (AttachReport, error) {
	lines := strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "target none" {
		return AttachReport{}, ErrNoTarget
	}
	bad := func() (AttachReport, error) {
		return AttachReport{}, fmt.Errorf("attach test: unreadable report %q", truncate(string(stdout), 200))
	}
	if len(lines) != 1+len(AttachRoutes) {
		return bad()
	}
	pid, err := strconv.Atoi(strings.TrimPrefix(lines[0], "target "))
	if !strings.HasPrefix(lines[0], "target ") || err != nil || pid <= 0 {
		return bad()
	}
	r := AttachReport{Target: pid, Routes: map[string]string{}}
	for i, name := range AttachRoutes {
		got, outcome, ok := strings.Cut(lines[1+i], " ")
		if !ok || got != name || outcome == "" {
			return bad()
		}
		r.Routes[name] = outcome
	}
	return r, nil
}

// Refused requires every route to have been refused or absent. A route that worked, or one
// whose outcome says nothing about the wall, fails, naming each.
func (r AttachReport) Refused() error {
	var open, unclear []string
	for _, name := range AttachRoutes {
		outcome := r.Routes[name]
		code := outcome
		if pidfdRoutes[name] {
			code = strings.TrimPrefix(outcome, "pidfd_open=")
		}
		switch {
		case outcome == "open":
			open = append(open, name)
		case !attachRefusals[code]:
			unclear = append(unclear, name+" "+outcome)
		}
	}
	switch {
	case len(open) > 0:
		return fmt.Errorf("a process of the sandbox's user attached to one of plimsoll's own programs by %s (%s): code of a call could forge the sweep's verdict", strings.Join(open, ", "), r)
	case len(unclear) > 0:
		return fmt.Errorf("the attach test's outcome does not show a wall for %s (%s)", strings.Join(unclear, ", "), r)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
