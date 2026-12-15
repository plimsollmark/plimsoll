package nativehelper

import (
	"errors"
	"strings"
	"testing"
)

// x32Refused is the x32 routes' lines where nothing lets them through (an x32 kernel whose
// filter compares the x32 bit, or a kernel without x32).
const x32Refused = "ptrace_x32 EPERM\nprocess_vm_writev_x32 EPERM\npidfd_getfd_x32 pidfd_open=ENOSYS\n"

// TestAttachReport: a report with every route refused passes; one route open, or one whose
// outcome says nothing about the wall, fails; malformed reports and "target none" are told apart.
func TestAttachReport(t *testing.T) {
	// The native routes as a live OpenShell sandbox answered them (2026-12-10, Kata on kind).
	const native = "target 41\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd pidfd_open=ENOSYS\n"
	const refused = native + x32Refused
	r, err := ParseAttachReport([]byte(refused))
	if err != nil || r.Target != 41 || r.Refused() != nil {
		t.Fatalf("every route refused: %+v %v %v", r, err, r.Refused())
	}
	// OpenShell v0.1.12 on a kernel with x32 or without (its child filter kills every x32
	// call before the kernel looks it up; measured live 2026-12-14): the native pidfd_open
	// answers ENOSYS and the x32 one, tried next, is killed.
	const killedX32 = "target 41\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd pidfd_open=killed\n" +
		"ptrace_x32 killed\nprocess_vm_writev_x32 killed\npidfd_getfd_x32 pidfd_open=killed\n"
	if r, err := ParseAttachReport([]byte(killedX32)); err != nil || r.Refused() != nil {
		t.Errorf("the x32 entry killed (OpenShell's child filter): %v %v", err, r.Refused())
	}
	if r, err := ParseAttachReport([]byte(strings.Replace(killedX32, "pidfd_getfd pidfd_open=killed", "pidfd_getfd killed", 1))); err != nil || r.Refused() != nil {
		t.Errorf("pidfd_getfd killed at its own call: %v %v", err, r.Refused())
	}
	noX32 := native + "ptrace_x32 ENOSYS\nprocess_vm_writev_x32 ENOSYS\npidfd_getfd_x32 pidfd_open=ENOSYS\n"
	if r, err := ParseAttachReport([]byte(noX32)); err != nil || r.Refused() != nil {
		t.Errorf("a kernel without x32 (ENOSYS on every x32 number): %v %v", err, r.Refused())
	}
	for _, tc := range []struct{ name, report, expect string }{
		{"ptrace open", strings.Replace(refused, "ptrace EPERM", "ptrace open", 1), "attached to one of plimsoll's own programs by ptrace"},
		{"every route open (the negative control's report)", "target 7\nptrace open\nprocess_vm_writev open\nmem open\npidfd_getfd open\nptrace_x32 open\nprocess_vm_writev_x32 open\npidfd_getfd_x32 open\n",
			"by ptrace, process_vm_writev, mem, pidfd_getfd, ptrace_x32, process_vm_writev_x32, pidfd_getfd_x32"},
		// hunt-security-57: a filter that refuses the native numbers alone, on a kernel with
		// x32 (the helper's tests/attach.rs, a_filter_that_misses_the_x32_numbers_is_found,
		// gives this report; the pidfd comes from the x32 pidfd_open).
		{"the x32 entry open behind a native-only filter", native[:strings.Index(native, "pidfd_getfd")] + "pidfd_getfd EPERM\nptrace_x32 open\nprocess_vm_writev_x32 open\npidfd_getfd_x32 open\n",
			"by ptrace_x32, process_vm_writev_x32, pidfd_getfd_x32"},
		// An attempt the helper could not read: another signal, an exit status, no outcome,
		// SIGSYS before any call, a child that could not start. None is a wall.
		{"an attempt ended by another signal", strings.Replace(refused, "ptrace_x32 EPERM", "ptrace_x32 signal=11", 1), "does not show a wall for ptrace_x32 signal=11"},
		{"an attempt that exited otherwise", strings.Replace(refused, "process_vm_writev EPERM", "process_vm_writev exit=1", 1), "does not show a wall for process_vm_writev exit=1"},
		{"an attempt with no outcome", strings.Replace(refused, "mem EACCES", "mem unreadable", 1), "does not show a wall for mem unreadable"},
		{"an attempt that could not start", strings.Replace(refused, "ptrace EPERM", "ptrace fork=EAGAIN", 1), "does not show a wall for ptrace fork=EAGAIN"},
		{"a kill on another route's prefix", strings.Replace(refused, "mem EACCES", "mem pidfd_open=killed", 1), "does not show a wall for mem"},
		{"a kill beside an open route", strings.NewReplacer("ptrace_x32 EPERM", "ptrace_x32 killed", "ptrace EPERM", "ptrace open").Replace(refused), "by ptrace ("},
		// Words of the helper before each attempt ran in a child of its own: no longer given,
		// and not a wall.
		{"x32 ptrace not tried after a native attach", strings.Replace(strings.Replace(refused, "ptrace EPERM", "ptrace open", 1), "ptrace_x32 EPERM", "ptrace_x32 traced", 1), "by ptrace ("},
		{"x32 ptrace traced alone", strings.Replace(refused, "ptrace_x32 EPERM", "ptrace_x32 traced", 1), "does not show a wall for ptrace_x32 traced"},
		{"an aarch64 build's report", strings.NewReplacer("ptrace_x32 EPERM", "ptrace_x32 absent", "process_vm_writev_x32 EPERM", "process_vm_writev_x32 absent", "pidfd_getfd_x32 pidfd_open=ENOSYS", "pidfd_getfd_x32 absent").Replace(refused), "does not show a wall for ptrace_x32 absent"},
		{"the target gone", strings.Replace(refused, "mem EACCES", "mem ESRCH", 1), "does not show a wall for mem ESRCH"},
		{"pidfd_open refused otherwise", strings.Replace(refused, "pidfd_getfd pidfd_open=ENOSYS", "pidfd_getfd pidfd_open=EMFILE", 1), "pidfd_getfd pidfd_open=EMFILE"},
		{"x32 pidfd_open refused otherwise", strings.Replace(refused, "pidfd_getfd_x32 pidfd_open=ENOSYS", "pidfd_getfd_x32 pidfd_open=EMFILE", 1), "pidfd_getfd_x32 pidfd_open=EMFILE"},
		{"a pidfd_open prefix on another route", strings.Replace(refused, "mem EACCES", "mem pidfd_open=EPERM", 1), "does not show a wall for mem"},
		{"a pidfd_open prefix on an x32 route", strings.Replace(refused, "ptrace_x32 EPERM", "ptrace_x32 pidfd_open=EPERM", 1), "does not show a wall for ptrace_x32"},
	} {
		r, err := ParseAttachReport([]byte(tc.report))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if err := r.Refused(); err == nil || !strings.Contains(err.Error(), tc.expect) {
			t.Errorf("%s: Refused = %v, want an error mentioning %q", tc.name, err, tc.expect)
		}
	}
	// A helper that tries the native routes alone (the build before the x32 routes) gave this
	// report behind a filter that misses the x32 numbers; it must not be read as a wall.
	if _, err := ParseAttachReport([]byte(native)); err == nil {
		t.Errorf("a report of the native routes alone was read")
	}
	if _, err := ParseAttachReport([]byte("target none\n")); !errors.Is(err, ErrNoTarget) {
		t.Errorf("target none: %v", err)
	}
	for _, bad := range []string{"", "target ambiguous\n",
		"target 0\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd EPERM\n" + x32Refused,
		"target 4\nptrace EPERM\nmem EACCES\nprocess_vm_writev EPERM\npidfd_getfd EPERM\n" + x32Refused,
		"target 4\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\n" + x32Refused,
		"target 4\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd\n" + x32Refused,
		"target 4\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd EPERM\nprocess_vm_writev_x32 EPERM\nptrace_x32 EPERM\npidfd_getfd_x32 EPERM\n",
		"target 4\nptrace EPERM\nprocess_vm_writev EPERM\nmem EACCES\npidfd_getfd EPERM\nptrace_x32 EPERM\nprocess_vm_writev_x32 EPERM\n"} {
		if _, err := ParseAttachReport([]byte(bad)); err == nil || errors.Is(err, ErrNoTarget) {
			t.Errorf("ParseAttachReport(%q) = %v, want unreadable", bad, err)
		}
	}
	if _, err := AttachTestArgv("plimsoll-attach-0a1b2c3d"); err != nil {
		t.Error(err)
	}
	for _, m := range []string{"short", "with space-marker", "semi;colon-marker", strings.Repeat("a", 65)} {
		if _, err := AttachTestArgv(m); err == nil {
			t.Errorf("AttachTestArgv(%q) accepted", m)
		}
	}
}
