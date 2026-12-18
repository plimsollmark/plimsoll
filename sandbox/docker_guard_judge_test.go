package sandbox

import "testing"

// TestGuardSampleOfAReapedProcessShowsNothing: the sample CI took on 2026-12-11 (the sweep
// reaped between the watcher's listing and its reads) is not a dumpable program, and a
// sample of a live dumpable one, or a guarded one, is not taken as exiting.
func TestGuardSampleOfAReapedProcessShowsNothing(t *testing.T) {
	reaped := guardSample{PID: 84, Owner: 0, UID: 61000, FD0: "ENOENT", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"}
	if !reaped.showsNothing() {
		t.Fatalf("a reaped process's sample %+v counted as evidence", reaped)
	}
	for _, s := range []guardSample{
		{Owner: 61000, UID: 61000, FD0: "open", FD1: "open", Mem: "EACCES", Maps: "read"},
		{Owner: 0, UID: 61000, FD0: "EACCES", FD1: "EACCES", Mem: "EACCES", Maps: "EACCES", Guarded: true},
		{Owner: 61000, UID: 61000, FD0: "ENOENT", FD1: "open", Mem: "EACCES", Maps: "read"},
	} {
		if s.showsNothing() {
			t.Fatalf("a live process's sample %+v taken as exiting", s)
		}
	}
}

// TestGuardSampleOfAnExitingProcessShowsNothingOnlyWhenNothingWasRead:
// the sample the full gate stopped on, 2026-12-16 (a root-owned entry whose first read was
// refused and whose later entries were gone), is a process that exited between the reads,
// not a dumpable sweep, and is set aside. A sample is set aside only when the entry was not
// the guest's and nothing was read; a guest-owned entry is evidence whatever its other reads
// give, and a descriptor or memory that opened, or a map that read, is evidence of access.
func TestGuardSampleOfAnExitingProcessShowsNothingOnlyWhenNothingWasRead(t *testing.T) {
	const guest = 61000
	for _, s := range []guardSample{
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"}, // the gate's sample, 2026-12-16
		{Owner: 0, UID: guest, FD0: "EPERM", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "EPERM", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "ENOENT", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"}, // CI's, 2026-12-11
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "EPERM", Maps: "empty"},
	} {
		if !s.showsNothing() {
			t.Errorf("a sample of a process that exited between the reads, nothing read, %+v counted as evidence", s)
		}
	}
	for _, s := range []guardSample{
		// Guest-owned: listed as the guest's, a live process with its memory and dumpable.
		{Owner: guest, UID: guest, FD0: "ENOENT", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: guest, UID: guest, FD0: "EACCES", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: guest, UID: guest, FD0: "open", FD1: "open", Mem: "EACCES", Maps: "empty"},
		{Owner: guest, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "EACCES", Maps: "empty"},
		// Something was read or opened before the entries went.
		{Owner: 0, UID: guest, FD0: "open", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "open", Mem: "ENOENT", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "open", Maps: "ENOENT"},
		{Owner: 0, UID: guest, FD0: "ENXIO", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
		// Alive at the last read: refused, or read.
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "ENOENT", Mem: "EACCES", Maps: "EACCES"},
		{Owner: 0, UID: guest, FD0: "EACCES", FD1: "EACCES", Mem: "EACCES", Maps: "read"},
		// A read that failed some other way says neither refused nor gone.
		{Owner: 0, UID: guest, FD0: "unknown", FD1: "ENOENT", Mem: "ENOENT", Maps: "ENOENT"},
	} {
		if s.showsNothing() {
			t.Errorf("a sample that is evidence, %+v, was set aside as exiting", s)
		}
	}
}
