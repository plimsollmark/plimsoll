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
