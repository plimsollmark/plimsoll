//go:build unix

// Package rootmapped skips a test of who owns a file where the kernel does not say: in a user
// namespace that does not map the owner of "/" (unshare --user, some sandboxes), "/" and "/tmp"
// show as the overflow user's (65534), so a rule that trusts root's directories refuses each
// path. Only tests import it.
package rootmapped

import (
	"os"
	"syscall"
	"testing"
)

// Need skips t, saying why, where "/" shows as nobody's, and does nothing anywhere else.
func Need(t testing.TB) {
	t.Helper()
	info, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 65534 {
		t.Skip("NOT TESTED HERE: / shows as nobody's in this user namespace, so no path passes the owner rule; run this test outside it")
	}
}
