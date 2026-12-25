//go:build unix

package rootmapped

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// Need skips exactly where the kernel shows "/" as nobody's, so it hides no failure on a
// machine whose owners can be read.
func TestNeedSkipsOnlyWhereTheRootFolderIsNobodys(t *testing.T) {
	info, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	skipped := false
	t.Run("need", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		Need(t)
	})
	if skipped != (owner == 65534) {
		t.Errorf("skipped = %v with / owned by uid %d", skipped, owner)
	}
}

// The same in two user namespaces: one that maps root to this user, where "/" is still
// nobody's, and one that maps no root.
func TestNeedInUserNamespaces(t *testing.T) {
	for _, mapped := range []string{"--map-root-user", "--map-current-user"} {
		if err := exec.Command("unshare", "--user", mapped, "true").Run(); err != nil {
			t.Skipf("no user namespace can be made here: unshare: %v", err)
		}
		out, err := exec.Command("unshare", "--user", mapped, os.Args[0], "-test.run=^TestNeedSkipsOnly").CombinedOutput()
		if err != nil {
			t.Errorf("unshare --user %s: %v\n%s", mapped, err, out)
		}
	}
}
