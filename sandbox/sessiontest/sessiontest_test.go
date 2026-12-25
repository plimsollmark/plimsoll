package sessiontest_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/sessiontest"
)

// standIn has sessions and answers nothing else: no case reaches it here.
type standIn struct{ sandbox.SessionProvider }

func (standIn) SupportsSessions() bool { return true }

// With Parallel set the cases run one level down, under "cases". A -run that leaves that
// level out matches none of them, and the suite fails and says so.
func TestAFilterThatLeavesOutTheLevelCasesFails(t *testing.T) {
	const inside = "PLIMSOLL_TEST_FILTERED_SUITE"
	if os.Getenv(inside) == "1" {
		sessiontest.Run(t, standIn{}, sessiontest.Config{Teardown: time.Second, Parallel: true})
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$/^CellRunByItself")
	cmd.Env = append(os.Environ(), inside+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "no case ran") {
		t.Fatalf("the filtered suite ended %v and printed:\n%s", err, out)
	}
}
