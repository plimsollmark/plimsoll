package specgen

// hunt-quality-505: "/" is a valid route whose last segment is empty, so matchesWhole's clause rs[i] == "" is
// reached by it; with the clause gone, specgen warned that the broker lets GET / through under GET /*, which the
// broker refuses (its * never binds an empty segment).

import (
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
)

func TestAWildcardDoesNotMatchTheRootRoute(t *testing.T) {
	kept, root := sandbox.HostRoute{Method: "GET", Path: "/*"}, sandbox.HostRoute{Method: "GET", Path: "/"}
	for _, r := range []sandbox.HostRoute{kept, root} {
		if err := sandbox.ValidateHostRoute(r); err != nil {
			t.Fatal(err)
		}
	}
	if matchesWhole(kept, root) {
		t.Fatal("matchesWhole says GET /* matches GET /; the broker's * never binds an empty segment")
	}
}
