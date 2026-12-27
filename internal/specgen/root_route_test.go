package specgen

// hunt-quality-505: "/" is a valid route whose last segment is empty, so matchesWhole's clause rs[i] == "" is
// reached by it; with the clause gone, specgen warned that the broker lets GET / through under GET /*, which the
// broker refuses (its * never binds an empty segment).

import (
	"strings"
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

// One path the broker cannot hold is skipped with its reason and the rest is generated
// (hunt-quality-16 and -161: every Kubernetes document has a trailing-slash path), and a
// GET's requestBody, which the method cannot send, is named.
func TestAPathAGrantCannotHoldIsSkippedNotFatal(t *testing.T) {
	res, err := Generate([]byte(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{
		"/api/v1/":{"get":{"operationId":"discover"}},
		"/api/v1/pods":{"get":{"operationId":"listPods","requestBody":{"content":{}}}}}}`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.AllowStrings(); len(got) != 1 || got[0] != "GET /api/v1/pods" {
		t.Errorf("allow = %v; want the one route a grant can hold", got)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Path != "/api/v1/" || !strings.Contains(res.Skipped[0].Reason, "a grant cannot hold") {
		t.Errorf("skipped = %+v; want /api/v1/ with its reason", res.Skipped)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "requestBody is left out") {
		t.Errorf("warnings = %q; want the GET's requestBody named", res.Warnings)
	}
}
