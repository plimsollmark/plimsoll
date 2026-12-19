package agentsandbox

import (
	"context"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// hunt-quality-382. A claimed pod refused by its tier
// check's egress attempts is told in the startup smoke test's words: "the boundary test
// found no default route", "no network policy in force denies the pod's egress". The run's
// refusal names the wrong check (an operator looks for a failed startup), and for this
// pod a policy may exist that has not taken hold yet.
func TestAPodsEgressRefusalNamesTheTierCheck(t *testing.T) {
	for name, answer := range map[string]string{
		"open":             egressLine(podEgressTargets(fakeNodeIP), map[string]string{"1.1.1.1:443": "open"}),
		"a target untried": egressLine(publicEgressTargets, nil),
	} {
		p, _, sd := testProvider(t)
		sd.egressAnswer = answer
		_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		if err == nil || strings.Contains(err.Error(), "boundary test") || strings.Contains(err.Error(), "no network policy in force") {
			t.Errorf("%s: %v; want the per-pod check named, not the startup boundary test", name, err)
		}
		drained(t, p)
	}
}
