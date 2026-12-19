package main

import (
	"strings"
	"testing"
)

// hunt-quality-376. A burst of 0 under a positive rate is
// read by the limiter as one minute's allowance (internal/rpc Rate: "Burst <=0 means
// PerMin"; newRate), so such a daemon admitted runs and session calls. Since
// hunt-quality-154's fix, startup refuses it saying it "would admit nothing" (or "no
// session call"), which is false of every release before. The daemon may accept it (and
// log the burst in force) or refuse it, but a refusal must not state an outcome the
// limiter never had.
func TestABurstOfZeroIsNotSaidToAdmitNothing(t *testing.T) {
	for _, env := range []map[string]string{
		{"SANDBOX_RATE_PER_MIN": "30", "SANDBOX_RATE_BURST": "0"},
		{"SANDBOX_SESSION_CALLS_PER_MIN": "600", "SANDBOX_SESSION_CALL_BURST": "0"},
	} {
		_, err := loadLimiterConfig(envMap(env), "docker", 0, 0)
		if err != nil && (strings.Contains(err.Error(), "admit nothing") || strings.Contains(err.Error(), "admit no session call")) {
			t.Errorf("%v: %v; the limiter reads a burst of 0 as one minute's allowance", env, err)
		}
	}
}
