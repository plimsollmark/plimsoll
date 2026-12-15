package main

import (
	"strings"
	"testing"
	"time"
)

// TestRunCeilingOnlyForTheCloudProviders: a provider plimsolld builds itself never
// passes through sandbox.Build, so the daemon refuses SANDBOX_MAX_RUN_TIMEOUT for it
// rather than let a ceiling it never reads look applied; e2b still takes it.
func TestRunCeilingOnlyForTheCloudProviders(t *testing.T) {
	cert, key := writeSelfSignedPair(t)
	openshell := map[string]string{
		"SANDBOX_PROVIDER":              "openshell",
		"SANDBOX_OPENSHELL_GATEWAY_URL": "https://127.0.0.1:17670",
		"SANDBOX_OPENSHELL_CA_FILE":     cert,
		"SANDBOX_OPENSHELL_CERT_FILE":   cert,
		"SANDBOX_OPENSHELL_KEY_FILE":    key,
		"SANDBOX_OPENSHELL_IMAGE":       "plimsoll/sandbox:latest",
		"SANDBOX_MAX_RUN_TIMEOUT":       "10m",
	}
	if _, err := buildProvider(getenvFrom(openshell)); err == nil || !strings.Contains(err.Error(), "SANDBOX_MAX_RUN_TIMEOUT") {
		t.Fatalf("openshell with a run ceiling: err = %v", err)
	}
	if _, err := buildProvider(getenvFrom(map[string]string{"SANDBOX_PROVIDER": "e2b", "E2B_API_KEY": "k", "SANDBOX_MAX_RUN_TIMEOUT": "10m"})); err != nil {
		t.Fatalf("e2b refused a run ceiling: %v", err)
	}
}

// TestRPCWriteBoundFollowsTheEdge: the RPC listener's write timeout and the drain give
// a run the edge, the start allowance before its timeout begins, and a minute for its
// teardown and the answer's write: 6m30s at the 5 minute edge, and they follow a raised
// edge.
func TestRPCWriteBoundFollowsTheEdge(t *testing.T) {
	if got := rpcWriteBound(5 * time.Minute); got != 6*time.Minute+30*time.Second {
		t.Fatalf("at the 5m edge: %v, want 6m30s", got)
	}
	if got := rpcWriteBound(time.Hour); got != 61*time.Minute+30*time.Second {
		t.Fatalf("at a 1h edge: %v, want 61m30s", got)
	}
}
