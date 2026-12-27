package main

import (
	"fmt"
	"os"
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

// The times a stop may take, as docs/limitations.md states them for an operator who sets
// a platform's own limit by them, are the ones the daemon keeps.
func TestThePageStatesTheStopsTimes(t *testing.T) {
	b, err := os.ReadFile("../../docs/limitations.md")
	if err != nil {
		t.Fatal(err)
	}
	page := strings.Join(strings.Fields(string(b)), " ")
	words := func(d time.Duration) string {
		if d < time.Minute {
			return fmt.Sprintf("%d seconds", d/time.Second)
		}
		return strings.TrimSuffix(fmt.Sprintf("%d minutes %d seconds", d/time.Minute, d%time.Minute/time.Second), " 0 seconds")
	}
	wait := shutdownBound(5 * time.Minute)
	for _, want := range []string{
		"A stop can take up to " + words(wait+endingBound+drainBound) + ",",
		"the runs in flight have " + words(wait) + " to finish",
		"is ended, and it has " + strings.TrimSuffix(words(endingBound), "s") + " to",
		"plimsolld has " + words(hurryBound) + " in all",
		"the provider has " + words(drainBound) + " of its own",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("docs/limitations.md does not say %q", want)
		}
	}
}
