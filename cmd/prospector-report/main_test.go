package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/grants"
	"github.com/plimsollmark/plimsoll/internal/report"
)

// testRegistry loads a two-profile grants registry: hue exposes a /v1/lights
// collection sibling, inventory exposes only a per-item orders route.
func testRegistry(t *testing.T) *grants.Registry {
	t.Helper()
	t.Setenv("HUE_TOKEN", "x-token-1")
	t.Setenv("INV_TOKEN", "y-token-1")
	body := `{"profiles":{
	  "hue":{"base_url":"https://hue.local","allow":["GET /v1/lights/*","GET /v1/lights","GET /v1/sensors/*"],"allowed_callers":["*"],"token":{"type":"static","env":"HUE_TOKEN"}},
	  "inventory":{"base_url":"https://inv.local","allow":["GET /api/orders/*"],"allowed_callers":["*"],"token":{"type":"static","env":"INV_TOKEN"}}
	}}`
	path := filepath.Join(t.TempDir(), "grants.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := grants.Load(path)
	if err != nil {
		t.Fatalf("load grants: %v", err)
	}
	return reg
}

// TestAttachPrompts proves the Phase 3 surfacing rules: an API-change finding gets a
// design prompt grounded in its profile's routes, an agent-fixable finding does not,
// an unknown profile is skipped without error, and a historical record naming a
// retired remedy (aggregate, filter, parallel; deleted 2026-09-16) renders without a
// prompt, since the detector that would have justified one no longer exists.
func TestAttachPrompts(t *testing.T) {
	reg := testRegistry(t)
	records := []report.Record{
		{
			Profile: "inventory", // grants only the per-item route: no collection sibling
			Findings: []report.Finding{{
				Pattern: "fan_out", Remedy: "batch", Method: "GET",
				Route: "/api/orders/*", Detail: "fan-out with no granted collection route", AgentFixable: false,
				ExtraCalls: 29,
			}},
		},
		{
			Profile: "inventory",
			Findings: []report.Finding{{
				Pattern: "aggregate_in_code", Remedy: "aggregate", Method: "GET",
				Route: "/api/orders/*", Detail: "historical record from before 2026-09-16", AgentFixable: false,
			}},
		},
		{
			Profile: "hue",
			Findings: []report.Finding{{
				Pattern: "fan_out", Remedy: "batch", Method: "GET", Route: "/v1/lights/*",
				Detail: "fan-out", AgentFixable: true, SuggestedRoute: "/v1/lights",
			}},
		},
		{
			Profile: "ghost", // unknown profile: must be skipped, not panic
			Findings: []report.Finding{{
				Pattern: "fan_out", Remedy: "batch", Method: "GET", Route: "/x/*", AgentFixable: false,
			}},
		},
		{
			// The catalog names a route the API already exposes; the operator grants it.
			// Asking a model to design an endpoint that exists is the bug this pins.
			Profile: "inventory",
			Findings: []report.Finding{{
				Pattern: "fan_out", Remedy: "batch", Method: "GET", Route: "/api/orders/*",
				Detail:       "fan-out; the API exposes a collection route this profile does not grant",
				AgentFixable: false, GrantRouteMethod: "GET", GrantRoute: "/api/orders",
				ExtraCalls: 29,
			}},
		},
	}

	attachPrompts(records, reg)

	// API-change finding got a grounded prompt naming its declared routes.
	prompt := records[0].Findings[0].DesignPrompt
	if prompt == "" {
		t.Fatal("API-change finding got no design prompt")
	}
	if !strings.Contains(prompt, "API designer") || !strings.Contains(prompt, "/api/orders/*") {
		t.Errorf("prompt not grounded in the profile routes:\n%s", prompt)
	}
	// A read fan-out's prompt offers the server-side aggregate as a conditional
	// alternative, which is where the retired aggregate-in-code idea now lives.
	if !strings.Contains(prompt, "server-side aggregate") {
		t.Errorf("read fan-out prompt should offer the aggregate alternative:\n%s", prompt)
	}
	// A historical retired-remedy record renders but gets no prompt.
	if records[1].Findings[0].DesignPrompt != "" {
		t.Error("a retired-remedy record must not receive a design prompt")
	}
	// Agent-fixable finding is left alone (the fix is a route switch).
	if records[2].Findings[0].DesignPrompt != "" {
		t.Error("agent-fixable finding should not receive a design prompt")
	}
	// Unknown profile is skipped.
	if records[3].Findings[0].DesignPrompt != "" {
		t.Error("unknown profile should receive no prompt")
	}
	// A finding that names an existing-but-ungranted route is an operator action, not an
	// API change: it keeps its concrete answer and gets no "design an endpoint" prompt.
	grantRoute := records[4].Findings[0]
	if grantRoute.Class() != report.ClassGrantRoute {
		t.Errorf("finding with a catalog match classified as %q", grantRoute.Class())
	}
	if grantRoute.DesignPrompt != "" {
		t.Errorf("a route the API already exposes must not get an API-design prompt:\n%s", grantRoute.DesignPrompt)
	}
}

// runWith is the command run with args.
func runWith(t *testing.T, args ...string) error {
	t.Helper()
	was, flags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = was, flags })
	os.Args = append([]string{"test"}, args...)
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	return run()
}

// An option after the file name was ignored without a word (hunt-quality-653).
func TestAnOptionAfterTheFileNameIsRefused(t *testing.T) {
	if err := runWith(t, "audit.jsonl", "-o", "report.html"); err == nil || !strings.Contains(err.Error(), "left over") {
		t.Fatalf("an option after the file name: %v; want it refused", err)
	}
}
