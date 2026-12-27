package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/specgen"
)

func TestWriteDirHealthCheckLifecycle(t *testing.T) {
	dir := t.TempDir()
	withHealth := &specgen.Result{
		Preamble:    "// sdk\n",
		Description: "tool description\n",
		HealthCheck: "GET /readyz",
	}
	if err := writeDir(dir, withHealth); err != nil {
		t.Fatalf("write with health check: %v", err)
	}
	healthPath := filepath.Join(dir, "health_check.txt")
	if got, err := os.ReadFile(healthPath); err != nil || string(got) != "GET /readyz\n" {
		t.Fatalf("health_check.txt = %q, %v; want %q", got, err, "GET /readyz\n")
	}

	// Regeneration into the same directory must revoke the old designation when the
	// current spec has no unambiguous health route.
	withoutHealth := &specgen.Result{Preamble: "// sdk\n", Description: "tool description\n"}
	if err := writeDir(dir, withoutHealth); err != nil {
		t.Fatalf("rewrite without health check: %v", err)
	}
	if _, err := os.Stat(healthPath); !os.IsNotExist(err) {
		t.Fatalf("stale health_check.txt remains after regeneration: %v", err)
	}
}

func TestBundleJSONIncludesHealthCheck(t *testing.T) {
	res := &specgen.Result{
		Title:       "Example",
		Version:     "1.0.0",
		Global:      "api",
		HealthCheck: "GET /capacity",
		HealthNote:  "example note",
	}
	var got bytes.Buffer
	if err := printBundleJSON(&got, res); err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(got.Bytes(), &bundle); err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if bundle["health_check"] != "GET /capacity" {
		t.Fatalf("health_check = %#v, want %q", bundle["health_check"], "GET /capacity")
	}
	if bundle["health_note"] != "example note" {
		t.Fatalf("health_note = %#v, want %q", bundle["health_note"], "example note")
	}
}

// batch_of.json is written only when the spec declares a relation, and regeneration
// removes one the spec no longer declares: a stale file would keep naming a route to
// callers.
func TestWriteDirBatchOfLifecycle(t *testing.T) {
	dir := t.TempDir()
	with := &specgen.Result{Preamble: "// sdk\n", Description: "d\n", BatchOf: map[string][]string{"GET /items": {"GET /items/*"}}}
	if err := writeDir(dir, with); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "batch_of.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]string
	if err := json.Unmarshal(raw, &got); err != nil || len(got["GET /items"]) != 1 || got["GET /items"][0] != "GET /items/*" {
		t.Fatalf("batch_of.json = %s (%v)", raw, err)
	}
	if err := writeDir(dir, &specgen.Result{Preamble: "// sdk\n", Description: "d\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale batch_of.json remains after regeneration: %v", err)
	}
}

func TestBundleJSONIncludesBatchOf(t *testing.T) {
	var got bytes.Buffer
	if err := printBundleJSON(&got, &specgen.Result{BatchOf: map[string][]string{"GET /items": {"GET /items/*"}}}); err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		BatchOf map[string][]string `json:"batch_of"`
	}
	if err := json.Unmarshal(got.Bytes(), &bundle); err != nil || len(bundle.BatchOf["GET /items"]) != 1 {
		t.Fatalf("bundle batch_of = %v (%v)", bundle.BatchOf, err)
	}
}

// A programmatic consumer learns the base path the routes start with, so it does not
// have to read the servers itself to set an origin-only base_url.
func TestBundleJSONIncludesBasePath(t *testing.T) {
	var got bytes.Buffer
	if err := printBundleJSON(&got, &specgen.Result{BasePath: "/client/v4"}); err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		BasePath string `json:"base_path"`
	}
	if err := json.Unmarshal(got.Bytes(), &bundle); err != nil || bundle.BasePath != "/client/v4" {
		t.Fatalf("bundle base_path = %q (%v)", bundle.BasePath, err)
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
	if err := runWith(t, "api.json", "-only", "allow.json"); err == nil || !strings.Contains(err.Error(), "left over") {
		t.Fatalf("an option after the file name: %v; want it refused", err)
	}
}

// The catalog is every route, so a trimmed one is refused (hunt-quality-16).
func TestATrimmedCatalogIsRefused(t *testing.T) {
	if err := runWith(t, "-emit", "catalog", "-only", "allow.json", "api.json"); err == nil || !strings.Contains(err.Error(), "leave -only out") {
		t.Fatalf("-emit catalog with -only: %v; want it refused", err)
	}
}
