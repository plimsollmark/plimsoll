package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests create real, billable Docker Cloud sandboxes, through the API
// SANDBOX_DOCKERCLOUD_API selects (Connect unless it says rest), as plimsolld would:
// run the suite once per API. They skip unless DOCKERCLOUD_LIVE_REQUIRED=1, which only
// `make dockercloud-suite` sets, so a token in the environment alone runs nothing
// paid (the ordinary gate also strips it, Makefile NO_PAID_KEYS). Under it they need
// DOCKER_SBX_TOKEN, DOCKER_SBX_USERNAME and, for Connect, SANDBOX_DOCKERCLOUD_API_URL
// (REST defaults to its documented URL), and missing configuration fails instead of
// skipping, so a green deliberate run means the live service was actually exercised.
//
// Each test creates one or two sandboxes for a few seconds; at the published
// rate (from $0.07 an hour) the whole suite costs well under one cent.
func dockerCloudLive(t *testing.T) *DockerCloud {
	t.Helper()
	paidOptIn(t, "DOCKERCLOUD_LIVE_REQUIRED")
	token := os.Getenv("DOCKER_SBX_TOKEN")
	user := os.Getenv("DOCKER_SBX_USERNAME")
	api := os.Getenv("SANDBOX_DOCKERCLOUD_API")
	apiURL := os.Getenv("SANDBOX_DOCKERCLOUD_API_URL")
	if token == "" || user == "" || (apiURL == "" && api != dcAPIREST) {
		if os.Getenv("DOCKERCLOUD_LIVE_REQUIRED") == "1" {
			t.Fatal("the live dockercloud suite was required but DOCKER_SBX_TOKEN, DOCKER_SBX_USERNAME or (unless the API is rest) SANDBOX_DOCKERCLOUD_API_URL is not set")
		}
		t.Skip("DOCKER_SBX_TOKEN, DOCKER_SBX_USERNAME and (unless the API is rest) SANDBOX_DOCKERCLOUD_API_URL not set")
	}
	image, store := os.Getenv("SANDBOX_DOCKERCLOUD_IMAGE"), os.Getenv("SANDBOX_DOCKERCLOUD_STORE_IMAGE")
	if (image == "") == (store == "") {
		t.Fatal("exactly one of SANDBOX_DOCKERCLOUD_IMAGE and SANDBOX_DOCKERCLOUD_STORE_IMAGE must name the toolchain image for the live suite")
	}
	t.Logf("api %q, image %q, store image %q", api, image, store)
	return &DockerCloud{API: api, Token: token, Username: user, AuthURL: os.Getenv("SANDBOX_DOCKERCLOUD_AUTH_URL"), APIURL: apiURL, Image: image, StoreImage: store, DefaultTimeout: 60 * time.Second, MaxTimeout: 90 * time.Second,
		MaxVCPU: 1, MaxMemoryMB: 2048} // Micro, the smallest and cheapest size
}

// TestDockerCloudSmokeLive is the startup proof against the real service:
// capabilities, deny-all egress read back and probed from inside the guest, the
// wrapper's tools present, and the step working directory honored.
func TestDockerCloudSmokeLive(t *testing.T) {
	d := dockerCloudLive(t)
	start := time.Now()
	if err := d.SmokeTest(context.Background()); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	t.Logf("smoke passed in %v", time.Since(start))
}

func TestDockerCloudRunJavaScriptLive(t *testing.T) {
	d := dockerCloudLive(t)
	res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("dockercloud", 6*7)`})
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "dockercloud 42") || res.Isolation != IsolationVM {
		t.Fatalf("got exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	t.Logf("ok in %v", res.Duration)
}

func TestDockerCloudRunProjectLive(t *testing.T) {
	d := dockerCloudLive(t)
	res, err := d.RunProject(context.Background(), ProjectRequest{
		Files: []File{
			{Path: "lib/util.mjs", Content: "export const add = (a, b) => a + b;\n"},
			{Path: "main.mjs", Content: "import { add } from './lib/util.mjs';\nimport { writeFileSync } from 'node:fs';\nwriteFileSync('out.txt', String(add(2, 3)));\nconsole.log('sum', add(2, 3));\n"},
		},
		Steps:     []string{"node main.mjs"},
		Artifacts: []string{"out.txt", "absent.txt"},
	})
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 || !strings.Contains(res.Steps[0].Stdout, "sum 5") {
		t.Fatalf("got %+v", res)
	}
	if len(res.Artifacts) != 1 || res.Artifacts[0].Path != "out.txt" || string(res.Artifacts[0].Content) != "5" {
		t.Fatalf("artifacts = %+v", res.Artifacts)
	}
}

// TestDockerCloudBoundsLive proves the bounds the API does not provide: a flood is
// capped and reported as truncated, and a hung snippet is ended by the in-guest
// limit and reported as a timeout.
func TestDockerCloudBoundsLive(t *testing.T) {
	d := dockerCloudLive(t)
	d.MaxOutputBytes = 1024
	res, err := d.RunJavaScript(context.Background(), Request{Code: `process.stdout.write("x".repeat(1 << 20))`})
	if err != nil {
		t.Fatalf("flood: %v", err)
	}
	if !res.StdoutTruncated || len(res.Stdout) != 1024 {
		t.Fatalf("flood: truncated=%v len=%d", res.StdoutTruncated, len(res.Stdout))
	}
	res, err = d.RunJavaScript(context.Background(), Request{Code: `for (;;) {}`, Timeout: 8 * time.Second})
	if err != nil {
		t.Fatalf("hang: %v", err)
	}
	if !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("hang: %+v", res)
	}
}

func TestDockerCloudOrphanListingLive(t *testing.T) {
	d := dockerCloudLive(t)
	n, err := d.ReconcileOrphans(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if n != 0 {
		t.Fatalf("a fresh instance reaped %d sandboxes; it must only ever match its own name prefix", n)
	}
}

// TestDockerCloudGuardRuleLive applies a grant run's one network rule to a real
// sandbox, through the same undocumented call a grant run makes, and reads the
// effective policy back, as sealNetwork does before any granted code runs. No guest
// code runs. On REST it was a tripwire: on 2026-10-04 the call was accepted on a
// REST-created sandbox but the REST API then refused to report the policy (409
// "installed network policy is unavailable for this sandbox"), which is why openGuard
// refuses grants on REST. The read-back worked on 2026-12-11 and 2026-12-15, so the
// tripwire's job is done: on REST the test now logs what the read-back gave and passes,
// and whether grants on REST can be verified like Connect's is measured under queue 296
// before openGuard's refusal is lifted.
func TestDockerCloudGuardRuleLive(t *testing.T) {
	d := dockerCloudLive(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vm, err := d.create(ctx, time.Minute)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer d.destroy(ctx, vm)
	if err := d.verifyEgressDenied(ctx, vm); err != nil {
		t.Fatalf("before the rule: %v", err)
	}
	allow := []string{"example.com:443"}
	if err := d.putNetworkPolicy(ctx, vm, allow); err != nil {
		t.Fatalf("apply the rule: %v", err)
	}
	err = d.verifyEgress(ctx, vm, allow)
	if d.APIName() == dcAPIREST {
		if err == nil {
			t.Logf("REST read-back after the rule works: the policy reads back as %v; grants on REST stay refused until queue 296 measures them", allow)
		} else {
			t.Logf("REST read-back after the rule refused again, as on 2026-10-04 (openGuard's refusal of grants on REST stays right; queue 296): %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("read the rule back: %v", err)
	}
}
