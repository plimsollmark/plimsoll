package grants

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/rootmapped"
	"github.com/plimsollmark/plimsoll/sandbox"
)

func writeGrants(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "grants.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLoadProfilePassHeadersAndSDKEnv: the two fields a standard client library needs
// load into the grant, and a name the broker owns fails at load, not at first call.
func TestLoadProfilePassHeadersAndSDKEnv(t *testing.T) {
	t.Setenv("CLAUDE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "claude": {
	      "base_url": "https://api.anthropic.com",
	      "allow": ["POST /v1/messages"],
	      "allowed_callers": ["agent-a"],
	      "token": {"type": "static", "env": "CLAUDE_TOKEN"},
	      "pass_headers": ["anthropic-version"],
	      "set_headers": {"anthropic-workspace-id": "wrkspc_operator"},
	      "sdk_env": {"ANTHROPIC_BASE_URL": "{origin}", "ANTHROPIC_API_KEY": "plimsoll-grant"}
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("claude")
	g := profile.Grant()
	if len(g.PassHeaders) != 1 || g.PassHeaders[0] != "anthropic-version" || len(g.SetHeaders) != 1 || g.SetHeaders["anthropic-workspace-id"] != "wrkspc_operator" ||
		g.SDKEnv["ANTHROPIC_BASE_URL"] != "{origin}" || g.SDKEnv["ANTHROPIC_API_KEY"] != "plimsoll-grant" {
		t.Fatalf("grant = %+v", g)
	}
	for _, bad := range []string{`"pass_headers": ["Authorization"]`, `"pass_headers": ["Content-Type"]`, `"pass_headers": ["X-Plimsoll-Guard"]`, `"pass_headers": ["x-api-key"]`,
		`"set_headers": {"x-api-key": "sk-ant-on-disk"}`, `"set_headers": {"Authorization": "Bearer x"}`, `"set_headers": {"anthropic-workspace-id": "a\nb"}`,
		`"pass_headers": ["OpenAI-Project"], "set_headers": {"openai-project": "proj_1"}`,
		`"sdk_env": {"PATH": "/x"}`, `"sdk_env": {"NODE_OPTIONS": "--require x"}`, `"sdk_env": {"HOST_API_SOCKET": "/x"}`, `"sdk_env": {"OPENAI_API_KEY": "a\nb"}`} {
		p := writeGrants(t, `{"profiles": {"claude": {"base_url": "https://api.anthropic.com", "allow": ["POST /v1/messages"],
		  "allowed_callers": ["agent-a"], "token": {"type": "static", "env": "CLAUDE_TOKEN"}, `+bad+`}}}`)
		if _, err := Load(p); err == nil {
			t.Errorf("Load accepted %s", bad)
		}
	}
}

// TestLoadProfileUploadFields: route_max_request_bytes, route_content_types and
// max_request_bytes load into the grant keyed by allow entry, and a key that is not a
// route, a limit over the ceiling or a type the broker does not forward fails the load.
func TestLoadProfileUploadFields(t *testing.T) {
	t.Setenv("MODEL_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "checker": {
	      "base_url": "https://api.example",
	      "allow": ["POST /v1/files", "POST /v1/responses", "POST /v1/asr/transcribe"],
	      "allowed_callers": ["agent-a"],
	      "token": {"type": "static", "env": "MODEL_TOKEN"},
	      "route_max_request_bytes": {"POST /v1/files": 16777216, "post /v1/asr/transcribe": 8388608},
	      "route_content_types": {"POST /v1/files": ["multipart/form-data"], "POST /v1/asr/transcribe": ["multipart/form-data"]},
	      "max_request_bytes": 50331648
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("checker")
	g := profile.Grant()
	files := sandbox.HostRoute{Method: "POST", Path: "/v1/files"}
	transcribe := sandbox.HostRoute{Method: "POST", Path: "/v1/asr/transcribe"}
	if g.RouteMaxRequestBytes[files] != 16<<20 || g.RouteMaxRequestBytes[transcribe] != 8<<20 || g.MaxRequestBytes != 48<<20 ||
		len(g.RouteContentTypes[files]) != 1 || g.RouteContentTypes[files][0] != "multipart/form-data" || len(g.RouteContentTypes[transcribe]) != 1 {
		t.Fatalf("grant = %+v", g)
	}
	for _, bad := range []string{
		`"route_max_request_bytes": {"/v1/files": 1}`,
		`"route_max_request_bytes": {"POST /v1/other": 1}`,
		`"route_max_request_bytes": {"POST /v1/files": 536870913}, "max_request_bytes": 1073741824`,
		`"route_max_request_bytes": {"POST /v1/files": 2097152}, "max_request_bytes": 1048576`,
		`"max_request_bytes": 1073741825`,
		`"route_content_types": {"POST /v1/files": ["multipart/*"]}`,
		`"route_content_types": {"POST /v1/files": []}`,
		`"route_content_types": {"POST /v1/responses": ["application/json"]}`,
	} {
		p := writeGrants(t, `{"profiles": {"checker": {"base_url": "https://api.example", "allow": ["POST /v1/files", "POST /v1/responses"],
		  "allowed_callers": ["agent-a"], "token": {"type": "static", "env": "MODEL_TOKEN"}, `+bad+`}}}`)
		if _, err := Load(p); err == nil {
			t.Errorf("Load accepted %s", bad)
		}
	}
}

func TestLoadProfile(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "hue-control": {
	      "base_url": "https://hue.internal",
	      "allow": ["PUT /v1/lights/*/on", "get /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"},
	      "scopes": ["lights:write"]
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, ok := r.Get("hue-control")
	if !ok {
		t.Fatal("profile hue-control not found")
	}
	g := profile.Grant()
	if g.BaseURL != "https://hue.internal" {
		t.Errorf("base_url = %q", g.BaseURL)
	}
	if len(g.Allow) != 2 || g.Allow[0].Method != "PUT" || g.Allow[0].Path != "/v1/lights/*/on" {
		t.Errorf("allow parsed wrong: %+v", g.Allow)
	}
	if g.Allow[1].Method != "GET" { // method upper-cased
		t.Errorf("method not normalized: %+v", g.Allow[1])
	}
	if _, ok := r.Get("nope"); ok {
		t.Error("unknown profile should not resolve")
	}
	if !profile.Allows("mcp-a") || profile.Allows("mcp-b") {
		t.Errorf("profile caller ACL not enforced")
	}
}

func TestLoadHealthCheck(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "hue-control": {
	      "base_url": "https://hue.internal",
	      "allow": ["GET /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"},
	      "health_check": "GET /v1/health"
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("hue-control")
	hc := profile.Grant().HealthCheck
	if hc == nil || hc.Method != "GET" || hc.Path != "/v1/health" {
		t.Fatalf("health_check parsed wrong: %+v", hc)
	}
}

func TestLoadCatalog(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "hue-control": {
	      "base_url": "https://hue.internal",
	      "allow": ["GET /v1/lights/*"],
	      "catalog": ["GET /v1/lights/*", "get /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"}
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("hue-control")
	cat := profile.Catalog()
	if len(cat) != 2 || cat[1].Method != "GET" || cat[1].Path != "/v1/lights" {
		t.Fatalf("catalog parsed wrong: %+v", cat)
	}
	// Catalog grants nothing: it is not part of the grant's Allow surface.
	if len(profile.Grant().Allow) != 1 {
		t.Errorf("catalog must not widen Allow: %+v", profile.Grant().Allow)
	}
}

func TestLoadBatchOf(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{"profiles": {"hue-control": {"base_url": "https://hue.internal", "allow": ["GET /v1/lights/*"],
	  "batch_of": {"get /v1/lights": ["GET /v1/lights/*", "GET /v1/rooms/*/lights/*"]},
	  "allowed_callers": ["mcp-a"], "token": {"type": "static", "env": "HUE_TOKEN"}}}}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("hue-control")
	got := profile.BatchOf()
	want := sandbox.HostRoute{Method: "GET", Path: "/v1/lights"}
	if len(got) != 2 || got[sandbox.HostRoute{Method: "GET", Path: "/v1/lights/*"}] != want || got[sandbox.HostRoute{Method: "GET", Path: "/v1/rooms/*/lights/*"}] != want {
		t.Fatalf("batch_of parsed wrong: %+v", got)
	}
	// The relation grants nothing: the batch route is not added to Allow.
	if len(profile.Grant().Allow) != 1 {
		t.Errorf("batch_of must not widen Allow: %+v", profile.Grant().Allow)
	}
	// BatchOf hands out a copy.
	delete(got, sandbox.HostRoute{Method: "GET", Path: "/v1/lights/*"})
	if len(profile.BatchOf()) != 2 {
		t.Error("a caller's edit reached the profile's relations")
	}
}

// A declaration that could never match a finding, or that is ambiguous, fails the load
// rather than sit there doing nothing.
func TestLoadRejectsBatchOfThatCannotApply(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	for name, batchOf := range map[string]string{
		"a write batch route":      `{"PUT /v1/lights": ["GET /v1/lights/*"]}`,
		"a write served route":     `{"GET /v1/lights": ["PUT /v1/lights/*"]}`,
		"no wildcard served":       `{"GET /v1/lights": ["GET /v1/config"]}`,
		"serves itself":            `{"GET /v1/lights/*": ["GET /v1/lights/*"]}`,
		"serves nothing":           `{"GET /v1/lights": []}`,
		"two batch routes":         `{"GET /v1/lights": ["GET /v1/lights/*"], "GET /v1/all": ["GET /v1/lights/*"]}`,
		"a route no grant holds":   `{"GET /v1/../admin": ["GET /v1/lights/*"]}`,
		"a malformed served route": `{"GET /v1/lights": ["/v1/lights/*"]}`,
	} {
		p := writeGrants(t, `{"profiles": {"hue-control": {"base_url": "https://hue.internal", "allow": ["GET /v1/lights/*"],
		  "batch_of": `+batchOf+`, "allowed_callers": ["mcp-a"], "token": {"type": "static", "env": "HUE_TOKEN"}}}}`)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "batch_of") {
			t.Errorf("%s: loaded: %v", name, err)
		}
	}
}

// A catalog route is named to an operator as the route to add, so one a grant could
// never hold is refused at load (v0.15.0 review, M2).
func TestLoadRejectsCatalogRoutesAGrantCannotHold(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	for _, route := range []string{"GET /v1/../admin", "GET /v1/..;/admin", "HEAD /v1/lights", "GET /v1/light*"} {
		p := writeGrants(t, `{"profiles": {"hue-control": {"base_url": "https://hue.internal", "allow": ["GET /v1/lights/*"],
		  "catalog": [`+strconv.Quote(route)+`], "allowed_callers": ["mcp-a"], "token": {"type": "static", "env": "HUE_TOKEN"}}}}`)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "catalog") {
			t.Errorf("catalog %q loaded: %v", route, err)
		}
	}
}

func TestLoadRejectsNonGetHealthCheck(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "hue-control": {
	      "base_url": "https://hue.internal",
	      "allow": ["GET /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"},
	      "health_check": "POST /v1/health"
	    }
	  }
	}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "must be a GET route") {
		t.Fatalf("Load() = %v, want a non-GET health_check rejection", err)
	}
}

func TestLoadAdviceModes(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	base := `"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"token":{"type":"static","env":"HUE_TOKEN"}`
	p := writeGrants(t, `{"profiles":{
	  "silent":{`+base+`},
	  "off":{`+base+`,"advice":"off"},
	  "operator":{`+base+`,"advice":"operator"},
	  "caller":{`+base+`,"advice":"caller"}
	}}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for name, want := range map[string]AdviceMode{
		"silent":   AdviceOff, // absent field defaults to off (opt-in)
		"off":      AdviceOff,
		"operator": AdviceOperator,
		"caller":   AdviceCaller,
	} {
		prof, ok := r.Get(name)
		if !ok {
			t.Fatalf("profile %q missing", name)
		}
		if got := prof.Advice(); got != want {
			t.Errorf("profile %q advice = %v, want %v", name, got, want)
		}
	}
	// A nil Profile advises nothing.
	if (*Profile)(nil).Advice() != AdviceOff {
		t.Error("nil profile should advise off")
	}
}

func TestLoadRejectsUnknownAdviceMode(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"token":{"type":"static","env":"HUE_TOKEN"},"advice":"loud"}}}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "advice") {
		t.Fatalf("expected an advice-mode error, got %v", err)
	}
}

func TestLoadAdviceRetention(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	base := `"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"token":{"type":"static","env":"HUE_TOKEN"}`
	p := writeGrants(t, `{"profiles":{
	  "silent":{`+base+`,"advice":"operator"},
	  "retain-none":{`+base+`,"advice":"operator","advice_retention":"none"},
	  "aggregate":{`+base+`,"advice":"operator","advice_retention":"aggregate"},
	  "detailed":{`+base+`,"advice":"operator","advice_retention":"detailed"}
	}}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for name, want := range map[string]AdviceRetention{
		"silent":      RetentionNone, // absent field defaults to none (opt-in)
		"retain-none": RetentionNone,
		"aggregate":   RetentionAggregate,
		"detailed":    RetentionDetailed,
	} {
		prof, ok := r.Get(name)
		if !ok {
			t.Fatalf("profile %q missing", name)
		}
		if got := prof.AdviceRetention(); got != want {
			t.Errorf("profile %q retention = %v, want %v", name, got, want)
		}
	}
	// A nil Profile retains nothing.
	if (*Profile)(nil).AdviceRetention() != RetentionNone {
		t.Error("nil profile should retain none")
	}
}

func TestLoadRejectsUnknownAdviceRetention(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"token":{"type":"static","env":"HUE_TOKEN"},"advice":"operator","advice_retention":"forever"}}}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "advice_retention") {
		t.Fatalf("expected an advice_retention error, got %v", err)
	}
}

func TestLoadRejectsTrailingDataAndInvalidProfileNames(t *testing.T) {
	for name, body := range map[string]string{
		"trailing data":          `{"profiles":{}} garbage`,
		"surrounding whitespace": `{"profiles":{" bad ":{"base_url":"https://x","allowed_callers":["test"]}}}`,
		"unsupported character":  `{"profiles":{"bad/name":{"base_url":"https://x","allowed_callers":["test"]}}}`,
	} {
		if _, err := Load(writeGrants(t, body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// TestLoadRejectsTheReservedProfileNameNone: plimsoll:grant in a run's bill of materials
// is the profile's name, or none when the request named no profile, so a profile called
// none (in any case) would make a granted run read as one without a grant.
func TestLoadRejectsTheReservedProfileNameNone(t *testing.T) {
	for _, name := range []string{"none", "None", "NONE"} {
		_, err := Load(writeGrants(t, `{"profiles":{"`+name+`":{"base_url":"https://x","allowed_callers":["test"]}}}`))
		if err == nil || !strings.Contains(err.Error(), "is reserved") {
			t.Errorf("profile %q: got %v, want it refused as reserved", name, err)
		}
	}
	if err := validateProfileName("nonexistent"); err != nil {
		t.Errorf("a name that merely starts with none was refused: %v", err)
	}
}

func TestLoadRejectsPreambleSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	grantsDir := filepath.Join(root, "config")
	if err := os.Mkdir(grantsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.js")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(grantsDir, "sdk.js")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	path := filepath.Join(grantsDir, "grants.json")
	body := `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"preamble_file":"sdk.js"}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected a symlinked preamble outside the grants directory to be rejected")
	}
}

func TestLoadRejectsForbiddenScope(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET /v1/x"],"allowed_callers":["test"],"scopes":["code:run"]}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for a code:run scope")
	}
}

func TestLoadRejectsMissingBaseURL(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"bad":{"allow":["GET /v1/x"],"allowed_callers":["test"]}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for missing base_url")
	}
}

func TestLoadRejectsUnsetTokenEnv(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET /v1/x"],"allowed_callers":["test"],"token":{"type":"static","env":"CR_DEFINITELY_UNSET_XYZ"}}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for an unset static token env")
	}
}

func TestLoadRejectsMalformedAllow(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET"],"allowed_callers":["test"]}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for a malformed allow entry")
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"bad":{"base_url":"https://x","allow":["GET /v1/x"],"allowed_callers":["test"],"oops":1}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for an unknown config field")
	}
}

func TestLoadFromEnvUnsetIsEmpty(t *testing.T) {
	t.Setenv("PLIMSOLL_GRANTS_FILE", "")
	r, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 0 {
		t.Errorf("expected empty registry, got %d profiles", r.Len())
	}
	if _, ok := r.Get("anything"); ok {
		t.Error("empty registry should resolve nothing")
	}
}

func TestLoadPreambleFile(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"preamble_file":"sdk.js"}}}`)
	// preamble_file resolves relative to the grants file, so put sdk.js next to it.
	if err := os.WriteFile(filepath.Join(filepath.Dir(p), "sdk.js"), []byte("globalThis.x = 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("p")
	if profile.Grant().Preamble != "globalThis.x = 1;" {
		t.Errorf("preamble = %q, want it loaded from sdk.js", profile.Grant().Preamble)
	}
}

// The grants file and a preamble_file it names are judged as the daemon reads them
// (internal/settings/configfile): a preamble another user could change enters every
// sandbox the profile grants, so it is named in FileModes beside the grants file.
func TestLoadJudgesFileModes(t *testing.T) {
	rootmapped.Need(t)
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"preamble_file":"sdk.js"}}}`)
	sdk := filepath.Join(filepath.Dir(p), "sdk.js")
	if err := os.WriteFile(sdk, []byte("globalThis.x = 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if r.FileModes() != nil {
		t.Fatalf("0600 files judged loose: %s", r.FileModes())
	}
	for path, name := range map[string]string{p: "grants file", sdk: "preamble_file"} {
		if err := os.Chmod(path, 0o620); err != nil {
			t.Fatal(err)
		}
		r, err := Load(p)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if f := r.FileModes(); f == nil || !strings.Contains(f.String(), path+" has mode 0620") {
			t.Fatalf("a group-writable %s judged as %v", name, f)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadRejectsPreambleFileTraversal(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"preamble_file":"../escape.js"}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for a preamble_file escaping the grants dir")
	}
}

func TestLoadRejectsPreambleAndFile(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"preamble":"y","preamble_file":"sdk.js"}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error when both preamble and preamble_file are set")
	}
}

// TestExampleProfileLoads loads the REAL committed example profile and its client
// file, proving the artifacts under docs/examples/grants wire into a valid grant
// rather than being prose that drifted from the loader. It is the only test that
// exercises preamble_file resolving a sibling path relative to the profile.
func TestExampleProfileLoads(t *testing.T) {
	t.Setenv("INVENTORY_JWT_SECRET", strings.Repeat("s", 32))
	r, err := Load("../../docs/examples/grants/grants.example.json")
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	p, ok := r.Get("inventory")
	if !ok {
		t.Fatal("inventory profile not found")
	}
	g := p.Grant()
	if g.BaseURL == "" || len(g.Allow) == 0 {
		t.Errorf("incomplete grant: %+v", g)
	}
	if !strings.Contains(g.Preamble, "globalThis.inventory") {
		t.Errorf("preamble was not loaded from inventory.client.js")
	}
}

func TestLoadRequiresAllowedCallers(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"]}}}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "allowed_callers") {
		t.Fatalf("Load error = %v, want required allowed_callers", err)
	}
}

func TestLoadRejectsWhitespaceScopeInjection(t *testing.T) {
	p := writeGrants(t, `{"profiles":{"p":{"base_url":"https://x","allow":["GET /a"],"allowed_callers":["test"],"scopes":["safe code:run"]}}}`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected a scope entry containing two tokens to be rejected")
	}
}

func TestNilRegistryGet(t *testing.T) {
	var r *Registry
	if _, ok := r.Get("x"); ok {
		t.Error("nil registry should resolve nothing")
	}
	if r.Len() != 0 {
		t.Error("nil registry Len should be 0")
	}
}

// TestRegistryIsFrozenAfterLoad verifies the registry hands out deep copies: a
// consumer mutating one run's grant (routes, scopes, or the top-level struct)
// must never change what the next Get returns. Without this, hostile-input
// handling anywhere downstream could permanently widen a loaded profile.
func TestRegistryIsFrozenAfterLoad(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "hue": {
	      "base_url": "https://hue.internal",
	      "allow": ["GET /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"},
	      "scopes": ["lights:read"]
	    }
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("hue")
	first := profile.Grant()
	first.BaseURL = "https://evil.example"
	first.Allow[0] = sandbox.HostRoute{Method: "DELETE", Path: "/admin"}
	first.Allow = append(first.Allow, sandbox.HostRoute{Method: "PUT", Path: "/v1/anything/*"})
	first.Scopes[0] = "everything:write"

	second := profile.Grant()
	if second.BaseURL != "https://hue.internal" {
		t.Fatalf("BaseURL mutated through a run's grant: %q", second.BaseURL)
	}
	if len(second.Allow) != 1 || second.Allow[0].Method != "GET" || second.Allow[0].Path != "/v1/lights" {
		t.Fatalf("Allow mutated through a run's grant: %+v", second.Allow)
	}
	if second.Scopes[0] != "lights:read" {
		t.Fatalf("Scopes mutated through a run's grant: %v", second.Scopes)
	}
	if first == second {
		t.Fatal("Grant() returned the same pointer twice")
	}
}

// A profile may raise its run's brokered-call budget for a workload that is a loop by
// design, and the ceiling is enforced at load time rather than at the first call, so a
// misconfigured profile fails while an operator is still looking at it.
func TestLoadMaxCalls(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	body := func(maxCalls string) string {
		return `{
	  "profiles": {
	    "stepper": {
	      "base_url": "https://plant.internal",
	      "allow": ["POST /v1/step"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"}` + maxCalls + `
	    }
	  }
	}`
	}

	r, err := Load(writeGrants(t, body(`, "max_calls": 6000`)))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("stepper")
	if got := profile.Grant().MaxCalls; got != 6000 {
		t.Errorf("MaxCalls = %d, want 6000", got)
	}
	if got := profile.Grant().CallBudget(); got != 6000 {
		t.Errorf("CallBudget() = %d, want 6000", got)
	}

	// Omitted means the default, and the grant says so by holding zero rather than by
	// copying the number, so a later change to the default cannot leave a stale copy.
	r, err = Load(writeGrants(t, body("")))
	if err != nil {
		t.Fatalf("load without max_calls: %v", err)
	}
	profile, _ = r.Get("stepper")
	if got := profile.Grant().MaxCalls; got != 0 {
		t.Errorf("MaxCalls = %d with no max_calls set, want 0", got)
	}
	if got := profile.Grant().CallBudget(); got != sandbox.DefaultMaxHostCalls {
		t.Errorf("CallBudget() = %d, want the default %d", got, sandbox.DefaultMaxHostCalls)
	}

	for _, bad := range []string{
		fmt.Sprintf(`, "max_calls": %d`, sandbox.MaxHostCallsCeiling+1),
		`, "max_calls": -1`,
	} {
		if _, err := Load(writeGrants(t, body(bad))); err == nil {
			t.Errorf("Load accepted%s; want a refusal", bad)
		}
	}
}

// TestLoadRouteMaxCalls: route_max_calls caps an allow entry as written there, and
// names nothing else.
func TestLoadRouteMaxCalls(t *testing.T) {
	t.Setenv("GPU_KEY", "key-12345")
	body := func(caps string) string {
		return `{"profiles": {"gpu": {"base_url": "https://gpu.internal",
	  "allow": ["post /v2/ep1/run", "GET /v2/ep1/status/*"], "allowed_callers": ["agent-a"],
	  "token": {"type": "static", "env": "GPU_KEY"}, "route_max_calls": ` + caps + `}}}`
	}
	r, err := Load(writeGrants(t, body(`{"POST /v2/ep1/run": 2}`)))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	profile, _ := r.Get("gpu")
	if got := profile.Grant().RouteMaxCalls; len(got) != 1 || got[sandbox.HostRoute{Method: "POST", Path: "/v2/ep1/run"}] != 2 {
		t.Fatalf("RouteMaxCalls = %v", got)
	}
	for _, bad := range []string{`{"POST /v2/ep2/run": 2}`, `{"POST /v2/ep1/run": 0}`, `{"/v2/ep1/run": 2}`} {
		if _, err := Load(writeGrants(t, body(bad))); err == nil {
			t.Errorf("Load accepted route_max_calls %s; want a refusal", bad)
		}
	}
	// An uncapped "*" over the capped route's fixed segment would carry "ep1.json" or
	// "0123" past the cap to an upstream that serves it as the capped route.
	wide := `{"profiles": {"gpu": {"base_url": "https://gpu.internal",
	  "allow": ["POST /v2/ep1/run", "POST /v2/*/run"], "allowed_callers": ["agent-a"],
	  "token": {"type": "static", "env": "GPU_KEY"}, "route_max_calls": {"POST /v2/ep1/run": 2}}}}`
	if _, err := Load(writeGrants(t, wide)); err == nil || !strings.Contains(err.Error(), "in place of a fixed segment") {
		t.Errorf("Load of a capped route beside a wildcard over it: %v; want the refusal", err)
	}
}

// TestLoadRefusesTwoSpellingsOfOneRoute (hunt-quality-12): each setting keyed by route
// refuses two keys that parse to one route, naming both spellings, instead of keeping
// whichever Go's map order wrote last. Keys for different routes still load.
func TestLoadRefusesTwoSpellingsOfOneRoute(t *testing.T) {
	t.Setenv("GPU_KEY", "key-12345")
	load := func(setting string) (*Registry, error) {
		return Load(writeGrants(t, `{"profiles": {"gpu": {"base_url": "https://gpu.internal",
	  "allow": ["POST /v1/run", "PUT /v1/run", "POST /v1/runs"], "allowed_callers": ["agent-a"],
	  "token": {"type": "static", "env": "GPU_KEY"}, `+setting+`}}}`))
	}
	for field, v := range map[string][3]string{
		"route_max_calls":         {"2", "50", "9"},
		"route_max_request_bytes": {"1024", "2048", "4096"},
		"route_content_types":     {`["text/plain"]`, `["multipart/form-data"]`, `["text/csv"]`},
	} {
		for name, c := range map[string]struct {
			keys string
			a, b string // the spellings the refusal names
		}{
			"three spellings": {`"POST /v1/run": ` + v[0] + `, "post /v1/run": ` + v[1] + `, "POST  /v1/run": ` + v[2], "POST  /v1/run", "POST /v1/run"},
			"method case":     {`"post /v1/run": ` + v[0] + `, "POST /v1/run": ` + v[1], "POST /v1/run", "post /v1/run"},
			"one value twice": {`"POST /v1/run": ` + v[0] + `, "POST /v1/run ": ` + v[0], "POST /v1/run", "POST /v1/run "},
			"a tab":           {`"POST /v1/run": ` + v[0] + `, "POST\t/v1/run": ` + v[1], "POST\t/v1/run", "POST /v1/run"},
		} {
			_, err := load(`"` + field + `": {` + c.keys + `}`)
			if err == nil {
				t.Errorf("%s, %s: loaded", field, name)
				continue
			}
			for _, want := range []string{`profile "gpu"`, field, strconv.Quote(c.a), strconv.Quote(c.b)} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s, %s: the refusal does not name %s: %v", field, name, want, err)
				}
			}
		}
		// One spelling each of three routes that differ by method or by one letter.
		r, err := load(`"` + field + `": {"post  /v1/run": ` + v[0] + `, "PUT /v1/run": ` + v[1] + `, "POST /v1/runs": ` + v[2] + `}`)
		if err != nil {
			t.Errorf("%s: three routes: %v", field, err)
			continue
		}
		p, _ := r.Get("gpu")
		g := p.Grant()
		if n := len(g.RouteMaxCalls) + len(g.RouteMaxRequestBytes) + len(g.RouteContentTypes); n != 3 {
			t.Errorf("%s: %d entries, want 3", field, n)
		}
	}
}

// TestLoadRefusesAStaticTokenNoRunCouldUse (hunt-quality-14): a static token whose bytes
// every run would refuse (a newline at its end, as a secret read from a file has) fails
// the load, naming the profile and the variable and never the value, for each placement.
func TestLoadRefusesAStaticTokenNoRunCouldUse(t *testing.T) {
	load := func(place string) error {
		_, err := Load(writeGrants(t, `{"profiles": {"lights": {"base_url": "https://api.example", "allow": ["GET /v1/x"],
	  "allowed_callers": ["agent-a"], "token": {"env": "HUNT14_TOKEN"`+place+`}}}}`))
		return err
	}
	const core = "test-key-0123456789abcdef"
	for _, place := range []string{``, `, "place": "header", "header": "x-k"`, `, "place": "basic", "username": "svc"`} {
		for _, token := range []string{core + "\n", core + "\r\n", " " + core, "Bearer " + core, core + "\t", core + "é", "\n", strings.Repeat("k", 8193)} {
			t.Setenv("HUNT14_TOKEN", token)
			err := load(place)
			if err == nil {
				t.Errorf("%s: loaded token %q", place, token)
				continue
			}
			if !strings.Contains(err.Error(), `profile "lights"`) || !strings.Contains(err.Error(), `token env "HUNT14_TOKEN"`) {
				t.Errorf("%s: the refusal does not name the profile and the variable: %v", place, err)
			}
			if strings.Contains(err.Error(), "0123456789") || strings.Contains(err.Error(), "test-key") {
				t.Errorf("%s: the refusal holds the token: %v", place, err)
			}
		}
		// The same token without the stray byte, one of every visible punctuation mark,
		// and the longest a run may send.
		for _, token := range []string{core, "!\"#$%&'()*+,-./:;<=>?@[]^_`{|}~", strings.Repeat("k", 8192)} {
			t.Setenv("HUNT14_TOKEN", token)
			if err := load(place); err != nil {
				t.Errorf("%s: refused a token a run can use: %v", place, err)
			}
		}
	}
}

// TestLoadRefusesAStaticTokenTooShortToLookFor: a static token under 8 bytes is one the
// broker's scan of an answer never looks for, so a route that echoes its request would
// hand it to the guest whole. It fails the load at every length under 8, for each
// placement, naming the profile and the variable and never the value; 8 bytes load.
func TestLoadRefusesAStaticTokenTooShortToLookFor(t *testing.T) {
	load := func(place string) error {
		_, err := Load(writeGrants(t, `{"profiles": {"lights": {"base_url": "https://api.example", "allow": ["GET /v1/x"],
	  "allowed_callers": ["agent-a"], "token": {"env": "SHORT_TOKEN"`+place+`}}}}`))
		return err
	}
	const secret = "Zq7#kP2x" // 8 bytes; its prefixes are the short tokens
	for _, place := range []string{``, `, "place": "header", "header": "x-k"`, `, "place": "basic", "username": "svc"`} {
		for n := 1; n < len(secret); n++ {
			t.Setenv("SHORT_TOKEN", secret[:n])
			err := load(place)
			if err == nil {
				t.Errorf("%s: loaded a token of %d bytes", place, n)
				continue
			}
			if !strings.Contains(err.Error(), `profile "lights"`) || !strings.Contains(err.Error(), `token env "SHORT_TOKEN"`) {
				t.Errorf("%s: the refusal of a %d-byte token does not name the profile and the variable: %v", place, n, err)
			}
			if n > 1 && strings.Contains(err.Error(), secret[:n]) {
				t.Errorf("%s: the refusal holds the %d-byte token: %v", place, n, err)
			}
			if !strings.Contains(err.Error(), "8 bytes") {
				t.Errorf("%s: the refusal of a %d-byte token does not give the least length: %v", place, n, err)
			}
		}
		t.Setenv("SHORT_TOKEN", secret)
		if err := load(place); err != nil {
			t.Errorf("%s: refused a token of %d bytes: %v", place, len(secret), err)
		}
	}
}

// TestOpenToEveryCallerNamesWildcardProfiles: "*" in allowed_callers opens a profile
// to every authenticated caller, so the registry names such profiles for the daemon to
// log at startup (external review of v0.10.0, finding 13, 2026-09-28).
func TestOpenToEveryCallerNamesWildcardProfiles(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	p := writeGrants(t, `{
	  "profiles": {
	    "shared": {"base_url": "https://hue.internal", "allow": ["GET /v1/lights"], "allowed_callers": ["*"], "token": {"type": "static", "env": "HUE_TOKEN"}},
	    "narrow": {"base_url": "https://hue.internal", "allow": ["GET /v1/lights"], "allowed_callers": ["mcp-a"], "token": {"type": "static", "env": "HUE_TOKEN"}}
	  }
	}`)
	r, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.OpenToEveryCaller(); len(got) != 1 || got[0] != "shared" {
		t.Fatalf("OpenToEveryCaller = %v, want [shared]", got)
	}
}

// A profile is off limits to calls inside a session unless it says otherwise, and the
// setting reaches the grant every dispatch gets.
func TestLoadAllowInSessions(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	body := func(extra string) string {
		return `{
	  "profiles": {
	    "lights": {
	      "base_url": "https://hue.internal",
	      "allow": ["GET /v1/lights"],
	      "allowed_callers": ["mcp-a"],
	      "token": {"type": "static", "env": "HUE_TOKEN"}` + extra + `
	    }
	  }
	}`
	}
	for _, c := range []struct {
		extra string
		want  bool
	}{{"", false}, {`, "allow_in_sessions": false`, false}, {`, "allow_in_sessions": true`, true}} {
		r, err := Load(writeGrants(t, body(c.extra)))
		if err != nil {
			t.Fatalf("load %q: %v", c.extra, err)
		}
		p, _ := r.Get("lights")
		if got := p.Grant().AllowInSessions; got != c.want {
			t.Errorf("%q: AllowInSessions = %v, want %v", c.extra, got, c.want)
		}
	}
}

// TestLoadRefusesTheTokenSecretInWhatTheGuestReceives (hunt-security-6): a profile that
// writes its static token, or its jwt signing secret, into sdk_env, the preamble (inline
// or from its file), the global's name or a set_headers value fails to load, naming the
// field and never the value; a token inside a longer value is found too; a token shorter
// than 8 bytes is matched only as a whole value; for HTTP basic authentication the base64
// the broker sends is found too; a placeholder key loads, and so does each near miss.
func TestLoadRefusesTheTokenSecretInWhatTheGuestReceives(t *testing.T) {
	const token = "test-token-0123456789abcdef"
	const secret = "0123456789abcdef0123456789abcdef-hs256"
	const ident = "TOK_0123456789ABCDEF" // a token that is also a JavaScript and a variable name
	t.Setenv("HUNT6_TOKEN", token)
	t.Setenv("HUNT6_SECRET", secret)
	t.Setenv("HUNT6_IDENT", ident)
	basic := `"token": {"type": "static", "env": "HUNT6_TOKEN", "place": "basic", "username": "svc"}`
	header := `"token": {"type": "static", "env": "HUNT6_TOKEN", "place": "header", "header": "x-k"}`
	identTok := `"token": {"type": "static", "env": "HUNT6_IDENT"}`
	basicForm := base64.StdEncoding.EncodeToString([]byte("svc:" + token))
	static := `"token": {"type": "static", "env": "HUNT6_TOKEN"}`
	jwt := `"token": {"type": "jwt", "secret_env": "HUNT6_SECRET", "audience": "api"}`
	profile := func(tok, extra string) string {
		return `{"profiles": {"p": {"base_url": "https://api.example", "allow": ["POST /v1/x"], "allowed_callers": ["user:a"], ` +
			tok + extra + `}}}`
	}
	for _, c := range []struct{ name, tok, extra, field string }{
		{"sdk_env exact", static, `, "sdk_env": {"OPENAI_API_KEY": "` + token + `"}`, `sdk_env "OPENAI_API_KEY"`},
		{"sdk_env inside a longer value", static, `, "sdk_env": {"OPENAI_BASE_URL": "{origin}/v1?k=` + token + `"}`, `sdk_env "OPENAI_BASE_URL"`},
		{"preamble", static, `, "preamble": "globalThis.k = '` + token + `';"`, "preamble"},
		{"set_headers", static, `, "set_headers": {"X-Auth-Token": "` + token + `"}`, `set_headers "X-Auth-Token"`},
		{"global", identTok, `, "global": "` + ident + `"`, "global"},
		{"sdk_env, its name the token too", identTok, `, "sdk_env": {"` + ident + `": "` + ident + `"}`, "sdk_env"},
		{"set_headers, its name the token too", identTok, `, "set_headers": {"` + ident + `": "` + ident + `"}`, "set_headers"},
		{"header placement", header, `, "sdk_env": {"API_KEY": "` + token + `"}`, `sdk_env "API_KEY"`},
		{"basic placement, the token", basic, `, "sdk_env": {"API_KEY": "` + token + `"}`, `sdk_env "API_KEY"`},
		{"basic placement, user:token", basic, `, "preamble": "const c = 'svc:` + token + `';"`, "preamble"},
		{"basic placement, what is sent", basic, `, "preamble": "const c = 'Basic ` + basicForm + `';"`, "preamble"},
		{"basic placement, what is sent in set_headers", basic, `, "set_headers": {"X-Auth": "Basic ` + basicForm + `"}`, `set_headers "X-Auth"`},
		{"jwt secret in sdk_env", jwt, `, "sdk_env": {"SIGNING_KEY": "` + secret + `"}`, `sdk_env "SIGNING_KEY"`},
		{"jwt secret in preamble", jwt, `, "preamble": "const s = '` + secret + `';"`, "preamble"},
	} {
		_, err := Load(writeGrants(t, profile(c.tok, c.extra)))
		if err == nil || !strings.Contains(err.Error(), c.field+" holds the profile's token secret") {
			t.Errorf("%s: err = %v, want the field %s named", c.name, err, c.field)
			continue
		}
		if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), ident) || strings.Contains(err.Error(), basicForm) {
			t.Errorf("%s: the error names the secret: %v", c.name, err)
		}
	}

	// The preamble from its file is the preamble.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sdk.js"), []byte("const k = '"+token+"';\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "grants.json")
	if err := os.WriteFile(p, []byte(profile(static, `, "preamble_file": "sdk.js"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "preamble holds the profile's token secret") {
		t.Errorf("preamble_file: err = %v", err)
	}

	// What still loads: a placeholder key, a value that shares all but the token's last
	// byte or is the token in another case, and a basic credential built from a
	// placeholder. (A token too short to tell from ordinary words no longer loads at all:
	// TestLoadRefusesAStaticTokenTooShortToLookFor.)
	for _, ok := range []string{
		profile(static, `, "sdk_env": {"OPENAI_BASE_URL": "{origin}/v1", "OPENAI_API_KEY": "plimsoll-grant"}`),
		profile(static, `, "sdk_env": {"API_KEY": "`+token[:len(token)-1]+`"}, "set_headers": {"X-A": "`+strings.ToUpper(token)+`"}`),
		profile(basic, `, "sdk_env": {"API_USER": "svc", "API_AUTH": "Basic `+base64.StdEncoding.EncodeToString([]byte("svc:placeholder"))+`"}`),
	} {
		if _, err := Load(writeGrants(t, ok)); err != nil {
			t.Errorf("load: %v", err)
		}
	}
}

// TestLoadRefusesOverrideHeaders (hunt-security-5): a profile that passes or sets a
// header a framework reads as the request's method or path fails to load, saying why.
func TestLoadRefusesOverrideHeaders(t *testing.T) {
	t.Setenv("HUNT5_TOKEN", "tok-12345")
	for _, extra := range []string{
		`"pass_headers": ["X-HTTP-Method-Override"]`, `"pass_headers": ["x-http-method"]`, `"pass_headers": ["X-Method-Override"]`,
		`"pass_headers": ["X-Original-URL"]`, `"pass_headers": ["x-rewrite-url"]`,
		`"set_headers": {"X-HTTP-METHOD-OVERRIDE": "DELETE"}`, `"set_headers": {"X-Original-Url": "/admin"}`,
	} {
		p := writeGrants(t, `{"profiles": {"p": {"base_url": "https://api.example", "allow": ["POST /v1/x"], "allowed_callers": ["user:a"], `+
			`"token": {"type": "static", "env": "HUNT5_TOKEN"}, `+extra+`}}}`)
		_, err := Load(p)
		if err == nil || !strings.Contains(err.Error(), "web frameworks and servers read it as the request's") {
			t.Errorf("%s: err = %v", extra, err)
		}
	}
}
