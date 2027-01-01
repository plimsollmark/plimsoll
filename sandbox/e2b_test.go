package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/boundary"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/tiercheck"
)

// TestHostedMicroVMClaimsRefuseADoubleAnswer keeps the answers e2b and dockercloud share in
// one place (hostedMicroVMClaims): a provider that answers a shared claim again is refused
// before it declares anything.
func TestHostedMicroVMClaimsRefuseADoubleAnswer(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a provider answering a shared claim again was accepted")
		}
	}()
	hostedMicroVMClaims("test-double", "x.go", "A test.", map[boundary.Claim]boundary.Entry{boundary.WritablePlaces: {Not: "again"}})
}

// TestE2BCreateDeniesAllEgress verifies every ungranted E2B VM is created secured
// and with deny-all egress.
func TestE2BCreateDeniesAllEgress(t *testing.T) {
	var gotBody []byte
	var stamp e2bStamp
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			stamp.serveRecord(w, r) // every create reads its new sandbox back
			return
		}
		gotBody = stamp.takeFrom(r)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sandboxID":"sb-1","envdAccessToken":"envd-tok","trafficAccessToken":"traffic-tok"}`))
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}

	vm, err := e.create(context.Background(), 30*time.Second, e2bCreate{})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if vm.accessToken != "envd-tok" {
		t.Errorf("accessToken = %q, want envd-tok", vm.accessToken)
	}
	if vm.trafficAccessToken != "traffic-tok" {
		t.Errorf("trafficAccessToken = %q, want traffic-tok", vm.trafficAccessToken)
	}
	var body map[string]any
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("parse create body: %v", err)
	}
	if secure, _ := body["secure"].(bool); !secure {
		t.Errorf("create body must request secured access (secure=true): %s", gotBody)
	}
	net, ok := body["network"].(map[string]any)
	if !ok {
		t.Fatalf("run missing network config in create body: %s", gotBody)
	}
	if deny, _ := net["denyOut"].([]any); len(deny) != 1 || deny[0] != "0.0.0.0/0" {
		t.Errorf("denyOut = %v, want [0.0.0.0/0]", net["denyOut"])
	}
	if _, hasAllow := net["allowOut"]; hasAllow {
		t.Errorf("run must not allow any outbound host: %s", gotBody)
	}
	if allowPublic, ok := net["allowPublicTraffic"].(bool); !ok || allowPublic {
		t.Errorf("allowPublicTraffic = %v, want false", net["allowPublicTraffic"])
	}
	if _, hasEnvs := body["envVars"]; hasEnvs {
		t.Errorf("untrusted VM must not receive host-API environment variables: %s", gotBody)
	}
}

func TestE2BCreateGrantUsesAllowlistAndBetaHeaderTransform(t *testing.T) {
	var gotBody []byte
	var stamp e2bStamp
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			stamp.serveRecord(w, r)
			return
		}
		gotBody = stamp.takeFrom(r)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sandboxID":"sb-guard","envdAccessToken":"envd","trafficAccessToken":"traffic"}`))
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	cfg := &e2bGuardConfig{
		Endpoint: &guardEndpoint{URL: "https://guard.example/v1/e2b/guard", Host: "guard.example", Path: "/v1/e2b/guard"},
		Token:    "crg_test-token",
	}
	if _, err := e.create(context.Background(), 30*time.Second, e2bCreate{guard: cfg}); err != nil {
		t.Fatalf("create: %v", err)
	}
	var body struct {
		Network struct {
			DenyOut  []string `json:"denyOut"`
			AllowOut []string `json:"allowOut"`
			Rules    map[string][]struct {
				Transform struct {
					Headers map[string]string `json:"headers"`
				} `json:"transform"`
			} `json:"rules"`
		} `json:"network"`
	}
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("parse create body: %v", err)
	}
	if len(body.Network.DenyOut) != 1 || body.Network.DenyOut[0] != "0.0.0.0/0" {
		t.Fatalf("denyOut = %v, want deny-all", body.Network.DenyOut)
	}
	if len(body.Network.AllowOut) != 1 || body.Network.AllowOut[0] != "guard.example" {
		t.Fatalf("allowOut = %v, want only guard.example", body.Network.AllowOut)
	}
	rules := body.Network.Rules["guard.example"]
	if len(rules) != 1 || rules[0].Transform.Headers[EgressGuardHeader] != "crg_test-token" {
		t.Fatalf("rules = %+v, want one injected guard header", body.Network.Rules)
	}
}

func TestE2BGuardKeepsCustomerCredentialInBroker(t *testing.T) {
	t.Parallel()
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	e := &E2B{APIKey: "k", GuardURL: "https://guard.example/v1/e2b/guard"}
	grant := &HostAPIGrant{BaseURL: upstream.URL, Allow: []HostRoute{{Method: "GET", Path: "/v1/items"}}, Minter: StaticToken("customer-secret")}
	cfg, cleanup, err := e.openGuard(context.Background(), grant, time.Minute)
	if err != nil {
		t.Fatalf("open guard: %v", err)
	}
	defer cleanup()
	if strings.Contains(hostGuardSDKModule(grant, cfg.Endpoint.URL, ""), "customer-secret") || strings.Contains(hostGuardSDKModule(grant, cfg.Endpoint.URL, ""), cfg.Token) {
		t.Fatal("E2B guest module contains a customer or guard credential")
	}
	resp := e.EgressGuardCall(context.Background(), cfg.Token, GuardRequest{Method: http.MethodGet, RawTarget: "/v1/items"})
	if resp.Status != http.StatusOK || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("guard response = %+v, want upstream response", resp)
	}
	if gotAuth != "Bearer customer-secret" {
		t.Fatalf("upstream Authorization = %q, want broker-injected customer credential", gotAuth)
	}
	cleanup()
	if resp := e.EgressGuardCall(context.Background(), cfg.Token, GuardRequest{Method: http.MethodGet, RawTarget: "/v1/items"}); resp.Status != http.StatusUnauthorized {
		t.Fatalf("expired guard status = %d, want 401", resp.Status)
	}
}

func TestParseE2BGuardURL(t *testing.T) {
	got, err := parseE2BGuardURL("https://Guard.Example")
	if err != nil || got.URL != "https://Guard.Example/v1/e2b/guard" || got.Host != "guard.example" {
		t.Fatalf("parsed guard = %+v, err=%v", got, err)
	}
	for _, raw := range []string{
		"http://guard.example/v1/e2b/guard",
		"https://localhost/v1/e2b/guard",
		"https://guard.example:8443/v1/e2b/guard",
		"https://guard.example/v1/e2b/guard?x=1",
		"https://guard.example/v1/../guard",
		// E2B's rule takes a domain name and refuses an address at create.
		"https://203.0.113.7/v1/e2b/guard",
		"https://[2001:db8::7]/v1/e2b/guard",
	} {
		if _, err := parseE2BGuardURL(raw); err == nil {
			t.Errorf("parseE2BGuardURL(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestE2BRunProcessPropagatesDeadlineToEnvd(t *testing.T) {
	var timeoutHeader string
	var envdToken, trafficToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timeoutHeader = r.Header.Get("Connect-Timeout-Ms")
		envdToken = r.Header.Get("X-Access-Token")
		trafficToken = r.Header.Get("e2b-traffic-access-token")
		w.Header().Set("Content-Type", "application/connect+json")
		_, _ = w.Write(frame(0, []byte(`{"event":{"end":{"exitCode":0,"exited":true}}}`)))
		_, _ = w.Write(frame(0x2, []byte(`{}`)))
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", EnvdHost: func(string) string { return srv.URL }}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := e.runProcess(ctx, e2bVM{id: "sb", accessToken: "tok", trafficAccessToken: "traffic"}, "true", nil, ""); err != nil {
		t.Fatal(err)
	}
	ms, err := strconv.Atoi(timeoutHeader)
	if err != nil || ms < 1 || ms > 2000 {
		t.Fatalf("Connect-Timeout-Ms = %q, want 1..2000", timeoutHeader)
	}
	if envdToken != "tok" || trafficToken != "traffic" {
		t.Fatalf("envd auth headers = (%q, %q), want (tok, traffic)", envdToken, trafficToken)
	}
}

func TestE2BReadFileDistinguishesMissingFromInfrastructureFailure(t *testing.T) {
	status := http.StatusNotFound
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("failure"))
	}))
	defer srv.Close()
	e := &E2B{EnvdHost: func(string) string { return srv.URL }}
	if _, found, err := e.readFile(context.Background(), e2bVM{id: "sb", accessToken: "tok"}, "/x", 1<<20); err != nil || found {
		t.Fatalf("404: found=%v err=%v, want missing without error", found, err)
	}
	status = http.StatusInternalServerError
	if _, _, err := e.readFile(context.Background(), e2bVM{id: "sb", accessToken: "tok"}, "/x", 1<<20); err == nil {
		t.Fatal("500 was silently treated as a missing artifact")
	}
}

func TestE2BUsesEarlierCallerDeadlineForVM(t *testing.T) {
	var createTimeout float64
	var stamp e2bStamp
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sandboxes" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.Unmarshal(stamp.takeFrom(r), &body)
			createTimeout, _ = body["timeout"].(float64)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sb-1","envdAccessToken":"access","trafficAccessToken":"traffic"}`))
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodGet:
			stamp.serveRecord(w, r)
		case r.URL.Path == "/process.Process/Start":
			_, _ = w.Write(frame(0, []byte(`{"event":{"end":{"exitCode":0,"exited":true}}}`)))
			_, _ = w.Write(frame(0x2, []byte(`{}`)))
		case r.URL.Path == "/files" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := e.RunJavaScript(ctx, Request{Code: "1", Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if createTimeout > 11 {
		t.Fatalf("VM timeout = %.0fs, want caller budget + 10s backstop", createTimeout)
	}
}

func TestE2BRejectsHostAPIGrantsWithoutGuardBeforeCreatingVM(t *testing.T) {
	created := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		created = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	grant := &HostAPIGrant{BaseURL: "https://host.internal"}
	if _, err := e.RunJavaScript(context.Background(), Request{Code: "1", Grant: grant}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("RunJavaScript err = %v, want ErrUnsupported", err)
	}
	if _, err := e.RunProject(context.Background(), ProjectRequest{Steps: []string{"true"}, Grant: grant}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("RunProject err = %v, want ErrUnsupported", err)
	}
	if created {
		t.Fatal("E2B created a VM for a rejected host-API grant")
	}
}

// TestE2BCreateFailsClosedWithoutEnvdToken verifies that a secure-mode create whose
// response carries no envd access token is treated as an error (and the sandbox is
// killed), never as a usable VM with an unauthenticated data plane.
func TestE2BCreateFailsClosedWithoutEnvdToken(t *testing.T) {
	killed := make(chan string, 1)
	srv := httptest.NewServer(createAnswering(t, `{"sandboxID":"sb-2"}`, true, killed))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}

	if _, err := e.create(context.Background(), 30*time.Second, e2bCreate{}); err == nil {
		t.Fatal("create without envdAccessToken must fail closed")
	}
	select {
	case path := <-killed:
		if path != "/sandboxes/sb-2" {
			t.Errorf("killed %q, want /sandboxes/sb-2", path)
		}
	case <-time.After(5 * time.Second):
		t.Error("token-less sandbox was not killed")
	}
}

func TestE2BCreateFailsClosedWithoutTrafficToken(t *testing.T) {
	killed := make(chan string, 1)
	srv := httptest.NewServer(createAnswering(t, `{"sandboxID":"sb-traffic","envdAccessToken":"envd"}`, true, killed))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}

	if _, err := e.create(context.Background(), 30*time.Second, e2bCreate{}); err == nil || !strings.Contains(err.Error(), "traffic access token") {
		t.Fatalf("err = %v, want a missing traffic-token failure", err)
	}
	select {
	case path := <-killed:
		if path != "/sandboxes/sb-traffic" {
			t.Errorf("killed %q, want /sandboxes/sb-traffic", path)
		}
	case <-time.After(5 * time.Second):
		t.Error("traffic-token-less sandbox was not killed")
	}
}

// TestE2BCreateNoSilentLeakOnUnparseableResponse verifies that a 2xx create whose
// body has no parseable sandbox ID fails with a clear error (and does not pretend a
// VM was created). There is nothing to reap because no ID was recovered — the point
// is that the failure is explicit, not a usable-looking zero VM.
func TestE2BCreateNoSilentLeakOnUnparseableResponse(t *testing.T) {
	var deletes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes++
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`this is not json`))
	}))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	vm, err := e.create(context.Background(), 30*time.Second, e2bCreate{})
	if err == nil || !strings.Contains(err.Error(), "sandbox ID") {
		t.Fatalf("err = %v, want an explicit no-sandbox-ID error", err)
	}
	if vm.id != "" {
		t.Errorf("returned a non-empty vm on failure: %+v", vm)
	}
	if deletes != 0 {
		t.Errorf("attempted %d deletes for an unidentifiable sandbox; nothing to reap", deletes)
	}
}

// TestE2BStreamTransferBudget verifies the whole-stream transfer cap fires: a process
// that keeps emitting in-bound frames past maxStreamTransferBytes is aborted rather
// than read forever (a flood-DoS guard beyond the per-frame and per-output caps).
func TestE2BStreamTransferBudget(t *testing.T) {
	pr, pw := io.Pipe()
	go func() {
		// One big-but-legal frame just under the total budget, then another that
		// tips it over — the reader must reject before consuming without bound.
		big := make([]byte, maxConnectFrameBytes)
		for i := 0; i < (maxStreamTransferBytes/maxConnectFrameBytes)+2; i++ {
			if _, err := pw.Write(frame(0, big)); err != nil {
				return
			}
		}
		_ = pw.Close()
	}()
	err := readConnectStream(pr, func([]byte) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "transfer budget") {
		t.Fatalf("err = %v, want a transfer-budget rejection", err)
	}
}

// TestE2BVerifyResourcesFailsClosed verifies configured resource values are hard
// maximums, not minimum floors that accidentally authorize a larger hostile VM.
func TestE2BVerifyResourcesFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sandboxes/sb" || r.Header.Get("X-API-Key") != "k" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"memoryMB":512,"cpuCount":2,"diskSizeMB":1024}`))
	}))
	defer srv.Close()

	e := &E2B{APIKey: "k", APIBase: srv.URL, MaxMemoryMB: 256}
	err := e.verifyResources(context.Background(), e2bVM{id: "sb"})
	if err == nil || !strings.Contains(err.Error(), "exceeds memory cap") {
		t.Fatalf("err = %v, want an over-cap failure", err)
	}

	// Every reported dimension at or below its maximum succeeds.
	e.MaxMemoryMB, e.MaxVCPU, e.MaxDiskMB = 512, 2, 1024
	if err := e.verifyResources(context.Background(), e2bVM{id: "sb"}); err != nil {
		t.Fatalf("resource caps met but verify failed: %v", err)
	}

	// No cap configured -> skipped entirely (no API call needed).
	e.MaxMemoryMB, e.MaxVCPU, e.MaxDiskMB = 0, 0, 0
	e.APIBase = "http://127.0.0.1:1"
	if err := e.verifyResources(context.Background(), e2bVM{id: "sb"}); err != nil {
		t.Fatalf("unconfigured verify should be a no-op, got %v", err)
	}
}

func TestE2BVerifyResourcesDistinguishesZeroFromMissingDisk(t *testing.T) {
	response := `{"memoryMB":512,"cpuCount":2,"diskSizeMB":0}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(response))
	}))
	defer srv.Close()

	e := &E2B{APIKey: "k", APIBase: srv.URL, MaxDiskMB: 1024}
	if err := e.verifyResources(context.Background(), e2bVM{id: "sb"}); err != nil {
		t.Fatalf("present zero-MiB disk allocation is within cap: %v", err)
	}
	response = `{"memoryMB":512,"cpuCount":2}`
	if err := e.verifyResources(context.Background(), e2bVM{id: "sb"}); err == nil || !strings.Contains(err.Error(), "omitted diskSizeMB") {
		t.Fatalf("missing diskSizeMB err = %v, want fail-closed presence error", err)
	}
}

func TestE2BRejectsUnsupportedResourceConfiguration(t *testing.T) {
	for _, e := range []*E2B{
		{MaxVCPU: 0.5},
		{PidsLimit: 64},
		{MaxVCPU: math.NaN()},
	} {
		if err := e.validateResourceConfig(); err == nil {
			t.Errorf("validateResourceConfig(%+v) succeeded, want rejection", e)
		}
	}
}

// e2bSmokeCalls records what the fake control-plane/envd server observed during a
// SmokeTest, so tests can assert the smoke exercised the real run mechanics.
type e2bSmokeCalls struct {
	stagedPaths []string
	procCmd     string
	procCwd     string
	procEnvs    map[string]string
	starts      int        // every process started, the language probe included
	argvs       [][]string // every process's command line, in order
	deleted     bool
	creates     int    // sandboxes made
	end         string // the end event's object when a test scripts one; "" is exited with exitCode
	// How the read of the session's node ends (the start by /usr/bin/env with the closed
	// PATH): its stdout, stderr and exit. The zero value answers v24.11.1, exit 0.
	sessionNodeOut, sessionNodeErr string
	sessionNodeExit                int
	// sessionNodeStart is that start as the fake saw it: who, where, and its command line.
	sessionNodeUser, sessionNodeCwd string
	sessionNodeArgv                 []string
}

// e2bSmokeFake serves the minimal control-plane + envd surface SmokeTest touches,
// scripting the probe's stdout report and exit code.
func e2bSmokeFake(t *testing.T, report string, exitCode int) (*httptest.Server, *e2bSmokeCalls) {
	t.Helper()
	calls := &e2bSmokeCalls{}
	var stamp e2bStamp
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sandboxes" && r.Method == http.MethodPost:
			stamp.takeFrom(r)
			calls.creates++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sb-smoke","envdAccessToken":"envd","trafficAccessToken":"traffic"}`))
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodGet:
			stamp.serveRecord(w, r)
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodDelete:
			calls.deleted = true
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/files" && r.Method == http.MethodPost:
			mr, err := r.MultipartReader()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				// Part.FileName() strips directories; envd routes by the RAW filename
				// param, so read it from the header like the real server does.
				_, params, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
				calls.stagedPaths = append(calls.stagedPaths, params["filename"])
			}
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/process.Process/Start":
			raw, _ := io.ReadAll(r.Body)
			var start struct {
				Process struct {
					Cmd  string            `json:"cmd"`
					Args []string          `json:"args"`
					Cwd  string            `json:"cwd"`
					Envs map[string]string `json:"envs"`
				} `json:"process"`
			}
			if len(raw) > 5 {
				_ = json.Unmarshal(raw[5:], &start) // strip the connect envelope header
			}
			calls.starts++
			calls.argvs = append(calls.argvs, append([]string{start.Process.Cmd}, start.Process.Args...))
			if start.Process.Cmd == "/usr/bin/env" {
				// The read of the session's node (readSessionNode): env with the closed PATH.
				calls.sessionNodeUser, _, _ = r.BasicAuth()
				calls.sessionNodeCwd = start.Process.Cwd
				calls.sessionNodeArgv = append([]string{start.Process.Cmd}, start.Process.Args...)
				stdout, stderr := calls.sessionNodeOut, calls.sessionNodeErr
				if stdout == "" && stderr == "" && calls.sessionNodeExit == 0 {
					stdout = "v24.11.1"
				}
				w.Header().Set("Content-Type", "application/connect+json")
				_, _ = w.Write(frame(0, []byte(`{"event":{"data":{"stdout":"`+base64.StdEncoding.EncodeToString([]byte(stdout))+`","stderr":"`+base64.StdEncoding.EncodeToString([]byte(stderr))+`"}}}`)))
				_, _ = w.Write(frame(0, []byte(`{"event":{"end":{"exitCode":`+strconv.Itoa(calls.sessionNodeExit)+`,"exited":true}}}`)))
				_, _ = w.Write(frame(0x2, []byte(`{}`)))
				return
			}
			out := report
			if strings.Contains(strings.Join(start.Process.Args, " "), "python3") {
				out = "javascript\npython\n" // the language probe (LanguageProbe): this template runs both
			} else {
				calls.procCmd, calls.procCwd, calls.procEnvs = start.Process.Cmd, start.Process.Cwd, start.Process.Envs
			}
			w.Header().Set("Content-Type", "application/connect+json")
			stdout := base64.StdEncoding.EncodeToString([]byte(out))
			_, _ = w.Write(frame(0, []byte(`{"event":{"data":{"stdout":"`+stdout+`"}}}`)))
			end := `{"exitCode":` + strconv.Itoa(exitCode) + `,"exited":true}`
			if calls.end != "" {
				end = calls.end
			}
			_, _ = w.Write(frame(0, []byte(`{"event":{"end":`+end+`}}`)))
			_, _ = w.Write(frame(0x2, []byte(`{}`)))
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, calls
}

// TestE2BSmokeTestRecordsTheCapsItReadsBack runs the smoke test with every resource cap
// set, so it takes the path that records memory-limit, cpu-limit and writable-bounds as
// proved by the read-back (the other smoke tests here set none, and record them skipped),
// and with a cap the microVM exceeds, which refuses as before.
func TestE2BSmokeTestRecordsTheCapsItReadsBack(t *testing.T) {
	t.Parallel()
	srv, _ := e2bSmokeFake(t, testSmokeReport("v22.23.4", "/home/user/project", ""), 0)
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }, MaxMemoryMB: 512, MaxVCPU: 2, MaxDiskMB: 1024}
	if err := e.SmokeTest(context.Background()); err != nil {
		t.Fatalf("SmokeTest with every cap met: %v", err)
	}
	e.MaxMemoryMB = 256
	if err := e.SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds memory cap") {
		t.Fatalf("SmokeTest under a cap the microVM exceeds: %v, want the over-cap refusal", err)
	}
}

// A language question E2B does not answer fails the startup test: it used to be dropped, and the daemon said it served
// JavaScript alone until its next restart (hunt-quality-433).
func TestE2BSmokeTestFailsOnAnUnansweredLanguageQuestion(t *testing.T) {
	t.Parallel()
	srv, _ := e2bSmokeFake(t, testSmokeReport("v22.23.4", "/home/user/project", ""), 0)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("python3")) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		inner.ServeHTTP(w, r)
	})
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
	if err := e.SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), "language probe") {
		t.Fatalf("SmokeTest: %v, want the language probe's failure", err)
	}
}

// TestE2BSmokeTestVerifiesTemplateEndToEnd proves the startup smoke drives the
// exact project-run mechanics: multi-file staging into the project dir, a probe
// launched via `sh <script>` with the project cwd, and teardown afterwards.
func TestE2BSmokeTestVerifiesTemplateEndToEnd(t *testing.T) {
	t.Parallel()
	srv, calls := e2bSmokeFake(t, testSmokeReport("v22.23.4", "/home/user/project", ""), 0)
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
	if err := e.SmokeTest(context.Background()); err != nil {
		t.Fatalf("SmokeTest: %v", err)
	}
	wantStaged := []string{"/home/user/project/plimsoll-smoke.cjs", "/tmp/plimsoll-smoke-step.sh"}
	for _, want := range wantStaged {
		found := false
		for _, got := range calls.stagedPaths {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("smoke did not stage %q (staged: %v)", want, calls.stagedPaths)
		}
	}
	if calls.procCmd != "sh" || calls.procCwd != "/home/user/project" {
		t.Errorf("probe ran as (%q, cwd %q), want the project-step path (sh, /home/user/project)", calls.procCmd, calls.procCwd)
	}
	if !calls.deleted {
		t.Error("smoke did not tear down its throwaway sandbox")
	}
	// The language probe found python3, so the provider states both languages.
	if got := e.Environments().Project.Languages; len(got) != 2 || got[0] != LanguageJavaScript || got[1] != LanguagePython {
		t.Errorf("languages after the smoke = %v, want javascript and python", got)
	}
}

// TestE2BSmokeTestFailsClosed verifies each behavioral check actually gates
// startup: open egress, a missing toolchain (exit 127), an unparseable report,
// and a dishonored working directory must all be errors, and the throwaway
// sandbox must be reaped even on failure.
func TestE2BSmokeTestFailsClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		report   string
		exitCode int
		wantErr  string
	}{
		{"egress open", testSmokeReport("v22.23.4", "/home/user/project", "https://1.1.1.1"), 0, "egress is OPEN"},
		// E2B's row lists silent alone: a REFUSED reply, closed on Docker Cloud, refuses here.
		{"dns refused", testSmokeReportWith("v22.23.4", "/home/user/project", refusedEverywhere), 0, "a refused reply, which e2b's row"},
		{"earlier report", `{"node":"v22.23.4","cwd":"/home/user/project","egressOpen":[]}`, 0, "reached no verdict"},
		{"missing toolchain", ``, 127, "exited 127"},
		{"garbage report", `not json`, 0, "unparseable probe report"},
		{"wrong cwd", testSmokeReport("v22.23.4", "/", ""), 0, "project dir"},
		{"no node version", testSmokeReport("", "/home/user/project", ""), 0, "no node version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := e2bSmokeFake(t, tc.report, tc.exitCode)
			e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
			err := e.SmokeTest(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if !calls.deleted {
				t.Error("failed smoke leaked its throwaway sandbox")
			}
		})
	}
}

// A single run starts no node program of plimsoll's inside the machine, only the guest's
// own node and sh, so a template whose node is too old for sessionkit.NodeSignalFlag
// (E2B's base carried v20.9.0 on 2026-11-20) serves the startup check, a snippet and a
// project; no command any of them sends carries the flag (finding rust-native-helper-35).
func TestE2BSingleRunsServeANodeTooOldForSessions(t *testing.T) {
	t.Parallel()
	srv, calls := e2bSmokeFake(t, testSmokeReport("v20.9.0", "/home/user/project", ""), 0)
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
	ctx := context.Background()
	if err := e.SmokeTest(ctx); err != nil {
		t.Fatalf("SmokeTest on node v20.9.0: %v", err)
	}
	if got := e.smokeStepNode(); got != "v20.9.0" {
		t.Errorf("the smoke test kept the steps' node %q, want v20.9.0", got)
	}
	res, err := e.RunJavaScript(ctx, Request{Code: `console.log(1)`, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("a snippet on node v20.9.0: %+v, %v", res, err)
	}
	tiercheck.Stated(t, "snippet", res.Isolation, e.IsolationClass())
	pres, err := e.RunProject(ctx, ProjectRequest{Files: []File{{Path: "main.js", Content: "console.log(1)"}},
		Steps: []string{sessionkit.GuestNode + " main.js"}, Timeout: 5 * time.Second})
	if err != nil || pres.Outcome != ProjectOutcomeCompleted {
		t.Fatalf("a project on node v20.9.0: %+v, %v", pres, err)
	}
	tiercheck.Stated(t, "project", pres.Isolation, e.IsolationClass())
	if len(calls.argvs) < 5 {
		t.Fatalf("the fake saw %d process starts, want the smoke test's three, a snippet's and a step's", len(calls.argvs))
	}
	for _, argv := range calls.argvs {
		if slices.Contains(argv, sessionkit.NodeSignalFlag) || strings.Contains(strings.Join(argv, " "), sessionkit.NodeSignalFlag) {
			t.Errorf("a single run sent %q, which carries %s", argv, sessionkit.NodeSignalFlag)
		}
	}
}

// The startup check reads two nodes and keeps each for what it is: the steps' node, which
// the template's own PATH finds, and the node a session's own programs use, started the
// way a session's open starts it (root, the control folder, by name through the closed
// PATH, an empty environment) and without the flag. A session is refused early by the
// second alone: until 2026-11-20 it was refused by the first, so a template with an old
// node for steps and a new one for sessions was refused every session, and the reverse
// made a billed machine for each open before refusing it (hunt-quality-53).
func TestE2BStartupCheckReadsTheSessionsNode(t *testing.T) {
	t.Parallel()
	stepOld, stepNew := testSmokeReport("v20.9.0", "/home/user/project", ""), testSmokeReport("v24.11.1", "/home/user/project", "")
	smoke := func(t *testing.T, report string, set func(*e2bSmokeCalls)) (*E2B, *e2bSmokeCalls) {
		t.Helper()
		srv, calls := e2bSmokeFake(t, report, 0)
		set(calls)
		e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
		if err := e.SmokeTest(context.Background()); err != nil {
			t.Fatalf("SmokeTest: %v (single runs do not use the session's node, so it never fails the startup check)", err)
		}
		return e, calls
	}
	// open reports whether an open got as far as making a sandbox, and its error.
	open := func(e *E2B, calls *e2bSmokeCalls) (made bool, err error) {
		before := calls.creates
		s, err := e.OpenSession(context.Background(), SessionOptions{Lifetime: time.Minute})
		if err == nil {
			_ = s.Close(context.Background())
		}
		return calls.creates > before, err
	}
	t.Run("an old node for steps and a new one for sessions is not refused early", func(t *testing.T) {
		t.Parallel()
		e, calls := smoke(t, stepOld, func(c *e2bSmokeCalls) { c.sessionNodeOut = "v24.11.1\n" })
		if step, session := e.smokeStepNode(), e.smokeSessionNode(); step != "v20.9.0" || session != (e2bSessionNode{read: true, version: "v24.11.1"}) {
			t.Fatalf("the startup check kept the steps' node %q and the session's %+v; want v20.9.0 and v24.11.1, read", step, session)
		}
		want, err := sessionkit.ControlArgvClosedByName(nil, sessionkit.StartupNodeArgv("-e", e2bSessionNodeScript)...)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(calls.sessionNodeArgv, want) || calls.sessionNodeUser != e2bRootUser || calls.sessionNodeCwd != e2bControlDir {
			t.Errorf("the session's node was read by %q as %q in %q; want %q as %s in %s, as the open starts its node",
				calls.sessionNodeArgv, calls.sessionNodeUser, calls.sessionNodeCwd, want, e2bRootUser, e2bControlDir)
		}
		if !slices.Contains(calls.sessionNodeArgv, "PATH="+sessionkit.ControlPathClosed) || slices.Contains(calls.sessionNodeArgv, sessionkit.NodeSignalFlag) {
			t.Errorf("the read %q must use the closed PATH and no flag (a node too old for it would say nothing)", calls.sessionNodeArgv)
		}
		if made, err := open(e, calls); !made {
			t.Errorf("the open was refused before any sandbox was made, for the steps' node, which no session uses: %v", err)
		}
	})
	t.Run("a new node for steps and an old one for sessions is refused before any sandbox", func(t *testing.T) {
		t.Parallel()
		e, calls := smoke(t, stepNew, func(c *e2bSmokeCalls) { c.sessionNodeOut = "v20.9.0" })
		made, err := open(e, calls)
		if made || err == nil {
			t.Fatalf("the open made a sandbox (%v) or opened (%v) on a session node too old for the flag", made, err)
		}
		if !errors.Is(err, sessionkit.ErrNodeFlagRefused) || !errors.Is(err, ErrUnsupported) {
			t.Errorf("the refusal %q does not wrap both sessionkit.ErrNodeFlagRefused and ErrUnsupported", err)
		}
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalUnsupported {
			t.Errorf("the refusal is marked %v, %v; want not dispatched, unsupported", reason, ok)
		}
		if want := "the startup check read node's version v20.9.0 from the node a session's programs use"; !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not say %q", err, want)
		}
	})
	t.Run("no node on the closed PATH is refused before any sandbox, in the open's own words", func(t *testing.T) {
		t.Parallel()
		e, calls := smoke(t, stepNew, func(c *e2bSmokeCalls) {
			c.sessionNodeExit, c.sessionNodeErr = 127, "/usr/bin/env: 'node': No such file or directory (template stderr)\n"
		})
		if got := e.smokeSessionNode(); got != (e2bSessionNode{read: true}) {
			t.Fatalf("the startup check kept %+v; want read, with no node", got)
		}
		made, err := open(e, calls)
		if made || err == nil {
			t.Fatalf("the open made a sandbox (%v) or opened (%v) on a template with no node on the closed PATH", made, err)
		}
		if !errors.Is(err, ErrE2BNoControlNode) || !errors.Is(err, ErrUnsupported) {
			t.Errorf("the refusal %q does not wrap both ErrE2BNoControlNode and ErrUnsupported", err)
		}
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalUnsupported {
			t.Errorf("the refusal is marked %v, %v; want not dispatched, unsupported", reason, ok)
		}
		for _, want := range []string{"/usr/sbin, /usr/bin, /sbin, /bin", "writable by every user", "e2b/README.md", "Single runs work"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the refusal %q does not say %q", err, want)
			}
		}
		if strings.Contains(err.Error(), "template stderr") {
			t.Errorf("the refusal %q repeats the template's own stderr", err)
		}
	})
	// What the check cannot tell it does not act on: the open finds out, as before.
	for name, set := range map[string]func(*e2bSmokeCalls){
		"an exit 127 that does not name node": func(c *e2bSmokeCalls) {
			c.sessionNodeExit, c.sessionNodeErr = 127, "/bin/sh: 1: /usr/bin/env: not found\n"
		},
		"another exit":                      func(c *e2bSmokeCalls) { c.sessionNodeExit, c.sessionNodeErr = 1, "boom\n" },
		"a version that is not a release's": func(c *e2bSmokeCalls) { c.sessionNodeOut = "v24.0.0-rc.1" },
		"an answer that is not a version":   func(c *e2bSmokeCalls) { c.sessionNodeOut = "hello" },
		"a version with a failing exit":     func(c *e2bSmokeCalls) { c.sessionNodeOut, c.sessionNodeExit = "v20.9.0", 3 },
	} {
		t.Run("not told: "+name, func(t *testing.T) {
			t.Parallel()
			e, calls := smoke(t, stepOld, set)
			if got := e.smokeSessionNode(); got != (e2bSessionNode{}) {
				t.Fatalf("the startup check kept %+v; want nothing read", got)
			}
			if made, err := open(e, calls); !made {
				t.Errorf("the open was refused before any sandbox was made on an answer the check could not read: %v", err)
			}
		})
	}
}

// TestE2BGuardedRunTrustsProxyCA verifies that a guarded E2B run points Node at
// the guest OS trust store (NODE_EXTRA_CA_CERTS) so brokered guard calls verify
// the E2B proxy CA rather than failing with UNABLE_TO_VERIFY_LEAF_SIGNATURE, while
// an ungranted run (no guard, no proxy TLS) does not. Regression guard for the E2B
// live-proof blocker resolved via the guest OS trust store.
func TestE2BGuardedRunTrustsProxyCA(t *testing.T) {
	newE2B := func(srv *httptest.Server) *E2B {
		return &E2B{
			APIKey:         "k",
			APIBase:        srv.URL,
			GuardURL:       "https://guard.example/v1/e2b/guard",
			EnvdHost:       func(string) string { return srv.URL },
			DefaultTimeout: 30 * time.Second,
			MaxTimeout:     30 * time.Second,
		}
	}
	grant := &HostAPIGrant{
		BaseURL: "https://api.example",
		Allow:   []HostRoute{{Method: http.MethodGet, Path: "/v1/items"}},
		Minter:  StaticToken("customer-secret"),
	}

	t.Run("snippet with grant sets the CA bundle", func(t *testing.T) {
		srv, calls := e2bSmokeFake(t, "", 0)
		if _, err := newE2B(srv).RunJavaScript(context.Background(), Request{Code: "1", Grant: grant}); err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		if got := calls.procEnvs["NODE_EXTRA_CA_CERTS"]; got != e2bGuestCABundle {
			t.Fatalf("NODE_EXTRA_CA_CERTS = %q, want %q", got, e2bGuestCABundle)
		}
	})

	t.Run("snippet without grant leaves the CA bundle unset", func(t *testing.T) {
		srv, calls := e2bSmokeFake(t, "", 0)
		if _, err := newE2B(srv).RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		if got, ok := calls.procEnvs["NODE_EXTRA_CA_CERTS"]; ok {
			t.Fatalf("ungranted run set NODE_EXTRA_CA_CERTS = %q, want unset", got)
		}
	})

	t.Run("project step with grant sets CA bundle alongside NODE_OPTIONS", func(t *testing.T) {
		srv, calls := e2bSmokeFake(t, "", 0)
		_, err := newE2B(srv).RunProject(context.Background(), ProjectRequest{
			Files: []File{{Path: "index.mjs", Content: "1"}},
			Steps: []string{"node index.mjs"},
			Grant: grant,
		})
		if err != nil {
			t.Fatalf("RunProject: %v", err)
		}
		if got := calls.procEnvs["NODE_EXTRA_CA_CERTS"]; got != e2bGuestCABundle {
			t.Fatalf("NODE_EXTRA_CA_CERTS = %q, want %q", got, e2bGuestCABundle)
		}
		if got := calls.procEnvs["NODE_OPTIONS"]; got != "--import /tmp/plimsoll-e2b-host.mjs" {
			t.Fatalf("NODE_OPTIONS = %q, want the host-SDK preload", got)
		}
	})
}

// TestHostNetPreambleBakesAllowlist verifies the Docker-side injected client
// carries a defense-in-depth gate in addition to the authoritative host broker.
func TestHostNetPreambleBakesAllowlist(t *testing.T) {
	grant := &HostAPIGrant{
		BaseURL: "https://hue.internal",
		Allow:   []HostRoute{{http.MethodGet, "/v1/lights"}, {http.MethodPut, "/v1/lights/*/on"}},
	}
	out := withHostSDK("console.log(1)", grant)
	for _, want := range []string{`"m":"GET"`, `"p":"/v1/lights"`, `"p":"/v1/lights/*/on"`, "__allowed", "not permitted by sandbox capability"} {
		if !strings.Contains(out, want) {
			t.Errorf("injected client missing %q", want)
		}
	}
	// An empty allowlist bakes to "[]" (reaches nothing), never an unset placeholder.
	empty := withHostSDK("x", &HostAPIGrant{BaseURL: "https://h.internal"})
	if !strings.Contains(empty, "const __allow = [];") {
		t.Errorf("empty allow should bake to []: %s", empty)
	}
	if strings.Contains(out, "__ALLOW_JSON__") || strings.Contains(empty, "__ALLOW_JSON__") {
		t.Error("placeholder __ALLOW_JSON__ was not substituted")
	}
}

// A redirect from envd or the control plane is never followed, with the default
// client or an embedder's: the request would carry the envd and traffic tokens or the
// API key to wherever a guest that can answer on envd's port points it, and an
// artifact read would return that target's body (v0.15.0 review, H2).
func TestE2BNeverFollowsARedirect(t *testing.T) {
	var elsewhere atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte("metadata"))
	}))
	defer target.Close()
	envd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/latest/meta-data", http.StatusFound)
	}))
	defer envd.Close()
	for name, client := range map[string]*http.Client{"default": nil, "embedder's": {Timeout: time.Minute}} {
		e := &E2B{EnvdHost: func(string) string { return envd.URL }, HTTP: client}
		data, _, err := e.readFile(context.Background(), e2bVM{id: "sb", accessToken: "tok"}, "/work/out.txt", 1<<20)
		if err == nil || len(data) != 0 {
			t.Errorf("%s client: an artifact read answered with a redirect returned %q, err %v; want an error", name, data, err)
		}
	}

	// The whole startup path: envd redirects the file upload with a 307, which keeps
	// the method, the body and the access token.
	srv, _ := e2bSmokeFake(t, testSmokeReport("v22.23.4", "/home/user/project", ""), 0)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/files" {
			http.Redirect(w, r, target.URL+"/files", http.StatusTemporaryRedirect)
			return
		}
		proxied, _ := http.NewRequestWithContext(r.Context(), r.Method, srv.URL+r.URL.RequestURI(), r.Body)
		proxied.Header = r.Header
		resp, err := http.DefaultTransport.RoundTrip(proxied)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer redirecting.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return redirecting.URL }}
	if err := e.SmokeTest(context.Background()); err == nil {
		t.Error("SmokeTest passed with envd redirecting its upload")
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests; want none", n)
	}
}

// The control plane's sandbox ID goes into envd's host name and the delete path, so
// one that is not plain letters, digits and dashes is refused, never put in a URL; and
// a vendor's error body reaches an error cut and with credentials scrubbed (v0.15.0
// review, L18).
func TestE2BSandboxIDAndErrorBodiesAreChecked(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost && r.URL.Path == "/sandboxes" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"x.attacker.example/a","envdAccessToken":"envd","trafficAccessToken":"traffic"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var hosts []string
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(id string) string { hosts = append(hosts, id); return srv.URL }}
	if _, err := e.RunJavaScript(context.Background(), Request{Code: "1"}); err == nil || !strings.Contains(err.Error(), "sandbox ID") {
		t.Fatalf("a sandbox ID with a dot and a slash: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("the ID reached envd's host name: %v", hosts)
	}
	for _, p := range paths {
		if strings.Contains(p, "attacker") {
			t.Fatalf("the ID reached a request path: %v", paths)
		}
	}

	// Built at run time: a literal shaped like an E2B key would trip the export's scan.
	key := "e2b_" + strings.Repeat("0a1b", 8)
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"bad key ` + key + `"}` + strings.Repeat("x", 3000)))
	}))
	defer failing.Close()
	e = &E2B{APIKey: "k", APIBase: failing.URL}
	_, err := e.RunJavaScript(context.Background(), Request{Code: "1"})
	if err == nil || strings.Contains(err.Error(), key) || len(err.Error()) > 700 {
		t.Fatalf("a vendor error body: %d bytes: %.200v", len(fmt.Sprint(err)), err)
	}
}

// e2bStamp remembers the metadata a fake control plane's create was given and answers
// the record read every create now makes: a create proves the new sandbox carries this
// instance's and this create's stamps before its ID is used for anything (round-4
// review, 2026-10-08), so every fake control plane has to answer GET /sandboxes/<id>.
type e2bStamp struct {
	mu sync.Mutex
	md map[string]string
}

// takeFrom reads the create's metadata out of r's body and returns the raw body, so a
// fake that parses the body itself can go on with it.
func (s *e2bStamp) takeFrom(r *http.Request) []byte {
	raw, _ := io.ReadAll(r.Body)
	var req struct {
		Metadata map[string]string `json:"metadata"`
	}
	_ = json.Unmarshal(raw, &req)
	s.mu.Lock()
	s.md = req.Metadata
	s.mu.Unlock()
	return raw
}

// serveRecord answers GET /sandboxes/<id> as the control plane does for a running
// sandbox this instance created.
func (s *e2bStamp) serveRecord(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	md := s.md
	s.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sandboxID": strings.TrimPrefix(r.URL.Path, "/sandboxes/"), "state": "running", "metadata": md,
		"memoryMB": 512, "cpuCount": 2, "diskSizeMB": 1024})
}

// createAnswering is a control plane whose create answers answer. Its record of the
// sandbox named there carries the create's own stamp when ours is true, and another
// create's stamp otherwise; a delete is reported on killed; a listing is empty.
func createAnswering(t *testing.T, answer string, ours bool, killed chan<- string) http.HandlerFunc {
	var mu sync.Mutex
	var stamp map[string]string
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/sandboxes":
			var req struct {
				Metadata map[string]string `json:"metadata"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			stamp = req.Metadata
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(answer))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sandboxes/"):
			mu.Lock()
			md := map[string]string{"instance": stamp["instance"], "lease": stamp["lease"]}
			mu.Unlock()
			if !ours {
				md["lease"] = "another-create"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxID": strings.TrimPrefix(r.URL.Path, "/sandboxes/"), "state": "running", "metadata": md})
		case r.Method == http.MethodDelete:
			killed <- r.URL.Path
			w.WriteHeader(http.StatusOK)
		default:
			_, _ = w.Write([]byte("[]"))
		}
	}
}

// A failed create's answer that names a sandbox the control plane's record shows under
// another create's stamp is not deleted by that ID: the answer was already found wrong,
// and deleting by its ID could delete another run's sandbox (round-3 review). The create
// is treated as lost instead, so orphan reconciliation reaps what it made by its stamp.
func TestE2BCreateDoesNotDeleteASandboxThatIsNotItsOwn(t *testing.T) {
	killed := make(chan string, 1)
	srv := httptest.NewServer(createAnswering(t, `{"sandboxID":"sb-someone-else"}`, false, killed))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	if _, err := e.create(context.Background(), 30*time.Second, e2bCreate{}); err == nil {
		t.Fatal("create without envdAccessToken must fail closed")
	}
	select {
	case path := <-killed:
		t.Fatalf("deleted %s, which the control plane records as another create's", path)
	case <-time.After(500 * time.Millisecond):
	}
}

// A create whose answer is complete and well formed, but names a sandbox the control
// plane records under another stamp, fails and deletes nothing: its ID would otherwise
// be used to run code and, on the way out, to delete someone else's microVM (round-4
// review, 2026-10-08). The create is treated as lost, so orphan reconciliation reaps
// by stamp whatever it really made.
func TestE2BCreateProvesTheSandboxIsItsOwn(t *testing.T) {
	killed := make(chan string, 1)
	answer := `{"sandboxID":"sb-someone-else","envdAccessToken":"envd","trafficAccessToken":"traffic"}`
	srv := httptest.NewServer(createAnswering(t, answer, false, killed))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	_, err := e.create(context.Background(), 30*time.Second, e2bCreate{})
	if err == nil || !strings.Contains(err.Error(), "another instance or lease stamp") {
		t.Fatalf("create = %v; want it refused because the record carries another stamp", err)
	}
	select {
	case path := <-killed:
		t.Fatalf("deleted %s, which the control plane records as another create's", path)
	case <-time.After(500 * time.Millisecond):
	}
}

// A leaked sandbox bills until E2B's own timeout for it, which the create asks for and
// E2B starts no earlier than the answer, so the handle's billing end covers the
// create's own time and the ten seconds the timeout carries past the run's budget. A
// session used to recompute a shorter one of its own and so stopped charging early
// (round-4 review, 2026-10-08); it now reads this.
func TestE2BCreateBillsUntilTheTimeoutItAskedFor(t *testing.T) {
	killed := make(chan string, 1)
	answer := `{"sandboxID":"sb-1","envdAccessToken":"envd","trafficAccessToken":"traffic"}`
	srv := httptest.NewServer(createAnswering(t, answer, true, killed))
	defer srv.Close()
	e := &E2B{APIKey: "k", APIBase: srv.URL}
	const timeout = 30 * time.Second
	before := time.Now()
	vm, err := e.create(context.Background(), timeout, e2bCreate{})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if want := before.Add(timeout + 10*time.Second); vm.billEnd.Before(want) {
		t.Fatalf("billEnd is %v before the timeout it asked for ends; it must not charge less",
			want.Sub(vm.billEnd))
	}
}

// TestExitStatusReportsASignalAsAShellDoes: envd's end event read as a shell reports an
// exit, its own code when it exited, 128 plus the signal when one ended it.
func TestExitStatusReportsASignalAsAShellDoes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		out  procOutput
		want int
	}{
		{procOutput{exitCode: 3, exited: true}, 3},
		{procOutput{exitCode: -1, exited: false, status: "signal: killed"}, 137},
		{procOutput{exitCode: -1, exited: false, status: "signal: terminated"}, 143},
		{procOutput{exitCode: -1, exited: false, status: "signal: aborted (core dumped)"}, 134},
		{procOutput{exitCode: -1, exited: false, status: "signal: bad system call (core dumped)"}, 159},
		{procOutput{exitCode: 9, exited: false, status: "something else"}, 9},
	} {
		if got := exitStatus(tc.out); got != tc.want {
			t.Errorf("exitStatus(%+v) = %d, want %d", tc.out, got, tc.want)
		}
	}
}

// TestE2BSnippetEndedBySignalReportsShellStatus: a one-shot snippet a signal ended reports
// 128 plus the signal, as a session's call and the runner do; it used to report envd's raw
// code (review, 2026-10-26).
func TestE2BSnippetEndedBySignalReportsShellStatus(t *testing.T) {
	t.Parallel()
	srv, calls := e2bSmokeFake(t, "", 0)
	calls.end = `{"exitCode":-1,"exited":false,"status":"signal: killed"}`
	e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }, DefaultTimeout: 30 * time.Second, MaxTimeout: 30 * time.Second}
	res, err := e.RunJavaScript(context.Background(), Request{Code: "1"})
	if err != nil {
		t.Fatalf("RunJavaScript: %v", err)
	}
	if res.ExitCode != 137 || res.TimedOut {
		t.Fatalf("exit %d, timed out %v; want 137 and not timed out", res.ExitCode, res.TimedOut)
	}
}

// lateDeadline is a context whose deadline passes and whose timer never fires: a context
// made from it stays alive past the deadline, as one does for a moment on a loaded machine.
type lateDeadline struct {
	context.Context
	at time.Time
}

func (c lateDeadline) Deadline() (time.Time, bool) { return c.at, true }

// e2bEndAt serves handler with the end of the call's own process scripted: the start of a
// snippet, a project's first step or a file call's helper answers end once at has come.
func e2bEndAt(t *testing.T, handler http.Handler, at time.Time, end string) (url string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/process.Process/Start" {
			body, _ := io.ReadAll(r.Body)
			for _, own := range []string{"snippet.cjs", "step-0.sh", "rm -f -- "} {
				if !bytes.Contains(body, []byte(own)) {
					continue
				}
				// fixed-wait: the answer is due just past the deadline, the moment under test.
				time.Sleep(time.Until(at))
				w.Header().Set("Content-Type", "application/connect+json")
				_, _ = w.Write(frame(0, []byte(`{"event":{"data":{"stdout":"`+base64.StdEncoding.EncodeToString([]byte("partial"))+`"}}}`)))
				_, _ = w.Write(frame(0, []byte(`{"event":{"end":`+end+`}}`)))
				_, _ = w.Write(frame(0x2, []byte(`{}`)))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestE2BKillAnsweredAfterTheDeadlineIsATimeout: envd kills a process at the end of the
// time it was given and answers "signal: killed", and that answer can be read before the
// call's own context has ended. The call then timed out, on every path; it was reported as
// a program that exited 137 (gate of 2026-12-30). What keeps its own exit: a kill answered
// before the deadline, another signal, and a process that exited.
func TestE2BKillAnsweredAfterTheDeadlineIsATimeout(t *testing.T) {
	t.Parallel()
	const killed = `{"exitCode":-1,"exited":false,"status":"signal: killed"}`
	for _, tc := range []struct {
		name     string
		end      string
		late     bool // the answer comes after the deadline
		exit     int
		timedOut bool
	}{
		{"killed after the deadline", killed, true, 124, true},
		{"killed before the deadline", killed, false, 137, false},
		{"another signal after the deadline", `{"exitCode":-1,"exited":false,"status":"signal: segmentation fault"}`, true, 139, false},
		{"exited 137 after the deadline", `{"exitCode":137,"exited":true,"status":"exit status 137"}`, true, 137, false},
		{"exited 0 after the deadline", `{"exitCode":0,"exited":true,"status":"exit status 0"}`, true, 0, false},
	} {
		for _, call := range []string{"snippet", "project", "session snippet", "session project", "session file"} {
			t.Run(tc.name+"/"+call, func(t *testing.T) {
				t.Parallel()
				e, rec := newE2BRecorder(t)
				kind, inSession := strings.CutPrefix(call, "session ")
				var on interface {
					RunJavaScript(context.Context, Request) (Result, error)
					RunProject(context.Context, ProjectRequest) (ProjectResult, error)
				} = e
				if inSession {
					s, err := e.OpenSession(context.Background(), SessionOptions{Lifetime: time.Minute})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = s.Close(context.Background()) })
					on = s
				}
				ctx, answer := context.Background(), time.Now()
				if tc.late {
					// Room for the staging before it; the answer is then a hair late.
					at := time.Now().Add(2 * time.Second)
					ctx, answer = lateDeadline{ctx, at}, at.Add(time.Millisecond)
				}
				url := e2bEndAt(t, http.HandlerFunc(rec.serve), answer, tc.end)
				e.EnvdHost = func(string) string { return url }
				switch kind {
				case "snippet":
					res, err := on.RunJavaScript(ctx, Request{Code: "for(;;){}"})
					if err != nil || res.ExitCode != tc.exit || res.TimedOut != tc.timedOut || res.Stdout != "partial" {
						t.Fatalf("%+v, %v; want exit %d, timed out %v, its output kept", res, err, tc.exit, tc.timedOut)
					}
				case "project":
					want := ProjectOutcomeCompleted
					if tc.timedOut {
						want = ProjectOutcomeTimedOut
					}
					res, err := on.RunProject(ctx, ProjectRequest{Files: []File{{Path: "a.txt", Content: "a"}}, Steps: []string{"for(;;){}"}})
					if err != nil || res.Outcome != want || len(res.Steps) != 1 {
						t.Fatalf("%+v, %v; want %s and its one step", res, err, want)
					}
					if st := res.Steps[0]; st.ExitCode != tc.exit || st.TimedOut != tc.timedOut || st.Stdout != "partial" {
						t.Fatalf("step %+v; want exit %d, timed out %v, its output kept", st, tc.exit, tc.timedOut)
					}
				case "file":
					res, err := on.(FileRunner).RunFiles(ctx, FilesRequest{FilesCall: FilesCall{Scope: FilesScopeWork, Op: FilesStat, Path: []byte("a.txt")}})
					if err != nil || (res.Outcome == ProjectOutcomeTimedOut) != tc.timedOut {
						t.Fatalf("%+v, %v; want timed out %v", res, err, tc.timedOut)
					}
				}
			})
		}
	}
}
