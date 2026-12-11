package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// cloudEnv is a valid Build environment for provider, e2b or dockercloud, with extra on
// top.
func cloudEnv(provider string, extra map[string]string) map[string]string {
	env := map[string]string{"SANDBOX_PROVIDER": provider}
	switch provider {
	case "e2b":
		env["E2B_API_KEY"] = "k"
	case "dockercloud":
		env["SANDBOX_DOCKERCLOUD_API"] = "connect"
		env["DOCKER_SBX_TOKEN"] = "t"
		env["DOCKER_SBX_USERNAME"] = "u"
		env["SANDBOX_DOCKERCLOUD_API_URL"] = "https://sbx.example.com/sbx"
		env["SANDBOX_DOCKERCLOUD_IMAGE"] = "registry.example/plimsoll/sandbox@sha256:" + strings.Repeat("b", 64)
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// builtCeiling is the MaxTimeout Build gives the e2b or dockercloud provider.
func builtCeiling(t *testing.T, env map[string]string) time.Duration {
	t.Helper()
	p, err := Build(mapEnv(env))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	switch sb := p.Sandbox.(type) {
	case *E2B:
		return sb.MaxTimeout
	case *DockerCloud:
		return sb.MaxTimeout
	}
	t.Fatalf("Build returned %T", p.Sandbox)
	return 0
}

// TestBuildReadsTheRunCeiling: SANDBOX_MAX_RUN_TIMEOUT sets both cloud providers' run
// ceiling, unset keeps the 120 s it always had, and a value that is malformed, not
// positive, under a second or over 59m50s, or set for a provider that would not read
// it, fails Build instead of being ignored.
func TestBuildReadsTheRunCeiling(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{"e2b", "dockercloud"} {
		if got := builtCeiling(t, cloudEnv(provider, nil)); runCeiling(got) != 120*time.Second {
			t.Errorf("%s unset: ceiling %v, want 120s", provider, runCeiling(got))
		}
		if got := builtCeiling(t, cloudEnv(provider, map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": " 10m "})); got != 10*time.Minute {
			t.Errorf("%s at 10m: MaxTimeout %v", provider, got)
		}
		if got := builtCeiling(t, cloudEnv(provider, map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": "59m50s"})); got != MaxCloudRunCeiling {
			t.Errorf("%s at the bound: MaxTimeout %v", provider, got)
		}
		for _, bad := range []string{"ten minutes", "600", "0", "0s", "-5m", "500ms", "59m51s", "1h", "2562047h"} {
			if _, err := Build(mapEnv(cloudEnv(provider, map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": bad}))); err == nil ||
				!strings.Contains(err.Error(), "SANDBOX_MAX_RUN_TIMEOUT") {
				t.Errorf("%s with %q: err = %v, want a refusal naming the setting", provider, bad, err)
			}
		}
	}
	for _, provider := range []string{"", "docker", "wasm"} {
		if _, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": provider, "SANDBOX_MAX_RUN_TIMEOUT": "10m"})); err == nil {
			t.Errorf("provider %q accepted a run ceiling it never reads", provider)
		}
	}
	// The REST transport's own limit still holds against the setting.
	rest := cloudEnv("dockercloud", map[string]string{"SANDBOX_DOCKERCLOUD_API": "rest", "SANDBOX_DOCKERCLOUD_API_URL": "", "SANDBOX_MAX_RUN_TIMEOUT": "10m"})
	if _, err := Build(mapEnv(rest)); err == nil || !strings.Contains(err.Error(), "cannot run past") {
		t.Errorf("dockercloud on REST with a 10m ceiling past its 270s limit: err = %v", err)
	}
	rest["SANDBOX_MAX_RUN_TIMEOUT"] = "270s"
	if _, err := Build(mapEnv(rest)); err != nil {
		t.Errorf("dockercloud on REST refused a ceiling at its limit: %v", err)
	}
}

// e2bTimeoutFake answers one E2B run and records the VM timeout its create asked for
// and the deadline its process start carried.
func e2bTimeoutFake(t *testing.T) (srv *httptest.Server, createTimeout *float64, processMs *int64) {
	t.Helper()
	createTimeout, processMs = new(float64), new(int64)
	var stamp e2bStamp
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sandboxes" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.Unmarshal(stamp.takeFrom(r), &body)
			*createTimeout, _ = body["timeout"].(float64)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sb-1","envdAccessToken":"access","trafficAccessToken":"traffic"}`))
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodGet:
			stamp.serveRecord(w, r)
		case r.URL.Path == "/process.Process/Start":
			*processMs, _ = strconv.ParseInt(r.Header.Get("Connect-Timeout-Ms"), 10, 64)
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
	t.Cleanup(srv.Close)
	return srv, createTimeout, processMs
}

// TestE2BRunGetsTheConfiguredCeiling: with SANDBOX_MAX_RUN_TIMEOUT=10m a run asking for
// 300 s gets 300 s, in the VM lifetime E2B is asked for and the deadline envd is given;
// without the setting the same request is held to 120 s.
func TestE2BRunGetsTheConfiguredCeiling(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		setting string
		want    time.Duration
	}{{"set to 10m", "10m", 300 * time.Second}, {"unset", "", 120 * time.Second}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p, err := Build(mapEnv(cloudEnv("e2b", map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": c.setting})))
			if err != nil {
				t.Fatal(err)
			}
			srv, createTimeout, processMs := e2bTimeoutFake(t)
			e := p.Sandbox.(*E2B)
			e.APIBase, e.EnvdHost = srv.URL, func(string) string { return srv.URL }
			if _, err := e.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 300 * time.Second}); err != nil {
				t.Fatal(err)
			}
			// The VM lives the run's budget plus a 10 s backstop, whole seconds; the budget
			// is read just after the run's context is made, so it may be a second short.
			if wantVM := (c.want + 10*time.Second).Seconds(); *createTimeout < wantVM-1 || *createTimeout > wantVM {
				t.Errorf("VM timeout %.0fs, want %.0fs", *createTimeout, wantVM)
			}
			if got := time.Duration(*processMs) * time.Millisecond; got > c.want || got < c.want-5*time.Second {
				t.Errorf("envd deadline %v, want about %v", got, c.want)
			}
		})
	}
}

// TestDockerCloudRunGetsTheConfiguredCeiling: with the setting raised, a run asking for
// more than 120 s gets what it asked for, in the cloud TTL the create sends and in the
// in-guest limit of its command; unset, the same request is held to 120 s. REST is
// capped at 270 s, so its case asks for less.
func TestDockerCloudRunGetsTheConfiguredCeiling(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		setting, ask := "10m", 300*time.Second
		if api == dcAPIREST {
			setting, ask = "260s", 250*time.Second
		}
		for _, c := range []struct {
			name    string
			setting string
			want    time.Duration
		}{{"raised", setting, ask}, {"unset", "", 120 * time.Second}} {
			built, err := Build(mapEnv(cloudEnv("dockercloud", map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": c.setting})))
			if err != nil {
				t.Fatal(err)
			}
			f := newDCFakeAPI(t, api)
			d := f.provider()
			// What Build sets, on the fake's endpoints.
			d.DefaultTimeout, d.MaxTimeout = built.Sandbox.(*DockerCloud).DefaultTimeout, built.Sandbox.(*DockerCloud).MaxTimeout
			if _, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: ask}); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			cloud, _ := f.creates[0]["cloud"].(map[string]any)
			ttl, err := time.ParseDuration(cloud["timeout"].(string))
			if err != nil || ttl > c.want+dcTTLSlack || ttl < c.want+dcTTLSlack-time.Second {
				t.Errorf("%s: cloud TTL %v, want %v", c.name, cloud["timeout"], c.want+dcTTLSlack)
			}
			// The in-guest limit is the run's remaining budget less dcGuestMargin.
			secs, _ := strconv.Atoi(f.execs[len(f.execs)-1][4])
			if want := int((c.want - dcGuestMargin) / time.Second); secs > want || secs < want-3 {
				t.Errorf("%s: in-guest limit %ds, want about %ds", c.name, secs, want)
			}
		}
	})
}

// TestDockerCloudInGuestLimitIsTheRunsBudget: the in-guest limit of a command follows
// the run's own budget, not the provider's default: a run asking for 15 s under a 10 s
// default and a 20 s ceiling gets a 13 s limit, not 8 s.
func TestDockerCloudInGuestLimitIsTheRunsBudget(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider() // default 10 s, ceiling 20 s
		if _, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 15 * time.Second}); err != nil {
			t.Fatal(err)
		}
		if secs, _ := strconv.Atoi(f.execs[len(f.execs)-1][4]); secs < 11 || secs > 13 {
			t.Fatalf("in-guest limit %ds, want 13s (15s less the 2s margin)", secs)
		}
	})
}
