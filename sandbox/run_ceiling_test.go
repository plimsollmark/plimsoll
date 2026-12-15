package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
// positive, under a second or over 59m20s, or set for a provider that would not read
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
		if got := builtCeiling(t, cloudEnv(provider, map[string]string{"SANDBOX_MAX_RUN_TIMEOUT": "59m20s"})); got != MaxCloudRunCeiling {
			t.Errorf("%s at the bound: MaxTimeout %v", provider, got)
		}
		for _, bad := range []string{"ten minutes", "600", "0", "0s", "-5m", "500ms", "59m21s", "59m50s", "1h", "2562047h"} {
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
// 300 s gets 300 s, in the VM lifetime E2B is asked for (with the start allowance) and the
// deadline envd is given;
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
			// The VM lives the start allowance, the run's budget and a 10 s backstop, whole
			// seconds; read just after the start's context is made, it may be a second short.
			if wantVM := (StartAllowance + c.want + 10*time.Second).Seconds(); *createTimeout < wantVM-1 || *createTimeout > wantVM {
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
			// The start allowance, the run's budget and dcTTLSlack (start).
			if want := StartAllowance + c.want + dcTTLSlack; err != nil || ttl > want || ttl < want-time.Second {
				t.Errorf("%s: cloud TTL %v, want %v", c.name, cloud["timeout"], want)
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

// e2bSlowCreateFake is e2bTimeoutFake whose create answers delay later (or never, once
// its request is cancelled), counting the processes envd is asked to start.
func e2bSlowCreateFake(t *testing.T, delay time.Duration) (srv *httptest.Server, createTimeout *float64, processMs *int64, processes *atomic.Int32) {
	t.Helper()
	createTimeout, processMs, processes = new(float64), new(int64), new(atomic.Int32)
	var stamp e2bStamp
	var mu sync.Mutex
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sandboxes" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.Unmarshal(stamp.takeFrom(r), &body)
			mu.Lock()
			*createTimeout, _ = body["timeout"].(float64)
			mu.Unlock()
			select {
			// fixed-wait: the delay is the slow create under test, cut short by the request's cancellation.
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sb-1","envdAccessToken":"access","trafficAccessToken":"traffic"}`))
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodGet:
			stamp.serveRecord(w, r)
		case r.URL.Path == "/process.Process/Start":
			processes.Add(1)
			mu.Lock()
			*processMs, _ = strconv.ParseInt(r.Header.Get("Connect-Timeout-Ms"), 10, 64)
			mu.Unlock()
			_, _ = w.Write(frame(0, []byte(`{"event":{"end":{"exitCode":0,"exited":true}}}`)))
			_, _ = w.Write(frame(0x2, []byte(`{}`)))
		case r.URL.Path == "/files" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/sandboxes/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/v2/sandboxes" || r.URL.Path == "/sandboxes":
			_, _ = w.Write([]byte("[]")) // the orphan listing a lost create starts
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, createTimeout, processMs, processes
}

// TestE2BRunTimeoutStartsWhenItsSandboxIsReady: a create slower than the run's timeout
// but within the start allowance (providerkit.StartAllowance) leaves the run its whole
// timeout for its code: the snippet and the project complete, envd is given the run's
// whole timeout, and the VM is asked to live the allowance, the timeout and E2B's 10 s
// backstop. Before, the create spent the run's own timeout and the run failed at create.
func TestE2BRunTimeoutStartsWhenItsSandboxIsReady(t *testing.T) {
	t.Parallel()
	const timeout, delay = 2 * time.Second, 2500 * time.Millisecond
	for _, kind := range []string{"snippet", "project"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			srv, createTimeout, processMs, _ := e2bSlowCreateFake(t, delay)
			e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
			if kind == "snippet" {
				res, err := e.RunJavaScript(context.Background(), Request{Code: "1", Timeout: timeout})
				if err != nil || res.TimedOut || res.ExitCode != 0 {
					t.Fatalf("a %v create under a %v timeout: res %+v, err %v", delay, timeout, res, err)
				}
			} else {
				res, err := e.RunProject(context.Background(), ProjectRequest{Files: []File{{Path: "a.txt", Content: "a"}}, Steps: []string{"true"}, Timeout: timeout})
				if err != nil || res.Outcome != ProjectOutcomeCompleted {
					t.Fatalf("a %v create under a %v timeout: res %+v, err %v", delay, timeout, res, err)
				}
			}
			if got := time.Duration(*processMs) * time.Millisecond; got < timeout-time.Second || got > timeout {
				t.Errorf("envd deadline %v, want about the run's whole %v", got, timeout)
			}
			if want := (StartAllowance + timeout + 10*time.Second).Seconds(); *createTimeout < want-1 || *createTimeout > want {
				t.Errorf("VM timeout %.0fs, want %.0fs (the start allowance, the run's timeout and 10 s)", *createTimeout, want)
			}
		})
	}
}

// TestE2BStartPastTheAllowanceIsRefusedBeforeAnyCode: a create that outlasts the start
// allowance is refused, marked not dispatched (capacity, the provider's), with no process
// started in the VM; one cut by the caller's own deadline is the caller's deadline
// refusal (RefuseDeadline).
func TestE2BStartPastTheAllowanceIsRefusedBeforeAnyCode(t *testing.T) {
	t.Parallel()
	t.Run("the allowance", func(t *testing.T) {
		t.Parallel()
		srv, _, _, processes := e2bSlowCreateFake(t, 10*time.Second)
		e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }, startAllowance: 500 * time.Millisecond}
		begun := time.Now()
		_, err := e.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 10 * time.Second})
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalCapacity || CapacityLimitOf(err) != CapacityProvider || !errors.Is(err, ErrAtCapacity) {
			t.Fatalf("a start past the allowance: %v (marked %v), want a not-dispatched capacity refusal of the provider's", err, ok)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a start past the provider's allowance reads as the caller's deadline: %v", err)
		}
		if took := time.Since(begun); took > 5*time.Second {
			t.Errorf("the refusal took %v, want about the 500ms allowance", took)
		}
		if n := processes.Load(); n != 0 {
			t.Errorf("%d processes started in a VM that was never ready", n)
		}
	})
	t.Run("the caller's deadline", func(t *testing.T) {
		t.Parallel()
		srv, _, _, processes := e2bSlowCreateFake(t, 10*time.Second)
		e := &E2B{APIKey: "k", APIBase: srv.URL, EnvdHost: func(string) string { return srv.URL }}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err := e.RunJavaScript(ctx, Request{Code: "1", Timeout: 10 * time.Second})
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalCapacity || CapacityLimitOf(err) != CapacityDeadline || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a start cut by the caller's deadline: %v (marked %v), want RefuseDeadline's refusal", err, ok)
		}
		if n := processes.Load(); n != 0 {
			t.Errorf("%d processes started", n)
		}
	})
}

// TestDockerCloudRunTimeoutStartsWhenItsSandboxIsReady: as on E2B, on both APIs: a
// create slower than the run's timeout but within the start allowance leaves the run its
// whole timeout (the in-guest limit is that timeout less dcGuestMargin), and the cloud
// TTL covers the allowance, the timeout and dcTTLSlack.
func TestDockerCloudRunTimeoutStartsWhenItsSandboxIsReady(t *testing.T) {
	t.Parallel()
	const timeout, delay = 4 * time.Second, 4500 * time.Millisecond
	eachDCAPI(t, func(t *testing.T, api string) {
		for _, kind := range []string{"snippet", "project"} {
			f := newDCFakeAPI(t, api)
			f.createDelay = delay
			d := f.provider()
			if kind == "snippet" {
				res, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: timeout})
				if err != nil || res.TimedOut || res.ExitCode != 0 {
					t.Fatalf("%s: a %v create under a %v timeout: res %+v, err %v", kind, delay, timeout, res, err)
				}
			} else {
				res, err := d.RunProject(context.Background(), ProjectRequest{Steps: []string{"true"}, Timeout: timeout})
				if err != nil || res.Outcome != ProjectOutcomeCompleted {
					t.Fatalf("%s: a %v create under a %v timeout: res %+v, err %v", kind, delay, timeout, res, err)
				}
			}
			if secs, _ := strconv.Atoi(f.execs[len(f.execs)-1][4]); secs < 1 || secs > int((timeout-dcGuestMargin)/time.Second) {
				t.Errorf("%s: in-guest limit %ds, want about %v", kind, secs, timeout-dcGuestMargin)
			}
			cloud, _ := f.creates[0]["cloud"].(map[string]any)
			want := StartAllowance + timeout + dcTTLSlack
			if ttl, err := time.ParseDuration(cloud["timeout"].(string)); err != nil || ttl > want || ttl < want-time.Second {
				t.Errorf("%s: cloud TTL %v, want %v", kind, cloud["timeout"], want)
			}
		}
	})
}

// TestDockerCloudStartPastTheAllowanceIsRefusedBeforeAnyCode: as on E2B, on both APIs.
func TestDockerCloudStartPastTheAllowanceIsRefusedBeforeAnyCode(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.createDelay = 10 * time.Second
		d := f.provider()
		d.startAllowance = 500 * time.Millisecond
		begun := time.Now()
		_, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 10 * time.Second})
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalCapacity || CapacityLimitOf(err) != CapacityProvider || !errors.Is(err, ErrAtCapacity) {
			t.Fatalf("a start past the allowance: %v (marked %v), want a not-dispatched capacity refusal of the provider's", err, ok)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a start past the provider's allowance reads as the caller's deadline: %v", err)
		}
		if took := time.Since(begun); took > 5*time.Second {
			t.Errorf("the refusal took %v, want about the 500ms allowance", took)
		}
		f.mu.Lock()
		execs := len(f.execs)
		f.mu.Unlock()
		if execs != 0 {
			t.Errorf("%d commands sent to a sandbox that was never ready", execs)
		}

		g := newDCFakeAPI(t, api)
		g.createDelay = 10 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err = g.provider().RunJavaScript(ctx, Request{Code: "1", Timeout: 10 * time.Second})
		if reason, ok := NotDispatchedReason(err); !ok || reason != RefusalCapacity || CapacityLimitOf(err) != CapacityDeadline || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a start cut by the caller's deadline: %v (marked %v), want RefuseDeadline's refusal", err, ok)
		}
	})
}
