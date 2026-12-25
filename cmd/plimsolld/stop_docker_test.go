package main

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/settings"
)

// The real main() on real docker with a session pool: a start that the image scan refuses
// leaves no container of its own (hunt-quality-630: each left its pool running for an hour),
// and neither does a stop signal that finds it in the provider's checks or starting the pool
// (hunt-quality-648). A start's containers are told from every other on the machine by their
// CPU limit, a number drawn for each start.
func TestDockerStartThatEndsLeavesNoContainer(t *testing.T) {
	const image = "plimsoll/sandbox:latest"
	skip := t.Skipf
	if os.Getenv("SANDBOX_TEST_REQUIRE_DOCKER") == "1" {
		skip = t.Fatalf // the docker suite's: a missing daemon or image fails
	}
	if testing.Short() {
		skip("skipping docker test in -short mode")
	}
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		skip("docker or %s is not here (make docker-images): %v", image, err)
	}
	set := filepath.Join(t.TempDir(), "withheld.json")
	if err := os.WriteFile(set, []byte(stopTestWithheldSet), 0o600); err != nil {
		t.Fatal(err)
	}
	const checked = `"msg":"sandbox provider ready"`
	for _, c := range []struct {
		name   string
		stopAt func(log string, containers int) bool // nil: never
		code   int
		says   string
	}{
		{"refused by the image scan", nil, 1, "the withheld image scan failed; refusing to serve"},
		{"stopped during the provider's checks", func(_ string, n int) bool { return n > 0 }, 0, "sandbox provider is not ready"},
		{"stopped while the pool starts", func(log string, n int) bool { return strings.Contains(log, checked) && n > 0 }, 0, "refusing to serve"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			nanoCPUs := 900_000_000 + rand.Int64N(100_000)*1000
			env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "SANDBOX_PROVIDER=docker", "SANDBOX_DOCKER_IMAGE=" + image, "SANDBOX_DOCKER_PROJECT_IMAGE=" + image,
				"SANDBOX_MEMORY_MB=256", "SANDBOX_CPUS=" + strconv.FormatFloat(float64(nanoCPUs)/1e9, 'f', -1, 64), "SANDBOX_MAX_SESSIONS=2", "SANDBOX_SESSION_POOL=2",
				"PLIMSOLL_WITHHELD_FILE=" + set, "PLIMSOLL_TOKEN=" + stopTestToken, "PLIMSOLL_ADDR=127.0.0.1:0", "PLIMSOLL_METRICS_ADDR=off"}
			for _, name := range []string{settings.DockerRuntime.Name, settings.DockerSeccomp.Name, "DOCKER_HOST"} {
				if v := os.Getenv(name); v != "" {
					env = append(env, name+"="+v)
				}
			}
			p, log, wait := startChild(t, env, 3*time.Minute)
			most, stopped := 0, false
			ended := make(chan struct{})
			var code int
			go func() { code = wait().ExitCode(); close(ended) }()
			for running := true; running; {
				n := len(containersWithCPUs(t, nanoCPUs))
				most = max(most, n)
				if c.stopAt != nil && !stopped && c.stopAt(log(), n) {
					term(t, p)
					stopped = true
				}
				select {
				case <-ended:
					running = false
				case <-time.After(20 * time.Millisecond):
				}
			}
			left := containersWithCPUs(t, nanoCPUs)
			if len(left) != 0 {
				t.Errorf("it left %d containers: %v", len(left), left)
				_ = exec.Command("docker", append([]string{"rm", "-f"}, left...)...).Run()
			}
			if code != c.code || !strings.Contains(log(), c.says) || most == 0 || stopped != (c.stopAt != nil) {
				t.Errorf("exit %d, at most %d containers seen, stopped %t; want exit %d, some, %t and a log that says %q", code, most, stopped, c.code, c.stopAt != nil, c.says)
			}
			if t.Failed() {
				t.Logf("log:\n%s", log())
			}
		})
	}
}

// containersWithCPUs is the names of plimsoll's containers whose CPU limit is nanoCPUs.
func containersWithCPUs(t *testing.T, nanoCPUs int64) (names []string) {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-aq", "--no-trunc", "--filter", "label=io.plimsoll.expires").Output()
	if err != nil {
		t.Errorf("docker ps: %v", err)
		return nil
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	// It fails when another test's container went meanwhile, and prints the others all the same.
	out, _ = exec.Command("docker", append([]string{"inspect", "--type", "container", "--format", "{{.HostConfig.NanoCpus}} {{.Name}}"}, ids...)...).Output()
	for line := range strings.Lines(string(out)) {
		var n int64
		var name string
		if _, err := fmt.Sscan(line, &n, &name); err == nil && n == nanoCPUs {
			names = append(names, strings.TrimPrefix(name, "/"))
		}
	}
	return names
}
