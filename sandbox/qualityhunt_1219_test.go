package sandbox

import (
	"strings"
	"testing"
)

// hunt-quality-385. applyWasm set configErr for a CPU, PID
// or disk cap, then overwrote it with the memory ceiling's error when both are wrong, so
// the operator fixes one and meets the other on the next start.
func TestWasmNamesEveryResourceProblemAtOnce(t *testing.T) {
	_, err := Build(mapEnv(map[string]string{"SANDBOX_PROVIDER": "wasm", "SANDBOX_CPUS": "1", "SANDBOX_MEMORY_MB": "8192"}))
	if err == nil || !strings.Contains(err.Error(), "SANDBOX_MEMORY_MB=8192") || !strings.Contains(err.Error(), "CPU") {
		t.Fatalf("err = %v; want both the CPU cap and the memory ceiling named", err)
	}
}
