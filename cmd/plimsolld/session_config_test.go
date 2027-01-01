package main

import (
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/rpc"
)

func TestLoadSessionConfig(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	c, err := loadSessionConfig(env(nil))
	if err != nil || c.MaxSessions != 0 || c.Lifetime != 30*time.Minute || c.IdleTimeout != 5*time.Minute || c.DiskBytes != 1<<30 ||
		c.KeptAnswerBytes != 4<<20 || c.KeptAnswersTotalBytes != 64<<20 || c.KeepRunning {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	// The largest per-answer cap, and a total of 0 (keep none), are accepted.
	c, err = loadSessionConfig(env(map[string]string{"SANDBOX_SESSION_KEPT_ANSWER_BYTES": "16777216", "SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES": "0"}))
	if err != nil || c.KeptAnswerBytes != 16<<20 || c.KeptAnswersTotalBytes != 0 {
		t.Fatalf("kept answers: %+v, %v", c, err)
	}
	c, err = loadSessionConfig(env(map[string]string{"SANDBOX_MAX_SESSIONS": "3", "SANDBOX_MAX_SESSIONS_PER_CALLER": "2", "SANDBOX_MAX_SESSIONS_PER_OWNER": "3", "SANDBOX_SESSION_LIFETIME": "90s", "SANDBOX_SESSION_IDLE": "0", "SANDBOX_SESSION_DISK_MB": "0"}))
	if err != nil || c.MaxSessions != 3 || c.MaxPerCaller != 2 || c.MaxPerOwner != 3 || c.Lifetime != 90*time.Second || c.IdleTimeout != 0 || c.DiskBytes != 0 {
		t.Fatalf("set: %+v, %v", c, err)
	}
	if c, err = loadSessionConfig(env(map[string]string{"SANDBOX_SESSION_KEEP_RUNNING": "1"})); err != nil || !c.KeepRunning {
		t.Fatalf("keep running: %+v, %v", c, err)
	}
	for _, bad := range []map[string]string{
		{"SANDBOX_SESSION_KEEP_RUNNING": "maybe"},
		{"SANDBOX_MAX_SESSIONS": "-1"},
		{"SANDBOX_MAX_SESSIONS": "two"},
		{"SANDBOX_MAX_SESSIONS_PER_CALLER": "-1"},
		{"SANDBOX_MAX_SESSIONS_PER_OWNER": "-1"},
		{"SANDBOX_SESSION_LIFETIME": "30"},
		{"SANDBOX_SESSION_LIFETIME": "13h"},
		{"SANDBOX_SESSION_LIFETIME": "500ms"},
		{"SANDBOX_SESSION_IDLE": "-1s"},
		{"SANDBOX_SESSION_DISK_MB": "-5"},
		// Values that wrapped: 2^44 MiB shifted to bytes was 0, no bound, and an idle
		// past 49 days wrapped Describe's uint32 milliseconds (v0.15.0 review, L12).
		{"SANDBOX_SESSION_DISK_MB": "17592186044416"},
		{"SANDBOX_SESSION_DISK_MB": "1048577"},
		{"SANDBOX_SESSION_IDLE": "1200h"},
		{"SANDBOX_SESSION_IDLE": "13h"},
		{"SANDBOX_SESSION_IDLE": "500ms"}, // below the 1 s floor (L2)
		// One byte over 16 MiB: an attach answer could then pass the clients' 32 MiB limit.
		{"SANDBOX_SESSION_KEPT_ANSWER_BYTES": "16777217"},
		{"SANDBOX_SESSION_KEPT_ANSWER_BYTES": "-1"},
		{"SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES": "-1"},
		{"SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES": "1099511627777"},
	} {
		if _, err := loadSessionConfig(env(bad)); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

// The pool is off by default, needs sessions on, and holds at most what sessions may.
func TestLoadSessionPool(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	on := rpc.SessionConfig{MaxSessions: 4}
	if n, err := loadSessionPool(env(nil), on); err != nil || n != 0 {
		t.Fatalf("default: %d, %v; want 0", n, err)
	}
	if n, err := loadSessionPool(env(map[string]string{"SANDBOX_SESSION_POOL": "4"}), on); err != nil || n != 4 {
		t.Fatalf("set: %d, %v; want 4", n, err)
	}
	for _, c := range []struct {
		pool string
		sc   rpc.SessionConfig
	}{{"-1", on}, {"two", on}, {"5", on}, {"1", rpc.SessionConfig{}}} {
		if _, err := loadSessionPool(env(map[string]string{"SANDBOX_SESSION_POOL": c.pool}), c.sc); err == nil {
			t.Errorf("SANDBOX_SESSION_POOL=%s with %d sessions was accepted", c.pool, c.sc.MaxSessions)
		}
	}
}
