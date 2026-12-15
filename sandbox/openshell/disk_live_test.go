package openshell

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"google.golang.org/protobuf/types/known/structpb"
)

// fillTmp writes up to limit MiB to /tmp in 1 MiB writes and prints how far it got.
func fillTmp(limit int) string {
	return fmt.Sprintf(`const fs=require("fs");const fd=fs.openSync("/tmp/fill","w");const b=Buffer.alloc(1<<20,1);let n=0;
try{for(let i=0;i<%d;i++){fs.writeSync(fd,b);n+=b.length}console.log("done",n)}catch(e){console.log("stopped",n,e.code)}`, limit)
}

// TestDiskCapLive proves the disk cap against the gateway. A gateway with
// allow_driver_config must pass the startup check of /tmp's mount and stop a run's
// writes at the cap; one without it must refuse startup naming both settings. Either
// outcome is asserted, never skipped, and the log says which one this gateway gave.
//
// With a Kata runtime class (the kubernetes driver) the cap is the docker driver's mount,
// so the provider must refuse it at New, and that refusal is what is asserted.
func TestDiskCapLive(t *testing.T) {
	if class := os.Getenv("SANDBOX_OPENSHELL_RUNTIME_CLASS"); class != "" && os.Getenv("OPENSHELL_LIVE") == "1" {
		_, err := New(Config{
			GatewayURL: os.Getenv("SANDBOX_OPENSHELL_GATEWAY_URL"), CAFile: os.Getenv("SANDBOX_OPENSHELL_CA_FILE"),
			CertFile: os.Getenv("SANDBOX_OPENSHELL_CERT_FILE"), KeyFile: os.Getenv("SANDBOX_OPENSHELL_KEY_FILE"),
			Image: os.Getenv("SANDBOX_OPENSHELL_IMAGE"), RuntimeClass: class, DiskMB: 64,
		})
		if err == nil || !strings.Contains(err.Error(), "SANDBOX_DISK_MB") {
			t.Fatalf("New with runtime class %s and a disk cap: err = %v, want a refusal naming SANDBOX_DISK_MB", class, err)
		}
		t.Logf("runtime class %s: the disk cap is refused at New as required (%v)", class, err)
		return
	}
	p := liveProvider(t, func(c *Config) { c.DiskMB = 64 })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	err := sandbox.Provider{Sandbox: p}.EnsureReady(ctx)
	if err != nil && strings.Contains(err.Error(), "allow_driver_config") {
		if !strings.Contains(err.Error(), "SANDBOX_DISK_MB") {
			t.Fatalf("the refusal does not name SANDBOX_DISK_MB: %v", err)
		}
		t.Logf("this gateway lacks allow_driver_config: startup refused as required (%v); the cap itself was not exercised", err)
		return
	}
	if err != nil {
		t.Fatalf("EnsureReady with the disk cap: %v", err)
	}
	res, err := p.RunJavaScript(ctx, sandbox.Request{Code: fillTmp(100), Timeout: time.Minute})
	if err != nil || strings.TrimSpace(res.Stdout) != "stopped 67108864 ENOSPC" {
		t.Fatalf("a 100 MiB write into a 64 MiB /tmp: %q, %v", res.Stdout, err)
	}

	// A session keeps its files across a suspend with the cap on: its sandbox gets no
	// tmpfs, which docker would discard when the suspend stops the container.
	s, err := p.OpenSession(ctx, sandbox.SessionOptions{Lifetime: 2 * time.Minute, DiskBytes: 32 << 20})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = s.Close(context.Background()) }()
	if _, err := s.RunJavaScript(ctx, sandbox.Request{Code: `require("fs").writeFileSync("/tmp/keep","kept")`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Suspend(ctx); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	res, err = s.RunJavaScript(ctx, sandbox.Request{Code: `console.log(require("fs").readFileSync("/tmp/keep","utf8"))`})
	if err != nil || strings.TrimSpace(res.Stdout) != "kept" {
		t.Fatalf("a session's file after a suspend: %q, %q, %v", res.Stdout, res.Stderr, err)
	}

	// tmpfs pages are charged to the sandbox's memory: with less memory than disk, the
	// run is killed for memory before /tmp is full (docs/openshell.md, Disk).
	small := liveProvider(t, func(c *Config) { c.DiskMB, c.MemoryMB = 512, 64 })
	if err := small.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	res, err = small.RunJavaScript(ctx, sandbox.Request{Code: fillTmp(400), Timeout: time.Minute})
	if err != nil || res.ExitCode != 137 || strings.Contains(res.Stdout, "ENOSPC") || strings.Contains(res.Stdout, "done") {
		t.Fatalf("400 MiB into a 512 MiB /tmp with 64 MiB of memory: exit %d, %q, %v; want a kill for memory", res.ExitCode, res.Stdout, err)
	}
}

// fillReport writes up to limit MiB to /tmp/fill-MARKER in 1 MiB writes, syncing every 64 MiB
// so the bytes reach wherever /tmp is stored, and prints a line per 64 MiB, then how it ended.
func fillReport(marker string, limit int) string {
	return fmt.Sprintf(`const fs=require("fs");const fd=fs.openSync("/tmp/fill-%s","w");const b=Buffer.alloc(1<<20,1);let n=0;const t0=Date.now();
try{for(let i=0;i<%d;i++){fs.writeSync(fd,b);n+=b.length;if((i+1)%%64==0){fs.fsyncSync(fd);console.log("wrote",n,Date.now()-t0)}}fs.fsyncSync(fd);console.log("done",n,Date.now()-t0)}catch(e){console.log("stopped",n,e.code,Date.now()-t0)}`, marker, limit)
}

// tmpFacts prints where /tmp sits as the guest sees it: the mount that holds it, and the free
// space statfs reports there.
const tmpFacts = `{const fs=require("fs");const m=fs.readFileSync("/proc/mounts","utf8").split("\n").filter(l=>/ \/ | \/tmp /.test(l));
const s=fs.statfsSync("/tmp");console.log(JSON.stringify({mounts:m,bsize:s.bsize,blocks:s.blocks,bavail:s.bavail}))}`

// TestTmpFillLive is the disk measurement of openshell-vm-2 (private review of 2026-12-10,
// question 4): at the vm tier, on the kubernetes driver, where the docker driver's tmpfs cap is
// refused, what bounds a run's writes to /tmp, and where do the bytes go. In the live suite it
// writes 64 MiB and requires the write to finish on the guest's root filesystem, logging what
// statfs reports there. With OPENSHELL_FILL=1 it is the measurement itself, which writes
// gigabytes to the node's disk: 512 MiB with the pod's defaults (OPENSHELL_FILL_HOLD, a
// duration, then holds the session so a script can find the file on the node), then, in a
// sandbox for which the template's resources ask for an ephemeral-storage limit of 1 GiB, up to
// 6 GiB, logging how the writes ended: a refused write, a killed run, or no bound at all.
// private/hunts/measure/openshell-tmp-fill-2026-12-11/ holds the script and what it measured.
//
// On the docker driver /tmp is the container's or SANDBOX_DISK_MB's tmpfs (TestDiskCapLive),
// so it measures nothing there and says so.
func TestTmpFillLive(t *testing.T) {
	p := liveProvider(t, nil)
	if p.cfg.RuntimeClass == "" {
		t.Log("docker driver: /tmp is the container's own or the SANDBOX_DISK_MB tmpfs (TestDiskCapLive); the fill measures the vm tier")
		return
	}
	full := os.Getenv("OPENSHELL_FILL") == "1"
	size := 64
	if full {
		size = 512
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	marker := fmt.Sprintf("plimsoll-fill-%d", time.Now().UnixNano())
	s := openLive(t, p, sandbox.SessionOptions{Lifetime: 10 * time.Minute})
	res, err := s.RunJavaScript(ctx, sandbox.Request{Code: tmpFacts + "\n" + fillReport(marker, size), Timeout: 5 * time.Minute})
	if err != nil {
		t.Fatalf("the first fill: %v", err)
	}
	t.Logf("no limit, sandbox %s, marker %s: exit %d\n%s%s", s.b.name, marker, res.ExitCode, res.Stdout, res.Stderr)
	if want := fmt.Sprintf("done %d ", size<<20); res.ExitCode != 0 || !strings.Contains(res.Stdout, want) || !strings.Contains(res.Stdout, `"mounts":["`) || !strings.Contains(res.Stdout, ` / `) {
		t.Fatalf("a %d MiB write to /tmp: want %q and the root mount in the output", size, want)
	}
	if !full {
		return
	}
	if hold, _ := time.ParseDuration(os.Getenv("OPENSHELL_FILL_HOLD")); hold > 0 {
		t.Logf("HOLD sandbox=%s marker=%s for %v", s.b.name, marker, hold)
		// fixed-wait: the hold is for a script outside the test, which finds the file on the node while it lasts
		time.Sleep(hold)
	}
	_ = s.Close(ctx)

	limited := liveProvider(t, nil)
	r, err := structpb.NewStruct(map[string]any{"limits": map[string]any{
		"memory": strconv.Itoa(limited.cfg.memoryMB()) + "Mi", "cpu": strconv.FormatFloat(limited.cfg.cpus(), 'f', -1, 64),
		"ephemeral-storage": "1Gi",
	}})
	if err != nil {
		t.Fatal(err)
	}
	limited.resources = r
	ls := openLive(t, limited, sandbox.SessionOptions{Lifetime: 10 * time.Minute})
	start := time.Now()
	res, err = ls.RunJavaScript(ctx, sandbox.Request{Code: fillReport(marker, 6<<10), Timeout: 5 * time.Minute})
	t.Logf("ephemeral-storage 1Gi, sandbox %s, after %v: err %v, exit %d\n%s%s", ls.b.name, time.Since(start).Round(time.Millisecond), err, res.ExitCode, res.Stdout, res.Stderr)
	select {
	case <-ls.Done():
		t.Logf("the session ended: %v", ls.Err())
	// fixed-wait: a measurement of whether the eviction ends the session within 30 s; either outcome is logged
	case <-time.After(30 * time.Second):
		t.Logf("the session is still running 30 s after the fill")
	}
}
