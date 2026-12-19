//go:build linux

package agentsandbox

import (
	"context"
	"encoding/json"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The tier check's egress script under a real node, against two targets on this machine's
// loopback, so nothing leaves the machine (hunt-quality-380). A listener that answers must
// read "open", and checkPodEgress refuse the pod. A listener whose accept queue is full
// stands in for a network policy that drops what the pod sends: Linux drops a connection's
// first packet to such a listener, so the attempt gets no answer at all, and must read
// "timeout", and only after the attempt's bound (podEgressMillis). With the bound set to 0
// every attempt reads "timeout" at once and the check passes every pod, open or not; the
// elapsed time catches that. The unit tests elsewhere replace the script's output with fixed
// lines, and the docker test runs it with no network, where every attempt reads "no route".
func TestPodEgressScriptReadsAnswerAndSilence(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH: the tier check's egress script cannot be run here")
	}
	answers := listenAndAnswer(t)
	drops := listenAndDrop(t)

	start := time.Now()
	e := runPodEgress(t, node, []string{answers, drops})
	took := time.Since(start)
	if e["tcp "+answers] != "open" || e["tcp "+drops] != "timeout" {
		t.Fatalf("the attempts read %v; want %s open and %s timeout", e, answers, drops)
	}
	if bound := 950 * time.Millisecond; took < bound {
		t.Fatalf("the silent target read timeout after %v, less than the attempt's bound of %s ms", took, podEgressMillis)
	}
	if err := checkPodEgress(e, []string{answers, drops}); err == nil || !strings.Contains(err.Error(), "tcp "+answers+" open") {
		t.Fatalf("a pod one of whose targets answered: %v; want refused", err)
	}
	if e := runPodEgress(t, node, []string{drops}); checkPodEgress(e, []string{drops}) != nil {
		t.Fatalf("a pod none of whose targets answered: %v; want passed", e)
	}
}

// runPodEgress runs podEgressScript under node with targets and returns its line's outcomes.
func runPodEgress(t *testing.T, node string, targets []string) map[string]string {
	t.Helper()
	list, err := json.Marshal(targets)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, "-e", podEgressScript, string(list)).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	line, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "egress ")
	var e map[string]string
	if !ok || json.Unmarshal([]byte(line), &e) != nil {
		t.Fatalf("the script printed %q", out)
	}
	return e
}

// listenAndAnswer is a loopback listener that accepts and closes every connection.
func listenAndAnswer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// listenAndDrop is a loopback listener with a backlog of 0 that never accepts, its queue
// filled by connections of this test's own: Linux then drops every new connection's first
// packet (a SYN to a listener whose accept queue is full), so a connection attempt gets no
// answer, as under a policy that drops it.
func listenAndDrop(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sa.(*syscall.SockaddrInet4).Port))
	for range 8 {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err != nil {
			return addr // this attempt went unanswered: the queue is full
		}
		t.Cleanup(func() { c.Close() })
	}
	t.Fatalf("eight connections to %s were all answered; its queue never filled", addr)
	return ""
}
