// Package daemonproc builds plimsolld from source and runs it on a loopback port for
// the example programs, so an example exercises the real daemon, not a copy of its
// wiring. Run the examples from the repository root: the build is ./cmd/plimsolld.
package daemonproc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

// drainGrace is how long a daemon whose context ends gets to drain (delete its
// sandboxes) after its SIGTERM before it is killed, as long as the examples give Stop.
const drainGrace = 2 * time.Minute

// hurryGrace is how much longer a daemon that has used up its time gets after a second
// SIGTERM, on which plimsolld ends the runs in flight and has 15 s to remove its sandboxes.
const hurryGrace = 20 * time.Second

// passedEnv are the only variables of this process's environment a daemon gets besides
// Options.Env: where to find programs, a home, a temporary directory and the docker
// daemon. A SANDBOX_ or PLIMSOLL_ setting an example does not make itself (a runtime,
// a seccomp file, hardened mode, a token) never configures the daemon from the shell
// that ran it, so a published page describes the daemon its program started (release
// review, 2026-10-29).
var passedEnv = []string{"PATH", "HOME", "TMPDIR", "DOCKER_HOST"}

// BuildArgs is the go command that builds plimsolld to output for an example. -buildvcs=false leaves the version
// control stamp out of the build information, so the daemon's records state daemon_version "(devel)" (decided
// 2026-11-17 for every program that writes evidence): a build from a repository whose tags are not plimsoll's releases would otherwise state a
// pseudo-version above whatever tags it holds and a commit a reader of the published page cannot find.
func BuildArgs(output string) []string {
	return []string{"build", "-buildvcs=false", "-o", output, "./cmd/plimsolld"}
}

// Build compiles plimsolld into dir and returns the binary's path.
func Build(ctx context.Context, dir string) (string, error) {
	binary := filepath.Join(dir, "plimsolld")
	cmd := exec.CommandContext(ctx, "go", BuildArgs(binary)...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("build plimsolld (run this from the repository root): %w", err)
	}
	return binary, nil
}

// Daemon is a running plimsolld.
type Daemon struct {
	BaseURL string
	// MetricsURL is the daemon's GET /metrics on a loopback port of its own when
	// Options.Metrics asked for it, else "".
	MetricsURL string
	cmd        *exec.Cmd
	exited     chan error
	termOnce   sync.Once
	termErr    error
	hurry      time.Duration // hurryGrace; a test's is shorter
}

// Options are what Start runs the daemon with besides its binary.
type Options struct {
	Env   []string      // the daemon's settings; of this process's environment it gets passedEnv only
	Ready time.Duration // how long to wait for the daemon to serve
	// Log receives the daemon's structured log (its audit lines included); nil is this
	// process's stderr. An example that reads the audit lines back passes its own.
	Log io.Writer
	// Metrics serves the daemon's /metrics on a free loopback port (Daemon.MetricsURL)
	// instead of turning it off, for an example that reads the host-call series back.
	Metrics bool
}

// Start runs binary with o.Env and passedEnv as its environment, on a loopback port the
// kernel gives the daemon, with the metrics listener off (the default port would collide
// with any other daemon on the machine), and waits up to o.Ready for the daemon to log
// that it serves, which it does once its startup checks have passed. The address is the
// one the daemon says it bound, so what answers there is this daemon and no other process:
// a port chosen here and released for it could be taken by another user of the machine
// first, whose answers an example would then sign. A daemon that exits first is reported
// at once, with its exit status.
//
// A docker runtime set in the shell never reaches the daemon (passedEnv), so one stronger
// than docker's own runc is refused unless the daemon runs under it.
func Start(ctx context.Context, binary string, o Options) (*Daemon, error) {
	if v := os.Getenv("SANDBOX_DOCKER_RUNTIME"); v != "" && v != "runc" && slices.Contains(o.Env, "SANDBOX_PROVIDER=docker") && !slices.Contains(o.Env, "SANDBOX_DOCKER_RUNTIME="+v) {
		return nil, fmt.Errorf("SANDBOX_DOCKER_RUNTIME=%s does not reach the daemon this program starts, which runs under another runtime; unset the variable, and choose the runtime with -runtime if the program has that flag", v)
	}
	log := o.Log
	if log == nil {
		log = os.Stderr
	}
	metrics := "off"
	if o.Metrics {
		metrics = anyPort
	}
	serving := &servingLine{log: log, found: make(chan bound, 1)}
	var env []string
	for _, name := range passedEnv {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append(append(env, o.Env...), "PLIMSOLL_ADDR="+anyPort, "PLIMSOLL_METRICS_ADDR="+metrics)
	cmd.Stdout = serving
	cmd.Stderr = serving
	// A process group of its own, so a terminal's Ctrl-C reaches this process alone,
	// which then stops the daemon with exactly one SIGTERM: on a second signal plimsolld
	// ends the runs in flight, and in this process's group it would get the terminal's
	// SIGINT and then that SIGTERM.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	d := &Daemon{cmd: cmd, exited: make(chan error, 1), hurry: hurryGrace}
	// When ctx ends (an example's ctrlc.Context on Ctrl-C), the daemon is stopped
	// as Stop stops it, so it drains and deletes its sandboxes, and killed only after
	// both graces. exec's default is SIGKILL, which left every session and pool container
	// and the daemon's socket directories behind (release review,
	// 2026-10-29).
	cmd.Cancel = d.terminate
	cmd.WaitDelay = drainGrace + 2*hurryGrace // Stop, given drainGrace, comes first
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start plimsolld: %w", err)
	}
	go func() { d.exited <- cmd.Wait() }()
	select {
	case at := <-serving.found:
		d.BaseURL = "http://" + at.Addr
		if o.Metrics {
			d.MetricsURL = "http://" + at.MetricsAddr + "/metrics"
		}
		return d, nil
	case err := <-d.exited:
		d.exited <- err
		return nil, fmt.Errorf("plimsolld exited before it was ready: %v", err)
	case <-time.After(o.Ready):
		d.Stop(5 * time.Second)
		return nil, fmt.Errorf("plimsolld did not become ready within %v", o.Ready)
	}
}

// anyPort asks the daemon to listen on a loopback port the kernel picks.
const anyPort = "127.0.0.1:0"

// bound is what the daemon's "plimsolld listening" line says it listens on.
type bound struct {
	Msg         string `json:"msg"`
	Addr        string `json:"addr"`
	MetricsAddr string `json:"metrics_addr"`
}

// servingLine passes the daemon's log on to log and sends found the addresses of its
// "plimsolld listening" line. A log that can no longer be written (its reader has gone)
// is dropped: an error here would close the daemon's own output under it.
type servingLine struct {
	log   io.Writer
	found chan bound
	seen  bool
	line  []byte // the line being written
}

func (s *servingLine) Write(p []byte) (int, error) {
	if !s.seen {
		s.line = append(s.line, p...)
	}
	for !s.seen {
		line, rest, whole := bytes.Cut(s.line, []byte("\n"))
		if !whole {
			break
		}
		s.line = rest
		var at bound
		if json.Unmarshal(line, &at) == nil && at.Msg == "plimsolld listening" {
			s.seen, s.line = true, nil
			s.found <- at
		}
	}
	_, _ = s.log.Write(p)
	return len(p), nil
}

// Running is nil while the daemon runs. An example that signs what the daemon answered
// under a key others trust asks before it signs: until the daemon exits, its port can be
// no other process's, unless it was told to stop, since it closes the port first and then
// finishes its runs.
func (d *Daemon) Running() error {
	select {
	case err := <-d.exited:
		d.exited <- err
		return fmt.Errorf("plimsolld exited while it was in use: %v", err)
	default:
		return nil
	}
}

// terminate sends the daemon its one SIGTERM, however many times it is asked: by Stop,
// by the context's end, or both.
func (d *Daemon) terminate() error {
	d.termOnce.Do(func() { d.termErr = d.cmd.Process.Signal(syscall.SIGTERM) })
	return d.termErr
}

// Stop asks the daemon to shut down (SIGTERM: it stops taking runs and drains, which
// for a provider with sandboxes means deleting them). One that has not exited within grace
// gets a second SIGTERM and hurryGrace, and is then killed, which leaves its sandboxes: the
// error says so.
func (d *Daemon) Stop(grace time.Duration) error {
	if d.cmd.Process == nil {
		return nil
	}
	_ = d.terminate()
	select {
	case err := <-d.exited:
		d.exited <- err
		var exit *exec.ExitError
		// A daemon that drained after its context ended exits 0, which Wait reports as
		// the context's error; a child holding the log open past drainGrace is ErrWaitDelay.
		if err != nil && !errors.As(err, &exit) && !errors.Is(err, context.Canceled) &&
			!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, exec.ErrWaitDelay) {
			return err
		}
		return nil
	case <-time.After(grace):
	}
	_ = d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-d.exited:
		d.exited <- err
		return fmt.Errorf("plimsolld had not stopped %v after SIGTERM and needed a second one", grace)
	case <-time.After(d.hurry):
		_ = d.cmd.Process.Kill()
		d.exited <- <-d.exited
		return fmt.Errorf("plimsolld did not exit within %v of a second SIGTERM and was killed; its sandboxes may still run", d.hurry)
	}
}

// ClientsFile writes, in dir, a caller registry (PLIMSOLL_CLIENTS_FILE) naming one
// caller, id, with the code:run scope, and returns a fresh random token for it and the
// file's path. The file holds only the token's SHA-256, as the daemon reads it.
func ClientsFile(dir, id string) (token, path string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	body, err := json.Marshal(map[string]any{"clients": []map[string]any{
		{"id": id, "token_sha256": hex.EncodeToString(sum[:]), "scopes": []string{"code:run"}}}})
	if err != nil {
		return "", "", err
	}
	path = filepath.Join(dir, "clients.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return "", "", err
	}
	return token, path, nil
}
