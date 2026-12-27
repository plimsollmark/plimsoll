package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"

	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

// WARNING: read this before changing how the docker provider starts the docker CLI,
// what environment a process in a sandbox starts with, or which images it accepts.
// Environment variables are a channel into the sandbox that no wall of the container
// closes, and two leaks through it were reproduced on 2026-10-02:
//
//  1. The host's docker client config. Its `proxies` setting makes `docker run` put
//     HTTP_PROXY, HTTPS_PROXY and NO_PROXY, credentials included, into every
//     container it starts, where guest code reads them. dockerCommand points the CLI
//     at an empty config directory this process owns (--config), so no client setting
//     of the host applies: no proxies, credential helpers, plugins or contexts.
//  2. The image's environment. Every process docker starts in a container begins
//     with the image's ENV. An image setting NODE_OPTIONS="--require /work/hook.js"
//     ran a file guest code had written inside the next node process plimsoll
//     started, which in a session is the sweep (whose exit status is the session's
//     boundary) and the relay (whose frames carry results). noexec does not stop it:
//     node reads the file. A denylist of such variables guarded it until review F5;
//     now no program of plimsoll's starts with the image's environment at all. Each
//     starts under sessionkit.ControlArgv (/usr/bin/env -i, a fixed PATH), and guest-facing
//     processes get the image's environment handed to them explicitly (guestArgv, and
//     the runner's plan), read from the verified image's config. Whatever the image
//     declares then reaches guest processes alone, where it can load only the guest's
//     own code.
//
// And one near miss: every child process inherits its parent's environment unless
// told otherwise, and plimsolld's holds caller tokens and provider keys. The CLI
// copies one of its own variables into a container for `-e NAME` written without a
// value, so a single such flag would have handed a secret to guest code.
// dockerCommand gives the CLI PATH and nothing else, and dockerEnvFlag is the one
// place an -e flag is built.
//
// Tests hold these in place: TestDockerCLIIsStartedOnlyThroughDockerCommand fails the
// build if this package starts docker any other way or builds an -e flag by hand,
// and the docker suite proves a proxy in the client config and a hook in the image
// never reach guest code.

// dockerHostFiles are the files the docker provider keeps on the host for this
// process's life, in one fresh private directory (0700) it owns: a fixed path in a
// shared temp directory could be made first by another user, with a `proxies` setting
// in it. Nothing removes the directory when the process exits, so it holds
// dockerAliveSocket, which the process listens on for its life, and reapDeadHostDirs
// removes one whose socket refuses (docker_hostdirs.go).
type dockerHostFiles struct {
	// dir is the private directory itself.
	dir string
	// config is the docker CLI's client config, given to every docker command: an
	// empty directory, so no client setting of the host applies.
	config string
	// resolvConf holds guestResolvConf, mounted read-only over /etc/resolv.conf in
	// every container the provider starts (lockdownFlags). Preflight checks it is
	// still there, since every container start fails without it.
	resolvConf string
	// seccomp is the directory Preflight pins the configured seccomp profiles into,
	// each copy named by the digest of its bytes (pinSeccompProfile), so a run applies
	// exactly the bytes its record names.
	seccomp string
	// guard is the folder Preflight writes the guest guard program into (writeGuestGuard), named
	// by the digest of its bytes, and every container mounts read-only at guestGuardTarget; it is
	// checked again at each Preflight, and removed with the private directory when a dead
	// process left it (reapDeadHostDirs).
	guard string
	// lock is the open directory whose lock keeps systemd-tmpfiles from aging these
	// files away (holdHostDir); kept here so it is never closed.
	lock *os.File
}

// dockerProcessFiles makes dockerHostFiles once. A failure fails every docker command
// (dockerCommand), so no container can start without its resolv.conf.
var dockerProcessFiles = sync.OnceValues(func() (dockerHostFiles, error) {
	dir, alive, err := makeHostSocketDir(processFilesDir)
	if err != nil {
		return dockerHostFiles{}, err
	}
	f := dockerHostFiles{dir: dir, config: filepath.Join(dir, "config"), resolvConf: filepath.Join(dir, "resolv.conf"), seccomp: filepath.Join(dir, "seccomp"),
		guard: filepath.Join(dir, "guest-guard")}
	fail := func(what string, err error) (dockerHostFiles, error) {
		if f.lock != nil {
			_ = f.lock.Close()
		}
		_ = os.RemoveAll(dir)
		return dockerHostFiles{}, fmt.Errorf("docker private directory: %s: %w", what, err)
	}
	if f.lock, err = holdHostDir(dir); err != nil {
		return fail("lock", err)
	}
	if err := os.Mkdir(f.config, 0o700); err != nil {
		return fail("client config", err)
	}
	// Docker's daemon reads the pinned profiles as another user, so the directory is
	// searchable; its parent stays private to this process.
	if err := os.Mkdir(f.seccomp, 0o755); err != nil {
		return fail("seccomp profiles", err)
	}
	// As the profiles' folder: docker's daemon reads the guard to mount it.
	if err := os.Mkdir(f.guard, 0o755); err != nil {
		return fail("guest guard", err)
	}
	if err := writeGuestResolvConf(f.resolvConf); err != nil {
		return fail("guest resolv.conf", err)
	}
	l, err := net.Listen("unix", alive)
	if err != nil {
		return fail("liveness socket", err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			_ = c.Close()
		}
	}()
	return f, nil
})

// guestResolvConf is the whole /etc/resolv.conf every docker container of plimsoll's
// sees. Without it docker writes one built from the host's resolver files, even under
// --network none: the host's search domains (a tailnet name, a corporate domain), its
// non-loopback nameservers, its options, any line docker does not recognise, and a
// comment naming the host file (measured on Docker Engine 29.1.3 under runc and runsc,
// 2026-10-14; docker's own resolvconf.Generate). Docker's flags cannot fix it:
// --dns-search . and --dns replace the search domains and nameservers, but the other
// lines and the comment still come from the host. A container with no network needs
// no resolver; the one nameserver is loopback, inside the container's own empty
// network namespace, and a lookup ends as it did with docker's file: getaddrinfo with
// EAI_AGAIN (at once under glibc, after its 5 s timeout under musl) and Node's
// dns.resolve with ECONNREFUSED at once (measured under runc and runsc, 2026-10-14).
const guestResolvConf = "# No network in this sandbox: plimsoll mounts this file in place of the host's resolver settings.\nnameserver 127.0.0.1\n"

// writeGuestResolvConf writes guestResolvConf to a new file at path, readable by the
// guest uid whatever this process's umask.
func writeGuestResolvConf(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(guestResolvConf); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o444)
}

// checkGuestResolvConfFile refuses a resolv.conf at path that is gone or no longer
// holds guestResolvConf: every container mounts it, so without it every start fails,
// and a changed one would give guest code something else.
func checkGuestResolvConfFile(path string) error {
	b, err := os.ReadFile(path)
	switch {
	case err != nil:
		return fmt.Errorf("the resolv.conf plimsoll mounts into every container is unreadable (%w); restart to make a new one", err)
	case string(b) != guestResolvConf:
		return fmt.Errorf("the resolv.conf plimsoll mounts into every container, %s, was changed (%d bytes); restart to make a new one", path, len(b))
	}
	return nil
}

// dockerAliveSocket is the liveness socket in the private directory.
const dockerAliveSocket = "alive.sock"

// dockerCLIEnv is the whole environment the docker CLI gets: PATH, so it can find
// its own helpers. Not HOME, DOCKER_CONFIG, DOCKER_HOST, DOCKER_CONTEXT or anything
// else: every command names its daemon with --host and its config with --config.
func dockerCLIEnv() []string {
	return []string{"PATH=" + os.Getenv("PATH")}
}

// dockerWaitDelay is how long a docker command's output may stay open once the command has
// been killed at its deadline or has ended (exec.Cmd.WaitDelay). Killing the process docker
// names closes its output when that process is the CLI. When docker on PATH is a script that
// starts the CLI as a child, the child outlives the kill and holds the output, and without a
// bound Go waits for it: a run past its limit then answered only when its container ended. A
// CLI that ends by itself has written its output already, so 5 s only has to cover this
// process being slow to read it; the WSL provider gives wslc.exe the same (wslc/run.go). So a
// script in docker's place must not leave a process that holds its output: a command that ended
// well is then an error (dockerCLIError), since what holds it may be the CLI, still writing. A
// variable so a test can shorten it.
var dockerWaitDelay = 5 * time.Second

// dockerCLIError is err, which a docker command ended with, and the likely cause when that is
// output held open past dockerWaitDelay.
func dockerCLIError(err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		return fmt.Errorf("%w (the docker on plimsolld's PATH is most likely a script that left a process running with its output open)", err)
	}
	return err
}

// dockerCommand is the one way the docker provider starts the docker CLI (see the
// warning above). A failure to make the private directory is returned by the
// command's Start, Run or Output, and so is a command the refusing point refuses
// (checkGuardedCommand): one not on its allow list, a run or exec whose container
// command does not start with the guest guard, a run that mounts anything but the file
// Preflight verified at the guard's path. Such a command never starts docker
// (TestDockerCommandRefusesUnguardedCommands), so nothing starts in a container any
// other way.
func dockerCommand(ctx context.Context, args ...string) *exec.Cmd {
	files, err := dockerProcessFiles()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--config", files.config}, args...)...)
	cmd.WaitDelay = dockerWaitDelay
	providerkit.OwnGroup(cmd)
	cmd.Env = dockerCLIEnv()
	if err != nil {
		cmd.Err = fmt.Errorf("docker: no private client config directory: %w", err)
		return cmd
	}
	// The exact file writeGuestGuard writes and Preflight verifies; "" on a machine with no
	// guard, where every run is refused. check is the guard check's file beside it, the one
	// source the startup smoke test may mount at the check's path.
	guard, _ := guestGuardPath(files.guard)
	check, _ := guestGuardCheckPath(files.guard)
	if err := checkGuardedCommand(args, guard, check); err != nil {
		cmd.Err = err
	}
	return cmd
}

// dockerOutputCap bounds the answer of any docker command whose output plimsoll
// parses: an inspect, a listing, a version. The largest it reads (an image inspect
// or a long listing of session containers) is tens of kilobytes; 4 MiB leaves room
// without letting a daemon's answer grow without bound in plimsolld's memory.
const dockerOutputCap = 4 << 20

// dockerErrorCap bounds the stderr kept for an error: docker's own complaint is one
// line, and 64 KiB keeps a long one whole without holding a runaway stream.
const dockerErrorCap = 64 << 10

// dockerOutput runs a docker command (through dockerCommand) and returns its stdout,
// refusing an answer past dockerOutputCap rather than parsing part of one. A failure
// carries docker's stderr, bounded. Only stdout is parsed: a warning docker prints on
// stderr never lands inside the answer.
func dockerOutput(ctx context.Context, args ...string) ([]byte, error) {
	return cappedOutput(dockerCommand(ctx, args...))
}

// dockerResolveOutput is dockerOutput for dockerResolveCommand.
func dockerResolveOutput(ctx context.Context, args ...string) ([]byte, error) {
	return cappedOutput(dockerResolveCommand(ctx, args...))
}

// cappedOutput runs cmd with both streams bounded. Every docker answer the provider
// reads whole goes through it; TestDockerCLIOutputIsAlwaysCapped fails the build on a
// read that does not.
func cappedOutput(cmd *exec.Cmd) ([]byte, error) {
	var stdout, stderr providerkit.Capture
	stdout.Limit, stderr.Limit = dockerOutputCap, dockerErrorCap
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", dockerCLIError(err), strings.TrimSpace(stderr.String()))
	}
	if stdout.Truncated() {
		return nil, fmt.Errorf("docker answered more than %d bytes", dockerOutputCap)
	}
	return []byte(stdout.String()), nil
}

// dockerResolveCommand starts the docker CLI for the one command that must read the
// operator's client setup: resolving which daemon DOCKER_HOST, DOCKER_CONTEXT and
// the saved context name. It starts no container, so the config's proxies cannot
// reach one; it gets only the variables that resolution reads, never a secret. Since
// it reads the operator's config and has no guard check of its own, it starts docker
// context inspect and nothing else: any other command is refused before docker starts.
func dockerResolveCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.WaitDelay = dockerWaitDelay
	env := dockerCLIEnv()
	for _, k := range []string{"HOME", settings.DockerHost.Name, "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	if len(args) < 2 || args[0] != "context" || args[1] != "inspect" {
		cmd.Err = fmt.Errorf("docker %s: the command that reads the operator's client setup starts only docker context inspect", strings.Join(args, " "))
	}
	return cmd
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// dockerEnvFlagWord is docker's -e flag, named here only: dockerEnvFlag writes it, and the
// refusing point reads it (checkGuardedExec, which refuses one that is not NAME=value).
const dockerEnvFlagWord = "-e"

// dockerEnvFlag is the one place a docker -e flag is built: always NAME=value, so the
// CLI never copies a variable from its own environment, and the name a valid one.
func dockerEnvFlag(name, value string) ([]string, error) {
	if !envName.MatchString(name) {
		return nil, fmt.Errorf("docker: %q is not an environment variable name", name)
	}
	return []string{dockerEnvFlagWord, name + "=" + value}, nil
}

// isDockerEnvPair reports whether v is the value of an -e flag dockerEnvFlag writes:
// NAME=value with a valid name.
func isDockerEnvPair(v string) bool {
	name, _, ok := strings.Cut(v, "=")
	return ok && envName.MatchString(name)
}

// dockerEnvFlagPair is dockerEnvFlag for a NAME=value string.
func dockerEnvFlagPair(pair string) ([]string, error) {
	name, value, ok := strings.Cut(pair, "=")
	if !ok {
		return nil, fmt.Errorf("docker: environment entry %q has no value; the CLI would copy its own", pair)
	}
	return dockerEnvFlag(name, value)
}

// defaultGuestUID is the user every sandbox process runs as unless SANDBOX_GUEST_UID
// says otherwise, with a group of the same number: a uid no host account uses.
// Under runc without user-namespace
// remapping a container's uid is the host's, and uid 1000, the old default, is the first
// account most machines make, often its operator's; an escape, or any kernel check keyed
// on uid, would land as that account. 61000 is below 65,536, since docker's userns-remap
// and rootless docker map 65,536 container uids by default (docs.docker.com), so it
// still starts under them; and it is in the band systemd leaves unused (60706 to 61183,
// systemd.io/UIDS-GIDS): above the 60000 ceiling regular accounts get by default, below
// the dynamic service users (61184 and up). The identity check runs as the next uid.
const defaultGuestUID = 61000

// maxGuestUID is the highest uid SANDBOX_GUEST_UID may name: 65532, so the guest and its
// identity check (uid + 1) stay below nobody (65534) and inside a default user-namespace
// mapping of 65,536 uids.
const maxGuestUID = 65532

// Every program of plimsoll's in a docker sandbox starts through
// sessionkit.ControlArgv. Its first process, /usr/bin/env, is the one docker starts
// with the image's environment: its dynamic loader and C library read that before -i
// clears anything, so Preflight refuses an image that sets a variable they read at
// startup (checkLoaderEnv), and the loader variables it could inherit load only from
// the read-only root, since every writable mount is noexec.

// startScript starts a guest-facing process (a snippet's node, the runner whose steps
// are the guest's) with the environment docker gives a process it starts: HOME from
// the passwd entry of the uid it runs as, read from /proc/self/status ("/" without one,
// which a guest uid no account uses gets), HOSTNAME from /etc/hostname, then
// the variables in its arguments, which override them as an image's own HOME would.
// It runs under sessionkit.ControlArgv, so the image's environment cannot change what this shell
// does; with a marker, it writes the marker to stderr first, before any process the
// image's environment reaches exists. Arguments: the marker ("" for none), then
// NAME=value entries, then the command.
const startScript = `m=$1; shift
[ -z "$m" ] || printf %s "$m" >&2
u=
{ while read -r k v _; do if [ "$k" = Uid: ]; then u=$v; break; fi; done < /proc/self/status; } 2>/dev/null
h=/
{ [ -n "$u" ] && while IFS=: read -r _ _ i _ _ d _ || [ -n "$i" ]; do if [ "$i" = "$u" ]; then h=$d; break; fi; done < /etc/passwd; } 2>/dev/null
n=
{ read -r n < /etc/hostname; } 2>/dev/null
exec /usr/bin/env -i PATH=` + sessionkit.ControlPath + ` HOME="$h" HOSTNAME="$n" "$@"`

// guestArgv starts argv as a guest-facing process through startScript, with env (the
// image's environment, then the run's own variables) as its environment and marker,
// when not empty, written to stderr before it starts.
func guestArgv(marker string, env []string, argv ...string) ([]string, error) {
	if err := checkEnvEntries(env); err != nil {
		return nil, err
	}
	out, err := sessionkit.ControlArgv(nil, "/bin/sh", "-c", startScript, "sh", marker)
	if err != nil {
		return nil, err
	}
	out = append(out, env...)
	return append(out, argv...), nil
}

// startMarker is a fresh marker for one call: startScript writes it to stderr before
// the call's command starts, so it is never guest output.
func startMarker() string { return "plimsoll-started:" + providerkit.RandHex(8) + "\n" }

// afterMarker reports whether stderr holds marker, which proves the call's start
// script ran in the container, and returns what followed it: the call's own stderr.
// Anything before it is not the guest's (a warning the docker CLI printed before the
// container's output, or bytes another process of a session wrote into the new
// process's stderr before the script did). Its absence, whatever the exit code, is never
// the guest's result: almost always docker never started plimsoll's command, and no list
// of docker's error wording decides it (review F6); since a broken attach stream can lose
// the marker of a call that did start, it is an error never marked not dispatched.
func afterMarker(stderr, marker string) (string, bool) {
	i := strings.Index(stderr, marker)
	if i < 0 {
		return stderr, false
	}
	return stderr[i+len(marker):], true
}

// checkEnvEntries refuses an environment entry guestArgv could not hand on exactly:
// one without "=" or with an empty name. Any other name is passed on as docker passes
// it (spring.profiles.active, my-var): every entry follows a PATH= operand, after
// which both GNU and busybox env read NAME=value as an assignment whatever NAME is
// (checked 2026-10-03, "-x=1" included).
func checkEnvEntries(env []string) error {
	for _, kv := range env {
		if name, _, ok := strings.Cut(kv, "="); !ok || name == "" {
			return fmt.Errorf("the environment entry %q is not NAME=value; plimsoll hands the image's environment to guest processes explicitly and cannot pass this one on", kv)
		}
	}
	return nil
}

// checkLoaderEnv refuses an image environment that sets a variable the C library or dynamic
// loader reads while a program starts (sessionkit.LoaderStartupVariable, the one list).
// Docker gives the image's environment to the first process of every container
// command, and that process is plimsoll's /usr/bin/env: its loader and C library read
// these before env -i can clear anything. LD_DEBUG writes to stderr ahead of a call's
// start marker, LD_TRACE_LOADED_OBJECTS makes every program exit 0 without running (0
// is a clean sweep), LD_PRELOAD loads a library, and GNU env's setlocale reads locale
// files from LOCPATH, which in a session could be files guest code wrote. It is the one
// part of the image's environment no program of plimsoll's can start ahead of; every
// other variable reaches guest processes alone (guestArgv). A toolchain that needs a
// library or locale path can bake it into the image (ld.so.conf, an rpath) instead.
func checkLoaderEnv(env []string) error {
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if sessionkit.LoaderStartupVariable(name) {
			return fmt.Errorf("the image sets %s, which the C library or dynamic loader reads before any program in the container runs, plimsoll's own included; refused (bake the setting into the image: ld.so.conf, an rpath)", name)
		}
	}
	return nil
}
