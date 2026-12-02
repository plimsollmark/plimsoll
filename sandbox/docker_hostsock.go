package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
)

// hostSocketDir is one kind of host directory the docker provider makes to hold a Unix
// socket it listens on: the prefix its name starts with (reapDeadHostDirs knows it) and
// the socket's file name in it. Every one is made by makeHostSocketDir, in the
// temporary directory (TMPDIR), named the prefix and hostSocketDirRand random hex
// characters, so each kind's socket path has one length, known before any is made, and
// checkHostSocketPaths can refuse at startup a temporary directory under which the
// longest of them would not bind.
type hostSocketDir struct {
	prefix string
	socket string
}

var (
	// runBrokerDir holds a run's broker socket (brokerForRun).
	runBrokerDir = hostSocketDir{prefix: "crsbx-broker", socket: "host-api.sock"}
	// sessionBrokerDir holds a session's broker socket (startDockerSessionBroker).
	sessionBrokerDir = hostSocketDir{prefix: "crsbx-session-broker", socket: "host-api.sock"}
	// smokeSocketDir holds the startup smoke test's socket (startSmokeSocket).
	smokeSocketDir = hostSocketDir{prefix: "crsbx-smoke-sock", socket: "host-api.sock"}
	// processFilesDir is the process's private directory (dockerProcessFiles), whose
	// socket says the process is alive.
	processFilesDir = hostSocketDir{prefix: "plimsoll-docker-config-", socket: dockerAliveSocket}
)

// hostSocketDirs is every kind, the list checkHostSocketPaths and reapDeadHostDirs read.
var hostSocketDirs = []hostSocketDir{runBrokerDir, sessionBrokerDir, smokeSocketDir, processFilesDir}

// hostSocketDirRand is the length of a directory name's random part: 10 hex characters,
// 40 bits from crypto/rand, as long as os.MkdirTemp's longest decimal number, so the
// longest path is what it was, and now every name has that length (MkdirTemp's number
// takes 1 to 10 characters). A name that is taken is drawn again (makeHostSocketDir), and
// the directory is made, never reused, so the bits only make a second draw rare.
const hostSocketDirRand = 10

// unixSocketPathMax (docker_hostsock_unix.go, docker_hostsock_other.go) is the longest
// path a Unix socket can be bound at on this system.

// path is where the kind's socket goes in a directory of that kind under root.
func (k hostSocketDir) path(root string) string {
	return filepath.Join(root, k.prefix+strings.Repeat("0", hostSocketDirRand), k.socket)
}

// errHostSocketPathTooLong marks the refusal of checkHostSocketPaths.
var errHostSocketPathTooLong = errors.New("host socket path too long")

// checkHostSocketPaths refuses a temporary directory under which the longest socket path
// of any kind would be past unixSocketPathMax, naming the limit and TMPDIR. Every kind's
// path has a fixed length, so a directory this accepts holds every socket the provider
// will make there, and one it refuses would refuse some of them later, at random, with
// an error that names neither.
func checkHostSocketPaths(root string) error {
	longest := 0
	for _, k := range hostSocketDirs {
		longest = max(longest, len(k.path(root)))
	}
	if longest <= unixSocketPathMax {
		return nil
	}
	return fmt.Errorf("%w: the docker provider's host Unix sockets go under the temporary directory (TMPDIR, now %q, %d bytes), and the longest of them would be %d bytes, past the %d-byte limit a Unix socket path has on this system; set TMPDIR to a directory whose path is at most %d bytes",
		errHostSocketPathTooLong, root, len(root), longest, unixSocketPathMax, len(root)-(longest-unixSocketPathMax))
}

// makeHostSocketDir makes a new private directory (0700) of kind k in the temporary
// directory and returns it and the path of the socket to bind in it. It refuses, as
// checkHostSocketPaths does, a temporary directory too long for every kind's socket.
func makeHostSocketDir(k hostSocketDir) (dir, sock string, err error) {
	root := os.TempDir()
	if err := checkHostSocketPaths(root); err != nil {
		return "", "", err
	}
	for range 100 {
		dir = filepath.Join(root, k.prefix+providerkit.RandHex(hostSocketDirRand/2))
		err = os.Mkdir(dir, 0o700)
		if err == nil {
			return dir, filepath.Join(dir, k.socket), nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", "", err
		}
	}
	return "", "", fmt.Errorf("no unused name for a %s directory in %s: %w", k.prefix, root, err)
}
