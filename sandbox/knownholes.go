package sandbox

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
)

// knownHolesJSON is the dated list of published holes in the walls plimsoll reads the
// version of (gVisor under docker), newest repair first. It is built in: nothing is
// downloaded, so a hole published after its date is not in it, nor is one whose repair
// gVisor has not named (there is no release to compare with); every statement made from it
// says both. Update it when the pinned gVisor moves (docs/gvisor.md).
//
//go:embed knownholes.json
var knownHolesJSON []byte

// KnownHole is one published hole: the first release with the repair, the month it was
// published, what it is, and where the wall's maker says so.
type KnownHole struct {
	RepairedIn string `json:"repaired_in"`
	Published  string
	What       string
	Source     string
}

var knownHoles = sync.OnceValue(func() (l struct {
	Date   string
	GVisor []KnownHole
}) {
	if err := json.Unmarshal(knownHolesJSON, &l); err != nil {
		panic("sandbox: knownholes.json: " + err.Error()) // embedded; a test reads it
	}
	return l
})

// WallCheck is what comparing the wall's version with the list found. It is a statement
// for an operator and a caller, like the tier: nothing is refused or admitted because of it.
type WallCheck struct {
	Statement string      // the sentence stated beside the tier; "" when the wall is not checked
	Unread    string      // why the version was not read, "" when it was
	Holes     []KnownHole // the listed holes this version has, newest repair first
}

// listLimit is what every comparison says the list leaves out.
const listLimit = "the list holds only holes with a named repair, and none newer"

// gvisorRelease is a gVisor release's name: its date and its number that day. A name with
// anything after it (a build from a later commit) is not one.
var gvisorRelease = regexp.MustCompile(`^release-[0-9]{8}\.[0-9]{1,4}$`)

// checkGVisor compares what `runsc --version` printed with the list; unread, when set,
// says why there is nothing to compare.
func checkGVisor(printed, unread string) WallCheck {
	list := knownHoles()
	first, _, _ := strings.Cut(printed, "\n")
	release, isRunsc := strings.CutPrefix(strings.TrimSpace(first), "runsc version ")
	if unread == "" && (!isRunsc || !gvisorRelease.MatchString(release)) {
		unread = fmt.Sprintf("runsc --version printed %q, not runsc's line naming a release", first[:min(len(first), 120)])
	}
	if unread != "" {
		return WallCheck{Unread: unread, Statement: "gVisor: version not read at start, so not compared with plimsoll's list of known holes of " + list.Date + "."}
	}
	c := WallCheck{Statement: fmt.Sprintf("gVisor %s, read at start: no known hole in plimsoll's list of %s; %s.", release, list.Date, listLimit)}
	for _, h := range list.GVisor {
		if olderRelease(release, h.RepairedIn) {
			c.Holes = append(c.Holes, h)
		}
	}
	if len(c.Holes) > 0 {
		c.Statement = fmt.Sprintf("gVisor %s, read at start: known hole, repaired in %s (plimsoll's list of %s; %s).", release, c.Holes[0].RepairedIn, list.Date, listLimit)
	}
	return c
}

// olderRelease compares two release names by date, then by the day's number.
func olderRelease(a, b string) bool {
	number := func(release string) int64 {
		day, n, _ := strings.Cut(strings.TrimPrefix(release, "release-"), ".")
		d, _ := strconv.Atoi(day) // both are digits: gvisorRelease
		k, _ := strconv.Atoi(n)
		return int64(d)*10000 + int64(k)
	}
	return number(a) < number(b)
}

// readGVisor asks the runsc docker starts for its version. The path is docker's own
// registration; one that is not absolute is looked up by docker on its own PATH, so it is
// not guessed at here.
func readGVisor(ctx context.Context, path string) WallCheck {
	if !filepath.IsAbs(path) {
		return checkGVisor("", fmt.Sprintf("docker registers runsc by the name %q, not by its full path", path))
	}
	// At most 4 s of the 10 Preflight has (dockerPreflightTimeout): a runsc that hangs is
	// stated as not read and must leave the checks after it their time, or nothing starts.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.WaitDelay = time.Second
	cmd.Env = []string{} // none of the daemon's, which may hold secrets
	providerkit.OwnGroup(cmd)
	out, err := cappedOutput(cmd)
	if err != nil {
		return checkGVisor("", fmt.Sprintf("%s --version: %v", path, err))
	}
	return checkGVisor(string(out), "")
}

// WallCheck is what the first Preflight found, kept until the process ends: a client holds
// a session to the sentence it was opened under. A gVisor replaced under a running daemon
// is read at its next start.
func (d *DockerSandbox) WallCheck() WallCheck {
	if d.Runtime != "runsc" {
		return WallCheck{}
	}
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	if d.wall.Statement == "" {
		return checkGVisor("", "no Preflight has passed yet")
	}
	return d.wall
}

// Qualification states the known-hole check beside the tier, in Describe and in every
// run's answer and record (Qualifier); "" under any runtime but runsc.
func (d *DockerSandbox) Qualification() string { return d.WallCheck().Statement }
