package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Each answer of the known-hole check, through a real Preflight against a stand-in docker
// that registers a stand-in runsc: the sentence a caller and every record state.
func TestDockerStatesTheKnownHoleCheck(t *testing.T) {
	const unread = "gVisor: version not read at start, so not compared with plimsoll's list of known holes of 2026-12-27."
	for name, tc := range map[string]struct {
		runtime, runsc string // the stand-in's script after its #! line; "" registers a path with no program
		want           string
		holes          int
	}{
		"a hole": {"runsc", `echo "runsc version release-20261116.0"; echo "spec: 1.2.1"`,
			"gVisor release-20261116.0, read at start: known hole, repaired in release-20261130.0 (plimsoll's list of 2026-12-27; the list holds only holes with a named repair, and none newer).", 1},
		"every hole":        {"runsc", `echo "runsc version release-20260817.0"`, "gVisor release-20260817.0, read at start: known hole, repaired in release-20261130.0 (plimsoll's list of 2026-12-27; the list holds only holes with a named repair, and none newer).", 4},
		"the repair itself": {"runsc", `echo "runsc version release-20261130.0"`, "gVisor release-20261130.0, read at start: no known hole in plimsoll's list of 2026-12-27; the list holds only holes with a named repair, and none newer.", 0},
		"a later build":     {"runsc", `echo "runsc version release-20261130.0-12-gabcdef012"`, unread, 0},
		"no version":        {"runsc", `echo "runsc version VERSION_MISSING"`, unread, 0},
		"another program":   {"runsc", `echo "release-20261226.0"`, unread, 0},
		"a warning first":   {"runsc", `echo "a warning"; echo "runsc version release-20261226.0"`, unread, 0},
		"on stderr":         {"runsc", `echo "runsc version release-20261226.0" >&2`, unread, 0},
		"a point release":   {"runsc", `echo "runsc version release-20261130.1  "`, "gVisor release-20261130.1, read at start: no known hole in plimsoll's list of 2026-12-27; the list holds only holes with a named repair, and none newer.", 0},
		"a failure":         {"runsc", `echo "runsc version release-20261226.0"; exit 3`, unread, 0},
		"a secret in reach": {"runsc", `[ -z "$PLIMSOLL_TOKEN" ] || exit 4; echo "runsc version release-20261226.0"`, "gVisor release-20261226.0, read at start: no known hole in plimsoll's list of 2026-12-27; the list holds only holes with a named repair, and none newer.", 0},
		"a hang":            {"runsc", `/bin/sleep 30; echo "runsc version release-20261226.0"`, unread, 0},
		"no runsc program":  {"runsc", "", unread, 0},
		"runc":              {"runc", `echo "runsc version release-20261116.0"`, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			runsc := filepath.Join(bin, "runsc")
			docker := "#!/bin/sh\n[ \"$1\" = --config ] && shift 2\n" + fakeDockerPlatform +
				"if [ \"$1\" = context ]; then echo unix:///var/run/docker.sock; exit 0; fi\n" +
				"if [ \"$3\" = info ]; then echo '{\"runc\":{\"path\":\"runc\"},\"runsc\":{\"path\":\"" + runsc + "\"}}'; exit 0; fi\n" +
				"if [ \"$3\" = image ]; then echo '{\"Id\":\"sha256:d0cafe0000000000000000000000000000000000000000000000000000000000\",\"Os\":\"linux\",\"Architecture\":\"" + runtime.GOARCH + "\",\"Config\":{}}'; exit 0; fi\nexit 1\n"
			write := func(path, text string) {
				if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write(filepath.Join(bin, "docker"), docker)
			if tc.runsc != "" {
				write(runsc, "#!/bin/sh\n"+tc.runsc+"\n")
			}
			t.Setenv("PATH", bin)
			t.Setenv("DOCKER_HOST", "")
			t.Setenv("DOCKER_CONTEXT", "")
			t.Setenv("PLIMSOLL_TOKEN", "a-secret-of-the-daemon")
			d := DefaultDocker("")
			d.Runtime = tc.runtime
			if before := d.Qualification(); before != "" && before != unread {
				t.Errorf("before any Preflight it states %q", before)
			}
			if err := d.Preflight(context.Background()); err != nil {
				t.Fatalf("the check must refuse nothing: %v", err)
			}
			c := d.WallCheck()
			if d.Qualification() != tc.want || len(c.Holes) != tc.holes || (c.Unread != "") != (tc.want == unread) {
				t.Errorf("states %q with %d holes, unread %q; want %q with %d", d.Qualification(), len(c.Holes), c.Unread, tc.want, tc.holes)
			}
			if q := d.Qualification(); len(q) > 1024 || strings.ContainsFunc(q, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Error("no run record can carry the sentence (record.ValidQualification)")
			}
			// A gVisor replaced under a running daemon changes nothing until its restart: a
			// client holds an open session to the sentence.
			write(runsc, "#!/bin/sh\necho runsc version release-20270101.0\n")
			d.lastVerified = time.Time{} // or it answers from its cache and asks nothing
			if err := d.Preflight(context.Background()); err != nil || d.Qualification() != tc.want {
				t.Errorf("after a second Preflight (%v) it states %q", err, d.Qualification())
			}
		})
	}
}

func TestOlderRelease(t *testing.T) {
	order := []string{"release-20251231.9", "release-20261207.0", "release-20261207.2", "release-20261207.10", "release-20261214.0"}
	for i := range order[1:] {
		if a, b := order[i], order[i+1]; !olderRelease(a, b) || olderRelease(b, a) || olderRelease(a, a) {
			t.Errorf("%s is not read as older than %s", a, b)
		}
	}
}

// The list is dated, newest repair first (the statement names the first), and the gVisor
// this repository installs has none of its holes: a pin that lacks a listed repair fails here.
func TestThePinnedGVisorHasNoKnownHole(t *testing.T) {
	list := knownHoles()
	if !regexp.MustCompile(`^20\d\d-\d\d-\d\d$`).MatchString(list.Date) || len(list.GVisor) == 0 {
		t.Fatalf("the list's date is %q and it holds %d holes", list.Date, len(list.GVisor))
	}
	for i, h := range list.GVisor {
		if !gvisorRelease.MatchString(h.RepairedIn) || h.What == "" || h.Published == "" || !strings.HasPrefix(h.Source, "https://") ||
			i > 0 && !olderRelease(h.RepairedIn, list.GVisor[i-1].RepairedIn) {
			t.Errorf("entry %d is incomplete or out of order: %+v", i, h)
		}
	}
	pins, err := os.ReadFile("../docker/gvisor.versions")
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`(?m)^release=(.+)$`).FindSubmatch(pins)
	if pin == nil {
		t.Fatal("docker/gvisor.versions names no release")
	}
	if c := checkGVisor("runsc version release-"+string(pin[1])+"\n", ""); c.Unread != "" || len(c.Holes) != 0 {
		t.Errorf("the pinned gVisor: %s %s %+v", c.Statement, c.Unread, c.Holes)
	}
}
