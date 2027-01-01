package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
)

type walled struct {
	sandbox.WasmSandbox
	check sandbox.WallCheck
}

func (w *walled) WallCheck() sandbox.WallCheck { return w.check }

// The start log warns of each hole and of a version not read, and says when nothing is checked.
func TestStartLogStatesTheKnownHoleCheck(t *testing.T) {
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	for want, sb := range map[string]sandbox.Sandbox{
		`level=WARN msg=S provider=wasm hole=second published="" repaired_in=release-1`:                     &walled{check: sandbox.WallCheck{Statement: "S", Holes: []sandbox.KnownHole{{What: "first"}, {What: "second", RepairedIn: "release-1"}}}},
		"level=INFO msg=S provider=wasm":                                                                    &walled{check: sandbox.WallCheck{Statement: "S"}},
		"level=WARN msg=S provider=wasm reason=why":                                                         &walled{check: sandbox.WallCheck{Statement: "S", Unread: "why"}},
		`level=INFO msg="known holes in the wall: not checked for this provider and runtime" provider=wasm`: &sandbox.WasmSandbox{},
	} {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		if logWallCheck(sb); !strings.Contains(buf.String(), want) {
			t.Errorf("the log lacks %q:\n%s", want, buf.String())
		}
	}
}
