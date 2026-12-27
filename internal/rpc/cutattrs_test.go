package rpc

import (
	"log/slog"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// The audit line says, per stream, that a call's output was cut; a project's says it for
// any step, not the last alone.
func TestAuditLineSaysWhichStreamWasCut(t *testing.T) {
	step := func(out, err bool) sandbox.StepResult {
		return sandbox.StepResult{StdoutTruncated: out, StderrTruncated: err}
	}
	for name, c := range map[string]struct {
		k        interface{ resultAttrs() []slog.Attr }
		out, err bool
	}{
		"snippet, whole":        {&javascriptKind{}, false, false},
		"snippet, stdout":       {&javascriptKind{res: sandbox.Result{StdoutTruncated: true}}, true, false},
		"cell, stderr":          {&cellKind{res: sandbox.CellResult{StderrTruncated: true}}, false, true},
		"project, no step":      {&projectKind{}, false, false},
		"project, first step":   {&projectKind{res: sandbox.ProjectResult{Steps: []sandbox.StepResult{step(true, false), step(false, false)}}}, true, false},
		"project, both streams": {&projectKind{res: sandbox.ProjectResult{Steps: []sandbox.StepResult{step(true, false), step(false, true)}}}, true, true},
	} {
		got := map[string]bool{}
		for _, a := range c.k.resultAttrs() {
			if a.Key == "stdout_truncated" || a.Key == "stderr_truncated" {
				got[a.Key] = a.Value.Bool()
			}
		}
		if len(got) != 2 || got["stdout_truncated"] != c.out || got["stderr_truncated"] != c.err {
			t.Errorf("%s: %v, want stdout %v and stderr %v", name, got, c.out, c.err)
		}
	}
}
