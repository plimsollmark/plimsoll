package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/attest"
	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// signedRun is one signed docker run of steps under floor, with result, as the only run
// of a bundle.
func signedRun(t *testing.T, floor string, steps []string, result *plimsollv1.ProjectResult) (s source, bundle, pub []byte) {
	t.Helper()
	priv, pub, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := attest.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	req := &plimsollv1.RunRequest{Protocol: protocol.Number, MinimumIsolation: floor, TimeoutMs: 30000,
		Payload: &plimsollv1.RunRequest_Project{Project: &plimsollv1.ProjectRun{
			Files: []*plimsollv1.ProjectFile{{Path: "deploy.js", Content: "console.log(1)"}}, Steps: steps}}}
	resp := &plimsollv1.RunResponse{Sandbox: "docker", Isolation: "kernel", Environment: "docker-image:sha256:" + strings.Repeat("a1", 32),
		SoftwareIdentity: "oci-manifest:linux/amd64@sha256:" + strings.Repeat("c3", 32), Result: &plimsollv1.RunResponse_Project{Project: result}}
	started := time.UnixMilli(1790000000000)
	resp.Record = record.Stamp(sandbox.RunRecord{RequestSHA256: record.RunRequestDigest(req), Started: started, Ended: started.Add(time.Second)}, resp)
	var buf bytes.Buffer
	h := attest.NewHarness(attest.NewSigner(key), &buf)
	if err := h.Record(req, resp); err != nil {
		t.Fatal(err)
	}
	if err := h.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	runs, err := sources(buf.Bytes(), pub, defaults().Pages)
	if err != nil {
		t.Fatal(err)
	}
	return runs[0], buf.Bytes(), pub
}

// A bill that names no image label checks the same whether or not the label lies beside
// it; a label asked for by name is refused, since the bill gives nothing to check it by.
func TestALabelTheBillDoesNotNameIsLeftAlone(t *testing.T) {
	dir := scratch(t)
	runs, _, _ := fixtures(t)
	raw, err := buildBOM(runs[0], defaults())
	if err != nil {
		t.Fatal(err)
	}
	bill := filepath.Join(dir, "run.cdx.json")
	if err := os.WriteFile(bill, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	var alone, beside bytes.Buffer
	if err := execute([]string{"-check", bill}, &alone); err != nil {
		t.Fatal(err)
	}
	image := fixtureImage(t)
	label := filepath.Join(dir, image.File)
	if err := os.WriteFile(label, image.raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := execute([]string{"-check", bill}, &beside); err != nil || beside.String() != alone.String() {
		t.Errorf("with the image's label beside it: %v\n%s\nalone:\n%s", err, beside.String(), alone.String())
	}
	if err := execute([]string{"-check", bill, "-image-bom", label}, &beside); err == nil || !strings.Contains(err.Error(), "references no image label") {
		t.Errorf("-image-bom for a bill that references none: %v", err)
	}
}

// A file flag given with an empty value, as an unset variable gives it, is an error,
// never a flag not given.
func TestAnEmptyFileFlagIsAnError(t *testing.T) {
	const bill = "../../docs/examples/sbom/run-6551b9626206.cdx.json"
	out := scratch(t)
	for _, args := range [][]string{
		{"-check", bill, "-check-bundle", ""},
		{"-check", bill, "-check-qualification", ""},
		{"-check", bill, "-image-bom", ""},
		{"-check", bill, "-trusted-pub", ""},
		{"-check", "", "-out", out},
		{"-image-bom", "", "-out", out},
		{"-line", "1", "-pages", defaults().Pages, "-image-bom", "", "-out", out},
	} {
		var printed bytes.Buffer
		if err := execute(args, &printed); err == nil || !strings.Contains(err.Error(), "names no file") {
			t.Errorf("%q: %v, printed %.80q; want an error", args, err, printed.String())
		}
	}
}

// noAttachments is a bill's text without its attached evidence, which is base64.
func noAttachments(t *testing.T, raw []byte) string {
	t.Helper()
	return string(mutate(t, raw, func(d object) { delete(d["declarations"].(map[string]any), "evidence") }))
}

// A bill counts the commands with a recorded result when not every command has one, never
// says that code ran when none has, and says that the others may have run after every
// outcome that leaves it open.
func TestABillSaysOnlyWhatIsRecorded(t *testing.T) {
	three := []string{"node lint.js", "node test.js", "node refund.js"}
	const completed = plimsollv1.ProjectOutcome_PROJECT_OUTCOME_COMPLETED
	for _, c := range []struct {
		name     string
		outcome  plimsollv1.ProjectOutcome
		steps    []string
		recorded int
		others   string // what the bill says of the commands with no recorded result
	}{
		{"setup failed", plimsollv1.ProjectOutcome_PROJECT_OUTCOME_SETUP_FAILED, three, 0, ""},
		{"no command asked", completed, nil, 0, ""},
		{"stopped at the first", completed, three, 1, ""},
		{"every command recorded", completed, three, 3, ""},
		{"protocol error", plimsollv1.ProjectOutcome_PROJECT_OUTCOME_PROTOCOL_ERROR, three, 0, "A result is recorded for 0 of 3 commands; the others may have run."},
		{"timed out", plimsollv1.ProjectOutcome_PROJECT_OUTCOME_TIMED_OUT, three, 0, "A result is recorded for 0 of 3 commands; the others may have run."},
		{"runner failed", plimsollv1.ProjectOutcome_PROJECT_OUTCOME_RUNNER_FAILED, three, 1, "A result is recorded for 1 of 3 commands; the others may have run."},
	} {
		res := &plimsollv1.ProjectResult{Outcome: c.outcome}
		for _, command := range c.steps[:c.recorded] {
			res.Steps = append(res.Steps, &plimsollv1.StepResult{Command: command})
		}
		s, _, _ := signedRun(t, "kernel", c.steps, res)
		raw := emitted(t, s)
		followsTaxonomy(t, readTaxonomy(t), c.name, raw)
		text := noAttachments(t, raw)
		if says := strings.Contains(text, "code that ran") || strings.Contains(text, "run executed") || strings.Contains(text, "run once"); says != (c.recorded != 0) {
			t.Errorf("%s: the bill says that code ran: %v", c.name, says)
		}
		if strings.Contains(text, "No step of the run is recorded") != (c.recorded == 0) || strings.Contains(text, "may have run") != (c.others != "") || !strings.Contains(text, c.others) {
			t.Errorf("%s: the bill's words on what is recorded:\n%s", c.name, text)
		}
		var asked, recorded []string
		if c.recorded == 0 || c.recorded < len(c.steps) {
			asked, recorded = []string{strconv.Itoa(len(c.steps))}, []string{strconv.Itoa(c.recorded)}
		}
		got := propertyValues(workflow(decodeBOM(t, raw)))
		if !slices.Equal(got["plimsoll:commands_asked"], asked) || !slices.Equal(got["plimsoll:commands_recorded"], recorded) {
			t.Errorf("%s: commands asked %v and recorded %v, want %v and %v", c.name, got["plimsoll:commands_asked"], got["plimsoll:commands_recorded"], asked, recorded)
		}
		checks, err := checkBOM(raw, s.PEM, nil, have(s))
		if err != nil || slices.Contains(checks, "LIMIT: "+c.others) != (c.others != "") {
			t.Errorf("%s: %v\n%s", c.name, err, strings.Join(checks, "\n"))
		}
		for id, ok := range browserCheck(t, map[string][]byte{"": raw})[""] {
			if !ok {
				t.Errorf("%s: the browser check fails %s", c.name, id)
			}
		}
		if recorded == nil {
			continue
		}
		counts := func(p any) bool { return strings.HasPrefix(p.(object)["name"].(string), "plimsoll:commands_") }
		for what, bad := range map[string][]byte{
			"a changed number": mutate(t, raw, func(d object) {
				ps := workflow(d)["properties"].([]any)
				ps[slices.IndexFunc(ps, counts)].(object)["value"] = "9"
			}),
			"no numbers": mutate(t, raw, func(d object) {
				w := workflow(d)
				w["properties"] = slices.DeleteFunc(w["properties"].([]any), counts)
			}),
		} {
			if _, err := checkBOM(bad, s.PEM, nil, have(s)); err == nil || err.Error() != "BOM differs from the one this version makes from the attached run record: an earlier version made it, or a field was changed. To use this version's form, make it again from the run record" {
				t.Errorf("%s, %s: %v", c.name, what, err)
			}
			if browserCheck(t, map[string][]byte{"": bad})[""]["steps"] {
				t.Errorf("%s: the browser check passes a bill with %s", c.name, what)
			}
		}
	}
}

// The README and the property list say what a missing result, an exit code of -1 and the
// page of a run mean.
func TestTheDocumentsSayWhatIsNotRecorded(t *testing.T) {
	const open = "After `timed_out`, `protocol_error` and `runner_failed` the others may have run"
	for file, says := range map[string][]string{
		"README.md":                          {open, "The page is for this published example,"},
		"../../docs/cyclonedx-properties.md": {open, "neither an exit status nor a signal, which includes a command that could not be started"},
	} {
		for _, want := range says {
			if !strings.Contains(words(t, file), want) {
				t.Errorf("%s does not say %q", file, want)
			}
		}
	}
}

// words is a file's text with each run of white space as one space.
func words(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// A run that asked for no isolation floor: the bill and the browser check say so.
func TestNoFloorIsSaidPlainly(t *testing.T) {
	step := []string{"node deploy.js"}
	s, _, _ := signedRun(t, "", step, &plimsollv1.ProjectResult{Outcome: plimsollv1.ProjectOutcome_PROJECT_OUTCOME_COMPLETED,
		Steps: []*plimsollv1.StepResult{{Command: step[0]}}})
	raw := emitted(t, s)
	if text := noAttachments(t, raw); !strings.Contains(text, "isolation tier kernel, no floor was requested, from ") {
		t.Errorf("the tier claim of a run with no floor:\n%s", text)
	}
	if lines := browserCheck(t, map[string][]byte{"": raw})[""]; !lines["claims"] || !lines["properties"] {
		t.Errorf("the browser check: %v", lines)
	}
}

// The published page puts the adapter runs in the room their records name.
func TestThePageSaysWhereTheAdapterRunsRan(t *testing.T) {
	page := words(t, "../../docs/examples/sbom/index.html")
	for _, want := range []string{
		"is the one the gVisor runs used, the adapter runs among them,",
		`data-used-kernel="The gVisor runs ran here, the adapter runs among them."`,
		"asked for at least <strong>container</strong> and got <strong>kernel</strong>, which is thicker",
		"asked for at least <code>container</code> and got <code>kernel</code>, a thicker wall;",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, not := range []string{"data-used-container", ">the adapter runs</text>", "container room."} {
		if strings.Contains(page, not) {
			t.Errorf("the page still says %q", not)
		}
	}
}

// The browser check passes the published bills of Kubernetes agent-sandbox runs.
func TestTheBrowserCheckPassesAgentSandboxBills(t *testing.T) {
	bills := map[string][]byte{}
	for _, room := range []string{"", "kata/"} {
		names, err := filepath.Glob("../../docs/examples/agentsandbox/" + room + "run-*.cdx.json")
		if err != nil || len(names) != 2 {
			t.Fatalf("published bills: %v, %v", names, err)
		}
		for _, name := range names {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			bills[room+filepath.Base(name)] = raw
			bills["another image "+room+filepath.Base(name)] = bytes.Replace(raw, []byte("the image pinned by sha256:"), []byte("the image pinned by sha256:0"), 1)
		}
	}
	for name, lines := range browserCheck(t, bills) {
		for id, ok := range lines {
			if want := id != "claims" || !strings.HasPrefix(name, "another image"); ok != want {
				t.Errorf("%s: %s is %v, want %v", name, id, ok, want)
			}
		}
	}
}

// A step's duration changed in a bill and in its attached copy together passes the browser
// check and fails -check, as the page and the README say.
func TestTheBrowserCheckLeavesDurationsToTheGoCheck(t *testing.T) {
	runs, _, _ := fixtures(t)
	raw := mutate(t, emitted(t, runs[0]), func(d object) {
		command := workflow(d)["tasks"].([]any)[0].(object)["steps"].([]any)[0].(object)["commands"].([]any)[0].(object)
		for _, p := range command["properties"].([]any) {
			if p := p.(object); p["name"] == "plimsoll:duration_ms" {
				p["value"] = "1"
			}
		}
		for _, a := range d["declarations"].(object)["evidence"].([]any)[0].(object)["data"].([]any) {
			if a := a.(object); a["name"] == "exchange.json" {
				at := a["contents"].(object)["attachment"].(object)
				x, err := base64.StdEncoding.DecodeString(at["content"].(string))
				if err != nil {
					t.Fatal(err)
				}
				at["content"] = base64.StdEncoding.EncodeToString(mutate(t, x, func(x object) {
					x["response"].(object)["project"].(object)["steps"].([]any)[0].(object)["duration_ms"] = "1"
				}))
			}
		}
	})
	for id, ok := range browserCheck(t, map[string][]byte{"": raw})[""] {
		if !ok && id != "input" { // browserCheck hands the checker no image label
			t.Errorf("the browser check fails %s: say so on the page and in the README", id)
		}
	}
	if _, err := checkBOM(raw, runs[0].PEM, imageFor(t, runs[0]), have(runs[0])); err == nil {
		t.Error("-check accepted a changed duration")
	}
	for _, file := range []string{"README.md", "../../docs/examples/sbom/index.html"} {
		text := words(t, file)
		for _, want := range []string{"It checks nothing else in the BOM.", "No fingerprint covers the step durations and the trace ID"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", file, want)
			}
		}
	}
}
