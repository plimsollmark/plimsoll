package maketest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// newestFaults is what is wrong with the weekly workflow that runs frameworks' newest
// releases, and the newest h11's (.github/workflows/newest-frameworks.yml), read as text: it runs code nobody here
// has read, so it names no secret and no token, can write nothing (one permissions block,
// contents: read; no cache access; no credentials left in the checkout), uploads nothing,
// pins its actions, starts on a weekly schedule or by hand and on nothing else, and fails
// when a step does.
func newestFaults(workflow string) []string {
	var faults []string
	// Comments may say anything; what GitHub reads may not.
	var kept []string
	for _, line := range strings.Split(workflow, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	text := strings.Join(kept, "\n") + "\n"
	must := func(what, pattern string) {
		if !regexp.MustCompile(pattern).MatchString(text) {
			faults = append(faults, "lacks "+what)
		}
	}
	mustNot := func(what, pattern string) {
		if m := regexp.MustCompile(pattern).FindString(text); m != "" {
			faults = append(faults, "holds "+what+": "+strings.TrimSpace(m))
		}
	}
	must("the weekly schedule and the by-hand run alone as its triggers",
		`(?m)^on:\n  schedule:\n    - cron: '[0-9]{1,2} [0-9]{1,2} \* \* [0-6]'\n  workflow_dispatch:\n\n`)
	must("read-only contents as its one permission", `(?m)^permissions:\n  contents: read\n\n`)
	if n := strings.Count(text, "permissions:"); n != 1 {
		faults = append(faults, "holds more than one permissions block, or none")
	}
	mustNot("a write permission", `(?i)\bwrite(-all|-only)?\b`)
	must("cache-mode: none", `(?m)^cache-mode: none$`)
	if n := strings.Count(text, "cache-mode:"); n != 1 {
		faults = append(faults, "sets cache-mode more than once, or never")
	}
	mustNot("a secret, or a token by name", `(?i)\bsecrets\b|github\.token|_TOKEN\b|_KEY\b|id-token`)
	mustNot("an environment, which can carry secrets", `(?m)^\s+environment:`)
	mustNot("a cache or an artifact", `actions/cache|upload-artifact|(?m)^\s+cache:\s*(pip|true)`)
	mustNot("a way to pass when a step fails", `continue-on-error|\|\| *true|set \+e`)
	mustNot("a job condition or a job it waits for", `(?m)^    (if|needs):`)
	uses := regexp.MustCompile(`(?m)^\s+(?:- )?uses: (.*)$`).FindAllStringSubmatch(text, -1)
	if len(uses) == 0 {
		faults = append(faults, "uses no action: is it being read?")
	}
	for _, m := range uses {
		if !regexp.MustCompile(`^actions/(checkout|setup-go|setup-python)@[0-9a-f]{40} # v[0-9.]+$`).MatchString(m[1]) {
			faults = append(faults, "uses an action it does not pin by commit, or one it need not trust: "+m[1])
		}
	}
	// Every job's, not one job's: each checkout and each setup-go is the guarded form.
	every := func(what, action, guarded string) {
		n := len(regexp.MustCompile(`uses: `+action+`@`).FindAllString(text, -1))
		if n == 0 || n != len(regexp.MustCompile(guarded).FindAllString(text, -1)) {
			faults = append(faults, "lacks "+what)
		}
	}
	every("a checkout that keeps no credentials", "actions/checkout", `uses: actions/checkout@[^\n]*\n        with:\n          persist-credentials: false\n`)
	every("setup-go with its cache off", "actions/setup-go", `uses: actions/setup-go@[^\n]*\n        with:\n          go-version-file: go\.mod\n          cache: false\n`)
	must("the install step", `(?m)^        run: make py-newest$`)
	must("the suite step", `(?m)^        run: make py-newest-suite$`)
	must("the range step, run even after a failed suite", `(?m)^        if: \$\{\{ !cancelled\(\) \}\}\n        run: make py-newest-range$`)
	must("the newest h11's install step", `(?m)^        run: make py-newest-h11$`)
	must("the newest h11's suite step", `(?m)^        run: make py-newest-h11-suite$`)
	must("the newest h11's pinned step, run even after a failed suite", `(?m)^        if: \$\{\{ !cancelled\(\) \}\}\n        run: make py-newest-h11-locked$`)
	// No other step has a condition.
	if n := len(regexp.MustCompile(`(?m)^\s+(?:- )?if:`).FindAllString(text, -1)); n != 2 {
		faults = append(faults, "has a step that can be left out")
	}
	return faults
}

// TestNewestFrameworksWorkflow: the workflow has no fault, and each thing it must or must not
// hold is a fault when changed.
func TestNewestFrameworksWorkflow(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "newest-frameworks.yml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	for _, fault := range newestFaults(good) {
		t.Errorf("newest-frameworks.yml %s", fault)
	}
	// The pin moves when Dependabot moves it.
	checkout := regexp.MustCompile(`actions/checkout@[0-9a-f]{40}`).FindString(good)
	for _, c := range []struct{ from, to, want string }{
		{"  schedule:\n", "  push:\n  schedule:\n", "triggers"},
		{"'23 6 * * 1'", "'23 6 * * *'", "triggers"},
		{"  workflow_dispatch:\n", "", "triggers"},
		{"  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request_target:\n", "triggers"},
		{"  contents: read\n", "  contents: read\n  issues: read\n", "one permission"},
		{"  contents: read\n", "  contents: write\n", "write permission"},
		{"    timeout-minutes: 30\n", "    timeout-minutes: 30\n    permissions:\n      contents: read\n", "more than one permissions block"},
		{"\ncache-mode: none\n", "\ncache-mode: read\n", "lacks cache-mode: none"},
		{"    timeout-minutes: 30\n", "    timeout-minutes: 30\n    cache-mode: read\n", "cache-mode more than once"},
		{"      NEWEST_FRAMEWORKS:", "      X: ${{ secrets.X }}\n      NEWEST_FRAMEWORKS:", "a secret"},
		{"      NEWEST_FRAMEWORKS:", "      X: ${{ github.token }}\n      NEWEST_FRAMEWORKS:", "a secret"},
		{"      NEWEST_FRAMEWORKS:", "      OPENAI_API_KEY: x\n      NEWEST_FRAMEWORKS:", "a secret"},
		{"    timeout-minutes: 30\n", "    timeout-minutes: 30\n    environment: pypi\n", "an environment"},
		{"          cache: false\n", "          cache: true\n", "a cache"},
		{"          python-version:", "          cache: pip\n          python-version:", "a cache"},
		{"run: make py-newest-suite", "run: make py-newest-suite || true", "pass when a step fails"},
		{"    timeout-minutes: 30\n", "    timeout-minutes: 30\n    continue-on-error: true\n", "pass when a step fails"},
		{"    timeout-minutes: 30\n", "    timeout-minutes: 30\n    if: github.event_name == 'schedule'\n", "job condition"},
		{checkout, "actions/checkout@v7", "pin by commit"},
		{"actions/setup-python@", "someone/setup-python@", "pin by commit"},
		{"          persist-credentials: false\n", "", "keeps no credentials"},
		{"          cache: false\n", "", "setup-go with its cache off"},
		{"        run: make py-newest\n", "        run: make py-frameworks\n", "the install step"},
		{"        run: make py-newest-h11\n", "        run: make py-client\n", "the newest h11's install step"},
		{"        run: make py-newest-h11-suite\n", "        run: make py-newest-h11\n", "the newest h11's suite step"},
		{"        if: ${{ !cancelled() }}\n        run: make py-newest-h11-locked\n", "        run: make py-newest-h11-locked\n", "the newest h11's pinned step"},
		{"      - name: make py-newest-h11-suite\n", "      - name: make py-newest-h11-suite\n        if: ${{ always() }}\n", "can be left out"},
		{"    timeout-minutes: 15\n", "    timeout-minutes: 15\n    needs: newest\n", "job condition or a job it waits for"},
		{"        run: make py-newest-suite\n", "        run: make py-newest\n", "the suite step"},
		{"        if: ${{ !cancelled() }}\n", "", "the range step"},
		{"      - name: make py-newest-suite\n", "      - name: make py-newest-suite\n        if: ${{ always() }}\n", "can be left out"},
	} {
		changed := strings.Replace(good, c.from, c.to, 1)
		if changed == good || !strings.Contains(strings.Join(newestFaults(changed), "\n"), c.want) {
			t.Errorf("%q for %q is not a fault naming %q: %q", c.to, c.from, c.want, newestFaults(changed))
		}
	}
	// Each job's checkout and setup-go, not only the first: the line taken from any one of them is a fault.
	for _, c := range []struct{ line, want string }{
		{"          persist-credentials: false\n", "keeps no credentials"},
		{"          cache: false\n", "setup-go with its cache off"},
	} {
		parts := strings.Split(good, c.line)
		if len(parts) != 3 {
			t.Fatalf("%q is in the workflow %d times, and it has two jobs", c.line, len(parts)-1)
		}
		for i := 1; i < len(parts); i++ {
			changed := strings.Join(parts[:i], c.line) + strings.Join(parts[i:], c.line)
			if !strings.Contains(strings.Join(newestFaults(changed), "\n"), c.want) {
				t.Errorf("job %d without %q is not a fault naming %q: %q", i, c.line, c.want, newestFaults(changed))
			}
		}
	}
}
