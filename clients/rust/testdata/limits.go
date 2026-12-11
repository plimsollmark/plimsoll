//go:build ignore

// Writes limits.json beside it: requests and addresses, and what Go's own code says of
// each, so the Rust client's checks before sending are held to them input by input
// (tests/limits.rs). The rule the table enforces: the Rust client refuses every request
// and address Go refuses, with Go's words for a request, and refuses nothing Go takes
// unless the refusal is on the list testdata/limits-refused-beyond-go.txt, which someone
// chose line by line.
//
// Three sections, each judged by Go's code, never by a copy of it:
//
//   - requests: snippets, cells and projects judged by sandbox.ValidateRequest,
//     ValidateCellRequest and ValidateProjectRequest, the checks the Go client runs before
//     every call; each at, under and over every limit, every path rule, and two rules
//     broken at once (Go's order decides which one it names).
//   - software_rules: rules judged by sandbox.SoftwareRule.Validate.
//   - addresses: base URLs given to client.New, with and without WithInsecureHTTP, and for
//     one it takes, the address Go's HTTP transport dials (its port when none is written),
//     read from a dialer that records it and connects nowhere.
//
// A long string is written as {"repeat": s, "times": n} to keep the file small. A message
// that names a path or a language holds %q where Go quoted it, since Go and Rust quote a
// control character differently.
//
// Run from the repository root:
//
//	go run clients/rust/testdata/limits.go
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// S is a string of the table: a literal, or head, then s repeated n times, then tail.
type S struct {
	head, rep, tail string
	times           int
}

// L is a literal string.
func L(s string) S { return S{head: s} }

// R is s repeated n times.
func R(s string, n int) S { return S{rep: s, times: n} }

// RT is s repeated n times, then tail.
func RT(s string, n int, tail string) S { return S{rep: s, times: n, tail: tail} }

// HR is head, then s repeated n times.
func HR(head, s string, n int) S { return S{head: head, rep: s, times: n} }

func (s S) val() string { return s.head + strings.Repeat(s.rep, s.times) + s.tail }

func (s S) MarshalJSON() ([]byte, error) {
	if s.times == 0 {
		return marshal(s.val())
	}
	m := map[string]any{"repeat": s.rep, "times": s.times}
	if s.head != "" {
		m["head"] = s.head
	}
	if s.tail != "" {
		m["tail"] = s.tail
	}
	return marshal(m)
}

func marshal(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

type file struct {
	Path    S `json:"path"`
	Content S `json:"content"`
}

type request struct {
	About     string `json:"about"`
	Kind      string `json:"kind"` // javascript, cell or project
	Floor     string `json:"floor"`
	Code      S      `json:"code"`
	Language  string `json:"language"`
	Files     []file `json:"files"`
	Steps     []S    `json:"steps"`
	Artifacts []S    `json:"artifacts"`
	Go        string `json:"go"` // "" when Go takes it, else its words
}

type rule struct {
	About      string `json:"about"`
	Mode       string `json:"mode"`
	Identities []S    `json:"identities"`
	Go         string `json:"go"`
}

type address struct {
	URL string `json:"url"`
	// What client.New says: ok, insecure (ErrInsecureHTTP) or invalid (ErrInvalidBaseURL).
	Go string `json:"go"`
	// The same with WithInsecureHTTP.
	GoInsecureHTTP string `json:"go_insecure_http"`
	// Where Go's transport connects for a URL it takes ("" otherwise).
	Dials string `json:"dials"`
}

const prefix = "invalid sandbox request: "

// words is Go's refusal less its prefix, with each quoted name among names replaced by %q
// (the longest first, so a name inside another is not taken for it).
func words(err error, names []string) string {
	if err == nil {
		return ""
	}
	if !errors.Is(err, sandbox.ErrInvalidRequest) {
		panic(fmt.Sprintf("not a request refusal: %v", err))
	}
	msg := strings.TrimPrefix(err.Error(), prefix)
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, n := range names {
		if q := strconv.Quote(n); strings.Contains(msg, q) {
			return strings.Replace(msg, q, "%q", 1)
		}
	}
	return msg
}

func files(fs []file) []sandbox.File {
	var out []sandbox.File
	for _, f := range fs {
		out = append(out, sandbox.File{Path: f.Path.val(), Content: f.Content.val()})
	}
	return out
}

func strs(ss []S) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.val())
	}
	return out
}

// judge fills in what Go's own check says of r.
func judge(r request) request {
	floor := sandbox.ParseIsolationClass(r.Floor)
	names := []string{r.Language}
	for _, f := range r.Files {
		names = append(names, f.Path.val())
	}
	names = append(names, strs(r.Artifacts)...)
	var err error
	switch r.Kind {
	case "javascript":
		err = sandbox.ValidateRequest(sandbox.Request{Code: r.Code.val(), MinimumIsolation: floor})
	case "cell":
		err = sandbox.ValidateCellRequest(sandbox.CellRequest{Language: sandbox.Language(r.Language), Code: r.Code.val(), Files: files(r.Files), MinimumIsolation: floor})
	case "project":
		err = sandbox.ValidateProjectRequest(sandbox.ProjectRequest{Files: files(r.Files), Steps: strs(r.Steps), Artifacts: strs(r.Artifacts), MinimumIsolation: floor})
	default:
		panic(r.Kind)
	}
	r.Go = words(err, names)
	return r
}

func many(n int, f func(i int) S) []S {
	out := make([]S, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

func manyFiles(n int) []file {
	out := make([]file, n)
	for i := range out {
		out[i] = file{L(fmt.Sprintf("f%d", i)), L("x")}
	}
	return out
}

func requests() []request {
	var rs []request
	add := func(r request) { rs = append(rs, judge(r)) }
	one := []S{L("true")}
	const maxCode, maxPath, maxStep, maxBytes = sandbox.MaxCodeBytes, sandbox.MaxProjectPathBytes, sandbox.MaxProjectStepBytes, sandbox.MaxProjectBytes

	// Floors, on each kind.
	for _, kind := range []string{"javascript", "cell", "project"} {
		for _, floor := range []string{"", "none", "process", "container", "kernel", "vm", "bogus", "VM"} {
			add(request{About: "a floor", Kind: kind, Floor: floor, Code: L("1"), Language: "javascript", Steps: one})
		}
		// The floor is checked before anything else.
		add(request{About: "floor none and nothing else right", Kind: kind, Floor: "none", Language: "ruby"})
	}

	// Code, for a snippet and a cell.
	codes := []struct {
		about string
		code  S
	}{
		{"one byte", L("1")},
		{"empty", L("")},
		{"a NUL byte", L("a\x00b")},
		{"only a NUL byte", L("\x00")},
		{"DEL and C1 controls, which code may hold", L("a\x7f\u0085\u009f")},
		{"exactly the limit", R("a", maxCode)},
		{"one byte over", R("a", maxCode+1)},
		{"the limit in two-byte characters", R("é", maxCode/2)},
		{"one byte over in a three-byte character", RT("a", maxCode-2, "€")},
		{"the limit in four-byte characters", R("😀", maxCode/4)},
		{"over the limit and holding a NUL", RT("a", maxCode, "\x00")},
	}
	for _, kind := range []string{"javascript", "cell"} {
		for _, c := range codes {
			add(request{About: "code: " + c.about, Kind: kind, Code: c.code, Language: "python"})
		}
	}

	// Cell languages.
	for _, lang := range []string{"javascript", "python", "", "JavaScript", "ruby", "python ", "py"} {
		add(request{About: "language " + strconv.Quote(lang), Kind: "cell", Code: L("1"), Language: lang})
	}
	add(request{About: "unknown language and no code", Kind: "cell", Language: "ruby"})

	// Paths, as a file of a project and of a cell, and as an artifact.
	paths := []S{
		L("a"), L("a/b"), L("a/b/c.txt"), L(".hidden"), L("..."), L("..a"), L("a.."), L("a/.../b"),
		L(""), L("."), L(".."), L("./a"), L("a/."), L("a/./b"), L("../a"), L("a/.."), L("a/../b"),
		L("/a"), L("/"), L("a/"), L("a//b"), L("//a"), L("a\\b"), L("\\"),
		L("a\x00b"), L("a\x01"), L("a\tb"), L("a\nb"), L("a\x1f"), L("a\x7f"), L("a\u0080"), L("a\u0085"), L("a\u009f"),
		L("a "), L("a b"), L("é"), L("a b"), L("a​b"), L("😀/x"), L("C:"), L("a:b"),
		R("a", maxPath), R("a", maxPath+1), R("é", maxPath/2), RT("a", maxPath-1, "é"),
		RT("a", maxPath, "/.."), HR("../", "a", maxPath),
	}
	for _, p := range paths {
		add(request{About: "file path", Kind: "project", Files: []file{{p, L("x")}}, Steps: one})
		add(request{About: "artifact path", Kind: "project", Artifacts: []S{p}, Steps: one})
	}
	for _, p := range paths[:24] {
		add(request{About: "cell file path", Kind: "cell", Code: L("1"), Language: "python", Files: []file{{p, L("x")}}})
	}

	// Counts and sizes of files.
	for _, n := range []int{0, 1, sandbox.MaxProjectFiles, sandbox.MaxProjectFiles + 1} {
		add(request{About: fmt.Sprintf("%d files", n), Kind: "project", Files: manyFiles(n), Steps: one})
		add(request{About: fmt.Sprintf("%d files in a cell", n), Kind: "cell", Code: L("1"), Language: "javascript", Files: manyFiles(n)})
	}
	tooManyBad := manyFiles(sandbox.MaxProjectFiles + 1)
	tooManyBad[0].Path = L("../x")
	add(request{About: "too many files, one with an unsafe path", Kind: "project", Files: tooManyBad, Steps: one})
	sizes := []struct {
		about string
		fs    []file
	}{
		{"one empty file", []file{{L("a"), L("")}}},
		{"one file of exactly the limit", []file{{L("a"), R("x", maxBytes)}}},
		{"one file one byte over", []file{{L("a"), R("x", maxBytes+1)}}},
		{"two files that together are the limit", []file{{L("a"), R("x", maxBytes/2)}, {L("b"), R("x", maxBytes/2)}}},
		{"two files that together are one byte over", []file{{L("a"), R("x", maxBytes/2)}, {L("b"), R("x", maxBytes/2+1)}}},
		{"the limit in two-byte characters", []file{{L("a"), R("é", maxBytes/2)}}},
		{"over the limit, then an unsafe path", []file{{L("a"), R("x", maxBytes+1)}, {L("/b"), L("")}}},
		{"over the limit at the second file, which also repeats the first's path", []file{{L("a"), R("x", maxBytes)}, {L("a"), L("y")}}},
		{"a file whose content holds a NUL byte, which file content may", []file{{L("a"), L("\x00")}}},
		{"a repeated path", []file{{L("a"), L("1")}, {L("a"), L("2")}}},
		{"a repeated path with an unsafe path after it", []file{{L("a"), L("1")}, {L("a"), L("2")}, {L("/c"), L("")}}},
		{"an unsafe path before a repeated one", []file{{L("/c"), L("")}, {L("a"), L("1")}, {L("a"), L("2")}}},
		{"paths that differ only in case", []file{{L("a"), L("1")}, {L("A"), L("2")}}},
		{"a path and the same path under a directory", []file{{L("a"), L("1")}, {L("a/a"), L("2")}}},
	}
	for _, s := range sizes {
		add(request{About: s.about, Kind: "project", Files: s.fs, Steps: one})
		add(request{About: s.about + ", in a cell", Kind: "cell", Code: L("1"), Language: "python", Files: s.fs})
	}

	// Steps.
	for _, n := range []int{0, 1, sandbox.MaxProjectSteps, sandbox.MaxProjectSteps + 1} {
		add(request{About: fmt.Sprintf("%d steps", n), Kind: "project", Steps: many(n, func(int) S { return L("true") })})
	}
	steps := []struct {
		about string
		steps []S
	}{
		{"an empty step, which Go takes", []S{L("")}},
		{"a step with a NUL byte", []S{L("true"), L("a\x00b")}},
		{"a step of exactly the limit", []S{R("a", maxStep)}},
		{"a step one byte over", []S{L("true"), R("a", maxStep+1)}},
		{"a step of the limit in two-byte characters", []S{R("é", maxStep/2)}},
		{"a step with a control character, which steps may hold", []S{L("echo\x01\x7f\u0085")}},
		{"a step over the limit and holding a NUL", []S{RT("a", maxStep, "\x00")}},
		{"too many steps, one with a NUL", many(sandbox.MaxProjectSteps+1, func(int) S { return L("\x00") })},
	}
	for _, s := range steps {
		add(request{About: s.about, Kind: "project", Steps: s.steps})
	}

	// Artifacts.
	for _, n := range []int{0, 1, sandbox.MaxProjectArtifacts, sandbox.MaxProjectArtifacts + 1} {
		add(request{About: fmt.Sprintf("%d artifacts", n), Kind: "project", Steps: one, Artifacts: many(n, func(i int) S { return L(fmt.Sprintf("out/%d", i)) })})
	}
	add(request{About: "a repeated artifact", Kind: "project", Steps: one, Artifacts: []S{L("out"), L("out")}})
	add(request{About: "an artifact that is also a file", Kind: "project", Steps: one, Files: []file{{L("a"), L("")}}, Artifacts: []S{L("a")}})
	tooManyArtifacts := many(sandbox.MaxProjectArtifacts+1, func(i int) S { return L(fmt.Sprintf("o%d", i)) })
	tooManyArtifacts[0] = L("/bad")
	add(request{About: "too many artifacts, one with an unsafe path", Kind: "project", Steps: one, Artifacts: tooManyArtifacts})

	// Two rules broken at once: Go's order says which it names.
	add(request{About: "no steps and an unsafe file", Kind: "project", Files: []file{{L("/a"), L("")}}})
	add(request{About: "a NUL step and too many files", Kind: "project", Steps: []S{L("\x00")}, Files: manyFiles(sandbox.MaxProjectFiles + 1)})
	add(request{About: "an unsafe file and an unsafe artifact", Kind: "project", Steps: one, Files: []file{{L("../f"), L("")}}, Artifacts: []S{L("../a")}})
	add(request{About: "too many artifacts and too many files", Kind: "project", Steps: one, Files: manyFiles(sandbox.MaxProjectFiles + 1), Artifacts: tooManyArtifacts})
	add(request{About: "code over the limit and an unsafe file, in a cell", Kind: "cell", Language: "python", Code: R("a", maxCode+1), Files: []file{{L("/a"), L("")}}})
	add(request{About: "a repeated file path that is also too long", Kind: "project", Steps: one, Files: []file{{R("a", maxPath+1), L("")}, {R("a", maxPath+1), L("")}}})
	return rs
}

func rules() []rule {
	ids := func(ss ...S) []S { return ss }
	var rs []rule
	const max, maxBytes = sandbox.MaxSoftwareIdentities, sandbox.MaxSoftwareIdentityBytes
	for _, r := range []rule{
		{About: "no rule", Mode: ""},
		{About: "exact, one identity", Mode: "exact", Identities: ids(L("node:22@sha256:abc"))},
		{About: "exact, two identities", Mode: "exact", Identities: ids(L("a"), L("b"))},
		{About: "exact, none", Mode: "exact"},
		{About: "approved, one", Mode: "approved", Identities: ids(L("a"))},
		{About: "approved, the most", Mode: "approved", Identities: many(max, func(i int) S { return L(fmt.Sprintf("id%d", i)) })},
		{About: "approved, one over the most", Mode: "approved", Identities: many(max+1, func(i int) S { return L(fmt.Sprintf("id%d", i)) })},
		{About: "approved, none", Mode: "approved"},
		{About: "no mode, an identity", Mode: "", Identities: ids(L("a"))},
		{About: "a mode in capitals", Mode: "Exact", Identities: ids(L("a"))},
		{About: "an unknown mode", Mode: "pinned", Identities: ids(L("a"))},
		{About: "an empty identity", Mode: "exact", Identities: ids(L(""))},
		{About: "an identity of the most bytes", Mode: "exact", Identities: ids(R("a", maxBytes))},
		{About: "an identity one byte over", Mode: "exact", Identities: ids(R("a", maxBytes+1))},
		{About: "an identity one byte over, of a character it may not hold", Mode: "exact", Identities: ids(R(" ", maxBytes+1))},
		{About: "every character an identity may hold", Mode: "exact", Identities: ids(L("AZaz09._:/@+-"))},
		{About: "a space", Mode: "exact", Identities: ids(L("a b"))},
		{About: "a non-ASCII letter", Mode: "exact", Identities: ids(L("é"))},
		{About: "a NUL byte", Mode: "exact", Identities: ids(L("a\x00"))},
		{About: "a hash sign", Mode: "exact", Identities: ids(L("a#b"))},
		{About: "a repeated identity", Mode: "approved", Identities: ids(L("a"), L("a"))},
		{About: "a bad character, then a repeat", Mode: "approved", Identities: ids(L("a b"), L("a"), L("a"))},
		{About: "a repeat, then a bad character", Mode: "approved", Identities: ids(L("a"), L("a"), L("a b"))},
		{About: "identities that differ in case", Mode: "approved", Identities: ids(L("a"), L("A"))},
	} {
		err := sandbox.SoftwareRule{Mode: sandbox.SoftwareMode(r.Mode), Identities: strs(r.Identities)}.Validate()
		r.Go = words(err, nil)
		rs = append(rs, r)
	}
	return rs
}

// verdict names what client.New said.
func verdict(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, client.ErrInsecureHTTP):
		return "insecure"
	case errors.Is(err, client.ErrInvalidBaseURL):
		return "invalid"
	}
	panic(fmt.Sprintf("client.New: %v", err))
}

var errDialed = errors.New("recorded, not connected")

// dials is the address Go's transport dials for base, read by a dialer that records it and
// connects nowhere.
func dials(base string) string {
	var got string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		got = addr
		return nil, errDialed
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: dial, Proxy: nil}}
	c, err := client.New(base, client.WithInsecureHTTP(), client.WithHTTPClient(hc))
	if err != nil {
		return ""
	}
	if _, err := c.Describe(context.Background()); err == nil || !strings.Contains(err.Error(), errDialed.Error()) {
		panic(fmt.Sprintf("%s: Describe did not stop at the dialer: %v", base, err))
	}
	return got
}

func addresses() []address {
	var out []address
	for _, u := range []string{
		// This machine.
		"http://127.0.0.1:8746", "http://127.0.0.1", "http://127.0.0.1/", "http://127.0.0.1:8746/",
		"http://localhost:8746", "http://LOCALHOST:8746", "http://LocalHost", "http://[::1]:8746", "http://[::1]",
		"http://127.255.255.254:1", "http://127.1.2.3:1", "http://[::ffff:127.0.0.1]:1", "http://[0:0:0:0:0:0:0:1]:1",
		"HTTP://127.0.0.1:1", "Http://localhost:1",
		// Another machine, or a name that only looks like this one.
		"http://example.com:8746", "http://example.com", "http://10.0.0.1:1", "http://192.168.1.10:8746",
		"http://0.0.0.0:1", "http://[::]:1", "http://[2001:db8::1]:1", "http://[::ffff:10.0.0.1]:1",
		"http://127.0.0.1.example:1", "http://localhost.:1", "http://localhost.example:1", "http://127.0.0.01:1",
		"http://128.0.0.1:1", "http://[::127.0.0.1]:1", "http://2130706433:1", "http://0x7f000001:1", "http://127.1:1",
		"http://local%68ost:1", "http://plimsoll.internal:8746",
		// https: any host, and its port.
		"https://127.0.0.1:8746", "https://example.com", "https://example.com:443", "https://example.com:8443",
		"https://[2001:db8::1]", "https://[2001:db8::1]:8443", "HTTPS://example.com", "https://example.com/",
		// Ports.
		"http://127.0.0.1:", "http://127.0.0.1:0", "http://127.0.0.1:65535", "http://127.0.0.1:65536",
		"http://127.0.0.1:x", "http://127.0.0.1:+1", "http://127.0.0.1:080", "https://example.com:",
		// Not an address of a daemon.
		"", " http://127.0.0.1:1", "http://127.0.0.1:1 ", "ftp://127.0.0.1:1", "127.0.0.1:1", "//127.0.0.1:1",
		"http://", "http:///x", "http://user@127.0.0.1:1", "http://user:pw@example.com:1", "http://127.0.0.1:1?x=1",
		"http://127.0.0.1:1#x", "http://127.0.0.1:1?", "http://127.0.0.1:1/prefix", "http://example.com/prefix",
		"http://[::1", "http://::1:1", "http://[::1]x", "http://a b:1", "http://a\tb:1",
		// Characters in a host name.
		"http://a-b.c_d:1", "http://a~b:1", "http://a!b:1", "http://a$b:1", "http://a&b:1", "http://a'b:1",
		"http://a(b:1", "http://a*b:1", "http://a+b:1", "http://a,b:1", "http://a;b:1", "http://a=b:1",
		"http://a<b:1", "http://a\"b:1", "http://a{b:1", "http://a|b:1", "http://a\\b:1", "http://a^b:1",
		"http://a`b:1", "http://é.example:1", "http://%C3%A9.example:1", "http://[fe80::1%25eth0]:1",
		"http://[::1%25lo]:1", "http://[127.0.0.1]:1", "http://[localhost]:1", "http://[::1]:1:2",
	} {
		_, plain := client.New(u)
		_, insecure := client.New(u, client.WithInsecureHTTP())
		a := address{URL: u, Go: verdict(plain), GoInsecureHTTP: verdict(insecure)}
		if insecure == nil {
			a.Dials = dials(u)
		}
		out = append(out, a)
	}
	return out
}

func main() {
	table := map[string]any{
		"about":          "Written by clients/rust/testdata/limits.go: requests, software rules and base URLs, and what Go's own code says of each (sandbox.Validate*, SoftwareRule.Validate, client.New and the address its transport dials). tests/limits.rs holds the Rust client's checks before sending to it.",
		"requests":       requests(),
		"software_rules": rules(),
		"addresses":      addresses(),
	}
	b, err := json.MarshalIndent(table, "", " ")
	if err != nil {
		panic(err)
	}
	// Go's encoder escapes <, > and & by default; the reader takes either form.
	if err := os.WriteFile("clients/rust/testdata/limits.json", append(b, '\n'), 0o644); err != nil {
		panic(err)
	}
	reqs, rs, as := requests(), rules(), addresses()
	refused := 0
	for _, r := range reqs {
		if r.Go != "" {
			refused++
		}
	}
	fmt.Printf("limits.json: %d requests (%d refused by Go), %d software rules, %d addresses\n", len(reqs), refused, len(rs), len(as))
}
