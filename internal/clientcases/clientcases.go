// Package clientcases is the account of the test cases every client (Go, Python and
// TypeScript) must pass, and the judge that fails a client whose test run skipped a case
// or reached another verdict than the case's file states.
//
// A case is one input (a record, an answer, a request, a checkpoint text) and what every
// client must say about it, on each path that reads that kind of input (a path is one
// place in a client that checks it: a session call's unanswered record, an attach's lost
// record, a stored record, a digest). A verdict is what one client said, one per case and
// path. Each client's runner, its own test files, feeds the cases to the client's own
// checking code, asserts each verdict in its own language, and also hands the verdicts to
// the judge: the Go runners in memory, the Python and TypeScript suites as one JSON line
// per verdict in the file PLIMSOLL_CASE_VERDICTS names, which their Go drivers
// (clients/python, clients/typescript) read after the suite.
//
// The account covers every shared file, old and new, by id, without copying any:
// record/testdata/golden.json and record/testdata/published (the digest vectors and the
// records every reader must refuse), internal/clientsuite/testdata/checkpoint-vectors.json,
// protocol/testdata/answers.json, internal/clientsuite/testdata/cut-answers.json and
// status-answers.json and network.json, the attach liar's forgeries (internal/clientsuite),
// this package's own testdata/records.json, testdata/files-calls.json and
// testdata/inputs.json, and the cases written in this file (RecoveringAcrossLostCall,
// RejectedOpenStalledClose). testdata/differences.json names every place a
// client may answer otherwise, and why; the judge fails a difference the client no longer
// shows.
package clientcases

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The paths a case may name. A record case names every path that reads that kind of
// record; a client runs each path it has.
const (
	PathDigest            = "digest"               // a digest recomputed from its input (request, result, record, session fingerprint)
	PathStored            = "stored"               // a record checked on its own, as stored evidence is (Go's record.CheckStored)
	PathStatesOnly        = "states-only"          // the same check of a record on its own, as the Python and TypeScript clients make it (_states_only, statesOnlyProblem)
	PathDecode            = "decode"               // a record read from its wire form
	PathQualification     = "qualification"        // a tier's qualification sentence within its bounds
	PathMeets             = "meets"                // a tier against a floor
	PathCheckpoint        = "checkpoint"           // a checkpoint's text parsed
	PathErrorAnswer       = "error-answer"         // a daemon's error answer read: its code, mark, session end and binding
	PathAttachLive        = "attach-live"          // a whole attach against the attach liar, each answer forged in one thing
	PathSessionUnanswered = "session-unanswered"   // the record an unanswered session call's error carries
	PathAttachLost        = "attach-lost"          // the lost call's record an attach answer returns
	PathSessionHead       = "session-head"         // a session call the daemon refuses for its head, and the call after it
	PathAnswer            = "answer"               // an answered session call's response checked against the request sent
	PathLostAnswer        = "lost-answer"          // the answer an attach returns for a lost call checked against that call's record
	PathFilesCall         = "files-call"           // a session's file calls through the client's own checked call, against clientsuite's files daemon
	PathAttachRecovering  = "attach-recovering"    // a whole attach from a checkpoint saved while recovering, across a later lost call, against the reattach daemon
	PathCutAnswer         = "cut-answer"           // an error answer read through the client's own HTTP stack from the cut daemon: whole, or ending before its framing says it does
	PathCutAnswerOwnStack = "cut-answer-own-stack" // a cut error answer handed over as if whole by an HTTP stack the caller gave the client (Go WithHTTPClient, TypeScript's fetch option; the Python client takes none)
	PathAnswerStatus      = "answer-status"        // a whole answer to Describe of a given HTTP status and content type, read through the client's own HTTP stack from the cut daemon
	PathBaseURL           = "base-url"             // a base URL given to the client's constructor: accepted or refused
	PathUnreachable       = "unreachable"          // a Describe to a loopback port where nothing listens, through the client's own HTTP stack
	PathSessionDuration   = "session-duration"     // a session lifetime or idle timeout as the open sends it
	PathRunTimeout        = "run-timeout"          // a run's timeout as the run sends it
	PathRejectedClose     = "rejected-close"       // a session refused at its open, whose close the daemon never answers: how long the refusal waits
	PathNetwork           = "network"              // a call on a bad network, through the client's own HTTP stack against clientsuite's network daemon
	PathPayload           = "payload"              // a run's request at or past a wire limit: sent through the client's HTTP stack, or refused before it
)

// Client is one client's paths, each with the test file that runs it.
type Client struct {
	Name string
	// Paths maps each path the client has to the repository-relative test file that gives
	// its verdicts; the judge names that file when a verdict is missing.
	Paths map[string]string
	// Checks says whether the client's verdicts name the kind of rule that failed
	// (mismatch, chain, version, retired, no_record, floor, malformed) beside the outcome. A client
	// that does not is compared on the outcome alone, and the judge says so in its count.
	Checks bool
}

// Clients is the clients and the paths each has.
var Clients = map[string]Client{
	"go": {Name: "go", Checks: true, Paths: map[string]string{
		PathDigest:            "record/shared_cases_test.go",
		PathStored:            "record/shared_cases_test.go",
		PathDecode:            "record/shared_cases_test.go",
		PathQualification:     "record/shared_cases_test.go",
		PathMeets:             "record/shared_cases_test.go",
		PathSessionUnanswered: "record/shared_cases_test.go",
		PathAnswer:            "record/shared_cases_test.go",
		PathLostAnswer:        "record/shared_cases_test.go",
		PathCheckpoint:        "client/shared_cases_test.go",
		PathErrorAnswer:       "client/shared_cases_test.go",
		PathAttachLive:        "client/shared_cases_test.go",
		PathAttachLost:        "client/shared_cases_test.go",
		PathSessionHead:       "client/shared_cases_test.go",
		PathFilesCall:         "client/shared_cases_test.go",
		PathAttachRecovering:  "client/shared_cases_test.go",
		PathCutAnswer:         "client/shared_cases_test.go",
		PathCutAnswerOwnStack: "client/shared_cases_test.go",
		PathAnswerStatus:      "client/shared_cases_test.go",
		PathBaseURL:           "client/shared_cases_test.go",
		PathUnreachable:       "client/shared_cases_test.go",
		PathSessionDuration:   "client/shared_cases_test.go",
		PathRunTimeout:        "client/shared_cases_test.go",
		PathRejectedClose:     "client/shared_cases_test.go",
		PathPayload:           "client/shared_cases_test.go",
		PathNetwork:           "client/shared_cases_test.go",
	}},
	"python": {Name: "python", Checks: true, Paths: map[string]string{
		PathDigest:            "clients/python/tests/test_record.py",
		PathStatesOnly:        "clients/python/tests/test_record.py",
		PathDecode:            "clients/python/tests/test_record.py",
		PathQualification:     "clients/python/tests/test_record.py",
		PathMeets:             "clients/python/tests/test_record.py",
		PathCheckpoint:        "clients/python/tests/test_reattach.py",
		PathErrorAnswer:       "clients/python/tests/test_answers.py",
		PathAttachLive:        "clients/python/tests/test_reattach.py",
		PathSessionUnanswered: "clients/python/tests/test_shared_cases.py",
		PathAttachLost:        "clients/python/tests/test_shared_cases.py",
		PathAnswer:            "clients/python/tests/test_shared_cases.py",
		PathLostAnswer:        "clients/python/tests/test_shared_cases.py",
		PathSessionHead:       "clients/python/tests/test_reattach.py",
		PathFilesCall:         "clients/python/tests/test_shared_cases.py",
		PathAttachRecovering:  "clients/python/tests/test_reattach.py",
		PathCutAnswer:         "clients/python/tests/test_transport.py",
		PathAnswerStatus:      "clients/python/tests/test_agreement.py",
		PathBaseURL:           "clients/python/tests/test_agreement.py",
		PathUnreachable:       "clients/python/tests/test_agreement.py",
		PathSessionDuration:   "clients/python/tests/test_agreement.py",
		PathRunTimeout:        "clients/python/tests/test_agreement.py",
		PathRejectedClose:     "clients/python/tests/test_agreement.py",
		PathPayload:           "clients/python/tests/test_agreement.py",
		PathNetwork:           "clients/python/tests/test_network.py",
	}},
	// The TypeScript client's errors carry no kind of rule yet (PlimsollError has a code
	// and flags; the rule is only in the message), so its verdicts state the outcome alone.
	// The Rust client (clients/rust), run by its own tests/shared_cases.rs under make rust-suite
	// (clients/rust/client_test.go reads its verdicts). It has the paths that need no daemon of
	// the Go test suite; files-call and rejected-close, whose files and liar daemons client_test.go
	// serves; cut-answer and answer-status, whose answers client_test.go serves from one cut daemon
	// per answer (the Rust client takes no path in its base URL); and network, whose runner is a
	// test inside the crate, since it stands in the name lookup. It does not run attach-live,
	// base-url, unreachable, session-duration, run-timeout, payload, session-head or
	// attach-recovering: no verdict is judged for them, and its own tests (tests/sessions.rs,
	// tests/fake_daemon.rs, tests/limits.rs) cover some of the same behavior against daemons of
	// its own, without the judge.
	"rust": {Name: "rust", Checks: true, Paths: map[string]string{
		PathDigest:            "clients/rust/tests/shared_cases.rs",
		PathStatesOnly:        "clients/rust/tests/shared_cases.rs",
		PathDecode:            "clients/rust/tests/shared_cases.rs",
		PathQualification:     "clients/rust/tests/shared_cases.rs",
		PathMeets:             "clients/rust/tests/shared_cases.rs",
		PathCheckpoint:        "clients/rust/tests/shared_cases.rs",
		PathErrorAnswer:       "clients/rust/tests/shared_cases.rs",
		PathSessionUnanswered: "clients/rust/tests/shared_cases.rs",
		PathAttachLost:        "clients/rust/tests/shared_cases.rs",
		PathAnswer:            "clients/rust/tests/shared_cases.rs",
		PathLostAnswer:        "clients/rust/tests/shared_cases.rs",
		PathFilesCall:         "clients/rust/tests/shared_cases.rs",
		PathCutAnswer:         "clients/rust/tests/shared_cases.rs",
		PathAnswerStatus:      "clients/rust/tests/shared_cases.rs",
		PathRejectedClose:     "clients/rust/tests/shared_cases.rs",
		PathNetwork:           "clients/rust/src/client/tests.rs",
	}},
	"typescript": {Name: "typescript", Checks: false, Paths: map[string]string{
		PathDigest:            "clients/typescript/test/record.test.ts",
		PathStatesOnly:        "clients/typescript/test/record.test.ts",
		PathDecode:            "clients/typescript/test/record.test.ts",
		PathQualification:     "clients/typescript/test/record.test.ts",
		PathMeets:             "clients/typescript/test/record.test.ts",
		PathCheckpoint:        "clients/typescript/test/reattach.test.ts",
		PathErrorAnswer:       "clients/typescript/test/answers.test.ts",
		PathAttachLive:        "clients/typescript/test/reattach.test.ts",
		PathSessionUnanswered: "clients/typescript/test/shared-cases.test.ts",
		PathAttachLost:        "clients/typescript/test/shared-cases.test.ts",
		PathAnswer:            "clients/typescript/test/shared-cases.test.ts",
		PathLostAnswer:        "clients/typescript/test/shared-cases.test.ts",
		PathSessionHead:       "clients/typescript/test/reattach.test.ts",
		PathFilesCall:         "clients/typescript/test/shared-cases.test.ts",
		PathAttachRecovering:  "clients/typescript/test/reattach.test.ts",
		PathCutAnswer:         "clients/typescript/test/cut.test.ts",
		PathCutAnswerOwnStack: "clients/typescript/test/cut.test.ts",
		PathAnswerStatus:      "clients/typescript/test/agreement.test.ts",
		PathBaseURL:           "clients/typescript/test/agreement.test.ts",
		PathUnreachable:       "clients/typescript/test/own-stack.test.ts",
		PathSessionDuration:   "clients/typescript/test/agreement.test.ts",
		PathRunTimeout:        "clients/typescript/test/agreement.test.ts",
		PathRejectedClose:     "clients/typescript/test/agreement.test.ts",
		PathPayload:           "clients/typescript/test/agreement.test.ts",
		PathNetwork:           "clients/typescript/test/network.test.ts",
	}},
}

// Case is one shared case and what every client must say about it on each path it names.
type Case struct {
	ID     string
	Family string // the group it belongs to, for the counts: "golden/refused", "answers", ...
	File   string // the repository-relative file that holds it
	Paths  []string
	// Expect is the verdict each path must give.
	Expect map[string]json.RawMessage
	// Outcome marks a case whose verdict is "accept" or "<outcome>/<check>": outcome is
	// may_have_run (an error with no not-dispatched mark) or not_dispatched:<reason>, and
	// check the kind of rule that failed. A client without Checks is compared on the
	// outcome alone.
	Outcome bool
}

// Difference is one place a client answers otherwise than a case's file states, with why.
type Difference struct {
	Client string          `json:"client"`
	Cases  []string        `json:"cases"`
	Says   json.RawMessage `json:"says"` // the verdict the client gives instead, or "not_checked": it gives none
	Basis  string          `json:"basis"`
	Why    string          `json:"why"`
}

// NotChecked is a difference's verdict for a case the client does not run.
const NotChecked = `"not_checked"`

// Reserved is an id kept for a case a later step writes, so no other case takes it.
type Reserved struct {
	ID      string `json:"id"`
	Finding string `json:"finding"`
	Step    string `json:"step"`
	What    string `json:"what"`
}

// Account is every shared case, by id.
type Account struct {
	Cases       []*Case
	byID        map[string]*Case
	Differences []Difference
	Retired     map[string]bool
	Reserved    []Reserved
}

// Verdict is what one client said about one case on one path.
type Verdict struct {
	ID   string          `json:"id"`
	Path string          `json:"path"`
	Says json.RawMessage `json:"says"`
}

// Say is a verdict whose says is v, JSON-encoded.
func Say(id, path string, v any) Verdict {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return Verdict{ID: id, Path: path, Says: b}
}

// SaysOf is the Go client's verdict on an error: "accept" for none, else the outcome a
// caller acts on and the kind of rule, from the record package's errors.
func SaysOf(err error) string {
	if err == nil {
		return "accept"
	}
	outcome := "may_have_run"
	if reason, ok := sandbox.NotDispatchedReason(err); ok {
		outcome = "not_dispatched:" + reason.String()
	}
	check := "other"
	switch {
	case errors.Is(err, record.ErrChain):
		check = "chain"
	case errors.Is(err, record.ErrRetired):
		check = "retired"
	case errors.Is(err, record.ErrVersion):
		check = "version"
	case errors.Is(err, record.ErrNoRecord):
		check = "no_record"
	case errors.Is(err, sandbox.ErrInsufficientIsolation):
		check = "floor"
	case errors.Is(err, record.ErrMismatch):
		check = "mismatch"
	}
	return outcome + "/" + check
}

// Load reads every shared file under root, the repository's root.
func Load(root string) (*Account, error) {
	a := &Account{byID: map[string]*Case{}, Retired: map[string]bool{}}
	for _, step := range []func(string) error{a.loadGolden, a.loadPublished, a.loadCheckpoints, a.loadAnswers, a.loadCutAnswers, a.loadStatusAnswers, a.loadNetwork, a.loadRecords, a.loadFilesCalls, a.loadInputs, a.loadDifferences} {
		if err := step(root); err != nil {
			return nil, err
		}
	}
	a.addForgeries()
	for id := range a.Retired {
		if a.byID[id] != nil {
			return nil, fmt.Errorf("case %s: its id is retired and may not be used again", id)
		}
	}
	for _, r := range a.Reserved {
		if a.byID[r.ID] != nil {
			return nil, fmt.Errorf("case %s: its id is reserved for %s (%s)", r.ID, r.Step, r.Finding)
		}
	}
	return a, a.checkDifferences()
}

// Case is the case with this id, or nil.
func (a *Account) Case(id string) *Case { return a.byID[id] }

func (a *Account) add(c *Case) error {
	if a.byID[c.ID] != nil {
		return fmt.Errorf("case %s is held twice (%s and %s)", c.ID, a.byID[c.ID].File, c.File)
	}
	for _, p := range c.Paths {
		if _, ok := c.Expect[p]; !ok {
			return fmt.Errorf("case %s names the path %s and no verdict for it", c.ID, p)
		}
	}
	if len(c.Expect) != len(c.Paths) {
		return fmt.Errorf("case %s states a verdict for a path it does not name", c.ID)
	}
	a.Cases = append(a.Cases, c)
	a.byID[c.ID] = c
	return nil
}

// one is a case with one verdict on all its paths.
func one(id, family, file string, says any, outcome bool, paths ...string) *Case {
	b, err := json.Marshal(says)
	if err != nil {
		panic(err)
	}
	c := &Case{ID: id, Family: family, File: file, Paths: paths, Expect: map[string]json.RawMessage{}, Outcome: outcome}
	for _, p := range paths {
		c.Expect[p] = b
	}
	return c
}

func readJSON(root, rel string, v any) error {
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	return nil
}

// vectors is the part of a golden file that both golden.json and the published files hold.
type vectors struct {
	Requests            []struct{ Name, SHA256 string } `json:"requests"`
	Results             []struct{ Name, SHA256 string } `json:"results"`
	Records             []struct{ Name, SHA256 string } `json:"records"`
	SessionFingerprints []struct{ Name, SHA256 string } `json:"sessionFingerprints"`
}

func (a *Account) loadVectors(prefix, file string, v vectors) error {
	var cs []*Case
	for _, r := range v.Requests {
		cs = append(cs, one(prefix+"requests/"+r.Name, prefix+"requests", file, r.SHA256, false, PathDigest))
	}
	for _, r := range v.Results {
		cs = append(cs, one(prefix+"results/"+r.Name, prefix+"results", file, r.SHA256, false, PathDigest))
	}
	for _, r := range v.Records {
		cs = append(cs, one(prefix+"records/"+r.Name, prefix+"records", file, r.SHA256, false, PathDigest))
		// Every record a release wrote passes the record check on its own.
		cs = append(cs, one(prefix+"records/"+r.Name+"/check", prefix+"records", file, "accept", true, PathStored, PathStatesOnly))
	}
	for _, r := range v.SessionFingerprints {
		cs = append(cs, one(prefix+"sessionFingerprints/"+r.Name, prefix+"sessionFingerprints", file, r.SHA256, false, PathDigest))
	}
	for _, c := range cs {
		if err := a.add(c); err != nil {
			return err
		}
	}
	return nil
}

const goldenFile = "record/testdata/golden.json"

func (a *Account) loadGolden(root string) error {
	var g struct {
		vectors
		Refused        []struct{ Name string } `json:"refused"`
		Retired        []struct{ Name string } `json:"retired"`
		Malformed      []struct{ Name string } `json:"malformed"`
		Qualifications []struct {
			Name  string
			Valid bool
		} `json:"qualifications"`
		Meets []struct {
			Tier, Floor string
			Meets       bool
		} `json:"meets"`
	}
	if err := readJSON(root, goldenFile, &g); err != nil {
		return err
	}
	if err := a.loadVectors("golden/", goldenFile, g.vectors); err != nil {
		return err
	}
	var cs []*Case
	for _, r := range g.Refused {
		cs = append(cs, one("golden/refused/"+r.Name, "golden/refused", goldenFile, "may_have_run/mismatch", true, PathStored, PathStatesOnly))
	}
	// A record of a retired version (1 to 3) is refused as retired, neither as forged nor as
	// a version no release wrote.
	for _, r := range g.Retired {
		cs = append(cs, one("golden/retired/"+r.Name, "golden/retired", goldenFile, "may_have_run/retired", true, PathStored, PathStatesOnly))
	}
	for _, r := range g.Malformed {
		cs = append(cs, one("golden/malformed/"+r.Name, "golden/malformed", goldenFile, "may_have_run/malformed", true, PathDecode))
	}
	for _, q := range g.Qualifications {
		cs = append(cs, one("golden/qualifications/"+q.Name, "golden/qualifications", goldenFile, map[bool]string{true: "valid", false: "invalid"}[q.Valid], false, PathQualification))
	}
	for _, m := range g.Meets {
		cs = append(cs, one(MeetsID(m.Tier, m.Floor), "golden/meets", goldenFile, map[bool]string{true: "meets", false: "below"}[m.Meets], false, PathMeets))
	}
	for _, c := range cs {
		if err := a.add(c); err != nil {
			return err
		}
	}
	return nil
}

// MeetsID is the id of golden.json's row for a tier against a floor.
func MeetsID(tier, floor string) string { return "golden/meets/" + tier + "|" + floor }

func (a *Account) loadPublished(root string) error {
	files, err := filepath.Glob(filepath.Join(root, "record/testdata/published/*-golden.json"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no published vectors under %s: %v", root, err)
	}
	for _, f := range files {
		rel := "record/testdata/published/" + filepath.Base(f)
		var v vectors
		if err := readJSON(root, rel, &v); err != nil {
			return err
		}
		if err := a.loadVectors(PublishedPrefix(filepath.Base(f)), rel, v); err != nil {
			return err
		}
	}
	return nil
}

// PublishedPrefix is the id prefix of a published file's cases: "published/v0.22.0/".
func PublishedPrefix(base string) string {
	return "published/" + strings.TrimSuffix(base, "-golden.json") + "/"
}

const checkpointFile = "internal/clientsuite/testdata/checkpoint-vectors.json"

func (a *Account) loadCheckpoints(root string) error {
	var v struct{ Valid, Invalid []struct{ Name string } }
	if err := readJSON(root, checkpointFile, &v); err != nil {
		return err
	}
	for _, c := range v.Valid {
		if err := a.add(one("checkpoint/valid/"+c.Name, "checkpoint/valid", checkpointFile, "parsed", false, PathCheckpoint)); err != nil {
			return err
		}
	}
	for _, c := range v.Invalid {
		if err := a.add(one("checkpoint/invalid/"+c.Name, "checkpoint/invalid", checkpointFile, "refused", false, PathCheckpoint)); err != nil {
			return err
		}
	}
	return nil
}

const answersFile = "protocol/testdata/answers.json"

func (a *Account) loadAnswers(root string) error {
	var v struct {
		Answers []struct {
			Name   string
			Expect json.RawMessage
		}
	}
	if err := readJSON(root, answersFile, &v); err != nil {
		return err
	}
	for _, x := range v.Answers {
		var expect any
		if err := json.Unmarshal(x.Expect, &expect); err != nil {
			return err
		}
		if err := a.add(one("answers/"+x.Name, "answers", answersFile, expect, false, PathErrorAnswer)); err != nil {
			return err
		}
	}
	return nil
}

// CutAnswersFile is the shared cut answers: error answers whose body ends before its
// framing says it does, and the same answers whole, which each client reads through its
// own HTTP stack from the cut daemon (internal/clientsuite cut.go).
const CutAnswersFile = "internal/clientsuite/testdata/cut-answers.json"

// CutAnswerID is the id of the cut answer with this name.
func CutAnswerID(name string) string { return "cut-answers/" + name }

func (a *Account) loadCutAnswers(root string) error {
	var v struct {
		Answers []struct {
			Name   string
			Expect json.RawMessage
		}
	}
	if err := readJSON(root, CutAnswersFile, &v); err != nil {
		return err
	}
	for _, x := range v.Answers {
		var expect any
		if err := json.Unmarshal(x.Expect, &expect); err != nil {
			return err
		}
		if err := a.add(one(CutAnswerID(x.Name), "cut-answers", CutAnswersFile, expect, false, PathCutAnswer)); err != nil {
			return err
		}
	}
	return a.add(one(CutAnswerOwnStack, "cut-answers", ownStackFile, CutAnswerOwnStackSays, false, PathCutAnswerOwnStack))
}

// StatusAnswersFile is the shared status answers: whole answers to Describe whose HTTP
// status or content type is not a success's, and the successes beside them, which each
// client reads through its own HTTP stack from the cut daemon (internal/clientsuite cut.go).
const StatusAnswersFile = "internal/clientsuite/testdata/status-answers.json"

// StatusAnswerID is the id of the status answer with this name.
func StatusAnswerID(name string) string { return "status-answers/" + name }

func (a *Account) loadStatusAnswers(root string) error {
	var v struct {
		Answers []struct {
			Name   string
			Expect json.RawMessage
		}
	}
	if err := readJSON(root, StatusAnswersFile, &v); err != nil {
		return err
	}
	for _, x := range v.Answers {
		var expect any
		if err := json.Unmarshal(x.Expect, &expect); err != nil {
			return err
		}
		if err := a.add(one(StatusAnswerID(x.Name), "status-answers", StatusAnswersFile, expect, false, PathAnswerStatus)); err != nil {
			return err
		}
	}
	return nil
}

// NetworkFile is the shared cases of a bad network: an answer sent before the whole request
// was, a daemon's name whose first address does not work, waits that add up. Each client
// makes the call through its own HTTP stack against the network daemon
// (internal/clientsuite network.go).
const NetworkFile = "internal/clientsuite/testdata/network.json"

// NetworkID is the id of the network case with this name.
func NetworkID(name string) string { return "network/" + name }

func (a *Account) loadNetwork(root string) error {
	var v struct {
		Cases []struct {
			Name   string
			Expect json.RawMessage
		}
	}
	if err := readJSON(root, NetworkFile, &v); err != nil {
		return err
	}
	for _, x := range v.Cases {
		var expect any
		if err := json.Unmarshal(x.Expect, &expect); err != nil {
			return err
		}
		if err := a.add(one(NetworkID(x.Name), "network", NetworkFile, expect, false, PathNetwork)); err != nil {
			return err
		}
	}
	return nil
}

// InputsFile is the shared cases of a caller's own inputs: base URLs, unreachable loopback
// ports, lengths of time as each client sends them, and run requests at and past the wire
// limits.
const InputsFile = "internal/clientcases/testdata/inputs.json"

// The id prefixes of InputsFile's four lists.
const (
	BaseURLPrefix     = "base-urls/"
	UnreachablePrefix = "unreachable/"
	DurationPrefix    = "durations/"
	PayloadPrefix     = "payloads/"
)

// Payload is one of InputsFile's payload cases: the smallest valid request of its kind
// with one thing (Vary) sized at or past a wire limit, and whether a client sends it
// ("accepted") or refuses it before sending ("not_dispatched:request"). InputsFile's
// about lines say what each vary sizes.
type Payload struct {
	Name, Kind, Vary string
	// Limit names a constant of the generated wire tables (PayloadLimits), and Plus is
	// added to it; or N is the size itself; or Text is the value itself.
	Limit  string
	Plus   int
	N      *int
	Text   *string
	Char   string // what a string of Size bytes is made of; "a" when empty
	Expect string
}

// PayloadLimits are the wire tables' request limits a payload case may name, by their
// generated name (internal/wiretables), each the Go constant the daemon enforces.
var PayloadLimits = map[string]int{
	"MAX_CODE_BYTES":              sandbox.MaxCodeBytes,
	"MAX_PROJECT_BYTES":           sandbox.MaxProjectBytes,
	"MAX_PROJECT_FILES":           sandbox.MaxProjectFiles,
	"MAX_PROJECT_STEPS":           sandbox.MaxProjectSteps,
	"MAX_PROJECT_ARTIFACTS":       sandbox.MaxProjectArtifacts,
	"MAX_PROJECT_PATH_BYTES":      sandbox.MaxProjectPathBytes,
	"MAX_PROJECT_STEP_BYTES":      sandbox.MaxProjectStepBytes,
	"MAX_SOFTWARE_IDENTITIES":     sandbox.MaxSoftwareIdentities,
	"MAX_SOFTWARE_IDENTITY_BYTES": sandbox.MaxSoftwareIdentityBytes,
	"MAX_MODULE_ROWS":             sandbox.MaxModuleRows,
	"MAX_MODULE_ROW_WIDTH":        sandbox.MaxModuleRowWidth,
	"MAX_MODULE_STEPS":            sandbox.MaxModuleSteps,
}

// payloadVaries is each vary and the kinds of request it may size.
var payloadVaries = map[string][]string{
	"code":             {"javascript", "cell"},
	"fileBytes":        {"project", "cell"},
	"files":            {"project", "cell"},
	"filePath":         {"project", "cell"},
	"steps":            {"project"},
	"stepBytes":        {"project"},
	"artifacts":        {"project"},
	"artifactPath":     {"project"},
	"traceId":          {"javascript"},
	"identities":       {"javascript"},
	"identityBytes":    {"javascript"},
	"moduleRows":       {"module"},
	"moduleRowWidth":   {"module"},
	"moduleSteps":      {"module"},
	"moduleResultRows": {"module"},
	"model":            {"module"},
}

// Size is the case's n: its named limit plus Plus, or N.
func (p Payload) Size() int {
	if p.N != nil {
		return *p.N
	}
	return PayloadLimits[p.Limit] + p.Plus
}

// String is the case's text: Text, or Size bytes of Char repeated while it fits, then "a".
func (p Payload) String() string {
	if p.Text != nil {
		return *p.Text
	}
	char := p.Char
	if char == "" {
		char = "a"
	}
	n := p.Size()
	s := strings.Repeat(char, n/len(char))
	return s + strings.Repeat("a", n-len(s))
}

// LoadPayloads reads InputsFile's payload cases, refusing one that does not say exactly
// how it is built.
func LoadPayloads(root string) ([]Payload, error) {
	var v struct {
		Payloads []Payload `json:"payloads"`
	}
	if err := readJSON(root, InputsFile, &v); err != nil {
		return nil, err
	}
	for _, p := range v.Payloads {
		kinds, ok := payloadVaries[p.Vary]
		if !ok || !slices.Contains(kinds, p.Kind) {
			return nil, fmt.Errorf("%s: payload %q varies %q on a %s request, which no runner builds", InputsFile, p.Name, p.Vary, p.Kind)
		}
		_, named := PayloadLimits[p.Limit]
		ways := 0
		for _, given := range []bool{p.Limit != "", p.N != nil, p.Text != nil} {
			if given {
				ways++
			}
		}
		if ways != 1 || (p.Limit != "" && !named) || (p.Limit == "" && p.Plus != 0) || (p.Text != nil && p.Char != "") {
			return nil, fmt.Errorf("%s: payload %q needs exactly one of a named limit (with plus), n or text", InputsFile, p.Name)
		}
		if p.Expect != "accepted" && p.Expect != "not_dispatched:request" {
			return nil, fmt.Errorf("%s: payload %q expects %q, not accepted or not_dispatched:request", InputsFile, p.Name, p.Expect)
		}
	}
	return v.Payloads, nil
}

func (a *Account) loadInputs(root string) error {
	var v struct {
		BaseURLs []struct {
			Name, URL, Expect string
			Insecure          bool
		} `json:"baseUrls"`
		Unreachable []struct{ Name, URL, Expect string } `json:"unreachable"`
		Durations   []struct {
			Name   string
			MS     float64                    `json:"ms"`
			Expect map[string]json.RawMessage `json:"expect"`
		} `json:"durations"`
	}
	if err := readJSON(root, InputsFile, &v); err != nil {
		return err
	}
	var cs []*Case
	for _, x := range v.BaseURLs {
		if x.Expect != "accepted" && x.Expect != "refused" {
			return fmt.Errorf("%s: base URL %q expects %q, not accepted or refused", InputsFile, x.Name, x.Expect)
		}
		cs = append(cs, one(BaseURLPrefix+x.Name, "base-urls", InputsFile, x.Expect, false, PathBaseURL))
	}
	for _, x := range v.Unreachable {
		cs = append(cs, one(UnreachablePrefix+x.Name, "unreachable", InputsFile, x.Expect, false, PathUnreachable))
	}
	for _, x := range v.Durations {
		cs = append(cs, &Case{ID: DurationPrefix + x.Name, Family: "durations", File: InputsFile, Paths: []string{PathSessionDuration, PathRunTimeout}, Expect: x.Expect})
	}
	payloads, err := LoadPayloads(root)
	if err != nil {
		return err
	}
	for _, p := range payloads {
		cs = append(cs, one(PayloadPrefix+p.Name, "payloads", InputsFile, p.Expect, false, PathPayload))
	}
	for _, c := range cs {
		if err := a.add(c); err != nil {
			return err
		}
	}
	return nil
}

// ownStackFile holds the own-stack case written here, in code.
const ownStackFile = "internal/clientcases/clientcases.go"

// CutAnswerOwnStack is the case of a cut answer no HTTP stack of the client's own would
// hand over: a 404 bound to its request, marked "Plimsoll-Not-Dispatched: unsupported",
// that states a Content-Length of 40, whose body is the 8 bytes "404 page" and then ends
// without an error. Each client's runner hands it over through the HTTP stack a caller
// may give the client (Go's WithHTTPClient, TypeScript's fetch option) and says the
// error's code and mark, as for a cut answer of the cut daemon.
const CutAnswerOwnStack = "cut-answers/own-stack/a page marked by its header, 8 bytes of a stated 40"

// CutAnswerOwnStackSays is what a client must say of CutAnswerOwnStack: nothing is
// believed, as for the same answer cut on the wire.
var CutAnswerOwnStackSays = map[string]string{"code": "unavailable", "notDispatched": ""}

const forgeriesFile = "internal/clientsuite/reattach.go"

// addForgeries accounts for the attach liar's forgeries: each forged answer is refused
// as a broken chain, and each honest one is taken.
func (a *Account) addForgeries() {
	for _, n := range clientsuite.AttachForgeries {
		_ = a.add(one("attach/forgeries/"+n, "attach/forgeries", forgeriesFile, "may_have_run/chain", true, PathAttachLive))
	}
	_ = a.add(one("attach/forgeries/none", "attach/forgeries", forgeriesFile, "accept", true, PathAttachLive))
	for _, n := range clientsuite.AttachLostForgeries {
		_ = a.add(one("attach/lost-forgeries/"+n, "attach/lost-forgeries", forgeriesFile, "may_have_run/chain", true, PathAttachLive))
	}
	_ = a.add(one("attach/lost-forgeries/lost-none", "attach/lost-forgeries", forgeriesFile, "accept", true, PathAttachLive))
	// A call the attach liar sends on with its head's count raised (HeadMismatchTrace): the
	// daemon refuses it before it runs, and the client stops the session, so the call after
	// it is refused before it is sent (the liar counts no second call).
	_ = a.add(one("session/head-mismatch", "session/head", forgeriesFile, map[string]any{"call": "not_dispatched:request", "next": "not_dispatched:request", "nextSent": false}, false, PathSessionHead))
	_ = a.add(one(RecoveringAcrossLostCall, "attach/recovering", takeoverFile, RecoveringAcrossLostCallSays, false, PathAttachRecovering))
	_ = a.add(one(RejectedOpenStalledClose, "session/rejected-close", takeoverFile, RejectedOpenStalledCloseSays, false, PathRejectedClose))
}

// RejectedOpenStalledClose is the case of a session the client refuses at its open (the
// liar daemon's open with trace ID clientsuite.LiarStalledClose states another session's
// fingerprint), whose close the daemon never answers. The client closes such a session
// before it reports the refusal, within a budget of its own (Go rejectedCloseBudget, 10 s),
// not the whole request timeout (6 minutes by default), since the open has already failed
// (finding hunt-quality-96, point c). Each client's runner sets that budget short and its
// request timeout long, opens the session, and says the refusal's code and which of the
// two it waited for: "budget" when the refusal came in under half the request timeout,
// else "request-timeout".
const RejectedOpenStalledClose = "session/rejected-open-stalled-close"

// RejectedOpenStalledCloseSays is what every client must say of RejectedOpenStalledClose.
var RejectedOpenStalledCloseSays = map[string]string{"code": "data_loss", "waited": "budget"}

// takeoverFile holds the cases written here, in code: the takeover and the rejected close.
const takeoverFile = "internal/clientcases/clientcases.go"

// RecoveringAcrossLostCall is the case of a worker taking a session over from a store
// record saved while recovering from one lost call (the first), pending on a later call
// whose answer was lost too, as a worker that sent that call while recovering leaves it
// (release-135). Each client's runner builds the record
// against the reattach daemon (a lost call, an attach across it, the checkpoint saved
// then, the session resolved and a later call's answer dropped), attaches from it, and
// says which lost call the attached session recovers from, which one it keeps on its own
// field (Go Session.LostWhileRecovering, Python Session.lost_while_recovering, TypeScript
// session.lostWhileRecovering), where its head is ("saved", "later" one call past the
// checkpoint, or "other") and which lost call the checkpoint it saves names. A lost call
// is named "first", "later", "other" or "none".
const RecoveringAcrossLostCall = "attach/recovering-across-lost-call"

// RecoveringAcrossLostCallSays is what every client must say of RecoveringAcrossLostCall:
// the session recovers from the first lost call, the one that may have changed files, as
// the checkpoint says and docs/sessions.md states; the later call's record is kept beside
// it, the head follows the later call, and the checkpoint it saves still names the first.
var RecoveringAcrossLostCallSays = map[string]string{"recoveringFrom": "first", "lostWhileRecovering": "later", "head": "later", "saves": "first"}

// RecordsFile is this package's own cases, written by hand until a generator writes them.
const RecordsFile = "internal/clientcases/testdata/records.json"

func (a *Account) loadRecords(root string) error {
	var v struct {
		Retired  []string   `json:"retired"`
		Reserved []Reserved `json:"reserved"`
		Cases    []struct {
			ID     string                     `json:"id"`
			Family string                     `json:"family"`
			Paths  []string                   `json:"paths"`
			Expect map[string]json.RawMessage `json:"expect"`
		} `json:"cases"`
	}
	if err := readJSON(root, RecordsFile, &v); err != nil {
		return err
	}
	for _, id := range v.Retired {
		a.Retired[id] = true
	}
	a.Reserved = v.Reserved
	for _, c := range v.Cases {
		if err := a.add(&Case{ID: c.ID, Family: c.Family, File: RecordsFile, Paths: c.Paths, Expect: c.Expect, Outcome: true}); err != nil {
			return err
		}
	}
	return nil
}

// FilesCallsFile is the shared file-call cases: each a session's calls, run through every
// client's own checked file call against clientsuite's files daemon.
const FilesCallsFile = "internal/clientcases/testdata/files-calls.json"

func (a *Account) loadFilesCalls(root string) error {
	var v struct {
		Retired []string `json:"retired"`
		Cases   []struct {
			ID     string                     `json:"id"`
			Family string                     `json:"family"`
			Paths  []string                   `json:"paths"`
			Expect map[string]json.RawMessage `json:"expect"`
		} `json:"cases"`
	}
	if err := readJSON(root, FilesCallsFile, &v); err != nil {
		return err
	}
	for _, id := range v.Retired {
		a.Retired[id] = true
	}
	for _, c := range v.Cases {
		if err := a.add(&Case{ID: c.ID, Family: c.Family, File: FilesCallsFile, Paths: c.Paths, Expect: c.Expect, Outcome: true}); err != nil {
			return err
		}
	}
	return nil
}

const differencesFile = "internal/clientcases/testdata/differences.json"

func (a *Account) loadDifferences(root string) error {
	var v struct {
		Differences []Difference `json:"differences"`
	}
	if err := readJSON(root, differencesFile, &v); err != nil {
		return err
	}
	a.Differences = v.Differences
	return nil
}

func (a *Account) checkDifferences() error {
	seen := map[string]bool{}
	for _, d := range a.Differences {
		if _, ok := Clients[d.Client]; !ok {
			return fmt.Errorf("a difference names the client %q, which is not one of the three", d.Client)
		}
		if !slices.Contains([]string{"language", "design", "open"}, d.Basis) || d.Why == "" || len(d.Says) == 0 || len(d.Cases) == 0 {
			return fmt.Errorf("a difference of %s needs cases, what it says, a basis (language, design or open) and why", d.Client)
		}
		for _, id := range d.Cases {
			c := a.byID[id]
			if c == nil {
				return fmt.Errorf("a difference of %s names the case %s, which no file holds", d.Client, id)
			}
			if seen[d.Client+"\x00"+id] {
				return fmt.Errorf("two differences of %s name the case %s", d.Client, id)
			}
			seen[d.Client+"\x00"+id] = true
			for _, p := range c.Paths {
				if same(c, Clients[d.Client], c.Expect[p], d.Says) {
					return fmt.Errorf("a difference of %s says of %s what the file states", d.Client, id)
				}
			}
		}
	}
	return nil
}

func (a *Account) difference(client, id string) *Difference {
	for i, d := range a.Differences {
		if d.Client == client && slices.Contains(d.Cases, id) {
			return &a.Differences[i]
		}
	}
	return nil
}

// canonical is a JSON value re-encoded with sorted keys and no spaces.
func canonical(b json.RawMessage) string {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return "invalid JSON: " + string(b)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

// outcomeOnly is an outcome verdict without its kind of rule: a string's part before "/",
// or, in a verdict that is an object (a file-call case's), the value with every "check" key
// left out.
func outcomeOnly(b json.RawMessage) string {
	var s string
	if json.Unmarshal(b, &s) != nil {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return canonical(b)
		}
		out, _ := json.Marshal(withoutChecks(v))
		return string(out)
	}
	head, _, _ := strings.Cut(s, "/")
	out, _ := json.Marshal(head)
	return string(out)
}

// withoutChecks is v with every object's "check" key removed, at any depth.
func withoutChecks(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k != "check" {
				out[k] = withoutChecks(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = withoutChecks(e)
		}
		return out
	}
	return v
}

// same reports whether a verdict says what want says, for this client.
func same(c *Case, cl Client, want, got json.RawMessage) bool {
	if c.Outcome && !cl.Checks {
		return outcomeOnly(want) == outcomeOnly(got)
	}
	return canonical(want) == canonical(got)
}

// Problems is everything wrong with a client's verdicts: a case on one of the client's
// paths with no verdict, a verdict for an id no file holds or on a path the case does not
// name, a case answered twice on one path, a verdict other than the file states (unless a
// difference names that client and case and says it), and a difference the client no
// longer shows. files, when given, narrows the paths judged to those the named test files
// run (the Go client's runners are two files, each judged at its own end).
func (a *Account) Problems(client string, vs []Verdict, files ...string) []string {
	cl, ok := Clients[client]
	if !ok {
		return []string{fmt.Sprintf("no client %q", client)}
	}
	inScope := func(p string) bool {
		f, has := cl.Paths[p]
		return has && (len(files) == 0 || slices.Contains(files, f))
	}
	var out []string
	type key struct{ id, path string }
	seen := map[key]int{}
	for _, v := range vs {
		if a.Retired[v.ID] {
			out = append(out, fmt.Sprintf("%s: a verdict for a retired id", v.ID))
			continue
		}
		c := a.byID[v.ID]
		if c == nil {
			out = append(out, fmt.Sprintf("%s: a verdict for an id no file holds", v.ID))
			continue
		}
		if !slices.Contains(c.Paths, v.Path) || !inScope(v.Path) {
			out = append(out, fmt.Sprintf("%s: a verdict on the path %s, which the case does not name or this runner does not run", v.ID, v.Path))
			continue
		}
		k := key{v.ID, v.Path}
		seen[k]++
		if seen[k] > 1 {
			out = append(out, fmt.Sprintf("%s on %s: answered %d times", v.ID, v.Path, seen[k]))
			continue
		}
		want := c.Expect[v.Path]
		if d := a.difference(client, v.ID); d != nil {
			switch {
			case canonical(d.Says) == canonical(json.RawMessage(NotChecked)):
				out = append(out, fmt.Sprintf("%s on %s: the difference says %s does not check it, and it gave a verdict (%s): remove the difference if it is checked now", v.ID, v.Path, client, canonical(v.Says)))
			case same(c, cl, want, v.Says):
				out = append(out, fmt.Sprintf("%s on %s: %s now says what the file states, so its difference (%s) is stale: remove it", v.ID, v.Path, client, d.Why))
			case !same(c, cl, d.Says, v.Says):
				out = append(out, fmt.Sprintf("%s on %s: says %s, the file states %s and the difference %s", v.ID, v.Path, canonical(v.Says), canonical(want), canonical(d.Says)))
			}
			continue
		}
		if !same(c, cl, want, v.Says) {
			out = append(out, fmt.Sprintf("%s on %s: says %s, the file (%s) states %s", v.ID, v.Path, canonical(v.Says), c.File, canonical(want)))
		}
	}
	for _, c := range a.Cases {
		for _, p := range c.Paths {
			if !inScope(p) || seen[key{c.ID, p}] > 0 {
				continue
			}
			if d := a.difference(client, c.ID); d != nil && canonical(d.Says) == canonical(json.RawMessage(NotChecked)) {
				continue
			}
			out = append(out, fmt.Sprintf("%s on %s: no verdict (%s should give it; the case is in %s)", c.ID, p, cl.Paths[p], c.File))
		}
	}
	return out
}

// Counts is, per family and path, how many cases a client's paths hold and how many
// verdicts it gave; one line per family and path, and a total.
func (a *Account) Counts(client string, vs []Verdict, files ...string) string {
	cl := Clients[client]
	type key struct{ family, path string }
	cases, given, unchecked := map[key]int{}, map[key]int{}, 0
	for _, c := range a.Cases {
		for _, p := range c.Paths {
			if f, ok := cl.Paths[p]; ok && (len(files) == 0 || slices.Contains(files, f)) {
				cases[key{c.Family, p}]++
				if d := a.difference(client, c.ID); d != nil && canonical(d.Says) == canonical(json.RawMessage(NotChecked)) {
					unchecked++
				}
			}
		}
	}
	for _, v := range vs {
		if c := a.byID[v.ID]; c != nil {
			given[key{c.Family, v.Path}]++
		}
	}
	var keys []key
	for k := range cases {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].family != keys[j].family {
			return keys[i].family < keys[j].family
		}
		return keys[i].path < keys[j].path
	})
	var b strings.Builder
	nc, nv := 0, 0
	for _, k := range keys {
		fmt.Fprintf(&b, "  %-38s %-19s %4d cases %4d verdicts\n", k.family, k.path, cases[k], given[k])
		nc += cases[k]
		nv += given[k]
	}
	note := ""
	if !cl.Checks {
		note = " (compared on the outcome alone: this client's errors name no kind of rule)"
	}
	fmt.Fprintf(&b, "  %s: %d case-paths, %d verdicts, %d not checked by a stated difference%s", client, nc, nv, unchecked, note)
	return b.String()
}

// Judge fails t with every problem in a client's verdicts and logs its counts.
func Judge(t testing.TB, a *Account, client string, vs []Verdict, files ...string) {
	t.Helper()
	t.Logf("shared cases, %s:\n%s", client, a.Counts(client, vs, files...))
	for _, p := range a.Problems(client, vs, files...) {
		t.Errorf("shared case, %s: %s", client, p)
	}
}

// ReadVerdicts reads a verdict file: one JSON verdict per line.
func ReadVerdicts(path string) ([]Verdict, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var vs []Verdict
	for i, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v Verdict
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil || v.ID == "" || v.Path == "" || len(v.Says) == 0 {
			return nil, fmt.Errorf("%s line %d is not a verdict: %q (%v)", path, i+1, line, err)
		}
		vs = append(vs, v)
	}
	return vs, nil
}
