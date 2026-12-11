package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/record"
)

// publishedBundle reads a bundle and its harness key as a release published them
// beside the sessions example (testdata/published, never edited).
func publishedBundle(t *testing.T, dir string) ([]Entry, *Verifier) {
	t.Helper()
	data, err := os.ReadFile("testdata/published/" + dir + "/bundle.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ReadBundle(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	pem, err := os.ReadFile("testdata/published/" + dir + "/harness.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	return entries, NewVerifier(pub)
}

// The bundles v0.27.1 published, copied from that release's tag before the version 5
// change, still verify whole with records of version 4: the sessions example's chained
// session calls, and the agent-sandbox example's records, which state the field version 4
// added, instance (finding cyclonedx-16, 2026-11-16).
func TestTheBundlesV0271PublishedStillVerify(t *testing.T) {
	for _, tc := range []struct {
		dir      string
		session  bool
		instance bool
	}{
		{"v0.27.1-sessions", true, false},
		{"v0.27.1-agentsandbox", false, true},
	} {
		entries, v := publishedBundle(t, tc.dir)
		if _, err := VerifyBundle(entries, v); err != nil {
			t.Fatalf("the %s bundle: %v", tc.dir, err)
		}
		if got := recordVersions(t, entries, v); len(got) != 1 || !got[4] {
			t.Fatalf("%s: record versions %v; v0.27.1 wrote version 4 only", tc.dir, got)
		}
		var session, instance bool
		for _, e := range entries {
			if e.Request == nil {
				continue
			}
			rec, err := VerifyCall(v, e)
			if err != nil {
				t.Fatal(err)
			}
			session = session || rec.Session != ""
			instance = instance || rec.Instance != ""
		}
		if session != tc.session || instance != tc.instance {
			t.Errorf("%s: session calls %v, instance stated %v; want %v, %v", tc.dir, session, instance, tc.session, tc.instance)
		}
	}
}

// Record version 5 (v0.28.0 to v0.29.x) is published evidence once version 6 is current: a
// bundle v0.29.0's own binaries signed still verifies whole, its results hashed under
// plimsoll.run-result.v1, the domain its version fixes, never under v2. The bundle was made on
// 2026-11-26 by plimsolld and plimsoll-attest built from the v0.29.0 tag (public 6dba3ee), the
// wasm provider on loopback: a snippet and a cell (testdata/published, never edited). No
// example page v0.28.0 or v0.29.0 published holds a version 5 record, so this is the
// release's own code rather than a page it shipped.
func TestTheBundleV0290SignedStillVerifies(t *testing.T) {
	entries, v := publishedBundle(t, "v0.29.0-wasm")
	if _, err := VerifyBundle(entries, v); err != nil {
		t.Fatalf("the v0.29.0 bundle: %v", err)
	}
	if got := recordVersions(t, entries, v); len(got) != 1 || !got[5] {
		t.Fatalf("record versions %v; v0.29.0 wrote version 5 only", got)
	}
	for i, e := range entries {
		if e.Request == nil {
			continue
		}
		_, resp, err := e.Messages()
		if err != nil {
			t.Fatal(err)
		}
		rec := resp.GetRecord()
		if rec.GetResultSha256() != record.ResultDigestFor(resp, 5) || rec.GetResultSha256() == record.ResultDigest(resp) {
			t.Errorf("line %d: the result digest is not plimsoll.run-result.v1's, or is also v2's", i+1)
		}
	}
}

// recordVersions verifies each call line's statement and its record against the
// stored request and response, and returns the record versions seen.
func recordVersions(t *testing.T, entries []Entry, v *Verifier) map[int]bool {
	t.Helper()
	seen := map[int]bool{}
	for i, e := range entries {
		if e.Request == nil {
			continue // a session-close or checkpoint line
		}
		// The shipped path for a line with no link: plimsoll-attest verify-record.
		rec, err := VerifyCall(v, e)
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		seen[rec.Version] = true
	}
	return seen
}

// A signed record of a retired version (1 to 3, v0.10.0 to v0.22.0; the decision of
// 2026-12-10) is refused as retired, neither as an invalid statement nor as a version no
// release wrote, so its holder knows to check it with an older plimsoll-attest. The records
// are record/testdata/golden.json's retired ones, each as its release signed it, signed
// again here with a test key.
func TestSignedRecordsOfRetiredVersionsAreRefusedAsRetired(t *testing.T) {
	data, err := os.ReadFile("../record/testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Retired []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
			SHA256 string          `json:"sha256"`
		} `json:"retired"`
	}
	if err := json.Unmarshal(data, &g); err != nil || len(g.Retired) != 3 {
		t.Fatalf("the retired records: %d, %v", len(g.Retired), err)
	}
	signer, verifier := newKeyPair(t)
	for _, r := range g.Retired {
		m := &plimsollv1.RunRecord{}
		if err := protojson.Unmarshal(r.Record, m); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		rec := record.FromWire(m)
		rec.SHA256 = r.SHA256
		payload, err := json.Marshal(Statement{
			Type:          StatementType,
			Subject:       []Subject{{Name: SubjectName, Digest: map[string]string{"sha256": rec.SHA256}}},
			PredicateType: PredicateType,
			Predicate:     predicateOf(rec),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifier.Verify(signer.envelope(payload))
		if !errors.Is(err, record.ErrRetired) || errors.Is(err, ErrStatement) || errors.Is(err, record.ErrVersion) ||
			!strings.Contains(fmt.Sprint(err), record.RetiredVersionText) {
			t.Errorf("%s: %v; want the retirement's refusal", r.Name, err)
		}
	}
}
