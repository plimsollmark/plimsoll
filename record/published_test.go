package record

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// Every release's own golden vectors still hold: the requests, results and records it
// published, with the digests it computed. testdata/published holds each file as its
// release shipped it, so a change to an encoding a release wrote fails here (since
// 2026-10-23). A file is edited only to remove the vectors of a retired record version,
// and its about says so: on 2026-12-11, by the decision of 2026-12-10, v0.22.0's file
// (protocol 1 and 2 requests, records of versions 2 and 3, and four results v0.27.1's file
// holds too) went, and v0.29.0's lost its version 1 record and its refused records of
// versions 1 to 3, every other vector as shipped. v0.27.1's, copied from that release's
// tag before the version 5 change, covers version 4.
func TestPublishedVectorsStillHold(t *testing.T) {
	files, err := filepath.Glob("testdata/published/*-golden.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no published vectors: %v", err)
	}
	versions := map[int]bool{}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var g golden
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, r := range g.Requests {
			var got string
			switch r.Kind {
			case "run":
				m := &plimsollv1.RunRequest{}
				mustDecode(t, path, r.Name, r.Request, m)
				got = RunRequestDigest(m)
			case "session":
				m := &plimsollv1.SessionRunRequest{}
				mustDecode(t, path, r.Name, r.Request, m)
				got = SessionRunRequestDigest(m)
			default:
				t.Fatalf("%s: %s: unknown kind %q", path, r.Name, r.Kind)
			}
			if got != r.SHA256 {
				t.Errorf("%s: %s: request digest %s, the release computed %s", path, r.Name, got, r.SHA256)
			}
		}
		for _, r := range g.Results {
			m := &plimsollv1.RunResponse{}
			mustDecode(t, path, r.Name, r.Response, m)
			if got := ResultDigestFor(m, resultVectorVersion(r.RecordVersion)); got != r.SHA256 {
				t.Errorf("%s: %s: result digest %s, the release computed %s", path, r.Name, got, r.SHA256)
			}
		}
		for _, r := range g.Records {
			m := &plimsollv1.RunRecord{}
			mustDecode(t, path, r.Name, r.Record, m)
			rec := FromWire(m)
			if got := Digest(rec); got != r.SHA256 {
				t.Errorf("%s: %s: record digest %s, the release computed %s", path, r.Name, got, r.SHA256)
			}
			rec.SHA256 = r.SHA256
			if err := CheckStored(rec); err != nil {
				t.Errorf("%s: %s: a stored version %d record is refused: %v", path, r.Name, rec.Version, err)
			}
			versions[rec.Version] = true
		}
	}
	// Every published version below the live one needs a vector a release made: a frozen
	// file here. The live version's vector is frozen at its release (docs/releasing.md), so
	// a literal list no longer decides (review, 2026-10-26).
	for v := range published {
		if v != Version && !versions[v] {
			t.Errorf("no published vector holds a version %d record", v)
		}
	}
}

// Version 4 is frozen from the bytes v0.27.1 shipped (record/testdata/golden.json at
// that tag), not from this tree, so a version 5 change that broke reading version 4
// records would fail here rather than be pinned by whatever the new code computes
// (finding cyclonedx-16, 2026-11-16). TestPublishedVectorsStillHold checks its digests.
func TestTheV0271VectorsHoldVersion4Records(t *testing.T) {
	b, err := os.ReadFile("testdata/published/v0.27.1-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Records) == 0 {
		t.Fatal("the v0.27.1 vectors hold no record")
	}
	for _, r := range g.Records {
		m := &plimsollv1.RunRecord{}
		mustDecode(t, "v0.27.1", r.Name, r.Record, m)
		if v := FromWire(m).Version; v != 4 {
			t.Errorf("%s: version %d; v0.27.1 wrote version 4", r.Name, v)
		}
	}
}

func mustDecode(t *testing.T, path, name string, raw json.RawMessage, m proto.Message) {
	t.Helper()
	if err := protojson.Unmarshal(raw, m); err != nil {
		t.Fatalf("%s: %s: %v", path, name, err)
	}
}

// A record of a version no release wrote is ErrVersion, which tells the caller to
// upgrade the verifier, never ErrMismatch, which would call the record forged. A live
// answer must carry the current version whatever this package reads in storage.
func TestUnknownVersionsSayUpgradeAndLiveAnswersAreCurrent(t *testing.T) {
	future := goldenRecord()
	future.Version = Version + 1
	future.SHA256 = Digest(future)
	if err := CheckStored(future); !errors.Is(err, ErrVersion) || errors.Is(err, ErrMismatch) {
		t.Fatalf("a future version: %v; want ErrVersion alone", err)
	}
	if _, err := readable(4, true); !errors.Is(err, ErrVersion) {
		t.Fatalf("a live answer at version 4: %v", err)
	}
	if _, err := readable(4, false); err != nil {
		t.Fatalf("a stored version 4 record: %v", err)
	}
	// A live answer of a retired version is refused as any old live version is.
	if _, err := readable(2, true); !errors.Is(err, ErrVersion) || errors.Is(err, ErrRetired) {
		t.Fatalf("a live answer at version 2: %v", err)
	}
}

// A version may state only what its digest covers: a version 4 record stating the
// qualification, warm or a daemon version would carry evidence nothing signed.
func TestOlderVersionsCannotStateFieldsTheyDoNotCover(t *testing.T) {
	for _, tc := range []struct {
		version int
		set     func(*sandbox.RunRecord)
		field   string
	}{
		{4, func(r *sandbox.RunRecord) { r.IsolationQualification = "Microsoft states." }, "isolation_qualification"},
		{4, func(r *sandbox.RunRecord) { r.Warm = true }, "warm"},
		{4, func(r *sandbox.RunRecord) { r.DaemonVersion = "v0.27.1" }, "daemon_version"},
	} {
		r := goldenRecord()
		r.Version, r.IsolationQualification, r.Warm, r.DaemonVersion = tc.version, "", false, ""
		tc.set(&r)
		r.SHA256 = Digest(r)
		if err := CheckStored(r); !errors.Is(err, ErrMismatch) {
			t.Errorf("a version %d record stating %s: %v; want ErrMismatch", tc.version, tc.field, err)
		}
	}
}

// Records of versions 1 to 3 (v0.10.0 to v0.22.0) were retired by the decision of
// 2026-12-10: golden.json's retired records, each as its release signed it, are refused
// as retired (ErrRetired, with the retirement's text), never as forged (ErrMismatch) and
// never as a version no release wrote (ErrVersion), stored or as attest reads them.
func TestRetiredVersionsAreRefusedAsRetired(t *testing.T) {
	g := loadGolden()
	seen := map[int]bool{}
	for _, r := range g.Retired {
		m := &plimsollv1.RunRecord{}
		mustDecode(t, "golden.json", r.Name, r.Record, m)
		rec := FromWire(m)
		rec.SHA256 = r.SHA256
		seen[rec.Version] = true
		for name, err := range map[string]error{"CheckStored": CheckStored(rec), "CheckVersion": CheckVersion(rec.Version)} {
			if !errors.Is(err, ErrRetired) || errors.Is(err, ErrMismatch) || errors.Is(err, ErrVersion) ||
				!strings.Contains(fmt.Sprint(err), RetiredVersionText) {
				t.Errorf("%s: %s: %v; want the retirement's refusal", r.Name, name, err)
			}
		}
	}
	for v := 1; v <= 3; v++ {
		if !seen[v] {
			t.Errorf("golden.json holds no retired version %d record", v)
		}
	}
}
