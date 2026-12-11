package attest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

const idA = "oci-manifest:linux/amd64@sha256:1111111111111111111111111111111111111111111111111111111111111111"
const idB = "oci-manifest:linux/amd64@sha256:2222222222222222222222222222222222222222222222222222222222222222"
const envA = "docker-image:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const envB = "docker-image:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// softwareExchange is a protocol-2 exchange under an exact rule naming ruleID,
// whose response states identity and env, with the record a daemon stamps.
func softwareExchange(ruleID, identity, env string) (*plimsollv1.RunRequest, *plimsollv1.RunResponse) {
	req := &plimsollv1.RunRequest{Protocol: 2,
		SoftwareRule: &plimsollv1.SoftwareRule{Mode: "exact", Identities: []string{ruleID}},
		Payload:      &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}}}
	resp := &plimsollv1.RunResponse{Sandbox: "docker", Isolation: "kernel",
		Environment: env, SoftwareIdentity: identity,
		Result: &plimsollv1.RunResponse_Javascript{Javascript: &plimsollv1.JavaScriptResult{Stdout: []byte("ok")}}}
	resp.Record = record.Stamp(sandbox.RunRecord{
		RequestSHA256:  record.RunRequestDigest(req),
		SoftwareRuleID: sandbox.SoftwareRule{Mode: sandbox.SoftwareExact, Identities: []string{ruleID}}.ID(),
		Started:        time.UnixMilli(1790000000000), Ended: time.UnixMilli(1790000000100),
	}, resp)
	return req, resp
}

func TestVerifyBundleRefusesTamperedResponseSoftware(t *testing.T) {
	key := newKey(t)
	signer, verifier := NewSigner(key), NewVerifier(key.Public().(ed25519.PublicKey))
	req, resp := softwareExchange(idA, idA, envA)
	entry, err := signer.Call(req, resp)
	if err != nil {
		t.Fatal(err)
	}
	bad := proto.Clone(resp).(*plimsollv1.RunResponse)
	bad.SoftwareIdentity, bad.Environment = idB, envB
	if entry.Response, err = proto.Marshal(bad); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Check(req, bad); !errors.Is(err, record.ErrMismatch) {
		t.Fatalf("the live client must refuse this: %v", err)
	}
	if _, err := VerifyBundle(seal(t, signer, entry), verifier); err == nil {
		t.Fatal("VerifyBundle accepted a response stating software the signed record does not")
	}
}

func TestVerifyBundleRefusesRuleIdentityMismatch(t *testing.T) {
	key := newKey(t)
	signer, verifier := NewSigner(key), NewVerifier(key.Public().(ed25519.PublicKey))
	req, resp := softwareExchange(idA, idB, envA) // rule requires idA, the run states idB
	if _, err := record.CheckExchange(req, resp); !errors.Is(err, record.ErrMismatch) {
		t.Fatalf("CheckExchange must refuse this: %v", err)
	}
	entry, err := signer.entry(req, resp, record.FromWire(resp.GetRecord()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(seal(t, signer, entry), verifier); err == nil {
		t.Fatal("VerifyBundle accepted a record whose identity is outside the request's rule")
	}
}

// signDirect signs a record of any version with the same key, the envelope built
// directly: Sign refuses every version but the current one.
func signDirect(t *testing.T, key ed25519.PrivateKey, rec sandbox.RunRecord) Envelope {
	t.Helper()
	st := Statement{Type: StatementType,
		Subject:       []Subject{{Name: SubjectName, Digest: map[string]string{"sha256": rec.SHA256}}},
		PredicateType: PredicateType, Predicate: predicateOf(rec)}
	payload, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, PAE(PayloadType, payload))
	return Envelope{PayloadType: PayloadType,
		Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{{KeyID: KeyID(key.Public().(ed25519.PublicKey)),
			Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

// A record of a retired version is refused as retired, whatever it states, even a field
// its version never covered: the version is read first, from the signed payload. A version
// no release wrote is record.ErrVersion, "upgrade the verifier"; neither is ErrStatement,
// "forged".
func TestVerifyRefusesRetiredAndUnknownVersionsByVersion(t *testing.T) {
	key := newKey(t)
	verifier := NewVerifier(key.Public().(ed25519.PublicKey))
	rec := sandbox.RunRecord{Version: 1, RequestSHA256: strings.Repeat("a", 64), ResultSHA256: strings.Repeat("b", 64),
		Provider: "docker", Isolation: "kernel", SoftwareIdentity: "oci-manifest:linux/amd64@sha256:aa",
		Started: time.UnixMilli(1790000000000), Ended: time.UnixMilli(1790000000100)}
	rec.SHA256 = record.Digest(rec)
	if _, err := verifier.Verify(signDirect(t, key, rec)); !errors.Is(err, record.ErrRetired) || errors.Is(err, ErrStatement) || errors.Is(err, record.ErrVersion) {
		t.Fatalf("a version 1 record: %v; want record.ErrRetired alone", err)
	}
	future := rec
	future.Version = record.Version + 1
	future.SHA256 = record.Digest(future)
	if _, err := verifier.Verify(signDirect(t, key, future)); !errors.Is(err, record.ErrVersion) || errors.Is(err, ErrStatement) {
		t.Fatalf("a future version: %v; want record.ErrVersion alone", err)
	}
}
