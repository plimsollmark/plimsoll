//go:build ignore

// Writes unanswered-details.json beside it: each golden run record (and one record that
// sets every field, at the edges of their types) encoded as the UnansweredCall error detail
// a daemon attaches, by Go's own protobuf encoder, so the Rust client's hand-written decoder
// is checked against the encoder the daemon uses. Run from the repository root:
//
//	go run clients/rust/testdata/unanswered.go
package main

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"os"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
)

type entry struct {
	Name   string          `json:"name"`
	Detail string          `json:"detail"`
	Record json.RawMessage `json:"record"`
}

func main() {
	raw, err := os.ReadFile("record/testdata/golden.json")
	if err != nil {
		panic(err)
	}
	var golden struct {
		Records []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
		} `json:"records"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		panic(err)
	}
	var records []*plimsollv1.RunRecord
	var names []string
	for _, g := range golden.Records {
		r := &plimsollv1.RunRecord{}
		if err := protojson.Unmarshal(g.Record, r); err != nil {
			panic(err)
		}
		records, names = append(records, r), append(names, g.Name)
	}
	every := &plimsollv1.RunRecord{
		Version: math.MaxUint32, RequestSha256: "req", ResultSha256: "res", Provider: "docker", Isolation: "kernel",
		Environment: "env", Policy: "pol", StartedUnixMs: math.MinInt64, EndedUnixMs: -1, Session: "sess",
		Sequence: math.MaxUint64, PreviousSha256: "prev", SoftwareIdentity: "id", SoftwareRuleId: "rule",
		Unanswered: "deadline_exceeded", Instance: "k8s-pod-uid:x", IsolationQualification: "it says é", Warm: true,
		DaemonVersion: "v1.2.3", RecordSha256: "own",
	}
	records, names = append(records, every), append(names, "every field at the edge of its type")
	out := struct {
		About   string  `json:"about"`
		Details []entry `json:"details"`
	}{About: "Written by clients/rust/testdata/unanswered.go with Go's protobuf encoder: each record as the plimsoll.v1.UnansweredCall detail a daemon attaches (standard base64), beside the record's JSON form."}
	for i, r := range records {
		b, err := proto.Marshal(&plimsollv1.UnansweredCall{Record: r})
		if err != nil {
			panic(err)
		}
		j, err := protojson.Marshal(r)
		if err != nil {
			panic(err)
		}
		out.Details = append(out.Details, entry{Name: names[i], Detail: base64.StdEncoding.EncodeToString(b), Record: j})
	}
	f, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("clients/rust/testdata/unanswered-details.json", append(f, '\n'), 0o644); err != nil {
		panic(err)
	}
}
