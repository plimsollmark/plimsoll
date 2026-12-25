package wirelists

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
)

const limit = 5

// projectOf is a request of files files, steps steps and one software identity.
func projectOf(files, steps int) *plimsollv1.RunRequest {
	p := &plimsollv1.ProjectRun{}
	for range files {
		p.Files = append(p.Files, &plimsollv1.ProjectFile{Path: "a", Content: `,[{"` + "\\"})
	}
	for range steps {
		p.Steps = append(p.Steps, `"],[`)
	}
	return &plimsollv1.RunRequest{SoftwareRule: &plimsollv1.SoftwareRule{Identities: []string{"x"}},
		Payload: &plimsollv1.RunRequest_Project{Project: p}}
}

func refusedForItems(err error) bool {
	return errors.Is(err, ErrTooMany)
}

// A message at the limit decodes as Connect's own codec decodes it; one item more is refused.
// The binary form counts every list of the message together, and the two messages the lists
// are nested in; the JSON form counts each list by itself.
func TestAMessageOneItemPastTheLimitIsRefused(t *testing.T) {
	for _, c := range []struct {
		name         string
		files, steps int
		proto, json  bool // refused
	}{
		{"at the limit in all", 2, 2, false, false},
		{"one past it in all", 3, 2, true, false},
		{"one list at the limit", 5, 0, true, false},
		{"one list past it", 6, 0, true, true},
		{"a list of text past it", 0, 6, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := projectOf(c.files, c.steps)
			for _, codec := range []connect.Codec{Proto(limit + 2), JSON("json", limit)} {
				b, err := codec.Marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				got := &plimsollv1.RunRequest{}
				err = codec.Unmarshal(b, got)
				refused := c.proto
				if codec.Name() == "json" {
					refused = c.json
				}
				switch {
				case refused && !refusedForItems(err):
					t.Errorf("%s: %v, want a refusal for its items", codec.Name(), err)
				case !refused && (err != nil || !proto.Equal(got, want)):
					t.Errorf("%s: %v, read as %v", codec.Name(), err, got)
				}
			}
		})
	}
}

// A decoder merges a singular message stated twice, so its lists add up; the JSON decoder
// refuses a list named twice, so they cannot.
func TestAListSplitInPartsIsCountedWhole(t *testing.T) {
	part, err := proto.Marshal(&plimsollv1.RunRequest{Payload: &plimsollv1.RunRequest_Project{Project: &plimsollv1.ProjectRun{
		Files: []*plimsollv1.ProjectFile{{}, {}}}}})
	if err != nil {
		t.Fatal(err)
	}
	got := &plimsollv1.RunRequest{}
	// A part is two files and the project they are nested in.
	if err := Proto(6).Unmarshal(bytes.Repeat(part, 2), got); err != nil || len(got.GetProject().GetFiles()) != 4 {
		t.Fatalf("two parts: %v, %d files", err, len(got.GetProject().GetFiles()))
	}
	if err := Proto(8).Unmarshal(bytes.Repeat(part, 3), got); !refusedForItems(err) {
		t.Errorf("three parts of two files: %v", err)
	}
	// The count ends with the item that passes the limit, whatever follows it.
	if err := Proto(8).Unmarshal(append(bytes.Repeat(part, 3), 0x80), got); !refusedForItems(err) {
		t.Errorf("past the limit, then malformed: %v", err)
	}
	for _, body := range []string{`{"project":{"files":[{},{},{}],"files":[{},{},{}]}}`, `{"project":{"files":[{}]},"project":{"files":[{}]}}`} {
		if err := JSON("json", limit).Unmarshal([]byte(body), got); err == nil {
			t.Errorf("%s: read", body)
		}
	}
}

// What neither count understands is refused, never passed on uncounted.
func TestAMalformedMessageIsRefused(t *testing.T) {
	for name, b := range map[string][]byte{
		"a tag cut short":    {0x80},
		"a field cut short":  protowire.AppendVarint(protowire.AppendTag(nil, 11, protowire.BytesType), 9),
		"inside the payload": protowire.AppendBytes(protowire.AppendTag(nil, 11, protowire.BytesType), []byte{0x0a, 0, 0x80}),
	} {
		if Proto(limit).Unmarshal(b, &plimsollv1.RunRequest{}) == nil {
			t.Errorf("%s: read", name)
		}
	}
	for _, body := range []string{"", "]", "],", `{"a":"`, `{"a":"\`, strings.Repeat("[", 1<<20), strings.Repeat(`{"a":`, jsonDepth)} {
		if JSON("json", limit).Unmarshal([]byte(body), &plimsollv1.RunRequest{}) == nil {
			t.Errorf("%.20q: read", body)
		}
	}
}

// A field this side does not know is dropped, as Connect's own JSON codec drops it.
func TestAnUnknownJSONFieldIsDropped(t *testing.T) {
	got := &plimsollv1.RunRequest{}
	if err := JSON("json", limit).Unmarshal([]byte(`{"later":[1,{"x":2}],"traceId":"a"}`), got); err != nil || got.GetTraceId() != "a" {
		t.Errorf("%v, %v", err, got)
	}
}

// Proto does not count a list of numbers, which is right for a double and an enum. A list of
// integers, eight bytes in memory from one on the wire, would need counting.
func TestTheOnlyNumbersListedAreDoublesAndEnums(t *testing.T) {
	var walk func(protoreflect.MessageDescriptors)
	walk = func(ms protoreflect.MessageDescriptors) {
		for i := range ms.Len() {
			walk(ms.Get(i).Messages())
			fs := ms.Get(i).Fields()
			for j := range fs.Len() {
				switch f := fs.Get(j); f.Kind() {
				case protoreflect.MessageKind, protoreflect.StringKind, protoreflect.BytesKind, protoreflect.DoubleKind, protoreflect.EnumKind:
				default:
					if f.Cardinality() == protoreflect.Repeated {
						t.Errorf("%s lists %s", f.FullName(), f.Kind())
					}
				}
			}
		}
	}
	walk(plimsollv1.File_plimsoll_v1_sandbox_proto.Messages())
}

// The cost of the count on the requests that decode: the largest file a project may carry,
// and a module run of every row it may hold.
func BenchmarkUnmarshal(b *testing.B) {
	rows := &plimsollv1.ModuleRun{}
	for range 100_000 {
		rows.Rows = append(rows.Rows, &plimsollv1.ModuleRow{Values: []float64{1, 2, 3, 4, 5, 6, 7, 8, 9}})
	}
	for name, m := range map[string]*plimsollv1.RunRequest{
		"snippet":   {Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: strings.Repeat("a", 1000)}}},
		"4MiB file": {Payload: &plimsollv1.RunRequest_Project{Project: &plimsollv1.ProjectRun{Files: []*plimsollv1.ProjectFile{{Content: strings.Repeat("x", 4<<20)}}}}},
		"rows":      {Payload: &plimsollv1.RunRequest_Module{Module: rows}},
	} {
		bin, _ := proto.Marshal(m)
		text, _ := protojson.Marshal(m)
		run := func(name string, f func() error) {
			b.Run(name, func(b *testing.B) {
				for b.Loop() {
					if err := f(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
		run(name+"/proto/plain", func() error { return proto.Unmarshal(bin, &plimsollv1.RunRequest{}) })
		run(name+"/proto/counted", func() error { return Proto(200_000).Unmarshal(bin, &plimsollv1.RunRequest{}) })
		run(name+"/json/plain", func() error { return protojson.Unmarshal(text, &plimsollv1.RunRequest{}) })
		run(name+"/json/counted", func() error { return JSON("json", 200_000).Unmarshal(text, &plimsollv1.RunRequest{}) })
	}
}
