package rpc

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandbox"
)

const testMaxBytes = 8 << 20 // plimsolld's maxRequestBytes

// postBody sends body, compressed when gz, to procedure and returns the answer's status and body.
func postBody(t *testing.T, h http.Handler, procedure, contentType string, gz bool, body io.Reader) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/plimsoll.v1.SandboxService/"+procedure, body)
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Authorization", "Bearer good")
	if gz {
		r.Header.Set("Content-Encoding", "gzip")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func gzipOf(t *testing.T, blocks int, block []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	for range blocks {
		if _, err := w.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Every list a request of any procedure can carry, sent as 8 MiB of empty items in 8 KB of
// gzip, is refused before the items exist. Decoded, the smallest of them made 340 MB.
func TestAFloodOfEmptyListItemsIsRefusedBeforeItIsDecoded(t *testing.T) {
	_, h := NewHandler(NewSandboxService(&fakeSandbox{}), LimitMessages(testMaxBytes))
	lists := 0
	var walk func(procedure string, m protoreflect.MessageDescriptor, bin func([]byte) []byte, open, shut string)
	walk = func(procedure string, m protoreflect.MessageDescriptor, bin func([]byte) []byte, open, shut string) {
		for i := range m.Fields().Len() {
			f := m.Fields().Get(i)
			item := `""`
			if f.Kind() == protoreflect.MessageKind {
				item = "{}"
			}
			in := func(b []byte) []byte {
				return bin(protowire.AppendBytes(protowire.AppendTag(nil, f.Number(), protowire.BytesType), b))
			}
			open, shut := open+`{"`+f.JSONName()+`":`, "}"+shut
			if f.IsList() && f.Kind() != protoreflect.DoubleKind {
				lists++
				empty := protowire.AppendVarint(protowire.AppendTag(nil, f.Number(), protowire.BytesType), 0)
				room := testMaxBytes - 64
				inJSON := []byte(open + "[" + strings.Repeat(item+",", room/3-len(open+shut)) + item + "]" + shut)
				for contentType, body := range map[string][]byte{
					"application/proto":               bin(bytes.Repeat(empty, room/len(empty))),
					"application/json":                inJSON,
					"application/json; charset=utf-8": inJSON,
				} {
					body = gzipOf(t, 1, body)
					var before, after runtime.MemStats
					runtime.ReadMemStats(&before)
					status, answer := postBody(t, h, procedure, contentType, true, bytes.NewReader(body))
					runtime.ReadMemStats(&after)
					if made := (after.TotalAlloc - before.TotalAlloc) >> 20; status != http.StatusBadRequest || !strings.Contains(answer, "lists hold more than") || made > 60 {
						t.Errorf("%s %s, %s: %d %.200s, %d MiB made", procedure, f.FullName(), contentType, status, answer, made)
					}
				}
			}
			if f.Kind() == protoreflect.MessageKind {
				if f.IsList() {
					open, shut = open+"[", "]"+shut
				}
				walk(procedure, f.Message(), in, open, shut)
			}
		}
	}
	methods := plimsollv1.File_plimsoll_v1_sandbox_proto.Services().Get(0).Methods()
	for i := range methods.Len() {
		walk(string(methods.Get(i).Name()), methods.Get(i).Input(), func(b []byte) []byte { return b }, "", "")
	}
	if lists < 12 {
		t.Errorf("%d lists tried; the walk over the requests missed some", lists)
	}
}

// A payload stated in place of another is made anew, so 8 MiB that state two in turn, 8 KB
// compressed, made half a gigabyte with no list item in them.
func TestAFloodOfRestatedPayloadsIsRefusedBeforeItIsDecoded(t *testing.T) {
	_, h := NewHandler(NewSandboxService(&fakeSandbox{}), LimitMessages(testMaxBytes))
	payloads := (&plimsollv1.RunRequest{}).ProtoReflect().Descriptor().Oneofs().ByName("payload").Fields()
	var both []byte
	for i := range 2 {
		both = protowire.AppendBytes(protowire.AppendTag(both, payloads.Get(i).Number(), protowire.BytesType), nil)
	}
	body := gzipOf(t, 1, bytes.Repeat(both, (testMaxBytes-64)/len(both)))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	status, answer := postBody(t, h, "Run", "application/proto", true, bytes.NewReader(body))
	runtime.ReadMemStats(&after)
	if made := (after.TotalAlloc - before.TotalAlloc) >> 20; status != http.StatusBadRequest || !strings.Contains(answer, "lists hold more than") || made > 60 {
		t.Errorf("%d %.200s, %d MiB made", status, answer, made)
	}
}

// The largest request the daemon accepts is within the count.
func TestTheLargestModuleRunIsNotRefusedForItsLists(t *testing.T) {
	_, h := NewHandler(NewSandboxService(&fakeSandbox{}), LimitMessages(testMaxBytes))
	module := &plimsollv1.ModuleRun{Rows: make([]*plimsollv1.ModuleRow, sandbox.MaxModuleRows)}
	body, err := proto.Marshal(&plimsollv1.RunRequest{
		SoftwareRule: &plimsollv1.SoftwareRule{Identities: make([]string, sandbox.MaxSoftwareIdentities)},
		Payload:      &plimsollv1.RunRequest_Module{Module: module},
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, answer := postBody(t, h, "Run", "application/proto", false, bytes.NewReader(body)); strings.Contains(answer, "lists hold more than") {
		t.Errorf("%d %.200s", status, answer)
	}
}

// 8 MiB of gzip hold 8 GiB: they are decompressed to the cap and no further.
func TestAGzipBombIsNotDecompressedPastTheCap(t *testing.T) {
	bomb := gzipOf(t, 64, make([]byte, 1<<20))
	reader := &boundedGzip{max: testMaxBytes}
	if err := reader.Reset(bytes.NewReader(bomb)); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, reader); n != testMaxBytes+1 || err == nil {
		t.Errorf("%d bytes given, %v; want a byte past the cap and an error", n, err)
	}
	_, h := NewHandler(NewSandboxService(&fakeSandbox{}), LimitMessages(testMaxBytes))
	status, answer := postBody(t, h, "Run", "application/proto", true, bytes.NewReader(bomb))
	if status != http.StatusTooManyRequests || !strings.Contains(answer, "not decompressed") {
		t.Errorf("%d %s", status, answer)
	}
}

// Of a list past the limit on files, one more than the limit is made for the provider: enough
// for the validation to refuse it.
func TestAFileListPastTheLimitIsCut(t *testing.T) {
	if n := len(requestFiles(make([]*plimsollv1.ProjectFile, 100_000))); n != sandbox.MaxProjectFiles+1 {
		t.Errorf("%d files made", n)
	}
	if n := len(requestFiles(make([]*plimsollv1.ProjectFile, sandbox.MaxProjectFiles))); n != sandbox.MaxProjectFiles {
		t.Errorf("%d files made of a list at the limit", n)
	}
}
