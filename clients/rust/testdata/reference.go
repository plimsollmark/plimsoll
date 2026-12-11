//go:build ignore

// Writes reference.json beside it: a table of daemon answers and what Go's own readers make
// of each, so the Rust client's hand-written readers are held to them input by input
// (tests/reference.rs). The rule the table enforces: the Rust client may refuse more than Go
// does, never accept what Go refuses, and never read a different value.
//
// Four sections, each read by Go's own code, never by a copy of it:
//
//   - schema: every message and enum the Rust readers meet, from the generated descriptors,
//     so the Rust client's table of fields is checked against the proto it mirrors.
//   - messages: JSON answers read by protojson with DiscardUnknown, as Connect's JSON codec
//     reads a success, and what protojson read (its canonical JSON form, and the digests the
//     record package computes over it) or that it refused.
//   - details: protobuf error details read by proto.Unmarshal, as the Go client reads them.
//   - errors: whole error answers (status, header mark, body) sent by an HTTP test server to
//     the Go client itself (client.Remote.Exchange), and what it concluded: the code, the
//     not-dispatched reason, the session's end, and the record of a call that may have run.
//
// Run from the repository root:
//
//	go run clients/rust/testdata/reference.go
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/plimsollmark/plimsoll/client"
	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The answers (and two requests) the Rust client reads from JSON, each a top of the table.
var tops = []proto.Message{
	&plimsollv1.RunResponse{},
	&plimsollv1.RunRecord{},
	&plimsollv1.SessionRunResponse{},
	&plimsollv1.OpenSessionResponse{},
	&plimsollv1.AttachSessionResponse{},
	&plimsollv1.CloseSessionResponse{},
	&plimsollv1.DescribeResponse{},
	&plimsollv1.RunRequest{},
	&plimsollv1.SessionRunRequest{},
}

// The error details the Rust client decodes.
var detailTypes = []proto.Message{
	&plimsollv1.NotDispatched{},
	&plimsollv1.SessionEnded{},
	&plimsollv1.UnansweredCall{},
	&plimsollv1.SessionHeadMismatch{},
}

type schemaField struct {
	Number   int32  `json:"number"`
	Name     string `json:"name"`
	JSON     string `json:"json"`
	Kind     string `json:"kind"`
	Repeated bool   `json:"repeated"`
	Type     string `json:"type,omitempty"`
	Oneof    string `json:"oneof,omitempty"`
}

type schemaMessage struct {
	Name   string        `json:"name"`
	Fields []schemaField `json:"fields"`
}

type schemaEnum struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type messageEntry struct {
	Name     string            `json:"name"`
	Top      string            `json:"top"`
	Input    string            `json:"input,omitempty"`
	InputHex string            `json:"input_hex,omitempty"`
	Go       *string           `json:"go"`
	Digests  map[string]string `json:"digests,omitempty"`
}

type detailEntry struct {
	Name string  `json:"name"`
	Type string  `json:"type"`
	Hex  string  `json:"hex"`
	Go   *string `json:"go"`
}

type errorEntry struct {
	Name     string  `json:"name"`
	Status   int     `json:"status"`
	Mark     string  `json:"mark,omitempty"`
	Unbound  bool    `json:"unbound,omitempty"`
	Body     string  `json:"body,omitempty"`
	BodyHex  string  `json:"body_hex,omitempty"`
	Code     string  `json:"code"`
	NotRan   string  `json:"not_dispatched,omitempty"`
	Ended    string  `json:"session_ended,omitempty"`
	Record   *string `json:"unanswered,omitempty"`
	GoPanics bool    `json:"go_panics,omitempty"`
}

var (
	schema   []schemaMessage
	enums    []schemaEnum
	messages []messageEntry
	details  []detailEntry
	errs     []errorEntry
	seenMsg  = map[string]bool{}
	seenEnum = map[string]bool{}
	seenIn   = map[string]bool{}
)

func kindName(fd protoreflect.FieldDescriptor) string {
	switch fd.Kind() {
	case protoreflect.Int32Kind:
		return "int32"
	case protoreflect.Uint32Kind:
		return "uint32"
	case protoreflect.Int64Kind:
		return "int64"
	case protoreflect.Uint64Kind:
		return "uint64"
	case protoreflect.BoolKind:
		return "bool"
	case protoreflect.StringKind:
		return "string"
	case protoreflect.BytesKind:
		return "bytes"
	case protoreflect.DoubleKind:
		return "double"
	case protoreflect.EnumKind:
		return "enum"
	case protoreflect.MessageKind:
		return "message"
	}
	panic(fmt.Sprintf("%s: a kind this table does not know (%v)", fd.FullName(), fd.Kind()))
}

func addSchema(md protoreflect.MessageDescriptor) {
	if seenMsg[string(md.FullName())] {
		return
	}
	seenMsg[string(md.FullName())] = true
	m := schemaMessage{Name: string(md.FullName()), Fields: []schemaField{}}
	fs := md.Fields()
	for i := 0; i < fs.Len(); i++ {
		fd := fs.Get(i)
		f := schemaField{Number: int32(fd.Number()), Name: string(fd.Name()), JSON: fd.JSONName(), Kind: kindName(fd), Repeated: fd.IsList()}
		if od := fd.ContainingOneof(); od != nil {
			f.Oneof = string(od.Name())
		}
		switch fd.Kind() {
		case protoreflect.MessageKind:
			f.Type = string(fd.Message().FullName())
		case protoreflect.EnumKind:
			f.Type = string(fd.Enum().FullName())
			ed := fd.Enum()
			if !seenEnum[string(ed.FullName())] {
				seenEnum[string(ed.FullName())] = true
				e := schemaEnum{Name: string(ed.FullName())}
				for j := 0; j < ed.Values().Len(); j++ {
					v := ed.Values().Get(j)
					if int(v.Number()) != j {
						panic("enum values out of order")
					}
					e.Values = append(e.Values, string(v.Name()))
				}
				enums = append(enums, e)
			}
		}
		m.Fields = append(m.Fields, f)
	}
	sort.Slice(m.Fields, func(a, b int) bool { return m.Fields[a].Number < m.Fields[b].Number })
	schema = append(schema, m)
	for i := 0; i < fs.Len(); i++ {
		if fd := fs.Get(i); fd.Kind() == protoreflect.MessageKind {
			addSchema(fd.Message())
		}
	}
}

// read runs one JSON input through protojson as the top's message and records the outcome.
func read(top proto.Message, name string, input []byte) {
	tn := string(top.ProtoReflect().Descriptor().FullName())
	key := tn + "\x00" + string(input)
	if seenIn[key] {
		return
	}
	seenIn[key] = true
	e := messageEntry{Name: name, Top: tn}
	if utf8.Valid(input) {
		e.Input = string(input)
	} else {
		e.InputHex = hex.EncodeToString(input)
	}
	m := top.ProtoReflect().New().Interface()
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(input, m); err == nil {
		out, err := protojson.Marshal(m)
		if err != nil {
			panic(err)
		}
		s := string(out)
		e.Go = &s
		e.Digests = digests(m)
	}
	messages = append(messages, e)
}

func safe(f func() string) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	return f()
}

func digests(m proto.Message) map[string]string {
	d := map[string]string{}
	rec := func(prefix string, r *plimsollv1.RunRecord) {
		if r != nil {
			d[prefix+"record"] = safe(func() string { return record.Digest(record.FromWire(r)) })
		}
	}
	run := func(prefix string, r *plimsollv1.RunResponse) {
		if r != nil {
			d[prefix+"result"] = safe(func() string { return record.ResultDigest(r) })
			rec(prefix, r.GetRecord())
		}
	}
	switch v := m.(type) {
	case *plimsollv1.RunResponse:
		run("", v)
	case *plimsollv1.RunRecord:
		rec("", v)
	case *plimsollv1.SessionRunResponse:
		run("run.", v.GetRun())
	case *plimsollv1.AttachSessionResponse:
		rec("lost.", v.GetLostRecord())
	case *plimsollv1.RunRequest:
		d["request"] = safe(func() string { return record.RunRequestDigest(v) })
	case *plimsollv1.SessionRunRequest:
		d["request"] = safe(func() string { return record.SessionRunRequestDigest(v) })
	}
	if len(d) == 0 {
		return nil
	}
	return d
}

// A value of each kind that every reader takes, for the tests of names and duplicates.
func sample(fd protoreflect.FieldDescriptor) string {
	var s string
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Uint32Kind:
		s = "7"
	case protoreflect.Int64Kind, protoreflect.Uint64Kind:
		s = `"7"`
	case protoreflect.BoolKind:
		s = "true"
	case protoreflect.StringKind:
		s = `"x"`
	case protoreflect.BytesKind:
		s = `"eA=="`
	case protoreflect.DoubleKind:
		s = "1.5"
	case protoreflect.EnumKind:
		s = fmt.Sprintf("%q", fd.Enum().Values().Get(1).Name())
	case protoreflect.MessageKind:
		s = "{}"
	}
	if fd.IsList() {
		return "[" + s + "]"
	}
	return s
}

var commonInts = []string{
	`0`, `7`, `-7`, `"7"`, `"-7"`, `"007"`, `007`, `"-0"`, `-0`, `"+5"`, `" 5"`, `"5 "`, `"5 6"`, `"5,"`,
	`1e2`, `"1e2"`, `1E+2`, `1.0`, `"1.0"`, `1.5`, `100e-2`, `150e-2`, `0.5e1`, `-0.0`, `"-0.0"`, `0e99999999999`,
	`1e99999999999`, `1e400`, `"1e400"`, `1e-400`, `1e-2`, `12345678901234567890123`, `"0x10"`, `true`, `"true"`,
	`null`, `[]`, `{}`, `""`, `"١"`, `"5\u0000"`, `"\t5"`, `1e20`, `0.00`, `10e-1`, `1.10e1`, `"0.5e1"`,
}

var boundaries = map[protoreflect.Kind][]string{
	protoreflect.Int32Kind:  {`2147483647`, `2147483648`, `-2147483648`, `-2147483649`, `"2147483647"`, `"2147483648"`, `"-2147483649"`, `2.147483647e9`, `21474836470e-1`},
	protoreflect.Uint32Kind: {`4294967295`, `4294967296`, `-1`, `"-1"`, `"4294967295"`, `"4294967296"`, `4.294967295e9`},
	protoreflect.Int64Kind:  {`9223372036854775807`, `9223372036854775808`, `-9223372036854775808`, `-9223372036854775809`, `"9223372036854775807"`, `"9223372036854775808"`, `"-9223372036854775808"`, `"-9223372036854775809"`, `9.223372036854775807e18`, `-1`},
	protoreflect.Uint64Kind: {`18446744073709551615`, `18446744073709551616`, `-1`, `"-1"`, `"18446744073709551615"`, `"18446744073709551616"`, `1.8446744073709551615e19`, `"01"`},
}

var bools = []string{`true`, `false`, `"true"`, `"false"`, `0`, `1`, `null`, `[]`, `"TRUE"`}

var stringsV = []string{`"x"`, `"é"`, `"\u0000"`, `"😀"`, `"\ud800"`, `"\udc00x"`, `5`, `true`, `null`, `[]`, `{}`, `"a\"b"`, `"\/"`}

var bytesV = []string{
	`"Mgo="`, `"Mgo"`, `"Mgo=\n"`, `"Mgo\n"`, `"Mg\no="`, `"cm93cz0y\nCg=="`, `"QR=="`, `"QR"`, `"QQ"`, `"_3g"`, `"-3g="`,
	`"/3g-"`, `""`, `"===="`, `"Q==="`, `"QQ=Q"`, `"QUJD\n"`, `"QUJD\r\n"`, `"QQ==\n\n\n\n"`, `"\nQQ=="`, `"Q"`, `"QQ!="`,
	`5`, `null`, `"Zm9v YmFy"`, `"Mgo=="`, `"Mgo=x"`, `"_-8="`, `"+/8="`, `"-_"`, `" Mgo="`, `"Mgo= "`, `"M\rgo="`,
	`"Mgo\r"`, `"Mg==\r\n"`, `"\n"`, `"\n\n\n\n"`, `"Mg=="`, `"Mg=o"`, `"QRZ="`, `"QRY"`, `"Mgo\t"`, `"TWFu\r\nTWFu"`,
	`"TWFuTWE\n"`, `"Mg\n=="`, `"Mg=\n="`, `[]`,
}

var doubles = []string{
	`0`, `1.5`, `-0`, `-0.0`, `1e400`, `-1e400`, `"1e400"`, `1e-400`, `"1e-400"`, `4.9e-324`, `2e-324`, `3e-324`,
	`1.7976931348623157e308`, `1.7976931348623158e308`, `1.7976931348623159e308`, `"NaN"`, `"Infinity"`, `"-Infinity"`,
	`"nan"`, `"inf"`, `"+Infinity"`, `"1.5"`, `" 1.5"`, `"1.5 "`, `"+1"`, `".5"`, `"1."`, `true`, `null`, `"0x1p3"`,
	`"-0"`, `"1e2"`, `0.1`, `123456789012345678901234567890`, `"007"`, `""`, `"1.5 2"`, `[]`, `{}`, `1E5`, `-1e-5`,
}

func enumValues(fd protoreflect.FieldDescriptor) []string {
	var out []string
	vs := fd.Enum().Values()
	for i := 0; i < vs.Len(); i++ {
		out = append(out, fmt.Sprintf("%q", vs.Get(i).Name()))
	}
	lower := fmt.Sprintf("%q", strings.ToLower(string(vs.Get(1).Name())))
	return append(out, lower, `"UNKNOWN_NAME"`, `""`, `"completed"`, `1`, `-1`, `99`, `2147483648`, `"1"`, `1.0`, `1e0`, `null`, `true`, `[]`, `1.5`)
}

func values(fd protoreflect.FieldDescriptor) []string {
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Uint32Kind, protoreflect.Int64Kind, protoreflect.Uint64Kind:
		return append(append([]string{}, commonInts...), boundaries[fd.Kind()]...)
	case protoreflect.BoolKind:
		return bools
	case protoreflect.StringKind:
		return stringsV
	case protoreflect.BytesKind:
		return bytesV
	case protoreflect.DoubleKind:
		return doubles
	case protoreflect.EnumKind:
		return enumValues(fd)
	case protoreflect.MessageKind:
		return []string{`{}`, `null`, `[]`, `5`, `"x"`, `true`, `{"zzz":1}`}
	}
	return nil
}

func scalarOf(fd protoreflect.FieldDescriptor) string {
	s := sample(fd)
	if fd.IsList() {
		return s[1 : len(s)-1]
	}
	return s
}

// fieldInputs is every variant of one message's fields, as the JSON text of that message.
func fieldInputs(md protoreflect.MessageDescriptor) [][2]string {
	var out [][2]string
	add := func(name, body string) { out = append(out, [2]string{name, body}) }
	fs := md.Fields()
	for i := 0; i < fs.Len(); i++ {
		fd := fs.Get(i)
		j, p := fd.JSONName(), string(fd.Name())
		if fd.IsList() {
			el := scalarOf(fd)
			for _, v := range []string{`[]`, `null`, `[null]`, "[" + el + "," + el + "]", el, `[[]]`, `{}`, `"x"`, `[` + el + `,null]`} {
				add(fmt.Sprintf("%s: %s", j, v), fmt.Sprintf(`{%q:%s}`, j, v))
			}
			if fd.Kind() != protoreflect.MessageKind {
				for _, v := range values(fd) {
					add(fmt.Sprintf("%s: [%s]", j, v), fmt.Sprintf(`{%q:[%s]}`, j, v))
				}
			}
		} else {
			for _, v := range values(fd) {
				add(fmt.Sprintf("%s: %s", j, v), fmt.Sprintf(`{%q:%s}`, j, v))
			}
		}
		s := sample(fd)
		if p != j {
			add(fmt.Sprintf("%s under its proto name %s", j, p), fmt.Sprintf(`{%q:%s}`, p, s))
			add(fmt.Sprintf("%s under both names", j), fmt.Sprintf(`{%q:%s,%q:%s}`, j, s, p, s))
			add(fmt.Sprintf("%s under both names, the first null", j), fmt.Sprintf(`{%q:null,%q:%s}`, j, p, s))
			add(fmt.Sprintf("%s under both names, the proto name first", j), fmt.Sprintf(`{%q:%s,%q:%s}`, p, s, j, s))
		}
		add(fmt.Sprintf("%s twice", j), fmt.Sprintf(`{%q:%s,%q:%s}`, j, s, j, s))
		add(fmt.Sprintf("%s in other case", j), fmt.Sprintf(`{%q:%s}`, strings.ToUpper(j[:1])+j[1:], s))
	}
	// Oneofs: two members at once, or one beside a null.
	ods := md.Oneofs()
	for i := 0; i < ods.Len(); i++ {
		od := ods.Get(i)
		mf := od.Fields()
		for a := 0; a < mf.Len(); a++ {
			for b := 0; b < mf.Len(); b++ {
				if a == b {
					continue
				}
				x, y := mf.Get(a).JSONName(), mf.Get(b).JSONName()
				add(fmt.Sprintf("oneof %s: %s and %s", od.Name(), x, y), fmt.Sprintf(`{%q:{},%q:{}}`, x, y))
				add(fmt.Sprintf("oneof %s: %s null and %s", od.Name(), x, y), fmt.Sprintf(`{%q:null,%q:{}}`, x, y))
			}
		}
	}
	for _, u := range []string{`{"zzz":1}`, `{"zzz":{"a":[1,"x",null,{"b":-0.5e3}]}}`, `{"[foo.bar]":1}`, `{"[]":1}`, `{"@type":"x"}`, `{"zzz":1,"zzz":2}`, `{"zzz":1e400}`, `{"zzz":"\ud800"}`, `{}`, ` { } `} {
		add("unknown or empty: "+u, u)
	}
	return out
}

// wrap puts a message's JSON text at its place under the top.
type step struct {
	json     string
	repeated bool
}

func wrap(path []step, body string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i].repeated {
			body = "[" + body + "]"
		}
		body = fmt.Sprintf(`{%q:%s}`, path[i].json, body)
	}
	return body
}

// walk generates the inputs of every message under top, each message's field variants on
// the first path that reaches it.
func walk(top proto.Message, md protoreflect.MessageDescriptor, path []step, done map[string]bool, label string) {
	if !done[string(md.FullName())] {
		done[string(md.FullName())] = true
		for _, in := range fieldInputs(md) {
			read(top, label+in[0], []byte(wrap(path, in[1])))
		}
	}
	fs := md.Fields()
	for i := 0; i < fs.Len(); i++ {
		fd := fs.Get(i)
		if fd.Kind() != protoreflect.MessageKind {
			continue
		}
		p := append(append([]step{}, path...), step{fd.JSONName(), fd.IsList()})
		walk(top, fd.Message(), p, done, label+fd.JSONName()+".")
	}
}

func topLevel(top proto.Message) {
	for _, s := range []string{`null`, `[]`, `5`, `""`, `{}`, ` {} `, `{}x`, `{}{}`, "\ufeff{}", `{"a":`, `[{}]`} {
		read(top, "top level: "+s, []byte(s))
	}
	read(top, "top level: invalid UTF-8 in a string", []byte("{\"zzz\":\"\xff\"}"))
	read(top, "top level: invalid UTF-8 outside a string", []byte("{\xff}"))
	read(top, "top level: 70 levels of nesting in an unknown field", []byte(`{"zzz":`+strings.Repeat("[", 70)+strings.Repeat("]", 70)+`}`))
	read(top, "top level: 60 levels of nesting in an unknown field", []byte(`{"zzz":`+strings.Repeat("[", 60)+strings.Repeat("]", 60)+`}`))
}

// The inputs an independent review of this reader ran (its finding 1),
// and the shapes a daemon writes, by name.
func named() {
	run := &plimsollv1.RunResponse{}
	for _, b := range []string{
		`{"exit_code":7}`, `{"exitCode":0,"exit_code":7}`, `{"stdout":"cm93cz0y\nCg=="}`, `{"stdout":"Mgo=\n"}`,
		`{"stdout":"Mgo\n"}`, `{"stdout":"Mg\no="}`, `{"exitCode":"007"}`, `{"exitCode":1e2}`, `{"exitCode":1.0}`,
	} {
		read(run, "the review: javascript "+b, []byte(`{"javascript":`+b+`}`))
	}
	for _, b := range []string{`[1e400]`, `["1e400"]`} {
		read(run, "the review: module outputs "+b, []byte(`{"module":{"runs":[{"outputs":`+b+`}]}}`))
	}
	// Whole answers as a daemon writes them, by the record package's own golden vectors.
	raw, err := os.ReadFile("record/testdata/golden.json")
	if err != nil {
		panic(err)
	}
	var golden struct {
		Requests []struct {
			Name    string          `json:"name"`
			Kind    string          `json:"kind"`
			Request json.RawMessage `json:"request"`
		} `json:"requests"`
		Results []struct {
			Name     string          `json:"name"`
			Response json.RawMessage `json:"response"`
		} `json:"results"`
		Records []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
		} `json:"records"`
		Refused []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		panic(err)
	}
	for _, x := range golden.Results {
		read(run, "golden result "+x.Name, x.Response)
	}
	for _, x := range golden.Requests {
		if x.Kind == "session" {
			read(&plimsollv1.SessionRunRequest{}, "golden request "+x.Name, x.Request)
		} else {
			read(&plimsollv1.RunRequest{}, "golden request "+x.Name, x.Request)
		}
	}
	for _, r := range golden.Refused {
		read(&plimsollv1.RunRecord{}, "golden refused record "+r.Name, r.Record)
	}
	for _, r := range golden.Records {
		read(&plimsollv1.RunRecord{}, "golden record "+r.Name, r.Record)
	}
}

// The protobuf details: proto.Unmarshal of each into its type.
func detail(m proto.Message, name string, b []byte) {
	t := string(m.ProtoReflect().Descriptor().FullName())
	e := detailEntry{Name: name, Type: t, Hex: hex.EncodeToString(b)}
	v := m.ProtoReflect().New().Interface()
	if err := proto.Unmarshal(b, v); err == nil {
		out, err := protojson.Marshal(v)
		if err != nil {
			panic(err)
		}
		s := string(out)
		e.Go = &s
	}
	details = append(details, e)
}

func tag(b []byte, num protowire.Number, t protowire.Type) []byte {
	return protowire.AppendTag(b, num, t)
}

func bytesField(num protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(tag(nil, num, protowire.BytesType), v)
}

func varintField(num protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(tag(nil, num, protowire.VarintType), v)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func detailInputs() {
	recordB := func(r *plimsollv1.RunRecord) []byte {
		b, err := proto.Marshal(r)
		if err != nil {
			panic(err)
		}
		return b
	}
	base := recordB(&plimsollv1.RunRecord{Version: 5, Provider: "wasm", Isolation: "process", StartedUnixMs: 12, Sequence: 3})
	u := &plimsollv1.UnansweredCall{}
	// The review's four, as hex (finding 2).
	detail(u, "the review: a record sent in two halves", unhex("0a1a080522047761736d8a010f6b38732d706f642d7569643a6162630a0b08052a0770726f63657373"))
	detail(u, "the review: a tenth varint byte above 1", unhex("0a0d0805408580808080808080807f"))
	detail(u, "the review: field number 0", unhex("0a0408050001"))
	detail(u, "the review: a version past 32 bits", unhex("0a06088580808010"))
	detail(u, "a record", bytesField(1, base))
	detail(u, "empty", nil)
	detail(u, "the record field as a varint", varintField(1, 5))
	detail(u, "the record twice, the second empty", cat(bytesField(1, base), bytesField(1, nil)))
	detail(u, "the record twice, the second resetting a string", cat(bytesField(1, base), bytesField(1, bytesField(4, nil))))
	// Every field of the record, as each wire type, and at the edges of its varint.
	fs := u.ProtoReflect().Descriptor().Fields().Get(0).Message().Fields()
	for i := 0; i < fs.Len(); i++ {
		fd := fs.Get(i)
		n := fd.Number()
		for _, w := range []struct {
			name string
			b    []byte
		}{
			{"a varint", varintField(n, 1)},
			{"a varint of 2", varintField(n, 2)},
			{"bytes", bytesField(n, []byte("ab"))},
			{"empty bytes", bytesField(n, nil)},
			{"invalid UTF-8", bytesField(n, []byte{0xff})},
			{"a fixed 32", protowire.AppendFixed32(tag(nil, n, protowire.Fixed32Type), 1)},
			{"a fixed 64", protowire.AppendFixed64(tag(nil, n, protowire.Fixed64Type), 1)},
			{"a group", tag(tag(nil, n, protowire.StartGroupType), n, protowire.EndGroupType)},
			{"an end group alone", tag(nil, n, protowire.EndGroupType)},
			{"wire type 6", protowire.AppendVarint(nil, uint64(n)<<3|6)},
			{"wire type 7", protowire.AppendVarint(nil, uint64(n)<<3|7)},
			{"the varint 2^32+5", varintField(n, 1<<32+5)},
			{"the varint 2^63", varintField(n, 1<<63)},
			{"the varint 2^64-1", varintField(n, math.MaxUint64)},
			{"a varint with a tenth byte of 1", cat(tag(nil, n, protowire.VarintType), unhex("81808080808080808001"))},
			{"a varint with a tenth byte of 2", cat(tag(nil, n, protowire.VarintType), unhex("81808080808080808002"))},
			{"an eleven-byte varint", cat(tag(nil, n, protowire.VarintType), unhex("8180808080808080808000"))},
			{"a varint padded to ten bytes", cat(tag(nil, n, protowire.VarintType), unhex("85808080808080808000"))},
			{"a truncated varint", cat(tag(nil, n, protowire.VarintType), unhex("85"))},
			{"bytes longer than the message", cat(tag(nil, n, protowire.BytesType), unhex("05616263"))},
			{"twice, the last wins", cat(bytesField(n, []byte("a")), bytesField(n, []byte("b")), varintField(n, 3), varintField(n, 4))},
		} {
			detail(u, fmt.Sprintf("record field %d (%s) as %s", n, fd.Name(), w.name), bytesField(1, cat(varintField(1, 5), w.b)))
		}
	}
	for _, t := range []struct {
		name string
		b    []byte
	}{
		{"field number 2^29-1", varintField(protowire.MaxValidNumber, 1)},
		{"field number 2^29", protowire.AppendVarint(protowire.AppendVarint(nil, uint64(1<<29)<<3), 1)},
		{"field number 2^31-1", protowire.AppendVarint(protowire.AppendVarint(nil, uint64(1<<31-1)<<3), 1)},
		{"field number 2^31", protowire.AppendVarint(protowire.AppendVarint(nil, uint64(1<<31)<<3), 1)},
		{"field number 2^32", protowire.AppendVarint(protowire.AppendVarint(nil, uint64(1<<32)<<3), 1)},
		{"field number 0 as bytes", unhex("0200")},
		{"a tag of ten bytes", unhex("88808080808080808001" + "01")},
		{"a tag of eleven bytes", unhex("8880808080808080808000" + "01")},
		{"an unknown field of each wire type", cat(varintField(99, 1), protowire.AppendFixed64(tag(nil, 99, protowire.Fixed64Type), 1), bytesField(99, []byte{0xff}), protowire.AppendFixed32(tag(nil, 99, protowire.Fixed32Type), 1))},
		{"a nested group", cat(tag(nil, 99, protowire.StartGroupType), tag(nil, 98, protowire.StartGroupType), tag(nil, 98, protowire.EndGroupType), tag(nil, 99, protowire.EndGroupType))},
		{"a group closed by another number", cat(tag(nil, 99, protowire.StartGroupType), tag(nil, 98, protowire.EndGroupType))},
		{"a truncated fixed 64", unhex("09010203")},
	} {
		detail(u, "inside the record: "+t.name, bytesField(1, cat(varintField(1, 5), t.b)))
		detail(u, "beside the record: "+t.name, cat(bytesField(1, base), t.b))
	}
	nd := &plimsollv1.NotDispatched{}
	se := &plimsollv1.SessionEnded{}
	for _, r := range []uint64{0, 1, 2, 6, 7, 8, 99, 1<<31 - 1, 1 << 31, 1<<32 + 1, 1<<32 + 2, math.MaxUint64, math.MaxUint64 - 1} {
		detail(nd, fmt.Sprintf("reason %d", r), varintField(1, r))
		detail(se, fmt.Sprintf("reason %d", r), varintField(1, r))
	}
	for _, d := range []detailTest{
		{"empty", nil},
		{"reason twice, the last wins", cat(varintField(1, 1), varintField(1, 2))},
		{"reason as bytes", bytesField(1, []byte{1})},
		{"field 2 as text", cat(varintField(1, 2), bytesField(2, []byte("why")))},
		{"field 2 as invalid UTF-8", cat(varintField(1, 2), bytesField(2, []byte{0xff, 0xfe}))},
		{"field 2 as a varint", cat(varintField(1, 2), varintField(2, 5))},
		{"field 0", cat(varintField(1, 2), unhex("0001"))},
		{"a tenth varint byte above 1", cat(tag(nil, 1, protowire.VarintType), unhex("8180808080808080807f"))},
		{"truncated", unhex("08")},
		{"a group", cat(varintField(1, 2), tag(nil, 5, protowire.StartGroupType), tag(nil, 5, protowire.EndGroupType))},
		{"wire type 6", cat(varintField(1, 2), unhex("0e"))},
		{"a fixed 32 reason", protowire.AppendFixed32(tag(nil, 1, protowire.Fixed32Type), 2)},
	} {
		detail(nd, d.name, d.b)
		detail(se, d.name, d.b)
	}
}

type detailTest struct {
	name string
	b    []byte
}

// errorAnswer sends one error answer to the Go client and records what it concluded.
func errorAnswer(name string, status int, mark string, unbound bool, body []byte) {
	e := errorEntry{Name: name, Status: status, Mark: mark, Unbound: unbound}
	if utf8.Valid(body) {
		e.Body = string(body)
	} else {
		e.BodyHex = hex.EncodeToString(body)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !unbound {
			w.Header().Set(protocol.RequestIDHeader, r.Header.Get(protocol.RequestIDHeader))
		}
		if mark != "" {
			w.Header().Set(protocol.NotDispatchedHeader, mark)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	remote, err := client.New(srv.URL)
	if err != nil {
		panic(err)
	}
	func() {
		defer func() {
			if recover() != nil {
				e.GoPanics = true
			}
		}()
		_, _, err = remote.Exchange(context.Background(), &plimsollv1.RunRequest{
			Protocol: protocol.Number,
			Payload:  &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}},
		})
		if err == nil {
			panic(name + ": the Go client accepted an error answer")
		}
		e.Code = connect.CodeOf(err).String()
		if r, ok := sandbox.NotDispatchedReason(err); ok {
			e.NotRan = r.String()
		}
		if end := sandbox.SessionEndReason(err); end != sandbox.SessionOpen {
			e.Ended = end.String()
		}
		// The Go client's own reading of the record (client/session.go, unansweredDetail),
		// unexported there, so repeated here line for line.
		var ce *connect.Error
		if errors.As(err, &ce) {
			for _, d := range ce.Details() {
				if v, derr := d.Value(); derr == nil {
					if u, ok := v.(*plimsollv1.UnansweredCall); ok {
						if r := u.GetRecord(); r != nil {
							out, err := protojson.Marshal(r)
							if err != nil {
								panic(err)
							}
							s := string(out)
							e.Record = &s
						} else {
							s := "null"
							e.Record = &s
						}
						break
					}
				}
			}
		}
	}()
	errs = append(errs, e)
}

func b64(b []byte) string    { return base64.StdEncoding.EncodeToString(b) }
func b64raw(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func envelope(code string, ds ...string) string {
	return fmt.Sprintf(`{"code":%q,"message":"m","details":[%s]}`, code, strings.Join(ds, ","))
}

func det(t, v string) string { return fmt.Sprintf(`{"type":%q,"value":%q}`, t, v) }

func errorInputs() {
	ndB := func(r uint64) []byte { return varintField(1, r) }
	nd := func(r uint64) string { return det("plimsoll.v1.NotDispatched", b64raw(ndB(r))) }
	se := func(r uint64) string {
		return det("plimsoll.v1.SessionEnded", b64(cat(varintField(1, r), bytesField(2, []byte("d")))))
	}
	rec := func(r *plimsollv1.RunRecord) []byte {
		b, err := proto.Marshal(&plimsollv1.UnansweredCall{Record: r})
		if err != nil {
			panic(err)
		}
		return b
	}
	r1 := &plimsollv1.RunRecord{Version: 5, Unanswered: "deadline_exceeded", Provider: "docker", Sequence: 2, StartedUnixMs: 10}
	r2 := &plimsollv1.RunRecord{Version: 5, Unanswered: "deadline_exceeded", Provider: "docker", Sequence: 2, StartedUnixMs: 11}
	ua := func(r *plimsollv1.RunRecord) string { return det("plimsoll.v1.UnansweredCall", b64(rec(r))) }
	type tc struct {
		name   string
		status int
		mark   string
		body   string
	}
	var cases []tc
	add := func(name string, status int, mark, body string) { cases = append(cases, tc{name, status, mark, body}) }
	for _, c := range []string{"canceled", "unknown", "invalid_argument", "deadline_exceeded", "not_found", "already_exists", "permission_denied", "resource_exhausted", "failed_precondition", "aborted", "out_of_range", "unimplemented", "internal", "unavailable", "data_loss", "unauthenticated", "ok", "OK", "bogus", "", "NOT_FOUND", "code_0", "code_5", "code_17", "code_99", "code_4294967295", "code_4294967296", "code_017", "code_-1", "code_+20", "code_", " internal"} {
		add("code "+c, 500, "", envelope(c, nd(1)))
		add("code "+c+" at 429", 429, "", fmt.Sprintf(`{"code":%q}`, c))
	}
	for _, s := range []int{400, 401, 403, 404, 408, 409, 412, 429, 499, 500, 501, 502, 503, 504, 505, 599, 302} {
		add(fmt.Sprintf("status %d, no body", s), s, "", "")
		add(fmt.Sprintf("status %d, a body with no code", s), s, "", `{"message":"m"}`)
	}
	for _, b := range []string{
		`{"code":5,"details":[` + nd(1) + `]}`,
		`{"code":null,"details":[` + nd(1) + `]}`,
		`{"code":"internal","message":5,"details":[` + nd(1) + `]}`,
		`{"code":"internal","message":null,"details":[` + nd(1) + `]}`,
		`{"code":"internal","details":null}`,
		`{"code":"internal","details":"x"}`,
		`{"code":"internal","details":{}}`,
		`{"code":"internal","details":[null]}`,
		`{"code":"internal","details":[null,` + nd(1) + `]}`,
		`{"code":"internal","details":[5,` + nd(1) + `]}`,
		`{"code":"internal","details":[[],` + nd(1) + `]}`,
		`{"code":"internal","details":[{},` + nd(1) + `]}`,
		`{"code":"internal","details":[{"type":5,"value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":5}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":null}]}`,
		`{"code":"internal","details":[{"type":null,"value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched"}]}`,
		`{"code":"internal","details":[{"value":"CAE"}]}`,
		`{"code":"internal","details":[{"Type":"plimsoll.v1.NotDispatched","VALUE":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE","debug":{"x":1}}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE","type":"plimsoll.v1.SessionEnded"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"invalid!"},` + nd(1) + `]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CA-"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE="}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE\n"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CA\nE="}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAI\r\n"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE=="}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAF"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":""}]}`,
		`{"code":"internal","details":[{"type":"type.googleapis.com/plimsoll.v1.NotDispatched","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"x/y/plimsoll.v1.NotDispatched","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"/plimsoll.v1.NotDispatched","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched/","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.notdispatched","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":" plimsoll.v1.NotDispatched","value":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"google.protobuf.Empty","value":""},` + nd(2) + `]}`,
		`{"code":"internal","details":[{"type":"x/plimsoll.v1.NotDispatched","value":"CAI"},{"type":"plimsoll.v1.NotDispatched","value":"CAE"}]}`,
		`{"Code":"not_found","details":[` + nd(1) + `]}`,
		`{"CODE":"not_found","MESSAGE":"m","DETAILS":[` + nd(1) + `]}`,
		`{"code":"internal","Code":"not_found"}`,
		`{"Code":"not_found","code":"internal"}`,
		`{"code":"internal","code":"not_found"}`,
		`{"code":"internal","details":[` + nd(1) + `],"Details":[` + nd(2) + `]}`,
		`{"code":"internal","details":[` + nd(1) + `],"details":[` + nd(2) + `]}`,
		`{"code":"internal","detaıls":[` + nd(1) + `]}`,
		`{"code":"internal","meſſage":"m","detailſ":[` + nd(1) + `]}`,
		`{"code":"internal","details":[{"tyPe":"plimsoll.v1.NotDispatched","valuE":"CAE"}]}`,
		`{"code":"internal","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAE","Value":"CAI"}]}`,
		`{"code":"not_found"}`,
		`{"code":"not_found","message":"\ud800","details":[` + nd(1) + `]}`,
		`{"code":"not_found","zzz":[1,2,{"a":null}],"details":[` + nd(1) + `]}`,
		`{"code":"not_found","details":[` + nd(1) + `]} `,
		`{"code":"not_found","details":[` + nd(1) + `]}x`,
		`{"code":"not_found","details":[` + nd(1) + `],}`,
		`{"code":"not_found","details":[` + nd(1) + `]`,
		`null`, `[]`, `5`, `"x"`, `true`, `{}`, `<html>bad gateway</html>`, ``, ` `,
		`{"code":"not_found","zzz":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `,"details":[` + nd(1) + `]}`,
	} {
		add("body "+b, 500, "", b)
		add("body "+b+", marked capacity", 503, "capacity", b)
	}
	for _, r := range []uint64{0, 1, 2, 6, 7, 8, 99, 1<<32 + 1, math.MaxUint64} {
		add(fmt.Sprintf("NotDispatched reason %d", r), 400, "", envelope("failed_precondition", nd(r)))
		add(fmt.Sprintf("NotDispatched reason %d, marked request", r), 400, "request", envelope("failed_precondition", nd(r)))
		add(fmt.Sprintf("SessionEnded reason %d", r), 400, "", envelope("failed_precondition", se(r)))
		add(fmt.Sprintf("SessionEnded reason %d, not dispatched", r), 400, "", envelope("failed_precondition", se(r), nd(1)))
	}
	for _, m := range []string{"request", "permission", "protocol", "unsupported", "isolation", "capacity", "environment", "unknown", "bogus", "Request", " request", "request "} {
		add("mark "+m+", no detail", 400, m, envelope("failed_precondition"))
		add("mark "+m+", a detail of permission", 400, m, envelope("failed_precondition", nd(2)))
		add("mark "+m+", no body", 503, m, "")
		add("mark "+m+", an undecodable detail", 400, m, envelope("failed_precondition", det("plimsoll.v1.NotDispatched", b64(unhex("0001")))))
	}
	for _, d := range [][2]string{
		{"two NotDispatched, request then permission", nd(1) + "," + nd(2)},
		{"an undecodable NotDispatched, then capacity", det("plimsoll.v1.NotDispatched", b64(unhex("0001"))) + "," + nd(6)},
		{"a NotDispatched with field 2 invalid UTF-8", det("plimsoll.v1.NotDispatched", b64(cat(varintField(1, 2), bytesField(2, []byte{0xff}))))},
		{"a SessionEnded with invalid UTF-8 detail, then disk", det("plimsoll.v1.SessionEnded", b64(cat(varintField(1, 2), bytesField(2, []byte{0xff})))) + "," + se(3)},
		{"two SessionEnded, closed then expired", se(1) + "," + se(2)},
		{"one SessionEnded, expired", se(2)},
		{"an unanswered record", ua(r1)},
		{"two unanswered records", ua(r1) + "," + ua(r2)},
		{"an undecodable unanswered record, then one", det("plimsoll.v1.UnansweredCall", b64(unhex("0a0408050001"))) + "," + ua(r2)},
		{"an unanswered call with no record, then one", det("plimsoll.v1.UnansweredCall", "") + "," + ua(r2)},
		{"an unanswered record sent in two halves", det("plimsoll.v1.UnansweredCall", b64(unhex("0a1a080522047761736d8a010f6b38732d706f642d7569643a6162630a0b08052a0770726f63657373")))},
		{"an unanswered record with a tenth varint byte above 1", det("plimsoll.v1.UnansweredCall", b64(unhex("0a0d0805408580808080808080807f")))},
		{"an unanswered record with a version past 32 bits", det("plimsoll.v1.UnansweredCall", b64(unhex("0a06088580808010")))},
		{"an unanswered record and a NotDispatched", ua(r1) + "," + nd(6)},
		{"an unanswered record in URL-safe base64", det("plimsoll.v1.UnansweredCall", base64.URLEncoding.EncodeToString(rec(&plimsollv1.RunRecord{Version: 5, Provider: "?>?>?>"})))},
		{"an unanswered record of every field", ua(&plimsollv1.RunRecord{Version: math.MaxUint32, RequestSha256: "req", ResultSha256: "res", Provider: "docker", Isolation: "kernel", Environment: "env", Policy: "pol", StartedUnixMs: math.MinInt64, EndedUnixMs: -1, Session: "sess", Sequence: math.MaxUint64, PreviousSha256: "prev", SoftwareIdentity: "id", SoftwareRuleId: "rule", Unanswered: "deadline_exceeded", Instance: "k8s-pod-uid:x", IsolationQualification: "it says é", Warm: true, DaemonVersion: "v1.2.3", RecordSha256: "own"})},
	} {
		add("details: "+d[0], 504, "", envelope("deadline_exceeded", d[1]))
	}
	for _, d := range [][2]string{
		{"two SessionEnded, closed then expired", se(1) + "," + se(2)},
		{"a SessionEnded with invalid UTF-8 detail, then disk", det("plimsoll.v1.SessionEnded", b64(cat(varintField(1, 2), bytesField(2, []byte{0xff})))) + "," + se(3)},
		{"a SessionEnded reason 0", se(0)},
	} {
		for _, code := range []string{"failed_precondition", "not_found", "canceled", "internal", "unavailable"} {
			add("details at "+code+": "+d[0], 400, "", envelope(code, d[1]))
		}
	}
	for _, c := range cases {
		errorAnswer(c.name, c.status, c.mark, false, []byte(c.body))
	}
	errorAnswer("unbound: a refusal marked capacity", 429, "capacity", true, []byte(envelope("resource_exhausted", nd(6))))
	errorAnswer("unbound: an unanswered record", 504, "", true, []byte(envelope("deadline_exceeded", ua(r1))))
	errorAnswer("invalid UTF-8 in the message", 500, "", false, []byte(`{"code":"not_found","message":"`+"\xff"+`","details":[`+nd(1)+`]}`))
	errorAnswer("invalid UTF-8 in the message, marked capacity", 503, "capacity", false, []byte(`{"code":"not_found","message":"`+"\xff"+`"}`))
}

// The runes outside ASCII that encoding/json folds to an ASCII letter: it matches a key to a
// field by the smallest rune of each rune's case-fold set (foldName in encoding/json/fold.go),
// so these spell a field's name as that letter does.
func foldRunes() []string {
	var out []string
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		f := r
		for {
			g := unicode.SimpleFold(f)
			if g <= f {
				f = g
				break
			}
			f = g
		}
		if f < utf8.RuneSelf {
			out = append(out, fmt.Sprintf("%04x=%c", r, f))
		}
	}
	return out
}

func main() {
	for _, t := range tops {
		addSchema(t.ProtoReflect().Descriptor())
	}
	for _, t := range detailTypes {
		addSchema(t.ProtoReflect().Descriptor())
	}
	sort.Slice(schema, func(a, b int) bool { return schema[a].Name < schema[b].Name })
	sort.Slice(enums, func(a, b int) bool { return enums[a].Name < enums[b].Name })
	named()
	for _, t := range tops {
		topLevel(t)
		walk(t, t.ProtoReflect().Descriptor(), nil, map[string]bool{}, "")
	}
	detailInputs()
	errorInputs()
	out := struct {
		About    string          `json:"about"`
		Schema   []schemaMessage `json:"schema"`
		Enums    []schemaEnum    `json:"enums"`
		Fold     []string        `json:"fold"`
		Messages []messageEntry  `json:"messages"`
		Details  []detailEntry   `json:"details"`
		Errors   []errorEntry    `json:"errors"`
	}{
		About:    "Written by clients/rust/testdata/reference.go: answers and what Go's own readers (protojson, proto.Unmarshal, the Go client) read from each, or null where Go refused. tests/reference.rs holds the Rust readers to it: refuse what Go refuses, read what Go reads, or refuse.",
		Schema:   schema,
		Enums:    enums,
		Fold:     foldRunes(),
		Messages: messages,
		Details:  details,
		Errors:   errs,
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
	// One entry per line keeps a diff of the file readable.
	text := buf.String()
	for _, k := range []string{`{"name":`, `{"number":`} {
		text = strings.ReplaceAll(text, k, "\n"+k)
	}
	if err := os.WriteFile("clients/rust/testdata/reference.json", []byte(text), 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("reference.json: %d messages, %d details, %d errors\n", len(messages), len(details), len(errs))
}
