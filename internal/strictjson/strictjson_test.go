package strictjson

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
)

type inner struct {
	Scopes []string `json:"scopes"`
	Limit  int      `json:"limit,omitempty"`
}

type embedded struct {
	Note string `json:"note"`
}

type doc struct {
	embedded
	Name    string           `json:"name"`
	Entries []inner          `json:"entries"`
	ByName  map[string]inner `json:"by_name"`
	Raw     json.RawMessage  `json:"raw"`
	Any     any              `json:"any"`
	Skipped string           `json:"-"`
}

// TestDecodeRefuses is every key encoding/json takes without a word and the closed rule
// refuses: each case names the key and where it is.
func TestDecodeRefuses(t *testing.T) {
	for name, c := range map[string]struct{ raw, key, path string }{
		"a key twice at the top":        {`{"name":"a","name":"b"}`, "name", "$"},
		"a key twice in an entry":       {`{"entries":[{"limit":60,"limit":0}]}`, "limit", "$.entries[0]"},
		"a key twice in a map value":    {`{"by_name":{"x":{"scopes":["run"],"scopes":["admin"]}}}`, "scopes", `$.by_name["x"]`},
		"a map key twice":               {`{"by_name":{"x":{},"x":{}}}`, "x", "$.by_name"},
		"a key in another case":         {`{"entries":[{"Scopes":["run"]}]}`, "Scopes", "$.entries[0]"},
		"a key with a Unicode fold":     {`{"entries":[{"ſcopes":["run"]}]}`, "ſcopes", "$.entries[0]"},
		"both spellings":                {`{"entries":[{"scopes":["run"],"Scopes":["admin"]}]}`, "Scopes", "$.entries[0]"},
		"an unknown key":                {`{"entries":[{"scope":["run"]}]}`, "scope", "$.entries[0]"},
		"an embedded key in a case":     {`{"Note":"x"}`, "Note", "$"},
		"a skipped field's name":        {`{"Skipped":"x"}`, "Skipped", "$"},
		"a key twice inside raw":        {`{"raw":{"a":1,"a":2}}`, "a", `$.raw`},
		"a key twice inside any":        {`{"any":[{"a":1,"a":2}]}`, "a", `$.any[0]`},
		"a key twice in an unknown key": {`{"name":"a","oops":{"a":1,"a":2}}`, "oops", "$"},
	} {
		t.Run(name, func(t *testing.T) {
			var v doc
			err := Decode([]byte(c.raw), &v)
			if c.key == "" {
				if err != nil {
					t.Fatalf("refused a document with no bad key: %v", err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("accepted or refused without naming the key: %v", err)
			}
			if e.Key != c.key || e.Path != c.path {
				t.Fatalf("named key %q at %s, want %q at %s (%v)", e.Key, e.Path, c.key, c.path, err)
			}
			if !strings.Contains(err.Error(), `"`+c.key+`"`) {
				t.Fatalf("the sentence does not name the key: %v", err)
			}
		})
	}
}

func TestDecodeAcceptsAndDecodes(t *testing.T) {
	var v doc
	raw := `{"note":"n","name":"a","entries":[{"scopes":["run"],"limit":3}],"by_name":{"x":{},"X":{}},"raw":{"A":1,"a":2},"any":{"k":1}}`
	if err := Decode([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	if v.Note != "n" || v.Name != "a" || v.Entries[0].Limit != 3 || len(v.ByName) != 2 || string(v.Raw) != `{"A":1,"a":2}` {
		t.Fatalf("decoded %+v", v)
	}
	deep := `{"any":` + strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth) + `}`
	for _, bad := range []string{`{"name":"a"} {}`, `{"name":"a"} x`, `{"name":`, `{"entries":{"scopes":1}}`, deep} {
		if err := Decode([]byte(bad), &v); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// TestTheWalkBoundsItsOwnDepthAndCost: the key check refuses a document nested past
// maxDepth by itself (json.Decoder's Token, which it reads, has no bound, and a deep
// enough file would overflow the stack), in a sentence of its own length, and a document
// at the bound costs memory in proportion to its size: each level's place in the document
// is kept as one segment and joined only into an error, so the 20 KB document at the bound
// does not cost the 151 MB it did when every level built its whole path.
func TestTheWalkBoundsItsOwnDepthAndCost(t *testing.T) {
	nested := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	for _, check := range []func([]byte, any) error{Check, CheckOpen} {
		err := check(nested(maxDepth+1), []any{})
		if err == nil {
			t.Fatalf("accepted a document nested %d deep", maxDepth+1)
		}
		if len(err.Error()) > 200 {
			t.Fatalf("the refusal is %d bytes long: %.80s...", len(err.Error()), err)
		}
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := Check(nested(maxDepth), []any{}); err != nil {
		t.Fatalf("refused a document nested %d deep, the bound: %v", maxDepth, err)
	}
	runtime.ReadMemStats(&after)
	// About 40 bytes a level (a segment and the decoder's own stack); 16 MiB is far above
	// that and far below what building every level's path costs.
	if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
		t.Fatalf("walking %d nested arrays (%d bytes) allocated %d MiB", maxDepth, 2*maxDepth, got>>20)
	}
	// The place is still named exactly, deep down.
	var e *Error
	err := Check([]byte(`{"entries":[{},{"by":[[{"a":1,"a":2}]]}]}`), &struct {
		Entries []struct {
			By [][]map[string]int `json:"by"`
		} `json:"entries"`
	}{})
	if !errors.As(err, &e) || e.Path != `$.entries[1].by[0][0]` || e.Key != "a" {
		t.Fatalf("got %v, want key \"a\" at $.entries[1].by[0][0]", err)
	}
}

// TestOpenRule: a format someone else defines passes keys plimsoll does not read, and
// still refuses a repeat and a case variant of a key it does read.
func TestOpenRule(t *testing.T) {
	type rule struct {
		Names []string `json:"names"`
	}
	type profile struct {
		DefaultAction string `json:"defaultAction"`
		Syscalls      []rule `json:"syscalls"`
	}
	ok := `{"defaultAction":"SCMP_ACT_ERRNO","comment":"x","syscalls":[{"names":["read"],"includes":{}}]}`
	var p profile
	if err := DecodeOpen([]byte(ok), &p); err != nil || p.DefaultAction != "SCMP_ACT_ERRNO" || p.Syscalls[0].Names[0] != "read" {
		t.Fatalf("refused or misread an open document: %v %+v", err, p)
	}
	for name, c := range map[string]struct{ raw, key string }{
		"a read key twice":        {`{"defaultAction":"SCMP_ACT_ERRNO","defaultAction":"SCMP_ACT_ALLOW"}`, "defaultAction"},
		"a read key in a case":    {`{"DefaultAction":"SCMP_ACT_ALLOW"}`, "DefaultAction"},
		"both spellings":          {`{"defaultAction":"SCMP_ACT_ERRNO","DefaultAction":"SCMP_ACT_ALLOW"}`, "DefaultAction"},
		"an unread key twice":     {`{"comment":"a","comment":"b"}`, "comment"},
		"an unread key in a case": {`{"comment":"a","Comment":"b"}`, "Comment"},
		"deep, with a fold":       {`{"syscalls":[{"names":[]},{"Nameſ":["socket"]}]}`, "Nameſ"},
	} {
		t.Run(name, func(t *testing.T) {
			var e *Error
			if err := CheckOpen([]byte(c.raw), profile{}); !errors.As(err, &e) || e.Key != c.key {
				t.Fatalf("got %v, want a refusal naming %q", err, c.key)
			}
		})
	}
}

// TestOpenPathQuotesUnknownKeys: an unknown key of an open document, which the author
// writes, appears in a refusal's path quoted, so a control character in it (an escape
// sequence that would rewrite the operator's terminal) is never printed raw.
func TestOpenPathQuotesUnknownKeys(t *testing.T) {
	type profile struct {
		DefaultAction string `json:"defaultAction"`
	}
	bs := string(rune(92)) // a backslash, built so no escape is written literally here
	raw := `{"` + bs + `u001b]2;x` + bs + `u0007":{"a":1,"a":2}}`
	err := CheckOpen([]byte(raw), profile{})
	var e *Error
	if !errors.As(err, &e) || e.Key != "a" {
		t.Fatalf("got %v, want the repeat of \"a\" refused", err)
	}
	for _, r := range err.Error() {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("the refusal carries control character %U: %q", r, err.Error())
		}
	}
	if want := `$["` + bs + `x1b]2;x` + bs + `a"]`; e.Path != want {
		t.Fatalf("path %q, want %q", e.Path, want)
	}
}

// TestFoldMatchesEncodingJSON: two keys fold alike here exactly when encoding/json reads
// them into the same field.
func TestFoldMatchesEncodingJSON(t *testing.T) {
	for _, key := range []string{"scopes", "Scopes", "SCOPES", "ſcopes", "ſcopeſ", "scopeS", "scopez", "scope", "ѕcopes"} {
		var v struct {
			Scopes []string `json:"scopes"`
		}
		_ = json.Unmarshal([]byte(`{"`+key+`":["x"]}`), &v)
		if same := fold(key) == fold("scopes"); same != (len(v.Scopes) == 1) {
			t.Errorf("%q: fold says %v, encoding/json filled the field: %v", key, same, len(v.Scopes) == 1)
		}
	}
	if fold("K") != fold("k") { // KELVIN SIGN folds to k, as in encoding/json
		t.Error("the Kelvin sign does not fold to k")
	}
}
