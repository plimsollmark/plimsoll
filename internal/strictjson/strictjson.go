// Package strictjson is the one reader of the JSON files an operator writes for plimsoll:
// the callers file, the grants file, the withheld set and its list of known unreadable
// files, a seccomp profile, and the OpenAPI document and route list plimsoll-specgen reads.
//
// Go's encoding/json reads such a file in a way its reviewer does not: a key given twice
// is taken from its last occurrence without a word, a struct field matches a key in any
// letter case, Unicode folds included ("Scopes" and "ſcopes", with a long s, both fill
// scopes), and DisallowUnknownFields refuses only a key that matches no field at all. So
// `"paid_seconds_per_day":60, "paid_seconds_per_day":0` reads as 0, and a grant profile's
// `"allow":["GET /v1/lights"], "Allow":["PUT /v1/lights/*/on"]` grants the PUT route alone.
// The file then says one thing to the person who reads it and another to the daemon.
//
// Decode closes that gap for a format plimsoll defines. Before decoding, it walks the
// document's tokens against the target's type and refuses, at any depth, a key that
// appears twice in one object, a key not spelled exactly as its field's json name, and a
// key no field has; then it decodes, refusing anything after the value. CheckOpen and
// DecodeOpen are for a format someone else defines (a seccomp profile, an OpenAPI
// document), which carries keys plimsoll does not read: an unread key is let through, but
// a key given twice, and a key that matches a field plimsoll reads only by letter case,
// are refused, since the program the format belongs to may read either differently.
//
// Every refusal is an *Error naming the key and where it is in the document; the caller
// adds the file's name.
package strictjson

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode"
)

// Error is one refused key: where it is (Path, "$" being the whole document), the key as
// written, and what is wrong with it.
type Error struct {
	Path    string
	Key     string
	Problem string
}

func (e *Error) Error() string {
	return fmt.Sprintf("at %s: key %q %s", e.Path, e.Key, e.Problem)
}

// Decode reads exactly one JSON value from raw into v, a pointer, under the closed rule:
// no key twice in one object, no key spelled other than its field's json name, no key
// the target does not have, and nothing after the value. A part of the target whose type
// decodes itself (json.RawMessage, a json.Unmarshaler, an interface) has its keys checked
// for repeats only; whoever decodes it later checks the rest.
func Decode(raw []byte, v any) error {
	if err := Check(raw, v); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

// Check is Decode's key check alone, against shape's type, for a reader that takes the
// values apart itself: the same refusals, and nothing decoded.
func Check(raw []byte, shape any) error {
	return walk(raw, reflect.TypeOf(shape), true)
}

// CheckOpen checks raw against shape (a value or pointer of the type whose fields are the
// keys plimsoll reads) under the open rule: no key twice in one object (in any letter
// case where shape has a struct), no key that matches a field of shape only by letter
// case, and nothing after the value. Keys shape does not name are let through unread.
func CheckOpen(raw []byte, shape any) error {
	return walk(raw, reflect.TypeOf(shape), false)
}

// DecodeOpen is CheckOpen against v's type, then an ordinary decode into v.
func DecodeOpen(raw []byte, v any) error {
	if err := CheckOpen(raw, v); err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

type walker struct {
	dec    *json.Decoder
	closed bool
	// path is where the walk is, one segment per nested value ("$", then ".key", "[0]" or
	// "[\"key\"]"), joined only into an Error. Built whole at every level, a path is as
	// long as its depth, and a file of 10,000 nested arrays, 20 KB, cost 151 MB.
	path []string
}

// where is the walk's place in the document, as an Error states it.
func (w *walker) where() string { return strings.Join(w.path, "") }

func walk(raw []byte, t reflect.Type, closed bool) error {
	w := &walker{dec: json.NewDecoder(bytes.NewReader(raw)), closed: closed}
	w.dec.UseNumber()
	if err := w.value(t, "$"); err != nil {
		return err
	}
	if _, err := w.dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("data after the JSON value")
		}
		return err
	}
	return nil
}

var (
	unmarshalerType     = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// resolve strips pointers and returns nil for a type whose keys this package cannot
// know: an interface, or one that decodes itself.
func resolve(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() == reflect.Interface {
		return nil
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) || reflect.PointerTo(t).Implements(textUnmarshalerType) {
		return nil
	}
	return t
}

// maxDepth bounds the walk's recursion as encoding/json bounds its own (10000 nested
// values), so a file of a million opening brackets is refused, not a stack overflow.
const maxDepth = 10000

// value walks one value, seg being its place in the value that holds it.
func (w *walker) value(t reflect.Type, seg string) error {
	tok, err := w.dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	if len(w.path) >= maxDepth {
		// Without where: that would be maxDepth segments long.
		return fmt.Errorf("nested more than %d deep", maxDepth)
	}
	w.path = append(w.path, seg)
	defer func() { w.path = w.path[:len(w.path)-1] }()
	if tok == json.Delim('{') {
		return w.object(resolve(t))
	}
	return w.array(resolve(t))
}

func (w *walker) array(t reflect.Type) error {
	var elem reflect.Type
	if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
		elem = t.Elem()
	}
	for i := 0; w.dec.More(); i++ {
		if err := w.value(elem, "["+strconv.Itoa(i)+"]"); err != nil {
			return err
		}
	}
	_, err := w.dec.Token() // the closing bracket
	return err
}

func (w *walker) object(t reflect.Type) error {
	var fields map[string]reflect.Type // a struct's json names
	var elem reflect.Type              // a map's values
	isStruct := t != nil && t.Kind() == reflect.Struct
	switch {
	case isStruct:
		fields = jsonFields(t)
	case t != nil && t.Kind() == reflect.Map:
		elem = t.Elem()
	}
	// The key, folded where a struct is read (encoding/json puts keys that fold alike into
	// one field), to the key as first written.
	seen := map[string]string{}
	for w.dec.More() {
		tok, err := w.dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		id := key
		if isStruct {
			id = fold(key)
		}
		if first, dup := seen[id]; dup {
			if first == key {
				return &Error{w.where(), key, "appears twice in one object (encoding/json would keep the last)"}
			}
			return &Error{w.where(), key, fmt.Sprintf("repeats the key %q in another letter case (encoding/json would read both into one field, keeping the last)", first)}
		}
		seen[id] = key
		var next reflect.Type
		at := "[" + strconv.Quote(key) + "]"
		switch {
		case isStruct:
			ft, known := fields[key]
			if !known {
				for name := range fields {
					if fold(name) == id {
						return &Error{w.where(), key, fmt.Sprintf("is not spelled as the field %q: keys are matched exactly, letter case included", name)}
					}
				}
				if w.closed {
					return &Error{w.where(), key, "is not a field this file has"}
				}
			}
			next = ft
			if known {
				// A field's name is plimsoll's own; an unknown key is the document author's
				// and stays quoted, so no byte of it (an escape sequence, a newline) reaches
				// whoever prints the Error unescaped.
				at = "." + key
			}
		case elem != nil:
			next = elem
		}
		if err := w.value(next, at); err != nil {
			return err
		}
	}
	_, err := w.dec.Token() // the closing brace
	return err
}

// jsonFields lists the keys encoding/json decodes into t, with the type each fills, by
// its rules: a field's json tag name, or its Go name; "-" and unexported fields skipped;
// an untagged embedded struct's fields promoted, a shallower field winning.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	var promoted []map[string]reflect.Type
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				promoted = append(promoted, jsonFields(ft))
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	for _, p := range promoted {
		for k, v := range p {
			if _, shadowed := out[k]; !shadowed {
				out[k] = v
			}
		}
	}
	return out
}

// fold maps a key to one representative of the keys encoding/json takes as the same
// field name: two keys fold alike exactly when strings.EqualFold holds. Each rune goes to
// the smallest rune of its Unicode simple-fold orbit, as encoding/json's foldName does.
func fold(s string) string {
	var b strings.Builder
	for _, r := range s {
		for {
			r2 := unicode.SimpleFold(r)
			if r2 <= r {
				r = r2
				break
			}
			r = r2
		}
		b.WriteRune(r)
	}
	return b.String()
}
