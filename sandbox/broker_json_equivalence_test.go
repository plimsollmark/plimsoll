package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// The one JSON rule (checkJSONBody) replaced a streaming scanner that checked a JSON body a
// byte at a time as it passed through to the API. Before the scanner was deleted its
// verdicts on a fixed set of bodies were recorded (broker_json_verdicts_test.go): the bodies
// of its own test corpora, and 20,000 generated from them by the fixed generator below.
// TestJSONCheckKeepsTheScannersVerdicts holds the one rule to them, so the equivalence the
// differential test measured stays checked: the rule may refuse with another status where
// the scanner refused too, never pass what it refused or refuse what it passed.

// TestJSONCheckKeepsTheScannersVerdicts: on every recorded body the one rule passes exactly
// when the scanner passed. The generated bodies must be the recorded ones (their digest), or
// the verdicts describe other bodies.
func TestJSONCheckKeepsTheScannersVerdicts(t *testing.T) {
	t.Parallel()
	var d jsonDiff
	for _, v := range scannerCorpusVerdicts {
		d.add([]byte(v.body), v.verdict, jsonVerdict(checkJSONBody([]byte(v.body))))
	}
	digest := generatedJSONBodies(frozenJSONSeeds(), len(scannerGeneratedVerdicts), func(i int, body []byte) {
		d.add(body, scannerGeneratedVerdicts[i], jsonVerdict(checkJSONBody(body)))
	})
	if digest != scannerGeneratedDigest {
		t.Fatalf("the generated bodies' digest is %s, the recorded one %s: the generator or its seeds changed, so the recorded verdicts no longer describe these bodies", digest, scannerGeneratedDigest)
	}
	t.Logf("against the scanner's recorded verdicts: %v", d)
	if d.weaker != 0 || d.stricter != 0 || d.toForbidden != 0 {
		t.Errorf("the one rule differs from the scanner's recorded verdicts: %v; first weaker %q, first stricter %q, first 403 for a 400 %q", d, d.firstWeaker, d.firstStricter, d.firstToForbidden)
	}
}

// jsonVerdict is a check's answer as one letter: p passes, o is the override field (403),
// k a key that is not plain (400), j not JSON (400).
func jsonVerdict(err error) byte {
	switch err {
	case nil:
		return 'p'
	case errOverrideField:
		return 'o'
	case errKeyNotPlain:
		return 'k'
	case errBodyNotJSON:
		return 'j'
	}
	panic(fmt.Sprintf("unknown refusal %v", err))
}

// verdictStatus is the broker's answer for a verdict letter.
func verdictStatus(v byte) int {
	switch v {
	case 'p':
		return 200
	case 'o':
		return 403
	}
	return 400
}

// xorshift is a fixed generator (xorshift32), so the generated bodies are the same on every
// toolchain: the recorded verdicts describe exactly these bodies.
type xorshift uint32

func (r *xorshift) next() uint32 {
	x := uint32(*r)
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	*r = xorshift(x)
	return x
}

func (r *xorshift) intn(n int) int { return int(r.next() % uint32(n)) }

// jsonFragments are the pieces generated bodies are built from: the grammar's tokens, the
// override field in its spellings, keys that are not plain, and bytes JSON does not allow.
var jsonFragments = []string{
	"{", "}", "[", "]", ":", ",", " ", "\n", "\t", "\r", `"a"`, `"_method"`, `"_METHOD"`, `"_methods"`, `"_metho"`,
	`"` + "\\" + `u005fmethod"`, `"_method` + "\\" + `u0000"`, `"_method` + "\\" + `ud800"`, `"` + "\\" + `ud83d` + "\\" + `ude00"`,
	`"x\"y"`, `"\\"`, `"\n"`, "\"\\t\"", `""`, `0`, `-0`, `1.5`, `-1.5e+3`, `1E5`, `01`, `1.`, `.5`, `true`, `false`, `null`,
	`tru`, `nul`, "\ufeff", "\x00", "\xff", "\u00a0", "\xc0\xaf", "\xed\xa0\x80", "😀", "x", "'", `{"_method":1}`,
	`{"a":{"_method":1}}`, `[{"_method":1}]`, `{"a":1}`, `"DELETE"`,
}

// genValue writes a random valid JSON value of at most depth levels, its keys sometimes
// the override field or a key that is not plain.
func genValue(r *xorshift, b *strings.Builder, depth int) {
	space := func() {
		if r.intn(4) == 0 {
			b.WriteString([]string{" ", "\n", "\t", "\r\n"}[r.intn(4)])
		}
	}
	keys := []string{`"a"`, `"b"`, `"_method"`, `"_Method"`, `"text"`, `"_methodx"`, `"` + "\\" + `u005fmethod"`,
		`"_method` + "\\" + `u0000"`, `"` + "\\" + `udc00a"`, `"\t"`, `"a\"b"`, `"naïve"`}
	switch k := r.intn(8); {
	case depth > 0 && k < 3:
		b.WriteByte('{')
		for i, n := 0, r.intn(4); i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			space()
			b.WriteString(keys[r.intn(len(keys))])
			space()
			b.WriteByte(':')
			space()
			genValue(r, b, depth-1)
			space()
		}
		b.WriteByte('}')
	case depth > 0 && k < 5:
		b.WriteByte('[')
		for i, n := 0, r.intn(4); i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			space()
			genValue(r, b, depth-1)
			space()
		}
		b.WriteByte(']')
	default:
		b.WriteString([]string{`0`, `-12.5e3`, `true`, `false`, `null`, `"_method"`, `"x` + "\\" + `u0000"`, `"😀"`, `1E-5`}[r.intn(9)])
	}
}

// genBody is the i-th generated body: a quarter of them random runs of fragments, a quarter
// sequences of valid values (with and without white space between), half a seed body (one of
// seeds or a generated sequence) with bytes changed, dropped, doubled or spliced.
func genBody(r *xorshift, seeds []string) []byte {
	sequence := func() string {
		var b strings.Builder
		if r.intn(8) == 0 {
			b.WriteString("\ufeff")
		}
		for i, n := 0, 1+r.intn(3); i < n; i++ {
			if i > 0 {
				b.WriteString([]string{" ", "\n", "", "\r\n"}[r.intn(4)])
			}
			genValue(r, &b, 1+r.intn(4))
		}
		return b.String()
	}
	switch r.intn(4) {
	case 0:
		var b strings.Builder
		for i, n := 0, 1+r.intn(20); i < n; i++ {
			b.WriteString(jsonFragments[r.intn(len(jsonFragments))])
		}
		return []byte(b.String())
	case 1:
		return []byte(sequence())
	}
	var body []byte
	if r.intn(2) == 0 {
		body = []byte(seeds[r.intn(len(seeds))])
	} else {
		body = []byte(sequence())
	}
	for i, n := 0, 1+r.intn(3); i < n; i++ {
		at := 0
		if len(body) > 0 {
			at = r.intn(len(body) + 1)
		}
		switch r.intn(4) {
		case 0: // change a byte
			if at < len(body) {
				body[at] = byte(r.next())
			}
		case 1: // drop a run of bytes
			end := min(len(body), at+1+r.intn(4))
			body = append(body[:at:at], body[end:]...)
		case 2: // double a run of bytes
			end := min(len(body), at+1+r.intn(8))
			body = append(append(append([]byte{}, body[:end]...), body[at:end]...), body[end:]...)
		case 3: // splice in a fragment
			frag := jsonFragments[r.intn(len(jsonFragments))]
			body = append(append(append([]byte{}, body[:at]...), frag...), body[at:]...)
		}
	}
	return body
}

// jsonGenSeed is the generator's fixed seed (the plan's run used the same number).
const jsonGenSeed = 20261202

// generatedJSONBodies calls each with the n bodies generated from seeds, and returns the
// SHA-256 of them all, each prefixed with its length, so a recorded verdict can be held to
// the very bodies it was made on.
func generatedJSONBodies(seeds []string, n int, each func(i int, body []byte)) string {
	r := xorshift(jsonGenSeed)
	h := sha256.New()
	var n8 [8]byte
	for i := range n {
		body := genBody(&r, seeds)
		binary.BigEndian.PutUint64(n8[:], uint64(len(body)))
		h.Write(n8[:])
		h.Write(body)
		each(i, body)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// jsonDiff counts how a check's answers differ from the scanner's.
type jsonDiff struct {
	inputs, weaker, stricter, otherReason int
	// toBadRequest counts a 403 of the scanner's (the override field) that the rule answers
	// with 400 (the body is also not JSON, or a key is also not plain), the one change of
	// status allowed; toForbidden counts the other way, which is not.
	toBadRequest, toForbidden  int
	firstWeaker, firstStricter []byte
	firstToForbidden           []byte
	weakerNamingField          int
}

func (d *jsonDiff) add(body []byte, scanner, check byte) {
	d.inputs++
	switch {
	case scanner == check:
	case check == 'p':
		d.weaker++
		if d.firstWeaker == nil {
			d.firstWeaker = body
		}
		if bytes.Contains(bytes.ToLower(body), []byte("_method")) {
			d.weakerNamingField++
		}
	case scanner == 'p':
		d.stricter++
		if d.firstStricter == nil {
			d.firstStricter = body
		}
	case verdictStatus(check) == 400 && verdictStatus(scanner) == 403:
		d.toBadRequest++
	case verdictStatus(check) == 403:
		d.toForbidden++
		if d.firstToForbidden == nil {
			d.firstToForbidden = body
		}
	default:
		d.otherReason++
	}
}

func (d jsonDiff) String() string {
	return fmt.Sprintf("%d inputs: passes what the scanner refuses %d (of them naming _method %d), refuses what the scanner passes %d, 400 where the scanner gave 403 %d, 403 where the scanner gave 400 %d, refuses for another reason with the same status %d",
		d.inputs, d.weaker, d.weakerNamingField, d.stricter, d.toBadRequest, d.toForbidden, d.otherReason)
}

// frozenJSONSeeds is the bodies of the recorded corpus, the generator's seeds.
func frozenJSONSeeds() []string {
	seeds := make([]string, len(scannerCorpusVerdicts))
	for i, v := range scannerCorpusVerdicts {
		seeds[i] = v.body
	}
	return seeds
}
