package withheld

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	simPy  = "import numpy as np\n\ndef step(state, u, dt):\n    return state + dt * (u - 0.3 * state)\n"
	seedNo = "731904"
	// simPy compressed by Python 3's bz2 and lzma modules and by the zstd command, which Go
	// has no writer for.
	simPyBz2 = "QlpoOTFBWSZTWXsEZpYAABpZgEAQQH9IECcj3iAgAEECmNJhpNDJmoU0aANAAB4q6DhNNLfastmjqWX9LRDGnB+l7c4DcwMck0X6k5AnZNh8jNEGJZlgXiUoQnav4u5IpwoSD2CM0sA="
	simPyXz  = "/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4ABVAE5dADSbSme4Ujxz6pqAyg1MRxIGFIfi/bwHoBmk5G+eM/QiywWfCgZjUkBtPD82y8+pQpjYUHliVkOk1RDExfSpTde2WKsXqq2wvBW3SDYyoAAAAIeD9QDJx+BNAAFqVsfCnD0ftvN9AQAAAAAEWVo="
	simPyZst = "KLUv/SRWNQIAssQOEaDtoEll2cUYVV993MI8VTGiG8SROS+n4OK9Pv4nabP8/02h1wk94VY9QeSeZ7x24/tUr9HR95YwuhYCAHZOuL7mHr3wtQI="
)

func unb64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// base64Lines is data as the base64 command writes it: wrapped at 76 columns.
func base64Lines(data []byte) string {
	return wrap(base64.StdEncoding.EncodeToString(data), 76, "\n") + "\n"
}

// wrap breaks s into lines of n characters joined by sep, as the base64 command (76
// columns) and PEM (64) write it.
func wrap(s string, n int, sep string) string {
	var lines []string
	for len(s) > n {
		lines, s = append(lines, s[:n]), s[n:]
	}
	return strings.Join(append(lines, s), sep)
}

type member struct{ name, content string }

func tarOf(ms ...member) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range ms {
		if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.content)), Typeflag: tar.TypeReg}); err != nil {
			panic(err)
		}
		if _, err := io.WriteString(w, m.content); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// gnuTarOf is one member as GNU tar writes it by default: "ustar", two spaces, a zero.
func gnuTarOf(m member) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.content)), Typeflag: tar.TypeReg, Format: tar.FormatGNU}); err != nil {
		panic(err)
	}
	if _, err := io.WriteString(w, m.content); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	if string(b.Bytes()[257:265]) != "ustar  \x00" {
		panic("not GNU tar's mark")
	}
	return b.Bytes()
}

func gzipOf(data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(data)
	w.Close()
	return b.Bytes()
}

// zlibOf is data as Python's zlib.compress writes it at level (-1, its default, is 6):
// the header 78 9c at the default, 78 01 at 1, 78 da at 9.
func zlibOf(data []byte, level int) []byte {
	var b bytes.Buffer
	w, err := zlib.NewWriterLevel(&b, level)
	if err != nil {
		panic(err)
	}
	w.Write(data)
	w.Close()
	return b.Bytes()
}

// zipOf is a zip from Go's writer, which puts each member's sizes in a data
// descriptor after it, as streaming writers do.
func zipOf(method uint16, ms ...member) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, m := range ms {
		f, err := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: method})
		if err != nil {
			panic(err)
		}
		io.WriteString(f, m.content)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// corpus is ordinary text: the module's own Go source and documents, as written.
func corpus(t testing.TB) [][]byte {
	t.Helper()
	var out [][]byte
	for _, pattern := range []string{"../../*.md", "../../docs/*.md", "../../sandbox/*.go", "../../internal/*/*.go", "../../cmd/*/*.go", "../../docs/trainers/*.html"} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		}
	}
	if len(out) < 50 {
		t.Fatalf("the corpus has %d files; run from the package directory", len(out))
	}
	return out
}

// ordinaryText is n bytes of this package's own source, repeated.
func ordinaryText(n int) []byte {
	src, err := os.ReadFile("withheld.go")
	if err != nil {
		panic(err)
	}
	return bytes.Repeat(src, n/len(src)+1)[:n]
}

func simSet(t testing.TB) *Set {
	return setOf(t, ModeRefuse, nil, file(simPy, "harness/sim.py", ""), value(seedNo, "seeds.txt:3", ""))
}

func scanOne(t testing.TB, s *Set, data string) Result {
	t.Helper()
	res, err := s.Scan(context.Background(), []Part{
		{Where: "files[0].path", Data: []byte("lib/data")},
		{Where: "files[0].content", Data: []byte(data), Whole: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// backslashed is data with every byte written as a code.
func backslashed(data string) string {
	var b strings.Builder
	for i := range len(data) {
		fmt.Fprintf(&b, `\x%02x`, data[i])
	}
	return b.String()
}

func percented(data string) string {
	var b strings.Builder
	for i := range len(data) {
		fmt.Fprintf(&b, "%%%02X", data[i])
	}
	return b.String()
}

// packed is the withheld file and seed in every form the scan names and does not open.
func packed() []struct {
	name, data string
	reason     Reason
} {
	m := member{"sim.py", simPy}
	seeds := member{"seeds.txt", "100001\n" + seedNo + "\n"}
	b64 := base64.StdEncoding.EncodeToString
	long := simPy + "# seed " + seedNo + "\n"
	return []struct {
		name, data string
		reason     Reason
	}{
		{"gzip", string(gzipOf([]byte(long))), ReasonGzip},
		{"a .tar.gz", string(gzipOf(tarOf(m, seeds))), ReasonGzip},
		{"bzip2", string(unb64(simPyBz2)), ReasonBzip2},
		{"xz", string(unb64(simPyXz)), ReasonXZ},
		{"zstd", string(unb64(simPyZst)), ReasonZstd},
		{"zstd as pzstd writes it", "\x50\x2a\x4d\x18\x04\x00\x00\x00\x53\x00\x00\x00" + string(unb64(simPyZst)), ReasonZstd},
		{"zstd after the last skippable mark", "\x5f\x2a\x4d\x18\x00\x00\x00\x00" + string(unb64(simPyZst)), ReasonZstd},
		{"lz4", "\x04\x22\x4d\x18\x64\x40\xa7", ReasonLZ4},
		{"Unix compress", "\x1f\x9d\x90\x69", ReasonCompress},
		{"zlib, fastest", string(zlibOf([]byte(long), 1)), ReasonZlib},
		{"zlib, level 2", string(zlibOf([]byte(long), 2)), ReasonZlib},
		{"zlib, default", string(zlibOf([]byte(long), -1)), ReasonZlib},
		{"zlib, best", string(zlibOf([]byte(long), 9)), ReasonZlib},
		{"a deflated zip", string(zipOf(zip.Deflate, m, seeds)), ReasonZip},
		{"an empty zip", string(zipOf(zip.Deflate)), ReasonZip},
		{"7z", "7z\xbc\xaf\x27\x1c\x00\x04", Reason7z},
		{"rar 5", "Rar!\x1a\x07\x01\x00", ReasonRar},
		{"rar 4", "Rar!\x1a\x07\x00\xcf", ReasonRar},
		{"tar", string(tarOf(member{"a.txt", "nothing held\n"})), ReasonTar},
		{"tar with GNU tar's own mark", string(gnuTarOf(m)), ReasonTar},
		{"PNG", "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR", ReasonPNG},
		{"JPEG", "\xff\xd8\xff\xe0\x00\x10JFIF", ReasonJPEG},
		{"GIF", "GIF89a\x01\x00", ReasonGIF},
		{"WebP", "RIFF\x24\x00\x00\x00WEBPVP8 ", ReasonWebP},
		{"PDF", "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", ReasonPDF},
		{"base64", b64([]byte(long)), ReasonBase64},
		{"base64, wrapped at 76", base64Lines([]byte(long)), ReasonBase64},
		{"base64, wrapped at 64 as PEM is", wrap(b64([]byte(long)), 64, "\n"), ReasonBase64},
		{"base64 for URLs", base64.RawURLEncoding.EncodeToString([]byte(long)), ReasonBase64},
		{"base64 after a byte-order mark and a blank line", "\ufeff\r\n" + b64([]byte(long)), ReasonBase64},
		{"base64 of a short gzip", b64(gzipOf([]byte(seedNo)))[:40], ReasonBase64},
		{"base64 for URLs of a short gzip", "H4sIAKCmSmkC_zM3NrQ0MOECAMXosBwHAAAA", ReasonBase64}, // Python's, which states no system: 0xff, so a _
		{"base64 for URLs of a short zstd", "KLUv_QRYOQAANzMxOTA0Cq1nPj0=", ReasonBase64},
		{"base64 of a .tar.gz", base64Lines(gzipOf(tarOf(m))), ReasonBase64},
		{"a data URL", "data:text/plain;base64," + b64([]byte(seedNo)), ReasonBase64},
		{"a data URL with a parameter", "DATA:text/x-python;charset=utf-8;base64," + b64([]byte(seedNo)), ReasonBase64},
		{"percent codes", percented(seedNo), ReasonPercent},
		{"backslash x codes", backslashed(seedNo), ReasonBackslash},
		{"backslash u codes", `\u0037\u0033\u0031\u0039\u0030\u0034`, ReasonBackslash},
	}
}

// Each form the scan once opened, and its kin, is one the scan names and does not open: the
// withheld file inside it is not found, and the part is stated not read by name.
func TestPackedAndEncodedPartsAreStatedNotRead(t *testing.T) {
	s := simSet(t)
	seen := map[Reason]bool{}
	for _, tc := range packed() {
		seen[tc.reason] = true
		res := scanOne(t, s, tc.data)
		if want := []NotRead{{Where: "files[0].content", Reason: tc.reason}}; !slices.Equal(res.NotRead, want) || len(res.Found) != 0 || res.Verdict() != VerdictNotRead {
			t.Errorf("%s: %s, found %v, not read %v; want %s, nothing found, %v", tc.name, res.Verdict(), labels(res.Found), res.NotRead, VerdictNotRead, want)
		}
	}
	for r := range reasonText {
		switch r {
		case ReasonFileBytes, ReasonImageFileBytes, ReasonImageMember, ReasonTarMember, ReasonLayerTail, ReasonNoLayer, ReasonNoManifest:
			continue // a size and an image's own parts: image_test.go, the command's tests
		}
		if !seen[r] {
			t.Errorf("no case has reason %s", r)
		}
	}
}

// The scan's other two answers: a value and a file as they are written are found, whatever
// else is not read, and a call with neither says not found, in what was read.
func TestExactValuesAndFilesAreFound(t *testing.T) {
	s := simSet(t)
	clean := "print('hello')\n"
	for _, tc := range []struct {
		name, data string
		found      []string
		verdict    Verdict
		notRead    int
	}{
		{"the file as it is", simPy, []string{"harness/sim.py"}, VerdictFound, 0},
		{"the value in code", "seed = " + seedNo + "\n", []string{"seeds.txt:3"}, VerdictFound, 0},
		{"the value written plainly in a tar", string(tarOf(member{"s.txt", "seed " + seedNo + "\n"})), []string{"seeds.txt:3"}, VerdictFound, 1},
		{"a clean file", clean, nil, VerdictNotFound, 0},
		{"a clean gzip", string(gzipOf([]byte(clean))), nil, VerdictNotRead, 1},
	} {
		res := scanOne(t, s, tc.data)
		if !reflect.DeepEqual(labels(res.Found), tc.found) || res.Verdict() != tc.verdict || len(res.NotRead) != tc.notRead {
			t.Errorf("%s: %s, found %v, not read %v; want %s, %v and %d parts not read", tc.name, res.Verdict(), labels(res.Found), res.NotRead, tc.verdict, tc.found, tc.notRead)
		}
	}
	// An archive withheld as a file is found as that file, though it is not opened.
	z := string(zipOf(zip.Deflate, member{"sim.py", simPy}))
	res := scanOne(t, setOf(t, ModeRefuse, nil, map[string]any{"kind": "file", "sha256": hexOf([]byte(z)), "label": "harness.zip"}), z)
	if !slices.Equal(labels(res.Found), []string{"harness.zip"}) || res.Verdict() != VerdictFound || len(res.NotRead) != 1 {
		t.Errorf("a withheld zip shipped as it is: %s, found %v, not read %v", res.Verdict(), labels(res.Found), res.NotRead)
	}
}

// What is searched as the plain bytes it is, and so not named: text of every ordinary kind,
// and each packed or encoded form that starts later than the part's start
// (docs/ship-scan.md states these).
func TestPlainBytesAreNotNamed(t *testing.T) {
	s := simSet(t)
	gz := gzipOf([]byte(simPy))
	hex := strings.Repeat("0123456789abcdef", 8)
	for name, data := range map[string]string{
		"empty":                       "",
		"hex digest":                  hex,
		"upper-case hex":              strings.ToUpper(hex),
		"a long word":                 strings.Repeat("a", 200),
		"63 base64 characters":        strings.Repeat("aB3", 21) + "\n",
		"a line of text after x^":     "x^2 + y^2 = r^2\n",
		"PK in text":                  "PK is a primary key\n",
		"BZh in text":                 "BZh9 is how a bzip2 file starts\n",
		"a camel-case name":           "TheQuickBrownFoxJumpsOverTheLazyDog = 1\n",
		"one percent code":            "%20off today\n",
		"one backslash code":          `\x41 is the letter A`,
		"a Windows path":              `\\server\share\x`,
		"a data URL not in base64":    "data:text/plain,hello",
		"base64 inside code":          "blob = \"" + base64.StdEncoding.EncodeToString(gz) + "\"\n",
		"gzip after other bytes":      "#!/bin/sh\nexit 0\n" + string(gz),
		"a URL with codes in a query": "https://example.com/?q=" + url.QueryEscape("a&b"),
	} {
		if res := scanOne(t, s, data); res.Verdict() != VerdictNotFound {
			t.Errorf("%s: %s, %v", name, res.Verdict(), res.NotRead)
		}
	}
	// A part that is not a file (a path, a build step) is never named.
	res, err := s.Scan(context.Background(), []Part{{Where: "steps[0]", Data: gz}})
	if err != nil || res.Verdict() != VerdictNotFound {
		t.Errorf("a step: %s, %v, %v", res.Verdict(), res.NotRead, err)
	}
}

// Only the first HeadBytes bytes decide what a part is, so naming it costs the same
// whatever it holds after them.
func TestOnlyTheHeadIsLookedAt(t *testing.T) {
	for _, tc := range packed() {
		if len(tc.data) > HeadBytes {
			if got := notRead([]byte(tc.data[:HeadBytes])); got != tc.reason {
				t.Errorf("%s: its first %d bytes read as %q", tc.name, HeadBytes, got)
			}
		}
		if got := notRead([]byte(tc.data + strings.Repeat("\x00 text", 100))); got != tc.reason {
			t.Errorf("%s: with other bytes after it reads as %q", tc.name, got)
		}
	}
	for n := range HeadBytes + 1 { // no head, however short, reads past its end
		for _, tc := range packed() {
			notRead([]byte(tc.data[:min(n, len(tc.data))]))
		}
	}
}

// No ordinary file reads as packed: the module's own source, documents and lessons.
func TestOrdinaryFilesAreRead(t *testing.T) {
	n := 0
	for _, doc := range corpus(t) {
		n++
		if r := notRead(doc); r != "" {
			t.Errorf("a file starting %.40q is stated not read (%s)", doc, r)
		}
	}
	t.Logf("%d files", n)
}

// A gzip file with a name longer than its header usually holds, and a tar whose member has
// a type no reader knows, are named by their starts like any other: no field after the
// mark changes the answer.
func TestUnusualHeadersAreStatedNotRead(t *testing.T) {
	s := simSet(t)
	var long bytes.Buffer
	w := gzip.NewWriter(&long)
	w.Name = strings.Repeat("n", 600)
	if _, err := w.Write([]byte(simPy)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if res := scanOne(t, s, long.String()); res.Verdict() != VerdictNotRead || res.NotRead[0].Reason != ReasonGzip {
		t.Errorf("gzip with a 600-byte name: %s %v", res.Verdict(), res.NotRead)
	}
	for _, typ := range []byte("07ZAS9") {
		b := tarOf(member{"sim.py", simPy})
		b[156] = typ
		if res := scanOne(t, s, string(b)); res.Verdict() != VerdictNotRead || res.NotRead[0].Reason != ReasonTar {
			t.Errorf("tar with member type %c: %s %v", typ, res.Verdict(), res.NotRead)
		}
		if res := scanOne(t, s, string(gzipOf(b))); res.Verdict() != VerdictNotRead || res.NotRead[0].Reason != ReasonGzip {
			t.Errorf("tar.gz with member type %c: %s %v", typ, res.Verdict(), res.NotRead)
		}
	}
}

// bitWriter writes a DEFLATE stream's bits, lowest first.
type bitWriter struct {
	out []byte
	acc uint64
	n   uint
}

func (w *bitWriter) put(v uint64, n uint) {
	w.acc |= v << w.n
	for w.n += n; w.n >= 8; w.n -= 8 {
		w.out = append(w.out, byte(w.acc))
		w.acc >>= 8
	}
}

// emptyStored is n bytes of stored DEFLATE blocks that each hold nothing.
func emptyStored(n int) []byte { return bytes.Repeat([]byte{0, 0, 0, 0xff, 0xff}, n/5) }

// emptyDynamic is about n bytes of DEFLATE blocks that each state their own codes and hold
// nothing.
func emptyDynamic(n int) []byte {
	w := &bitWriter{}
	for len(w.out) < n || w.n%8 != 0 {
		w.put(2<<1, 3) // not the last block, its own codes
		w.put(14<<10, 14)
		for _, symbol := range []int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1} {
			if symbol == 18 || symbol == 1 {
				w.put(1, 3)
			} else {
				w.put(0, 3)
			}
		}
		w.put(1, 1)
		w.put(138-11, 7)
		w.put(1, 1)
		w.put(118-11, 7)
		w.put(0, 3) // two code lengths of 1, then the block's end
	}
	return w.out
}

// zipNaming is a zip whose directory names one member n times.
func zipNaming(n int, body []byte) []byte {
	le := binary.LittleEndian
	h := make([]byte, 30, 30+len(body)+46*n+22)
	copy(h, "PK\x03\x04")
	le.PutUint16(h[4:], 20)
	le.PutUint16(h[8:], 8)
	le.PutUint32(h[18:], uint32(len(body)))
	b := append(h, body...)
	for range n {
		c := make([]byte, 46)
		copy(c, "PK\x01\x02")
		le.PutUint16(c[10:], 8)
		le.PutUint32(c[20:], uint32(len(body)))
		b = append(b, c...)
	}
	e := make([]byte, 22)
	copy(e, "PK\x05\x06")
	le.PutUint16(e[10:], uint16(n))
	le.PutUint32(e[12:], uint32(46*n))
	le.PutUint32(e[16:], uint32(30+len(body)))
	return append(b, e...)
}

// gzipNaming is n gzip headers, each skipping to one shared body.
func gzipNaming(n int, body []byte) []byte {
	b := make([]byte, 0, 12*n+len(body))
	for i := range n {
		skip := 12 * (n - i - 1)
		b = append(b, 0x1f, 0x8b, 8, 4, 0, 0, 0, 0, 0, 3, byte(skip), byte(skip>>8))
	}
	return append(b, body...)
}

// allLengths is a set of a value of every length a value may have, so no span of runs is
// skipped for its length: the set a scan costs most under.
func allLengths(t testing.TB) *Set {
	entries := []map[string]any{file("withheld file\n", "f", "")}
	for n := MinValueBytes; n <= MaxValueBytes; n++ {
		entries = append(entries, value(strings.Repeat("q", n), fmt.Sprintf("q%d", n), ""))
	}
	return setOf(t, ModeAudit, nil, entries...)
}

// maxCallBytes is the most a call carries: a project's files (sandbox.MaxProjectBytes,
// 4 MiB), its steps (MaxProjectSteps of MaxProjectStepBytes, 20 of 16 KiB) and its artifact
// paths (MaxProjectArtifacts of MaxProjectPathBytes, 100 of 1 KiB). A cell carries less.
const maxCallBytes = 4<<20 + 20*16<<10 + 100*1<<10

// largeInputs are inputs of about a call's size limit: archives whose directories and
// headers ask a reader for far more work than their size, as base64, which is how a call
// carries bytes that are not text, and the texts the search for values costs most on.
func largeInputs() []struct {
	name, data string
	reason     Reason
} {
	b64 := base64.StdEncoding.EncodeToString
	return []struct {
		name, data string
		reason     Reason
	}{
		{"zip, 20,000 names of one 2 MiB member", b64(zipNaming(20000, emptyStored(2<<20))), ReasonBase64},
		{"zip, 34,000 names of one 1.7 MB member", b64(zipNaming(34000, emptyDynamic(1700000))), ReasonBase64},
		{"gzip, 5,400 headers over one 3 MiB body", b64(gzipNaming(5400, emptyStored(3<<20))), ReasonBase64},
		{"rar, 220,000 marks", b64(append(bytes.Repeat([]byte("Rar!\x1a\x07\x00\x01\x01\x73\x00\x00\xff\xff"), 220000), make([]byte, 64<<10)...)), ReasonBase64},
		{"text of one-letter words", strings.Repeat("a.", maxCallBytes/2), ""},
		{"base64 of one-letter words", b64([]byte(strings.Repeat("a.", maxCallBytes*3/8))), ReasonBase64},
		{"ordinary source", string(ordinaryText(maxCallBytes)), ""},
	}
}

// Every input of a call's size is scanned in the time its length costs as plain bytes, and
// each archive among them is stated not read. scanLimit is many times the slowest measured
// (about a second: docs/ship-scan.md, "What it reads and when"), so a slow machine passes.
func TestLargeInputsAreScannedInBoundedTime(t *testing.T) {
	const scanLimit = time.Minute // about 1 s; 6 s under the race detector
	s := allLengths(t)
	for _, tc := range largeInputs() {
		if len(tc.data) > maxCallBytes {
			t.Fatalf("%s: %d bytes, more than a call carries", tc.name, len(tc.data))
		}
		ctx, stop := context.WithTimeout(context.Background(), scanLimit)
		at := time.Now()
		res, err := s.Scan(ctx, []Part{{Where: "files[0].content", Data: []byte(tc.data), Whole: true}})
		took := time.Since(at)
		stop()
		if err != nil {
			t.Errorf("%s: %v after %v", tc.name, err, took)
			continue
		}
		var want []NotRead
		if tc.reason != "" {
			want = []NotRead{{Where: "files[0].content", Reason: tc.reason}}
		}
		if !slices.Equal(res.NotRead, want) || len(res.Found) != 0 {
			t.Errorf("%s: found %v, not read %v, want %v", tc.name, labels(res.Found), res.NotRead, want)
		}
		hashes, err := s.scanValues(context.Background(), []byte(tc.data), func(int) {})
		if limit := MaxValueRuns * Runs([]byte(tc.data)); err != nil || hashes > limit {
			t.Errorf("%s: %d hashes, over the bound %d (%v)", tc.name, hashes, limit, err)
		}
		t.Logf("%s: %d bytes, %v, %d hashes", tc.name, len(tc.data), took, hashes)
	}
}

func BenchmarkScanLargeInputs(b *testing.B) {
	s := allLengths(b)
	for _, tc := range largeInputs() {
		b.Run(tc.name, func(b *testing.B) {
			parts := []Part{{Where: "files[0].content", Data: []byte(tc.data), Whole: true}}
			b.SetBytes(int64(len(tc.data)))
			for b.Loop() {
				if _, err := s.Scan(context.Background(), parts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// A scan ends soon after its context does, inside one long file too, so a caller that has
// gone gives its place back.
func TestScanStopsInsideAFile(t *testing.T) {
	s := allLengths(t)
	data := []byte(strings.Repeat("a.", 32<<20/2))
	ctx := &endsAfter{Context: context.Background(), looks: 3}
	if _, err := s.Scan(ctx, []Part{{Where: "f", Data: data, Whole: true}}); err == nil {
		t.Fatal("the scan read the file to its end")
	}
	if ctx.looks != -1 {
		t.Fatalf("the scan looked at its context %d times after it ended", -1-ctx.looks)
	}
}

// endsAfter is a context that ends at its looks-th look.
type endsAfter struct {
	context.Context
	looks int
}

func (c *endsAfter) Err() error {
	if c.looks--; c.looks < 0 {
		return context.Canceled
	}
	return nil
}
