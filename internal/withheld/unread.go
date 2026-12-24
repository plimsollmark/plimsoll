package withheld

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"unicode/utf8"
)

// What the scan does not read (docs/ship-scan.md, "What it does not read"). A part is
// searched as the bytes it holds and nothing is opened or decoded, so a part that is an
// archive, compressed, a picture or encoded text is stated not read, by name. It is known
// by its first HeadBytes bytes alone: never by its name, which is the caller's, and never
// by parsing it. A part of any other kind, or one of these that starts later in the part,
// is searched as plain bytes and not named.

// Reason names why a part was not read, or not read whole.
type Reason string

const (
	ReasonGzip     Reason = "gzip"
	ReasonBzip2    Reason = "bzip2"
	ReasonXZ       Reason = "xz"
	ReasonZstd     Reason = "zstd"
	ReasonLZ4      Reason = "lz4"
	ReasonCompress Reason = "compress"
	ReasonZlib     Reason = "zlib"
	ReasonZip      Reason = "zip"
	Reason7z       Reason = "7z"
	ReasonRar      Reason = "rar"
	ReasonTar      Reason = "tar"
	ReasonPNG      Reason = "png"
	ReasonJPEG     Reason = "jpeg"
	ReasonGIF      Reason = "gif"
	ReasonWebP     Reason = "webp"
	ReasonPDF      Reason = "pdf"

	ReasonBase64    Reason = "base64"
	ReasonPercent   Reason = "percent_codes"
	ReasonBackslash Reason = "backslash_codes"

	// ReasonFileBytes is a file plimsoll-withheld scan read only the first MaxFileBytes of.
	ReasonFileBytes Reason = "file_bytes"
	// ReasonImageFileBytes is a file of an image larger than MaxImageFileBytes.
	ReasonImageFileBytes Reason = "image_file_bytes"

	// What an image's scan states of the image's own parts (image.go).

	// ReasonImageMember is a member of the archive that is neither a layer nor JSON.
	ReasonImageMember Reason = "image_member"
	// ReasonTarMember is a tar member that carries content and is not a regular file.
	ReasonTarMember Reason = "tar_member"
	// ReasonLayerTail is a layer whose tar ends before its data does.
	ReasonLayerTail Reason = "layer_tail"
	// ReasonNoLayer is a layer the manifest lists that the archive does not hold as one.
	ReasonNoLayer Reason = "no_layer"
	// ReasonNoManifest is an archive with no manifest.json that lists its layers.
	ReasonNoManifest Reason = "no_manifest"
)

// MaxFileBytes bounds the bytes plimsoll-withheld scan reads of one file of a folder. A
// file is held in memory whole while it is scanned, and so is its normalized copy: a text
// file of 1 GiB less 268 KB peaked at 2.1 GB (measured 2026-12-23; docs/ship-scan.md,
// "Before an upload").
const MaxFileBytes = 1 << 30

// reasonText says each reason in words a refusal can carry.
var reasonText = map[Reason]string{
	ReasonGzip:           "gzip data, which the scan does not open",
	ReasonBzip2:          "bzip2 data, which the scan does not open",
	ReasonXZ:             "xz data, which the scan does not open",
	ReasonZstd:           "zstd data, which the scan does not open",
	ReasonLZ4:            "lz4 data, which the scan does not open",
	ReasonCompress:       "Unix compress data, which the scan does not open",
	ReasonZlib:           "zlib data, which the scan does not open",
	ReasonZip:            "a zip archive, which the scan does not open",
	Reason7z:             "a 7z archive, which the scan does not open",
	ReasonRar:            "a rar archive, which the scan does not open",
	ReasonTar:            "a tar archive, which the scan does not open",
	ReasonPNG:            "a PNG picture, which the scan does not decode",
	ReasonJPEG:           "a JPEG picture, which the scan does not decode",
	ReasonGIF:            "a GIF picture, which the scan does not decode",
	ReasonWebP:           "a WebP picture, which the scan does not decode",
	ReasonPDF:            "a PDF, whose compressed parts the scan does not open",
	ReasonBase64:         "base64 text, which the scan does not decode",
	ReasonPercent:        "text written as percent codes, which the scan does not decode",
	ReasonBackslash:      "text written as backslash codes, which the scan does not decode",
	ReasonFileBytes:      fmt.Sprintf("the file is larger than the %d GiB the scan reads of one file", MaxFileBytes>>30),
	ReasonImageFileBytes: fmt.Sprintf("a file of the image is larger than the scan's %d MiB", MaxImageFileBytes>>20),
	ReasonImageMember:    "a member of the image that is neither JSON nor a layer the scan opens (a tar, plain or gzip, with the POSIX or GNU mark)",
	ReasonTarMember:      "a tar member that carries content and is not a regular file, which the scan does not read",
	ReasonLayerTail:      "a layer with data after its tar's end mark, which the scan does not read",
	ReasonNoLayer:        "a layer the image's manifest lists, which the archive does not hold as a tar",
	ReasonNoManifest:     "the archive has no manifest.json that lists its image's layers, so a missing one would not be noticed",
}

// Text says the reason in words a refusal can carry.
func (r Reason) Text() string {
	if t, ok := reasonText[r]; ok {
		return t
	}
	return string(r)
}

// NotRead is a part the scan did not read, or did not read whole, and why.
type NotRead struct {
	Where  string
	Reason Reason
}

const (
	// HeadBytes is how much of a part's start is looked at to tell what it is. A tar's mark
	// is the furthest in, at byte 257.
	HeadBytes = 512
	// Base64Run is how many base64 characters in a row, from a part's start, make it base64
	// text: the shortest line the usual encoders write before they wrap it (PEM's 64; the
	// base64 command's is 76), so an unwrapped block and a wrapped one both have it.
	Base64Run = 64
)

// formats are the packed and picture formats known by their first bytes.
var formats = []struct {
	reason Reason
	is     func(head []byte) bool
}{
	{ReasonGzip, starts("\x1f\x8b")},
	{ReasonBzip2, func(h []byte) bool {
		return len(h) >= 10 && string(h[:3]) == "BZh" && h[3] >= '1' && h[3] <= '9' &&
			string(h[4:10]) == "1AY&SY" // its first block; an empty stream has none, and holds nothing
	}},
	{ReasonXZ, starts("\xfd7zXZ\x00")},
	{ReasonZstd, func(h []byte) bool {
		// A stream may begin with a skippable frame, as pzstd's does: any of 16 marks
		// (RFC 8878, section 3.1.2). Docker unpacks a layer that does.
		return len(h) >= 4 && (string(h[:4]) == "\x28\xb5\x2f\xfd" || h[0]&0xf0 == 0x50 && string(h[1:4]) == "\x2a\x4d\x18")
	}},
	{ReasonLZ4, starts("\x04\x22\x4d\x18")},
	{ReasonCompress, starts("\x1f\x9d")},
	{ReasonZlib, func(h []byte) bool {
		if len(h) < 2 || h[0] != 'x' {
			return false
		}
		// "x^" is a zlib header and also how a line of text may start.
		return h[1] == 0x01 || h[1] == 0x9c || h[1] == 0xda || h[1] == '^' && !isText(h)
	}},
	{ReasonZip, starts("PK\x03\x04", "PK\x05\x06")},
	{Reason7z, starts("7z\xbc\xaf\x27\x1c")},
	{ReasonRar, starts("Rar!\x1a\x07")},
	{ReasonTar, tarHead},
	{ReasonPNG, starts("\x89PNG\r\n\x1a\n")},
	{ReasonJPEG, starts("\xff\xd8\xff")},
	{ReasonGIF, starts("GIF87a", "GIF89a")},
	{ReasonWebP, func(h []byte) bool { return len(h) >= 12 && string(h[:4]) == "RIFF" && string(h[8:12]) == "WEBP" }},
	{ReasonPDF, starts("%PDF-")},
}

// tarHead reports whether head starts a tar: the mark POSIX and GNU tar both write. An
// older tar (Unix V7) has none and is not known.
func tarHead(h []byte) bool {
	return len(h) > 262 && string(h[257:262]) == "ustar" && (h[262] == 0 || h[262] == ' ')
}

func starts(marks ...string) func([]byte) bool {
	return func(head []byte) bool {
		for _, m := range marks {
			if bytes.HasPrefix(head, []byte(m)) {
				return true
			}
		}
		return false
	}
}

// formatOf is the format head starts with, or "".
func formatOf(head []byte) Reason {
	for _, f := range formats {
		if f.is(head) {
			return f.reason
		}
	}
	return ""
}

// notRead is why data, a whole file, is not read, or "" when it is searched as the plain
// bytes it is. It looks at the first HeadBytes bytes alone.
func notRead(data []byte) Reason {
	head := data[:min(len(data), HeadBytes)]
	if r := formatOf(head); r != "" {
		return r
	}
	// Encoded text may follow a byte-order mark or blank space.
	head = bytes.TrimLeft(bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")), " \t\r\n")
	switch {
	case startsBase64(head):
		return ReasonBase64
	case code(head, '%', "", 2) && code(head[3:], '%', "", 2):
		return ReasonPercent
	case code(head, '\\', "x", 2) && code(head[4:], '\\', "x", 2),
		code(head, '\\', "u", 4) && code(head[6:], '\\', "u", 4):
		return ReasonBackslash
	}
	return ""
}

// startsBase64 reports whether head starts as base64 text: a data URL that says so, a run
// of Base64Run base64 characters holding letters of both cases (a run of one case is a
// digest in hex or a word), or 16 characters that decode to the start of a format above,
// which a short packed file written as base64 is.
func startsBase64(head []byte) bool {
	if len(head) >= 5 && bytes.EqualFold(head[:5], []byte("data:")) {
		meta, _, ok := bytes.Cut(head, []byte(","))
		return ok && len(meta) >= 7 && bytes.EqualFold(meta[len(meta)-7:], []byte(";base64"))
	}
	n, upper, lower := 0, false, false
	for n < len(head) && n < Base64Run && (word(head[n]) || bytes.IndexByte([]byte("+/-_"), head[n]) >= 0) {
		upper = upper || head[n] >= 'A' && head[n] <= 'Z'
		lower = lower || head[n] >= 'a' && head[n] <= 'z'
		n++
	}
	if n == Base64Run && upper && lower {
		return true
	}
	if n < 16 {
		return false
	}
	var first [12]byte
	for _, alphabet := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		if k, err := alphabet.Decode(first[:], head[:16]); err == nil && formatOf(first[:k]) != "" {
			return true
		}
	}
	return false
}

// code reports whether b starts with one escape code: mark, then kind, then digits hex
// digits.
func code(b []byte, mark byte, kind string, digits int) bool {
	n := 1 + len(kind)
	if len(b) < n+digits || b[0] != mark || string(b[1:n]) != kind {
		return false
	}
	for _, c := range b[n : n+digits] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// isText reports whether head, the start of a file, reads as text: UTF-8 (its last
// character may be cut) with no control character but blank space.
func isText(head []byte) bool {
	for i := 0; i < len(head); {
		r, n := utf8.DecodeRune(head[i:])
		if r == utf8.RuneError && n == 1 && utf8.FullRune(head[i:]) || r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != '\f' {
			return false
		}
		i += n
	}
	return true
}
