package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"
)

// Method and path override. The broker checks each call's method and path against the
// grant's routes, but common web frameworks act on a method or path named somewhere
// else in the request: a header (X-HTTP-Method-Override, which Symfony reads on every
// POST, Rack, ASP.NET Core and Express read when their override is on; X-Original-URL,
// which IIS URL Rewrite sets and Symfony read until 2018) or a body field (_method,
// which Laravel and Express take from a JSON body). A grant of only a create route would
// then let the guest delete, and the trace would still name the create route. The broker
// refuses the headers at profile load and never forwards one from the guest, and refuses
// a JSON body whose top level names _method. It does not read a form or multipart body:
// one is forwarded unread on a route an operator opened for it
// (TestBrokerForwardsFormAndUploadBodiesUnread). The operator's account:
// docs/capability-grants.md, "Method and path override".

// overrideHeaders is every request header a framework or server in use reads as the
// request's method or its path, lowercase. A grant may neither pass nor set one
// (passHeaderRefused), so no such header reaches the API from the broker: the broker's
// own headers are Accept, Content-Type and the credential, and the guest's reach the
// API only through PassHeaders.
var overrideHeaders = map[string]string{
	// Method: Symfony's Request::getMethod, Rack::MethodOverride, ASP.NET Core's
	// HttpMethodOverrideMiddleware, Express method-override (default getter), Google APIs.
	"x-http-method-override": "method",
	// Method: SharePoint's REST service and OData clients tunnel MERGE, PUT and DELETE in it.
	"x-http-method": "method",
	// Method: the third name the OWASP testing guide lists for method overriding.
	"x-method-override": "method",
	// Path: IIS URL Rewrite sets it; Symfony read it until CVE-2018-14773, Zend Framework too.
	"x-original-url": "path",
	// Path: the same family (IIS, older Symfony and Zend); removed for the same reason.
	"x-rewrite-url": "path",
}

// overrideHeaderKind reports whether name is an override header and which: "method" or
// "path". Matched without regard to case, as HTTP field names are, and with "_" read as
// "-" (hunt-security-15): a CGI-style server (PHP's, and the Ruby servers that build a
// Rack environment) turns X_HTTP_METHOD_OVERRIDE and X-HTTP-Method-Override alike into
// HTTP_X_HTTP_METHOD_OVERRIDE, the variable Symfony and Rack read.
func overrideHeaderKind(name string) (string, bool) {
	kind, ok := overrideHeaders[strings.ReplaceAll(strings.ToLower(name), "_", "-")]
	return kind, ok
}

// overrideField is the body field the frameworks read as the request's method. It is
// the only one in real use: Laravel, Symfony, Rack (Rails, Sinatra), CakePHP and the
// Express method-override README's body getter all name it _method.
const overrideField = "_method"

// isOverrideName reports whether a decoded top-level JSON key is the override field,
// compared without regard to ASCII case (no JSON reader measured ignores case, so this
// refuses more than any reads).
func isOverrideName(name string) bool {
	return len(name) == len(overrideField) && asciiKey(name) && strings.EqualFold(name, overrideField)
}

// holdsJSONMark is the broker's one rule for what is JSON: lowercase text that holds
// "/json" or "+json", the test Laravel's isJson makes of a whole Content-Type header.
// Asked of a media type with no parameters, it says whether the broker reads the body as
// JSON; asked of the whole header the broker sends, it says whether such a framework
// would (requestContentType refuses a header on which the two differ). The rule was
// written in both places until 2026-11-20 (hunt-quality-66).
func holdsJSONMark(lower string) bool {
	return strings.Contains(lower, "/json") || strings.Contains(lower, "+json")
}

// isJSONContentType reports whether a Content-Type the broker built is a JSON type (the
// broker builds every type it sends, so an unparsable one never leaves it).
func isJSONContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && holdsJSONMark(mediaType)
}

// Refusals the override check makes. Each is the broker's own answer, made on a JSON body
// read whole before the request is built, on every route: it is counted as a denied call
// in the trace, with no call row, the route's cap is not charged, and the API receives
// nothing of the request (its headers included: an API's handler can act on them before it
// reads a body).
var (
	errOverrideField = errors.New("host api request names a method override field (_method), which the route check cannot see")
	errBodyNotJSON   = errors.New("host api request body is sent as JSON and is not JSON")
	// errKeyNotPlain refuses a top-level key that holds an escaped control character
	// (U+0000 to U+001F, the characters JSON requires be escaped) or an escaped half of a
	// surrogate pair with no other half (hunt-security-19). The broker forwards the
	// guest's bytes as written, so the API's parser reads each key itself, and parsers
	// differ on such a key: one may cut it at a NUL or drop a lone surrogate, Go's puts
	// U+FFFD for the surrogate, PHP's refuses the body. "_method" followed by an escaped
	// NUL is not the field to the broker and could be to such a parser. No honest client
	// is known to write either kind of key, so the broker refuses them rather than model
	// each parser.
	errKeyNotPlain = errors.New("host api request body has a top-level JSON key with an escaped control character or an unpaired surrogate, which JSON parsers read differently")
)

// overrideRefusal is the broker answer for one of the errors above.
func overrideRefusal(err error) brokerResponse {
	if errors.Is(err, errOverrideField) {
		return brokerError(http.StatusForbidden, err.Error())
	}
	return brokerError(http.StatusBadRequest, err.Error())
}

// utf8BOM is the byte order mark a JSON parser may skip (Express's body-parser decodes
// through iconv-lite, which drops it), so the broker skips it too before it reads, and
// sends the body as written: Express reads the rest, which is what the broker read, and
// PHP's json_decode answers null for the whole body.
var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// checkBufferedBody refuses a JSON body the broker holds whole when a top-level object
// in it names the override field. JSON is read by encoding/json (every value; a body that
// is not JSON is refused, so a parser that is looser than Go's cannot find a field Go
// missed). A body of any other type is not read.
func checkBufferedBody(contentType string, body []byte) error {
	if isJSONContentType(contentType) {
		return checkJSONBody(body)
	}
	return nil
}

// checkJSONBody is the broker's one rule for a body sent as JSON, read whole: the body
// must be valid UTF-8, past an optional byte order mark it must be a sequence of JSON
// values (encoding/json's grammar and its nesting limit of 10000) with white space
// between two, and no top-level object of the sequence may have a key that is the
// override field (errOverrideField) or that is not plain (errKeyNotPlain). Every value
// is read, not the first alone: a framework that reads the body as a sequence (JSON
// Lines, which the broker sends as JSON) must find no field the broker missed, and text
// after the first value is not JSON. A body that is not JSON is refused as such before
// any key of the value that holds the fault is read. Every key of a top-level object is
// checked, a duplicate included; a key nested deeper is no override in any framework
// read, and passes. A body of only white space, or only a byte order mark, holds no
// value and so no key, and passes, as the byte-at-a-time check the rule replaced
// answered (its recorded verdicts include such bodies); the API answers it.
//
// Two decoders read the body, each once: values reads each top-level value whole, which
// is what judges it JSON (with the nesting limit counted from the top), and keys then
// reads the same value again, an object's keys as tokens. A decoder per top-level object
// cost about 290 bytes allocated per byte of a body of empty objects
// (TestJSONCheckCostOfManyValues).
func checkJSONBody(body []byte) error {
	if !utf8.Valid(body) {
		return errBodyNotJSON // Go's decoder would read it, putting U+FFFD for the bad bytes
	}
	body = bytes.TrimPrefix(body, utf8BOM)
	values := json.NewDecoder(bytes.NewReader(body))
	keys := json.NewDecoder(bytes.NewReader(body))
	for {
		var skip skipJSON
		err := values.Decode(&skip)
		if err == io.EOF {
			return nil // the end, after white space only
		}
		if err != nil {
			return errBodyNotJSON
		}
		end := values.InputOffset()
		// The decoder reads {}{} as two values; JSON Lines and the other sequence formats
		// put white space between them, so the broker requires it.
		if int(end) < len(body) && !jsonSpace(body[end]) {
			return errBodyNotJSON
		}
		if err := checkTopLevelKeys(keys, body); err != nil {
			return err
		}
		if keys.InputOffset() != end { // the two decoders read the same value; fail closed if not
			return errBodyNotJSON
		}
	}
}

// jsonWhiteSpace is the white space JSON allows between tokens (RFC 8259, section 2).
const jsonWhiteSpace = " \t\r\n"

func jsonSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// skipJSON takes any JSON value and keeps nothing of it: encoding/json hands an
// Unmarshaler the value's bytes in its own buffer, so decoding into one validates the
// value without copying it.
type skipJSON struct{}

func (*skipJSON) UnmarshalJSON([]byte) error { return nil }

// checkTopLevelKeys reads the next top-level value of body from keys, a decoder over
// body that is one value behind the decoder that has judged that value JSON, and, when
// the value is an object, reads its keys in order and refuses the first that is not
// plain or that is the override field. Any other value is read and passes.
func checkTopLevelKeys(keys *json.Decoder, body []byte) error {
	at := int(keys.InputOffset())
	for at < len(body) && jsonSpace(body[at]) {
		at++
	}
	var skip skipJSON
	if at == len(body) || body[at] != '{' {
		if keys.Decode(&skip) != nil {
			return errBodyNotJSON
		}
		return nil
	}
	if _, err := keys.Token(); err != nil { // the "{"
		return errBodyNotJSON
	}
	for keys.More() {
		before := keys.InputOffset()
		keyTok, err := keys.Token()
		if err != nil {
			return errBodyNotJSON
		}
		// The key as written: what follows the previous value (white space, a comma, white
		// space), then the quoted key the decoder has just read.
		if !plainJSONKey(bytes.TrimLeft(body[before:keys.InputOffset()], jsonWhiteSpace+",")) {
			return errKeyNotPlain
		}
		if key, _ := keyTok.(string); isOverrideName(key) {
			return errOverrideField
		}
		if err := keys.Decode(&skip); err != nil {
			return errBodyNotJSON
		}
	}
	if _, err := keys.Token(); err != nil { // the "}"
		return errBodyNotJSON
	}
	return nil
}

// plainJSONKey reports whether quoted, a JSON string as written (quotes included) that
// encoding/json has accepted, holds no escaped control character and no escaped
// surrogate outside a high-then-low pair (errKeyNotPlain).
func plainJSONKey(quoted []byte) bool {
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return false
	}
	s := quoted[1 : len(quoted)-1]
	hex4 := func(i int) (rune, bool) { // the four hex digits of an escape at s[i:]
		if i+4 > len(s) {
			return 0, false
		}
		var v rune
		for _, c := range s[i : i+4] {
			d, ok := hexValue(c)
			if !ok {
				return 0, false
			}
			v = v<<4 | d
		}
		return v, true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		i++
		if i >= len(s) {
			return false
		}
		switch s[i] {
		case 'b', 'f', 'n', 'r', 't':
			return false
		case 'u':
			v, ok := hex4(i + 1)
			i += 4
			switch {
			case !ok, v < 0x20, v >= 0xdc00 && v <= 0xdfff:
				return false
			case v >= 0xd800 && v <= 0xdbff:
				if i+2 >= len(s) || s[i+1] != '\\' || s[i+2] != 'u' {
					return false
				}
				if low, ok := hex4(i + 3); !ok || low < 0xdc00 || low > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

// asciiKey reports whether a decoded key is ASCII; a key with any other character is
// never the override field.
func asciiKey(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// hexValue is the value of one hex digit of a \u escape.
func hexValue(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	}
	return 0, false
}
