package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/internal/printable"
)

func envOf(v string) func(string) string {
	return func(key string) string {
		if key == "PLIMSOLL_LOG_FORMAT" {
			return v
		}
		return ""
	}
}

// The audit stream has consumers — prospector-report and internal/report.Parse —
// that read newline-delimited JSON. A default no tool can parse would make the
// metadata-only record useless in exactly the situation it exists for, which is
// what shipped until this was fixed.
func TestAuditStreamDefaultsToParseableJSON(t *testing.T) {
	var buf bytes.Buffer
	slog.New(newLogHandler(envOf(""), &buf)).Info("code run", "trace_id", "9af31c02", "isolation", "process")

	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line); err != nil {
		t.Fatalf("default audit line is not JSON: %v\nline: %s", err, buf.String())
	}
	if line["msg"] != "code run" || line["trace_id"] != "9af31c02" {
		t.Errorf("audit line lost its fields: %v", line)
	}
}

func TestTextFormatIsOptInAndTolerant(t *testing.T) {
	for _, v := range []string{"text", "TEXT", " text "} {
		var buf bytes.Buffer
		slog.New(newLogHandler(envOf(v), &buf)).Info("code run", "trace_id", "9af31c02")
		if got := buf.String(); !strings.Contains(got, "trace_id=9af31c02") {
			t.Errorf("PLIMSOLL_LOG_FORMAT=%q did not select the text handler: %s", v, got)
		}
	}
}

// An unrecognized value must fall to the parseable default rather than to text,
// so a typo cannot silently break the audit consumers.
func TestUnknownLogFormatFallsToJSON(t *testing.T) {
	var buf bytes.Buffer
	slog.New(newLogHandler(envOf("jsonl"), &buf)).Info("code run")
	if !json.Valid(bytes.TrimSpace(buf.Bytes())) {
		t.Errorf("unknown format did not fall back to JSON: %s", buf.String())
	}
}

// F8 of the security scan of 2026-11-20, in the daemon's own lines: a value from outside
// (a file's name, a provider's error text) reaches the log stream with its control and
// bidirectional characters escaped, in both formats. JSON escaped the C0 range already
// and the text format quoted it, but neither escaped DEL, C1 or the bidirectional
// controls. The line still parses, and an ordinary value is as it was.
func TestLogLinesEscapeOutsideText(t *testing.T) {
	hostile := "a\x1b[2K\rforged\u202e\u009b\x7f"
	for _, format := range []string{"", "text"} {
		var buf bytes.Buffer
		slog.New(newLogHandler(envOf(format), &buf)).Error("cannot load", "path", hostile, "error", errors.New(hostile), "names", []string{hostile}, "trace_id", "9af31c02")
		line := strings.TrimSuffix(buf.String(), "\n")
		if strings.ContainsFunc(line, printable.Escaped) {
			t.Errorf("format %q: a raw control or format character in %q", format, line)
		}
		if format == "text" {
			if !strings.Contains(line, "path="+printable.Text(hostile)) || !strings.Contains(line, "trace_id=9af31c02") {
				t.Errorf("text line %q", line)
			}
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not JSON: %v: %s", err, line)
		}
		want := printable.Text(hostile)
		if m["path"] != want || m["error"] != want || m["trace_id"] != "9af31c02" || m["msg"] != "cannot load" || m["level"] != "ERROR" {
			t.Errorf("JSON line %v", m)
		}
		if names, _ := m["names"].([]any); len(names) != 1 || names[0] != want {
			t.Errorf("JSON line's list %v", m["names"])
		}
		if _, ok := m["time"].(string); !ok {
			t.Errorf("JSON line's time %v", m["time"])
		}
	}
}

type namedString string

type nestedValue struct {
	Name string
	Tags []namedString
}

type groupValuer struct{ s string }

func (g groupValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("inner", g.s), slog.Any("kind", namedString(g.s)))
}

type textMarshaled struct{ s string }

func (m textMarshaled) MarshalText() ([]byte, error) { return []byte(m.s), nil }

type stringered struct{ s string }

func (s stringered) String() string { return s.s }

// Every shape an attribute can take reaches the stream cleaned, in both formats: a string
// type of its own, a map, a struct, a list of errors, a LogValuer that returns a group, a
// group, a logger's own attributes and group, a key and the message. The cleaning once
// rewrote only strings, errors and lists of strings, so any other shape wrote its
// bidirectional controls raw.
func TestLogLinesEscapeEveryAttributeShape(t *testing.T) {
	hostile := "a\x1b[2K\rforged\u202e\u009b\x7f\u2028 "
	shapes := map[string]func(l *slog.Logger){
		"named string": func(l *slog.Logger) { l.Error(hostile, "v", namedString(hostile)) },
		"map":          func(l *slog.Logger) { l.Error("m", "v", map[string]string{hostile: hostile}) },
		"struct": func(l *slog.Logger) {
			l.Error("m", "v", nestedValue{Name: hostile, Tags: []namedString{namedString(hostile)}})
		},
		"errors":         func(l *slog.Logger) { l.Error("m", "v", []error{errors.New(hostile)}) },
		"any list":       func(l *slog.Logger) { l.Error("m", "v", []any{hostile, namedString(hostile)}) },
		"valuer group":   func(l *slog.Logger) { l.Error("m", "v", groupValuer{hostile}) },
		"group":          func(l *slog.Logger) { l.Error("m", slog.Group("g", slog.Group("h", slog.String("k", hostile)))) },
		"key":            func(l *slog.Logger) { l.Error("m", hostile, "x") },
		"with attrs":     func(l *slog.Logger) { l.With("w", namedString(hostile)).Error("m") },
		"with group":     func(l *slog.Logger) { l.WithGroup(hostile).With("w", namedString(hostile)).Error("m", "k", "v") },
		"text marshaler": func(l *slog.Logger) { l.Error("m", "v", textMarshaled{hostile}) },
		"stringer":       func(l *slog.Logger) { l.Error("m", "v", stringered{hostile}) },
		"wrapped error":  func(l *slog.Logger) { l.Error("m", "v", fmt.Errorf("w: %w", errors.New(hostile))) },
	}
	for name, emit := range shapes {
		for _, format := range []string{"", "text"} {
			var buf bytes.Buffer
			emit(slog.New(newLogHandler(envOf(format), &buf)))
			out := buf.String()
			if strings.ContainsFunc(strings.TrimSuffix(out, "\n"), printable.Escaped) {
				t.Errorf("%s, format %q: a raw control or format character in %q", name, format, out)
			}
			if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
				t.Errorf("%s, format %q: not one line: %q", name, format, out)
			}
			if format == "" {
				var m map[string]any
				if err := json.Unmarshal([]byte(out), &m); err != nil {
					t.Errorf("%s: not JSON: %v: %s", name, err, out)
				}
			}
		}
	}
}

// An ordinary line is byte for byte what the plain handler writes, and lines written
// from many goroutines (and from loggers derived with attributes) arrive whole.
func TestCleanHandlerKeepsOrdinaryLinesAndWholeLines(t *testing.T) {
	var plain, wrapped bytes.Buffer
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	rec := slog.NewRecord(time.Unix(1, 0), slog.LevelInfo, "code run", 0)
	rec.AddAttrs(slog.String("trace_id", "9af31c02"), slog.Int("exit", 0), slog.Group("g", slog.Bool("ok", true)))
	for _, h := range []slog.Handler{slog.NewJSONHandler(&plain, opts), newLogHandler(envOf(""), &wrapped)} {
		if err := h.Handle(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	if plain.String() != wrapped.String() {
		t.Errorf("ordinary line changed:\nplain   %swrapped %s", plain.String(), wrapped.String())
	}

	var buf bytes.Buffer
	l := slog.New(newLogHandler(envOf(""), &buf))
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.With("n", i).WithGroup("g").Info("code run", "v", namedString("x"))
		}()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 32 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Errorf("torn line %q", line)
		}
	}
}

// A record's value of a type nobody has thought of (idea I40, 2026-12-09): generic, nested,
// an array, a pointer and a map keyed by a string type of its own, none of them named in
// any list of shapes the first layer (printableAttr) knows. Only cleanHandler, the layer
// that cleans the encoded line, can keep their hostile text off the stream, so a change
// that drops it fails here whatever shape is next to be forgotten.
type unforeseen[T any] struct {
	Inner  T
	Spares [2]T
	Next   *unforeseen[T]
}

func TestCleanHandlerCleansATypeNobodyThoughtOf(t *testing.T) {
	hostile := "a\x1b[2K\rforged\u202e\u009b\x7f\u2028 "
	values := map[string]any{
		"generic":  unforeseen[namedString]{Inner: namedString(hostile), Spares: [2]namedString{"x", namedString(hostile)}},
		"pointer":  &unforeseen[[]namedString]{Next: &unforeseen[[]namedString]{Inner: []namedString{namedString(hostile)}}},
		"keyed":    map[namedString][]unforeseen[string]{namedString(hostile): {{Inner: hostile}}},
		"anything": struct{ A, B any }{hostile, [1]namedString{namedString(hostile)}},
	}
	for name, v := range values {
		for _, format := range []string{"", "text"} {
			var buf bytes.Buffer
			slog.New(newLogHandler(envOf(format), &buf)).Error("m", "v", v)
			out := buf.String()
			if strings.ContainsFunc(strings.TrimSuffix(out, "\n"), printable.Escaped) {
				t.Errorf("%s, format %q: a raw control or format character in %q", name, format, out)
			}
			if strings.Count(out, "\n") != 1 {
				t.Errorf("%s, format %q: not one line: %q", name, format, out)
			}

			// The same value through the first layer alone reaches a JSON stream raw (the text format quotes
			// what it prints, and shows a pointer as an address), so the check above is the second layer's:
			// this guards the test itself against a value too tame to need it.
			if format != "" {
				continue
			}
			var raw bytes.Buffer
			slog.New(slog.NewJSONHandler(&raw, &slog.HandlerOptions{Level: slog.LevelInfo, ReplaceAttr: printableAttr})).Error("m", "v", v)
			if !strings.ContainsFunc(strings.TrimSuffix(raw.String(), "\n"), printable.Escaped) {
				t.Errorf("%s, format %q: the first layer alone already cleans this value, so it proves nothing about the second: %q", name, format, raw.String())
			}
		}
	}
}

// Go's HTTP client writes to the standard logger what a server sends after a whole answer on
// a connection it kept, and slog.SetDefault makes that a line of the daemon's log: a key the
// server repeats there is taken out. An attribute that looks like one is kept, since a trace
// ID must still join.
func TestStandardLoggerLinesHideACredentialsForm(t *testing.T) { // not parallel: it takes the default loggers
	const key = "e2b_0123456789ab"
	for _, format := range []string{"", "text"} {
		var buf syncBuffer
		oldSlog, oldOut, oldFlags := slog.Default(), log.Writer(), log.Flags()
		slog.SetDefault(slog.New(newLogHandler(envOf(format), &buf)))
		srv := unsolicitedServer(t)
		req, err := http.NewRequest(http.MethodGet, srv, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-Key", key)
		tr := &http.Transport{}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(buf.String(), "Unsolicited response") && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		slog.Info("code run", "trace_id", "e2b_session0001")
		slog.SetDefault(oldSlog)
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
		out := buf.String()
		if !strings.Contains(out, "Unsolicited response") || !strings.Contains(out, "<redacted>") || strings.Contains(out, key) {
			t.Errorf("format %q: the client's line is missing or holds the key: %s", format, out)
		}
		if !strings.Contains(out, "e2b_session0001") {
			t.Errorf("format %q: a trace ID was changed: %s", format, out)
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// unsolicitedServer answers one request whole and then repeats its X-API-Key on the same
// connection.
func unsolicitedServer(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		if req, err := http.ReadRequest(r); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokX-API-Key: "+req.Header.Get("X-API-Key"))
			_, _ = io.Copy(io.Discard, r)
		}
	}()
	return "http://" + l.Addr().String()
}
