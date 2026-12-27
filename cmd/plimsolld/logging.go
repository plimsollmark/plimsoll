package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/plimsollmark/plimsoll/internal/printable"
	"github.com/plimsollmark/plimsoll/internal/redact"
	"github.com/plimsollmark/plimsoll/internal/settings"
)

// newLogHandler picks the audit stream's encoding. It defaults to JSON because
// the "code run" lines this daemon emits are an AUDIT STREAM before they are
// developer output: prospector-report and internal/report.Parse both consume
// newline-delimited JSON, and a metadata-only audit record that no tool can parse
// is not an audit record. Text is available for reading a local run by eye.
//
// Selection is case-insensitive and whitespace-tolerant, matching every other env
// read in this package, so "TEXT" from a k8s manifest picks what it looks like it
// picks. Anything unrecognized falls to JSON — the parseable default, not a
// surprise.
func newLogHandler(getenv func(string) string, w io.Writer) slog.Handler {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo, ReplaceAttr: printableAttr}
	if strings.EqualFold(settings.LogFormat.Get(getenv), "text") {
		return newCleanHandler(w, printableLine, func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, opts) })
	}
	return newCleanHandler(w, printable.JSON, func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, opts) })
}

// printableLine cleans one line of the text format: its trailing newline is the line's
// own, so it stays.
func printableLine(line []byte) []byte {
	body, nl := bytes.CutSuffix(line, []byte("\n"))
	out := []byte(printable.Text(string(body)))
	if nl {
		out = append(out, '\n')
	}
	return out
}

// printableAttr writes each string a log line carries (a value, an error's text, a list
// of strings) through printable.Text before it is encoded, so a reader that decodes the
// line (jq -r, a parser that prints a field) gets text that is safe as well: the decoded
// value holds the escapes. It is the first layer; cleanHandler is the layer no shape
// escapes. A value of any other kind is left as it is for the second layer.
//
// The message also loses what is formed like a provider's credential (redact.Forms). The
// daemon's own messages are fixed text, but a line of the standard logger is a message too,
// and Go's HTTP client writes there what a server sends after a whole answer on a connection
// it kept, which can repeat the request's key. Attributes keep theirs, since a caller chooses
// its trace ID and an ID that looks like a key must still join; the providers scrub the
// errors they put there.
func printableAttr(groups []string, a slog.Attr) slog.Attr {
	if a.Key == slog.MessageKey && len(groups) == 0 {
		a.Value = slog.StringValue(redact.Forms(a.Value.String()))
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(printable.Text(a.Value.String()))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			a.Value = slog.StringValue(printable.Text(v.Error()))
		case []string:
			out := make([]string, len(v))
			for i, s := range v {
				out[i] = printable.Text(s)
			}
			a.Value = slog.AnyValue(out)
		}
	}
	return a
}

// cleanHandler writes each line through a cleaner after the wrapped handler has encoded it, so no line can rewrite the screen of an operator who reads
// the stream on a terminal: a file's name or content, a provider's error text and a
// runner's error detail come from outside the daemon. JSON already escapes the
// characters below U+0020 and the text format quotes a value that holds one, but
// neither escapes DEL, the C1 range or the bidirectional controls (the security scan of
// 2026-11-20, F8). Cleaning the encoded line, not each attribute, leaves no shape out: a
// string type of its own, a map, a struct, a group, a LogValuer's result, a key, the
// message and an attribute a logger carries all reach the stream through here. Text that
// holds none of the set is unchanged, so a parser of the stream reads every ordinary
// line as before.
type cleanHandler struct {
	inner slog.Handler
	sink  *cleanSink
}

// cleanSink is what every handler derived from one root (WithAttrs, WithGroup) shares:
// the wrapped handlers encode into buf, and Handle, holding mu, cleans a line and writes
// it to out in one Write.
type cleanSink struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	out   io.Writer
	clean func([]byte) []byte
}

// Write is the wrapped handler's output; Handle holds mu while the handler calls it.
func (s *cleanSink) Write(p []byte) (int, error) { return s.buf.Write(p) }

func newCleanHandler(w io.Writer, clean func([]byte) []byte, build func(io.Writer) slog.Handler) *cleanHandler {
	sink := &cleanSink{out: w, clean: clean}
	return &cleanHandler{inner: build(sink), sink: sink}
}

func (h *cleanHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *cleanHandler) Handle(ctx context.Context, r slog.Record) error {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	h.sink.buf.Reset()
	if err := h.inner.Handle(ctx, r); err != nil {
		return err
	}
	_, err := h.sink.out.Write(h.sink.clean(h.sink.buf.Bytes()))
	return err
}

func (h *cleanHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &cleanHandler{inner: h.inner.WithAttrs(attrs), sink: h.sink}
}

func (h *cleanHandler) WithGroup(name string) slog.Handler {
	return &cleanHandler{inner: h.inner.WithGroup(name), sink: h.sink}
}

// configureLogging installs the process logger. It sets slog.Default rather than
// threading a logger through: rpc.SandboxService falls back to slog.Default() when
// its Logger field is unset, and every other line in this package is a
// package-level slog call.
func configureLogging(getenv func(string) string) {
	slog.SetDefault(slog.New(newLogHandler(getenv, os.Stderr)))
}
