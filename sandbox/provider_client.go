package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// How a hosted provider's requests leave, and how what comes back is made safe to print. A
// service that answers was just sent a credential, and an answer that repeats it reaches an
// error two ways: Go's HTTP client quotes an answer it cannot read, and a provider quotes the
// body of a refusal. Docker Cloud and E2B send every request through sendWithSecrets.

// sendWithSecrets sends req, which carries secrets, with c. The client's errors, those of
// reading the body included, are scrubbed (clientError), and so is a refusal's body, which
// the providers quote. A success is handed on as it came: a field of it that an error quotes
// passes truncateForError, and a refusal in it, which is how a stream is refused, passes
// withoutCarried.
func sendWithSecrets(c *http.Client, req *http.Request, secrets ...string) (*http.Response, error) {
	resp, err := c.Do(req)
	if err != nil {
		return nil, clientError(err, secrets...)
	}
	resp.Body = scrubbedBody{resp.Body, secrets}
	if resp.StatusCode/100 != 2 {
		resp.Body = withoutSecrets(resp.Body, refusalBodyLimit, secrets...)
	}
	return resp, nil
}

// refusalBodyLimit is how much of a refusal's body is kept: one byte more than a control
// plane's call reads (dcMaxUnaryResponse), so a longer one still reads as longer.
const refusalBodyLimit = 1<<20 + 1

// withoutSecrets reads at most limit bytes of body, closes it, and returns them with each
// secret taken out, ending in body's own read error if it had one.
func withoutSecrets(body io.ReadCloser, limit int64, secrets ...string) io.ReadCloser {
	raw, err := io.ReadAll(io.LimitReader(body, limit))
	_ = body.Close()
	text := strings.NewReader(redactValues(string(raw), secrets))
	if err == nil {
		return io.NopCloser(text)
	}
	return io.NopCloser(io.MultiReader(text, failedRead{err}))
}

// failedRead is the end of a body that could not be read whole.
type failedRead struct{ err error }

func (r failedRead) Read([]byte) (int, error) { return 0, r.err }

// redactValues takes each secret out of s as it was sent: the HTTP client leaves off the
// spaces around a header's value. The longest goes first, since one can be the start of
// another. A secret written another way stays: Go quotes a double quote and a backslash in
// an answer it prints, so only one of letters, digits, - and _ is always found.
func redactValues(s string, secrets []string) string {
	sent := make([]string, len(secrets))
	for i, secret := range secrets {
		sent[i] = strings.TrimSpace(secret)
	}
	slices.SortFunc(sent, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range sent {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "<redacted>")
		}
	}
	return s
}

// scrubbedError is an error of Go's HTTP client, multipart reader or JSON decoder with its
// text made safe to print: they quote what they could not read, and the service that wrote
// it was sent a token. Unwrap keeps errors.Is and errors.As on the original error, whose own
// text is as Go wrote it: print this error, not that one.
type scrubbedError struct {
	text string
	err  error
}

func (e *scrubbedError) Error() string { return e.text }
func (e *scrubbedError) Unwrap() error { return e.err }

// clientError scrubs an error of the HTTP client or of reading its answer: secrets, which the
// request carried, go by value, and what truncateForError knows by its form. The request's
// query (a file's path) is left out, so the bound on the text falls on the cause's end alone.
func clientError(err error, secrets ...string) error {
	text := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		target, _, _ := strings.Cut(ue.URL, "?")
		text = fmt.Sprintf("%s %q: %v", ue.Op, target, ue.Err)
	}
	return &scrubbedError{text: truncateForError(redactValues(text, secrets)), err: err}
}

// scrubbedBody is an answer's body whose read errors are scrubbed (clientError).
type scrubbedBody struct {
	io.ReadCloser
	secrets []string
}

func (b scrubbedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = clientError(err, b.secrets...)
	}
	return n, err
}

// withoutCarried is s, text of the answer whose body is body, with what that answer's request
// carried taken out. A Connect stream is refused in its last frame, under HTTP 200.
func withoutCarried(body io.Reader, s string) string {
	if b, ok := body.(scrubbedBody); ok {
		return redactValues(s, b.secrets)
	}
	return s
}
