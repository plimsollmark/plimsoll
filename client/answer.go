package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/wireenum"
	"github.com/plimsollmark/plimsoll/internal/wirelists"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// ErrAnswerNotBound means an answer did not carry this request's ID back
// (protocol.RequestIDHeader): the daemon is older than protocol 3, or something
// between this client and the daemon answered with another request's answer or
// dropped the header. Nothing the answer says about the call is believed. A success is
// DataLoss, since the run may have executed; an error keeps its code and message but no
// not-dispatched mark, session end or unanswered-call record, so it reads "may have
// run".
var ErrAnswerNotBound = errors.New("client: the answer does not carry this request's ID back")

// exchange is one call's request ID and what bindingHTTPClient saw of its answer.
type exchange struct {
	id string

	mu       sync.Mutex
	answered bool
	unsent   bool
	echo     []string
	mark     string
	status   int
	// cut is why the answer's body is not whole (answerBody), or nil.
	cut error
	// dialed and wrote are what httptrace showed of every attempt the HTTP client made
	// with this call's context: a connection sought, and request headers written.
	dialed bool
	wrote  bool
}

// trace records, across every attempt the HTTP client makes, whether a connection was
// sought and whether any attempt wrote its request headers. Only the pair proves a call
// unsent: the final error alone describes the last attempt, and a retrying client (an
// injected one) can deliver the code on an earlier attempt and then fail to dial.
func (ex *exchange) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(string) {
			ex.mu.Lock()
			ex.dialed = true
			ex.mu.Unlock()
		},
		WroteHeaders: func() {
			ex.mu.Lock()
			ex.wrote = true
			ex.mu.Unlock()
		},
	}
}

type exchangeKey struct{}

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error; it crashes instead
	return hex.EncodeToString(b[:])
}

// bindAnswers is the innermost interceptor of every call (one HTTP request each): it
// sends a fresh ID and settles the answer by the echo bindingHTTPClient recorded.
func bindAnswers() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if cerr := ctx.Err(); cerr != nil {
				// The caller's context ended before this call reached the HTTP client, so
				// nothing was sent (finding hunt-quality-98).
				return nil, unsentRefusal(cerr)
			}
			ex := &exchange{id: newRequestID()}
			req.Header().Set(protocol.RequestIDHeader, ex.id)
			resp, err := next(context.WithValue(ctx, exchangeKey{}, ex), req)
			resp, err = ex.settle(resp, err)
			return resp, withoutToken(err, strings.TrimPrefix(req.Header().Get("Authorization"), "Bearer "))
		}
	}
}

// withoutToken is a call's error with the bearer token it was sent taken out of its text: Go's
// HTTP client and connect-go quote an answer they cannot read, and whatever answered was just
// sent the token. The code, the details and the metadata stay. Unwrap still reaches the
// original error, whose own text is as it was written: print this one, not that one.
func withoutToken(err error, token string) error {
	token = strings.TrimSpace(token) // as it was sent: the HTTP client leaves the spaces off
	if err == nil || token == "" {
		return err
	}
	clean := func(s string) string { return strings.ReplaceAll(s, token, "<redacted>") }
	if clean(err.Error()) == err.Error() {
		return err
	}
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return &tokenlessError{text: clean(err.Error()), err: err}
	}
	out := connect.NewError(ce.Code(), &tokenlessError{text: clean(ce.Message()), err: ce.Unwrap()})
	for _, d := range ce.Details() {
		out.AddDetail(d)
	}
	maps.Copy(out.Meta(), ce.Meta())
	return out
}

// tokenlessError is err with another text.
type tokenlessError struct {
	text string
	err  error
}

func (e *tokenlessError) Error() string { return e.text }
func (e *tokenlessError) Unwrap() error { return e.err }

// connectOnly refuses a call over gRPC or gRPC-Web before it is sent: settle reads a
// refusal by its HTTP status, which those protocols do not set. It is the outermost
// interceptor, because a caller's own may send a copy of the request (connect.NewRequest),
// and a copy names no protocol.
func connectOnly() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if p := req.Peer().Protocol; p != connect.ProtocolConnect {
				return nil, notSent(connect.CodeUnimplemented, sandbox.RefusalUnsupported,
					fmt.Errorf("client: this client speaks the Connect protocol only, not %s; nothing was sent", p))
			}
			return next(ctx, req)
		}
	}
}

// unsentRefusal is the error of a call this client did not send because the caller's
// context had ended: canceled or deadline_exceeded, marked not dispatched, reason request,
// as the Python and TypeScript clients mark it.
func unsentRefusal(cerr error) error {
	code := connect.CodeCanceled
	if errors.Is(cerr, context.DeadlineExceeded) {
		code = connect.CodeDeadlineExceeded
	}
	return notSent(code, sandbox.RefusalRequest, cerr)
}

// notSent is the error of a call this client did not send, marked not dispatched.
func notSent(code connect.Code, why sandbox.Refusal, err error) error {
	ce := connect.NewError(code, err)
	if reason, ok := refusalWireByName(why.String()); ok {
		if d, err := connect.NewErrorDetail(&plimsollv1.NotDispatched{Reason: reason}); err == nil {
			ce.AddDetail(d)
		}
	}
	return ce
}

// bindingHTTPClient records each answer's echo and mark from the raw HTTP answer:
// connect-go keeps no header of an error answer whose body is not a Connect error (a
// plain 404, say), so the interceptor alone could not read them. It also learns whether
// the answer's body is whole (answerBody), which connect-go does not say of an error
// answer: it reads a failed read of one as a body that is not a Connect error and keeps
// the HTTP status, and it does not read the body of an answer of another content type
// at all (v1.20.0 protocol_connect.go, validateResponse).
type bindingHTTPClient struct{ next connect.HTTPClient }

func (b bindingHTTPClient) Do(r *http.Request) (*http.Response, error) {
	// Answers are asked for uncompressed; one to a compressed request (connect.WithSendGzip)
	// is compressed all the same, as Connect's server answers in kind.
	r.Header.Set("Accept-Encoding", "identity")
	ex, ok := r.Context().Value(exchangeKey{}).(*exchange)
	if ok {
		r = r.WithContext(httptrace.WithClientTrace(r.Context(), ex.trace()))
	}
	resp, err := b.next.Do(r)
	if !ok {
		return resp, err
	}
	// With an error, the answer's body is already closed or absent (http.Client.Do).
	if resp != nil && err == nil && resp.Body != nil {
		body := &answerBody{ReadCloser: resp.Body, ex: ex, stated: resp.ContentLength}
		resp.Body = body
		if resp.StatusCode != http.StatusOK {
			// An error answer states things in its headers, ahead of a body that may never
			// arrive whole, so its body is read to its end here, before anything reads what
			// the answer says. A 200 states nothing ahead of its body, which connect-go
			// reads to its end or fails on.
			resp.Body = io.NopCloser(bytes.NewReader(body.readAll(resp.Header)))
		}
	}
	ex.mu.Lock()
	if resp != nil {
		ex.answered = true
		ex.echo = resp.Header.Values(protocol.RequestIDHeader)
		ex.mark = resp.Header.Get(protocol.NotDispatchedHeader)
		ex.status = resp.StatusCode
	} else {
		// A transport that reports no attempt through httptrace proves nothing, so
		// its failure reads "may have run".
		ex.unsent = failedBeforeSending(err) && ex.dialed && !ex.wrote
	}
	ex.mu.Unlock()
	return resp, err
}

// failedBeforeSending matches transport identities, never their message text.
// A TLS record error with no Conn may have happened after the handshake and send.
func failedBeforeSending(err error) bool {
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	return errors.As(err, &dns) || errors.As(err, &cert) ||
		(errors.As(err, &header) && header.Conn != nil) || errors.Is(err, http.ErrSchemeMismatch) ||
		errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &roots)
}

// answerBody is an answer's body as this client reads it, whatever HTTP client delivered
// it. It records on the exchange the first reason the body is not whole: a read that
// failed (net/http fails the read of a body that ends before its stated length or before
// a chunked body's final empty line, and a read the caller's deadline or cancellation
// ended), or a stated length the bytes do not make, which it fails the read for itself.
type answerBody struct {
	io.ReadCloser
	ex     *exchange
	stated int64 // http.Response.ContentLength: negative when the answer states no length
	read   int64
}

func (b *answerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	if err == io.EOF && b.stated >= 0 && b.read != b.stated {
		err = fmt.Errorf("the answer's body is %d bytes, and its stated length is %d: %w", b.read, b.stated, io.ErrUnexpectedEOF)
	}
	if err != nil && err != io.EOF {
		b.cut(err)
	}
	return n, err
}

func (b *answerBody) cut(err error) {
	b.ex.mu.Lock()
	if b.ex.cut == nil {
		b.ex.cut = err
	}
	b.ex.mu.Unlock()
}

// readAll reads an error answer's body to its end and closes it. It returns the body when it
// is whole and within what this client reads, and nothing when it is not: nothing in such a
// body is believed, so nothing of it is kept. connect-go decompresses and decodes an error
// answer with no limit of its own, so a compressed one is not read (the daemon sends none),
// nor one whose lists are past maxAnswerItems.
func (b *answerBody) readAll(h http.Header) []byte {
	if coding := h.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		b.cut(errAnswerCompressed)
	}
	whole, err := io.ReadAll(io.LimitReader(b, MaxResponseBytes+1))
	_ = b.Close()
	if err == nil && len(whole) > MaxResponseBytes {
		b.cut(errAnswerTooLarge)
	}
	if errors.Is(wirelists.CheckJSON(whole, maxAnswerItems), wirelists.ErrTooMany) {
		b.cut(errAnswerTooLarge)
	}
	b.ex.mu.Lock()
	defer b.ex.mu.Unlock()
	if b.ex.cut != nil {
		return nil
	}
	return whole
}

func (ex *exchange) settle(resp connect.AnyResponse, err error) (connect.AnyResponse, error) {
	ex.mu.Lock()
	answered, bound, mark, status := ex.answered, len(ex.echo) == 1 && ex.echo[0] == ex.id, ex.mark, ex.status
	unsent, cut := ex.unsent, ex.cut
	ex.mu.Unlock()
	if answered && cut != nil {
		// An answer whose body is not whole is believed in nothing: a cut cannot write a
		// header the daemon did not send, but what arrived is not the answer the daemon
		// wrote, and the call may have run (finding hunt-quality-120).
		if status != http.StatusOK {
			return nil, connect.NewError(cutCode(cut), fmt.Errorf("%w (HTTP status %d): %w", errNotWhole, status, cut))
		}
		if err == nil {
			// connect-go fails on a 200 whose body read failed, so this is a reader that
			// dropped the failure: the success is not one this client read whole.
			return nil, connect.NewError(connect.CodeDataLoss, fmt.Errorf("%w: %w", errUnreadableAnswer, cut))
		}
		// A 200 is settled below as before; its header's mark is not believed either.
		mark = ""
	}
	if err == nil {
		// A success this client did not see bound, for whatever reason (an answer the
		// HTTP client never recorded included), is not one it can believe.
		if !answered || !bound {
			return nil, connect.NewError(connect.CodeDataLoss, &unboundError{message: "the call may have run"})
		}
		return resp, nil
	}
	if answered && status == http.StatusOK {
		if code := connect.CodeOf(err); code != connect.CodeCanceled && code != connect.CodeDeadlineExceeded {
			// A Connect error answer is never a 200, so an error on one is this client's own
			// failure to read the daemon's answer (connect-go reads a body it cannot unmarshal
			// as InvalidArgument, which would tell the caller its request was bad). The call
			// may have run, so nothing marks it (finding hunt-quality-92).
			message := err.Error()
			var ce *connect.Error
			if errors.As(err, &ce) {
				message = ce.Message()
			}
			if !bound {
				return nil, connect.NewError(connect.CodeDataLoss, &unboundError{message: "the answer could not be read: " + message})
			}
			return nil, connect.NewError(connect.CodeDataLoss, fmt.Errorf("%w: %s", errUnreadableAnswer, message))
		}
	}
	if !answered {
		if !unsent {
			return resp, err // nothing proves the request was not sent
		}
		mark = sandbox.RefusalEnvironment.String()
	} else if !bound {
		message := err.Error()
		var ce *connect.Error
		if errors.As(err, &ce) {
			message = ce.Message()
		}
		return nil, connect.NewError(connect.CodeOf(err), &unboundError{message: message})
	}
	var ce *connect.Error
	if errors.As(err, &ce) && slices.Contains(ce.Details(), nil) {
		// connect-go reads a JSON null in an error's details list as a nil detail, whose
		// Value panics (finding release-88). An answer that holds one is not a Connect
		// error this client can read, so it is read as connect-go reads any unreadable
		// error body (the code from the HTTP status), and nothing in it is believed: no
		// detail, no header mark, so the call reads "may have run".
		return nil, connect.NewError(codeForHTTPStatus(status), fmt.Errorf("%w (HTTP status %d)", errNullDetail, status))
	}
	if mark != "" && errors.As(err, &ce) {
		if _, _, marked := notDispatchedDetail(ce); !marked {
			if reason, ok := refusalWireByName(mark); ok {
				if d, derr := connect.NewErrorDetail(&plimsollv1.NotDispatched{Reason: reason}); derr == nil {
					ce.AddDetail(d)
				}
			}
		}
	}
	return resp, err
}

// errUnreadableAnswer is the error of a daemon's 200 answer this client could not read.
var errUnreadableAnswer = errors.New("client: the daemon's answer could not be read, and the call may have run")

// errNotWhole is the error of an error answer whose body this client did not read to the
// end its framing states, or not at all: cut short, unfinished at the caller's deadline,
// past MaxResponseBytes or maxAnswerItems, or compressed.
var errNotWhole = errors.New("client: the daemon's error answer did not arrive whole, so nothing it says about the call is believed and the call may have run")

// errAnswerCompressed is why a compressed error answer is not read.
var errAnswerCompressed = errors.New("the answer is compressed, which this client did not ask for")

// errAnswerTooLarge is why an error answer past MaxResponseBytes is not read whole, and one
// past maxAnswerItems not decoded.
var errAnswerTooLarge = fmt.Errorf("the answer's body is larger than %d bytes, or it holds more than %d list items and nested messages", MaxResponseBytes, maxAnswerItems)

// cutCode is the code of an error answer that is not whole: the caller's own cancellation
// or deadline when that is what ended the read, as connect-go reports a 200 it was
// reading then; resource_exhausted past the cap, as for a 200; else unavailable, the
// code of a call whose answer was lost on the way.
func cutCode(cut error) connect.Code {
	switch {
	case errors.Is(cut, errAnswerTooLarge):
		return connect.CodeResourceExhausted
	case errors.Is(cut, context.Canceled):
		return connect.CodeCanceled
	case errors.Is(cut, context.DeadlineExceeded), errors.Is(cut, os.ErrDeadlineExceeded):
		return connect.CodeDeadlineExceeded
	}
	return connect.CodeUnavailable
}

// errNullDetail is the error of an answer whose details list holds a JSON null.
var errNullDetail = errors.New("client: the answer's error details hold a null, so nothing it says about the call is believed")

// codeForHTTPStatus is connect-go's code for an error answer without a readable Connect
// error body (its unexported httpToCode, v1.20.0 protocol.go), so an answer this client
// refuses to read reads as one connect-go could not read.
func codeForHTTPStatus(status int) connect.Code {
	switch status {
	case 400:
		return connect.CodeInternal
	case 401:
		return connect.CodeUnauthenticated
	case 403:
		return connect.CodePermissionDenied
	case 404:
		return connect.CodeUnimplemented
	case 429, 502, 503, 504:
		return connect.CodeUnavailable
	default:
		return connect.CodeUnknown
	}
}

type unboundError struct{ message string }

func (e *unboundError) Error() string {
	return e.message + " (" + ErrAnswerNotBound.Error() + ": a daemon older than protocol 3, or an intermediary that answered with another request's answer or dropped the header; what it says about the call is ignored)"
}

func (e *unboundError) Unwrap() error { return ErrAnswerNotBound }

// refusalWireByName is the wire reason a header mark names; an unknown name marks nothing.
func refusalWireByName(name string) (plimsollv1.NotDispatchedReason, bool) {
	for v := range plimsollv1.NotDispatchedReason_name {
		r := plimsollv1.NotDispatchedReason(v)
		if got := wireenum.RefusalFromWire(r); got != sandbox.RefusalUnknown && got.String() == name {
			return r, true
		}
	}
	return 0, false
}
