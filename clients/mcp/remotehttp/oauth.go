package remotehttp

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// An app is one hosted application this server lets sign in, and the table below is all of
// them. Nothing else identifies an app. Its id is the address of the app's own client
// metadata page, as the app sends it in client_id: compared byte for byte, never parsed,
// never normalized. Its answers return to its one address. name is what the approval page
// calls it. key names it where its allowances are counted and in the audit trail.
type app struct{ key, name, id, redirect string }

const claudeRedirect = "https://claude.ai/api/mcp/auth_callback"
const chatgptRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"

var apps = [...]app{
	{"claude", "Claude", "https://claude.ai/oauth/mcp-oauth-client-metadata", claudeRedirect},
	{"chatgpt", "ChatGPT", "https://chatgpt.com/oauth/client.json", chatgptRedirect},
}

func appByID(id string) (app, bool) {
	for _, a := range apps {
		if a.id == id {
			return a, true
		}
	}
	return app{}, false
}

func parseJSON(r *http.Request, out any) error { return decodeJSON(r, out, true) }

func decodeJSON(r *http.Request, out any, strict bool) error {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || t != "application/json" {
		return errors.New("expected JSON")
	}
	d := json.NewDecoder(r.Body)
	if strict {
		d.DisallowUnknownFields()
	}
	if err = d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// parseForm reads a form this server's own page posts: the fields named, each at most once,
// and nothing else.
func parseForm(r *http.Request, keys ...string) (url.Values, error) {
	f, err := parseAppForm(r, keys...)
	if err != nil {
		return nil, err
	}
	for k := range f {
		if !slices.Contains(keys, k) {
			return nil, errors.New("unexpected form field")
		}
	}
	return f, nil
}

// parseAppForm reads a form an app posts. A field this server does not know is ignored, as
// OAuth 2.0 requires of a token endpoint (RFC 6749, section 3.2), and a known one sent twice
// is refused. An ignored field is never read, so it proves nothing: a client_assertion, an
// app's signed statement of who it is, is not checked and counts for nothing. This server
// offers "none" as the way to ask for a token; what binds a request to the app that was
// approved is the code with its proof key, or the refresh token.
func parseAppForm(r *http.Request, keys ...string) (url.Values, error) {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || t != "application/x-www-form-urlencoded" {
		return nil, errors.New("expected form")
	}
	if err = r.ParseForm(); err != nil {
		return nil, err
	}
	for _, k := range keys {
		if len(r.PostForm[k]) > 1 {
			return nil, errors.New("duplicate form field")
		}
	}
	return r.PostForm, nil
}
func constantEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// pageMayRecover holds the refusals that say the page was not read now, answered 503;
// the others say an answer was read that is not the page an app must have, answered 400.
var pageMayRecover = map[string]bool{pageBusy: true, pageHeld: true, pageSiteBusy: true, pageStopped: true, pageSlow: true, pageUnreachable: true, pageAddress: true}

// readPage reads and checks an app's page. The read is the server's and not the caller's: a
// caller who leaves does not end it, since whoever asks next needs the same answer. It ends
// at its time limit or when the server closes, and its verdict is dropped when the owner
// disabled or reset the server meanwhile.
func (e *Engine) readPage(ctx context.Context, a app, generation uint64) string {
	ctx = context.WithoutCancel(ctx)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(e.stopping, cancel)()
	return e.pages.check(ctx, a, generation, func() bool { return e.active() && e.generation() == generation })
}

func validScope(s string) bool {
	return s == "code:run" || s == "code:run offline_access" || s == "offline_access code:run"
}
func canonicalScope(s string) string {
	if strings.Contains(s, "offline_access") {
		return "code:run offline_access"
	}
	return "code:run"
}

func (e *Engine) authorize(w http.ResponseWriter, r *http.Request, held *slot) {
	if !e.active() {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		reject(w, 400)
		return
	}
	keys := []string{"client_id", "redirect_uri", "response_type", "resource", "scope", "state", "code_challenge", "code_challenge_method"}
	// A parameter this server does not know is ignored, as OAuth 2.0 requires of an
	// authorization server (RFC 6749, section 3.1); only the names above are ever read.
	// A hosted client's first real sign-in carried one and was refused whole. A known
	// parameter sent twice, or longer than a browser address needs, is still refused,
	// and the whole query is bounded so that an ignored parameter cannot carry a load.
	if len(r.URL.RawQuery) > 16<<10 {
		e.refused("authorize_refused_long_parameter")
		reject(w, 400)
		return
	}
	for _, k := range keys {
		v := q[k]
		if len(v) > 1 {
			e.refused("authorize_refused_repeated_parameter")
			reject(w, 400)
			return
		}
		if len(v) == 1 && len(v[0]) > 2048 {
			e.refused("authorize_refused_long_parameter")
			reject(w, 400)
			return
		}
	}
	a, known := appByID(q.Get("client_id"))
	if redirect := q.Get("redirect_uri"); !known || redirect != a.redirect {
		// The audit line says which of the two it was, as a fixed word: the caller's own
		// strings are never written. Without it a hosted app's refused sign-in shows the
		// owner one answer for two causes. Nothing is sent to the address asked for.
		if !known {
			e.refused("authorize_refused_unknown_client")
		} else {
			e.refused("authorize_refused_redirect_not_the_apps")
		}
		oauthError(w, 400, "invalid_client")
		return
	}
	// The generation is read before the app's page is, and the approval is sealed under it:
	// a disable or an owner reset while the page is being read wins.
	generation := e.generation()
	if !e.pages.fresh(a, generation) {
		// The page is read with no public request slot held, and no lock.
		held.release()
		reason := e.readPage(r.Context(), a, generation)
		if reason != "" {
			// A fixed word says why, and nothing of the page or of the request is written.
			e.refused("authorize_refused_page_" + reason)
			if pageMayRecover[reason] {
				unavailable(w)
			} else {
				oauthError(w, 400, "invalid_client")
			}
			return
		}
		if !held.take() {
			w.Header().Set("Retry-After", "1")
			reject(w, 429)
			return
		}
	}
	tx := &approval{Generation: generation, Client: a.id, Redirect: a.redirect, State: q.Get("state"), Resource: q.Get("resource"), Scope: q.Get("scope"), Challenge: q.Get("code_challenge"), Expires: time.Now().Add(transactionLifetime)}
	if !validScope(tx.Scope) {
		e.redirect(w, r, tx, "", "invalid_scope")
		return
	}
	if tx.Resource != e.resource() {
		e.redirect(w, r, tx, "", "invalid_target")
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(tx.Challenge)
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || err != nil || len(decoded) != 32 || len(tx.Challenge) != 43 || len(tx.State) > 1024 {
		e.redirect(w, r, tx, "", "invalid_request")
		return
	}
	tx.Scope = canonicalScope(tx.Scope)
	e.startApproval(w, tx)
}

// startApproval seals an approval into its page and binds it to this browser
// with a cookie of its own. Nothing is stored.
func (e *Engine) startApproval(w http.ResponseWriter, tx *approval) {
	tx.Nonce = randomID("")[:22]
	tx.CSRF = randomID("csrf_")
	cookie := randomID("browser_")
	tx.CookieHash = digest(cookie)
	http.SetCookie(w, &http.Cookie{Name: approvalCookie(tx.Nonce), Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(transactionLifetime.Seconds())})
	e.page(w, tx, e.seals.seal("approval", tx))
}

// openApproval checks a sealed approval against its browser, its CSRF value,
// its kind, its lifetime and the current generation.
func (e *Engine) openApproval(r *http.Request, sealed, csrf string, enrollment bool) *approval {
	var tx approval
	if e.seals.open("approval", sealed, &tx) != nil || tx.Enrollment != enrollment || tx.Generation != e.generation() || !time.Now().Before(tx.Expires) || !constantEqual(tx.CSRF, csrf) || !e.browserProof(r, &tx) {
		return nil
	}
	return &tx
}
func (e *Engine) redirect(w http.ResponseWriter, r *http.Request, tx *approval, code, kind string) {
	u, _ := url.Parse(tx.Redirect)
	q := u.Query()
	q.Set("iss", e.cfg.PublicURL)
	if tx.State != "" {
		q.Set("state", tx.State)
	}
	if kind != "" {
		q.Set("error", kind)
	} else {
		q.Set("code", code)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (e *Engine) consent(w http.ResponseWriter, r *http.Request) {
	f, err := parseForm(r, "tx", "csrf", "decision")
	if err != nil {
		reject(w, 400)
		return
	}
	tx := e.openApproval(r, f.Get("tx"), f.Get("csrf"), false)
	if tx == nil || !e.active() {
		e.refused("consent_refused")
		reject(w, 403)
		return
	}
	switch f.Get("decision") {
	case "deny":
		// Denying a verified approval is final: it takes the verified mark that
		// approval needs and marks the approval answered, so an approve already on
		// its way cannot follow it (take is atomic, so one of the two wins). An
		// unverified approval's denial stores nothing; only the owner's passkey
		// could still verify it.
		now := time.Now()
		if e.marks.take("verified:"+tx.Nonce, now) {
			e.marks.claim("answered:"+tx.Nonce, tx.Expires, now)
		}
		e.endApproval(w, tx)
		e.redirect(w, r, tx, "", "access_denied")
		return
	case "approve":
	default:
		reject(w, 403)
		return
	}
	// Only a verified passkey creates the verified mark, and approval consumes
	// it and marks the approval answered, so one approval yields at most one code.
	now := time.Now()
	if !e.marks.take("verified:"+tx.Nonce, now) || !e.marks.claim("answered:"+tx.Nonce, tx.Expires, now) {
		e.refused("consent_refused")
		reject(w, 403)
		return
	}
	code := randomID("c_")
	err = e.state.update(func(d *stateData) error {
		if d.Disabled || d.Generation != tx.Generation || len(d.Codes) >= maxCodes {
			return errInactive
		}
		d.Codes[digest(code)] = codeRecord{Client: tx.Client, Redirect: tx.Redirect, Resource: tx.Resource, Scope: tx.Scope, Challenge: tx.Challenge, Expires: e.state.now().Add(codeLifetime)}
		return nil
	})
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	approved, _ := appByID(tx.Client)
	e.audit.event("consent_approved", "", approved.key)
	e.endApproval(w, tx)
	e.redirect(w, r, tx, code, "")
}

func (e *Engine) endApproval(w http.ResponseWriter, tx *approval) {
	http.SetCookie(w, &http.Cookie{Name: approvalCookie(tx.Nonce), Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// unavailable answers a fault on this side. invalid_grant would tell the client
// to discard a refresh token that is still valid; a 5xx tells it to retry.
func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	oauthError(w, 503, "temporarily_unavailable")
}

// refuseToken answers a token request 400 and audits which check refused it, as a fixed word:
// nothing the caller sent is written. Without it an app whose sign-in ends here leaves the
// owner an audit trail that stops at his approval.
func (e *Engine) refuseToken(w http.ResponseWriter, word, kind string) {
	e.refused("token_refused_" + word)
	oauthError(w, 400, kind)
}

func (e *Engine) token(w http.ResponseWriter, r *http.Request) {
	f, err := parseAppForm(r, "grant_type", "client_id", "code", "redirect_uri", "resource", "code_verifier", "refresh_token", "scope")
	if err != nil {
		e.refuseToken(w, "form", "invalid_request")
		return
	}
	// An id that is no app's holds nothing here. invalid_client, not invalid_grant: it is the
	// id the app must drop, whatever credential came with it.
	a, known := appByID(f.Get("client_id"))
	if !known {
		e.refuseToken(w, "unknown_client", "invalid_client")
		return
	}
	if !e.healthy() {
		unavailable(w)
		return
	}
	// A disabled service has revoked every grant and code, so the transitions
	// below answer invalid_grant for it, which is then true.
	var pair tokenPair
	var id, revoked string
	var evicted []string
	credential := "code" // what was presented, for the word of a refusal
	switch f.Get("grant_type") {
	case "authorization_code":
		found, lookupErr := e.state.lookupCode(f.Get("code"))
		if lookupErr != nil {
			unavailable(w)
			return
		}
		if !found {
			e.refuseToken(w, credential, "invalid_grant")
			return
		}
		pair, id, evicted, err = e.state.exchange(f.Get("code"), f.Get("client_id"), f.Get("redirect_uri"), f.Get("resource"), f.Get("code_verifier"))
		if err != nil {
			e.cancelGrant(r.Context(), id) // the workspace of a grant that was not written, if any
		}
	case "refresh_token":
		credential = "refresh"
		grant, lookupErr := e.state.lookupRefresh(f.Get("refresh_token"))
		if lookupErr != nil {
			unavailable(w)
			return
		}
		if grant == "" {
			e.refuseToken(w, credential, "invalid_grant")
			return
		}
		if !e.takeRefresh(grant) {
			w.Header().Set("Retry-After", "10")
			oauthError(w, 429, "temporarily_unavailable")
			return
		}
		pair, id, revoked, err = e.state.refresh(f.Get("refresh_token"), f.Get("client_id"), f.Get("resource"), f.Get("scope"))
	default:
		e.refuseToken(w, "grant_type", "unsupported_grant_type")
		return
	}
	for _, old := range evicted {
		e.cancelGrant(r.Context(), old)
		e.audit.event("grant_retired", old, "")
	}
	if revoked != "" {
		e.cancelGrant(r.Context(), id)
		e.audit.event(revoked, id, "")
	}
	switch {
	case errors.Is(err, errInvalidGrant):
		e.refuseToken(w, credential, "invalid_grant")
		return
	case errors.Is(err, errInvalidScope):
		e.refuseToken(w, "scope", "invalid_scope")
		return
	case err != nil:
		unavailable(w)
		return
	}
	e.audit.event("token_issued", id, a.key)
	jsonReply(w, 200, pair)
}

func (e *Engine) revoke(w http.ResponseWriter, r *http.Request) {
	f, err := parseAppForm(r, "token", "client_id", "token_type_hint")
	if err != nil || f.Get("client_id") == "" {
		oauthError(w, 400, "invalid_request")
		return
	}
	// RFC 7009 answers 200 for an unknown token; finding none needs no write.
	if e.state.lookupToken(f.Get("token"), f.Get("client_id")) == "" {
		w.WriteHeader(200)
		return
	}
	id, err := e.state.revokeToken(f.Get("token"), f.Get("client_id"))
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if id != "" {
		e.cancelGrant(r.Context(), id)
		e.audit.event("grant_revoked", id, "")
	}
	w.WriteHeader(200)
}
