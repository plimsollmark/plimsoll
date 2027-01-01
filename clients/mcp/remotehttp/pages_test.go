package remotehttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pageHost stands in for the two apps' own sites: one local TLS server whose certificate
// names both hosts, signed by an authority only these tests hold. No test reaches the real
// sites. Unless a test says otherwise it serves each app's page as saved, word for word.
type pageHost struct {
	server  *httptest.Server
	roots   *x509.CertPool
	mu      sync.Mutex
	serve   map[string]http.HandlerFunc // by host; none: the saved page
	seen    []string                    // "host/path?query" of each request
	carried []string                    // anything a request carried that it should not
	conns   int
}

var pageHostCertificate = sync.OnceValues(func() (tls.Certificate, *x509.CertPool) {
	authorityKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	authority := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		panic(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "the two apps' hosts"}, DNSNames: []string{"claude.ai", "chatgpt.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, authority, &key.PublicKey, authorityKey)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(authorityDER)
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}, pool
})

func newPageHost(t *testing.T) *pageHost {
	t.Helper()
	h := &pageHost{serve: map[string]http.HandlerFunc{}}
	certificate, roots := pageHostCertificate()
	h.roots = roots
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(h.handle))
	h.server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	h.server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			h.mu.Lock()
			h.conns++
			h.mu.Unlock()
		}
	}
	h.server.StartTLS()
	t.Cleanup(h.server.Close)
	return h
}

func savedPage(t testing.TB, a testApp) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", a.key+"-client-metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (h *pageHost) handle(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.seen = append(h.seen, r.Host+r.URL.RequestURI())
	for _, name := range []string{"Cookie", "Authorization", "Proxy-Authorization", "Origin", "Referer"} {
		if r.Header.Get(name) != "" {
			h.carried = append(h.carried, name)
		}
	}
	if r.Method != "GET" || r.ContentLength > 0 {
		h.carried = append(h.carried, "a method or a body")
	}
	serve := h.serve[r.Host]
	h.mu.Unlock()
	if serve != nil {
		serve(w, r)
		return
	}
	for _, a := range testApps {
		if "https://"+r.Host+r.URL.RequestURI() == a.id {
			raw, err := os.ReadFile(filepath.Join("testdata", a.key+"-client-metadata.json"))
			if err != nil {
				http.Error(w, "no saved page", 500)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
			return
		}
	}
	http.NotFound(w, r)
}

// door is the way to the stand-in: every page's host is dialed at its address, its
// authority is believed, and its loopback address counts as allowed.
func (h *pageHost) door() door {
	return door{dialTo: h.server.Listener.Addr().String(), roots: h.roots, allow: netip.Addr.IsLoopback}
}

func (h *pageHost) install(e *Engine) { e.pages = newPages(h.door()) }

// set replaces what the stand-in answers for an app's host; nil brings the saved page back.
func (h *pageHost) set(a testApp, serve http.HandlerFunc) {
	u, _ := url.Parse(a.id)
	h.mu.Lock()
	defer h.mu.Unlock()
	if serve == nil {
		delete(h.serve, u.Host)
		return
	}
	h.serve[u.Host] = serve
}

func (h *pageHost) requests() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.seen)
}

func (h *pageHost) connections() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns
}

// page answers with a JSON body; each header is "Name: value".
func page(body []byte, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for _, h := range headers {
			name, value, _ := strings.Cut(h, ": ")
			w.Header().Set(name, value)
		}
		_, _ = w.Write(body)
	}
}

// changed is an app's saved page with some fields replaced (nil removes one).
func changed(t testing.TB, a testApp, fields map[string]any) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(savedPage(t, a), &doc); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func authorizeAs(e *Engine, a testApp) *httptest.ResponseRecorder {
	return request(e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, strings.Repeat("z", 43)).Encode(), nil, browser{})
}

func auditCount(t *testing.T, f *fixture, event string) int {
	t.Helper()
	return strings.Count(auditText(t, f), `"event":"`+event+`"`)
}

// later sets the page checker's clock to d after the fixture's start. The clock stands still
// between calls, so a test can look just before a deadline and exactly at it.
func later(f *fixture, d time.Duration) {
	at := f.start.Add(d)
	f.e.pages.mu.Lock()
	f.e.pages.now = func() time.Time { return at }
	f.e.pages.mu.Unlock()
}

// The two apps' pages as their sites served them on 2027-01-01 say what this server needs:
// the id, a name, the app's return address, and "none" as a way to ask for a token. The Claude
// page says so in token_endpoint_auth_method; the ChatGPT page names private_key_jwt there
// and lists "none" beside it in token_endpoint_auth_methods_supported.
func TestTheTwoAppsSavedPagesAreAccepted(t *testing.T) {
	for _, a := range testApps {
		served, _ := appByID(a.id)
		if reason := pageSays(savedPage(t, a), served); reason != "" {
			t.Errorf("%s's saved page is refused: %s", a.name, reason)
		}
	}
	var chatgpt struct {
		Method  string   `json:"token_endpoint_auth_method"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(savedPage(t, testChatGPT), &chatgpt); err != nil || chatgpt.Method != "private_key_jwt" || !slices.Contains(chatgpt.Methods, "none") {
		t.Fatalf("ChatGPT's saved page is not the one this test is about: %+v %v", chatgpt, err)
	}
	// A list alone says it too.
	claude, _ := appByID(testClaude.id)
	if reason := pageSays(changed(t, testClaude, map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"none"}}), claude); reason != "" {
		t.Errorf("a page with none in its list and no method beside it is refused: %s", reason)
	}
	f := newFixture(t)
	for _, a := range testApps {
		requireStatus(t, authorizeAs(f.e, a), 200)
	}
	if got := f.pages.requests(); !slices.Equal(got, []string{"claude.ai/oauth/mcp-oauth-client-metadata", "chatgpt.com/oauth/client.json"}) {
		t.Fatalf("the pages read were %q", got)
	}
	f.pages.mu.Lock()
	carried := f.pages.carried
	f.pages.mu.Unlock()
	if carried != nil {
		t.Fatalf("the read of a page carried %q", carried)
	}
}

// A page that does not say what it must, or cannot be read as required, refuses the sign-in:
// no approval page, one fixed audit word for the cause, nothing kept but when the page may be
// read again, and a sign-in 5 seconds later reads it again.
func TestAPageThatIsNotWhatItMustBeRefusesTheSignIn(t *testing.T) {
	f := newFixture(t)
	a, other := testClaude, testChatGPT
	big := changed(t, a, map[string]any{"padding": strings.Repeat("x", pageSizeLimit)})
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	cases := []struct {
		name   string
		word   string
		status int
		serve  http.HandlerFunc
	}{
		{"no none anywhere", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": "client_secret_basic"}))},
		{"no method at all", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": nil}))},
		{"a key and a list without none", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": []string{"private_key_jwt", "None", "none "}}))},
		{"a method that is not text", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": []string{"none"}}))},
		{"none alone, beside a list without it", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}))},
		{"none alone, beside an empty list", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_methods_supported": []string{}}))},
		{"none alone, beside a list that is text", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_methods_supported": "none"}))},
		{"none alone, beside a list that is null", pageMethod, 400, page(bytes.Replace(savedPage(t, a), []byte("{"), []byte(`{"token_endpoint_auth_methods_supported":null,`), 1))},
		{"a list that holds something else than text", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_methods_supported": []any{"none", nil}}))},
		{"a method that is not in the list beside it", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": []string{"none"}}))},
		{"a method that is not text, beside a good list", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": 7, "token_endpoint_auth_methods_supported": []string{"none"}}))},
		{"a shared secret as the method, none in the list", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_method": "client_secret_post", "token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"}}))},
		{"a shared secret in the list alone", pageMethod, 400, page(changed(t, a, map[string]any{"token_endpoint_auth_methods_supported": []string{"none", "client_secret_jwt"}}))},
		{"a client_secret", pageSecret, 400, page(changed(t, a, map[string]any{"client_secret": "x"}))},
		{"a client_secret that is null", pageSecret, 400, page(bytes.Replace(savedPage(t, a), []byte("{"), []byte(`{"client_secret":null,`), 1))},
		{"a client_secret_expires_at", pageSecret, 400, page(changed(t, a, map[string]any{"client_secret_expires_at": 0}))},
		{"no client_name", pageName, 400, page(changed(t, a, map[string]any{"client_name": nil}))},
		{"an empty client_name", pageName, 400, page(changed(t, a, map[string]any{"client_name": ""}))},
		{"a client_name that is not text", pageName, 400, page(changed(t, a, map[string]any{"client_name": 7}))},
		{"the other app's client_id", pageClientID, 400, page(changed(t, a, map[string]any{"client_id": other.id}))},
		{"a near spelling of the client_id", pageClientID, 400, page(changed(t, a, map[string]any{"client_id": a.id + "/"}))},
		{"no client_id", pageClientID, 400, page(changed(t, a, map[string]any{"client_id": nil}))},
		{"a client_id under another letter case", pageClientID, 400, page(bytes.Replace(savedPage(t, a), []byte(`"client_id"`), []byte(`"Client_ID"`), 1))},
		{"the other app's return address alone", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": []string{other.redirect}}))},
		{"a near spelling of the return address", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": []string{a.redirect + "/", strings.ToUpper(a.redirect)}}))},
		{"no return address", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": nil}))},
		{"a return address that is not a list", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": a.redirect}))},
		{"a list of return addresses that holds something else too", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": []any{a.redirect, 7}}))},
		{"one byte over the size limit", pageSize, 400, page(big[:pageSizeLimit+1])},
		{"far over the size limit", pageSize, 400, page(bytes.Repeat([]byte(" "), 4<<20))},
		{"a page without end", pageSize, 400, func(w http.ResponseWriter, r *http.Request) {
			// Refused once it is one byte over, not read for as long as the time allows.
			w.Header().Set("Content-Type", "application/json")
			for block := bytes.Repeat([]byte(" "), 4<<10); r.Context().Err() == nil; {
				if _, err := w.Write(block); err != nil {
					return
				}
			}
		}},
		{"a redirect", pageRedirected, 400, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				page(savedPage(t, a))(w, r)
				return
			}
			http.Redirect(w, r, "/moved", http.StatusFound)
		}},
		{"a permanent redirect to another host", pageRedirected, 400, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://chatgpt.com/oauth/client.json", http.StatusPermanentRedirect)
		}},
		{"not found", pageStatus, 400, http.NotFound},
		{"refused by the site", pageStatus, 400, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			_, _ = w.Write(savedPage(t, a))
		}},
		{"the site is too busy", pageSiteBusy, 503, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }},
		{"a fault at the site", pageSiteBusy, 503, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }},
		{"the site is down for a moment", pageSiteBusy, 503, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			_, _ = w.Write(savedPage(t, a))
		}},
		{"the last status of a site's own fault", pageSiteBusy, 503, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(599) }},
		{"a 206 with the page", pageStatus, 400, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(206)
			_, _ = w.Write(savedPage(t, a))
		}},
		{"the page as HTML", pageType, 400, page(savedPage(t, a), "Content-Type: text/html; charset=utf-8")},
		{"the page with no type", pageType, 400, func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Content-Type"] = nil
			_, _ = w.Write(savedPage(t, a))
		}},
		{"HTML called JSON", pageJSON, 400, page([]byte("<!doctype html><title>Just a moment...</title>"))},
		{"a list", pageJSON, 400, page(append(append([]byte("["), savedPage(t, a)...), ']'))},
		{"two pages in one", pageJSON, 400, page(append(savedPage(t, a), savedPage(t, a)...))},
		{"an empty answer", pageJSON, 400, page(nil)},
		{"an answer that never comes", pageSlow, 503, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-stall:
			case <-r.Context().Done():
			}
		}},
		{"a page that stops halfway", pageSlow, 503, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(savedPage(t, a)[:40])
			w.(http.Flusher).Flush()
			select {
			case <-stall:
			case <-r.Context().Done():
			}
		}},
		{"a connection cut before the answer", pageUnreachable, 503, func(w http.ResponseWriter, r *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = c.Close()
			}
		}},
	}
	for i, c := range cases {
		later(f, time.Duration(i)*pageFloor) // past the time the case before is held for
		f.pages.set(a, c.serve)
		// Only the cases that wait for the time limit run under a short one: a busy machine
		// must not turn another case into a slow page.
		f.e.pages.limit = pageTimeLimit
		if c.word == pageSlow {
			f.e.pages.limit = 300 * time.Millisecond
		}
		f.e.mu.Lock()
		f.e.refusals = bucket{} // the budget of refusal lines is another test's subject
		f.e.mu.Unlock()
		event := "authorize_refused_page_" + c.word
		before, asked := auditCount(t, f, event), len(f.pages.requests())
		r := authorizeAs(f.e, a)
		if r.Code != c.status || (c.status == 503) != (r.Header().Get("Retry-After") != "") || strings.Contains(r.Body.String(), "data-tx") || r.Header().Get("Location") != "" || len(r.Result().Cookies()) != 0 {
			t.Errorf("%s: answered %d, want a plain %d", c.name, r.Code, c.status)
		}
		if n := auditCount(t, f, event) - before; n != 1 {
			t.Errorf("%s: %d audit lines say %s, want 1", c.name, n, event)
		}
		if n := len(f.pages.requests()) - asked; n != 1 {
			t.Errorf("%s: the page was asked for %d times, want once", c.name, n)
		}
		f.e.pages.mu.Lock()
		kept := len(f.e.pages.last) == 1 && !f.e.pages.last[a.key].accepted && len(f.e.pages.busy) == 0
		f.e.pages.mu.Unlock()
		if !kept {
			t.Errorf("%s: a refused page left more behind than its time", c.name)
		}
	}
	later(f, time.Duration(len(cases))*pageFloor)
	if slices.Contains(f.pages.requests(), "claude.ai/moved") {
		t.Error("a redirect was followed")
	}
	requireStatus(t, authorizeAs(f.e, other), 200)
	f.pages.set(a, nil)
	requireStatus(t, authorizeAs(f.e, a), 200)
	if strings.Contains(auditText(t, f), "Just a moment") || strings.Contains(auditText(t, f), "padding") {
		t.Error("text of a page reached the audit trail")
	}
}

// A page is dialed at a public address only. The stand-in listens on loopback, so under the
// real rule the read is refused before a connection is made, by its number and by a name
// that resolves to it; and a sign-in that needed it is refused with its own word.
func TestAPageIsReadFromAPublicAddressOnly(t *testing.T) {
	f := newFixture(t)
	_, port, _ := net.SplitHostPort(f.pages.server.Listener.Addr().String())
	before := f.pages.connections()
	for _, to := range []string{f.pages.server.Listener.Addr().String(), net.JoinHostPort("localhost", port)} {
		f.e.pages = newPages(door{dialTo: to, roots: f.pages.roots})
		r := authorizeAs(f.e, testClaude)
		if r.Code != 503 || strings.Contains(r.Body.String(), "data-tx") {
			t.Errorf("a page at %s: answered %d, want 503", to, r.Code)
		}
	}
	if n := auditCount(t, f, "authorize_refused_page_address"); n != 2 {
		t.Errorf("%d audit lines name the address, want 2", n)
	}
	if n := f.pages.connections() - before; n != 0 {
		t.Errorf("%d connections were made to an address that is not public", n)
	}
	for text, public := range map[string]bool{
		"160.79.104.10": true, "104.18.32.47": true, "2606:4700::6812:202f": true, "8.8.8.8": true,
		"127.0.0.1": false, "127.255.255.254": false, "::1": false, "0.0.0.0": false, "::": false,
		"10.0.0.1": false, "172.16.0.1": false, "172.31.255.255": false, "192.168.1.1": false,
		"169.254.169.254": false, "fe80::1": false, "fc00::1": false, "fd12:3456::1": false,
		"100.64.0.1": false, "100.100.100.100": false, "198.18.0.1": false, "192.0.0.8": false,
		"192.0.2.1": false, "198.51.100.1": false, "203.0.113.1": false, "224.0.0.1": false,
		"240.0.0.1": false, "255.255.255.255": false, "ff02::1": false, "2001:db8::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true,
		"64:ff9b::7f00:1": false, "64:ff9b:1::1": false, "2002:7f00:1::1": false, "2001::1": false,
		"fec0::1": false, "100::1": false, "0.1.2.3": false,
	} {
		if got := publicAddress(netip.MustParseAddr(text)); got != public {
			t.Errorf("publicAddress(%s) is %v, want %v", text, got, public)
		}
	}
	if publicAddress(netip.Addr{}) || publicAddress(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("no address, or an address with a zone, counts as public")
	}
}

// The client that reads pages is its own: no proxy from the environment, no cookies kept,
// no redirect followed, no connection kept for a later read. Held here by its settings,
// for the real door as for the stand-in's.
func TestThePageReaderIsItsOwnClient(t *testing.T) {
	for name, p := range map[string]*pages{"real": newPages(door{}), "stand-in": newPages(newPageHost(t).door())} {
		transport, ok := p.client.Transport.(*http.Transport)
		if !ok || transport.Proxy != nil || !transport.DisableKeepAlives || transport.DialContext == nil || transport.MaxResponseHeaderBytes == 0 || transport.MaxResponseHeaderBytes > 64<<10 {
			t.Errorf("%s: the page reader's transport is not its own: %+v", name, transport)
		}
		// Go's transport lets a connection attempt outlive its request's time limit, so
		// connecting and the handshake each need a limit of their own.
		if p.dialer.Timeout != 5*time.Second || transport.TLSHandshakeTimeout != 5*time.Second {
			t.Errorf("%s: connecting may take %v and the handshake %v, want 5 s each", name, p.dialer.Timeout, transport.TLSHandshakeTimeout)
		}
		if p.client.Jar != nil || p.client.CheckRedirect == nil || p.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Errorf("%s: the page reader keeps cookies or follows redirects", name)
		}
		if p.limit != 5*time.Second {
			t.Errorf("%s: the whole read may take %v, want 5 s", name, p.limit)
		}
	}
	if pageSizeLimit != 64<<10 || verdictLife != 5*time.Minute || pageFloor != 5*time.Second {
		t.Error("the size limit, how long an accepted page stands or the time between reads changed; the published page states 64 KiB, 5 minutes and 5 seconds")
	}
}

// An accepted page is not read again for five minutes, whatever its own headers say: less,
// more, not to be stored, already expired, or something nobody can read.
func TestAnAcceptedPageIsReadAgainAfterFiveMinutes(t *testing.T) {
	f := newFixture(t)
	a := testChatGPT
	for _, headers := range [][]string{
		nil,
		{"Cache-Control: no-store"},
		{"Cache-Control: max-age=1", "Age: 400"},
		{"Cache-Control: max-age=4294967296"},
		{"Cache-Control: max-age=soon"},
		{"Date: Thu, 01 Jan 2026 00:00:00 GMT", "Expires: Thu, 01 Jan 2026 00:30:00 GMT"},
	} {
		f.pages.set(a, page(savedPage(t, a), headers...))
		f.e.pages = newPages(f.pages.door())
		before := len(f.pages.requests())
		for _, s := range []struct {
			after time.Duration // on the checker's clock, since the first read
			reads int           // the reads so far
		}{{0, 1}, {6 * time.Second, 1}, {5*time.Minute - time.Nanosecond, 1}, {5 * time.Minute, 2}} {
			later(f, s.after)
			requireStatus(t, authorizeAs(f.e, a), 200)
			if n := len(f.pages.requests()) - before; n != s.reads {
				t.Errorf("%q, %v after the first read: %d reads, want %d", headers, s.after, n, s.reads)
			}
		}
	}
}

// Slow pages hold none of the public request slots, so a connected app still renews and
// revokes while sign-ins wait. Eight sign-ins arrive while both apps' pages hang: one read
// for each app is in flight, the other six are told at once to come back, and a renewal and
// a revocation are answered with only two public slots in the whole server.
func TestSlowPagesDoNotDelayARenewalOrARevocation(t *testing.T) {
	f := newFixture(t)
	first := signIn(t, f, testChatGPT, strings.Repeat("e", 43))
	second := signIn(t, f, testClaude, strings.Repeat("f", 43))
	later(f, verdictLife+time.Second)
	hang := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(hang) }) }
	t.Cleanup(letGo)
	arrived := make(chan struct{}, 16)
	for _, a := range testApps {
		saved := savedPage(t, a)
		f.pages.set(a, func(w http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			<-hang
			page(saved)(w, r)
		})
	}
	f.e.public = make(chan struct{}, 2)
	answers := make(chan int, 2)
	for _, a := range testApps {
		go func() { answers <- authorizeAs(f.e, a).Code }()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("the two reads did not start")
		}
	}
	for i := range 6 {
		start := time.Now()
		r := authorizeAs(f.e, testApps[i%2])
		if r.Code != 503 || r.Header().Get("Retry-After") == "" {
			t.Errorf("a sign-in that found its app's page being read got %d, want 503 and when to come back", r.Code)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("a sign-in waited %v behind another's read", took)
		}
	}
	if n := len(f.e.public); n != 0 {
		t.Fatalf("%d public request slots are held while pages are being read", n)
	}
	start := time.Now()
	requireStatus(t, request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {testChatGPT.id}, "refresh_token": {first.RefreshToken}}, browser{}), 200)
	requireStatus(t, request(f.e, "POST", "/oauth/revoke", url.Values{"client_id": {testClaude.id}, "token": {second.RefreshToken}}, browser{}), 200)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("a renewal and a revocation took %v while pages were being read", took)
	}
	if code := ping(f.e, second.AccessToken); code != 401 {
		t.Errorf("the revoked grant's call got %d", code)
	}
	select {
	case code := <-answers:
		t.Fatalf("a sign-in was answered %d while its page hung", code)
	default:
	}
	letGo()
	for range 2 {
		select {
		case code := <-answers:
			if code != 200 {
				t.Errorf("a sign-in whose page arrived got %d, want its approval page", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a sign-in did not finish once its page arrived")
		}
	}
	if n := auditCount(t, f, "authorize_refused_page_busy"); n != 6 {
		t.Errorf("%d audit lines say a read was in flight, want 6", n)
	}
	if n := len(f.pages.requests()); n != 4 {
		t.Errorf("the pages were asked for %d times, want 4 (two sign-ins, then one read for each app)", n)
	}
}

// A disable while a page is being read wins: the sign-in that was waiting is refused even
// though the page arrives and is good, and even though the server is enabled again by then;
// its verdict is dropped, so the next sign-in reads the page itself.
func TestADisableDuringAPageReadRefusesTheSignIn(t *testing.T) {
	f := newFixture(t)
	a := testClaude
	hang, arrived := make(chan struct{}), make(chan struct{}, 1)
	var once sync.Once
	letGo := func() { once.Do(func() { close(hang) }) }
	t.Cleanup(letGo)
	saved := savedPage(t, a)
	f.pages.set(a, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-hang
		page(saved)(w, r)
	})
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- authorizeAs(f.e, a) }()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("the read did not start")
	}
	if _, err := f.e.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Enable(); err != nil {
		t.Fatal(err)
	}
	letGo()
	r := <-answer
	if r.Code != 503 || strings.Contains(r.Body.String(), "data-tx") || len(r.Result().Cookies()) != 0 {
		t.Fatalf("the sign-in that waited through a disable got %d, want a plain 503", r.Code)
	}
	if n := auditCount(t, f, "authorize_refused_page_stopped"); n != 1 {
		t.Errorf("%d audit lines say the server was stopped meanwhile, want 1", n)
	}
	f.e.pages.mu.Lock()
	kept := len(f.e.pages.last) + len(f.e.pages.busy)
	f.e.pages.mu.Unlock()
	if kept != 0 {
		t.Errorf("a stopped read left %d entries behind, want none: it is no verdict", kept)
	}
	f.pages.set(a, nil)
	requireStatus(t, authorizeAs(f.e, a), 200)
	if n := len(f.pages.requests()); n != 2 {
		t.Errorf("the page was asked for %d times, want 2: the dropped read and the next sign-in's own", n)
	}
}

// Closing the server does not wait for a page: the read ends, its sign-in is refused, and
// Close returns.
func TestCloseDoesNotWaitForAPage(t *testing.T) {
	f := newFixture(t)
	hang, arrived := make(chan struct{}), make(chan struct{}, 1)
	t.Cleanup(func() { close(hang) })
	f.pages.set(testChatGPT, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	})
	answer := make(chan int, 1)
	go func() { answer <- authorizeAs(f.e, testChatGPT).Code }()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("the read did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := f.e.Close(ctx); err != nil {
		t.Fatalf("Close waited for a page: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("Close took %v with a page being read", took)
	}
	if code := <-answer; code != 503 {
		t.Errorf("the sign-in whose read was ended got %d, want 503", code)
	}
}

// Nothing of a page is kept: not on the approval page, not in the sealed approval, not in
// the code's record, not in the audit trail. A page of exactly the size limit signs in, and
// the name the owner is shown is the server's own.
func TestNothingOfAPageIsKept(t *testing.T) {
	f := newFixture(t)
	a := testChatGPT
	body := changed(t, a, map[string]any{"client_name": "PAGEMARK <script>alert(1)</script>", "logo_uri": "https://pagemark.test/PAGEMARK.png", "padding": ""})
	body = changed(t, a, map[string]any{"client_name": "PAGEMARK <script>alert(1)</script>", "logo_uri": "https://pagemark.test/PAGEMARK.png", "padding": strings.Repeat("PAGEMARK", pageSizeLimit)[:pageSizeLimit-len(body)]})
	if len(body) != pageSizeLimit {
		t.Fatalf("the page is %d bytes, want exactly the limit", len(body))
	}
	f.pages.set(a, page(body, "Set-Cookie: PAGEMARK=1", "X-Pagemark: PAGEMARK"))
	v := strings.Repeat("w", 43)
	r := request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, v).Encode(), nil, browser{})
	b := browserOf(t, r)
	if !strings.Contains(r.Body.String(), "<b>ChatGPT</b>") {
		t.Error("the approval page does not show the server's own name for the app")
	}
	sealed, _, _ := strings.Cut(b.tx, ".")
	approval, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(approval) > 1024 {
		t.Fatalf("the sealed approval is %d bytes (%v); it should hold the request and nothing of a 64 KiB page", len(approval), err)
	}
	login(t, f, b)
	consent := request(f.e, "POST", "/oauth/authorize", url.Values{"tx": {b.tx}, "csrf": {b.csrf}, "decision": {"approve"}}, b)
	requireStatus(t, consent, 303)
	state, err := os.ReadFile(filepath.Join(f.cfg.StateDir, "state.json"))
	if err != nil || !bytes.Contains(state, []byte(`"client":"`+a.id+`"`)) {
		t.Fatalf("the code's record is not in the state file (%v)", err)
	}
	for place, text := range map[string]string{"the approval page": r.Body.String(), "the approval page's headers": strings.Join(r.Header().Values("Set-Cookie"), " "), "the sealed approval": string(approval), "the state file": string(state), "the answer to the approval": consent.Header().Get("Location") + consent.Body.String(), "the audit trail": auditText(t, f)} {
		if strings.Contains(strings.ToLower(text), "pagemark") {
			t.Errorf("text of the page is in %s", place)
		}
	}
	f.e.pages.mu.Lock()
	kept, accepted := len(f.e.pages.last), f.e.pages.last[a.key].accepted
	f.e.pages.mu.Unlock()
	if kept != 1 || !accepted {
		t.Errorf("the checker holds %d verdicts (accepted: %v), want the one that accepted the page", kept, accepted)
	}
}

// A page that turns bad after a grant refuses the next sign-in and leaves the grant alone:
// it still calls, renews and revokes, and none of those reads the page.
func TestAPageThatTurnsBadKeepsTheGrantAndRefusesTheNextSignIn(t *testing.T) {
	f := newFixture(t)
	a := testClaude
	pair := signIn(t, f, a, strings.Repeat("g", 43))
	f.pages.set(a, page(changed(t, a, map[string]any{"redirect_uris": []string{"https://claude.ai/api/mcp/another_callback"}})))
	// Inside the verdict's five minutes the page is not read, so the change is not seen yet.
	later(f, time.Minute)
	requireStatus(t, authorizeAs(f.e, a), 200)
	later(f, verdictLife)
	requireStatus(t, authorizeAs(f.e, a), 400)
	later(f, verdictLife+pageFloor)
	requireStatus(t, authorizeAs(f.e, a), 400)
	if n := auditCount(t, f, "authorize_refused_page_return_address"); n != 2 {
		t.Errorf("%d audit lines say the page lacks the return address, want 2", n)
	}
	asked := len(f.pages.requests())
	if asked != 3 {
		t.Errorf("the page was asked for %d times, want 3", asked)
	}
	if code := ping(f.e, pair.AccessToken); code != 200 {
		t.Errorf("the grant's call got %d after the page turned bad", code)
	}
	r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {a.id}, "refresh_token": {pair.RefreshToken}}, browser{})
	requireStatus(t, r, 200)
	var renewed tokenPair
	_ = json.Unmarshal(r.Body.Bytes(), &renewed)
	requireStatus(t, request(f.e, "POST", "/oauth/revoke", url.Values{"client_id": {a.id}, "token": {renewed.RefreshToken}}, browser{}), 200)
	if n := len(f.pages.requests()); n != asked {
		t.Errorf("a call, a renewal or a revocation read the page (%d more reads)", n-asked)
	}
}

// visit opens the sign-in address over real HTTP as one visitor, by the address the proxy
// saw, and hangs up after patience. It returns the status, or 0 when it left first.
func visit(t *testing.T, server, visitor string, a testApp, patience time.Duration) int {
	ctx, leave := context.WithTimeout(t.Context(), patience)
	defer leave()
	r, err := http.NewRequestWithContext(ctx, "GET", server+"/oauth/authorize?"+authorizeQuery(a.id, a.redirect, strings.Repeat("z", 43)).Encode(), nil)
	if err != nil {
		t.Error(err)
		return 0
	}
	r.Host = "mcp.example.test"
	r.Header.Set("X-Forwarded-For", visitor)
	response, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return 0
	}
	_ = response.Body.Close()
	return response.StatusCode
}

// An app's page is read for the server, not for whoever asked first. One visitor keeps
// three sign-ins going and leaves each before the page has arrived; another visitor still
// gets the approval page, and the page is read once, whatever its cache header says.
func TestAVisitorWhoLeavesDoesNotEndThePageRead(t *testing.T) {
	for _, cache := range []string{"public, max-age=300", "no-store"} {
		t.Run(cache, func(t *testing.T) {
			f := newFixture(t)
			later(f, 0)
			a := testClaude
			f.e.cfg.VisitorHeader = "X-Forwarded-For"
			saved := savedPage(t, a)
			f.pages.set(a, func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(100 * time.Millisecond)
				page(saved, "Cache-Control: "+cache)(w, r)
			})
			server := httptest.NewServer(f.e)
			defer server.Close()
			stop := make(chan struct{})
			var strangers sync.WaitGroup
			for range 3 {
				strangers.Go(func() {
					for {
						select {
						case <-stop:
							return
						default:
							visit(t, server.URL, "198.51.100.7", a, 40*time.Millisecond)
						}
					}
				})
			}
			defer strangers.Wait()
			defer close(stop)
			for start := time.Now(); len(f.pages.requests()) == 0; time.Sleep(time.Millisecond) {
				if time.Since(start) > 3*time.Second {
					t.Fatal("no sign-in asked for the page")
				}
			}
			for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
				if visit(t, server.URL, "203.0.113.9", a, 5*time.Second) == 200 {
					break
				}
				if time.Since(start) > 3*time.Second {
					t.Fatalf("no approval page in 3 s while another visitor asks and leaves; the page was asked for %d times", len(f.pages.requests()))
				}
			}
			for i := range 20 {
				if code := visit(t, server.URL, "203.0.113.9", a, 5*time.Second); code != 200 {
					t.Errorf("sign-in %d after the first accepted one got %d", i, code)
				}
			}
			if n := len(f.pages.requests()); n != 1 {
				t.Errorf("the page was asked for %d times, want once", n)
			}
		})
	}
}

// The time limit ends the connection and not only the wait. A host that takes connections
// and never says a word gets four reads, each refused as slow; once the limits on
// connecting and on the handshake have passed, none of their connections is left open.
func TestASilentHostKeepsNoConnection(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	opened, closed := make(chan struct{}, 16), make(chan struct{}, 16)
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			opened <- struct{}{}
			go func() {
				_, _ = io.Copy(io.Discard, c) // until the other side closes
				_ = c.Close()
				closed <- struct{}{}
			}()
		}
	}()
	p := newPages(door{dialTo: silent.Addr().String(), allow: netip.Addr.IsLoopback})
	const reads = 4
	for range reads {
		if _, reason := p.read(t.Context(), testClaude.id, 100*time.Millisecond); reason != pageSlow {
			t.Fatalf("a read of a silent host was refused as %q, want %q", reason, pageSlow)
		}
	}
	end := time.After(pageTimeLimit + 3*time.Second)
	for i := range 2 * reads {
		from := opened
		if i >= reads {
			from = closed
		}
		select {
		case <-from:
		case <-end:
			t.Fatalf("%d of %d connections are still open %v after the last read was refused", 2*reads-i, reads, pageTimeLimit+3*time.Second)
		}
	}
}

// After a page or a site is refused, 5 seconds pass before the page is read again, and the
// refusal is not given again meanwhile: a sign-in then is told to come back, under a word of
// its own, also when the site is well again. A disable forgets the wait.
func TestARefusedPageIsReadAtMostOnceInFiveSecondsAndNotRefusedAgainUnread(t *testing.T) {
	f := newFixture(t)
	a := testClaude
	at := time.Duration(0)
	ask := func(name string, want int) {
		t.Helper()
		if r := authorizeAs(f.e, a); r.Code != want || (want == 503) != (r.Header().Get("Retry-After") == "5") {
			t.Fatalf("%s: answered %d (come back after %q), want %d", name, r.Code, r.Header().Get("Retry-After"), want)
		}
	}
	for _, c := range []struct {
		name, word string
		status     int
		serve      http.HandlerFunc
	}{
		{"refused by the site", pageStatus, 400, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }},
		{"no return address", pageReturnAddress, 400, page(changed(t, a, map[string]any{"redirect_uris": nil}))},
		{"a connection cut", pageUnreachable, 503, func(w http.ResponseWriter, r *http.Request) {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
		}},
	} {
		f.e.mu.Lock()
		f.e.refusals = bucket{}
		f.e.mu.Unlock()
		word, before := "authorize_refused_page_"+c.word, len(f.pages.requests())
		said, held := auditCount(t, f, word), auditCount(t, f, "authorize_refused_page_held")
		f.pages.set(a, c.serve)
		later(f, at)
		ask(c.name, c.status)
		f.pages.set(a, nil) // the site is well again
		for _, after := range []time.Duration{0, 5*time.Second - time.Nanosecond} {
			later(f, at+after)
			for range 10 {
				ask(c.name+", asked again at once", 503)
			}
		}
		if n := len(f.pages.requests()) - before; n != 1 {
			t.Errorf("%s: %d reads inside 5 seconds, want 1", c.name, n)
		}
		if n, h := auditCount(t, f, word)-said, auditCount(t, f, "authorize_refused_page_held")-held; n != 1 || h != 20 {
			t.Errorf("%s: %d audit lines say why and %d say the page is not asked for yet, want 1 and 20", c.name, n, h)
		}
		at += 5 * time.Second
		later(f, at)
		ask(c.name+", 5 seconds later", 200)
		at += verdictLife
	}
	f.pages.set(a, http.NotFound)
	later(f, at)
	ask("not found", 400)
	f.pages.set(a, nil)
	ask("not found, asked again at once", 503)
	if _, err := f.e.Disable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Enable(); err != nil {
		t.Fatal(err)
	}
	ask("after a disable", 200)
}

// A sign-in that gave its place among the public requests back while its app's page was
// read takes one again before it goes on. With every place taken by then it is told to come
// back, and once a place is free it is answered from the same read.
func TestASignInTakesItsPlaceBackAfterThePageRead(t *testing.T) {
	f := newFixture(t)
	a := testClaude
	hang, arrived := make(chan struct{}), make(chan struct{}, 1)
	var once sync.Once
	letGo := func() { once.Do(func() { close(hang) }) }
	t.Cleanup(letGo)
	saved := savedPage(t, a)
	f.pages.set(a, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-hang
		page(saved)(w, r)
	})
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- authorizeAs(f.e, a) }()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("the read did not start")
	}
	for range cap(f.e.public) {
		f.e.public <- struct{}{}
	}
	letGo()
	r := <-answer
	if r.Code != 429 || r.Header().Get("Retry-After") == "" || strings.Contains(r.Body.String(), "data-tx") || len(r.Result().Cookies()) != 0 {
		t.Errorf("a sign-in with no place to take back got %d, want a plain 429 and when to come back", r.Code)
	}
	if n := len(f.e.public); n != cap(f.e.public) {
		t.Fatalf("%d of %d places are held after the refusal: it gave back one it never took", n, cap(f.e.public))
	}
	<-f.e.public
	requireStatus(t, authorizeAs(f.e, a), 200)
	if n := len(f.pages.requests()); n != 1 {
		t.Errorf("the page was asked for %d times, want once", n)
	}
	for len(f.e.public) > 0 {
		<-f.e.public
	}
}
