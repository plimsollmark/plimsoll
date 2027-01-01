package remotehttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The two apps this server knows, written out a second time on purpose: a change to the
// server's own table that these tests do not expect fails here.
type testApp struct{ key, name, id, redirect string }

var (
	testClaude  = testApp{"claude", "Claude", "https://claude.ai/oauth/mcp-oauth-client-metadata", "https://claude.ai/api/mcp/auth_callback"}
	testChatGPT = testApp{"chatgpt", "ChatGPT", "https://chatgpt.com/oauth/client.json", "https://chatgpt.com/connector_platform_oauth_redirect"}
	testApps    = []testApp{testClaude, testChatGPT}
)

func authorizeQuery(id, redirect, verifier string) url.Values {
	return url.Values{"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"}, "resource": {testOrigin + "/mcp"}, "scope": {"code:run offline_access"}, "state": {"opaque-owner-state"}, "code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
}

// signIn takes one app through the approval page, the owner's passkey, the approval and
// the code exchange.
func signIn(t *testing.T, f *fixture, a testApp, verifier string) tokenPair {
	t.Helper()
	page := request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, verifier).Encode(), nil, browser{})
	b := browserOf(t, page)
	login(t, f, b)
	r := request(f.e, "POST", "/oauth/authorize", url.Values{"tx": {b.tx}, "csrf": {b.csrf}, "decision": {"approve"}}, b)
	requireStatus(t, r, 303)
	u, err := url.Parse(r.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != a.redirect || u.Query().Get("iss") != testOrigin || u.Query().Get("code") == "" {
		t.Fatalf("%s: the answer did not go to the app's own return address: %s", a.name, u.Redacted())
	}
	r = request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {a.id}, "code": {u.Query().Get("code")}, "redirect_uri": {a.redirect}, "resource": {testOrigin + "/mcp"}, "code_verifier": {verifier}}, browser{})
	requireStatus(t, r, 200)
	var pair tokenPair
	if err = json.Unmarshal(r.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	return pair
}

func ping(e *Engine, access string) int {
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host = "mcp.example.test"
	r.Header.Set("Authorization", "Bearer "+access)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w.Code
}

func auditText(t *testing.T, f *fixture) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.cfg.StateDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// stateDirWith makes a state directory that holds one of the saved state files.
func stateDirWith(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// state-v1.json is a real version 1 state file, written by the last release that let an app
// sign itself up: one sign-up, one unspent code, one access token and one grant, and the
// owner's passkey. state-v1-secrets.json holds the raw values behind its hashes.
type v1Secrets struct {
	Written      time.Time `json:"written"`
	ClientID     string    `json:"client_id"`
	Code         string    `json:"code"`
	Verifier     string    `json:"verifier"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	PasskeyID    string    `json:"passkey_id"`
	PasskeyD     string    `json:"passkey_d"`
	PasskeyCount uint32    `json:"passkey_count"`
}

func readV1Secrets(t *testing.T) v1Secrets {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "state-v1-secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s v1Secrets
	if err = json.Unmarshal(raw, &s); err != nil || s.RefreshToken == "" || s.Written.IsZero() {
		t.Fatalf("the saved values are unreadable: %v", err)
	}
	return s
}

// A version 1 state file, which holds app sign-ups and what was issued under them, does not
// start the server and does not start an operator command: the one line says what to do, and
// the file is left as it was.
func TestAVersion1StateFileIsRefusedWithWhatToDo(t *testing.T) {
	dir := stateDirWith(t, "state-v1.json")
	before, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	_, err := New(Config{Listen: "127.0.0.1:8750", PublicURL: testOrigin, StateDir: dir, Enrollment: true})
	_, operatorErr := Operator(context.Background(), dir, "status")
	for name, err := range map[string]error{"start": err, "operator command": operatorErr} {
		if err == nil {
			t.Fatalf("%s: a version 1 state file was accepted", name)
		}
		line := err.Error()
		for _, want := range []string{"version 1", "move state.json", "enroll-http", "delete the old state.json"} {
			if !strings.Contains(line, want) {
				t.Errorf("%s: the refusal lacks %q: %s", name, want, line)
			}
		}
		if strings.Contains(line, "\n") {
			t.Errorf("%s: the refusal is more than one line: %q", name, line)
		}
	}
	after, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("a refused state file was changed")
	}
}

// state-v2-owner-only.json is state-v1.json with the origin, the owner and the owner's
// passkey kept, everything else dropped, and the version set to 2. The server starts on it,
// the kept passkey signs in, and nothing the version 1 file held is accepted: its code, its
// access token and its refresh token are refused although, by the store's clock, none of
// them has expired.
func TestAnOwnerOnlyVersion2FileStartsAndAcceptsNothingOld(t *testing.T) {
	secrets := readV1Secrets(t)
	d, err := base64.RawURLEncoding.DecodeString(secrets.PasskeyD)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := base64.RawURLEncoding.DecodeString(secrets.PasskeyID)
	key := &virtualKey{private: private, id: id, counter: secrets.PasskeyCount}
	f := serveFixture(t, Config{Listen: "127.0.0.1:8750", PublicURL: testOrigin, StateDir: stateDirWith(t, "state-v2-owner-only.json")}, key)
	// Ten seconds after the version 1 file was written: its one-minute code is still good.
	f.e.state.mu.Lock()
	f.e.state.now = func() time.Time { return secrets.Written.Add(10 * time.Second) }
	f.e.state.mu.Unlock()
	if c := f.e.owner().credentials; len(c) != 1 || !bytes.Equal(c[0].ID, id) {
		t.Fatalf("the owner's passkey was not kept: %d credentials", len(c))
	}
	if n := f.e.status().ActiveGrants; n != 0 {
		t.Fatalf("%d grants are active in a file that should hold none", n)
	}
	for _, client := range []string{secrets.ClientID, testChatGPT.id} {
		r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {secrets.RefreshToken}}, browser{})
		requireStatus(t, r, 400)
		r = request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {secrets.Code}, "redirect_uri": {testChatGPT.redirect}, "resource": {testOrigin + "/mcp"}, "code_verifier": {secrets.Verifier}}, browser{})
		requireStatus(t, r, 400)
	}
	if code := ping(f.e, secrets.AccessToken); code != 401 {
		t.Fatalf("the old access token got %d, want 401", code)
	}
	// The old sign-up's id is no app.
	requireStatus(t, request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(secrets.ClientID, testChatGPT.redirect, secrets.Verifier).Encode(), nil, browser{}), 400)
	// The kept passkey approves a new connection.
	if code := ping(f.e, signIn(t, f, testChatGPT, strings.Repeat("k", 43)).AccessToken); code != 200 {
		t.Fatalf("a call on the new connection got %d", code)
	}
}

// Only a client_id that is, byte for byte, one of the two apps' ids is an app. Every near
// spelling is refused as an unknown app, with one fixed audit word and nothing the caller
// typed in the trail.
func TestOnlyTheTwoExactAppIDsAreAnApp(t *testing.T) {
	f := newFixture(t)
	v := strings.Repeat("n", 43)
	for _, a := range testApps {
		requireStatus(t, request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, v).Encode(), nil, browser{}), 200)
		u, _ := url.Parse(a.id)
		near := map[string]string{
			"another path on the host":          "https://" + u.Host + "/oauth/SECRETMARK-other.json",
			"a parent path":                     "https://" + u.Host + "/oauth/",
			"the host alone":                    "https://" + u.Host,
			"a trailing slash":                  a.id + "/",
			"an upper-case host":                "https://" + strings.ToUpper(u.Host) + u.Path,
			"an upper-case path":                "https://" + u.Host + strings.ToUpper(u.Path),
			"an upper-case scheme":              "HTTPS://" + u.Host + u.Path,
			"the default port":                  "https://" + u.Host + ":443" + u.Path,
			"another port":                      "https://" + u.Host + ":8443" + u.Path,
			"a query":                           a.id + "?SECRETMARK=1",
			"an empty query":                    a.id + "?",
			"a fragment":                        a.id + "#SECRETMARK",
			"http":                              "http://" + u.Host + u.Path,
			"a host that ends in the host":      "https://SECRETMARK" + u.Host + u.Path,
			"a subdomain of the host":           "https://www." + u.Host + u.Path,
			"a host that starts with the host":  "https://" + u.Host + ".secretmark.test" + u.Path,
			"user info":                         "https://" + u.Host + "@secretmark.test" + u.Path,
			"a trailing dot on the host":        "https://" + u.Host + "." + u.Path,
			"a percent-encoded letter":          strings.Replace(a.id, "oauth", "%6fauth", 1),
			"a doubled slash":                   "https://" + u.Host + "/" + u.Path,
			"a dot segment":                     "https://" + u.Host + "/./" + strings.TrimPrefix(u.Path, "/"),
			"a leading space":                   " " + a.id,
			"a trailing space":                  a.id + " ",
			"a trailing newline":                a.id + "\n",
			"a trailing NUL":                    a.id + "\x00",
			"the id twice":                      a.id + a.id,
			"the return address as the id":      a.redirect,
			"an id an app once signed up under": "client_SECRETMARK",
			"no id":                             "",
		}
		for name, id := range near {
			r := request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(id, a.redirect, v).Encode(), nil, browser{})
			if r.Code != 400 || r.Header().Get("Location") != "" || strings.Contains(r.Body.String(), "data-tx") {
				t.Errorf("%s, %s: answered %d, want a plain 400", a.name, name, r.Code)
			}
			if strings.Contains(strings.ToLower(r.Body.String()), "secretmark") {
				t.Errorf("%s, %s: the answer repeats what the caller typed", a.name, name)
			}
		}
	}
	// Only the two exact ids were read, once each: nothing a stranger typed was asked for,
	// on either host, and no other connection was made.
	if got := f.pages.requests(); !slices.Equal(got, []string{"claude.ai/oauth/mcp-oauth-client-metadata", "chatgpt.com/oauth/client.json"}) || f.pages.connections() != 2 {
		t.Errorf("the stand-in for the two hosts saw %q over %d connections", got, f.pages.connections())
	}
	audit := auditText(t, f)
	if !strings.Contains(audit, `"event":"authorize_refused_unknown_client"`) {
		t.Error("no audit line names an unknown app")
	}
	if strings.Contains(strings.ToLower(audit), "secretmark") {
		t.Error("what the caller typed reached the audit trail")
	}
}

// An app's answers return to that app's own address and no other: one app's id with the
// other's return address is refused, with its own fixed audit word, and no answer is sent to
// the address asked for.
func TestAnAppsIDWithAnotherReturnAddressIsRefused(t *testing.T) {
	f := newFixture(t)
	v := strings.Repeat("r", 43)
	// Each app's page lists both return addresses: the table in the code decides, not the page.
	both := []string{testClaude.redirect, testChatGPT.redirect}
	for _, a := range testApps {
		f.pages.set(a, page(changed(t, a, map[string]any{"redirect_uris": both})))
		requireStatus(t, authorizeAs(f.e, a), 200)
	}
	later(f, verdictLife)
	wrong := map[string][2]string{
		"the Claude id, the ChatGPT return address": {testClaude.id, testChatGPT.redirect},
		"the ChatGPT id, the Claude return address": {testChatGPT.id, testClaude.redirect},
		"a trailing slash":                          {testClaude.id, testClaude.redirect + "/"},
		"a query":                                   {testChatGPT.id, testChatGPT.redirect + "?SECRETMARK=1"},
		"a loopback address":                        {testClaude.id, "http://127.0.0.1:43210/SECRETMARK"},
		"the app's own page":                        {testChatGPT.id, testChatGPT.id},
		"none":                                      {testClaude.id, ""},
	}
	for name, c := range wrong {
		r := request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(c[0], c[1], v).Encode(), nil, browser{})
		if r.Code != 400 || r.Header().Get("Location") != "" || strings.Contains(r.Body.String(), "data-tx") {
			t.Errorf("%s: answered %d, want a plain 400", name, r.Code)
		}
	}
	if n := len(f.pages.requests()); n != 2 {
		t.Errorf("a refused return address had a page read (%d reads, want the first 2)", n)
	}
	audit := auditText(t, f)
	if n := strings.Count(audit, `"event":"authorize_refused_redirect_not_the_apps"`); n != len(wrong) {
		t.Errorf("%d audit lines name a return address that is not the app's, want %d", n, len(wrong))
	}
	if strings.Contains(audit, "SECRETMARK") {
		t.Error("what the caller typed reached the audit trail")
	}
}

// Discovery tells an app that its id is the address of its own page, and offers no sign-up;
// the sign-up's address is an unknown route.
func TestDiscoveryNamesTheAppsOwnPageAndNoSignUp(t *testing.T) {
	f := newFixture(t)
	r := request(f.e, "GET", "/.well-known/oauth-authorization-server", nil, browser{})
	requireStatus(t, r, 200)
	var m map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["client_id_metadata_document_supported"] != true {
		t.Errorf("client_id_metadata_document_supported is %v, want true", m["client_id_metadata_document_supported"])
	}
	if _, ok := m["registration_endpoint"]; ok || strings.Contains(r.Body.String(), "register") {
		t.Error("discovery still offers a sign-up")
	}
	if methods, _ := m["token_endpoint_auth_methods_supported"].([]any); len(methods) != 1 || methods[0] != "none" {
		t.Errorf("token endpoint methods are %v, want none alone", m["token_endpoint_auth_methods_supported"])
	}
	for _, method := range []string{"POST", "GET", "OPTIONS"} {
		requireStatus(t, request(f.e, method, "/oauth/register", map[string]any{"redirect_uris": []string{testClaude.redirect}}, browser{}), 404)
	}
}

// Each app signs in under its id, calls a tool, renews its access and revokes it. The
// approval page names the app from the server's own table, and a token request that names
// the other app's id is refused.
func TestEachAppSignsInRenewsAndRevokes(t *testing.T) {
	f := newFixture(t)
	for i, a := range testApps {
		other := testApps[1-i]
		v := strings.Repeat(string(rune('a'+i)), 43)
		page := request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, v).Encode(), nil, browser{}).Body.String()
		for _, want := range []string{"<b>" + a.name + "</b>", "<code>" + a.id + "</code>", a.redirect} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: the approval page lacks %q", a.name, want)
			}
		}
		if strings.Contains(page, other.name) || strings.Contains(page, other.redirect) {
			t.Errorf("%s: the approval page names the other app", a.name)
		}
		pair := signIn(t, f, a, v)
		if pair.RefreshToken == "" || ping(f.e, pair.AccessToken) != 200 {
			t.Fatalf("%s: the new connection does not work", a.name)
		}
		refresh := func(client, token string) *httptest.ResponseRecorder {
			return request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}}, browser{})
		}
		requireStatus(t, refresh(other.id, pair.RefreshToken), 400)
		r := refresh(a.id, pair.RefreshToken)
		requireStatus(t, r, 200)
		var renewed tokenPair
		if err := json.Unmarshal(r.Body.Bytes(), &renewed); err != nil || renewed.RefreshToken == "" {
			t.Fatalf("%s: no renewed pair (%v)", a.name, err)
		}
		if code := ping(f.e, renewed.AccessToken); code != 200 {
			t.Fatalf("%s: a call after the renewal got %d", a.name, code)
		}
		// A revocation that names the other app changes nothing; the app's own ends the grant.
		requireStatus(t, request(f.e, "POST", "/oauth/revoke", url.Values{"client_id": {other.id}, "token": {renewed.RefreshToken}}, browser{}), 200)
		if code := ping(f.e, renewed.AccessToken); code != 200 {
			t.Fatalf("%s: the other app's revocation ended this app's grant (%d)", a.name, code)
		}
		requireStatus(t, request(f.e, "POST", "/oauth/revoke", url.Values{"client_id": {a.id}, "token": {renewed.RefreshToken}}, browser{}), 200)
		if code := ping(f.e, renewed.AccessToken); code != 401 {
			t.Fatalf("%s: a call after the revocation got %d, want 401", a.name, code)
		}
		requireStatus(t, refresh(a.id, renewed.RefreshToken), 400)
	}
	// One read of each page served both approval pages of its app; no token request,
	// call or revocation read anything.
	if got := f.pages.requests(); !slices.Equal(got, []string{"claude.ai/oauth/mcp-oauth-client-metadata", "chatgpt.com/oauth/client.json"}) {
		t.Errorf("the pages read were %q", got)
	}
}

// The allowances one app holds (half of the tool-call slots, half of the memory for request
// bodies) belong to the app, whichever of its grants asks: two grants of one app share them,
// and the other app's are untouched.
func TestAnAppsAllowancesAreTheAppsNotAGrants(t *testing.T) {
	f := newFixture(t)
	first := signIn(t, f, testChatGPT, strings.Repeat("p", 43)).AccessToken
	// The second grant comes from a sign-in after the first verdict ended, so its page was
	// read anew: what an app may hold does not follow the reads or their verdicts.
	later(f, verdictLife)
	second := signIn(t, f, testChatGPT, strings.Repeat("q", 43)).AccessToken
	claude := signIn(t, f, testClaude, strings.Repeat("s", 43)).AccessToken
	if n := len(f.pages.requests()); n != 3 {
		t.Fatalf("%d reads, want 3: the ChatGPT page twice and the Claude page once", n)
	}
	for _, token := range []string{first, second, claude} {
		if code := ping(f.e, token); code != 200 {
			t.Fatalf("a call with nothing held got %d", code)
		}
	}
	// ChatGPT holds its half of the body memory, as one body at the limit would.
	if !f.e.takeBody(testChatGPT.key, mcpBodyLimit) {
		t.Fatal("an app could not hold one body at the limit")
	}
	for name, token := range map[string]string{"first": first, "second": second} {
		if code := ping(f.e, token); code != 429 {
			t.Errorf("ChatGPT's %s grant got %d while ChatGPT held its half of the body memory, want 429", name, code)
		}
	}
	if code := ping(f.e, claude); code != 200 {
		t.Errorf("Claude got %d while ChatGPT held its half of the body memory", code)
	}
	f.e.bodyBudget.Release(mcpBodyLimit)
	f.e.mu.Lock()
	held := len(f.e.appBody) == 1 && f.e.appBody[testChatGPT.key] == mcpBodyLimit
	delete(f.e.appBody, testChatGPT.key)
	f.e.mu.Unlock()
	if !held {
		t.Error("the refused calls changed what the apps hold")
	}
	// Claude holds its half of the tool-call slots.
	var releases []func()
	for range cap(f.e.requests) / 2 {
		release, ok := f.e.takeAppSlot(testClaude.key)
		if !ok {
			t.Fatal("an app was refused a place within its half")
		}
		releases = append(releases, release)
	}
	if code := ping(f.e, claude); code != 429 {
		t.Errorf("Claude got %d while it held its half of the tool-call slots, want 429", code)
	}
	for _, token := range []string{first, second} {
		if code := ping(f.e, token); code != 200 {
			t.Errorf("ChatGPT got %d while Claude held its half of the tool-call slots", code)
		}
	}
	for _, release := range releases {
		release()
	}
	f.e.mu.Lock()
	left := len(f.e.appCalls) + len(f.e.appBody)
	f.e.mu.Unlock()
	if left != 0 {
		t.Errorf("%d allowance entries left behind", left)
	}
	// With every verdict gone and the pages unreadable, the grants call as before.
	f.e.pages = newPages(door{dialTo: "127.0.0.1:9", roots: f.pages.roots})
	for _, token := range []string{first, second, claude} {
		if code := ping(f.e, token); code != 200 {
			t.Errorf("a call got %d once the verdicts were gone", code)
		}
	}
}

// A grant that names an id this release has no app for is nobody's: its access token is
// challenged, its code and its refresh are refused before anything is readied, and the token
// endpoint tells the caller that the id itself is unknown.
func TestAGrantOfNoKnownAppIsRefused(t *testing.T) {
	f := newFixture(t)
	s := f.e.state
	if _, _, _, err := s.exchange(seedCode(t, s), "test-client", testRedirect, f.e.resource(), testVerifier); !errors.Is(err, errInvalidGrant) {
		t.Fatalf("a code of no known app was exchanged: %v, want an invalid grant", err)
	}
	// Such a grant is made here with the tool server left out, straight in the store.
	register := s.register
	s.register = func(string, string) error { return nil }
	pair, _ := firstPair(t, s)
	s.register = register
	if code := ping(f.e, pair.AccessToken); code != 401 {
		t.Fatalf("a call on a grant of no known app got %d, want 401", code)
	}
	if _, _, _, err := f.e.state.refresh(pair.RefreshToken, "test-client", "", ""); !errors.Is(err, errInvalidGrant) {
		t.Fatalf("a refresh on a grant of no known app: %v, want an invalid grant", err)
	}
	r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"test-client"}, "refresh_token": {pair.RefreshToken}}, browser{})
	if r.Code != 400 || !strings.Contains(r.Body.String(), "invalid_client") {
		t.Fatalf("the token endpoint answered %d %s, want 400 invalid_client", r.Code, r.Body.String())
	}
	f.e.mu.Lock()
	n := len(f.e.appCalls) + len(f.e.appBody)
	f.e.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d allowance entries were made for no app", n)
	}
}

// Each app's sandboxes are counted under that app and no other: one app opens its share,
// two of the server's three, and is refused a third; the other still opens one. The same
// after a restart, when a grant is counted again at its first call, and after a restart
// and a renewal, when it is counted at the renewal.
func TestOneAppsSandboxesAreNotTheOthers(t *testing.T) {
	f := newFixture(t)
	pairs := map[string]tokenPair{}
	for i, a := range testApps {
		pairs[a.key] = signIn(t, f, a, strings.Repeat(string(rune('t'+i)), 43))
	}
	for _, when := range []string{"signed in", "after a restart", "after a restart and a renewal"} {
		if when != "signed in" {
			if err := f.e.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			e, err := New(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = e.Close(context.Background()) })
			f.e = e
		}
		if when == "after a restart and a renewal" {
			for _, a := range testApps {
				r := request(f.e, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {a.id}, "refresh_token": {pairs[a.key].RefreshToken}}, browser{})
				requireStatus(t, r, 200)
				var renewed tokenPair
				if err := json.Unmarshal(r.Body.Bytes(), &renewed); err != nil {
					t.Fatal(err)
				}
				pairs[a.key] = renewed
			}
		}
		claude, chatgpt := connectMCP(t, f.e, pairs["claude"].AccessToken), connectMCP(t, f.e, pairs["chatgpt"].AccessToken)
		for i, step := range []struct {
			who  string
			cs   *mcp.ClientSession
			open bool
		}{{"Claude", claude, true}, {"Claude", claude, true}, {"Claude", claude, false}, {"ChatGPT", chatgpt, true}} {
			out, err := step.cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "open_sandbox", Arguments: map[string]any{}})
			if err != nil {
				t.Fatal(err)
			}
			if out.IsError == step.open {
				said, _ := json.Marshal(out)
				t.Fatalf("%s: sandbox %d, %s's: opened %v, want %v: %.300s", when, i+1, step.who, !out.IsError, step.open, said)
			}
		}
	}
}

// A token request is held to OAuth 2.0's rule that a server ignores a parameter it does not
// know (RFC 6749, section 3.2): a code is exchanged and a grant renewed and revoked although
// the form carries a signed assertion and a field nobody knows. What is ignored proves
// nothing: with the assertion there, a wrong proof key is still refused. A known field sent
// twice is refused. Every refused token request leaves one fixed audit word, and nothing the
// caller typed.
func TestATokenRequestIgnoresWhatItDoesNotKnowAndSaysWhyItRefuses(t *testing.T) {
	f := newFixture(t)
	a, verifier := testChatGPT, strings.Repeat("m", 43)
	with := func(form url.Values, extra url.Values) url.Values {
		out := url.Values{"client_assertion": {"SECRETMARK.a.b"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "unknown_twice": {"SECRETMARK", "SECRETMARK"}}
		for _, v := range []url.Values{form, extra} {
			for k := range v {
				out[k] = v[k]
			}
		}
		return out
	}
	newCode := func() url.Values {
		b := browserOf(t, request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, verifier).Encode(), nil, browser{}))
		login(t, f, b)
		return url.Values{"grant_type": {"authorization_code"}, "client_id": {a.id}, "code": {approveCode(t, f.e, b)}, "redirect_uri": {a.redirect}, "resource": {testOrigin + "/mcp"}, "code_verifier": {verifier}}
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		return request(f.e, "POST", path, form, browser{})
	}
	r := post("/oauth/token", with(newCode(), nil))
	requireStatus(t, r, 200)
	var pair tokenPair
	if err := json.Unmarshal(r.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	renew := url.Values{"grant_type": {"refresh_token"}, "client_id": {a.id}, "refresh_token": {pair.RefreshToken}}
	r = post("/oauth/token", with(renew, nil))
	requireStatus(t, r, 200)
	if err := json.Unmarshal(r.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	renew.Set("refresh_token", pair.RefreshToken)
	for _, c := range []struct {
		name, answer, word string
		form               url.Values
	}{
		{"a wrong proof key", "invalid_grant", "token_refused_code", with(newCode(), url.Values{"code_verifier": {strings.Repeat("M", 43)}})},
		{"another app's return address", "invalid_grant", "token_refused_code", with(newCode(), url.Values{"redirect_uri": {testClaude.redirect}})},
		{"a code nobody was given", "invalid_grant", "token_refused_code", with(newCode(), url.Values{"code": {"c_SECRETMARK"}})},
		{"a known field twice", "invalid_request", "token_refused_form", with(renew, url.Values{"client_id": {a.id, a.id}})},
		{"an id that is no app's", "invalid_client", "token_refused_unknown_client", with(renew, url.Values{"client_id": {"client_SECRETMARK"}})},
		{"a refresh token nobody holds", "invalid_grant", "token_refused_refresh", with(renew, url.Values{"refresh_token": {"r_SECRETMARK"}})},
		{"the other app's id", "invalid_grant", "token_refused_refresh", with(renew, url.Values{"client_id": {testClaude.id}})},
		{"more than was approved", "invalid_scope", "token_refused_scope", with(renew, url.Values{"scope": {"code:run SECRETMARK"}})},
		{"another way to ask", "unsupported_grant_type", "token_refused_grant_type", with(renew, url.Values{"grant_type": {"client_credentials"}})},
	} {
		lines := strings.Count(auditText(t, f), "\n")
		said := auditCount(t, f, c.word)
		r := post("/oauth/token", c.form)
		if r.Code != 400 || !strings.Contains(r.Body.String(), `"`+c.answer+`"`) {
			t.Errorf("%s: answered %d %s, want 400 %s", c.name, r.Code, strings.TrimSpace(r.Body.String()), c.answer)
		}
		if n, all := auditCount(t, f, c.word)-said, strings.Count(auditText(t, f), "\n")-lines; n != 1 || all != 1 {
			t.Errorf("%s: %d audit lines say %s and %d were written, want 1 and 1", c.name, n, c.word, all)
		}
	}
	// The approval form is this server's own page's: it holds the page's three fields and no other.
	b := browserOf(t, request(f.e, "GET", "/oauth/authorize?"+authorizeQuery(a.id, a.redirect, verifier).Encode(), nil, browser{}))
	requireStatus(t, request(f.e, "POST", "/oauth/authorize", url.Values{"tx": {b.tx}, "csrf": {b.csrf}, "decision": {"deny"}, "unknown": {"SECRETMARK"}}, b), 400)
	requireStatus(t, post("/oauth/token", renew), 200)
	requireStatus(t, post("/oauth/revoke", url.Values{"client_id": {a.id, a.id}, "token": {pair.AccessToken}}), 400)
	if code := ping(f.e, pair.AccessToken); code != 200 {
		t.Fatalf("a refused revocation ended the grant (%d)", code)
	}
	requireStatus(t, post("/oauth/revoke", with(url.Values{"client_id": {a.id}, "token": {pair.AccessToken}}, nil)), 200)
	if code := ping(f.e, pair.AccessToken); code != 401 {
		t.Errorf("a call after the revocation got %d, want 401", code)
	}
	if strings.Contains(auditText(t, f), "SECRETMARK") {
		t.Error("what the caller typed reached the audit trail")
	}
}
