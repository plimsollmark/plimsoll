// Package grants resolves named host-API capability profiles for the RPC server.
// Profiles are SERVER-side config: an RPC caller selects one by name (the
// grant_profile request field), but BaseURL, the allowed routes, and the token all
// live here — a caller can never define them. This is the safe way to expose the
// per-run sandbox.HostAPIGrant capability over RPC (vs. letting callers ship a raw
// grant, which would make the server a confused deputy and spread tokens through
// request logs).
package grants

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/internal/settings/configfile"
	"github.com/plimsollmark/plimsoll/internal/strictjson"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// Registry maps a profile name to a ready, validated host-API grant.
type Registry struct {
	profiles map[string]*Profile
	// fileModes is what lets a user other than the daemon's own or root change the
	// grants file or a preamble_file it names (configfile), nil when nothing does.
	fileModes *configfile.Finding
}

// FileModes is what lets a user other than the daemon's own or root change the grants
// file or a preamble_file it names, nil when nothing does (or no file was read);
// plimsolld refuses it in hardened mode and warns about it otherwise.
func (r *Registry) FileModes() *configfile.Finding {
	if r == nil {
		return nil
	}
	return r.fileModes
}

// MaxProfileNameBytes is shared with the RPC edge so every configured profile is
// selectable and attacker-controlled names cannot amplify error responses.
const MaxProfileNameBytes = 128

// AdviceMode is a profile's opt-in for Prospector efficiency advice (roadmap
// Phase 2). It routes findings by who can act on them and is OFF by default: a
// profile that never sets `advice` has its traffic left unanalyzed.
type AdviceMode int

const (
	// AdviceOff computes no advice at all — the default.
	AdviceOff AdviceMode = iota
	// AdviceOperator computes findings but keeps them on the operator surface
	// (logs, audit, dashboards); nothing is returned to the caller.
	AdviceOperator
	// AdviceCaller additionally returns agent-fixable findings (a better route the
	// profile already exposes) in the run result, so a product may feed them to the
	// model. API-change findings still go only to the operator surface.
	AdviceCaller
)

// String is the stable config/log name of the mode.
func (m AdviceMode) String() string {
	switch m {
	case AdviceOperator:
		return "operator"
	case AdviceCaller:
		return "caller"
	default:
		return "off"
	}
}

// parseAdvice maps the profile's `advice` config value to an AdviceMode. An empty
// value defaults to off (advice is opt-in); any other unrecognized value is a
// config error, so a typo fails at load rather than silently disabling advice.
func parseAdvice(raw string) (AdviceMode, error) {
	switch strings.TrimSpace(raw) {
	case "", "off":
		return AdviceOff, nil
	case "operator":
		return AdviceOperator, nil
	case "caller":
		return AdviceCaller, nil
	default:
		return AdviceOff, fmt.Errorf("advice %q is not one of off|operator|caller", raw)
	}
}

// AdviceRetention is a profile's opt-in for how much Prospector advisory telemetry
// plimsoll writes to the operator's durable audit log (roadmap Phase 5). plimsoll
// is stateless — it stores no traces or findings itself — so "retention" governs what
// it *emits* to the operator's log sink, which then keeps it for whatever period the
// operator's own logging policy dictates. It is OFF by default and orthogonal to
// AdviceMode: AdviceMode decides *who can act* on a finding (operator vs caller), while
// AdviceRetention decides *what durable record* the operator keeps. With advice on but
// retention unset, findings still drive the live caller wire hint and the bounded
// in-memory /metrics aggregates, but nothing about a run's findings reaches the audit
// log.
type AdviceRetention int

const (
	// RetentionNone writes no advisory records to the audit log — the default. The
	// ephemeral surfaces (caller wire hint, /metrics aggregates) are unaffected.
	RetentionNone AdviceRetention = iota
	// RetentionAggregate writes the per-run aggregate summary only — the finding count
	// and total estimated waste (extra calls, added latency, bytes) — with no
	// per-finding, per-route records.
	RetentionAggregate
	// RetentionDetailed additionally writes one metadata-only record per finding
	// (pattern, severity, remedy, route template, cost): the stream the exported-audit
	// HTML report renders.
	RetentionDetailed
)

// String is the stable config/log name of the retention level.
func (r AdviceRetention) String() string {
	switch r {
	case RetentionAggregate:
		return "aggregate"
	case RetentionDetailed:
		return "detailed"
	default:
		return "none"
	}
}

// parseAdviceRetention maps the profile's `advice_retention` config value to an
// AdviceRetention. Empty defaults to none (retention is opt-in, like the rest of
// plimsoll); any other unrecognized value is a load-time config error.
func parseAdviceRetention(raw string) (AdviceRetention, error) {
	switch strings.TrimSpace(raw) {
	case "", "none":
		return RetentionNone, nil
	case "aggregate":
		return RetentionAggregate, nil
	case "detailed":
		return RetentionDetailed, nil
	default:
		return RetentionNone, fmt.Errorf("advice_retention %q is not one of none|aggregate|detailed", raw)
	}
}

// Profile is one server-held capability plus the authenticated callers allowed to
// select it. Keeping this ACL beside the capability prevents code:run from
// implicitly granting every caller every downstream host-API capability. The
// loaded grant is frozen: it is only reachable through Grant, which deep-copies,
// so per-run consumers can never mutate the registry's configuration.
type Profile struct {
	grant           *sandbox.HostAPIGrant
	allowedCallers  map[string]struct{}
	advice          AdviceMode
	adviceRetention AdviceRetention
	catalog         []sandbox.HostRoute
	batchOf         map[sandbox.HostRoute]sandbox.HostRoute // per-item route -> its declared batch route
}

// Advice reports the profile's efficiency-advice opt-in. Nil-safe: an absent
// profile advises nothing.
func (p *Profile) Advice() AdviceMode {
	if p == nil {
		return AdviceOff
	}
	return p.advice
}

// AdviceRetention reports how much advisory telemetry the profile keeps in the audit
// log. Nil-safe: an absent profile retains nothing.
func (p *Profile) AdviceRetention() AdviceRetention {
	if p == nil {
		return RetentionNone
	}
	return p.adviceRetention
}

// Grant returns an independent deep copy of the profile's capability. Handing
// out copies (never the registry-held pointer) keeps the registry effectively
// immutable after Load, no matter what downstream code does with a run's grant.
func (p *Profile) Grant() *sandbox.HostAPIGrant {
	if p == nil {
		return nil
	}
	return p.grant.Clone()
}

// Catalog returns a copy of the profile's known host-API endpoints (a superset of the
// grant's Allow, e.g. the full OpenAPI surface). Prospector uses it to name an ungranted
// route worth adding; it grants nothing. Nil-safe: an absent profile knows no endpoints.
func (p *Profile) Catalog() []sandbox.HostRoute {
	if p == nil || len(p.catalog) == 0 {
		return nil
	}
	return append([]sandbox.HostRoute(nil), p.catalog...)
}

// BatchOf returns a copy of the profile's declared batch relations, keyed by the
// per-item route each batch route serves. A declaration is the operator's assertion that
// one request to the batch route returns what the per-item calls did; plimsoll cannot
// check it, and it is the only basis on which an advisor finding names a route to the
// caller. It grants nothing. Nil-safe: an absent profile declares none.
func (p *Profile) BatchOf() map[sandbox.HostRoute]sandbox.HostRoute {
	if p == nil || len(p.batchOf) == 0 {
		return nil
	}
	out := make(map[sandbox.HostRoute]sandbox.HostRoute, len(p.batchOf))
	for k, v := range p.batchOf {
		out[k] = v
	}
	return out
}

// Allows reports whether caller may select this profile. "*" is an explicit
// operator opt-in for sharing a profile with every authenticated principal.
func (p *Profile) Allows(caller string) bool {
	if p == nil || caller == "" {
		return false
	}
	_, all := p.allowedCallers["*"]
	_, exact := p.allowedCallers[caller]
	return all || exact
}

// Get returns the profile for name. ok is false for an unknown name; a nil or
// empty registry simply knows no profiles.
func (r *Registry) Get(name string) (*Profile, bool) {
	if r == nil || r.profiles == nil {
		return nil, false
	}
	g, ok := r.profiles[name]
	return g, ok
}

// OpenToEveryCaller lists, sorted, the profiles whose allowed_callers is "*": any
// authenticated caller holding code:run may select them, so the ACL grants nothing
// beyond that scope. The daemon logs each one at startup so the choice is visible.
func (r *Registry) OpenToEveryCaller() []string {
	if r == nil {
		return nil
	}
	var names []string
	for name, p := range r.profiles {
		if _, all := p.allowedCallers["*"]; all {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Len reports how many profiles are configured.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.profiles)
}

// fileConfig is the on-disk JSON shape of PLIMSOLL_GRANTS_FILE.
type fileConfig struct {
	Profiles map[string]profileConfig `json:"profiles"`
}

type profileConfig struct {
	BaseURL        string   `json:"base_url"`
	Allow          []string `json:"allow"`           // "METHOD /path" entries, e.g. "PUT /v1/lights/*/on"
	Scopes         []string `json:"scopes"`          // declared token scopes; must exclude code:run / "*"
	AllowedCallers []string `json:"allowed_callers"` // authenticated Principal.UserID values; required
	// Catalog is the full set of "METHOD /path" routes the host API exposes (a superset
	// of Allow, e.g. the whole OpenAPI spec via plimsoll-specgen). It grants nothing —
	// Prospector reads it so a fan-out finding can name the concrete ungranted route the
	// operator should add, instead of a vague "the API needs a change." Optional.
	Catalog []string `json:"catalog"`
	// BatchOf declares, per batch route, the per-item routes one request to it can
	// replace: {"GET /items": ["GET /items/*"]}. The operator asserts it (pagination,
	// fields and scope are unknown to plimsoll); it is the only basis on which an advisor
	// finding names a route to the caller, and it grants nothing. Optional;
	// plimsoll-specgen -emit batch derives it from the x-plimsoll-batch-of extension.
	BatchOf map[string][]string `json:"batch_of"`
	Global  string              `json:"global"` // JS global name; "" = "host"
	Advice  string              `json:"advice"` // "off" (default) | "operator" | "caller"; Prospector opt-in
	// AdviceRetention: "none" (default) | "aggregate" | "detailed". How much advisory
	// telemetry reaches the durable audit log; independent of Advice. No effect when
	// Advice is off (there are no findings to record).
	AdviceRetention string `json:"advice_retention"`

	Token    *tokenConfig `json:"token"`    // how to obtain the per-run credential
	Preamble string       `json:"preamble"` // optional domain-SDK JS layered on the client

	// HealthCheck is an optional concrete "GET /path" the broker probes to detect that a
	// degraded upstream has recovered: after an upstream 503 trips the per-run circuit
	// breaker, the broker sheds calls and uses this route to close the breaker early.
	// Empty = reactive shedding only, no recovery probe.
	//
	// It must be a route that answers "can this API take traffic again". A 429 window is
	// never probed with it (a healthy service does not mean this caller's quota reset),
	// so a business endpoint that merely returns 200 buys nothing and misleads the next
	// reader; plimsoll-specgen will not infer one from an endpoint's name for that reason.
	HealthCheck string `json:"health_check"`
	// MaxCalls raises the run's brokered-call budget above the default (256) for a
	// workload that is a loop by design, such as a controller stepping a plant one
	// call per tick; the sandbox package caps it at its ceiling (100,000).
	MaxCalls int `json:"max_calls"`
	// RouteMaxCalls caps one run's calls to an allow entry, keyed by the entry as
	// written in allow ("POST /v2/abc123/run": 2): for a route whose call spends. A
	// call counts against every capped entry it matches, whatever the order of allow.
	RouteMaxCalls map[string]int `json:"route_max_calls"`
	// AllowInSessions lets a call inside a session use this profile. Off by default:
	// in a session, code an earlier call left running can use the grant while a later
	// call that selected it runs, so an operator turns it on only for a profile whose
	// API access may be shared that way.
	AllowInSessions bool `json:"allow_in_sessions"`

	// PreambleFile points at a .js file (relative to the grants file) to use as the
	// preamble, for SDKs too large to inline. Mutually exclusive with Preamble.
	PreambleFile string `json:"preamble_file"`

	// PassHeaders names the request headers the broker copies from the guest's request
	// to the API's (first value, checked), for the headers an API requires that a
	// standard client library sends itself: ["anthropic-version", "anthropic-beta"].
	// Every other guest header is dropped. A name the broker or the transport owns
	// (Authorization, Content-Type, Host, Transfer-Encoding, X-Plimsoll-*) is refused
	// at load, and so is a header an API reads an API key from (x-api-key, api-key);
	// sandbox.HostAPIGrant.PassHeaders has the list.
	PassHeaders []string `json:"pass_headers"`
	// SetHeaders are headers the broker sets on every request with the profile's own
	// value, whatever the guest sent: {"anthropic-workspace-id": "wrkspc_01..."} keeps
	// the choice of workspace out of the guest's hands, as {"OpenAI-Project": "proj_..."}
	// does for a project. A name is set or passed, never both; the names pass_headers
	// refuses are refused here too, an API key header among them, since the credential
	// belongs in token and never in this file.
	SetHeaders map[string]string `json:"set_headers"`
	// SDKEnv is the environment a granted guest process gets, so a standard client
	// library finds the broker with no plimsoll-specific code: variable name to literal
	// value, "{origin}" standing for the broker's loopback origin inside the sandbox:
	// {"OPENAI_BASE_URL": "{origin}/v1", "OPENAI_API_KEY": "plimsoll-grant"}. The
	// libraries refuse to start without a key, so the profile names a dummy one, which
	// the broker never forwards. Never put a real credential here: the token field is
	// where the API's credential lives, and it stays in the daemon.
	SDKEnv map[string]string `json:"sdk_env"`

	// RouteMaxRequestBytes sets the request body limit for an allow entry, keyed as
	// written in allow ({"POST /v1/files": 16777216}), for a route that takes an
	// upload; the default is 1 MiB and the most a profile may set is 512 MiB. A body
	// over it is refused with 413 before it is sent (when its length is declared) or
	// cut at the limit.
	RouteMaxRequestBytes map[string]int64 `json:"route_max_request_bytes"`
	// RouteContentTypes names the media types the broker takes from the guest's
	// Content-Type on an allow entry ({"POST /v1/files": ["multipart/form-data"]});
	// every route takes application/json, and on a route that lists types another type
	// is refused with 415. A route that lists none sends every body as application/json.
	RouteContentTypes map[string][]string `json:"route_content_types"`
	// MaxRequestBytes is the most a run may send in request bodies across all its calls
	// (256 MiB when unset; at most 1 GiB), so what a grant lets a run upload is a number
	// the operator chose, not the call budget times the body limit.
	MaxRequestBytes int64 `json:"max_request_bytes"`
}

// tokenConfig selects how a profile's per-run credential is produced. "static"
// injects the same token every run (env var); "jwt" mints a fresh short-lived
// HS256 JWT per run, scoped to the calling principal (`sub`) — the per-session model.
type tokenConfig struct {
	Type string `json:"type"` // "static" | "jwt" (default "static")

	Env string `json:"env"` // static: env var holding the bearer token

	// Place says where the credential goes on the API's request: "bearer" (default,
	// Authorization: Bearer), "header" (the bare token as the value of Header, e.g.
	// x-goog-api-key or api-key) or "basic" (HTTP basic authentication with Username
	// and the token as the password). The value is always the minter's, never a field
	// of this file.
	Place    string `json:"place"`
	Header   string `json:"header"`   // place "header": the field name
	Username string `json:"username"` // place "basic": the user name (may be empty)

	SecretEnv string `json:"secret_env"` // jwt: env var holding the HS256 signing secret
	TTLSec    int    `json:"ttl_sec"`    // jwt: token lifetime in seconds (default 60)
	Issuer    string `json:"issuer"`     // jwt: iss claim (optional)
	Audience  string `json:"audience"`   // jwt: aud claim (REQUIRED — binds the token to one service)
	KeyID     string `json:"key_id"`     // jwt: kid header for key rotation (optional)
}

// buildMinter turns a profile's token config into a sandbox.TokenMinter. A nil
// config means an unauthenticated host API (no Authorization header). The second result
// is the secret the minter holds as loaded: the static token, or the jwt signing secret
// (with it the guest could sign any token it liked), for secretInGuestFields.
func buildMinter(profile string, tc *tokenConfig) (sandbox.TokenMinter, string, error) {
	if tc == nil {
		return nil, "", nil
	}
	switch tc.Type {
	case "", "static":
		// A key of the other type does nothing, so a token meant to be minted per run
		// would be sent as it stands: refused, as parsePlacement refuses another place's.
		if tc.SecretEnv != "" || tc.TTLSec != 0 || tc.Issuer != "" || tc.Audience != "" || tc.KeyID != "" {
			return nil, "", fmt.Errorf("grants: profile %q: token.secret_env, ttl_sec, issuer, audience and key_id need token.type \"jwt\"", profile)
		}
		if tc.Env == "" {
			return nil, "", fmt.Errorf("grants: profile %q: token.env is required for a static token", profile)
		}
		v := os.Getenv(tc.Env)
		if v == "" {
			return nil, "", fmt.Errorf("grants: profile %q: token env %q is empty or unset", profile, tc.Env)
		}
		// The rule every run applies, applied now: otherwise the daemon would report
		// ready with a profile whose every run is refused.
		if err := sandbox.CheckCredential(v); err != nil {
			return nil, "", fmt.Errorf("grants: profile %q: the value of token env %q cannot be sent as a credential: %w", profile, tc.Env, err)
		}
		return sandbox.StaticToken(v), v, nil
	case "jwt":
		if tc.Env != "" {
			return nil, "", fmt.Errorf("grants: profile %q: token.env belongs to token.type \"static\"", profile)
		}
		if tc.SecretEnv == "" {
			return nil, "", fmt.Errorf("grants: profile %q: token.secret_env is required for a jwt token", profile)
		}
		secret := os.Getenv(tc.SecretEnv)
		if secret == "" {
			return nil, "", fmt.Errorf("grants: profile %q: jwt secret env %q is empty or unset", profile, tc.SecretEnv)
		}
		if len(secret) < 32 {
			return nil, "", fmt.Errorf("grants: profile %q: jwt secret env %q must contain at least 32 bytes for HS256", profile, tc.SecretEnv)
		}
		// Audience is mandatory: plimsoll is the issuer, not the verifier, so it
		// cannot enforce that a token is used only against its intended service. A
		// bound `aud` is the only thing that stops a token minted for API X being
		// replayed against API Y when they share the HS256 secret. Fail closed at
		// load rather than mint an audience-less, cross-service-replayable token.
		if strings.TrimSpace(tc.Audience) == "" {
			return nil, "", fmt.Errorf("grants: profile %q: token.audience is required for a jwt token (binds it to one service; the target MUST reject a mismatched aud)", profile)
		}
		// 0 is the default (60 seconds). A negative value used to be taken as the
		// default without a word, and one past what a duration holds wraps negative.
		if tc.TTLSec < 0 || int64(tc.TTLSec) > int64(math.MaxInt64/time.Second) {
			return nil, "", fmt.Errorf("grants: profile %q: token.ttl_sec must be 0 (the default, 60 seconds) or a positive number of seconds, not %d", profile, tc.TTLSec)
		}
		return newJWTMinter([]byte(secret), time.Duration(tc.TTLSec)*time.Second, tc.Issuer, tc.Audience, tc.KeyID), secret, nil
	default:
		return nil, "", fmt.Errorf("grants: profile %q: unknown token.type %q (want static|jwt)", profile, tc.Type)
	}
}

// secretForms lists the spellings of a profile's secret that secretInGuestFields looks
// for: the secret, and where the profile uses HTTP basic authentication the base64 of
// username:secret, which is what the broker puts on the wire for a static token. No other
// encoding is looked for. Each form is looked for inside a longer value too. None is so
// short that it would be found in every preamble by accident: a static token is at
// least 8 bytes (sandbox.CheckCredential, applied in buildMinter) and a jwt secret 32.
func secretForms(secret string, placement sandbox.CredentialPlacement) []string {
	if secret == "" {
		return nil
	}
	forms := []string{secret}
	if placement.Kind == sandbox.CredentialBasic {
		forms = append(forms, base64.StdEncoding.EncodeToString([]byte(placement.Username+":"+secret)))
	}
	return forms
}

// secretInGuestFields names the first field of a profile whose value holds one of forms:
// an sdk_env value or the preamble (both reach the guest as written), the global's name,
// or a set_headers value (it goes to the API, but a credential belongs in token, never as
// a value in the grants file, and an API that echoes headers would hand it back). It
// returns "" when none does. What it returns never holds the secret: a variable or header
// name that does is left out.
func secretInGuestFields(forms []string, sdkEnv map[string]string, preamble, global string, setHeaders map[string]string) string {
	holds := func(v string) bool {
		return slices.ContainsFunc(forms, func(form string) bool { return strings.Contains(v, form) })
	}
	label := func(field, name string) string {
		if holds(name) {
			return field
		}
		return fmt.Sprintf("%s %q", field, name)
	}
	for _, name := range slices.Sorted(maps.Keys(sdkEnv)) {
		if holds(sdkEnv[name]) {
			return label("sdk_env", name)
		}
	}
	if holds(preamble) {
		return "preamble"
	}
	if holds(global) {
		return "global"
	}
	for _, name := range slices.Sorted(maps.Keys(setHeaders)) {
		if holds(setHeaders[name]) {
			return label("set_headers", name)
		}
	}
	return ""
}

// parsePlacement reads where the credential goes from a token config. A key that does
// not belong to the chosen place is an error, so a typo cannot leave a credential in the
// default header while the operator believes it is elsewhere.
func parsePlacement(tc *tokenConfig) (sandbox.CredentialPlacement, error) {
	if tc == nil {
		return sandbox.CredentialPlacement{}, nil
	}
	switch tc.Place {
	case "", sandbox.CredentialBearer:
		if tc.Header != "" || tc.Username != "" {
			return sandbox.CredentialPlacement{}, errors.New("token.header and token.username need token.place \"header\" or \"basic\"")
		}
		return sandbox.CredentialPlacement{}, nil
	case sandbox.CredentialHeader:
		if tc.Header == "" {
			return sandbox.CredentialPlacement{}, errors.New("token.header is required for token.place \"header\"")
		}
		if tc.Username != "" {
			return sandbox.CredentialPlacement{}, errors.New("token.username belongs to token.place \"basic\"")
		}
		return sandbox.CredentialPlacement{Kind: sandbox.CredentialHeader, Header: tc.Header}, nil
	case sandbox.CredentialBasic:
		if tc.Header != "" {
			return sandbox.CredentialPlacement{}, errors.New("token.header belongs to token.place \"header\"")
		}
		return sandbox.CredentialPlacement{Kind: sandbox.CredentialBasic, Username: tc.Username}, nil
	default:
		return sandbox.CredentialPlacement{}, fmt.Errorf("unknown token.place %q (want bearer|header|basic)", tc.Place)
	}
}

// LoadFromEnv builds the registry from the file named by PLIMSOLL_GRANTS_FILE. An
// unset var yields an empty registry (no profiles) — grants are off by default.
func LoadFromEnv() (*Registry, error) {
	path := settings.GrantsFile.Get(os.Getenv)
	if path == "" {
		return &Registry{}, nil
	}
	return Load(path)
}

// Load reads and validates the profiles file at path. Every profile is checked with
// sandbox.HostAPIGrant.Validate, so a profile that names a forbidden scope
// (code:run / "*") or omits BaseURL fails fast at startup, not at first use.
func Load(path string) (*Registry, error) {
	raw, modes, err := configfile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("grants: read %s: %w", path, err)
	}
	// A typo, a key in another letter case or a key given twice is refused, rather than
	// read one way by the daemon and another by the file's reviewer.
	var cfg fileConfig
	if err := strictjson.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("grants: parse %s: %w", path, err)
	}

	r := &Registry{profiles: make(map[string]*Profile, len(cfg.Profiles)), fileModes: modes}
	for name, pc := range cfg.Profiles {
		if err := validateProfileName(name); err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		allow, err := parseAllow(pc.Allow)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		catalog, err := parseAllow(pc.Catalog)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: catalog %w", name, err)
		}
		// A catalog route is never callable, but it is named to an operator as the route
		// to add, so it must be one a grant could hold.
		for _, route := range catalog {
			if err := sandbox.ValidateHostRoute(route); err != nil {
				return nil, fmt.Errorf("grants: profile %q: catalog %w", name, err)
			}
		}
		batchOf, err := ParseBatchOf(pc.BatchOf)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		callers, err := parseAllowedCallers(pc.AllowedCallers)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		advice, err := parseAdvice(pc.Advice)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		retention, err := parseAdviceRetention(pc.AdviceRetention)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		preamble := pc.Preamble
		if pc.PreambleFile != "" {
			if preamble != "" {
				return nil, fmt.Errorf("grants: profile %q: set either preamble or preamble_file, not both", name)
			}
			dir := filepath.Dir(path)
			pf := filepath.Join(dir, pc.PreambleFile)
			// Keep preamble_file within the grants-file directory. The grants file is
			// operator-trusted config, but a stray "../" should not pull an arbitrary
			// host file in as the sandbox preamble (defense in depth).
			if rel, rerr := filepath.Rel(dir, pf); rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("grants: profile %q: preamble_file %q escapes the grants directory", name, pc.PreambleFile)
			}
			realDir, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return nil, fmt.Errorf("grants: profile %q: resolve grants directory: %w", name, err)
			}
			realPF, err := filepath.EvalSymlinks(pf)
			if err != nil {
				return nil, fmt.Errorf("grants: profile %q: read preamble_file: %w", name, err)
			}
			if rel, rerr := filepath.Rel(realDir, realPF); rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("grants: profile %q: preamble_file %q resolves outside the grants directory", name, pc.PreambleFile)
			}
			// The preamble enters every sandbox the profile grants, so it is judged as the
			// grants file is.
			b, pmodes, err := configfile.Read(realPF)
			if err != nil {
				return nil, fmt.Errorf("grants: profile %q: read preamble_file: %w", name, err)
			}
			if pmodes != nil {
				if r.fileModes == nil {
					r.fileModes = &configfile.Finding{}
				}
				r.fileModes.Problems = append(r.fileModes.Problems, pmodes.Problems...)
			}
			preamble = string(b)
		}
		minter, secret, err := buildMinter(name, pc.Token)
		if err != nil {
			return nil, err
		}
		placement, err := parsePlacement(pc.Token)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		if field := secretInGuestFields(secretForms(secret, placement), pc.SDKEnv, preamble, pc.Global, pc.SetHeaders); field != "" {
			return nil, fmt.Errorf("grants: profile %q: %s holds the profile's token secret; the guest would receive it "+
				"(sdk_env and the preamble reach the sandbox as written), which is what the broker exists to prevent: "+
				"put a placeholder there, the broker never forwards it", name, field)
		}
		health, err := parseHealthCheck(pc.HealthCheck)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		routeMax, err := parseRouteKeyed("route_max_calls", pc.RouteMaxCalls)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		routeBytes, err := parseRouteKeyed("route_max_request_bytes", pc.RouteMaxRequestBytes)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		routeTypes, err := parseRouteKeyed("route_content_types", pc.RouteContentTypes)
		if err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		grant := &sandbox.HostAPIGrant{
			BaseURL:              pc.BaseURL,
			Allow:                allow,
			Scopes:               pc.Scopes,
			Global:               pc.Global,
			Preamble:             preamble,
			Minter:               minter,
			CredentialPlacement:  placement,
			HealthCheck:          health,
			MaxCalls:             pc.MaxCalls,
			RouteMaxCalls:        routeMax,
			AllowInSessions:      pc.AllowInSessions,
			PassHeaders:          pc.PassHeaders,
			SetHeaders:           pc.SetHeaders,
			SDKEnv:               pc.SDKEnv,
			RouteMaxRequestBytes: routeBytes,
			RouteContentTypes:    routeTypes,
			MaxRequestBytes:      pc.MaxRequestBytes,
		}
		if err := grant.Validate(); err != nil {
			return nil, fmt.Errorf("grants: profile %q: %w", name, err)
		}
		r.profiles[name] = &Profile{grant: grant, allowedCallers: callers, advice: advice, adviceRetention: retention, catalog: catalog, batchOf: batchOf}
	}
	return r, nil
}

func validateProfileName(name string) error {
	if name == "" {
		return fmt.Errorf("name must be non-empty")
	}
	if name != strings.TrimSpace(name) {
		return fmt.Errorf("name must not have surrounding whitespace")
	}
	if len(name) > MaxProfileNameBytes {
		return fmt.Errorf("name exceeds %d bytes", MaxProfileNameBytes)
	}
	if strings.EqualFold(name, "none") {
		return fmt.Errorf("name %q is reserved: a run's bill of materials writes none for a run that named no profile (plimsoll:grant)", name)
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("name may contain only letters, digits, '.', '_' and '-'")
		}
	}
	return nil
}

func parseAllowedCallers(values []string) (map[string]struct{}, error) {
	if len(values) == 0 {
		return nil, fmt.Errorf("allowed_callers must name at least one authenticated principal")
	}
	callers := make(map[string]struct{}, len(values))
	for _, raw := range values {
		caller := strings.TrimSpace(raw)
		if caller == "" {
			return nil, fmt.Errorf("allowed_callers contains an empty principal")
		}
		if _, duplicate := callers[caller]; duplicate {
			return nil, fmt.Errorf("allowed_callers contains duplicate principal %q", caller)
		}
		callers[caller] = struct{}{}
	}
	return callers, nil
}

// parseHealthCheck turns an optional "GET /path" line into a *HostRoute for the grant's
// broker-operated backpressure probe. Empty means no probe. Deeper validation (GET-only,
// concrete path) happens in sandbox.HostAPIGrant.Validate, so a malformed one still fails
// at load.
func parseHealthCheck(line string) (*sandbox.HostRoute, error) {
	if strings.TrimSpace(line) == "" {
		return nil, nil
	}
	route, err := ParseRoute(line)
	if err != nil {
		return nil, fmt.Errorf("health_check %w", err)
	}
	return &route, nil
}

// parseRouteKeyed turns a profile object keyed by "METHOD /path" lines (route_max_calls,
// route_max_request_bytes, route_content_types) into the grant's map keyed by route;
// the grant's Validate checks that each key is an allow entry. Two keys that spell one
// route differently ("POST /v1/run", "post  /v1/run") are refused: one would overwrite
// the other, in the map's random order.
func parseRouteKeyed[T any](field string, m map[string]T) (map[sandbox.HostRoute]T, error) {
	if len(m) == 0 {
		return nil, nil
	}
	out := make(map[sandbox.HostRoute]T, len(m))
	spelled := make(map[sandbox.HostRoute]string, len(m))
	for _, line := range slices.Sorted(maps.Keys(m)) { // sorted: a deterministic first error
		route, err := ParseRoute(line)
		if err != nil {
			return nil, fmt.Errorf("%s entry %w", field, err)
		}
		if prior, dup := spelled[route]; dup {
			return nil, fmt.Errorf("%s names the route %s %s twice, as %q and as %q: keep one", field, route.Method, route.Path, prior, line)
		}
		spelled[route] = line
		out[route] = m[line]
	}
	return out, nil
}

// parseAllow turns "METHOD /path" lines into HostRoutes.
func parseAllow(lines []string) ([]sandbox.HostRoute, error) {
	routes := make([]sandbox.HostRoute, 0, len(lines))
	for _, line := range lines {
		route, err := ParseRoute(line)
		if err != nil {
			return nil, fmt.Errorf("allow entry %w", err)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// ParseRoute turns one "METHOD /path" line into a HostRoute, the method upper-cased.
func ParseRoute(line string) (sandbox.HostRoute, error) {
	fields := strings.Fields(line)
	if len(fields) != 2 {
		return sandbox.HostRoute{}, fmt.Errorf("%q must be %q", line, "METHOD /path")
	}
	method, path := strings.ToUpper(fields[0]), fields[1]
	if !strings.HasPrefix(path, "/") {
		return sandbox.HostRoute{}, fmt.Errorf("%q: path must be absolute", line)
	}
	return sandbox.HostRoute{Method: method, Path: path}, nil
}

// ParseBatchOf turns a profile's batch_of object into a map from each per-item route to
// the batch route declared to serve it. Load applies it, and plimsoll-specgen applies it
// to what it generates, so a generated batch_of passes the same rules. It refuses what could never match a finding or would
// be ambiguous, rather than load a declaration that silently does nothing: either side
// not a GET (a write's batch semantics are out of scope), a route a grant could not
// hold, a served route with no "*" segment (a fan-out is always on one), a batch route
// that serves itself or serves nothing, and a per-item route two batch routes claim.
func ParseBatchOf(raw map[string][]string) (map[sandbox.HostRoute]sandbox.HostRoute, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys) // a deterministic first error
	out := make(map[sandbox.HostRoute]sandbox.HostRoute)
	for _, key := range keys {
		batch, err := parseBatchRoute(key)
		if err != nil {
			return nil, err
		}
		if len(raw[key]) == 0 {
			return nil, fmt.Errorf("batch_of %q serves no route", key)
		}
		for _, line := range raw[key] {
			served, err := parseBatchRoute(line)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(strings.Split(served.Path, "/"), "*") {
				return nil, fmt.Errorf("batch_of %q: served route %q has no \"*\" segment, so no fan-out could ever be on it", key, line)
			}
			if served == batch {
				return nil, fmt.Errorf("batch_of %q serves itself", key)
			}
			if prior, dup := out[served]; dup {
				return nil, fmt.Errorf("batch_of: %s %s is served by both %s %s and %s", served.Method, served.Path, prior.Method, prior.Path, key)
			}
			out[served] = batch
		}
	}
	return out, nil
}

// parseBatchRoute parses one side of a batch_of relation: a GET a grant could hold.
func parseBatchRoute(line string) (sandbox.HostRoute, error) {
	route, err := ParseRoute(line)
	if err != nil {
		return sandbox.HostRoute{}, fmt.Errorf("batch_of %w", err)
	}
	if route.Method != "GET" {
		return sandbox.HostRoute{}, fmt.Errorf("batch_of %q: only GET routes can be declared (a write's batch semantics cannot be)", line)
	}
	if err := sandbox.ValidateHostRoute(route); err != nil {
		return sandbox.HostRoute{}, fmt.Errorf("batch_of %q: %w", line, err)
	}
	return route, nil
}
