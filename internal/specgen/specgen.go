// Package specgen derives a plimsoll host-API grant description from an OpenAPI
// 3.x document. It is the Sluice "spec-import" path: today an operator hand-writes
// three things that must stay in sync — the grant's `allow` route list, the typed
// JS `preamble` SDK, and the model-facing tool description a gateway shows the agent.
// specgen emits all three from the ONE spec, plus an optional `health_check`
// backpressure probe for the operation the spec explicitly marks with
// x-plimsoll-health-check. A consumer can delete the hand-maintained copies and let
// drift become impossible (see the worked example in docs/examples/specgen).
//
// It is metadata-only and offline: it reads the spec's paths, methods, operationIds,
// path parameters, and summaries, and emits text. It never fetches the spec's server,
// never embeds a credential, and produces byte-identical output for a given input, so
// generation can run in a build step and the artifacts can be committed and diffed.
//
// # Supported subset
//
// A grant is an allowlist of literal path templates, so the generator can only
// represent operations a brokered call can actually make. The subset is enforced at
// parse time rather than documented and hoped for, because the failure mode of
// accepting more is a generated method that looks right and cannot work:
//
//   - Verbs: GET, PUT, POST, DELETE, PATCH. HEAD/OPTIONS/TRACE are reported in
//     Result.Skipped (the broker does not enforce them).
//   - Path parameters must be whole segments ("/lights/{id}", never
//     "/files/{name}.json"), because a segment maps to the broker's "*" wildcard.
//   - Query, header, and cookie parameters cannot be sent: the broker rejects any
//     target carrying a query string, and guest code cannot set headers. An operation
//     that REQUIRES one is reported in Result.Skipped; one that merely offers
//     optional ones is generated with a warning in Result.Warnings.
//   - Characters that show nothing are taken out of the title, the version and a summary,
//     with a warning in Result.Warnings, and refused in a path (visible says which).
//   - $ref is not resolved. A $ref path item or parameter is an error: following it
//     is out of scope, and ignoring it would silently drop part of the surface.
//   - Every operation needs an operationId, unique after JS-identifier sanitizing,
//     and it may not collide with the injected client's own methods.
//
// Anything outside the subset is an error or a reported omission, never a quiet
// degradation of the emitted grant.
package specgen

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/plimsollmark/plimsoll/internal/grants"
	"github.com/plimsollmark/plimsoll/internal/strictjson"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// Options configures generation.
type Options struct {
	// Global is the JS global the generic host client is exposed as (the grant's
	// Global; the typed SDK attaches its named methods to it). Defaults to "host".
	Global string
	// Only, when not nil, is the profile's trimmed allow list: the routes the operator
	// grants, each exactly as Allow emits it. The preamble, the description and Allow
	// then name only the operations on those routes, so a model is never described a
	// route the broker refuses. A route no generated operation has fails generation.
	// The reverse does not hold: a kept route with a "*" still matches a route left off
	// the list that has a fixed segment in that place ("GET /users/*" matches
	// "GET /users/admin-key"), and the broker lets such a call through. Each generated
	// operation left off the list that a kept route matches whole is named in
	// Result.Warnings.
	Only []sandbox.HostRoute
}

// ParseOnly reads an Only list as -emit allow writes it and a grants profile's allow
// holds it: a JSON array of "METHOD /path" strings.
func ParseOnly(data []byte) ([]sandbox.HostRoute, error) {
	var lines []string
	if err := strictjson.Decode(data, &lines); err != nil {
		return nil, fmt.Errorf("specgen: the -only list is not a JSON array of \"METHOD /path\" strings: %w", err)
	}
	out := make([]sandbox.HostRoute, 0, len(lines))
	for _, line := range lines {
		r, err := grants.ParseRoute(line) // as a profile's allow list is read
		if err != nil {
			return nil, fmt.Errorf("specgen: -only entry %w", err)
		}
		if err := sandbox.ValidateHostRoute(r); err != nil {
			return nil, fmt.Errorf("specgen: -only entry %q: %w", line, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// only keeps the operations whose route is in keep, and returns keep as the allow list.
// Every route in keep must be one an operation was generated for. stillOpen is one
// warning for each operation left out whose every call a kept route still matches.
func only(ops []Operation, keep []sandbox.HostRoute) (kept []Operation, allow []sandbox.HostRoute, stillOpen []string, err error) {
	want := map[sandbox.HostRoute]bool{}
	for _, r := range keep {
		want[r] = false
	}
	if len(want) == 0 {
		return nil, nil, nil, fmt.Errorf("specgen: the -only list names no route")
	}
	for _, op := range ops {
		r := sandbox.HostRoute{Method: op.Method, Path: op.Route}
		if _, ok := want[r]; ok {
			want[r] = true
			kept = append(kept, op)
			continue
		}
		for _, k := range keep {
			if matchesWhole(k, r) {
				stillOpen = append(stillOpen, fmt.Sprintf("%s %s (%s) is left off the -only list, but the kept route %s %s still matches it: the broker lets its calls through, and the description does not name it", op.Method, op.Route, op.ID, k.Method, k.Path))
				break
			}
		}
	}
	var missing []string
	for r, found := range want {
		if !found {
			missing = append(missing, r.Method+" "+r.Path)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, nil, nil, fmt.Errorf("specgen: the -only list names %s, which no generated operation of the document has (each entry is a line of -emit allow)", strings.Join(missing, ", "))
	}
	allow = make([]sandbox.HostRoute, 0, len(want))
	for r := range want {
		allow = append(allow, r)
	}
	return kept, allow, stillOpen, nil
}

// wildcardBinds are the characters a "*" of a grant's route matches in a request's
// segment: RFC 3986's unreserved ones and no other (docs/capability-grants.md).
const wildcardBinds = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

// matchesWhole reports whether the kept route k matches every call the route r, left
// off the list, would: the same method and number of segments, and in each place either
// the same segment or a "*" of k over a "*" of r or over a fixed segment a "*" binds.
func matchesWhole(k, r sandbox.HostRoute) bool {
	ks, rs := strings.Split(k.Path, "/"), strings.Split(r.Path, "/")
	if k.Method != r.Method || len(ks) != len(rs) {
		return false
	}
	for i := range ks {
		if ks[i] == rs[i] {
			continue
		}
		if ks[i] != "*" || rs[i] == "" || strings.Trim(rs[i], wildcardBinds) != "" {
			return false
		}
	}
	return true
}

// Operation is one generated method: an OpenAPI operation reduced to what the three
// artifacts need. Everything here is trusted spec metadata, never request content.
type Operation struct {
	ID     string // operationId -> the JS method name
	Method string // GET, PUT, POST, DELETE, PATCH
	Path   string // the spec path template, e.g. /lights/{id}
	Route  string // the allowlist template, e.g. /lights/* (path params -> "*")
	// Params are the JS argument names for the path parameters, in path order. They are
	// derived from the spec's parameter names but sanitized and deconflicted (jsArgNames),
	// so they are safe to emit as bindings and are not guaranteed to match the spec text.
	Params  []string
	HasBody bool   // the operation declares a requestBody (adds a trailing body arg)
	Summary string // the operation summary, for the model-facing description
}

// argList is the emitted method's full argument list: the path parameters, plus a
// trailing body argument only when the operation declares a request body. Code and
// description are both rendered from it, so the signature an agent is shown is the
// signature that exists.
func (o Operation) argList() []string {
	args := append([]string(nil), o.Params...)
	if o.HasBody {
		args = append(args, "body")
	}
	return args
}

// SkippedOp records an operation the generator could not represent as a grant, so the
// omission is reported rather than silent. Two causes exist: a verb the host-API broker
// does not enforce (it allows GET/PUT/POST/DELETE/PATCH, so a spec's HEAD/OPTIONS/TRACE
// operation is reported here instead of emitted as an allow route the validator rejects),
// and a required query/header/cookie parameter, which a brokered call has no way to send.
type SkippedOp struct {
	Method string
	Path   string // the path as the document writes it, without the servers' base path
	Reason string
}

// Result is the generated grant description: the core artifacts, optional health probe,
// and the parsed operations they were built from.
type Result struct {
	Title   string
	Version string
	Global  string
	// BasePath is the path part of the document's server URL ("/client/v4" for
	// https://api.cloudflare.com/client/v4), which starts every route in Allow and every
	// path the preamble calls, because OpenAPI appends each path to the server URL. A
	// grant's base_url is an origin only, so the base path has to be in the routes. Empty
	// when the servers have no path or the document declares none.
	BasePath   string
	Allow      []sandbox.HostRoute // deduped, sorted; the grant's allow list
	Operations []Operation         // sorted by (path, method)
	Skipped    []SkippedOp         // operations dropped as unrepresentable (with reason)
	// Warnings are non-fatal notes: an operation that WAS generated but whose emitted
	// method is narrower than the spec describes (optional query or header parameters a
	// brokered call cannot send), and, with Options.Only, an operation left off the list
	// that a kept route with a "*" still matches.
	Warnings    []string
	Preamble    string // typed JS SDK; goes in HostAPIGrant.Preamble
	Description string // model-facing text a gateway shows the agent
	// HealthCheck, when non-empty, is the "GET /path" line for the grant profile's
	// health_check backpressure probe: the concrete GET operation the spec marks with
	// x-plimsoll-health-check. It is empty unless the spec marks one, because the probe
	// decides when to resume traffic against a degraded upstream and an endpoint's NAME
	// is not evidence of what it measures (see HealthNote).
	HealthCheck string
	// HealthNote explains why no health route was emitted, so the absence is visible
	// rather than silent. Empty when one was.
	HealthNote string
	// BatchOf is the profile's batch_of object, {"GET /items": ["GET /items/*"]}, from
	// the operations marked x-plimsoll-batch-of; nil when none is. It has passed
	// grants.ParseBatchOf, the check grants.Load applies.
	BatchOf map[string][]string
}

// AllowStrings renders Allow as the "METHOD /path" lines a grants profile's `allow`
// array expects, in the same deduped/sorted order.
func (r *Result) AllowStrings() []string {
	out := make([]string, 0, len(r.Allow))
	for _, a := range r.Allow {
		out = append(out, a.Method+" "+a.Path)
	}
	return out
}

// --- minimal OpenAPI 3.x subset (JSON) ---
//
// Only the fields the three artifacts need. Unknown fields are ignored, so a real
// spec parses fine; a $ref inside these fields is not followed (requestBody presence
// is all we read from it, and path params are taken from the path template itself).

type oaDoc struct {
	OpenAPI string                `json:"openapi"`
	Info    oaInfo                `json:"info"`
	Servers []oaServer            `json:"servers"`
	Paths   map[string]oaPathItem `json:"paths"`
}

// oaServer is one Server Object, read only for its URL: OpenAPI appends every path to
// the server URL, so the URL's path part is the start of every route a grant allows.
type oaServer struct {
	URL string `json:"url"`
}

type oaInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type oaPathItem struct {
	// Ref is a path-item $ref. It is parsed only so it can be REJECTED: the generator
	// resolves no references, and an unparsed path item would otherwise contribute no
	// operations and disappear from the generated surface without a word.
	Ref        string        `json:"$ref"`
	Parameters []oaParameter `json:"parameters"` // apply to every operation on the path
	Servers    []oaServer    `json:"servers"`    // replace the document's servers for this path
	Get        *oaOperation  `json:"get"`
	Put        *oaOperation  `json:"put"`
	Post       *oaOperation  `json:"post"`
	Delete     *oaOperation  `json:"delete"`
	Patch      *oaOperation  `json:"patch"`
	Head       *oaOperation  `json:"head"`
	Options    *oaOperation  `json:"options"`
	Trace      *oaOperation  `json:"trace"`
}

type oaOperation struct {
	OperationID string          `json:"operationId"`
	Summary     string          `json:"summary"`
	RequestBody json.RawMessage `json:"requestBody"`
	Parameters  []oaParameter   `json:"parameters"`
	Servers     []oaServer      `json:"servers"` // replace the path's or document's servers
	// HealthCheck is the `x-plimsoll-health-check` OpenAPI extension: an explicit
	// operator marker designating THIS operation as the grant's backpressure health
	// probe. It is the ONLY way to designate one, and must resolve to a concrete GET.
	HealthCheck *bool `json:"x-plimsoll-health-check"`
	// BatchOf is the `x-plimsoll-batch-of` OpenAPI extension on a collection operation:
	// the operationIds of the per-item operations one request to this one can replace.
	// It is the operator's assertion (plimsoll cannot check that the collection returns
	// the same items) and the only basis on which an advisor finding names a route to
	// the caller.
	BatchOf []string `json:"x-plimsoll-batch-of"`
}

// oaParameter is one declared parameter, read only for its location and whether it is
// required — enough to decide whether a brokered call can express the operation at all.
// Its schema is irrelevant here and deliberately unparsed.
type oaParameter struct {
	Ref      string `json:"$ref"`
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
}

// classifyParams decides whether a brokered call can express an operation, given the
// path-item and operation parameter lists (operation-level entries override path-level
// ones with the same name and location, per OpenAPI).
//
// A grant authorizes a literal path template and nothing else: the broker rejects any
// target containing "?", and guest code cannot set request headers or cookies. So a
// REQUIRED parameter anywhere but the path makes the operation unexpressable (returned
// as skip), and an OPTIONAL one makes the generated method narrower than the spec
// (returned as warn). err is for input the generator refuses to guess about.
func classifyParams(method, path string, pathLevel, opLevel []oaParameter) (skip, warn string, err error) {
	type key struct{ in, name string }
	merged := map[key]oaParameter{}
	order := []key{}
	for _, list := range [][]oaParameter{pathLevel, opLevel} {
		for _, p := range list {
			if strings.TrimSpace(p.Ref) != "" {
				return "", "", fmt.Errorf("specgen: %s %s declares a $ref parameter; specgen resolves no references, so bundle/dereference the spec before generating", method, path)
			}
			in := strings.ToLower(strings.TrimSpace(p.In))
			name := strings.TrimSpace(p.Name)
			switch in {
			case "path", "query", "header", "cookie":
			default:
				return "", "", fmt.Errorf("specgen: %s %s declares parameter %q with unsupported location %q (want path/query/header/cookie)", method, path, name, p.In)
			}
			k := key{in, name}
			if _, dup := merged[k]; !dup {
				order = append(order, k)
			}
			merged[k] = p
		}
	}

	var required, optional []string
	for _, k := range order {
		if k.in == "path" {
			continue // the path template is authoritative for these
		}
		label := fmt.Sprintf("%s %q", k.in, k.name)
		if merged[k].Required {
			required = append(required, label)
		} else {
			optional = append(optional, label)
		}
	}
	if len(required) > 0 {
		return fmt.Sprintf("requires %s, which a brokered call cannot send: a grant authorizes a literal path, the broker rejects any query string, and guest code sets no headers", strings.Join(required, ", ")), "", nil
	}
	if len(optional) > 0 {
		return "", fmt.Sprintf("%s %s: optional %s cannot be sent through the broker, so the generated method always calls the bare route", method, path, strings.Join(optional, ", ")), nil
	}
	return "", "", nil
}

// noHealthMarkerNote is the note returned when a spec designates no health route. It
// says what the absence costs, because the alternative — guessing from an endpoint's
// NAME — was removed on 2026-09-17: the probe's 2xx is what lets the breaker resume
// traffic against a struggling API, and "/status" or "/capacity" in a path says nothing
// about what the endpoint measures. A wrong probe defeats backoff, which is worse than
// no probe at all (the breaker then simply waits out its cooldown).
const noHealthMarkerNote = "no operation is marked x-plimsoll-health-check, so the profile gets no health_check: " +
	"after an upstream 503 the per-run breaker waits out its full cooldown instead of probing for recovery. " +
	"Mark the one concrete GET that reports whether the API can take traffic again"

// methodOrder fixes iteration and output order so generation is deterministic. Only
// the five verbs the host-API broker enforces are `supported`; HEAD/OPTIONS/TRACE are
// parsed so they can be reported as skipped rather than silently ignored.
var methodOrder = []struct {
	name      string
	supported bool
	get       func(oaPathItem) *oaOperation
}{
	{"GET", true, func(p oaPathItem) *oaOperation { return p.Get }},
	{"PUT", true, func(p oaPathItem) *oaOperation { return p.Put }},
	{"POST", true, func(p oaPathItem) *oaOperation { return p.Post }},
	{"DELETE", true, func(p oaPathItem) *oaOperation { return p.Delete }},
	{"PATCH", true, func(p oaPathItem) *oaOperation { return p.Patch }},
	{"HEAD", false, func(p oaPathItem) *oaOperation { return p.Head }},
	{"OPTIONS", false, func(p oaPathItem) *oaOperation { return p.Options }},
	{"TRACE", false, func(p oaPathItem) *oaOperation { return p.Trace }},
}

// Generate parses an OpenAPI 3.x JSON document and returns the derived grant artifacts.
// It fails closed: a spec that would produce an ambiguous or unsafe surface (a path
// param that is not a whole segment, a missing operationId, a duplicate JS method
// name) is an error, not a silently degraded grant.
func Generate(spec []byte, opts Options) (*Result, error) {
	global := opts.Global
	if global == "" {
		global = "host"
	}

	// The document is the API owner's, so keys specgen does not read pass; but a key given
	// twice, or one that matches a field only by letter case ("GET" for "get", which OpenAPI
	// does not define and encoding/json would take as get), is refused rather than turned
	// into a route the document's other readers do not see.
	var doc oaDoc
	if err := strictjson.DecodeOpen(spec, &doc); err != nil {
		return nil, fmt.Errorf("specgen: invalid JSON: %w", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.") {
		return nil, fmt.Errorf("specgen: unsupported openapi version %q (need 3.x)", doc.OpenAPI)
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("specgen: spec declares no paths")
	}
	base, err := basePath(doc.Servers)
	if err != nil {
		return nil, fmt.Errorf("specgen: servers: %w", err)
	}

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var ops []Operation
	var skipped []SkippedOp
	var warnings []string
	seenMethod := map[string]bool{}   // JS method-name collision guard
	routeSet := map[string]struct{}{} // dedupe method+route
	var allow []sandbox.HostRoute
	var explicitHealth []string  // ops marked x-plimsoll-health-check ("GET /path")
	byID := map[string][]opRef{} // raw operationId -> every operation carrying it
	var batchMarks []batchMark   // ops marked x-plimsoll-batch-of

	for _, specPath := range paths {
		item := doc.Paths[specPath]
		if strings.TrimSpace(item.Ref) != "" {
			return nil, fmt.Errorf("specgen: path %q is a $ref (%q); specgen resolves no references, so bundle/dereference the spec before generating", specPath, item.Ref)
		}
		if !strings.HasPrefix(specPath, "/") {
			return nil, fmt.Errorf("specgen: path %q must start with /", specPath)
		}
		// The path the broker sees: OpenAPI appends the spec's path to the server URL,
		// and a grant's base_url is an origin only, so the server's path starts the route.
		path := base + specPath
		route, rawParams, err := deriveRoute(path)
		if err != nil {
			return nil, err
		}
		// Fail closed here, not at grants.Load: a route the broker would refuse is never
		// emitted, and its operations are skipped with the reason. The method is a
		// placeholder; only the path is in question.
		noRoute := ""
		if err := sandbox.ValidateHostRoute(sandbox.HostRoute{Method: "GET", Path: route}); err != nil {
			noRoute = "has a path a grant cannot hold: " + err.Error()
		}
		for _, m := range methodOrder {
			op := m.get(item)
			if op == nil {
				continue
			}
			// Whether a brokered call can express this operation at all is decided first,
			// so a marker or an allow entry is never emitted for one that cannot run.
			skipReason, warning, err := classifyParams(m.name, path, item.Parameters, op.Parameters)
			if err != nil {
				return nil, err
			}
			if skipReason == "" {
				skipReason, err = ownServers(doc.Servers, item.Servers, op.Servers)
				if err != nil {
					return nil, fmt.Errorf("specgen: %s %s: servers: %w", m.name, specPath, err)
				}
			}
			if noRoute != "" {
				skipReason = noRoute
			}
			ref := opRef{route: m.name + " " + route, skip: skipReason}
			if !m.supported {
				ref.skip = "uses a verb host-API grants do not enforce (they enforce GET, PUT, POST, DELETE and PATCH)"
			}
			if op.OperationID != "" {
				byID[op.OperationID] = append(byID[op.OperationID], ref)
			}
			if len(op.BatchOf) > 0 {
				if ref.skip != "" {
					return nil, fmt.Errorf("specgen: %s %s is marked x-plimsoll-batch-of, but it %s", m.name, path, ref.skip)
				}
				batchMarks = append(batchMarks, batchMark{route: ref.route, targets: op.BatchOf})
			}
			// An explicit health-check marker is checked before the verb-support gate so a
			// marker on an unenforceable verb (HEAD/OPTIONS/TRACE) fails closed too: the
			// backpressure probe MUST be a concrete GET, so anything else is operator error.
			if op.HealthCheck != nil && *op.HealthCheck {
				if m.name != "GET" {
					return nil, fmt.Errorf("specgen: %s %s is marked x-plimsoll-health-check, but a health_check probe must be GET", m.name, path)
				}
				if len(rawParams) != 0 {
					return nil, fmt.Errorf("specgen: GET %s is marked x-plimsoll-health-check, but a health_check must be a concrete path (no path parameters)", path)
				}
				if skipReason != "" {
					return nil, fmt.Errorf("specgen: GET %s is marked x-plimsoll-health-check, but it %s", path, skipReason)
				}
				explicitHealth = append(explicitHealth, "GET "+path)
			}
			if !m.supported {
				// Represent nothing we can't enforce: emitting a HEAD/OPTIONS/TRACE allow
				// entry would be rejected by the grant validator, and a client method for it
				// could never succeed. Report it instead of dropping it silently.
				skipped = append(skipped, SkippedOp{Method: m.name, Path: specPath, Reason: "host-API grants enforce only GET/PUT/POST/DELETE/PATCH"})
				continue
			}
			if skipReason != "" {
				skipped = append(skipped, SkippedOp{Method: m.name, Path: specPath, Reason: skipReason})
				continue
			}
			if warning != "" {
				warnings = append(warnings, warning)
			}
			if op.OperationID == "" {
				return nil, fmt.Errorf("specgen: %s %s has no operationId (needed for a stable method name)", m.name, path)
			}
			name := jsIdent(op.OperationID)
			if objectPrototype[name] {
				// The method is assigned onto the client object: "__proto__" would replace
				// its prototype, and the rest would shadow what every object inherits.
				return nil, fmt.Errorf("specgen: operationId %q yields method name %q, a name every object inherits from Object.prototype; rename the operation", op.OperationID, name)
			}
			if clientMethods[name] {
				// The typed SDK attaches its methods to the SAME object as the generic
				// client, and its method bodies call that client. A method named after one
				// of its own primitives would replace it and then call itself.
				return nil, fmt.Errorf("specgen: operationId %q yields method name %q, which is one of the injected client's own methods (%s); rename the operation", op.OperationID, name, strings.Join(clientMethodList, ", "))
			}
			if seenMethod[name] {
				return nil, fmt.Errorf("specgen: operationId %q collides with another method name %q", op.OperationID, name)
			}
			seenMethod[name] = true

			summary, gone := visible(op.Summary)
			if gone != "" {
				warnings = append(warnings, fmt.Sprintf("%s %s: summary: removed %s, which the description would show a model and no reader", m.name, path, gone))
			}
			hasBody := len(op.RequestBody) > 0 && bodyAllowed(m.name)
			if len(op.RequestBody) > 0 && !hasBody {
				warnings = append(warnings, fmt.Sprintf("%s %s: its requestBody is left out: the generated method sends a body on PUT, POST and PATCH only", m.name, path))
			}
			ops = append(ops, Operation{
				ID:      name,
				Method:  m.name,
				Path:    path,
				Route:   route,
				Params:  jsArgNames(rawParams, hasBody),
				HasBody: hasBody,
				Summary: oneLine(summary),
			})
			key := m.name + " " + route
			if _, ok := routeSet[key]; !ok {
				routeSet[key] = struct{}{}
				allow = append(allow, sandbox.HostRoute{Method: m.name, Path: route})
			}
		}
	}
	if len(ops) == 0 {
		why := ""
		if len(skipped) > 0 {
			why = fmt.Sprintf("; %d skipped, the first %s %s: %s", len(skipped), skipped[0].Method, skipped[0].Path, skipped[0].Reason)
		}
		return nil, fmt.Errorf("specgen: spec declares paths but no supported operations (GET/PUT/POST/DELETE/PATCH)%s", why)
	}
	if opts.Only != nil {
		var stillOpen []string
		if ops, allow, stillOpen, err = only(ops, opts.Only); err != nil {
			return nil, err
		}
		warnings = append(warnings, stillOpen...)
	}

	sort.Slice(allow, func(i, j int) bool {
		if allow[i].Path != allow[j].Path {
			return allow[i].Path < allow[j].Path
		}
		return allow[i].Method < allow[j].Method
	})

	// Resolve the backpressure health route. Only an explicit marker designates one,
	// and more than one is fail-closed operator error.
	var health, healthNote string
	switch len(explicitHealth) {
	case 0:
		healthNote = noHealthMarkerNote
	case 1:
		health = explicitHealth[0]
	default:
		sort.Strings(explicitHealth)
		return nil, fmt.Errorf("specgen: %d operations are marked x-plimsoll-health-check (%s); a run has a single health probe, so mark exactly one", len(explicitHealth), strings.Join(explicitHealth, ", "))
	}

	batchOf, err := resolveBatchOf(batchMarks, byID)
	if err != nil {
		return nil, err
	}

	title, goneTitle := visible(strings.TrimSpace(doc.Info.Title))
	version, goneVersion := visible(strings.TrimSpace(doc.Info.Version))
	for _, f := range [][2]string{{"info.title", goneTitle}, {"info.version", goneVersion}} {
		if f[1] != "" {
			warnings = append(warnings, fmt.Sprintf("%s: removed %s, which the description would show a model and no reader", f[0], f[1]))
		}
	}
	if hasLineBreakOrControl(title) {
		return nil, fmt.Errorf("specgen: info.title %q contains a control character or line terminator", title)
	}
	if hasLineBreakOrControl(version) {
		return nil, fmt.Errorf("specgen: info.version %q contains a control character or line terminator", version)
	}
	r := &Result{
		Title:       title,
		Version:     version,
		Global:      global,
		BasePath:    base,
		Allow:       allow,
		Operations:  ops,
		Skipped:     skipped,
		Warnings:    warnings,
		HealthCheck: health,
		HealthNote:  healthNote,
		BatchOf:     batchOf,
	}
	r.Preamble = buildPreamble(r)
	r.Description = buildDescription(r)
	return r, nil
}

// opRef is one operation as x-plimsoll-batch-of can name it: its "METHOD /route" and,
// when the grant could not express it, why.
type opRef struct {
	route string
	skip  string
}

// batchMark is one operation marked x-plimsoll-batch-of, before its targets resolve.
type batchMark struct {
	route   string   // "GET /items"
	targets []string // raw operationIds
}

// resolveBatchOf turns the x-plimsoll-batch-of marks into a profile's batch_of object.
// It resolves each operationId and refuses one it cannot pin to a single operation a
// grant can express; the relation rules themselves (GET on both sides, a "*" segment on
// the served route, one batch route per served route) are grants.ParseBatchOf's, so a
// generated batch_of loads exactly as it would from a hand-written profile.
func resolveBatchOf(marks []batchMark, byID map[string][]opRef) (map[string][]string, error) {
	if len(marks) == 0 {
		return nil, nil
	}
	out := map[string][]string{}
	for _, m := range marks {
		for _, id := range m.targets {
			refs := byID[id]
			switch {
			case len(refs) == 0:
				return nil, fmt.Errorf("specgen: %s names operationId %q in x-plimsoll-batch-of, and no operation has it", m.route, id)
			case len(refs) > 1:
				return nil, fmt.Errorf("specgen: %s names operationId %q in x-plimsoll-batch-of, and %d operations have it", m.route, id, len(refs))
			case refs[0].skip != "":
				return nil, fmt.Errorf("specgen: %s names operationId %q in x-plimsoll-batch-of, but that operation %s", m.route, id, refs[0].skip)
			}
			out[m.route] = append(out[m.route], refs[0].route)
		}
		sort.Strings(out[m.route])
	}
	if _, err := grants.ParseBatchOf(out); err != nil {
		return nil, fmt.Errorf("specgen: x-plimsoll-batch-of: %w", err)
	}
	return out, nil
}

// bodyAllowed reports whether a body arg makes sense for the verb. The generic client
// sends a body on PUT/POST/PATCH; GET/DELETE bodies are dropped.
func bodyAllowed(method string) bool {
	switch method {
	case "PUT", "POST", "PATCH":
		return true
	default:
		return false
	}
}

// basePath returns the path every route of a server list starts with: the path part of
// each server URL, without a trailing "/". OpenAPI appends every path to the server URL
// as written, so for https://api.cloudflare.com/client/v4 the route of /accounts is
// /client/v4/accounts, and a grant's base_url, an origin only, cannot carry the
// difference. No servers means OpenAPI's default, "/", and so no prefix.
//
// It fails closed where the prefix is not knowable: servers that disagree on the path (a
// grant holds one set of routes), a variable in the path (a route is literal), a URL
// relative to the document's own location (which specgen is not told), and a query or
// fragment (which no route can hold).
func basePath(servers []oaServer) (string, error) {
	var base string
	for i, s := range servers {
		p, err := serverPath(s.URL)
		if err != nil {
			return "", err
		}
		if i > 0 && p != base {
			return "", fmt.Errorf("server URLs disagree on the base path (%q and %q); a grant holds one set of routes, so keep only the servers the grant will reach", base, p)
		}
		base = p
	}
	return base, nil
}

// serverPath is the path part of one server URL, without a trailing "/".
func serverPath(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if hasLineBreakOrControl(u) {
		return "", fmt.Errorf("server URL %q contains a control character or line terminator", raw)
	}
	if strings.ContainsAny(u, "?#") {
		return "", fmt.Errorf("server URL %q has a query or fragment, which no route can hold", raw)
	}
	var p string
	switch {
	case strings.Contains(u, "://"), strings.HasPrefix(u, "//"):
		rest := u[strings.Index(u, "//")+2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			p = rest[i:]
		}
	case u == "" || strings.HasPrefix(u, "/"):
		p = u
	default:
		return "", fmt.Errorf("server URL %q is relative to the document's own location, which specgen is not told; give an absolute URL or a path starting with /", raw)
	}
	if strings.ContainsAny(p, "{}") {
		return "", fmt.Errorf("server URL %q has a variable in its path, and a route is literal; write the value into the URL", raw)
	}
	return strings.TrimRight(p, "/"), nil
}

// ownServers returns why an operation cannot share the document's grant when it, or its
// path, declares servers of its own that differ from the document's, and "" otherwise.
// OpenAPI lets an operation live on another host or under another base path (Cloudflare's
// document serves its stream routes from a host of each stream's own); a grant reaches
// one origin with one set of routes, so such an operation is reported, not emitted under
// the document's base path, where it would not exist.
func ownServers(doc, pathLevel, opLevel []oaServer) (string, error) {
	own := opLevel
	if len(own) == 0 {
		own = pathLevel
	}
	if len(own) == 0 {
		return "", nil
	}
	urls := func(list []oaServer) []string {
		if len(list) == 0 {
			return []string{""} // OpenAPI's default server, "/", without its trailing "/"
		}
		out := make([]string, 0, len(list))
		for _, s := range list {
			out = append(out, strings.TrimRight(strings.TrimSpace(s.URL), "/"))
		}
		sort.Strings(out)
		return out
	}
	mine, theirs := urls(own), urls(doc)
	if strings.Join(mine, "\n") == strings.Join(theirs, "\n") {
		return "", nil
	}
	for _, u := range mine {
		if hasLineBreakOrControl(u) {
			return "", fmt.Errorf("server URL %q contains a control character or line terminator", u)
		}
	}
	return fmt.Sprintf("is served from servers of its own (%s), not the document's, and a grant reaches one origin with one set of routes; generate its profile from a document whose servers are those", strings.Join(mine, ", ")), nil
}

// deriveRoute turns a spec path template into an allowlist template and the ordered
// list of path parameter names. Each "{param}" MUST be a whole path segment, so it
// maps cleanly to the broker's segment-wise "*" wildcard; a param that is only part
// of a segment (e.g. "/files/{name}.json") is rejected rather than over-permitted.
func deriveRoute(path string) (route string, params []string, err error) {
	if !strings.HasPrefix(path, "/") {
		return "", nil, fmt.Errorf("specgen: path %q must start with /", path)
	}
	if hasLineBreakOrControl(path) {
		return "", nil, fmt.Errorf("specgen: path %q contains a control character or line terminator", path)
	}
	// Refused, not removed as in a summary: the path has to stay the API's own.
	if _, gone := visible(path); gone != "" {
		return "", nil, fmt.Errorf("specgen: path %q contains %s", path, gone)
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if i == 0 {
			continue // leading empty segment before the first /
		}
		open := strings.Contains(s, "{")
		close := strings.Contains(s, "}")
		if !open && !close {
			continue // literal segment
		}
		if !(strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && strings.Count(s, "{") == 1 && strings.Count(s, "}") == 1) {
			return "", nil, fmt.Errorf("specgen: path %q: parameter must be a whole segment (got %q); mixed literal+param segments are not supported", path, s)
		}
		name := s[1 : len(s)-1]
		if name == "" {
			return "", nil, fmt.Errorf("specgen: path %q has an empty {} parameter", path)
		}
		params = append(params, name)
		segs[i] = "*"
	}
	return strings.Join(segs, "/"), params, nil
}

// clientBinding is the local name the generated preamble binds the injected generic
// client to. Nothing else in the emitted function bodies is a free variable, so this is
// the one name a generated argument must never shadow (see jsArgNames).
const clientBinding = "h"

// clientMethodList is the injected generic client's own surface (sandbox/capability.go).
// The typed SDK hangs its methods off the SAME object, so a generated method named after
// one of these would overwrite the primitive its own body then calls.
var clientMethodList = []string{"call", "del", "get", "patch", "post", "put"}

var clientMethods = func() map[string]bool {
	m := make(map[string]bool, len(clientMethodList))
	for _, n := range clientMethodList {
		m[n] = true
	}
	return m
}()

// jsReserved lists the words that cannot be a binding identifier in a strict-mode
// module, which is what the preamble is preloaded as. A path parameter named "default"
// or "new" is legal in a spec and a syntax error in the emitted arrow function, so
// jsArgNames renames rather than emitting code that will not parse.
var jsReserved = func() map[string]bool {
	words := []string{
		"arguments", "await", "break", "case", "catch", "class", "const", "continue",
		"debugger", "default", "delete", "do", "else", "enum", "eval", "export",
		"extends", "false", "finally", "for", "function", "if", "implements", "import",
		"in", "instanceof", "interface", "let", "new", "null", "package", "private",
		"protected", "public", "return", "static", "super", "switch", "this", "throw",
		"true", "try", "typeof", "var", "void", "while", "with", "yield",
	}
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}()

// jsArgNames turns a path template's parameter names into the emitted method's argument
// names. Spec parameter names are arbitrary text ("item-id", "h", "default"), while these
// become real bindings in generated code, so each is sanitized and then deconflicted
// against the client binding, the body argument, JS reserved words, and the arguments
// already emitted for this operation. Renaming is safe because the arguments are
// positional and the same list feeds both the code and the description; emitting the raw
// name is not, since it can produce a syntax error or silently shadow the client.
func jsArgNames(raw []string, hasBody bool) []string {
	taken := map[string]bool{clientBinding: true}
	if hasBody {
		taken["body"] = true
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		name := jsIdent(r)
		for jsReserved[name] || taken[name] {
			name += "_"
		}
		taken[name] = true
		out = append(out, name)
	}
	return out
}

// jsIdent sanitizes an identifier so it is a safe JS property/argument name: any char
// outside [A-Za-z0-9_$] becomes "_", and a leading digit is prefixed with "_".
func jsIdent(s string) string {
	if s == "" {
		return "_"
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_', r == '$':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			if i == 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// pathExpr builds the JS expression that reconstructs the concrete request path from
// the operation's path-parameter arguments, e.g. `"/lights/" + id + "/state"`. It
// interpolates params raw (no encodeURIComponent): the injected client rejects any
// percent-encoding or "/" that would break out of the allow-listed template, so a
// hostile argument fails the client gate (and the authoritative broker) rather than
// smuggling a different route.
func pathExpr(op Operation) string {
	// Split the path template on {param} tokens into alternating literal / param pieces.
	var pieces []string
	rest := op.Path
	pi := 0
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			if rest != "" {
				pieces = append(pieces, jsString(rest))
			}
			break
		}
		if open > 0 {
			pieces = append(pieces, jsString(rest[:open]))
		}
		closeIdx := strings.IndexByte(rest, '}')
		// deriveRoute already validated whole-segment params, so a '{' has a matching '}'.
		pieces = append(pieces, op.Params[pi])
		pi++
		rest = rest[closeIdx+1:]
	}
	if len(pieces) == 0 {
		return jsString(op.Path)
	}
	return strings.Join(pieces, " + ")
}

// jsString renders a Go string as a JSON string literal, which is a valid JS string
// literal with all necessary escaping.
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// clientCall renders the generic-client call for an operation's verb. A body argument
// is passed only when the operation declared a requestBody: the emitted method has no
// `body` parameter otherwise, and naming one anyway compiles fine and throws a
// ReferenceError the first time an agent calls it. The client reads a missing argument
// as `undefined` and sends no body, which is exactly the bodyless case.
func clientCall(op Operation, recv, path string) string {
	args := path
	if op.HasBody {
		args = path + ", body"
	}
	switch op.Method {
	case "GET":
		return fmt.Sprintf("%s.get(%s)", recv, path)
	case "PUT":
		return fmt.Sprintf("%s.put(%s)", recv, args)
	case "POST":
		return fmt.Sprintf("%s.post(%s)", recv, args)
	case "DELETE":
		return fmt.Sprintf("%s.del(%s)", recv, path)
	case "PATCH":
		return fmt.Sprintf("%s.patch(%s)", recv, args)
	default:
		// Only the five supported verbs reach here (HEAD/OPTIONS/TRACE are skipped upstream).
		return fmt.Sprintf("%s.call(%s, %s)", recv, jsString(op.Method), args)
	}
}

// hasLineBreakOrControl reports a control character or a line terminator, which
// would end a line of the preamble's comment (JavaScript ends a line at U+2028 and
// U+2029 too) or of the model-facing description.
func hasLineBreakOrControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0
}

// oneLine folds a summary to one line: every run of whitespace or control characters
// becomes one space, so a summary cannot add lines that read as more operations.
func oneLine(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

// visible returns s without the characters that show nothing on a screen, and what was
// removed ("2 invisible characters (U+200B, U+E0061)"), "" when nothing was. The description
// is what a model reads and what the operator reviews, and a model reads such characters:
// Unicode's tag characters spell ASCII, the variation selectors carry a byte each. The set
// is Unicode's own of characters to show as nothing (Default_Ignorable_Code_Point), with
// the other format characters, less those that show (Prepended_Concatenation_Mark: Arabic
// number signs).
//
// Kept, since words and emoji are spelled with them: after a visible character, one variation
// selector (U+FE0E, U+FE0F, Mongolian's) and one joiner (U+200C, U+200D, Mongolian's U+180E),
// in that order. A run of them is not, nor one after an ASCII character or a space, where 28
// choices a character would hide a sentence in an English summary and the text shows the same
// without them (Persian puts one between API and its ending); but for the U+FE0F of a keycap
// emoji, before U+20E3, which shows. In another script the kept ones can still carry a
// message. A private-use or unassigned character stays: it shows, as a box.
func visible(s string) (string, string) {
	const base, selector, joiner = 0, 1, 2
	var kept strings.Builder
	var gone []string
	n, last := 0, joiner // nothing visible yet for one to follow
	for i, r := range s {
		class := base
		if unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) && !unicode.Is(unicode.Prepended_Concatenation_Mark, r) {
			class = -1
			switch r {
			case 0xfe0e, 0xfe0f, 0x180b, 0x180c, 0x180d, 0x180f:
				class = selector
			case 0x200c, 0x200d, 0x180e:
				class = joiner
			}
			if class <= last {
				n++
				if u := fmt.Sprintf("U+%04X", r); !slices.Contains(gone, u) {
					gone = append(gone, u)
				}
				continue
			}
		}
		last = class
		if (r < 0x80 || unicode.IsSpace(r)) && !strings.HasPrefix(s[i+1:], "\ufe0f\u20e3") {
			last = joiner // so none is kept after it
		}
		kept.WriteRune(r)
	}
	if n == 0 {
		return s, ""
	}
	return kept.String(), fmt.Sprintf("%d invisible characters (%s)", n, strings.Join(gone, ", "))
}

// objectPrototype names what every JavaScript object inherits; a generated method of
// that name would replace the client's prototype or shadow an inherited method.
var objectPrototype = map[string]bool{
	"__proto__": true, "constructor": true, "__defineGetter__": true, "__defineSetter__": true,
	"__lookupGetter__": true, "__lookupSetter__": true, "hasOwnProperty": true, "isPrototypeOf": true,
	"propertyIsEnumerable": true, "toLocaleString": true, "toString": true, "valueOf": true,
}

// buildPreamble emits the typed SDK as an IIFE that attaches named methods to the
// grant's global. It references the global via globalThis[name] so it works for any
// global name (even one that is not a bare identifier), and no-ops if the generic
// client did not load — it never throws at preload time.
func buildPreamble(r *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// Generated by plimsoll-specgen from %q", r.Title)
	if r.Version != "" {
		fmt.Fprintf(&b, ", version %q", r.Version)
	}
	b.WriteString(". Do not edit by hand.\n")
	fmt.Fprintf(&b, ";(function () {\n  const %s = globalThis[%s];\n  if (!%s) return;\n", clientBinding, jsString(r.Global), clientBinding)
	for _, op := range r.Operations {
		fmt.Fprintf(&b, "  %s[%s] = (%s) => %s;\n", clientBinding, jsString(op.ID), strings.Join(op.argList(), ", "), clientCall(op, clientBinding, pathExpr(op)))
	}
	b.WriteString("})();\n")
	return b.String()
}

// buildDescription emits the model-facing text a gateway shows the agent: the ONE
// place the API surface is described, generated so it can never drift from the allow
// list or the SDK. Deterministic and metadata-only.
func buildDescription(r *Result) string {
	var b strings.Builder
	title := r.Title
	if title == "" {
		title = "host API"
	}
	fmt.Fprintf(&b, "%s", title)
	if r.Version != "" {
		fmt.Fprintf(&b, " (v%s)", r.Version)
	}
	b.WriteString(".\n")
	fmt.Fprintf(&b, "Agent code reaches it through the brokered `%s.*` client; only the operations\n", r.Global)
	b.WriteString("below are permitted. Every call is allow-listed and gets a per-run token injected\n")
	b.WriteString("host-side, so the code never handles a credential.\n\n")
	for _, op := range r.Operations {
		fmt.Fprintf(&b, "  %s.%s(%s)  ->  %s %s\n", r.Global, op.ID, strings.Join(op.argList(), ", "), op.Method, op.Path)
		if op.Summary != "" {
			fmt.Fprintf(&b, "      %s\n", op.Summary)
		}
	}
	return b.String()
}
