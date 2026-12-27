package sandbox

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// TestInjectedClientOffersWhatTheBrokerTakes holds the injected client's allow check to the
// broker's (matchRoute) on every client's own text: a call one of them offers and the broker
// refuses would reach the guest as a 403 in place of the client's own error.
func TestInjectedClientOffersWhatTheBrokerTakes(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on PATH")
	}
	grant := &HostAPIGrant{BaseURL: "https://api.internal", Allow: []HostRoute{
		{Method: "GET", Path: "/v1/items/*"}, {Method: "POST", Path: "/v1/items/*/on"}, {Method: "GET", Path: "/v1/a:b"}}}
	if err := grant.Validate(); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/v1/items/a", "/v1/items/a-b._~9", "/v1/items/", "/v1/items/a:b", "/v1/items/$batch", "/v1/items/a,b",
		"/v1/items/a!b", "/v1/items/a@b", "/v1/items/a;b", "/v1/items/..;", "/v1/items/...", "/v1/items/..", "/v1/items/%61",
		"/v1/items/a?b", "/v1/items/a#b", "/v1/items/a\nb", "/v1/items/a\\b", "/v1/items/é", "/v1/items/a/on", "/v1/items/a:b/on",
		"/v1/a:b", "/v1/A:b", "/v1//items", "v1/items/a", ""}
	in, _ := json.Marshal(paths)
	for name, tmpl := range map[string]string{"socket": hostNetClientTmpl, "guard": hostE2BClientTmpl, "wasm": hostWasmClientTmpl} {
		client := strings.NewReplacer("__HOST_JSON__", `"host"`, "__ALLOW_JSON__", allowJSON(grant.Allow),
			"__GUARD_URL_JSON__", `"http://guard.invalid"`, "__GUARD_HEADERS_JSON__", "{}",
			"  return {\n    call,", "  return { allowed: __allowed,\n    call,").Replace(tmpl)
		out, err := exec.Command(node, "-e", client+`
const out = []; for (const m of ["get", "POST"]) for (const p of `+string(in)+`) out.push(host.allowed(m, p));
process.stdout.write(JSON.stringify(out));`).Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []bool
		if err := json.Unmarshal(out, &got); err != nil || len(got) != 2*len(paths) {
			t.Fatalf("%s: %q: %v", name, out, err)
		}
		for i, offered := range got {
			method := []string{"get", "POST"}[i/len(paths)]
			if p := paths[i%len(paths)]; offered != grant.routeAllowed(method, p) {
				t.Errorf("%s client: %s %q offered %v, the broker takes it %v", name, method, p, offered, !offered)
			}
		}
	}
}
