package specgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// TestOnlyNarrowsEveryArtifact: an operator who trims allow passes the trimmed list as
// Only, and the preamble, the description and Allow then name its routes alone, so a
// model is never described a route the broker refuses. A route the document has no
// generated operation for fails.
func TestOnlyNarrowsEveryArtifact(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("testdata", "smart-home.openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	keep, err := ParseOnly([]byte(`["GET /lights", "PATCH /lights/*"]`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Generate(spec, Options{Global: "home", Only: keep})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.AllowStrings(), ","); got != "GET /lights,PATCH /lights/*" {
		t.Errorf("allow = %s", got)
	}
	for _, name := range []string{"listLights", "updateLight"} {
		if !strings.Contains(res.Description, "home."+name+"(") || !strings.Contains(res.Preamble, `"`+name+`"`) {
			t.Errorf("%s is not in the description or the preamble", name)
		}
	}
	for _, gone := range []string{"createLight", "deleteLight", "setLight", "getLight", "listScenes", "getStatus", "listRoomLights"} {
		if strings.Contains(res.Description, gone) || strings.Contains(res.Preamble, gone) {
			t.Errorf("%s, outside the list, is still in the description or the preamble", gone)
		}
	}
	for _, bad := range []string{`["GET /doors"]`, `["GET /lights", "DELETE /scenes"]`, `[]`} {
		keep, err := ParseOnly([]byte(bad))
		if err == nil {
			_, err = Generate(spec, Options{Global: "home", Only: keep})
		}
		if err == nil {
			t.Errorf("Only %s was accepted", bad)
		}
	}
	for _, bad := range []string{`"GET /lights"`, `["GET"]`, `["GET lights"]`} {
		if _, err := ParseOnly([]byte(bad)); err == nil {
			t.Errorf("ParseOnly(%s) was accepted", bad)
		}
	}
	// The lines a profile's allow list holds are read as the daemon reads them (hunt-quality-17).
	if keep, err := ParseOnly([]byte(`["get  /lights"]`)); err != nil || len(keep) != 1 || keep[0] != (sandbox.HostRoute{Method: "GET", Path: "/lights"}) {
		t.Errorf("ParseOnly of a lowercase method: %v, %v; want GET /lights", keep, err)
	}
	// Without Only, every operation stays: the golden test's surface is unchanged.
	all, err := Generate(spec, Options{Global: "home"})
	if err != nil || len(all.Operations) <= len(res.Operations) {
		t.Fatalf("without Only: %d operations, err %v", len(all.Operations), err)
	}
}

// TestOnlyWarnsOfARouteAKeptWildcardStillOpens: trimming a route off the list does not
// close it while a kept route with a "*" matches it, so each such operation is named in
// a warning. A route the kept ones do not match whole (another method, another length, a
// fixed segment a "*" does not bind, a "*" under a kept fixed segment) is not.
func TestOnlyWarnsOfARouteAKeptWildcardStillOpens(t *testing.T) {
	get := func(id string) string { return `{"get": {"operationId": "` + id + `"}}` }
	spec := []byte(`{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
		"/users/{id}": {"get": {"operationId": "getUser"}, "delete": {"operationId": "deleteUser"}},
		"/users/admin-key": ` + get("getAdminKey") + `,
		"/users/a:verb": ` + get("customMethod") + `,
		"/users/{id}/keys": ` + get("listKeys") + `,
		"/teams/{id}": ` + get("getTeam") + `,
		"/teams/core": ` + get("getCoreTeam") + `
	}}`)
	generate := func(only string) []string {
		t.Helper()
		keep, err := ParseOnly([]byte(only))
		if err != nil {
			t.Fatal(err)
		}
		res, err := Generate(spec, Options{Only: keep})
		if err != nil {
			t.Fatal(err)
		}
		return res.Warnings
	}
	got := generate(`["GET /users/*", "GET /teams/core"]`)
	if len(got) != 1 || !strings.Contains(got[0], "GET /users/admin-key (getAdminKey)") || !strings.Contains(got[0], "kept route GET /users/*") {
		t.Fatalf("warnings = %q; want one, naming GET /users/admin-key (getAdminKey) under the kept GET /users/*", got)
	}
	// Both kept, or the wildcard route trimmed too: nothing left off is still open.
	for _, only := range []string{`["GET /users/*", "GET /users/admin-key"]`, `["GET /users/admin-key", "DELETE /users/*"]`} {
		if got := generate(only); len(got) != 0 {
			t.Errorf("Only %s: warnings = %q; want none", only, got)
		}
	}
}
