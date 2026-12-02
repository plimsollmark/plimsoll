package grants

import (
	"strings"
	"testing"
)

// TestLoadRefusesWhatEncodingJSONReadsQuietly is each grants file that encoding/json read
// one way and its reviewer another (measured 2026-11-28): a profile named twice kept the
// later, and "allow" then "Allow" granted the second list alone. Each is refused at load,
// naming the file and the key.
func TestLoadRefusesWhatEncodingJSONReadsQuietly(t *testing.T) {
	t.Setenv("HUE_TOKEN", "tok-12345")
	profile := func(allow string) string {
		return `{"base_url":"https://hue.internal",` + allow + `,"allowed_callers":["mcp-a"],"token":{"type":"static","env":"HUE_TOKEN"}}`
	}
	get := `"allow":["GET /v1/lights"]`
	for name, c := range map[string]struct{ body, key string }{
		"a profile named twice": {`{"profiles":{"hue":` + profile(get) + `,"hue":` + profile(`"allow":["PUT /v1/lights/*/on"]`) + `}}`, "hue"},
		"allow then Allow":      {`{"profiles":{"hue":` + profile(get+`,"Allow":["PUT /v1/lights/*/on"]`) + `}}`, "Allow"},
		"allow twice":           {`{"profiles":{"hue":` + profile(get+`,"allow":["PUT /v1/lights/*/on"]`) + `}}`, "allow"},
		"profiles twice":        {`{"profiles":{"a":` + profile(get) + `},"profiles":{"b":` + profile(get) + `}}`, "profiles"},
		"Profiles":              {`{"Profiles":{"hue":` + profile(get) + `}}`, "Profiles"},
		"a fold in the token":   {`{"profiles":{"hue":{"base_url":"https://hue.internal",` + get + `,"allowed_callers":["mcp-a"],"token":{"type":"static","env":"HUE_TOKEN","ENV":"OTHER"}}}}`, "ENV"},
		"a fold with a long s":  {`{"profiles":{"hue":` + profile(get+`,"ſcopes":["lights:write"]`) + `}}`, "ſcopes"},
	} {
		t.Run(name, func(t *testing.T) {
			p := writeGrants(t, c.body)
			_, err := Load(p)
			if err == nil {
				t.Fatalf("loaded %s", c.body)
			}
			if !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), `key "`+c.key+`"`) {
				t.Fatalf("the refusal does not name the file and the key %q: %v", c.key, err)
			}
		})
	}
	// The same file with each key once and spelled as written loads.
	if _, err := Load(writeGrants(t, `{"profiles":{"hue":`+profile(get)+`}}`)); err != nil {
		t.Fatalf("the plain file is refused: %v", err)
	}
}
