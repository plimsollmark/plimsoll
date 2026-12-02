package clientconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseRefusesWhatEncodingJSONReadsQuietly is each callers file that encoding/json
// read one way and its reviewer another (measured 2026-11-28): a key given twice, a key
// in another letter case, a key with a Unicode fold. Each is refused at load with a
// sentence naming the key; through ReadRegular it names the file too.
func TestParseRefusesWhatEncodingJSONReadsQuietly(t *testing.T) {
	h1, h2 := Fingerprint("synthetic-token-one"), Fingerprint("synthetic-token-two")
	caller := func(id, h, rest string) string {
		return `{"id":"` + id + `","token_sha256":"` + h + `"` + rest + `}`
	}
	for name, c := range map[string]struct{ raw, key string }{
		// read 0, no daily bound of its own, where the reviewer sees 60
		"paid_seconds_per_day twice": {`{"clients":[` + caller("a", h1, `,"paid_seconds_per_day":60,"paid_seconds_per_day":0`) + `]}`, "paid_seconds_per_day"},
		// the second array dropped every caller of the first
		"clients twice": {`{"clients":[` + caller("a", h1, "") + `],"clients":[` + caller("b", h2, "") + `]}`, "clients"},
		// read admin
		"scopes twice":   {`{"clients":[` + caller("a", h1, `,"scopes":["run"],"scopes":["admin"]`) + `]}`, "scopes"},
		"Scopes":         {`{"clients":[` + caller("a", h1, `,"Scopes":["admin"]`) + `]}`, "Scopes"},
		"ſcopes":         {`{"clients":[` + caller("a", h1, `,"ſcopes":["admin"]`) + `]}`, "ſcopes"},
		"Clients":        {`{"Clients":[` + caller("a", h1, "") + `]}`, "Clients"},
		"both spellings": {`{"clients":[` + caller("a", h1, `,"scopes":["run"],"SCOPES":["admin"]`) + `]}`, "SCOPES"},
		"ID twice":       {`{"clients":[{"id":"a","ID":"b","token_sha256":"` + h1 + `"}]}`, "ID"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.raw))
			if err == nil {
				t.Fatalf("accepted %s", c.raw)
			}
			if !strings.Contains(err.Error(), `key "`+c.key+`"`) {
				t.Fatalf("the refusal does not name the key %q: %v", c.key, err)
			}
			path := filepath.Join(t.TempDir(), "clients.json")
			if err := os.WriteFile(path, []byte(c.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := ReadRegular(path); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), c.key) {
				t.Fatalf("ReadRegular's refusal does not name the file and the key: %v", err)
			}
		})
	}
}
