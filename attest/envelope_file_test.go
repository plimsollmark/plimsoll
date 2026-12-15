package attest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/boundedfile"
)

func TestReadEnvelopeFile(t *testing.T) {
	const env = `{"payloadType":"t","payload":"cA==","signatures":[{"keyid":"k","sig":"cw=="}]}`
	for _, tc := range []struct {
		name, body, want string
	}{
		{"one envelope", env + "\n", ""},
		{"white space after it", env + " \n\t\n", ""},
		{"a second value", env + "\n{}", "trailing data"},
		{"a stray byte", env + "x", "trailing data"},
		{"a field Envelope lacks", `{"payloadType":"t","extra":1}`, "unknown field"},
		{"no value", "", "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "e.json")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadEnvelopeFile(p)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got.PayloadType != "t" || len(got.Signatures) != 1 {
					t.Fatalf("read %+v", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), p) {
				t.Fatalf("got %v; want an error naming the file and %q", err, tc.want)
			}
		})
	}
	if _, err := ReadEnvelopeFile(t.TempDir()); !errors.Is(err, boundedfile.ErrNotRegular) {
		t.Fatalf("a directory: %v; want ErrNotRegular", err)
	}
}
