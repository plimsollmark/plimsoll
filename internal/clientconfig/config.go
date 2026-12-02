// Package clientconfig defines the caller registry shared by the daemon and the
// offline operator CLI. It contains fingerprints and permissions, never tokens.
package clientconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/plimsollmark/plimsoll/internal/strictjson"
)

type Caller struct {
	ID          string   `json:"id"`
	TokenSHA256 string   `json:"token_sha256"`
	Scopes      []string `json:"scopes"`
	// PaidSecondsPerDay bounds the caller's use of a metered provider (E2B, Docker
	// Cloud): seconds of microVM wall time per UTC day; 0 or absent = no bound of its
	// own. Hardened mode with a metered provider requires one on every caller.
	PaidSecondsPerDay int64 `json:"paid_seconds_per_day,omitempty"`
}

type File struct {
	Clients []Caller `json:"clients"`
}

// MinTokenBytes is the shortest caller token plimsoll accepts: 32 visible ASCII
// characters, 128 bits when they are hex, the strength of a session ID. A shorter
// token falls to guessing against an endpoint anyone can reach. Generated tokens are
// 64 hex characters.
const MinTokenBytes = 32

// CheckToken refuses a token shorter than MinTokenBytes. The registry holds only
// fingerprints, so a token's length can be checked only where its text is in hand:
// the CLI that imports it and the daemon reading PLIMSOLL_TOKEN.
func CheckToken(token string) error {
	if len(token) < MinTokenBytes {
		return fmt.Errorf("a caller token must be at least %d characters (this one is %d)", MinTokenBytes, len(token))
	}
	return nil
}

// Fingerprint hashes the exact token text sent in the Authorization header.
func Fingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Parse accepts an empty registry so the CLI can revoke the last caller. The
// daemon separately refuses to start without at least one configured caller.
func Parse(raw []byte) (File, error) {
	var f File
	// A key given twice, in another letter case or unknown is refused: encoding/json would
	// keep the last or fold the case, and the file would read one way to its reviewer and
	// another to the daemon.
	if err := strictjson.Decode(raw, &f); err != nil {
		return File{}, fmt.Errorf("clients: invalid JSON: %w", err)
	}
	if f.Clients == nil {
		return f, errors.New("clients: clients must be an array")
	}
	return f, f.Validate()
}

// Validate canonicalizes IDs and hashes while checking the same identity
// constraints used by RPC authentication. Scope names are individual tokens.
func (f *File) Validate() error {
	ids, hashes := map[string]bool{}, map[string]bool{}
	for i := range f.Clients {
		c := &f.Clients[i]
		c.ID = strings.TrimSpace(c.ID)
		if c.ID == "" || c.ID == "*" || !utf8.ValidString(c.ID) || strings.ContainsFunc(c.ID, unicode.IsControl) {
			return fmt.Errorf("clients: entry %d requires a nonempty, non-reserved ID without control characters", i)
		}
		if ids[c.ID] {
			return fmt.Errorf("clients: duplicate id %q", c.ID)
		}
		ids[c.ID] = true
		if c.PaidSecondsPerDay < 0 {
			return fmt.Errorf("clients: %q: paid_seconds_per_day must not be negative", c.ID)
		}
		c.TokenSHA256 = strings.ToLower(strings.TrimSpace(c.TokenSHA256))
		if len(c.TokenSHA256) != 64 {
			return fmt.Errorf("clients: %q: token_sha256 must be a 64-char hex SHA-256", c.ID)
		}
		if _, err := hex.DecodeString(c.TokenSHA256); err != nil {
			return fmt.Errorf("clients: %q: token_sha256 must be hexadecimal", c.ID)
		}
		if hashes[c.TokenSHA256] {
			return fmt.Errorf("clients: %q: duplicate token_sha256", c.ID)
		}
		hashes[c.TokenSHA256] = true
		seen := map[string]bool{}
		for _, scope := range c.Scopes {
			if scope == "" || !utf8.ValidString(scope) || strings.ContainsFunc(scope, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) || seen[scope] {
				return fmt.Errorf("clients: %q: scopes must be unique, nonempty names without whitespace or control characters", c.ID)
			}
			seen[scope] = true
		}
	}
	return nil
}
