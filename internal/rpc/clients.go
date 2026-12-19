package rpc

import (
	"context"
	"fmt"
	"os"
	"slices"

	"github.com/plimsollmark/plimsoll/internal/clientconfig"
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/internal/settings/configfile"
)

// FileVerifier authenticates many callers from a JSON client list, so each caller
// (e.g. each MCP client) gets its OWN Principal — distinct UserID + scopes. That
// UserID flows downstream as the per-session token's `sub`, so per-client minting is
// actually per client (vs. one shared identity). Tokens are stored as SHA-256 hex
// (token_sha256), so the config file holds no live secrets.
//
// The plimsoll-clients command manages this file using the same validator.
type FileVerifier struct {
	clients map[string]Principal // key: lowercase hex SHA-256 of the bearer token
	// fileModes is what lets a user other than the daemon's own or root change the file
	// (configfile), nil when nothing does.
	fileModes *configfile.Finding
}

// LoadClientsFromEnv builds a FileVerifier from PLIMSOLL_CLIENTS_FILE, or returns
// nil if that var is unset (the caller then falls back to the single static token or
// open dev mode).
func LoadClientsFromEnv() (*FileVerifier, error) {
	path := settings.ClientsFile.Get(os.Getenv)
	if path == "" {
		return nil, nil
	}
	return LoadClients(path)
}

// LoadClients reads and validates a clients file at path.
func LoadClients(path string) (*FileVerifier, error) {
	raw, modes, err := configfile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("clients: read %s: %w", path, err)
	}
	cf, err := clientconfig.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("clients: parse %s: %w", path, err)
	}
	v := &FileVerifier{clients: make(map[string]Principal, len(cf.Clients)), fileModes: modes}
	for _, c := range cf.Clients {
		v.clients[c.TokenSHA256] = Principal{UserID: c.ID, Scopes: c.Scopes, PaidSecondsPerDay: c.PaidSecondsPerDay}
	}
	if len(v.clients) == 0 {
		return nil, fmt.Errorf("clients: %s defines no clients", path)
	}
	return v, nil
}

// FileModes is what lets a user other than the daemon's own or root change the callers
// file it was read from, nil when nothing does; plimsolld refuses it in hardened mode and
// warns about it otherwise.
func (v *FileVerifier) FileModes() *configfile.Finding {
	if v == nil {
		return nil
	}
	return v.fileModes
}

// Uncapped lists, sorted, the callers with no daily allowance on a metered provider
// (no paid_seconds_per_day), which hardened mode refuses beside one.
func (v *FileVerifier) Uncapped() []string {
	if v == nil {
		return nil
	}
	var out []string
	for _, p := range v.clients {
		if p.PaidSecondsPerDay <= 0 {
			out = append(out, p.UserID)
		}
	}
	slices.Sort(out)
	return out
}

// AllowanceAtMost lists, sorted, the callers whose daily allowance is set and no
// larger than n seconds: on a metered provider whose teardown is n, every run of theirs
// would be refused, so plimsolld refuses the file (hunt-quality-153).
func (v *FileVerifier) AllowanceAtMost(n int64) []string {
	if v == nil {
		return nil
	}
	var out []string
	for _, p := range v.clients {
		if p.PaidSecondsPerDay > 0 && p.PaidSecondsPerDay <= n {
			out = append(out, p.UserID)
		}
	}
	slices.Sort(out)
	return out
}

// Len reports how many clients are configured.
func (v *FileVerifier) Len() int {
	if v == nil {
		return 0
	}
	return len(v.clients)
}

// VerifyToken matches a presented bearer token (by its SHA-256) to a client. The
// hash key means a wrong token leaks nothing and forging one needs a preimage.
func (v *FileVerifier) VerifyToken(_ context.Context, token string) (Principal, bool, error) {
	if v == nil || token == "" {
		return Principal{}, false, nil
	}
	p, ok := v.clients[clientconfig.Fingerprint(token)]
	if !ok {
		return Principal{}, false, nil
	}
	return p, true, nil
}
