package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/examples/adapter/fleetsim"
	"github.com/plimsollmark/plimsoll/internal/grants"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// A credential from the daemon's own minter, under the grants file this program writes,
// passes the check each run's credential must pass. The check once counted from the
// token's iat, which the minter states 30 s before the minting for clocks that disagree,
// so the program stopped at its first run and no test noticed.
func TestARunsCredentialPassesItsLifetimeCheck(t *testing.T) {
	secret := strings.Repeat("k", 48)
	t.Setenv(secretEnv, secret)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "preamble.js"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := writeGrantsFile(dir, "http://127.0.0.1:1", []string{"GET /health"}, []string{"GET /health"}, nil, "GET /health")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := grants.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := reg.Get(profile)
	if !ok {
		t.Fatalf("no profile %q", profile)
	}
	minted := func(subject string, ttl time.Duration) fleetsim.Credential {
		t.Helper()
		tok, err := p.Grant().Minter.Mint(context.Background(), sandbox.MintScope{Subject: subject, TTL: ttl})
		if err != nil {
			t.Fatal(err)
		}
		c, err := fleetsim.HS256([]byte(secret), audience).Check("Bearer "+tok.Value, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := minted(callerID, runTimeout)
	if err := checkCredential(c); err != nil || c.LifetimeSeconds < 90 {
		t.Errorf("a run's own credential (%d s): %v", c.LifetimeSeconds, err)
	}
	if checkCredential(minted("someone-else", runTimeout)) == nil {
		t.Error("another caller's credential passed")
	}
	if checkCredential(minted(callerID, runTimeout+20*time.Second)) == nil {
		t.Error("a credential good for 20 s past the run's allowance passed")
	}
}
