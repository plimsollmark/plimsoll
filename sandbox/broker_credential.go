package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// credentialRenewMargin is how long before its expiry the broker stops using a run's
// token and mints a fresh one. A token is judged by the API's clock when the request
// arrives, so it must still be good then: a verifier whose clock runs ahead of the
// daemon's sees it as older. 30 seconds is the same allowance the jwt minter gives a
// verifier whose clock runs behind (it states nbf and iat 30 seconds early), so a token
// is good across the same clock difference either way, with the second or two a request
// takes to reach the API inside it. A token whose whole life is shorter than twice the
// margin is renewed at half its life instead, so a fresh token is never already due.
const credentialRenewMargin = 30 * time.Second

// credentialUseMargin is the least a token must have left, by the broker's clock, to be
// sent at all. It decides only after a renewal has failed: the token held is then used
// until it has this little left, and from there calls are refused. A token sent in its
// last moments is dead when it arrives, the API refuses the call, and nothing says why.
// 5 seconds covers two clocks kept by NTP (within a second of each other) and the second
// or two a request takes to reach the API on a new connection, and it leaves a failed
// renewal 25 of the token's last 30 seconds to be tried again in. It does not cover an
// API that reads a long upload before it checks the token, nor a clock further ahead
// than that. A token with a short life has both margins cut alike (margins).
const credentialUseMargin = 5 * time.Second

// credentialRenewTimeout is how long one renewal may take before the calls waiting for
// it go on without it. A minter signs locally, in microseconds, or asks a token service,
// which answers inside a second when it is up; one that has said nothing for 10 seconds
// is down, not slow. And 10 seconds fits twice into the 25 between the two margins, so
// a renewal that runs out of time leaves room for a later call to try once more before
// the held token stops being sent.
const credentialRenewTimeout = 10 * time.Second

// errCredentialRenewal is the broker's answer to a call when the run's token is about
// to expire and a fresh one could not be minted. It says nothing of why: a minter's
// error is the operator's, and may name what the guest must not learn.
const errCredentialRenewal = "host api credential could not be renewed"

// maxCredentialRenewals is how many times a run may renew its token. Every value the
// token has had stays in the list an answer is scanned for (copies): an earlier one is
// good for a while yet, and an API can echo one at any time, so none is dropped. The
// list therefore grows with each renewal, and with it the work of every scan, which
// reads the answer once for each value: about 1 ms a value for the largest answer,
// 4 MiB, when it is token-like text (BenchmarkScanAtTheRenewalBound: 0.9 ms on an idle
// core of a 2025 laptop, 1.4 ms beside a running test suite, 2026-12-02). The
// bound keeps both finite. 256 is a run's call budget when its grant sets none
// (DefaultMaxHostCalls), and a renewal is started only by a call, so a run on that
// budget could never have renewed more often; a profile that raises the budget, to at
// most 100,000 calls, no longer raises this with it. At the bound, 257 values, a scan of
// the largest answer was measured at 0.23 s, and at 0.46 s under the basic placement,
// which looks for each value in its base64 form too; the list holds at most 5 MiB
// (8192 and 11608 bytes a value at the longest). The bound is reached only by a long
// run with short tokens, since a token is renewed once in its life: with tokens of 60
// seconds after about 2 hours of calls, with tokens of 5 minutes after 19 hours,
// and with tokens of 10 seconds, renewed at half their life, after 21 minutes. Such a
// run is ended, not let on with a shorter list.
const maxCredentialRenewals = 256

// errCredentialRenewals is the broker's answer to the call that would need one renewal
// more than maxCredentialRenewals, and to every call after it: the run's grant ends
// there (brokerSession.credentialFor).
var errCredentialRenewals = fmt.Sprintf("host api credential of this run was renewed %d times, the most a run may; the run's grant has ended", maxCredentialRenewals)

// errRenewalsSpent is current's error for errCredentialRenewals.
var errRenewalsSpent = errors.New(errCredentialRenewals)

// runCredential is the credential a run's calls present. A token that expires is minted
// again before it does (current), for the same caller and with what is left of the
// run's budget, so a run longer than the token's life goes on calling, and the token
// still dies soon after the run. Minting stays here, on the host side; the guest never
// sees a token, an old one or a new one.
type runCredential struct {
	grant *HostAPIGrant
	// sends says the run sends a credential at all. A streamed answer is then scanned
	// from its first byte (broker_scrub.go), whatever is in copies when it begins: a
	// token minted while it streams joins them.
	sends bool
	life  context.Context // ends with the run's grant, and a renewal in flight with it
	bound time.Duration   // credentialRenewTimeout; a test shortens it
	// now is the clock a token's age and what is left of its life are read from: time.Now,
	// which a test replaces to age a token without waiting. Read with mu held.
	now func() time.Time

	mu       sync.Mutex // never held across a Mint call
	subject  string
	deadline time.Time // when the run's budget ends; zero when none was given
	token    string
	// minted is when the broker asked the minter for token, not when it got it: a token
	// that took most of its life to arrive is then judged by the life it has left
	// against the life it was given, and is not sent in its last moments as a fresh one.
	minted  time.Time
	expires time.Time // token's ExpiresAt; zero: never minted again (a static token)
	// minting is set while a renewal's Mint call has not returned. It is closed when
	// that renewal has its answer or has run out of time, whichever comes first. So
	// there is one renewal at a time, and never a Mint call beside one still running.
	minting chan struct{}
	// renewals is how many tokens the run has taken from a renewal, at most
	// maxCredentialRenewals. refusalLogged says a renewal's token was refused and the
	// log has the reason: one line a run, not one a call.
	renewals      int
	refusalLogged bool
	// copies is every value token has had this run, as applyCredential sends it,
	// longest first: an answer that reflects an earlier token is withheld as one that
	// reflects the current token is (broker_scrub.go), since an earlier one is still
	// good for up to the margin. A new slice replaces it on each renewal, so a reader's
	// copy never changes under it, and it is read without mu, so the scan of an answer
	// never waits for a mint in progress. Each copy is at most scrubHold bytes, and the
	// list holds at most the first token and maxCredentialRenewals more.
	copies atomic.Pointer[[][]byte]
}

func newRunCredential(life context.Context, grant *HostAPIGrant, token string) *runCredential {
	c := &runCredential{grant: grant, sends: token != "", life: life, bound: credentialRenewTimeout, now: time.Now, token: token}
	copies := credentialCopies(grant, token)
	c.copies.Store(&copies)
	return c
}

// renewable arms renewal for a token minted for subject's run, which ends at deadline.
func (c *runCredential) renewable(subject string, deadline, minted, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.subject, c.deadline, c.minted, c.expires = subject, deadline, minted, expires
}

// margins returns how long before its expiry the held token is renewed, and how long
// before it the token is no longer sent: the two constants, or for a token that lives
// less than a minute the same shares of its life (a half and a twelfth). mu is held.
func (c *runCredential) margins() (renew, use time.Duration) {
	return credentialMargins(c.minted, c.expires)
}

// credentialMargins is margins for a token asked for at minted that expires at expires.
func credentialMargins(minted, expires time.Time) (renew, use time.Duration) {
	life := expires.Sub(minted)
	return min(credentialRenewMargin, life/2), min(credentialUseMargin, life/12)
}

// current returns the token for a request about to be sent, renewing it first when the
// one held is within the renewal margin of its expiry. One renewal runs at a time, on
// its own goroutine and with its own time limit (renew), so neither the call that
// started it nor a minter that does not answer holds any call: each call that finds the
// token due waits for that renewal or for its own context, whichever ends first.
// Whatever came of the renewal, the token then held is returned only while it has more
// than the last-use margin left; otherwise the call is refused. So no call is handed a
// token that is about to expire, and none a token past its expiry.
//
// A run renews at most maxCredentialRenewals times. When the token is due once more
// after that, no Mint call is made and the error is errRenewalsSpent, for this call and
// every later one: the caller ends the run's grant.
func (c *runCredential) current(ctx context.Context) (string, error) {
	c.mu.Lock()
	if renewAt, _ := c.margins(); c.expires.IsZero() || c.expires.Sub(c.now()) > renewAt {
		defer c.mu.Unlock()
		return c.token, nil
	}
	renewal := c.minting
	if renewal == nil {
		if c.renewals >= maxCredentialRenewals {
			c.mu.Unlock()
			return "", errRenewalsSpent
		}
		renewal = c.renew()
	}
	c.mu.Unlock()
	select {
	case <-renewal:
	case <-ctx.Done():
		return "", errors.New(errCredentialRenewal)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, useUntil := c.margins(); !c.expires.IsZero() && c.expires.Sub(c.now()) <= useUntil {
		return "", errors.New(errCredentialRenewal)
	}
	return c.token, nil
}

// renew starts the one renewal and returns the channel that is closed when it is over:
// a Mint call for the same caller, with what is left of the run's budget as the wished
// life, on its own goroutine. The renewal's context ends at its bound, with the run's
// grant, and when Mint returns; the calls waiting are let go then, whether or not the
// minter has returned. A Mint still running after that keeps minting set, so no second
// one starts beside it, and a token it returns late is still taken if it can be sent
// (take). A token the broker refuses, when it came back or late, is a failed renewal
// and one line in the log for the run, in the broker's words alone. mu is held.
func (c *runCredential) renew() chan struct{} {
	var budget time.Duration // zero: the run gave none, and the minter uses its own
	if !c.deadline.IsZero() {
		// Past the deadline the run is ending; ask for the shortest life, never for none.
		budget = max(c.deadline.Sub(c.now()), time.Millisecond)
	}
	subject, asked := c.subject, c.now()
	renewal := make(chan struct{})
	c.minting = renewal
	ctx, cancel := context.WithTimeout(WithSubject(c.life, subject), c.bound)
	context.AfterFunc(ctx, func() { close(renewal) })
	go func() {
		defer cancel() // after the token is taken: the calls waiting find it
		tok, err := c.mint(ctx, subject, budget)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.minting = nil
		var why string
		if refused := (*credentialRefused)(nil); errors.As(err, &refused) {
			why = refused.why
		} else if err == nil {
			why = c.take(tok, asked)
		}
		if why != "" && !c.refusalLogged {
			c.refusalLogged = true
			slog.Error("host api: a renewed credential was refused; the renewal failed",
				"placement", c.grant.CredentialPlacement.where(), "reason", why)
		}
	}()
	return renewal
}

// mint is one Mint call of a renewal. It runs on a goroutine of the broker's own, where
// a panic would end the daemon, so a minter that panics is a failed renewal and a line
// in the log, which holds nothing the minter said.
func (c *runCredential) mint(ctx context.Context, subject string, budget time.Duration) (tok MintedToken, err error) {
	defer func() {
		if recover() != nil {
			slog.Error("host api: a credential minter panicked during a renewal; the renewal failed")
			err = errors.New(errCredentialRenewal)
		}
	}()
	return c.grant.credential(ctx, subject, budget)
}

// take makes tok, which a renewal asked for at asked, the run's token, and returns "";
// or it refuses tok, leaves the token held in place, and returns why. It is the one
// place a renewal's token becomes the run's, and a Mint call can return long after the
// calls that waited for it went on (renew), so what makes a token fit to send is
// checked here, when it is taken, whatever was checked when it was minted: the rule for
// a credential's bytes (CheckCredential), and that it has more than its last-use margin
// left. A token with less could not be handed to a call, and taking it would put it in
// place of a held token that still can be. A refused token was never sent, so no answer
// can hold a copy of it, and it does not join the list.
//
// A taken token's copies join the list here, before any call can be handed it, so no
// request carries a token the scan of its answer does not look for. mu is held.
func (c *runCredential) take(tok MintedToken, asked time.Time) (refused string) {
	if err := CheckCredential(tok.Value); err != nil {
		return "cannot be sent: " + err.Error()
	}
	if !tok.ExpiresAt.IsZero() {
		if _, use := credentialMargins(asked, tok.ExpiresAt); tok.ExpiresAt.Sub(c.now()) <= max(use, 0) {
			return "arrived with no more of its life left than the margin under which a token is not sent"
		}
	}
	c.renewals++
	c.token, c.minted, c.expires = tok.Value, asked, tok.ExpiresAt
	copies := append([][]byte(nil), c.scrubCopies()...)
	for _, n := range credentialCopies(c.grant, tok.Value) {
		if !containsCopy(copies, n) {
			copies = append(copies, n)
		}
	}
	sort.SliceStable(copies, func(i, j int) bool { return len(copies[i]) > len(copies[j]) })
	c.copies.Store(&copies)
	return ""
}

// scrubCopies returns every value the run's token has had, longest first, for the
// scan of an answer. The slice is never changed after it is returned.
func (c *runCredential) scrubCopies() [][]byte {
	return *c.copies.Load()
}

func containsCopy(copies [][]byte, c []byte) bool {
	for _, have := range copies {
		if bytes.Equal(have, c) {
			return true
		}
	}
	return false
}
