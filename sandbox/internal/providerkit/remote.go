// Package providerkit holds the small rules every provider shares, so each has one home:
// output capping (Capture), timeout clamping (ClampTimeout), random names (RandHex) and
// what makes an image reference pinned (PinnedDigest, digest.go); and what the providers
// that run each payload in a sandbox reached over an API (openshell, agentsandbox) share:
// deadline-aware errors, a cancellable sleep, the order of overlapping checks, a connection's health check and a retried delete. A provider keeps
// its own defaults and ceilings and passes them in.
package providerkit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
)

// DeadlineAware keeps the caller's deadline recognizable: work that ran out of time is
// reported as context.DeadlineExceeded rather than as whatever transport error the
// cancelled call produced.
func DeadlineAware(ctx context.Context, err error) error {
	if ctxErr := deadline.Expired(ctx); ctxErr != nil && !errors.Is(err, ctxErr) {
		return fmt.Errorf("%w: %v", ctxErr, err)
	}
	return err
}

// Sleep waits d, or until ctx ends.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Order numbers a provider's checks of its isolation evidence by when each began, so that
// one that began first and ends last does not overwrite a newer one's answer. The tier is
// the newest-started check's: an older one's refusal that arrives late refuses the run that
// asked and changes nothing else.
type Order struct {
	begun  atomic.Uint64
	newest uint64 // under the provider's lock
}

// Begin numbers a check that starts now.
func (o *Order) Begin() uint64 { return o.begun.Add(1) }

// Newest reports whether check n is newer than every one it has taken, and takes it: the
// provider records only such a check's answer. The caller holds the lock its evidence is
// under.
func (o *Order) Newest(n uint64) bool {
	if n <= o.newest {
		return false
	}
	o.newest = n
	return true
}

// HTTP2Health is the health check of a client whose calls all share one HTTP/2 connection
// to the server a provider depends on. Without it a connection whose far side vanished
// without a goodbye is used again for every later call. After 30 s with nothing received
// the client sends a ping, and 15 s without an answer closes the connection, so the next
// call opens a new one. Both are the numbers Kubernetes' own client sets for every client
// (readIdleTimeoutSeconds and pingTimeoutSeconds, read at v0.38.0):
// https://github.com/kubernetes/apimachinery/blob/v0.38.0/pkg/util/net/http.go
func HTTP2Health() *http.HTTP2Config {
	return &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second}
}

// deleteAttempts is how many times Delete tries.
const deleteAttempts = 3

// Delete runs attempt on its own context of budget, so it still runs after the run's
// context has ended, up to three times, waiting a second longer after each failure. It
// returns how many attempts it made and the last error, nil once one succeeded.
func Delete(budget time.Duration, attempt func(context.Context) error) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	for i := 1; ; i++ {
		err := attempt(ctx)
		if err == nil || i == deleteAttempts || ctx.Err() != nil {
			return i, err
		}
		if Sleep(ctx, time.Duration(i)*time.Second) != nil {
			return i, err
		}
	}
}
