package rpc

import (
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// A session that ended by itself stays in the registry for tombstoneTTL, so its owner's
// close still collects the call count and the end, and is removed after it, from both of
// the registry's indexes: a close then finds no such session. One second short of the
// time the entry must still be there, and one second past it gone, so the test fails
// for a removal that never comes, one that comes early, and one that leaves the
// fingerprint behind. The ten minutes pass on the test's own clock (testing/synctest),
// not the wall's.
func TestAnEndedSessionIsRemovedAfterTheTombstoneTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, p := sessionService()
		ctx := authenticatedContext("alice")
		var ids []string
		for range 2 {
			open, err := svc.OpenSession(ctx, openReq())
			if err != nil {
				t.Fatal(err)
			}
			id := open.Msg.GetSessionId()
			if _, err := headRun(svc, ctx, callReq(id, "1")); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		collected, kept := ids[0], ids[1]
		for _, s := range p.Opened() {
			s.End(sandbox.SessionExpired) // the provider ends it; no close of its caller's
		}
		synctest.Wait() // the registry has marked both ended and started their ten minutes

		// fixed-wait: the bubble's own clock, moved to one second short of the tombstone time; nothing real is waited for
		time.Sleep(tombstoneTTL - time.Second)
		synctest.Wait()
		for _, id := range ids {
			if _, ok := svc.sessions.get(id, "alice"); !ok {
				t.Fatalf("an ended session was removed before its %v were up", tombstoneTTL)
			}
		}
		c, err := svc.CloseSession(ctx, closeReq(collected))
		if err != nil || c.Msg.GetCalls() != 1 || c.Msg.GetEnded() != plimsollv1.SessionEnd_SESSION_END_EXPIRED {
			t.Fatalf("collecting an ended session inside its %v: %v %v; want 1 call, EXPIRED", tombstoneTTL, c, err)
		}

		// fixed-wait: the bubble's own clock again, moved to one second past the kept session's tombstone time
		time.Sleep(2 * time.Second)
		synctest.Wait()
		_, err = svc.CloseSession(ctx, closeReq(kept))
		if end, ok := endedAs(err); connect.CodeOf(err) != connect.CodeNotFound || !ok || end != plimsollv1.SessionEnd_SESSION_END_NOT_FOUND {
			t.Fatalf("closing an ended session %v after its end: %v; want NotFound, end NOT_FOUND", tombstoneTTL+time.Second, err)
		}
		svc.sessions.mu.Lock()
		byID, byFingerprint := len(svc.sessions.byID), len(svc.sessions.byFingerprint)
		svc.sessions.mu.Unlock()
		if byID != 0 || byFingerprint != 0 {
			t.Fatalf("after the tombstone time the registry still holds %d sessions by ID and %d by fingerprint; want none", byID, byFingerprint)
		}
	})
}
