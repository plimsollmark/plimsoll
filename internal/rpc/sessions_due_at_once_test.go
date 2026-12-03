package rpc

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandboxtest"
)

// dueAtOnce is how many sessions the test below has fall due at one moment, and
// dueAtOnceBound how long after that moment the last of their suspends may reach the
// provider: half the shortest idle timeout a caller may ask for, so that even a session
// at that floor is suspended no more than half a timeout late. Measured on 2026-12-02 (24
// hardware threads, Go 1.26.11): the last of 1,000 suspends reached the provider 1.8 to
// 9.7 ms after the deadline over 20 runs, and 6 to 37 ms after it over 43 runs under the
// race detector, so the bound is more than ten times the slowest run seen, which is its
// room for a loaded machine. A registry that looks at its sessions once a second fails it.
const (
	dueAtOnce      = 1000
	dueAtOnceBound = minSessionIdle / 2
)

// barrierSessions opens sessions whose Suspend notes when it was reached and then waits
// until every one of want sessions is inside its own Suspend, or its context ends: no
// suspend finishes unless all of them are in flight together.
type barrierSessions struct {
	*sandboxtest.Sessions
	want int

	mu      sync.Mutex
	reached []time.Time
	all     chan struct{} // closed when want suspends are in flight together
}

type barrierSession struct {
	sandbox.Session
	p *barrierSessions
}

func (p *barrierSessions) OpenSession(ctx context.Context, o sandbox.SessionOptions) (sandbox.Session, error) {
	s, err := p.Sessions.OpenSession(ctx, o)
	if err != nil {
		return nil, err
	}
	return &barrierSession{Session: s, p: p}, nil
}

func (s *barrierSession) Suspend(ctx context.Context) (bool, error) {
	s.p.mu.Lock()
	s.p.reached = append(s.p.reached, time.Now())
	if len(s.p.reached) == s.p.want {
		close(s.p.all)
	}
	s.p.mu.Unlock()
	select {
	case <-s.p.all:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return s.Session.Suspend(ctx)
}

// A thousand sessions whose idle deadlines are the same moment are each suspended once,
// none before that moment, the last within dueAtOnceBound of it, and with every suspend
// in flight at the same time: no session's suspend waits for another's to finish. (Sessions
// opened together and left alone fall due together; a provider's pause can take seconds,
// and one that hangs takes its whole budget, which the session behind it would wait out.)
func TestManySessionsDueAtOnceAreSuspendedTogether(t *testing.T) {
	inner := &sandboxtest.Sessions{}
	p := &barrierSessions{Sessions: inner, want: dueAtOnce, all: make(chan struct{})}
	svc := NewSandboxService(p)
	svc.Sessions = SessionConfig{MaxSessions: dueAtOnce, Lifetime: time.Hour, IdleTimeout: time.Hour} // nothing fires by itself
	ctx := authenticatedContext("alice")
	entries := make([]*sessionEntry, 0, dueAtOnce)
	for range dueAtOnce {
		open, err := svc.OpenSession(ctx, openReq())
		if err != nil {
			t.Fatal(err)
		}
		e, ok := svc.sessions.get(open.Msg.GetSessionId(), "alice")
		if !ok {
			t.Fatal("the session is not registered")
		}
		e.claim() // a claimed session is suspended at its deadline, not closed
		entries = append(entries, e)
	}
	// The sessions end with the test: each holds a goroutine until it does, and the race
	// detector allows 8,128 at a time, which twenty runs of this test would pass.
	t.Cleanup(func() {
		for _, s := range inner.Opened() {
			s.End(sandbox.SessionClosed)
		}
		for _, e := range entries {
			waitGone(t, e, "a session of the due-at-once test")
		}
	})

	asked := time.Now().Add(250 * time.Millisecond) // long enough to set a thousand deadlines before it
	for _, e := range entries {
		idleDueAt(svc, e, asked)
	}
	due := asked
	// On a machine so loaded that setting the deadlines ran past the deadline itself, the
	// last of them were due the moment they were set, and the lateness counts from there.
	if set := time.Now(); set.After(due) {
		t.Logf("setting %d deadlines ended %v after the deadline; measuring from there", dueAtOnce, set.Sub(due))
		due = set
	}
	select {
	case <-p.all:
	case <-time.After(10 * time.Second):
		p.mu.Lock()
		n := len(p.reached)
		p.mu.Unlock()
		t.Fatalf("%d of %d sessions due at one moment had their suspend in flight together after 10 s; each one's suspend must start without waiting for another's to finish", n, dueAtOnce)
	}
	p.mu.Lock()
	first, last := p.reached[0], p.reached[len(p.reached)-1]
	p.mu.Unlock()
	t.Logf("%d sessions due at one moment: the first suspend reached the provider %v after it, the last %v after it", dueAtOnce, first.Sub(due), last.Sub(due))
	if first.Before(asked) {
		t.Errorf("a session was suspended %v before its idle deadline", asked.Sub(first))
	}
	if late := last.Sub(due); late > dueAtOnceBound {
		t.Errorf("the last of %d suspends reached the provider %v after the deadline; want within %v", dueAtOnce, late, dueAtOnceBound)
	}
	// Every suspend holds its session's turn until it is done: taking each turn waits for it.
	for _, e := range entries {
		give, err := e.takeTurn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		give()
	}
	for i, s := range inner.Opened() {
		if n := s.Suspends(); n != 1 {
			t.Fatalf("session %d of %d due at one moment was suspended %d times; want once", i, dueAtOnce, n)
		}
	}
	p.mu.Lock()
	n := len(p.reached)
	p.mu.Unlock()
	if n != dueAtOnce {
		t.Fatalf("%d suspends reached the provider for %d sessions", n, dueAtOnce)
	}
}
