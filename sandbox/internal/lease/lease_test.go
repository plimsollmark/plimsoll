package lease

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Wait ends once nothing is tracked, and at its context's end names what still is.
func TestWaitNamesWhatIsLeft(t *testing.T) {
	var s Set
	s.Track("b")
	s.Track("a")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := s.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "a, b") {
		t.Fatalf("Wait = %v; want its context's end and both names", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait(t.Context()) }()
	s.Untrack("a")
	s.Untrack("b")
	if err := <-done; err != nil {
		t.Fatalf("Wait after both went = %v", err)
	}
}

func TestSetTracksUntilUntracked(t *testing.T) {
	var s Set
	if s.Tracked("a") || s.Len() != 0 {
		t.Fatal("a zero Set tracks something")
	}
	s.Track("a")
	s.Track("b")
	s.Track("a")
	if !s.Tracked("a") || !s.Tracked("b") || s.Len() != 2 {
		t.Fatalf("after tracking a, b, a: len %d", s.Len())
	}
	keys := s.Keys()
	if len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("keys: %v", keys)
	}
	keys[0] = "changed"
	if !s.Tracked("a") || s.Tracked("changed") {
		t.Fatal("a key snapshot changed the set")
	}
	s.Untrack("a")
	s.Untrack("never")
	if s.Tracked("a") || !s.Tracked("b") || s.Len() != 1 {
		t.Fatalf("after untracking a: len %d", s.Len())
	}
}
