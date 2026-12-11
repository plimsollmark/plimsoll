package rpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// retryAfterOf is the wait err's google.rpc.RetryInfo detail states, read as any gRPC or
// Connect client reads it: the detail named google.rpc.RetryInfo, whose field 1 is a
// google.protobuf.Duration. It decodes the bytes with protobuf's own Duration, apart from
// the daemon's encoder, so a wrong encoding fails here.
func retryAfterOf(t *testing.T, err error) (time.Duration, bool) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return 0, false
	}
	for _, d := range ce.Details() {
		if d.Type() != "google.rpc.RetryInfo" {
			continue
		}
		b := d.Bytes()
		var delay *durationpb.Duration
		for len(b) > 0 {
			num, typ, n := protowire.ConsumeTag(b)
			if n < 0 {
				t.Fatalf("RetryInfo: %v", protowire.ParseError(n))
			}
			b = b[n:]
			if num == 1 && typ == protowire.BytesType {
				v, m := protowire.ConsumeBytes(b)
				if m < 0 {
					t.Fatalf("RetryInfo.retry_delay: %v", protowire.ParseError(m))
				}
				delay = &durationpb.Duration{}
				if uerr := proto.Unmarshal(v, delay); uerr != nil {
					t.Fatalf("RetryInfo.retry_delay: %v", uerr)
				}
				b = b[m:]
				continue
			}
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				t.Fatalf("RetryInfo: %v", protowire.ParseError(m))
			}
			b = b[m:]
		}
		if delay == nil {
			t.Fatal("a RetryInfo detail without a retry_delay")
		}
		if verr := delay.CheckValid(); verr != nil {
			t.Fatalf("RetryInfo.retry_delay: %v", verr)
		}
		return delay.AsDuration(), true
	}
	return 0, false
}

// retryAfterHeader is the Retry-After header the daemon's own error writer puts on err's
// answer.
func retryAfterHeader(t *testing.T, err error) string {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("no connect error: %v", err)
	}
	return ce.Meta().Get("Retry-After")
}

// requireWait fails unless err states exactly the wait want, in the detail and, rounded up
// to whole seconds, in the Retry-After header.
func requireWait(t *testing.T, err error, want time.Duration, header string) {
	t.Helper()
	got, ok := retryAfterOf(t, err)
	if !ok {
		t.Fatalf("%v: states no wait; want %v", err, want)
	}
	if got != want {
		t.Fatalf("%v: states a wait of %v; want %v", err, got, want)
	}
	if h := retryAfterHeader(t, err); h != header {
		t.Fatalf("%v: Retry-After %q; want %q", err, h, header)
	}
}

// A rate refusal states the wait until the caller's next token, for both buckets and
// both ways a token is taken (Acquire for a run, Charge for the rest): one run a second
// spent says one second, and a quarter-second later three quarters; one session call a
// tenth of a second says 100 ms (queue item 26: both stopped runs of the D1 review died
// on a refusal that said nothing of when to come back).
func TestARateRefusalStatesTheWaitUntilAToken(t *testing.T) {
	l, clock := limiterAt(Rate{PerMin: 60, Burst: 1}, Rate{PerMin: 600, Burst: 1})
	rel, err := l.Acquire(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	rel()
	_, err = l.Acquire(context.Background(), "a")
	requireRateRefusal(t, err, "60 runs/min per caller")
	requireWait(t, err, time.Second, "1")
	clock.advance(250 * time.Millisecond)
	err = l.Charge("a", Runs)
	requireRateRefusal(t, err, "60 runs/min per caller")
	requireWait(t, err, 750*time.Millisecond, "1")

	if err := l.Charge("a", SessionCalls); err != nil {
		t.Fatalf("the first session call was refused: %v", err)
	}
	err = l.Charge("a", SessionCalls)
	requireRateRefusal(t, err, "600 session calls/min per caller")
	requireWait(t, err, 100*time.Millisecond, "1")

	// After the stated wait, the token is there.
	clock.advance(750 * time.Millisecond)
	if err := l.Charge("a", Runs); err != nil {
		t.Fatalf("a run after the stated wait was refused: %v", err)
	}
}

// The wait is rounded up, never down, so a client that waits exactly the stated time
// finds its token: seven runs a minute refill one every 8.571428... s, stated as 8572 ms
// and a Retry-After of 9.
func TestARateRefusalsWaitIsRoundedUp(t *testing.T) {
	l, clock := limiterAt(Rate{PerMin: 7, Burst: 1}, Rate{})
	if err := l.Charge("a", Runs); err != nil {
		t.Fatal(err)
	}
	err := l.Charge("a", Runs)
	requireWait(t, err, 8572*time.Millisecond, "9")
	clock.advance(8572 * time.Millisecond)
	if err := l.Charge("a", Runs); err != nil {
		t.Fatalf("a run after the stated, rounded wait was refused: %v", err)
	}
}

// Only the rates know when a place comes back; every other capacity refusal states no
// wait, so a client does not wait on its own for a limit only a close or another daemon
// cures.
func TestOtherCapacityRefusalsStateNoWait(t *testing.T) {
	for _, l := range answerLimits(t) {
		_, ok := retryAfterOf(t, l.err)
		if want := l.limit == "rate"; ok != want {
			t.Errorf("%s: states a wait %v; want %v", l.name, ok, want)
		}
		if h := l.err.Meta().Get("Retry-After"); (h != "") != (l.limit == "rate") {
			t.Errorf("%s: Retry-After %q", l.name, h)
		}
	}
}
