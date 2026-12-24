package client

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// DefaultRateLimitRetries and DefaultRateLimitMaxWait are how a Remote retries a rate
// refusal unless WithRateLimitRetries says otherwise: two retries (three attempts, as the
// Anthropic and OpenAI SDKs' default of two), and at most 30 seconds spent waiting in all.
// A daemon's rate refills one token every 2 s at its default of 30 runs a minute and every
// 100 ms at 600 session calls a minute, so two waits fit well inside 30 s.
const (
	DefaultRateLimitRetries = 2
	DefaultRateLimitMaxWait = 30 * time.Second
)

// WithRateLimitRetries sets how a Remote answers a refusal that is marked not dispatched,
// reason capacity, and states a wait (a daemon's rate states the time until the caller's
// next token, as a google.rpc.RetryInfo detail): it waits that long, plus up to a fifth
// more at random, and sends the request again, up to retries times and maxWait of waiting
// in all. It gives up at once, returning the refusal, when the next wait would pass
// maxWait or the call's deadline. retries <= 0 turns this off; the refusal then comes back
// at once, and sandbox.RetryAfterOf reads its wait. Each attempt is a request of its own
// with a fresh request ID, bound to its answer as every request is. A refusal with no wait
// (full places, a full queue, today's paid seconds) and any error without the mark are
// never retried: an unmarked error may have run. A router across daemons (package
// placement), which would rather send a rate refusal elsewhere at once, builds its clients
// with zero retries. Default: DefaultRateLimitRetries and DefaultRateLimitMaxWait.
func WithRateLimitRetries(retries int, maxWait time.Duration) Option {
	return func(cfg *config) {
		cfg.rateRetries, cfg.rateMaxWait = retries, maxWait
	}
}

// retryInfoTypeName is google.rpc.RetryInfo's full name (google/rpc/error_details.proto),
// as connect-go reports a detail's type.
const retryInfoTypeName = "google.rpc.RetryInfo"

// retryAfterDetail is the wait err's google.rpc.RetryInfo detail states: field 1, a
// google.protobuf.Duration. It is decoded here, not through the generated errdetails
// package, which is a module plimsoll does not depend on. The first such detail that
// decodes counts, as for every other detail; false when there is none, or its wait is not
// positive or out of protobuf's range for a Duration.
func retryAfterDetail(err error) (time.Duration, bool) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return 0, false
	}
	for _, d := range ce.Details() {
		if d.Type() != retryInfoTypeName {
			continue
		}
		wait, decoded := decodeRetryInfo(d.Bytes())
		if !decoded {
			continue
		}
		return wait, wait > 0
	}
	return 0, false
}

// decodeRetryInfo reads RetryInfo's retry_delay from b, skipping unknown fields as
// protobuf does: decoded is false when the bytes are malformed, and the wait is 0 when
// none is stated or the Duration is outside protobuf's range.
func decodeRetryInfo(b []byte) (wait time.Duration, decoded bool) {
	var delay *durationpb.Duration
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, false
		}
		b = b[n:]
		if num == 1 {
			if typ != protowire.BytesType {
				return 0, false
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return 0, false
			}
			delay = &durationpb.Duration{}
			if proto.Unmarshal(v, delay) != nil {
				return 0, false
			}
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return 0, false
		}
		b = b[m:]
	}
	if delay == nil || delay.CheckValid() != nil {
		return 0, true
	}
	return delay.AsDuration(), true
}

// rateWait is the wait a settled answer's error states when, and only when, the same
// answer marks it not dispatched with reason capacity: the mark is what makes sending it
// again safe. An answer that is not bound to its request has lost its details already
// (exchange.settle), so it states nothing here either.
func rateWait(err error) (time.Duration, bool) {
	reason, _, marked := notDispatchedDetail(err)
	if !marked || reason != sandbox.RefusalCapacity {
		return 0, false
	}
	return retryAfterDetail(err)
}

// sleepFor waits d or until ctx ends, reporting whether the whole wait passed.
func sleepFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// retryRateLimits is the interceptor of WithRateLimitRetries. It sits outside
// bindAnswers, so every attempt it makes is a request of its own with a fresh ID, and it
// reads only answers already settled by their binding.
func retryRateLimits(retries int, maxWait time.Duration, sleep func(context.Context, time.Duration) bool) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			var waited time.Duration
			for attempt := 0; ; attempt++ {
				resp, err := next(ctx, req)
				if err == nil || attempt >= retries {
					return resp, err
				}
				hint, ok := rateWait(err)
				if !ok {
					return resp, err
				}
				// At least the stated wait, as RetryInfo asks, and up to a fifth more, so
				// callers refused together do not all come back in the same instant.
				// A stated wait so long that the sum passes what a Duration holds (about 292
				// years) wraps to less than the wait itself: it is past any budget too.
				wait := hint + rand.N(hint/5+1)
				if wait < hint || wait > maxWait-waited {
					return resp, err
				}
				if dl, has := ctx.Deadline(); has && time.Until(dl) <= wait {
					return resp, err
				}
				if !sleep(ctx, wait) {
					return resp, err // the caller's own end: nothing was sent, as the refusal says
				}
				waited += wait
			}
		}
	}
}
