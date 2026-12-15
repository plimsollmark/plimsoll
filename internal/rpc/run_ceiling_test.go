package rpc

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// ceilingFake states a 10 minute snippet ceiling and records the context deadline
// each run arrives with.
type ceilingFake struct {
	describingFake
	remaining time.Duration
}

func (f *ceilingFake) RunJavaScript(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	if d, ok := ctx.Deadline(); ok {
		f.remaining = time.Until(d)
	}
	return f.describingFake.RunJavaScript(ctx, req)
}

// TestRunCeilingRaisesTheEdge: the daemon's edge ceiling (5 minutes) holds a run, its
// context (with the start allowance), a metered run's reservation and Describe's statement unless RunCeiling
// raises it, and a RunCeiling under it changes nothing; a provider configured for 10
// minute runs then gets them.
func TestRunCeilingRaisesTheEdge(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		ceiling time.Duration
		want    time.Duration
	}{{"unset", 0, maxRunTimeout}, {"lower", time.Minute, maxRunTimeout}, {"raised", 10 * time.Minute, 10 * time.Minute}} {
		fake := &ceilingFake{describingFake: describingFake{env: sandbox.Environments{
			JavaScript: sandbox.PayloadEnvironment{MaxTimeout: 10 * time.Minute},
		}}}
		svc := NewSandboxService(fake)
		svc.RunCeiling = c.ceiling
		if _, err := svc.Run(context.Background(), withTimeout(jsReq("1"), int32((20*time.Minute).Milliseconds()))); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if fake.lastReq.Timeout != c.want {
			t.Errorf("%s: the provider was asked for %v, want %v", c.name, fake.lastReq.Timeout, c.want)
		}
		// The run's context carries the start allowance on top: on a provider that
		// creates its sandbox for the run, the timeout starts when it is ready.
		if want := c.want + sandbox.StartAllowance; fake.remaining > want || fake.remaining < want-10*time.Second {
			t.Errorf("%s: the run's context has %v left, want about %v", c.name, fake.remaining, want)
		}
		resp, err := svc.Describe(context.Background(), connect.NewRequest(&plimsollv1.DescribeRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		if got := time.Duration(resp.Msg.GetJavascriptEnvironment().GetMaxTimeoutMs()) * time.Millisecond; got != c.want {
			t.Errorf("%s: Describe states %v, want %v", c.name, got, c.want)
		}
		if got := reservation(0, 10*time.Minute, svc.EdgeCeiling(), 0); got != c.want {
			t.Errorf("%s: a metered run would reserve %v, want %v", c.name, got, c.want)
		}
	}
}
