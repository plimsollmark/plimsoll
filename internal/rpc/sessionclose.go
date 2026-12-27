package rpc

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// closeSession is the one close the daemon makes of a session, for whichever reason: its
// caller asked (CloseSession), nobody claimed it, it could neither be paused nor paid
// for, a newer session of its owner takes its place, its open cannot hand it over, or it
// was a pool member and has run its one call. The provider is asked once, and that ends
// the session (sandbox.Session's rule for Close, which sessiontest holds every provider
// to), so nothing here tries again: an error is logged and changes nothing. A sandbox the
// provider could not delete shows as paid time that outlasts the session (oweLeak).
//
// The close runs on a budget of its own, never on a context its caller or a pause has
// already spent, and keeps ctx's values only. A provider that panics while closing is
// logged as one that reported an error: this can run on a timer's goroutine, where a
// panic would end the daemon.
//
// why is a fixed word of this package's: caller, unclaimed, unpaid, replaced,
// caller_gone, software_rule, no_tier, below_floor or pool_member. session is the session's
// fingerprint, "" for one never handed over.
//
// A session's lifetime end and a drain are the provider's (sandbox/internal/sessionkit
// ends a session at its lifetime; plimsolld calls the provider's Drain), so neither is a
// close of this layer's.
func (s *SandboxService) closeSession(ctx context.Context, sess sandbox.Session, why, caller, session string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCloseBudget)
	defer cancel()
	failed := func(attrs ...slog.Attr) {
		attrs = append(attrs, slog.String("why", why), slog.String("sandbox", s.Sandbox.Name()),
			slog.String("caller", caller), slog.Bool("ended", sess.Err() != nil))
		if session != "" {
			attrs = append(attrs, slog.String("session", session))
		}
		s.logger().LogAttrs(ctx, slog.LevelError, "a session's close reported an error; it is not tried again", attrs...)
	}
	defer func() {
		if r := recover(); r != nil {
			failed(panicAttrs(r)...)
		}
	}()
	if err := sess.Close(ctx); err != nil {
		failed(errAttr(err))
	}
}

// panicStackBytes bounds a recovered panic's stack in the log: a provider's call depth
// fits in it many times over.
const panicStackBytes = 8192

// panicAttrs describe a recovered panic for the log by its type and the stack where it
// happened, never its value: a provider's panic value can be built from what a run
// returned (its output, its files' names), which is guest-controlled, while a stack is
// function names, files, lines and argument words.
func panicAttrs(r any) []slog.Attr {
	stack := debug.Stack()
	if len(stack) > panicStackBytes {
		stack = append(stack[:panicStackBytes:panicStackBytes], "...(cut)"...)
	}
	return []slog.Attr{slog.String("panic_type", fmt.Sprintf("%T", r)), slog.String("stack", string(stack))}
}
