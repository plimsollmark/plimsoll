// Package ctrlc is how every example program that starts a daemon or a sandbox meets
// Ctrl-C: its work ends, what it started is stopped and removed, and then it exits.
package ctrlc

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Context is an example's root context. The first Ctrl-C, SIGTERM or closed terminal
// (SIGHUP, unless the program was started with it ignored, as nohup does) ends it, so
// main's own return runs what it deferred: the daemon stopped (daemonproc.Start stops it
// with one SIGTERM, on which it removes its sandboxes), the temporary folder deleted. A
// second one ends the program at once; the daemon then finishes stopping by itself.
//
// Output whose reader has gone (the tee of `example | tee log`, ended by the same Ctrl-C)
// no longer ends the program in the middle of that: the write fails and the rest goes on.
//
// Call it once in a program, and defer done.
func Context() (ctx context.Context, done func()) {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	arrived := make(chan os.Signal, 1)
	signal.Notify(arrived, signals...)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-arrived:
			signal.Stop(arrived) // the next one ends the program
			cancel()
			fmt.Fprintln(os.Stderr, "stopping: ending the work and cleaning up (again to leave now)")
		case <-ctx.Done():
		}
	}()
	return ctx, func() { signal.Stop(arrived); cancel() }
}

// WithTimeout is Context, ended after limit too.
func WithTimeout(limit time.Duration) (ctx context.Context, done func()) {
	ctx, stop := Context()
	ctx, cancel := context.WithTimeout(ctx, limit)
	return ctx, func() { cancel(); stop() }
}
