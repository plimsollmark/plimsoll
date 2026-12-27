package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
)

// Variables so a test can shorten them.
var (
	// shutdownBound is how long a stop waits for the requests in flight to finish.
	shutdownBound = rpcWriteBound
	// endingBound is how long the calls that outlast shutdownBound get once they are ended:
	// each removes its own sandbox before it returns, and the providers give one removal at
	// most a minute (docker and e2b 33 s; wslc then ends it by force, which can take longer).
	endingBound = time.Minute
	// drainBound is how long the drain may take, on its own clock, so requests that used up
	// the two bounds above leave it all of its own. A removal that failed all its tries is
	// tried again by the background loop's next pass, when plimsolld was serving; after a
	// refused start nothing tries it again. The drain does not wait for that pass for every
	// sandbox: on docker, only for an open session's container, so any other is left to a
	// later plimsolld.
	drainBound = 3 * time.Minute
	// hurryBound is all the time a stop has left from the second stop signal on: a call has
	// to end and its sandbox to go, and one try at a removal takes at most 10 s on docker,
	// e2b and dockercloud.
	hurryBound = 15 * time.Second
)

// stopSignals is what this process's stop signals have asked for so far. Each context ends
// for good, and none ends without a signal.
type stopSignals struct {
	stop  context.Context // the first: take no more calls, let the ones in flight finish
	hurry context.Context // the second: wait for them no longer, end them
	late  context.Context // hurryBound after the second: give up on what is still there
}

// watchStopSignals catches the stop signals from here on. A third ends the process at once,
// whatever hangs (a Ctrl-C this process was started with ignored stays ignored then). SIGHUP,
// which a closed terminal sends, more than once, asks for the first and never counts as a
// later one. A process started with it ignored, as nohup does, goes on ignoring it.
func watchStopSignals() stopSignals {
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	arrived := make(chan os.Signal, 2)
	signal.Notify(arrived, signals...)
	stop, first := context.WithCancel(context.Background())
	hurry, second := context.WithCancel(context.Background())
	late, tooLate := context.WithCancel(context.Background())
	go func() {
		<-arrived
		first()
		for sig := <-arrived; sig == syscall.SIGHUP; sig = <-arrived {
		}
		signal.Reset(os.Interrupt, syscall.SIGTERM) // SIGHUP stays caught
		time.AfterFunc(hurryBound, tooLate)
		second()
		slog.Warn("second stop signal: ending the calls in flight; a third ends plimsolld at once, with its sandboxes left running", "at_most", hurryBound.String())
	}()
	return stopSignals{stop: stop, hurry: hurry, late: late}
}

// left is how long a step that may take bound has: hurryBound at most once the second stop
// signal has come.
func (s stopSignals) left(bound time.Duration) time.Duration {
	if s.hurry.Err() != nil {
		return min(bound, hurryBound)
	}
	return bound
}

// outliveLogReader keeps this process running when whatever read its log has gone (the tee
// of `plimsolld | tee log` ended by the same Ctrl-C). Go ends a program whose write to
// standard output or error meets a closed pipe, by SIGPIPE; once the signal is caught, that
// write only fails. It is caught and dropped, not ignored, since a program this one starts
// would inherit an ignored signal.
func outliveLogReader() { signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE) }

// endCalls shuts srv down: the calls in flight finish, within shutdownBound(edge) or until
// the second stop signal, and those that do not are ended (endAll cancels every call's
// context) and waited for, since a call removes its own sandbox before it returns.
func (s stopSignals) endCalls(srv *http.Server, edge time.Duration, endAll func()) {
	finish, cancel := context.WithTimeout(s.hurry, shutdownBound(edge))
	defer cancel()
	if srv.Shutdown(finish) == nil {
		return
	}
	slog.Warn("calls still in flight; ending them and waiting for them to remove their sandboxes", "at_most", s.left(endingBound).String())
	endAll()
	ending, cancel := context.WithTimeout(s.late, endingBound)
	defer cancel()
	if err := srv.Shutdown(ending); err != nil {
		slog.Error("graceful shutdown timed out; forcing close", "error", err)
		_ = srv.Close()
	}
}

// drain ends run, however it ends: it waits for the provider to remove the sandboxes it
// still has (the startup checks', the session pool's, the open sessions', a finished run's
// deleted off the result path), within drainBound, and names in the log what is left.
func (s stopSignals) drain(sb sandbox.Sandbox) {
	if d, ok := sb.(sandbox.Drainer); ok {
		slog.Info("cleaning up: waiting for the provider to remove its sandboxes", "provider", sb.Name(), "at_most", s.left(drainBound).String())
		ctx, cancel := context.WithTimeout(s.late, drainBound)
		defer cancel()
		if err := d.Drain(ctx); err != nil {
			slog.Error("provider cleanup did not finish before shutdown; a later reconciliation reaps what is left", "provider", sb.Name(), "error", err)
		}
	}
	slog.Info("plimsolld stopped")
}
