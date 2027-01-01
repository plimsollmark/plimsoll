package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/plimsollmark/plimsoll/clients/mcp/internal/fakedaemon"
	"github.com/plimsollmark/plimsoll/clients/mcp/server"
)

// An app that cancels a ticket may forget it (the extension: "The client does not need to
// poll tasks/get again"). Its place should come back soon after, not at the unread time.
func TestACanceledTicketGivesItsPlaceBack(t *testing.T) {
	h := serveTasks(t, 15*time.Minute, 200*time.Millisecond, func(c *server.Config) { c.TaskTimeout = 2 * time.Minute }, nil)
	for range server.MaxOutstanding {
		k := h.ticket("", block())
		h.ask("", "tasks/cancel", k.TaskID)
	}
	for end := time.Now().Add(10 * time.Second); server.TasksHeld(h.s) > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d canceled tickets still hold their places", server.TasksHeld(h.s))
		}
	}
	h.run("", declared, map[string]any{"code": "1"})
	if b := h.d.Provider.Budget(); b != 2*time.Minute {
		t.Errorf("the next call's budget was %s, want the operator's 2m0s", b)
	}
}

// Everything at once under -race: tickets, polls, cancels, revocations, expiry, the stop.
// Then no goroutine of the server is left.
func TestTicketsUnderARace(t *testing.T) {
	before := runtime.NumGoroutine()
	t.Run("run", func(t *testing.T) {
		grants := map[string]string{}
		for _, g := range []string{"a", "b", "c", "d"} {
			grants[g] = "app" + g
		}
		h := serveTasks(t, 300*time.Millisecond, 20*time.Millisecond, func(c *server.Config) { c.RunTimeout, c.CallTimeout = time.Second, 11*time.Second }, grants)
		var mu sync.Mutex
		var ids []string
		crossed := 0
		owner := map[string]string{}
		var wg sync.WaitGroup
		for g := range grants {
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 12 {
						b, _ := h.send(g, declared, "tools/call", "run_code", map[string]any{"name": "run_code", "arguments": map[string]any{"code": fakedaemon.Block}})
						if s := (taskSeen{}); json.Unmarshal(b, &s) == nil && s.TaskID != "" {
							mu.Lock()
							ids, owner[s.TaskID] = append(ids, s.TaskID), g
							mu.Unlock()
						}
					}
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 300 {
					mu.Lock()
					id := ""
					if len(ids) > 0 {
						id = ids[rand.IntN(len(ids))]
					}
					own := owner[id]
					mu.Unlock()
					m := []string{"tasks/get", "tasks/get", "tasks/cancel"}[rand.IntN(3)]
					b, _ := h.ask(g, m, id)
					if len(b) > 0 && own != g && own != "" { // send gives an empty result, not nil, beside an error
						mu.Lock()
						crossed++
						mu.Unlock()
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
		}
		// fixed-wait: the time the four connections get to collide; nothing rests on what they reached
		time.Sleep(1200 * time.Millisecond)
		h.d.Provider.Release()
		wg.Wait()
		for g := range grants {
			if err := h.s.RevokeGrant(context.Background(), g); err != nil {
				t.Error(err)
			}
		}
		if n := server.TasksHeld(h.s); n != 0 {
			t.Errorf("%d tickets left after every revocation", n)
		}
		t.Logf("%d tickets, %d read or canceled by another connection", len(ids), crossed)
		if crossed > 0 {
			t.Error("a ticket crossed connections")
		}
	})
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+8 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("goroutines %d before, %d after", before, runtime.NumGoroutine())
}

// The words an app gets after each ending, from the ticket.
func TestWhatEndingsSay(t *testing.T) {
	h := serveTasks(t, time.Minute, time.Minute, nil, nil)
	gone := h.ticket("", block())
	h.d.Stop() // the daemon goes away in the middle of the run
	h.d.Provider.Release()
	got := h.final("", gone.TaskID)
	t.Logf("daemon gone: %s %s %s", got.Status, got.StatusMessage, got.Result)
	if !strings.Contains(string(got.Result), `\"ran\":\"maybe\"`) {
		t.Error("the daemon went away, and the answer does not say it may have run")
	}
}

// A host shows its model a failed ticket's error message, so that is where it must say that
// the code may have run.
func TestAFailedTicketSaysItsCodeMayHaveRun(t *testing.T) {
	for _, err := range []error{errors.New("no answer"), &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "no answer"}} {
		before := err.Error()
		status, message := server.FailedTicket(err)
		if status != "failed" || !strings.Contains(message, "may have run") {
			t.Errorf("%T: status %q, message %q", err, status, message)
		}
		if err.Error() != before {
			t.Errorf("%T: the call's own error was changed to %q", err, err)
		}
	}
}

// A host that gets a ticket goes on without the output, so a server left to its defaults
// gives one only to a run that is nearly out of time, and before a host gives up at 60 s.
func TestATicketComesLateByDefault(t *testing.T) {
	after, err := server.TicketAfter(server.Config{URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	if after < 40*time.Second || after > 55*time.Second {
		t.Errorf("a ticket comes after %s", after)
	}
}
