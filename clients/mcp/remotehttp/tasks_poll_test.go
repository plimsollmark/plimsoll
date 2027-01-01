package remotehttp

import (
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/clients/mcp/server"
)

// Hosts that ask about every ticket they can hold, as often as the server asks them to, are
// never refused, and another app's call in each round is not either.
func TestPollingAsAskedIsNeverRefused(t *testing.T) {
	apps, each := 2, server.MaxOutstanding/2
	var shared bucket
	own := make([]bucket, apps+1)
	start := time.Now()
	now := start
	take := func(app int) bool {
		shared.refill(now, sharedBurst, sharedPerSecond)
		return shared.tokens >= 1 && own[app].allow(now, grantBurst, grantPerSecond) && shared.allow(now, sharedBurst, sharedPerSecond)
	}
	for range 60 { // ten minutes at the shipped interval, every poll of a round at once
		for app := range apps {
			for range each {
				if !take(app) {
					t.Fatalf("a poll was refused after %s: %d tickets an app, each asked about every %s", now.Sub(start), each, server.TaskPoll)
				}
			}
		}
		if !take(apps) {
			t.Fatal("another app's call was refused")
		}
		now = now.Add(server.TaskPoll)
	}
}
