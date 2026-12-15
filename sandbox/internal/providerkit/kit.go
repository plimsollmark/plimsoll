package providerkit

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Capture keeps the first Limit bytes written to it and records whether it dropped any,
// so a runaway program cannot exhaust memory through its output. Truncation is reported
// out of band (Truncated): the retained prefix is never annotated in band, so a consumer
// sees exactly the bytes the program wrote. Write always reports the whole of p as
// written, so the writer on the other end of a pipe is never blocked. A Limit of zero or
// less keeps nothing.
type Capture struct {
	Limit   int
	buf     []byte
	dropped bool
}

// Write keeps what fits under Limit and drops the rest.
func (c *Capture) Write(p []byte) (int, error) {
	if room := c.Limit - len(c.buf); room > 0 {
		if len(p) > room {
			c.buf = append(c.buf, p[:room]...)
			c.dropped = true
		} else {
			c.buf = append(c.buf, p...)
		}
	} else if len(p) > 0 {
		c.dropped = true
	}
	return len(p), nil
}

// Bytes is the retained prefix; it aliases the buffer, as bytes.Buffer.Bytes does.
func (c *Capture) Bytes() []byte { return c.buf }

// String is the retained prefix as a string.
func (c *Capture) String() string { return string(c.buf) }

// Truncated reports whether the cap dropped any bytes.
func (c *Capture) Truncated() bool { return c.dropped }

// ClampTimeout is the request's timeout, def when it asks for none, and never past max.
// Each provider passes its own default and ceiling, with its own fallbacks for a
// configuration that leaves them zero.
func ClampTimeout(req, def, max time.Duration) time.Duration {
	if req <= 0 {
		req = def
	}
	return min(req, max)
}

// StartAllowance is the time a provider that creates or claims its sandbox over an API
// (openshell, agentsandbox) gives that start: its own clock, on top of the run's timeout,
// which starts when the sandbox is ready, so a timeout means time for the code on every
// provider. The usual form: wslc's StartAllowance and lambdamicrovm's StartTimeout here,
// Modal's startup_timeout, Daytona's create timeout, the agent-sandbox client's
// sandbox_ready_timeout (private review of 2026-12-10, question 1). A Kata sandbox on kind
// took 5 to 6 s to become ready (2026-12-10), past the 5 s snippet default. 30 s is short
// of the minutes a newly added cluster node takes to boot, which the openshell provider's
// uptime check relies on (checkOwnBoot), and with the longest project budget stays well
// under the daemon's 5-minute edge ceiling.
const StartAllowance = 30 * time.Second

// RandHex is n bytes from crypto/rand in hexadecimal: a name no other sandbox, session or
// socket of this process will take. crypto/rand.Read never returns an error (it crashes
// the program instead, Go 1.24 on), so there is none to handle.
func RandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
