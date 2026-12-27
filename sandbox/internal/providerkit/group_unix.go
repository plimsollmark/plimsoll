//go:build unix

package providerkit

import (
	"os/exec"
	"syscall"
)

// OwnGroup starts cmd in a process group of its own. A terminal sends Ctrl-C to every
// process of its foreground group, so without it the command holding a run dies with the
// daemon's first stop signal, while the daemon waits for that run to finish: a session's
// cell came back as finished with exit 1 when its docker exec was interrupted. What ends the
// command is then its context alone.
func OwnGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
