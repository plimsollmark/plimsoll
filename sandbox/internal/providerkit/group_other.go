//go:build !unix

package providerkit

import "os/exec"

// OwnGroup does nothing here: what a console's Ctrl-C does to a provider's commands on
// Windows is not measured.
func OwnGroup(*exec.Cmd) {}
