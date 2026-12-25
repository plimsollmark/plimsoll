//go:build !unix

package rootmapped

import "testing"

// Need does nothing on a system whose file owners no test here reads.
func Need(testing.TB) {}
