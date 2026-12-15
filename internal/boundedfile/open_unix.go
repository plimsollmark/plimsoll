//go:build unix

package boundedfile

import "syscall"

// openFlags makes the open of a named pipe return at once instead of waiting for a
// writer. On a regular file O_NONBLOCK changes nothing.
const openFlags = syscall.O_NONBLOCK
