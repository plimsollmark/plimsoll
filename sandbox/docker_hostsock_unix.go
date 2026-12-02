//go:build unix

package sandbox

import "syscall"

// unixSocketPathMax is the longest path a Unix socket can be bound at on this system:
// the kernel's sun_path array less the terminating NUL, 107 bytes on Linux (108 in its
// sockaddr_un) and 103 on the BSDs and macOS. Go's syscall package refuses a longer
// path with EINVAL, which net.Listen reports as "bind: invalid argument".
var unixSocketPathMax = len(syscall.RawSockaddrUnix{}.Path) - 1
