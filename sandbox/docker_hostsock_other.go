//go:build !unix

package sandbox

// unixSocketPathMax on a system Go does not count as unix (js/wasm, where the package is
// built only for the verifier and no docker provider runs; Windows, whose AF_UNIX
// sockaddr_un also holds a 108-byte path) is the same 107 bytes as Linux.
var unixSocketPathMax = 107
