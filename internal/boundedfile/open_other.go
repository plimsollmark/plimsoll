//go:build !unix

package boundedfile

// openFlags is empty where the platform has no O_NONBLOCK open: there an open does not
// wait on a named pipe in the file system the way a Unix one does.
const openFlags = 0
