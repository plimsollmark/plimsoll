// Package boundedfile reads a regular file up to a bound without waiting on anything that
// is not one. os.Open of a named pipe waits until a writer opens its other end, so a check
// of a path's kind made before the open (a stat) is no guard: a pipe put in its place
// between the stat and the open hangs the reader. Read opens without waiting (O_NONBLOCK
// where the platform has it), asks the opened descriptor what it is, refuses anything but
// a regular file, and only then reads.
package boundedfile

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNotRegular means what was opened is not a regular file (a pipe, a device, a socket,
// a directory). Nothing was read from it.
var ErrNotRegular = errors.New("not a regular file")

// Read reads the regular file at path up to max bytes. cut is true when the file held
// more, and content is then its first max bytes. It never holds more than max+1 bytes:
// the buffer starts at the file's size as the opened descriptor states it (capped at
// max+1) and grows, if the file grows while it is read, no further than max+1. A path
// that opens as anything but a regular file is refused with an error wrapping
// ErrNotRegular, without a read.
func Read(path string, max int64) (content []byte, cut bool, err error) {
	if max < 0 {
		return nil, false, fmt.Errorf("boundedfile: negative bound %d", max)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s: %w (%s)", path, ErrNotRegular, kind(fi.Mode()))
	}
	limit := max + 1
	start := fi.Size() + 1 // one byte past the stated size, to see the end without a regrow
	if start > limit || start < 1 {
		start = limit
	}
	buf := make([]byte, 0, start)
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) >= limit {
				break
			}
			grown := int64(cap(buf)) * 2
			if grown > limit || grown < int64(cap(buf)) {
				grown = limit
			}
			next := make([]byte, len(buf), grown)
			copy(next, buf)
			buf = next
		}
		n, err := f.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
	}
	if int64(len(buf)) > max {
		return buf[:max:max], true, nil
	}
	return buf, false, nil
}

// kind names a file mode's type for a message.
func kind(m os.FileMode) string {
	switch {
	case m&os.ModeNamedPipe != 0:
		return "a named pipe"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeDevice != 0:
		return "a device"
	case m.IsDir():
		return "a directory"
	}
	return "type " + m.Type().String()
}
