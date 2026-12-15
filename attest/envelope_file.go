package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/plimsollmark/plimsoll/internal/boundedfile"
)

// ReadEnvelopeFile reads the file at path as exactly one envelope, the one reader every
// command that checks an envelope file goes through, so they answer alike. The file is
// opened without waiting (a named pipe would otherwise hold the open until a writer
// came) and must be a regular file; it is refused one byte past MaxLineBytes, the bound
// a bundle line has, before the rest is read, so a file of any size is never held whole;
// and it must hold one JSON value with no field Envelope does not have and nothing after
// the value but white space.
func ReadEnvelopeFile(path string) (Envelope, error) {
	raw, cut, err := boundedfile.Read(path, MaxLineBytes)
	if err != nil {
		return Envelope{}, err
	}
	if cut {
		return Envelope{}, fmt.Errorf("%s is larger than %d bytes, the most an envelope may be", path, MaxLineBytes)
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Envelope{}, fmt.Errorf("%s: %w", path, errors.New("trailing data after the JSON value"))
	}
	return env, nil
}
