package fileswire_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/internal/fileswire"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// The largest list page a caller may ask for is one its client reads: a page full of the
// entries that grow most from the helper's frames to JSON (what the Python and TypeScript
// clients read) stays under the answer every client accepts. At 8 MiB it did not, so asking
// again with the same budget got the same refusal for ever.
func TestTheLargestListPageFitsWhatTheClientsRead(t *testing.T) {
	const alpha = "!#$%&()*+,-0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{|}~"
	// p3:xyz k1:u s1:1, the frames of one entry: 3 bytes hold every name such a page needs
	// (names of 2 bytes run out at 65,024), and "unreadable" is the longest type in JSON.
	const frames = len("p3:xyz") + len("k1:u") + len("s1:1")
	entries := make([]sandbox.FilesEntry, sandbox.MaxFileListBudget/frames)
	for i := range entries {
		name := []byte{alpha[i%len(alpha)], alpha[i/len(alpha)%len(alpha)], alpha[i/len(alpha)/len(alpha)%len(alpha)]}
		entries[i] = sandbox.FilesEntry{Path: name, Type: sandbox.FilesTypeUnreadable, Size: 1}
	}
	page := fileswire.Result(sandbox.FilesResult{Outcome: sandbox.ProjectOutcomeCompleted,
		FilesAnswer: sandbox.FilesAnswer{Op: sandbox.FilesList, Entries: entries, More: true}})
	js, err := protojson.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	// protojson writes a space after separators in one build and not in the next. Without them,
	// then with one for each separator of an entry: 3 colons, 2 commas in it and 1 after it.
	var compact bytes.Buffer
	if err := json.Compact(&compact, js); err != nil {
		t.Fatal(err)
	}
	most := compact.Len() + 6*len(entries)
	if room := client.MaxResponseBytes - most; room < 1<<20 {
		t.Errorf("%d entries are up to %d bytes of JSON; a client accepts %d, and the record beside them needs room", len(entries), most, client.MaxResponseBytes)
	}
	t.Logf("%d entries, at most %d bytes of JSON", len(entries), most)
}
