package boundedfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		max     int64
		wantLen int
		wantCut bool
	}{
		{"empty", 0, 8, 0, false},
		{"under", 5, 8, 5, false},
		{"at the bound", 8, 8, 8, false},
		{"one past", 9, 8, 8, true},
		{"far past", 1000, 8, 8, true},
		{"bound zero, empty", 0, 0, 0, false},
		{"bound zero, one byte", 1, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := bytes.Repeat([]byte("x"), tc.size)
			got, cut, err := Read(write(t, data), tc.max)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Fatal("content is nil; an empty file reads as an empty, non-nil slice")
			}
			if len(got) != tc.wantLen || cut != tc.wantCut {
				t.Fatalf("got %d bytes, cut %v; want %d, cut %v", len(got), cut, tc.wantLen, tc.wantCut)
			}
			if int64(cap(got)) > tc.max+1 {
				t.Fatalf("the buffer's capacity is %d, past the bound plus one (%d)", cap(got), tc.max+1)
			}
		})
	}
}

// TestReadStopsAtTheBoundOfAHugeFile: a sparse file that states a size far past the bound
// is read only to the bound, and the buffer is sized from the bound, not from the size.
func TestReadStopsAtTheBoundOfAHugeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sparse")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 40); err != nil {
		f.Close()
		t.Skipf("the file system holds no 1 TiB sparse file: %v", err)
	}
	f.Close()
	got, cut, err := Read(p, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !cut || len(got) != 1<<20 || cap(got) > 1<<20+1 {
		t.Fatalf("got %d bytes (capacity %d), cut %v", len(got), cap(got), cut)
	}
}

func TestReadRefusesADirectory(t *testing.T) {
	_, _, err := Read(t.TempDir(), 8)
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("Read of a directory: %v; want ErrNotRegular", err)
	}
}

func TestReadRefusesANegativeBound(t *testing.T) {
	if _, _, err := Read(write(t, nil), -1); err == nil {
		t.Fatal("Read took a negative bound")
	}
}
