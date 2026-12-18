package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The repository root, two directories above this package.
const root = "../.."

// TestRustTableIsCurrent holds the Rust client's committed table to what the generator
// writes now, where the crate is in the tree. The gate's drift check (make buf) diffs a
// list of generated files that does not name this one, so this test is what fails a stale
// Rust table.
func TestRustTableIsCurrent(t *testing.T) {
	in, err := rustCrateInTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if !in {
		t.Skip("no Rust crate in this tree")
	}
	want, err := renderRust()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, rustOut))
	if err != nil {
		t.Fatalf("%v: run go run ./internal/wiretables", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale: run go run ./internal/wiretables (or make generate) and commit it", rustOut)
	}
}

// TestRustValues checks the Rust forms the table is written in: a grammar with a quote
// gets enough # to hold it, integers take their named type or usize, a record layout map
// must run from version 1, and a type named for no integer constant is refused.
func TestRustValues(t *testing.T) {
	for in, want := range map[string]string{
		`^[a-z]+$`: `"^[a-z]+$"`,
		`^\d+$`:    `r"^\d+$"`,
		`a"b`:      `r#"a"b"#`,
		`a"#b`:     `r##"a"#b"##`,
	} {
		if got := rustString(in); got != want {
			t.Errorf("rustString(%q) = %s, want %s", in, got, want)
		}
	}
	for n, want := range map[int]string{6: "6", 1024: "1024", 16384: "16_384", 262144: "262_144", 33554432: "33_554_432"} {
		if got := rustInt(n); got != want {
			t.Errorf("rustInt(%d) = %s, want %s", n, got, want)
		}
	}
	if typ, _, _ := rustValue("PROTOCOL", 6); typ != "u32" {
		t.Errorf("PROTOCOL is %s, want u32", typ)
	}
	if typ, _, _ := rustValue("MAX_CODE_BYTES", 1); typ != "usize" {
		t.Errorf("MAX_CODE_BYTES is %s, want usize", typ)
	}
	if _, _, err := rustValue("X", -1); err == nil {
		t.Error("a negative integer was given an unsigned type")
	}
	// Record layouts are (version, fields) pairs in version order: the retired versions leave
	// the first ones out.
	if typ, lit, err := rustValue("X", map[int][]string{6: {"b"}, 4: {"a"}}); err != nil || typ != "[(u32, &[&str]); 2]" ||
		lit != "[\n    (4, &[\"a\"]),\n    (6, &[\"b\"]),\n]" {
		t.Errorf("record layouts: %s %q %v", typ, lit, err)
	}
	rustIntTypes["NO_SUCH_CONSTANT"] = "u8"
	defer delete(rustIntTypes, "NO_SUCH_CONSTANT")
	if _, err := renderRust(); err == nil || !strings.Contains(err.Error(), "NO_SUCH_CONSTANT") {
		t.Errorf("a type for no constant was not refused: %v", err)
	}
}

// TestEveryLimitIsRead holds each generated table's header to its word: every request
// limit and grammar (a constant named MAX_* or *_PATTERN) written into the Python or the
// TypeScript client's table is read by that client's own source, outside the table. The
// TypeScript table once listed every payload limit under "the wire rules every client
// checks" while no TypeScript source read one, so an oversize request went out unchecked
// (finding hunt-quality-188).
func TestEveryLimitIsRead(t *testing.T) {
	for _, reader := range []struct {
		dir, table, ext string
		skip            map[string]bool
	}{
		{"clients/python/src/plimsoll_client", pythonOut, ".py", nil},
		{"clients/typescript/src", typescriptOut, ".ts", moduleOnly},
	} {
		var source strings.Builder
		err := filepath.WalkDir(filepath.Join(root, reader.dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != reader.ext || path == filepath.Join(root, reader.table) {
				return err
			}
			b, err := os.ReadFile(path)
			source.Write(b)
			source.WriteByte('\n')
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		table, err := os.ReadFile(filepath.Join(root, reader.table))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range constants() {
			if !strings.HasPrefix(c.name, "MAX_") && !strings.HasSuffix(c.name, "_PATTERN") {
				continue
			}
			written := regexp.MustCompile(`(?m)^(export const )?` + c.name + `\b`).Match(table)
			if written == reader.skip[c.name] {
				t.Errorf("%s: %s written %v, where the generator writes it %v", reader.table, c.name, written, !reader.skip[c.name])
				continue
			}
			if written && !regexp.MustCompile(`\b`+c.name+`\b`).MatchString(source.String()) {
				t.Errorf("%s states %s, which nothing in %s reads: check it before sending, or leave it out of that table", reader.table, c.name, reader.dir)
			}
		}
	}
}
