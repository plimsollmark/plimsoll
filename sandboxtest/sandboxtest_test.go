package sandboxtest

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRequireNoImportLeavesGoModAlone runs the ban check in a module whose go.mod lacks a
// package it imports: the check reads the project under test and must not rewrite it.
func TestRequireNoImportLeavesGoModAlone(t *testing.T) {
	dir := t.TempDir()
	mod := "module example.test/m\n\ngo 1.26\n"
	for name, text := range map[string]string{"go.mod": mod, "m.go": "package m\n\nimport _ \"github.com/tetratelabs/wazero\"\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	RequireNoImport(t, "example.test/banned")
	if got, err := os.ReadFile("go.mod"); err != nil || string(got) != mod {
		t.Errorf("go.mod became %q (%v)", got, err)
	}
	if _, err := os.Stat("go.sum"); !os.IsNotExist(err) {
		t.Errorf("go.sum was made (%v)", err)
	}
}
