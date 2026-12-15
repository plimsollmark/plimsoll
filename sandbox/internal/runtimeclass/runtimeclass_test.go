package runtimeclass

import (
	"fmt"
	"strings"
	"testing"
)

// TestParseIdentity: the two lines IdentityScript prints, in order, and what follows them.
func TestParseIdentity(t *testing.T) {
	id, rest, ok := ParseIdentity([]string{"kernel [    0.000000] Linux version 6.18.35 (x)", "boot 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "uptime 3.83"})
	if !ok || id.Kernel != "[    0.000000] Linux version 6.18.35 (x)" || id.Boot != "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" || len(rest) != 1 || rest[0] != "uptime 3.83" {
		t.Fatalf("ParseIdentity = %+v %q %v", id, rest, ok)
	}
	if id, _, ok := ParseIdentity([]string{"kernel ", "boot x"}); !ok || id.Kernel != "" || id.Boot != "x" {
		t.Errorf("an unreadable kernel log: %+v %v", id, ok)
	}
	for _, lines := range [][]string{nil, {"kernel x"}, {"boot x", "kernel x"}, {"kernelx", "boot x"}, {"kernel x", "bootx"}} {
		if _, _, ok := ParseIdentity(lines); ok {
			t.Errorf("ParseIdentity(%q) accepted", lines)
		}
	}
}

// TestCheckBootID: the kernel's form only.
func TestCheckBootID(t *testing.T) {
	if err := CheckBootID("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"); err != nil {
		t.Errorf("a boot ID: %v", err)
	}
	for _, b := range []string{"", "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n", "cat: can't open", strings.Repeat("a", 200)} {
		if err := CheckBootID(b); err == nil || !strings.Contains(err.Error(), "not a boot ID") {
			t.Errorf("CheckBootID(%q) = %v", b, err)
		}
	}
}

// TestBootIDsRefusesARepeat: a boot ID is fresh once; past the cap the oldest is forgotten.
func TestBootIDsRefusesARepeat(t *testing.T) {
	var s BootIDs
	if !s.Fresh("a") || s.Fresh("a") || !s.Fresh("b") || s.Fresh("a") {
		t.Fatal("a repeat was fresh, or a first sight was not")
	}
	for i := range seenCap {
		s.Fresh(fmt.Sprint(i))
	}
	if !s.Fresh("a") {
		t.Error("the oldest boot ID was not forgotten past the cap")
	}
	if s.Fresh(fmt.Sprint(seenCap - 1)) {
		t.Error("a recent boot ID was forgotten")
	}
}
