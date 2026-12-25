package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/withheld"
)

// The set's digest goes into logs others can read (a clean scan's last line, the daemon's
// audit line), so it must not let them test guesses at a short value: whoever knows the
// builder's layout, the mode and the values file's name would otherwise write the set for
// every 6-digit seed and compare digests (finding hunt-security-135). The nonce the builder
// writes is in the digest, so a guess needs the set file itself.
func TestSetDigestDoesNotConfirmAGuessedValue(t *testing.T) {
	dir := t.TempDir()
	values := filepath.Join(dir, "seeds.txt")
	write(t, values, "731904\n")
	build := func() []byte {
		t.Helper()
		var set bytes.Buffer
		if code, err := run([]string{"build", "-mode", "audit", "-values", values}, &set, io.Discard); err != nil || code != 0 {
			t.Fatalf("build: %d, %v", code, err)
		}
		return set.Bytes()
	}
	set := build()
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, string(set))
	write(t, filepath.Join(dir, "dataset", "notes.txt"), "nothing here\n")
	var log bytes.Buffer
	if code, err := run([]string{"scan", "-set", setPath, filepath.Join(dir, "dataset")}, &log, io.Discard); err != nil || code != 0 {
		t.Fatalf("scan: %d, %v", code, err)
	}
	for seed := 731000; seed < 732000; seed++ {
		v := withheld.ValueDigest([]byte(fmt.Sprint(seed)))
		guess := fmt.Sprintf("{\n  \"version\": 2,\n  \"mode\": \"audit\",\n  \"entries\": [\n    {\n      \"kind\": \"value\",\n"+
			"      \"sha256\": \"%s\",\n      \"length\": 6,\n      \"label\": \"seeds.txt:1\"\n    }\n  ]\n}\n", hex.EncodeToString(v[:]))
		if d := sha256.Sum256([]byte(guess)); strings.Contains(log.String(), hex.EncodeToString(d[:])) {
			t.Fatalf("the log alone gives the seed away, %d:\n%s", seed, log.String())
		}
	}
	// A nonce of its own for each set, or one set's file would open every other's digest.
	if again := build(); bytes.Equal(set, again) {
		t.Errorf("two builds of the same material are the same file:\n%s", again)
	}
}

// A set an earlier release built still loads, and its digest still gives its short values
// away, so each command that states the digest says so, once, and what to do; a set with a
// nonce, or with nothing short enough to try, says nothing (finding hunt-quality-721).
func TestASetWithNoNonceIsSaid(t *testing.T) {
	dir := t.TempDir()
	set := func(name, nonce, value string) string {
		d := withheld.ValueDigest([]byte(value))
		path := filepath.Join(dir, name+".json")
		write(t, path, fmt.Sprintf(`{"version":2,"mode":"audit",%s"entries":[{"kind":"value","sha256":"%x","length":%d,"label":"seeds.txt:1"}]}`, nonce, d, len(value)))
		return path
	}
	const short, long = "7319047319047319047", "73190473190473190473" // 19 digits and 20
	values, clean, image := filepath.Join(dir, "seeds.txt"), filepath.Join(dir, "notes.txt"), filepath.Join(dir, "image.tar")
	write(t, values, short+"\n"+long+"\n")
	write(t, clean, "nothing here\n")
	imageArchive(t, image, map[string]string{"app/main.py": "x = 1\n"}, "{}")
	for path, warns := range map[string]int{
		set("old", "", short): 1,
		set("new", `"nonce":"`+strings.Repeat("ab", withheld.NonceBytes)+`",`, short): 0,
		set("long", "", long): 0,
	} {
		for _, args := range [][]string{{"scan", "-set", path, clean}, {"scan", "-set", path, "-format", "sarif", clean}, {"check", "-set", path, values}, {"scan-image", "-set", path, "-archive", image}} {
			var stderr bytes.Buffer
			if code, err := run(args, io.Discard, &stderr); err != nil || code != 0 {
				t.Fatalf("%q: %d, %v", args, code, err)
			}
			if n := strings.Count(stderr.String(), "rebuild it with plimsoll-withheld build"); n != warns || strings.Count(stderr.String(), "\n") != warns {
				t.Errorf("%s: %q says it %d times, want %d:\n%s", filepath.Base(path), args, n, warns, stderr.String())
			}
		}
	}
}
