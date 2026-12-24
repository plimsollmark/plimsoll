package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/withheld"
)

const harness = "import random\n\ndef hidden_case(seed):\n    random.seed(seed)\n    return [random.random() for _ in range(8)]\n"

// fakeImages hands scanImages saved images built in memory, as the docker provider
// hands it docker save's output.
type fakeImages struct {
	images [][]byte
	err    error
}

func (f fakeImages) ImageArchives(_ context.Context, fn func(ref, id string, archive io.Reader) error) error {
	if f.err != nil {
		return f.err
	}
	for i, img := range f.images {
		if err := fn("img", "sha256:"+strings.Repeat(string(rune('a'+i)), 64), bytes.NewReader(img)); err != nil {
			return err
		}
	}
	return nil
}

func tarOf(t *testing.T, members [][2]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range members {
		if err := w.WriteHeader(&tar.Header{Name: m[0], Mode: 0o644, Size: int64(len(m[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// savedImage is an image archive with one layer holding the given files.
func savedImage(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var layer [][2]string
	for name, content := range files {
		layer = append(layer, [2]string{name, content})
	}
	return imageOfLayer(t, tarOf(t, layer))
}

// imageOfLayer is an image archive with one layer, as it is.
func imageOfLayer(t *testing.T, layer []byte) []byte {
	t.Helper()
	return tarOf(t, [][2]string{{"blobs/sha256/layer", string(layer)}, {"blobs/sha256/config", `{"config":{}}`},
		{"manifest.json", `[{"Config":"blobs/sha256/config","RepoTags":["img:1"],"Layers":["blobs/sha256/layer"]}]`}})
}

// testSet withholds the harness file (refuse) and a seed (audit).
func testSet(t *testing.T) *withheld.Set {
	t.Helper()
	file := withheld.FileDigest([]byte(harness))
	seed := withheld.ValueDigest([]byte("q7Zk2mV9"))
	raw, err := json.Marshal(map[string]any{"version": withheld.Version, "mode": "refuse", "entries": []map[string]any{
		{"kind": "file", "sha256": hex.EncodeToString(file[:]), "label": "harness/sim.py"},
		{"kind": "value", "sha256": hex.EncodeToString(seed[:]), "length": 8, "label": "seeds.txt:1", "mode": "audit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	set, err := withheld.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestScanImagesRefusesAnImageHoldingARefuseEntry(t *testing.T) {
	set := testSet(t)
	clean := savedImage(t, map[string]string{"app/main.py": "print(1)\n"})
	baked := savedImage(t, map[string]string{"usr/src/harness/sim.py": harness})
	err := scanImages(context.Background(), fakeImages{images: [][]byte{clean, baked}}, set)
	if err == nil || !strings.Contains(err.Error(), "harness/sim.py") {
		t.Fatalf("an image holding the harness: %v; want a refusal naming it", err)
	}
}

// harnessPzstd is a tar holding harness as app/sim.py, compressed by pzstd, which starts its
// output with a skippable frame; Docker unpacks such a layer.
const harnessPzstd = "UCpNGAQAAACTAAAAKLUv/QRoNQQAooYWGJDrARg2LQJAoJbeL/+v6fdXT3j09T0rKZuUdah3oOOFZ2x4qYThhOoDnJDl/1Q9bcwC39093Lyn9KLDNrnOKJ/b7p2tUmi3eRljxg6F0L0EwXojCTxHAylbESDgbMYOkYUy18lc4xCU7QP0A+Vw5hAeePNS52/eWjBLReGgAMymMAc5rupn"

// v7Tar is a tar holding harness as app/sim.py, as Unix V7's tar wrote it: no mark, and the
// checksum put right. Docker unpacks such a layer too.
func v7Tar(t *testing.T) []byte {
	b := tarOf(t, [][2]string{{"app/sim.py", harness}})
	clear(b[257:265])
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b[:512] {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// The daemon refuses to serve an image with a layer the scan did not open, whatever the
// layer's form: both hold the withheld harness, and neither is read.
func TestScanImagesRefusesALayerItCannotOpen(t *testing.T) {
	pzstd, err := base64.StdEncoding.DecodeString(harnessPzstd)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		layer []byte
		why   string
	}{"pzstd": {pzstd, "zstd data"}, "tar that begins as zstd": {tarOf(t, [][2]string{{"P*M\x18", ""}}), "zstd data"}, "V7 tar": {v7Tar(t), "neither JSON nor a layer the scan opens"}} {
		err := scanImages(context.Background(), fakeImages{images: [][]byte{imageOfLayer(t, tc.layer)}}, testSet(t))
		if err == nil || !strings.Contains(err.Error(), "blobs/sha256/layer") || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("a %s layer: %v; want a refusal naming it and %q", name, err, tc.why)
		}
	}
	// And an archive that lists no layers to count.
	bare := tarOf(t, [][2]string{{"blobs/sha256/layer", string(tarOf(t, [][2]string{{"app/main.py", "print(1)\n"}}))}})
	if err := scanImages(context.Background(), fakeImages{images: [][]byte{bare}}, testSet(t)); err == nil || !strings.Contains(err.Error(), "no manifest.json") {
		t.Errorf("an image with no manifest: %v; want a refusal", err)
	}
}

func TestScanImagesServesBesideAnAuditFindOrAClean(t *testing.T) {
	set := testSet(t)
	audit := savedImage(t, map[string]string{"app/config.py": "SEED = 'q7Zk2mV9'\n"})
	clean := savedImage(t, map[string]string{"app/main.py": "print(1)\n"})
	if err := scanImages(context.Background(), fakeImages{images: [][]byte{audit, clean}}, set); err != nil {
		t.Fatalf("an audit-mode find and a clean image: %v; want the daemon to serve", err)
	}
}

func TestScanImagesFailsWhenTheImagesCannotBeRead(t *testing.T) {
	set := testSet(t)
	if err := scanImages(context.Background(), fakeImages{err: errors.New("docker save failed")}, set); err == nil {
		t.Fatal("a failed docker save let the daemon serve")
	}
	if err := scanImages(context.Background(), fakeImages{images: [][]byte{[]byte("not a tar archive at all, but long enough to read")}}, set); err == nil {
		t.Fatal("an unreadable archive let the daemon serve")
	}
}

// zstd bytes are the same unreadable-layer fixture used in withheld/image_test.go.
func TestScanImagesKnownUnreadable(t *testing.T) {
	const id = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zstd := string([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	img := savedImage(t, map[string]string{"lib/opaque.bin": zstd})
	for _, tc := range []struct {
		name, listID, reason     string
		size                     int
		configured, allow, audit bool
	}{
		{name: "unconfigured"},
		{name: "unlisted", configured: true},
		{name: "listed", configured: true, listID: id, reason: "zstd", size: 18, allow: true},
		{name: "changed size", configured: true, listID: id, reason: "zstd", size: 19},
		{name: "changed reason", configured: true, listID: id, reason: "xz", size: 18},
		{name: "another image", configured: true, listID: "sha256:" + strings.Repeat("b", 64), reason: "zstd", size: 18},
		{name: "audit only unlisted", configured: true, audit: true},
		{name: "audit only listed", configured: true, listID: id, reason: "zstd", size: 18, allow: true, audit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PLIMSOLL_WITHHELD_KNOWN_FILE", "")
			if tc.configured {
				images := []any{}
				if tc.listID != "" {
					images = append(images, map[string]any{"image_id": tc.listID, "files": []any{map[string]any{"path": "blobs/sha256/layer:lib/opaque.bin", "reason": tc.reason, "size": tc.size}}})
				}
				raw, err := json.Marshal(map[string]any{"version": withheld.KnownVersion, "images": images})
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "known.json")
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PLIMSOLL_WITHHELD_KNOWN_FILE", path)
			}
			set := testSet(t)
			if tc.audit {
				sum := withheld.ValueDigest([]byte("q7Zk2mV9"))
				raw := fmt.Sprintf(`{"version":2,"mode":"audit","entries":[{"kind":"value","sha256":"%x","length":8,"label":"seed"}]}`, sum)
				var err error
				set, err = withheld.Parse([]byte(raw))
				if err != nil {
					t.Fatal(err)
				}
			}
			err := scanImages(context.Background(), fakeImages{images: [][]byte{img}}, set)
			if tc.allow {
				if err != nil {
					t.Fatalf("listed unreadable refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("unlisted unreadable file let the daemon serve")
			}
			for _, want := range []string{"img", id, "lib/opaque.bin", "plimsoll-withheld known-unreadable"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not name %q", err, want)
				}
			}
		})
	}
}

func TestScanImagesUnknownNameIsEscaped(t *testing.T) {
	t.Setenv("PLIMSOLL_WITHHELD_KNOWN_FILE", "")
	img := savedImage(t, map[string]string{"bad\n\x1b.bin": string([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})})
	err := scanImages(context.Background(), fakeImages{images: [][]byte{img}}, testSet(t))
	if err == nil {
		t.Fatal("unlisted control-character name let the daemon serve")
	}
	if strings.ContainsAny(err.Error(), "\n\x1b") || !strings.Contains(err.Error(), `bad\x0a\x1b.bin`) {
		t.Fatalf("unsafe or missing file name: %q", err)
	}
}

func TestScanImagesBadKnownListRefusesStartup(t *testing.T) {
	for _, bad := range []string{"missing", `{"version":2,"images":null}`} {
		path := filepath.Join(t.TempDir(), "known.json")
		if bad != "missing" {
			if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PLIMSOLL_WITHHELD_KNOWN_FILE", path)
		err := scanImages(context.Background(), fakeImages{images: [][]byte{savedImage(t, map[string]string{"main.py": "print(1)"})}}, testSet(t))
		if err == nil {
			t.Fatal("bad configured list let startup serve")
		}
	}
}

func TestScanShellQuote(t *testing.T) {
	for _, value := range []string{"normal.json", "a 'quote'.json", `$(printf injected); file`, "bad\n\x1b"} {
		out, err := exec.Command("sh", "-c", "printf '%s' "+scanShellQuote(value)).Output()
		if err != nil || string(out) != withheld.CleanWhere(value) {
			t.Fatalf("quote %q: %q %v", value, out, err)
		}
	}
}
