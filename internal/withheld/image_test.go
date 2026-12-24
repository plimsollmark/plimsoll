package withheld

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	harnessSource = "import random\n\ndef hidden_case(seed):\n    random.seed(seed)\n    return [random.random() for _ in range(8)]\n"
	harnessSeed   = "q7Zk2mV9"
)

// layerTarOf is a tar holding files in order; a name ending in / is a directory.
func layerTarOf(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		h := &tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}
		if strings.HasSuffix(f[0], "/") {
			h = &tar.Header{Name: f[0], Mode: 0o755, Typeflag: tar.TypeDir}
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := w.Write([]byte(f[1])); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func layerGzipOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// imageOf is an image archive of members and a manifest.json that lists, as its layers,
// every one of them that is not JSON.
func imageOf(t *testing.T, members ...[2]string) []byte {
	t.Helper()
	layers := []string{}
	for _, m := range members {
		if !json.Valid([]byte(m[1])) {
			layers = append(layers, m[0])
		}
	}
	return layerTarOf(t, append(slices.Clone(members), [2]string{"manifest.json", manifestOf(t, layers...)})...)
}

func manifestOf(t *testing.T, layers ...string) string {
	t.Helper()
	b, err := json.Marshal([]map[string]any{{"Config": "blobs/sha256/cfg", "RepoTags": []string{"img:1"}, "Layers": layers}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// savedImage is an image archive as docker save writes an OCI layout: a first layer with
// the harness, a second (gzip) layer that deletes it and adds the app, the configuration
// with the seed in its environment, and the index.
func savedImage(t *testing.T) []byte {
	l1 := layerTarOf(t, [2]string{"usr/src/harness/", ""}, [2]string{"usr/src/harness/sim.py", harnessSource}, [2]string{"etc/hostname", "box\n"})
	l2 := layerGzipOf(t, layerTarOf(t, [2]string{"usr/src/harness/.wh.sim.py", ""}, [2]string{"app/main.py", "print('hello')\n"}))
	cfg := `{"architecture":"amd64","config":{"Env":["PATH=/usr/bin","TASK_SEED=` + harnessSeed + `"]},"history":[{"created_by":"COPY harness /usr/src/harness"}]}`
	return imageOf(t,
		[2]string{"blobs/sha256/l1", string(l1)},
		[2]string{"blobs/sha256/l2", string(l2)},
		[2]string{"blobs/sha256/cfg", cfg},
		[2]string{"index.json", `{"schemaVersion":2,"manifests":[]}`},
		[2]string{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`})
}

func scanImage(t *testing.T, s *Set, archive []byte) ImageResult {
	t.Helper()
	res, err := s.ScanImage(context.Background(), bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestScanImageFindsAFileALaterLayerDeletes(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file(harnessSource, "harness/sim.py", ""))
	res := scanImage(t, s, savedImage(t))
	if got := labels(res.Found); !slices.Equal(got, []string{"harness/sim.py"}) {
		t.Fatalf("found %v, want the harness file (it is in the first layer's bytes though the second deletes it)", got)
	}
	if want := "blobs/sha256/l1:usr/src/harness/sim.py"; !slices.Contains(res.Found[0].Where, want) {
		t.Fatalf("found at %v, want %s", res.Found[0].Where, want)
	}
	if res.Layers != 2 || res.Listed != 2 || len(res.NotRead) != 0 {
		t.Fatalf("layers %d, not read %v; want 2 layers read whole", res.Layers, res.NotRead)
	}
}

func TestScanImageFindsAValueInTheConfigurationAndInAGzipLayer(t *testing.T) {
	s := setOf(t, ModeAudit, nil, value(harnessSeed, "seeds.txt:1", ""))
	archive := savedImage(t)
	res := scanImage(t, s, archive)
	if len(res.Found) != 1 || !slices.Contains(res.Found[0].Where, "blobs/sha256/cfg") {
		t.Fatalf("found %+v, want the seed in the image configuration's environment", res.Found)
	}
	// The same seed in a file of a gzip layer.
	l := layerGzipOf(t, layerTarOf(t, [2]string{"app/config.py", "SEED = '" + harnessSeed + "'\n"}))
	res = scanImage(t, s, imageOf(t, [2]string{"blobs/sha256/l3", string(l)}))
	if len(res.Found) != 1 || !slices.Contains(res.Found[0].Where, "blobs/sha256/l3:app/config.py") {
		t.Fatalf("found %+v, want the seed in the gzip layer's app/config.py", res.Found)
	}
}

func TestScanImageOfACleanImage(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file("something else entirely, long enough to be a file\n", "other.py", ""), value("Zx81mQ4w", "seeds.txt:1", ""))
	res := scanImage(t, s, savedImage(t))
	if len(res.Found) != 0 || len(res.NotRead) != 0 {
		t.Fatalf("found %+v, not read %v in a clean image", res.Found, res.NotRead)
	}
	// Files: three of the first layer's... two regular files, two of the second, the
	// configuration, the index, oci-layout and the manifest.
	if res.Layers != 2 || res.Files != 8 {
		t.Fatalf("read %d layers and %d files, want 2 and 8", res.Layers, res.Files)
	}
}

func TestScanImageReportsWhatItCannotRead(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, value(harnessSeed, "seeds.txt:1", ""))
	zstd := string([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0})
	big := strings.Repeat("\x00", MaxImageFileBytes) + harnessSeed // the seed past the bound is not read
	res := scanImage(t, s, imageOf(t, [2]string{"blobs/sha256/z", zstd}, [2]string{"blobs/sha256/l", string(layerTarOf(t, [2]string{"data/big.bin", big}))}))
	want := []NotRead{{Where: "blobs/sha256/z", Reason: ReasonZstd}, {Where: "blobs/sha256/l:data/big.bin", Reason: ReasonImageFileBytes}}
	if !slices.Equal(res.NotRead, want) {
		t.Fatalf("not read %v, want %v", res.NotRead, want)
	}
	if len(res.Found) != 0 {
		t.Fatalf("found %+v past the bound", res.Found)
	}
	if !strings.Contains(ReasonImageFileBytes.Text(), "64 MiB") {
		t.Fatalf("the reason's text %q does not state its size", ReasonImageFileBytes.Text())
	}
}

// A layer is opened, being the image's own form; nothing in it is. A file in a layer that is
// an archive, and a gzip member of the image that holds no tar, are stated not read.
func TestScanImageOpensLayersAlone(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, value(harnessSeed, "seeds.txt:1", ""))
	seeds := "seed " + harnessSeed + "\n"
	inner := string(layerGzipOf(t, layerTarOf(t, [2]string{"seeds.txt", seeds})))
	layer := layerTarOf(t, [2]string{"opt/seeds.tgz", inner}, [2]string{"opt/ok.txt", "ok\n"})
	res := scanImage(t, s, imageOf(t,
		[2]string{"blobs/sha256/plain", string(layer)},
		[2]string{"blobs/sha256/packed", string(layerGzipOf(t, layer))},
		[2]string{"blobs/sha256/note", string(layerGzipOf(t, []byte(seeds)))},
		[2]string{"blobs/sha256/cut", "\x1f\x8b"}))
	want := []NotRead{
		{Where: "blobs/sha256/plain:opt/seeds.tgz", Reason: ReasonGzip},
		{Where: "blobs/sha256/packed:opt/seeds.tgz", Reason: ReasonGzip},
		{Where: "blobs/sha256/note", Reason: ReasonGzip},
		{Where: "blobs/sha256/cut", Reason: ReasonGzip},
	}
	if len(res.Found) != 0 || !slices.Equal(res.NotRead, want) || res.Layers != 2 || res.Listed != 4 || res.Files != 7 {
		t.Fatalf("found %v, not read %v, %d of %d layers, %d files; want nothing found, %v, 2 of 4 layers and 7 files", labels(res.Found), res.NotRead, res.Layers, res.Listed, res.Files, want)
	}
}

// A layer whose first file's name starts like another format is still a layer.
func TestScanImageKnowsALayerByItsTarMark(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, value(harnessSeed, "seeds.txt:1", ""))
	res := scanImage(t, s, imageOf(t, [2]string{"blobs/l", string(layerTarOf(t, [2]string{"GIF89a", harnessSeed}))}))
	if res.Layers != 1 || len(res.Found) != 1 || len(res.NotRead) != 0 {
		t.Fatalf("%d layers, found %v, not read %v", res.Layers, labels(res.Found), res.NotRead)
	}
}

func TestScanImageRefusesAnArchiveThatIsNotOne(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, value(harnessSeed, "seeds.txt:1", ""))
	if _, err := s.ScanImage(context.Background(), strings.NewReader("not a tar at all, just text that is long enough")); err == nil {
		t.Fatal("a non-tar archive scanned without an error")
	}
}

// Places states each Where of a find or an unread part apart, the layer, the path and
// the part, as written, so a report need not split the Where string (a layer named
// "a:b" and one named "a" holding "b:..." would read alike).
func TestScanImagePlacesEachWhere(t *testing.T) {
	s := setOf(t, ModeAudit, nil, value(harnessSeed, "seeds.txt:1", ""), file(harnessSource, "harness/sim.py", ""))
	res := scanImage(t, s, savedImage(t))
	for where, want := range map[string]Place{
		"blobs/sha256/l1:usr/src/harness/sim.py": {Layer: "blobs/sha256/l1", Path: "usr/src/harness/sim.py", Part: PartContent},
		"blobs/sha256/cfg":                       {Path: "blobs/sha256/cfg", Part: PartContent},
	} {
		if got, ok := res.Places[where]; !ok || got != want {
			t.Errorf("Places[%q] = %+v (%v), want %+v", where, got, ok, want)
		}
	}
	zstd := string([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0})
	var lb bytes.Buffer
	w := tar.NewWriter(&lb)
	for _, h := range []*tar.Header{
		{Name: "opt/" + harnessSeed + "/x", Mode: 0o644, Typeflag: tar.TypeReg},
		{Name: "opt/link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/srv/" + harnessSeed},
	} {
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res = scanImage(t, s, imageOf(t, [2]string{"blobs/sha256/z", zstd}, [2]string{"blobs/sha256/a:b", lb.String()}))
	for where, want := range map[string]Place{
		"blobs/sha256/z": {Path: "blobs/sha256/z", Part: PartContent},
		"blobs/sha256/a:b:opt/" + harnessSeed + "/x (path)": {Layer: "blobs/sha256/a:b", Path: "opt/" + harnessSeed + "/x", Part: PartPath},
		"blobs/sha256/a:b:opt/link (link target)":           {Layer: "blobs/sha256/a:b", Path: "opt/link", Part: PartLinkTarget},
	} {
		if got, ok := res.Places[where]; !ok || got != want {
			t.Errorf("Places[%q] = %+v (%v), want %+v", where, got, ok, want)
		}
	}
}

// retyped is the tar b with its first member's type byte set to typ, its checksum put
// right.
func retyped(b []byte, typ byte) []byte {
	b = bytes.Clone(b)
	b[156] = typ
	return checksummed(b)
}

// v7 is the tar b as Unix V7's tar wrote it: no mark.
func v7(b []byte) []byte {
	b = bytes.Clone(b)
	clear(b[257:265])
	return checksummed(b)
}

// tarAndZstd is one file that is a whole tar, holding one file of notes, and a whole zstd
// stream, which unpacks to what zst does: the tar's header is a frame zstd skips, its first
// file holds zst, and the tar's end is a second skipped frame. Docker unpacks zst.
func tarAndZstd(t *testing.T, zst []byte) []byte {
	t.Helper()
	skip := func(n int) []byte { return binary.LittleEndian.AppendUint32([]byte("\x50\x2a\x4d\x18"), uint32(n)) }
	pad := (512 - (len(zst)+8)%512) % 512
	b := layerTarOf(t, [2]string{"notes.txt", string(zst) + string(skip(pad+1024))})
	copy(b, skip(512-8))
	return checksummed(b)
}

func checksummed(b []byte) []byte {
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b[:512] {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// Every layer the manifest lists is opened and read, or stated not read, whatever it is:
// the count of layers read never equals the count listed while one was passed over.
func TestScanImageCountsTheLayersReadAgainstTheLayersListed(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file(harnessSource, "harness/sim.py", ""))
	ok := string(layerTarOf(t, [2]string{"app/main.py", "print('hello')\n"}))
	baked := layerTarOf(t, [2]string{"app/sim.py", harnessSource})
	const l1, l2 = "blobs/sha256/l1", "blobs/sha256/l2"
	for _, tc := range []struct {
		name, layer string
		layers      int
		reason      Reason
	}{
		{"a plain tar", ok, 2, ""},
		{"an empty tar, a build step that changed no file", strings.Repeat("\x00", 1024), 2, ""},
		{"an empty tar, gzipped", string(layerGzipOf(t, make([]byte, 1024))), 2, ""},
		{"zstd with a skippable frame first", "\x50\x2a\x4d\x18\x04\x00\x00\x00\x53\x00\x00\x00\x28\xb5\x2f\xfd", 1, ReasonZstd},
		{"a tar that is a zstd stream too", string(tarAndZstd(t, unb64(simPyZst))), 1, ReasonZstd},
		{"a tar that begins as xz", string(checksummed(append([]byte("\xfd7zXZ\x00"), ok[6:]...))), 1, ReasonXZ},
		{"a tar that begins as bzip2 does to Docker", string(layerTarOf(t, [2]string{"BZh", "x"})), 1, ReasonTar},
		{"a V7 tar", string(v7(baked)), 1, ReasonImageMember},
		{"a form with no mark", "\x1b\x07\x00\xf8\x25", 1, ReasonImageMember},
		{"nothing", "", 1, ReasonImageMember},
		{"JSON", `{"layers":[]}`, 1, ReasonNoLayer},
		{"a tar after the tar's end", ok + string(baked), 2, ReasonLayerTail},
		{"a tar after an empty one", strings.Repeat("\x00", 1024) + string(baked), 2, ReasonLayerTail},
		{"a gzip that breaks off", string(layerGzipOf(t, []byte(ok)))[:len(layerGzipOf(t, []byte(ok)))-4], 2, ReasonLayerTail},
	} {
		res := scanImage(t, s, layerTarOf(t, [2]string{l1, ok}, [2]string{l2, tc.layer}, [2]string{"manifest.json", manifestOf(t, l1, l2)}))
		var want []NotRead
		if tc.reason != "" {
			want = []NotRead{{Where: l2, Reason: tc.reason}}
		}
		if !slices.Equal(res.NotRead, want) || res.Layers != tc.layers || res.Listed != 2 || len(res.Found) != 0 {
			t.Errorf("%s: read %d of %d layers, not read %v, found %v; want %d of 2, %v", tc.name, res.Layers, res.Listed, res.NotRead, labels(res.Found), tc.layers, want)
		}
	}
	// A layer listed and not in the archive; and a listed name that is a link to a layer, as
	// Docker before 25 saves a layer two images share.
	res := scanImage(t, s, layerTarOf(t, [2]string{l1, ok}, [2]string{"manifest.json", manifestOf(t, l1, l2, l1)}))
	if want := []NotRead{{Where: l2, Reason: ReasonNoLayer}}; !slices.Equal(res.NotRead, want) || res.Layers != 1 || res.Listed != 2 {
		t.Errorf("a missing layer: read %d of %d, not read %v; want 1 of 2, %v", res.Layers, res.Listed, res.NotRead, want)
	}
	// Each image of an archive is counted, whichever is first; a listed name is cleaned, and
	// counted once; and of two members of one name, one not read is enough.
	zst := string(unb64(simPyZst))
	both := func(a, b string) string {
		return strings.TrimSuffix(manifestOf(t, a), "]") + "," + strings.TrimPrefix(manifestOf(t, b), "[")
	}
	for _, tc := range []struct {
		name, manifest string
		members        [][2]string
		layers, listed int
		want           []NotRead
	}{
		{"two images, the second's layer not read", both(l1, l2), [][2]string{{l1, ok}, {l2, zst}}, 1, 2, []NotRead{{Where: l2, Reason: ReasonZstd}}},
		{"two images, the second's layer missing", both(l1, l2), [][2]string{{l1, ok}}, 1, 2, []NotRead{{Where: l2, Reason: ReasonNoLayer}}},
		{"two images, the first's layer missing", both(l2, l1), [][2]string{{l1, ok}}, 1, 2, []NotRead{{Where: l2, Reason: ReasonNoLayer}}},
		{"a name listed as ./ and as itself", manifestOf(t, "./"+l1, l1), [][2]string{{l1, ok}}, 1, 1, nil},
		{"a layer after an unread member of its name", manifestOf(t, l1), [][2]string{{l1, zst}, {l1, ok}}, 0, 1, []NotRead{{Where: l1, Reason: ReasonZstd}}},
		{"a layer before an unread member of its name", manifestOf(t, l1), [][2]string{{l1, ok}, {l1, zst}}, 0, 1, []NotRead{{Where: l1, Reason: ReasonZstd}}},
	} {
		res := scanImage(t, s, layerTarOf(t, append(tc.members, [2]string{"manifest.json", tc.manifest})...))
		if !slices.Equal(res.NotRead, tc.want) || res.Layers != tc.layers || res.Listed != tc.listed {
			t.Errorf("%s: read %d of %d, not read %v; want %d of %d, %v", tc.name, res.Layers, res.Listed, res.NotRead, tc.layers, tc.listed, tc.want)
		}
	}
	// A manifest that lists very many names, each twice.
	many := []string{l1}
	for i := range 20000 {
		many = append(many, fmt.Sprintf("blobs/sha256/%05d", i))
	}
	res = scanImage(t, s, layerTarOf(t, [2]string{l1, ok}, [2]string{"manifest.json", manifestOf(t, append(many, many...)...)}))
	if last := len(res.NotRead) - 1; res.Layers != 1 || res.Listed != 20001 || last != 19999 || res.NotRead[last] != (NotRead{Where: "blobs/sha256/19999", Reason: ReasonNoLayer}) {
		t.Errorf("a manifest of 20,001 names: read %d of %d, %d not read", res.Layers, res.Listed, last+1)
	}
	linked := func(target string) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range []*tar.Header{
			{Name: "a/layer.tar", Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(ok))},
			{Name: "b/layer.tar", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: target},
			{Name: "manifest.json", Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(manifestOf(t, "a/layer.tar", "b/layer.tar")))},
		} {
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			body := map[string]string{"a/layer.tar": ok, "manifest.json": manifestOf(t, "a/layer.tar", "b/layer.tar")}[h.Name]
			if _, err := w.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	for target, layers := range map[string]int{"../a/layer.tar": 2, "../c/layer.tar": 1, "layer.tar": 1} { // the layer, nothing, itself
		if res := scanImage(t, s, linked(target)); res.Layers != layers || res.Listed != 2 || len(res.NotRead) != 2-layers {
			t.Errorf("a link to %s: read %d of %d, not read %v; want %d of 2", target, res.Layers, res.Listed, res.NotRead, layers)
		}
	}
}

// An archive with no manifest.json that lists its layers has nothing to count against, so it
// is not read whole, though each layer in it was.
func TestScanImageWithNoManifestIsNotReadWhole(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file(harnessSource, "harness/sim.py", ""))
	layer := [2]string{"blobs/sha256/l1", string(layerTarOf(t, [2]string{"app/main.py", "print('hello')\n"}))}
	for name, manifest := range map[string]string{"none": "", "null": "null", "of no image": "[]", "an object": `{"Layers":["blobs/sha256/l1"]}`, "layers not a list": `[{"Layers":7}]`} {
		members := [][2]string{layer}
		if manifest != "" {
			members = append(members, [2]string{"manifest.json", manifest})
		}
		res := scanImage(t, s, layerTarOf(t, members...))
		if want := []NotRead{{Where: "manifest.json", Reason: ReasonNoManifest}}; !slices.Equal(res.NotRead, want) {
			t.Errorf("manifest %s: not read %v, want %v", name, res.NotRead, want)
		}
	}
	// An image of no layer has a manifest, which lists none.
	if res := scanImage(t, s, layerTarOf(t, [2]string{"manifest.json", `[{"Config":"c","Layers":null}]`})); len(res.NotRead) != 0 || res.Listed != 0 {
		t.Errorf("an image of no layer: listed %d, not read %v", res.Listed, res.NotRead)
	}
}

// A member that carries content and is not a regular file is stated not read, in a layer and
// in the archive itself; one that carries none (a directory, a link, a device) is not named.
func TestScanImageStatesMembersOfUnusualTypes(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file(harnessSource, "harness/sim.py", ""))
	one := layerTarOf(t, [2]string{"app/sim.py", harnessSource})
	for _, typ := range []byte("7AZ9VMD") {
		odd := retyped(one, typ)
		for where, archive := range map[string][]byte{
			"blobs/sha256/l:app/sim.py": imageOf(t, [2]string{"blobs/sha256/l", string(odd)}),
			// The odd member first, its end marks cut, then the rest of an archive.
			"app/sim.py": append(bytes.Clone(odd[:len(odd)-1024]), layerTarOf(t, [2]string{"manifest.json", manifestOf(t)})...),
		} {
			res := scanImage(t, s, archive)
			if want := []NotRead{{Where: where, Reason: ReasonTarMember}}; !slices.Equal(res.NotRead, want) || len(res.Found) != 0 {
				t.Errorf("type %c: not read %v, found %v; want %v", typ, res.NotRead, labels(res.Found), want)
			}
		}
	}
	for _, typ := range []byte("123456") {
		b := retyped(layerTarOf(t, [2]string{"dev/x", ""}), typ)
		if res := scanImage(t, s, imageOf(t, [2]string{"blobs/sha256/l", string(b)})); len(res.NotRead) != 0 {
			t.Errorf("type %c, which carries nothing: not read %v", typ, res.NotRead)
		}
	}
}

// A layer is known by GNU tar's mark as by POSIX's, and through a gzip header that holds a
// long file name.
func TestScanImageOpensEachFormOfLayer(t *testing.T) {
	s := setOf(t, ModeRefuse, nil, file(harnessSource, "harness/sim.py", ""))
	gnu := gnuTarOf(member{"app/sim.py", harnessSource})
	var named bytes.Buffer
	w := gzip.NewWriter(&named)
	w.Name = strings.Repeat("n", 500)
	if _, err := w.Write(gnu); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, layer := range map[string]string{"GNU": string(gnu), "a long gzip name": named.String()} {
		res := scanImage(t, s, imageOf(t, [2]string{"blobs/sha256/l", layer}))
		if !slices.Equal(labels(res.Found), []string{"harness/sim.py"}) || len(res.NotRead) != 0 || res.Layers != 1 {
			t.Errorf("%s: read %d of %d layers, found %v, not read %v", name, res.Layers, res.Listed, labels(res.Found), res.NotRead)
		}
	}
}
