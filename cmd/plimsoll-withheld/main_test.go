package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/withheld"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The hackathon's shipping mistake, replayed offline: a set built from the harness's
// source directory and its practice seeds finds the source shipped under another name
// with other line endings, and a seed inside an example URL in a viewer file.
func TestBuildThenScanFindsTheHackathonLeaks(t *testing.T) {
	dir := t.TempDir()
	sim := "import numpy as np\n\ndef step(state, u, dt):\n    return state + dt * (u - 0.3 * state)\n"
	write(t, filepath.Join(dir, "harness", "sim.py"), sim)
	write(t, filepath.Join(dir, "harness", "copy.py"), sim) // the same content twice: one entry
	write(t, filepath.Join(dir, "seeds.txt"), "# practice seeds\n731904\n\n  552018  \n")

	var set bytes.Buffer
	if code, err := run([]string{"build", "-mode", "refuse", "-values-mode", "audit", "-exempt", "judge",
		"-file", filepath.Join(dir, "harness"), "-values", filepath.Join(dir, "seeds.txt")}, &set, io.Discard); err != nil || code != 0 {
		t.Fatalf("build: %d, %v", code, err)
	}
	if strings.Contains(set.String(), "731904") || strings.Contains(set.String(), "def step") {
		t.Fatalf("the set holds a value: %s", set.String())
	}
	var parsed setFile
	if err := json.Unmarshal(set.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 3 || parsed.Entries[0].Kind != withheld.KindFile || parsed.Entries[0].Label != "harness/copy.py" ||
		parsed.Entries[1].Label != "seeds.txt:2" || parsed.Entries[1].Mode != "audit" || parsed.Entries[2].Label != "seeds.txt:4" ||
		parsed.Entries[2].Length != 6 || len(parsed.ExemptCallers) != 1 {
		t.Fatalf("set: %+v", parsed)
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())

	task := filepath.Join(dir, "task")
	write(t, filepath.Join(task, "helpers", "model.py"), strings.ReplaceAll(sim, "\n", "\r\n"))
	write(t, filepath.Join(task, "viewer.html"), `<a href="viewer.html?seed=552018&case=2">example</a>`)
	write(t, filepath.Join(task, "README.md"), "Fly the plant to the target; seed 1552018 is not a practice seed.")
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, task}, &out, io.Discard)
	if err != nil || code != 1 {
		t.Fatalf("scan: %d, %v\n%s", code, err, out.String())
	}
	for _, want := range []string{"harness/copy.py (refuse): " + filepath.ToSlash(filepath.Join(task, "helpers", "model.py")),
		"seeds.txt:4 (audit): " + filepath.ToSlash(filepath.Join(task, "viewer.html"))} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("scan output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "README") {
		t.Errorf("1552018 is another number:\n%s", out.String())
	}

	clean := filepath.Join(dir, "clean")
	write(t, filepath.Join(clean, "agent.py"), "print('hello')\n")
	out.Reset()
	if code, err := run([]string{"scan", "-set", setPath, clean}, &out, io.Discard); err != nil || code != 0 || !strings.HasPrefix(out.String(), "not found in what was read: 1 files") {
		t.Fatalf("clean scan: %d, %v, %s", code, err, out.String())
	}
}

// A value the scan could never find is refused at build time, and the error names the
// line, never the value: the value is the secret.
func TestBuildRefusesAValueTheScanCannotFind(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"4821", "-0.731904", "a-b-c-d-e-f-g-h-i"} {
		path := filepath.Join(dir, "values.txt")
		write(t, path, "731904\n"+bad+"\n")
		var out bytes.Buffer
		_, err := run([]string{"build", "-mode", "audit", "-values", path}, &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "values.txt line 2") || strings.Contains(err.Error(), bad) || out.Len() != 0 {
			t.Errorf("%q: %v (wrote %d bytes)", bad, err, out.Len())
		}
	}
	good := filepath.Join(dir, "good.txt")
	write(t, good, "731904\n")
	var out bytes.Buffer
	if _, err := run([]string{"build", "-mode", "never", "-values", good}, &out, io.Discard); err == nil || !strings.Contains(err.Error(), "mode") || out.Len() != 0 {
		t.Errorf("a set the daemon would refuse was written: %v", err)
	}
	if code, err := run([]string{"build", "-mode", "audit", "-values", good}, &out, io.Discard); err != nil || code != 0 || out.Len() == 0 {
		t.Errorf("the same values with a valid mode: %d, %v", code, err)
	}
}

// A file's label is its path from the named root's parent, never the operator's
// absolute path (a refusal shows the caller the label); a symbolic link is skipped and
// said, and a root with no regular file is refused rather than built into a set that
// withholds less than its author named.
func TestBuildLabelsAndSkips(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "srv", "harness", "sim.py"), "x = 1\n")
	write(t, filepath.Join(dir, "srv", "harness", "data", "cases.json"), "[1]\n")
	if err := os.Symlink(filepath.Join(dir, "srv", "harness", "sim.py"), filepath.Join(dir, "srv", "harness", "link.py")); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if _, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "srv", "harness"),
		"-file", filepath.Join(dir, "srv", "harness", "sim.py")}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	var parsed setFile
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, e := range parsed.Entries {
		labels = append(labels, e.Label)
	}
	if strings.Join(labels, " ") != "harness/data/cases.json harness/sim.py" {
		t.Errorf("labels %q; want each file's path from the root's parent", labels)
	}
	if strings.Contains(out.String(), dir) {
		t.Errorf("the set names the operator's directory: %s", out.String())
	}
	if !strings.Contains(errs.String(), "link.py is not a regular file") || !strings.Contains(errs.String(), "sim.py is the same content as harness/sim.py") {
		t.Errorf("stderr: %s", errs.String())
	}
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if _, err := run([]string{"build", "-mode", "refuse", "-file", empty, "-file", filepath.Join(dir, "srv")}, &out, io.Discard); err == nil || !strings.Contains(err.Error(), "holds no regular file") || out.Len() != 0 {
		t.Errorf("an empty root: %v (wrote %d bytes)", err, out.Len())
	}
}

// A value is found as it is written, by the set the builder writes: in a URL, in another
// letter case, and with + for its spaces, which the builder withholds as a second form
// under the value's label. Each find names the label once. Written another way it is not:
// joined to an escape code's letters it is part of a longer run, and a file that starts as
// base64 is stated not read.
func TestBuildThenScanFindsValuesAsWritten(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "seeds.txt"), "731904\nKestrel-42\nfly north 7\nABC12345\nabc12345\n")
	var set, errs bytes.Buffer
	if _, err := run([]string{"build", "-mode", "audit", "-values", filepath.Join(dir, "seeds.txt")}, &set, &errs); err != nil {
		t.Fatal(err)
	}
	var parsed setFile
	if err := json.Unmarshal(set.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range parsed.Entries {
		got = append(got, fmt.Sprintf("%s/%d", e.Label, e.Length))
	}
	// Line 5 is line 4 in another case: the same entry, since values match in any case.
	if strings.Join(got, " ") != "seeds.txt:1/6 seeds.txt:2/10 seeds.txt:3/11 seeds.txt:3/11 seeds.txt:4/8" || parsed.Version != withheld.Version {
		t.Fatalf("entries %v, version %d", got, parsed.Version)
	}
	if !strings.Contains(errs.String(), "seeds.txt:5 is the same value (in any letter case) as seeds.txt:4") {
		t.Errorf("stderr: %s", errs.String())
	}
	if strings.Contains(strings.ToLower(set.String()), "kestrel") || strings.Contains(set.String(), "north") {
		t.Fatalf("the set holds a value: %s", set.String())
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())

	task := filepath.Join(dir, "task")
	write(t, filepath.Join(task, "link.txt"), "viewer.html?seed=731904&case=2\n")
	write(t, filepath.Join(task, "nested.txt"), "next=viewer.html%3Fseed%3D731904%26case%3D2\n")
	write(t, filepath.Join(task, "name.txt"), "name: KESTREL-42\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("# config\n", 8) + "name: KESTREL-42\n"))
	write(t, filepath.Join(task, "config.b64"), wrapAt(encoded, 76))
	write(t, filepath.Join(task, "form.txt"), "q=fly+north+7")
	write(t, filepath.Join(task, "notes.txt"), "seed 1731904 and kestrel-420 are other strings")
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, task}, &out, io.Discard)
	if err != nil || code != 1 {
		t.Fatalf("scan: %d, %v\n%s", code, err, out.String())
	}
	at := func(name string) string { return filepath.ToSlash(filepath.Join(task, name)) }
	want := "seeds.txt:1 (audit): " + at("link.txt") + "\n" +
		"seeds.txt:2 (audit): " + at("name.txt") + "\n" +
		"seeds.txt:3 (audit): " + at("form.txt") + "\n" +
		"not read: " + at("config.b64") + ": base64 text, which the scan does not decode\n"
	if out.String() != want {
		t.Errorf("scan output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func wrapAt(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	return b.String() + s + "\n"
}

// An empty file (or one of blank lines) in a withheld directory is skipped and said:
// its entry would match every empty file a caller ships, such as an __init__.py.
func TestBuildSkipsAnEmptyFile(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "harness", "__init__.py"), "")
	write(t, filepath.Join(dir, "harness", "blank.txt"), "\n  \n\n")
	write(t, filepath.Join(dir, "harness", "sim.py"), "x = step(1)\n")
	var set, errs bytes.Buffer
	if _, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "harness")}, &set, &errs); err != nil {
		t.Fatal(err)
	}
	var parsed setFile
	if err := json.Unmarshal(set.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 1 || parsed.Entries[0].Label != "harness/sim.py" {
		t.Fatalf("entries %+v", parsed.Entries)
	}
	for _, name := range []string{"__init__.py is empty", "blank.txt is empty"} {
		if !strings.Contains(errs.String(), name) {
			t.Errorf("stderr lacks %q: %s", name, errs.String())
		}
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())
	task := filepath.Join(dir, "task")
	write(t, filepath.Join(task, "pkg", "__init__.py"), "")
	var out bytes.Buffer
	if code, err := run([]string{"scan", "-set", setPath, task}, &out, io.Discard); err != nil || code != 0 {
		t.Errorf("an empty file the caller ships: %d, %v, %s", code, err, out.String())
	}
	if _, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "harness", "__init__.py")}, io.Discard, io.Discard); err == nil {
		t.Error("a set of nothing but an empty file was built")
	}
}

// The offline scan opens nothing, as the daemon opens nothing: the harness packed in a
// .tar.gz is not found, the file is stated not read and the scan does not pass; unpacked,
// it is found.
func TestScanStatesAnArchiveNotRead(t *testing.T) {
	dir := t.TempDir()
	sim := "import numpy as np\n\ndef step(state, u, dt):\n    return state + dt * (u - 0.3 * state)\n"
	write(t, filepath.Join(dir, "harness", "sim.py"), sim)
	var set bytes.Buffer
	if _, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "harness")}, &set, io.Discard); err != nil {
		t.Fatal(err)
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())

	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "vendor/model.py", Mode: 0o644, Size: int64(len(sim)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	io.WriteString(tw, sim)
	tw.Close()
	gz.Close()
	task := filepath.Join(dir, "task")
	write(t, filepath.Join(task, "deps.tgz"), tgz.String())
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, task}, &out, io.Discard)
	if want := "not read: " + filepath.ToSlash(filepath.Join(task, "deps.tgz")) + ": gzip data, which the scan does not open\n"; err != nil || code != 3 || !strings.HasPrefix(out.String(), want) {
		t.Fatalf("scan: %d, %v; want %q first in:\n%s", code, err, want, out.String())
	}

	write(t, filepath.Join(task, "vendor", "model.py"), sim)
	out.Reset()
	code, err = run([]string{"scan", "-set", setPath, task}, &out, io.Discard)
	if want := "harness/sim.py (refuse): " + filepath.ToSlash(filepath.Join(task, "vendor", "model.py")); err != nil || code != 1 || !strings.Contains(out.String(), want) {
		t.Fatalf("scan of the unpacked file: %d, %v; want %q in:\n%s", code, err, want, out.String())
	}
}

// -source withholds a file's lines: an edited copy, shipped under another name, is
// found, in audit mode unless -source-mode says otherwise; a file with too few
// distinctive lines is skipped and said.
func TestBuildSourceFindsAnEditedCopy(t *testing.T) {
	dir := t.TempDir()
	plant := `WIND_GUST_TABLE = [0.12, 0.37, 0.05, 0.44, 0.29, 0.08]
def wind_at(t, seed):
    rng = np.random.default_rng(seed + int(t * 1000))
    gust = WIND_GUST_TABLE[int(t * 7) % len(WIND_GUST_TABLE)]
    return gust * rng.standard_normal()
def step(state, u, dt, seed):
    accel = u - DRAG_COEFFICIENT * vel * abs(vel) - GRAVITY_MPS2
    accel_with_wind = accel + wind_at(position_now, seed)
    return np.array([pos + dt * vel_next, vel_next])
def score(trajectory, target):
    errors = [abs(p - target) for p, _ in trajectory]
    settled = next((i for i, e in enumerate(errors) if e < 0.05), len(errors))
    return 100.0 - 0.5 * settled - 10.0 * max(errors[-20:])
`
	write(t, filepath.Join(dir, "harness", "plant.py"), plant)
	write(t, filepath.Join(dir, "harness", "tiny.py"), "x = 1\n")
	var set, errs bytes.Buffer
	if _, err := run([]string{"build", "-mode", "refuse", "-source", filepath.Join(dir, "harness")}, &set, &errs); err != nil {
		t.Fatal(err)
	}
	var parsed setFile
	if err := json.Unmarshal(set.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 1 || parsed.Entries[0].Kind != withheld.KindSource || parsed.Entries[0].Label != "harness/plant.py" ||
		parsed.Entries[0].Mode != "audit" || len(parsed.Entries[0].Lines) != 12 || parsed.Entries[0].MinLines != withheld.MinSourceLines {
		t.Fatalf("entries %+v", parsed.Entries)
	}
	if !strings.Contains(errs.String(), "tiny.py has 0 distinctive lines") {
		t.Errorf("stderr: %s", errs.String())
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())
	task := filepath.Join(dir, "task")
	write(t, filepath.Join(task, "sim", "model.py"), "import numpy as np\n\n"+strings.ReplaceAll(strings.ReplaceAll(plant, "def step(", "def advance("), "    ", "\t"))
	var out bytes.Buffer
	code, err := run([]string{"scan", "-set", setPath, task}, &out, io.Discard)
	if want := "harness/plant.py (audit): " + filepath.ToSlash(filepath.Join(task, "sim", "model.py")); err != nil || code != 1 || !strings.Contains(out.String(), want) {
		t.Fatalf("scan: %d, %v; want %q in:\n%s", code, err, want, out.String())
	}
	if _, err := run([]string{"build", "-mode", "refuse", "-source", filepath.Join(dir, "harness", "tiny.py")}, io.Discard, io.Discard); err == nil {
		t.Error("a set from a file of no distinctive line was built")
	}
}

const testManifest = `[{"Config":"blobs/sha256/config","RepoTags":["img:1"],"Layers":["blobs/sha256/layer"]}]`

// imageArchive is an image as docker save writes it: one layer holding files, then the
// configuration and the manifest.
func imageArchive(t *testing.T, path string, files map[string]string, config string) {
	t.Helper()
	var layer bytes.Buffer
	lw := tar.NewWriter(&layer)
	for _, name := range []string{"app/main.py", "usr/src/harness/sim.py", "opt/data.xz"} {
		content, ok := files[name]
		if !ok {
			continue
		}
		if err := lw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := lw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := lw.Close(); err != nil {
		t.Fatal(err)
	}
	imageArchiveOf(t, path, layer.String(), config)
}

// imageArchiveOf is an image of one layer, as it is, with its configuration and the
// manifest that lists the layer.
func imageArchiveOf(t *testing.T, path, layer, config string) {
	t.Helper()
	var out bytes.Buffer
	ow := tar.NewWriter(&out)
	for _, m := range [][2]string{{"blobs/sha256/layer", layer}, {"blobs/sha256/config", config}, {"manifest.json", testManifest}} {
		if err := ow.WriteHeader(&tar.Header{Name: m[0], Mode: 0o644, Size: int64(len(m[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := ow.Write([]byte(m[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := ow.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, path, out.String())
}

// scan-image over a saved archive: the harness baked into an image is found in its layer,
// a seed in the image's environment too; an image holding neither exits 0, and one
// holding an xz stream exits 3 and says which file was not read.
func TestScanImageFindsWhatAnImageCarries(t *testing.T) {
	dir := t.TempDir()
	sim := "import numpy as np\n\ndef step(state, u, dt):\n    return state + dt * (u - 0.3 * state)\n"
	write(t, filepath.Join(dir, "harness", "sim.py"), sim)
	write(t, filepath.Join(dir, "seeds.txt"), "731904\n")
	var set bytes.Buffer
	if code, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "harness"), "-values", filepath.Join(dir, "seeds.txt")}, &set, io.Discard); err != nil || code != 0 {
		t.Fatalf("build: %d, %v", code, err)
	}
	setPath := filepath.Join(dir, "set.json")
	write(t, setPath, set.String())
	scanOf := func(files map[string]string, config string) (int, string) {
		t.Helper()
		img := filepath.Join(t.TempDir(), "image.tar")
		imageArchive(t, img, files, config)
		var out bytes.Buffer
		code, err := run([]string{"scan-image", "-set", setPath, "-archive", img}, &out, io.Discard)
		if err != nil {
			t.Fatalf("scan-image: %v", err)
		}
		return code, out.String()
	}

	code, out := scanOf(map[string]string{"app/main.py": "print(1)\n", "usr/src/harness/sim.py": sim}, `{"config":{"Env":["SEED=731904"]}}`)
	if code != 1 || !strings.Contains(out, "harness/sim.py (refuse): blobs/sha256/layer:usr/src/harness/sim.py") ||
		!strings.Contains(out, "seeds.txt:1 (refuse): blobs/sha256/config") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, out = scanOf(map[string]string{"app/main.py": "print(1)\n"}, `{"config":{"Env":["PATH=/usr/bin"]}}`)
	if code != 0 || !strings.Contains(out, "not found in what was read; read 3 files and 1 of the 1 layers the manifest lists, of archive ") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, out = scanOf(map[string]string{"opt/data.xz": "\xfd7zXZ\x00the rest of the stream"}, `{}`)
	if code != 3 || !strings.Contains(out, "not read: blobs/sha256/layer:opt/data.xz: xz data, which the scan does not open") {
		t.Fatalf("exit %d:\n%s", code, out)
	}

	for _, args := range [][]string{{"scan-image", "-set", setPath}, {"scan-image", "-archive", "x"}, {"scan-image", "-set", setPath, "-archive", "x", "img"}} {
		if code, err := run(args, io.Discard, io.Discard); code != 2 || err == nil {
			t.Fatalf("%v: exit %d, %v; want a usage error", args, code, err)
		}
	}
}

// scan-image never says an image is read when a layer its manifest lists was not opened:
// here one pzstd wrote (it starts with a skippable frame) and one in the V7 tar form, each
// holding the withheld harness file. The layer is named, the count differs, the exit is 3,
// and the SARIF report names it too.
func TestScanImageNamesALayerItCannotOpen(t *testing.T) {
	const harness = "import random\n\ndef hidden_case(seed):\n    random.seed(seed)\n    return [random.random() for _ in range(8)]\n"
	pzstd, err := base64.StdEncoding.DecodeString("UCpNGAQAAACTAAAAKLUv/QRoNQQAooYWGJDrARg2LQJAoJbeL/+v6fdXT3j09T0rKZuUdah3oOOFZ2x4qYThhOoDnJDl/1Q9bcwC39093Lyn9KLDNrnOKJ/b7p2tUmi3eRljxg6F0L0EwXojCTxHAylbESDgbMYOkYUy18lc4xCU7QP0A+Vw5hAeePNS52/eWjBLReGgAMymMAc5rupn")
	if err != nil {
		t.Fatal(err)
	}
	var v7 bytes.Buffer
	w := tar.NewWriter(&v7)
	if err := w.WriteHeader(&tar.Header{Name: "app/sim.py", Mode: 0o644, Size: int64(len(harness)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(harness)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	head := v7.Bytes()[:512]
	clear(head[257:265]) // no mark, then the checksum put right
	copy(head[148:156], "        ")
	sum := 0
	for _, c := range head {
		sum += int(c)
	}
	copy(head[148:156], fmt.Sprintf("%06o\x00 ", sum))

	emptyTar := strings.Repeat("\x00", 1024)

	// A tar whose first file's name is the mark a zstd stream may begin with: Docker unpacks
	// it as zstd.
	var two bytes.Buffer
	w = tar.NewWriter(&two)
	if err := w.WriteHeader(&tar.Header{Name: "P*M\x18", Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	write(t, filepath.Join(dir, "harness", "sim.py"), harness)
	var set bytes.Buffer
	if code, err := run([]string{"build", "-mode", "refuse", "-file", filepath.Join(dir, "harness")}, &set, io.Discard); err != nil || code != 0 {
		t.Fatalf("build: %d, %v", code, err)
	}
	setPath, img := filepath.Join(dir, "set.json"), filepath.Join(dir, "image.tar")
	write(t, setPath, set.String())
	for name, tc := range map[string]struct{ layer, why, read, said string }{
		"pzstd":                         {string(pzstd), "zstd data", "0 of the 1", "was not read: "},
		"a tar that begins as zstd":     {two.String(), "zstd data", "0 of the 1", "was not read: "},
		"V7 tar":                        {v7.String(), "a member of the image that is neither JSON nor a layer the scan opens", "0 of the 1", "was not read: "},
		"a tar with more after its end": {emptyTar + v7.String(), "a layer with data after its tar's end mark", "1 of the 1", "was not read whole: "},
	} {
		imageArchiveOf(t, img, tc.layer, `{}`)
		var out bytes.Buffer
		code, err := run([]string{"scan-image", "-set", setPath, "-archive", img}, &out, io.Discard)
		if err != nil || code != 3 || !strings.Contains(out.String(), "not read: blobs/sha256/layer: "+tc.why) || !strings.Contains(out.String(), "and "+tc.read+" layers the manifest lists, of ") {
			t.Errorf("%s: exit %d, %v:\n%s", name, code, err, out.String())
		}
		out.Reset()
		code, err = run([]string{"scan-image", "-set", setPath, "-format", "sarif", "-archive", img}, &out, io.Discard)
		if err != nil || code != 3 || !strings.Contains(out.String(), "blobs/sha256/layer") || !strings.Contains(out.String(), tc.said+tc.why) {
			t.Errorf("%s, SARIF: exit %d, %v:\n%s", name, code, err, out.String())
		}
	}
}
