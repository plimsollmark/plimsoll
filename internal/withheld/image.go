package withheld

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
)

// The ship scan over a container image, as `docker save` writes it: one tar holding an
// OCI image layout (index.json, blobs/sha256/...) or Docker's older layout
// (<id>/layer.tar), each with a manifest.json that lists the image's layers. A member that
// is itself a tar, plain or gzip, is a layer, and every regular file in it is scanned on
// its own, as a call carrying that file would be. Each layer is read, not only the image's
// final filesystem, so a file a later layer deletes is still found: it is still in the
// image's bytes, and anyone holding the image can read it.
//
// The scan knows few forms, so it counts what it was told exists against what it opened.
// Every other member must be JSON (the image configuration with its environment, labels
// and build history, the manifests), which is scanned whole; any member that is neither is
// stated not read, whatever it is, and so is every layer the manifest lists that was not
// opened, and an archive with no manifest to count against. A compression nobody taught
// the scan is then an answer of "not read", never of "not found".

// MaxImageFileBytes bounds the bytes read of one file of an image (a layer's file, or a
// configuration or manifest member). A larger file is scanned up to the bound and
// reported not read whole. 64 MiB is 16 times what a call's files may hold in all, and
// keeps a daemon's startup scan to a small multiple of that in memory.
const MaxImageFileBytes = 64 << 20

// ImageResult is what an image scan found, and how much it read.
type ImageResult struct {
	Result
	// Layers is how many of the Listed layers, those the archive's manifest.json lists,
	// were opened and read. When they differ, NotRead says which were not and why.
	Layers, Listed int
	Files          int // regular files scanned, layers' and the archive's own
	// Unreadable holds, for every part of Result.NotRead, the file that held it and
	// that file's whole size (known.go): the evidence a known-unreadable list is checked
	// against. A file the scan gave up on for two reasons is listed once for each.
	Unreadable []Unreadable
	// Places names, for every Where in Result (a find's or an unread part's), the
	// layer, the path and the part it stands for, as written in the archive, so a report
	// can state them apart (a SARIF file's nested artifacts) rather than split the Where
	// string, whose ":" a layer's or a path's name may hold too. Two places with one
	// Where keep the first.
	Places map[string]Place
}

// Place is what a Where of an image scan stands for.
type Place struct {
	// Layer is the layer's member name in the image archive, as written; empty for a
	// member that is not a layer (the configuration, a manifest).
	Layer string
	// Path is the file's path in the layer, or the member's name for a member that was not
	// opened as a layer; empty for the layer itself.
	Path string
	// Part is what of the file the Where names: PartContent, PartPath or PartLinkTarget.
	Part string
}

// The parts of a file a Place names.
const (
	PartContent    = "content"
	PartPath       = "path"
	PartLinkTarget = "link target"
)

// place records, for every Where that res names, its place from places.
func (out *ImageResult) place(res Result, places map[string]Place) {
	if out.Places == nil {
		out.Places = map[string]Place{}
	}
	note := func(where string) {
		if _, ok := out.Places[where]; ok {
			return
		}
		if p, ok := places[where]; ok {
			out.Places[where] = p
		}
	}
	for _, f := range res.Found {
		for _, w := range f.Where {
			note(w)
		}
	}
	for _, in := range res.NotRead {
		note(in.Where)
	}
}

// ScanImage scans an image archive (`docker save`) against s: each layer's regular files
// on their own, each with its path, and every other member whole. A finding's Where names
// the archive member and, for a layer's file, its path in the layer ("blobs/sha256/ab12...:
// usr/src/harness/sim.py"). Whatever it could not read is in NotRead: a member that is
// neither a layer it opens nor JSON, a layer manifest.json lists that it did not open, and
// manifest.json itself when none lists the layers. It stops with ctx's error when ctx ends.
func (s *Set) ScanImage(ctx context.Context, archive io.Reader) (ImageResult, error) {
	var out ImageResult
	m := newMerge()
	c := layerCount{opened: map[string]bool{}, links: map[string]string{}, seen: map[string]bool{}}
	tr := tar.NewReader(archive)
	for {
		if err := ctx.Err(); err != nil {
			return ImageResult{}, err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ImageResult{}, fmt.Errorf("reading the image archive: %w", err)
		}
		name, where := path.Clean(h.Name), CleanWhere(h.Name)
		if h.Typeflag != tar.TypeReg {
			if h.Typeflag == tar.TypeSymlink {
				c.links[name] = path.Join(path.Dir(name), h.Linkname)
			}
			if carriesContent(tr) {
				c.opened[name] = false
				out.notRead(m, where, unreadableKey(h.Name), h.Size, ReasonTarMember, Place{Path: h.Name, Part: PartContent})
			}
			continue
		}
		br := bufio.NewReaderSize(tr, 64<<10)
		layer, err := openLayer(br)
		if err != nil {
			return ImageResult{}, fmt.Errorf("reading %s of the image archive: %w", where, err)
		}
		if layer != nil {
			if _, seen := c.opened[name]; !seen {
				c.opened[name] = true
			}
			if err := s.scanLayer(ctx, h.Name, h.Size, layer, &out, m); err != nil {
				return ImageResult{}, err
			}
			continue
		}
		data, read, err := s.scanFile(ctx, where, unreadableKey(h.Name), "", h.Name, br, h.Size, &out, m)
		if err != nil {
			return ImageResult{}, err
		}
		if read && !json.Valid(data) {
			read = false
			out.notRead(m, where, unreadableKey(h.Name), h.Size, ReasonImageMember, Place{Path: h.Name, Part: PartContent})
		}
		if !read {
			c.opened[name] = false
		}
		if name == "manifest.json" {
			c.list(data)
		}
	}
	c.close(&out, m)
	seenUnread := map[unreadableID]bool{}
	for _, u := range m.unread {
		id := unreadableID{u.Key, u.Reason}
		if seenUnread[id] {
			return ImageResult{}, fmt.Errorf("image archive repeats unreadable file %s (%s)", CleanWhere(u.Key), u.Reason)
		}
		seenUnread[id] = true
	}
	out.Result = m.result()
	out.Unreadable = m.unread
	return out, nil
}

// layerCount counts the layers an archive's manifest.json lists against the members the
// scan opened. The manifest comes last in the archives docker save writes, so both are
// gathered while the archive is read and compared at its end.
type layerCount struct {
	listed []string          // the layers listed, each once
	seen   map[string]bool   // the names in listed
	opened map[string]bool   // a member's name: opened as a layer, or stated not read
	links  map[string]string // a symbolic link's name and target: Docker before 25 saved a layer two images share as one
}

// list adds the layers manifest, a manifest.json's bytes, lists. One that is not a
// manifest lists none, and close says so.
func (c *layerCount) list(manifest []byte) {
	var images []struct{ Layers []string }
	if json.Unmarshal(manifest, &images) != nil {
		return
	}
	if len(images) > 0 && c.listed == nil {
		c.listed = []string{} // an image of no layer is listed, with none
	}
	for _, img := range images {
		for _, l := range img.Layers {
			if l = path.Clean(l); !c.seen[l] {
				c.seen[l] = true
				c.listed = append(c.listed, l)
			}
		}
	}
}

// close states the layers read and listed, and names what the count shows was not read.
func (c *layerCount) close(out *ImageResult, m *merge) {
	if c.listed == nil {
		out.notRead(m, "manifest.json", unreadableKey("manifest.json"), 0, ReasonNoManifest, Place{Path: "manifest.json", Part: PartContent})
	}
	out.Listed = len(c.listed)
	for _, name := range c.listed {
		at := name
		for range len(c.links) { // so a loop of links ends
			to, ok := c.links[at]
			if !ok {
				break
			}
			at = to
		}
		opened, stated := c.opened[at]
		switch {
		case opened:
			out.Layers++
		case !stated:
			out.notRead(m, CleanWhere(name), unreadableKey(name), 0, ReasonNoLayer, Place{Layer: name, Part: PartContent})
		}
	}
}

// notRead states one thing the scan of an image did not read.
func (out *ImageResult) notRead(m *merge, where, key string, size int64, why Reason, at Place) {
	res := Result{NotRead: []NotRead{{Where: where, Reason: why}}}
	out.place(res, map[string]Place{where: at})
	m.add(res)
	m.unreadable(key, size, res.NotRead)
}

// carriesContent reports whether the member tr is at, which is not a regular file, has
// bytes of its own: a directory, a link or a device has none.
func carriesContent(tr *tar.Reader) bool {
	n, _ := tr.Read(make([]byte, 1))
	return n > 0
}

// openLayer returns the reader of the layer r holds, a tar, plain or gzip (decompressed),
// or nil when r holds none the scan opens. A layer is the image's own form, not something
// found inside a file, so this is the one place the scan opens anything: what a layer holds
// is scanned file by file, and no file in it is opened. A gzip member is a layer when the
// start of what it holds is a tar header, tried on its first layerPeek bytes.
//
// The first bytes are asked before the tar mark, as Docker's older image store asks them: a
// file can be a whole tar and a whole zstd stream at once, and that store then unpacks the
// stream. The marks are the four it knows, bzip2's as short as its own, and no others: a tar
// whose first file is named GIF89a is a layer. Docker on the containerd image store asks the
// layer's media type instead, which this does not read: a file that is a whole tar and a gzip
// of another tar at once is read here as the gzip, and untarred there as it is when its type
// says it is not compressed.
func openLayer(r *bufio.Reader) (io.Reader, error) {
	head, _ := r.Peek(6)
	if f := formatOf(head); f == ReasonZstd || f == ReasonXZ || bytes.HasPrefix(head, []byte("BZh")) {
		return nil, nil
	}
	if formatOf(head) == ReasonGzip {
		start, _ := r.Peek(layerPeek)
		if gz, err := gzip.NewReader(bytes.NewReader(start)); err != nil || !isTar(bufio.NewReaderSize(gz, tarBlock)) {
			return nil, nil
		}
		return gzip.NewReader(r)
	}
	if isTar(r) {
		return r, nil
	}
	return nil, nil
}

const (
	// layerPeek is how much of a gzip member is tried for a tar header: 4 KiB holds a gzip
	// header with the longest name the reader takes (511 bytes) and the 263 bytes that show
	// one, many times over.
	layerPeek = 4 << 10
	// tarBlock is a tar's block, which a header fills and an empty tar's end marks fill
	// with zeros.
	tarBlock = 512
)

// isTar reports whether r begins with a tar header or is an empty tar, which is what a
// build step that changes no file leaves as its layer: zeros alone. Whatever follows such a
// start is checked as what follows any layer's end is (onlyZeros).
func isTar(r *bufio.Reader) bool {
	head, _ := r.Peek(tarBlock)
	return tarHead(head) || len(head) == tarBlock && allZero(head)
}

func allZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

// onlyZeros reads r to its end and reports whether it held nothing but the zeros a tar is
// padded with. A stream that breaks off is not one that ended.
func onlyZeros(ctx context.Context, r io.Reader) (bool, error) {
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n, err := r.Read(buf)
		if !allZero(buf[:n]) {
			return false, nil
		}
		if err != nil {
			return errors.Is(err, io.EOF), nil
		}
	}
}

// scanLayer scans every regular file of one layer, and every other member's path (a
// symbolic link's target too, a deleted file's whiteout name). A member of another type
// that carries content is stated not read, and so is the layer when anything follows its
// end mark. rawLayer is the layer's member name in the image archive, as written, and size
// its stored size.
func (s *Set) scanLayer(ctx context.Context, rawLayer string, size int64, layer io.Reader, out *ImageResult, m *merge) error {
	layerName := CleanWhere(rawLayer)
	tr := tar.NewReader(layer)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			ended, err := onlyZeros(ctx, layer)
			if err == nil && !ended {
				out.notRead(m, layerName, unreadableKey(rawLayer), size, ReasonLayerTail, Place{Layer: rawLayer, Part: PartContent})
			}
			return err
		}
		if err != nil {
			return fmt.Errorf("reading layer %s: %w", layerName, err)
		}
		where := layerName + ":" + CleanWhere(h.Name)
		key := unreadableKey(rawLayer, h.Name)
		switch h.Typeflag {
		case tar.TypeReg:
			if _, _, err := s.scanFile(ctx, where, key, rawLayer, h.Name, tr, h.Size, out, m); err != nil {
				return err
			}
		default:
			parts := []Part{{Where: where + " (path)", Data: []byte(h.Name)}}
			places := map[string]Place{where + " (path)": {Layer: rawLayer, Path: h.Name, Part: PartPath}}
			if h.Linkname != "" {
				parts = append(parts, Part{Where: where + " (link target)", Data: []byte(h.Linkname)})
				places[where+" (link target)"] = Place{Layer: rawLayer, Path: h.Name, Part: PartLinkTarget}
			}
			res, err := s.Scan(ctx, parts)
			if err != nil {
				return err
			}
			out.place(res, places)
			m.add(res)
			if carriesContent(tr) {
				out.notRead(m, where, key, h.Size, ReasonTarMember, Place{Layer: rawLayer, Path: h.Name, Part: PartContent})
			}
		}
	}
}

// scanFile scans one file of the image whole, with its path, reading at most
// MaxImageFileBytes of it. key and size name it in a known-unreadable list: size is the
// file's whole size from its header, also when only the first MaxImageFileBytes are read.
// layer is the raw name of the layer holding it, empty for a member of the archive itself.
// It returns the bytes read, and whether they are the whole file in no form it does not read.
func (s *Set) scanFile(ctx context.Context, where, key, layer, path string, r io.Reader, size int64, out *ImageResult, m *merge) (data []byte, read bool, err error) {
	data, err = io.ReadAll(io.LimitReader(r, MaxImageFileBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", where, err)
	}
	cut := len(data) > MaxImageFileBytes
	if cut {
		data = data[:MaxImageFileBytes]
	}
	res, err := s.Scan(ctx, []Part{{Where: where + " (path)", Data: []byte(path)}, {Where: where, Data: data, Whole: true}})
	if err != nil {
		return nil, false, err
	}
	if cut {
		res.NotRead = append(res.NotRead, NotRead{Where: where, Reason: ReasonImageFileBytes})
	}
	out.place(res, map[string]Place{
		where + " (path)": {Layer: layer, Path: path, Part: PartPath},
		where:             {Layer: layer, Path: path, Part: PartContent},
	})
	out.Files++
	m.add(res)
	m.unreadable(key, size, res.NotRead)
	return data, len(res.NotRead) == 0, nil
}

// merge gathers the results of many scans into one: each entry found once, in the order
// first found, with every place it was found.
type merge struct {
	at      map[string]int
	found   []Finding
	notRead []NotRead
	unread  []Unreadable
}

func newMerge() *merge { return &merge{at: map[string]int{}} }

// unreadable records each containing file once per reason. Duplicate archive paths
// with the same reason are rejected before the scan returns.
func (m *merge) unreadable(key string, size int64, incs []NotRead) {
	seen := map[Reason]bool{} // one entry per reason in this call, however many parts hit it
	for _, in := range incs {
		if seen[in.Reason] {
			continue
		}
		seen[in.Reason] = true
		m.unread = append(m.unread, Unreadable{Key: key, Where: in.Where, Reason: in.Reason, Size: size})
	}
}

func (m *merge) add(r Result) {
	for _, f := range r.Found {
		key := string(f.Mode) + "\x00" + f.Label
		i, ok := m.at[key]
		if !ok {
			m.at[key] = len(m.found)
			m.found = append(m.found, Finding{Label: f.Label, Mode: f.Mode})
			i = len(m.found) - 1
		}
		m.found[i].Where = append(m.found[i].Where, f.Where...)
	}
	m.notRead = append(m.notRead, r.NotRead...)
}

func (m *merge) result() Result { return Result{Found: m.found, NotRead: m.notRead} }
