package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/plimsollmark/plimsoll/internal/printable"
	"github.com/plimsollmark/plimsoll/internal/withheld"
)

// knownUnreadable acknowledges the unread bytes in one immutable image. The lock is
// held across read/merge/rename, so two operators cannot silently lose either update.
func knownUnreadable(args []string, stdout, stderr io.Writer) (int, error) {
	fl := flag.NewFlagSet("known-unreadable", flag.ContinueOnError)
	fl.SetOutput(stderr)
	setPath := fl.String("set", "", "the withheld set file used by the daemon")
	knownPath := fl.String("known", "", "the known-unreadable list to create or update")
	if err := fl.Parse(args); err != nil {
		return 2, err
	}
	if *setPath == "" || *knownPath == "" || fl.NArg() != 1 {
		return 2, errors.New("known-unreadable needs -set FILE -known FILE IMAGE")
	}
	set, err := withheld.Load(*setPath)
	if err != nil {
		return 2, err
	}
	// Resolve aliases (including a symlinked parent directory) before locking, and
	// refuse a symlink destination: rename must update the same file that was read.
	parent, err := filepath.EvalSymlinks(filepath.Dir(*knownPath))
	if err != nil {
		return 2, err
	}
	path := filepath.Join(parent, filepath.Base(*knownPath))
	lock := path + ".lock"
	if err := os.Mkdir(lock, 0o700); err != nil {
		return 2, fmt.Errorf("cannot lock %s (another update or a stale .lock directory): %w", withheld.CleanWhere(path), err)
	}
	defer os.Remove(lock)
	mode := os.FileMode(0o600)
	if st, err := os.Lstat(path); err == nil {
		mode = st.Mode().Perm()
		if !st.Mode().IsRegular() {
			return 2, fmt.Errorf("%s is not a regular list file", withheld.CleanWhere(path))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 2, err
	}
	known, err := withheld.LoadKnown(path)
	if errors.Is(err, os.ErrNotExist) {
		known, err = withheld.NewKnown(), nil
	}
	if err != nil {
		return 2, err
	}
	ctx := context.Background()
	// Resolve the reference once, then save by content ID so a tag moved meanwhile
	// cannot bless different bytes. A user-supplied archive cannot claim an identity.
	ref := fl.Arg(0)
	inspect := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", "--", ref)
	inspect.Stderr = stderr
	out, err := inspect.Output()
	if err != nil {
		return 2, fmt.Errorf("docker image inspect %s: %w", withheld.CleanWhere(ref), err)
	}
	id := strings.TrimSpace(string(out))
	if !withheld.ValidImageID(id) {
		return 2, fmt.Errorf("docker returned invalid image ID %q", withheld.CleanWhere(id))
	}
	save := exec.CommandContext(ctx, "docker", "save", id)
	save.Stderr = stderr
	pipe, err := save.StdoutPipe()
	if err != nil {
		return 2, err
	}
	if err := save.Start(); err != nil {
		return 2, fmt.Errorf("docker save: %w", err)
	}
	res, scanErr := set.ScanImage(ctx, pipe)
	if scanErr == nil {
		_, scanErr = io.Copy(io.Discard, pipe)
	}
	if scanErr != nil {
		_ = save.Process.Kill()
	}
	waitErr := save.Wait()
	if scanErr != nil {
		return 2, scanErr
	}
	if waitErr != nil {
		return 2, fmt.Errorf("docker save: %w", waitErr)
	}
	if err := known.Set(id, res.Unreadable); err != nil {
		return 2, err
	}
	raw, err := known.Marshal()
	if err != nil {
		return 2, err
	}
	if err := writeKnown(path, raw, mode); err != nil {
		return 2, err
	}
	for _, u := range res.Unreadable {
		fmt.Fprintf(stdout, "known unreadable: %s: %s (%d bytes)\n", withheld.CleanWhere(u.Where), printable.Text(u.Reason.Text()), u.Size)
	}
	fmt.Fprintf(stdout, "updated %s for image %s (%s): %d unreadable file/reason entries; %d images retained. This acknowledges unread bytes, not that they are free of withheld material.\n", withheld.CleanWhere(path), withheld.CleanWhere(ref), printable.Text(id), len(res.Unreadable), known.Images())
	if len(res.Found) > 0 { // in what was read, which the list says nothing of
		for _, f := range res.Found {
			fmt.Fprintln(stdout, printable.Text(fmt.Sprintf("%s (%s): %s", f.Label, f.Mode, strings.Join(f.Where, ", "))))
		}
		fmt.Fprintf(stdout, "found: %d entries of the withheld set are in this image\n", len(res.Found))
		return 1, nil
	}
	return 0, nil
}

// writeKnown replaces the list, keeping its mode; its owner and group become the writer's.
func writeKnown(path string, raw []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".known-unreadable-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := errors.Join(f.Chmod(mode), f.Sync()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
