package hostguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// The guard starts before the host has a network, so it can't find out then whether its configuration would close the host to whoever
// manages it. Somebody who looks can, with check. So it only takes a configuration that check has passed. Until then, it goes on with
// the last one that it had in place.

// checksKept is how many configurations it's remembered of that they have passed.
const checksKept = 8

// Passed remembers that a configuration, by its SHA-256, suits this host. Without a directory for the status there's no guard yet, and
// its first configuration needs no word of anybody's.
func Passed(dir, sum string) error {
	path := filepath.Join(dir, status.PassedFile)
	have, err := os.ReadFile(path) //nolint:gosec // the administrator chose the directory
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	sums := slices.DeleteFunc(strings.Fields(string(have)), func(s string) bool { return s == sum })
	sums = append([]string{sum}, sums...)
	return replace(path, strings.Join(sums[:min(len(sums), checksKept)], "\n")+"\n")
}

// HasPassed reports whether that's remembered.
func HasPassed(dir, sum string) bool {
	b, err := os.ReadFile(filepath.Join(dir, status.PassedFile)) //nolint:gosec // the administrator chose the directory
	return err == nil && slices.Contains(strings.Fields(string(b)), sum)
}

// KeepGood keeps a configuration that's in place, for a time when there's no good one.
func KeepGood(dir, text string) error {
	path := filepath.Join(dir, status.GoodFile)
	if have, err := os.ReadFile(path); err == nil && string(have) == text { //nolint:gosec // the administrator chose the directory
		return nil
	}
	return replace(path, text)
}

// replace writes a file in one step. It's nothing secret: the configuration can be read by everybody too.
func replace(path, text string) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails once it's been renamed
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return os.Rename(f.Name(), path)
}

// Replace writes a new text into the configuration's file, in one step, once the old one is kept next to it. back undoes both. If it
// returns an error, both files are what they were.
func Replace(path, old, text string) (back func() error, err error) {
	kept := path + ".bak"
	before, err := os.ReadFile(kept) //nolint:gosec // the administrator chose the path
	none := errors.Is(err, fs.ErrNotExist)
	if err != nil && !none {
		return nil, err
	}
	if err := replace(kept, old); err != nil {
		return nil, err
	}
	putBack := func() error {
		if none {
			return os.Remove(kept)
		}
		return replace(kept, string(before))
	}
	if err := replace(path, text); err != nil {
		return nil, errors.Join(err, putBack())
	}
	return func() error { return errors.Join(replace(path, old), putBack()) }, nil
}
