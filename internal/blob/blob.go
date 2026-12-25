// Package blob keeps files that are too big for the database, such as screenshots, on the local
// disk. Each belongs to an organization and has an ID. The database says which there are, and what's
// in them.
package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

const (
	// Setting names the directory of the store.
	Setting = "BLOB_DIR"
	// InboxSetting names the one where files wait that have just arrived, and that nobody has checked.
	// The process that puts them there talks to strangers, and has no way to the store.
	InboxSetting = "UPLOAD_DIR"
)

var (
	// ErrNotFound means that there's no such file.
	ErrNotFound = errors.New("blob: there's no such file")
	// ErrTooBig means that a file has more bytes than it may.
	ErrTooBig = errors.New("blob: the file is too big")
	// ErrFull means that there's too little space left on the disk.
	ErrFull = errors.New("blob: the disk is nearly full")
)

// Key is what a file goes by.
type Key struct{ OrgID, ID string }

// Store is somewhere to keep files.
type Store interface {
	// Put stores a file of up to limit bytes, in place of any other with its key. Readers see all of
	// it or nothing.
	Put(ctx context.Context, k Key, r io.Reader, limit int64) (size int64, err error)
	// Open returns a file, or ErrNotFound.
	Open(ctx context.Context, k Key) (File, error)
	// Delete removes a file. It's no error if there's none.
	Delete(ctx context.Context, k Key) error
	// Each calls f for every file that was stored before a time, until f returns an error.
	Each(ctx context.Context, before time.Time, f func(Key) error) error
}

// File is an open file.
type File interface {
	io.ReadSeekCloser
	Size() int64
	Stored() time.Time
}

// Disk is a Store in a directory.
type Disk struct {
	dir string
	// root keeps every path inside of dir, links included.
	root *os.Root
	// minFree is how much space has to stay free.
	minFree uint64
}

// DefaultMinFree is what a Disk leaves free, so that screenshots never take the space that the
// database on the same disk needs.
const DefaultMinFree = 1 << 30

// NewDisk returns a store in a directory, which has to exist. Zero for minFree means DefaultMinFree.
func NewDisk(dir string, minFree uint64) (*Disk, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}
	if !info.IsDir() || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("blob: %s isn't the full path of a directory", dir)
	}
	if minFree == 0 {
		minFree = DefaultMinFree
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}
	return &Disk{dir: dir, root: root, minFree: minFree}, nil
}

const temporary = "tmp-"

// path returns where a file is, inside of dir. The end of an ID is random, and spreads them over 1024 directories.
func (d *Disk) path(k Key) (string, error) {
	if !natsauth.ValidID(k.OrgID) || !natsauth.ValidID(k.ID) || len(k.ID) < 8 || strings.HasPrefix(k.ID, temporary) {
		return "", fmt.Errorf("blob: a bad key: %.100q", k)
	}
	return filepath.Join(k.OrgID, k.ID[len(k.ID)-2:], k.ID), nil
}

// Put implements Store.
func (d *Disk) Put(ctx context.Context, k Key, r io.Reader, limit int64) (size int64, err error) {
	path, err := d.path(k)
	if err != nil {
		return 0, err
	}
	var free unix.Statfs_t
	if err := unix.Statfs(d.dir, &free); err != nil {
		return 0, fmt.Errorf("blob: %w", err)
	}
	if free.Bavail*uint64(max(free.Bsize, 0)) < d.minFree { //nolint:gosec // not negative
		return 0, ErrFull
	}
	dir := filepath.Dir(path)
	if err := d.root.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("blob: %w", err)
	}
	unfinished := filepath.Join(dir, temporary+ulid.Make().String())
	f, err := d.root.OpenFile(unfinished, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("blob: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = d.root.Remove(unfinished)
		}
	}()
	size, err = io.Copy(f, io.LimitReader(r, limit+1))
	switch {
	case err != nil:
		return 0, fmt.Errorf("blob: storing a file: %w", err)
	case size > limit:
		return 0, ErrTooBig
	case ctx.Err() != nil:
		return 0, ctx.Err()
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return 0, fmt.Errorf("blob: storing a file: %w", err)
	}
	if err := d.root.Rename(unfinished, path); err != nil {
		return 0, fmt.Errorf("blob: storing a file: %w", err)
	}
	return size, nil
}

type file struct {
	*os.File
	info os.FileInfo
}

func (f file) Size() int64       { return f.info.Size() }
func (f file) Stored() time.Time { return f.info.ModTime() }

// Open implements Store.
func (d *Disk) Open(_ context.Context, k Key) (File, error) {
	path, err := d.path(k)
	if err != nil {
		return nil, ErrNotFound
	}
	f, err := d.root.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.Join(ErrNotFound, err)
	}
	return file{f, info}, nil
}

// Delete implements Store.
func (d *Disk) Delete(_ context.Context, k Key) error {
	path, err := d.path(k)
	if err != nil {
		return err
	}
	if err := d.root.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("blob: %w", err)
	}
	return nil
}

// Each implements Store. It also removes what's left of files that were never finished.
func (d *Disk) Each(ctx context.Context, before time.Time, f func(Key) error) error {
	err := fs.WalkDir(d.root.FS(), ".", func(path string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil // somebody else has removed it
			}
			return err
		}
		if !e.Type().IsRegular() {
			return nil
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(before) {
			return nil //nolint:nilerr // likewise
		}
		if strings.HasPrefix(e.Name(), temporary) {
			_ = d.root.Remove(path)
			return nil
		}
		k := Key{OrgID: filepath.Base(filepath.Dir(filepath.Dir(path))), ID: e.Name()}
		if own, err := d.path(k); err != nil || own != path {
			return nil //nolint:nilerr // it isn't ours, so it stays
		}
		return f(k)
	})
	if err != nil {
		return fmt.Errorf("blob: %w", err)
	}
	return nil
}
