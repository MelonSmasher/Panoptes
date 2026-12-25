package blob

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func disk(t *testing.T) *Disk {
	t.Helper()
	d, err := NewDisk(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func text(t *testing.T, s Store, k Key) string {
	t.Helper()
	f, err := s.Open(t.Context(), k)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil || f.Size() != int64(len(b)) || time.Since(f.Stored()).Abs() > time.Minute {
		t.Errorf("%v has %d of %d bytes, from %v, %v", k, len(b), f.Size(), f.Stored(), err)
	}
	return string(b)
}

func TestDisk(t *testing.T) {
	t.Parallel()
	d := disk(t)
	k, other := Key{"acme", "01JHKZ0000000000000000AB01"}, Key{"other", "01JHKZ0000000000000000AB01"}
	for _, s := range []string{"first", "second"} {
		if n, err := d.Put(t.Context(), k, strings.NewReader(s), 6); err != nil || n != int64(len(s)) || text(t, d, k) != s {
			t.Errorf("%s: %d, %v", s, n, err)
		}
	}
	if s := text(t, d, other); s != ErrNotFound.Error() {
		t.Errorf("another organization's: %s", s)
	}
	if _, err := d.Put(t.Context(), k, strings.NewReader("too long"), 6); !errors.Is(err, ErrTooBig) {
		t.Errorf("a big one: %v", err)
	}
	if _, err := d.Put(t.Context(), k, iotest.TimeoutReader(strings.NewReader("half")), 6); err == nil {
		t.Error("half a file was stored")
	}
	if s := text(t, d, k); s != "second" {
		t.Errorf("after that, there's %q", s)
	}
	if left, _ := filepath.Glob(filepath.Join(d.dir, "*/*/*")); len(left) != 1 {
		t.Errorf("there's more than the one file: %q", left)
	}
	for range 2 {
		if err := d.Delete(t.Context(), k); err != nil {
			t.Error(err)
		}
	}
	if s := text(t, d, k); s != ErrNotFound.Error() {
		t.Errorf("after deleting it: %s", s)
	}
	full, err := NewDisk(d.dir, 1<<62)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := full.Put(t.Context(), k, strings.NewReader("x"), 6); !errors.Is(err, ErrFull) {
		t.Errorf("on a full disk: %v", err)
	}
}

func TestBadKeys(t *testing.T) {
	t.Parallel()
	d := disk(t)
	if err := os.WriteFile(filepath.Join(d.dir, "secret"), []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []Key{
		{}, {"acme", ""}, {"", "01JHKZ0000000000000000AB01"}, {"..", "01JHKZ0000000000000000AB01"}, {"acme", "../../../etc/passwd"}, {"acme/..", "secretsecret"},
		{"acme", "x"}, {"acme", "tmp-12345678"}, {"acme", "01JHKZ0000000000000000AB0\x00"}, {"acme", "0123456/.."},
	} {
		if _, err := d.Put(t.Context(), k, strings.NewReader("x"), 6); err == nil {
			t.Errorf("%q was stored", k)
		}
		if _, err := d.Open(t.Context(), k); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q opens: %v", k, err)
		}
		if err := d.Delete(t.Context(), k); err == nil {
			t.Errorf("%q was deleted", k)
		}
	}
	for _, dir := range []string{"", "relative", filepath.Join(d.dir, "secret"), filepath.Join(d.dir, "missing")} {
		if _, err := NewDisk(dir, 0); err == nil {
			t.Errorf("%q is a store", dir)
		}
	}
}

// Nothing leads out of the directory, not even a link in it.
func TestLinks(t *testing.T) {
	t.Parallel()
	d, k := disk(t), Key{"acme", "01JHKZ0000000000000000AB01"}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, k.ID), []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Mkdir(filepath.Join(d.dir, "acme"), 0o700), os.Symlink(outside, filepath.Join(d.dir, "acme", "01"))); err != nil {
		t.Fatal(err)
	}
	if f, err := d.Open(t.Context(), k); err == nil {
		t.Errorf("a file outside opens, with %d bytes", f.Size())
	}
	if _, err := d.Put(t.Context(), k, strings.NewReader("x"), 6); err == nil {
		t.Error("a file was stored outside")
	}
	_ = d.Delete(t.Context(), k)
	if b, _ := os.ReadFile(filepath.Join(outside, k.ID)); string(b) != "hunter2" { //nolint:gosec // it's this test's
		t.Errorf("the file outside is %q now", b)
	}
}

func TestEach(t *testing.T) {
	t.Parallel()
	d := disk(t)
	old, fresh := Key{"acme", "01JHKZ0000000000000000AB01"}, Key{"acme", "01JHKZ0000000000000000AB02"}
	for _, k := range []Key{old, fresh} {
		if _, err := d.Put(t.Context(), k, strings.NewReader("x"), 6); err != nil {
			t.Fatal(err)
		}
	}
	path, _ := d.path(old)
	path = filepath.Join(d.dir, path)
	unfinished, foreign := filepath.Join(filepath.Dir(path), "tmp-1"), filepath.Join(d.dir, "lost+found")
	for _, p := range []string{unfinished, foreign} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{path, unfinished, foreign} {
		if err := os.Chtimes(p, time.Time{}, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	var got []Key
	if err := d.Each(t.Context(), time.Now().Add(-time.Minute), func(k Key) error { got = append(got, k); return d.Delete(t.Context(), k) }); err != nil || !slices.Equal(got, []Key{old}) {
		t.Errorf("the old ones are %v, %v", got, err)
	}
	if _, err := os.Stat(unfinished); err == nil {
		t.Error("an unfinished file is still there")
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Error("somebody else's file is gone")
	}
	stop := errors.New("stop")
	if err := d.Each(t.Context(), time.Now().Add(time.Minute), func(Key) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("it doesn't stop: %v", err)
	}
}

// Whoever reads sees one file or the other.
func TestReplacing(t *testing.T) {
	t.Parallel()
	d, k := disk(t), Key{"acme", "01JHKZ0000000000000000AB01"}
	versions := []string{strings.Repeat("a", 100_000), strings.Repeat("b", 70_000)}
	var wg sync.WaitGroup
	for _, v := range versions {
		wg.Go(func() {
			for range 50 {
				if _, err := d.Put(t.Context(), k, strings.NewReader(v), 1<<20); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for range 200 {
		if s := text(t, d, k); s != ErrNotFound.Error() && !slices.Contains(versions, s) {
			t.Fatalf("it's neither: %d bytes", len(s))
		}
	}
	wg.Wait()
}
