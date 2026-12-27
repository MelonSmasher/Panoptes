package keepaway

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishRestore(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"first rename", "second rename", "interrupted", "success"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := File{Dir: t.TempDir()}
			old := filepath.Join(f.Dir, "old.limits")
			fresh := filepath.Join(f.Dir, "fresh.limits")
			if err := os.WriteFile(old, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			failed := errors.New("disk failed after rename")
			publish := func() error {
				if err := os.WriteFile(fresh, []byte("new"), 0600); err != nil {
					return err
				}
				if mode == "first rename" {
					return failed
				}
				if err := os.WriteFile(old, []byte("updated"), 0600); err != nil {
					return err
				}
				if mode == "second rename" {
					return failed
				}
				if mode == "interrupted" {
					panic("interrupt")
				}
				return nil
			}
			func() {
				if mode == "interrupted" {
					defer func() {
						if recover() != "interrupt" {
							t.Fatal("did not interrupt publication")
						}
					}()
				}
				err := f.PublishRestore([]string{"fresh", "old"}, "replay", publish)
				if mode == "success" && err != nil || mode != "success" && !errors.Is(err, failed) {
					t.Fatalf("publish: %v", err)
				}
			}()
			if mode == "success" {
				if err := f.acknowledge(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(f.undoName()); (mode == "interrupted") != (err == nil) {
				t.Fatalf("unexpected undo record: %v", err)
			}
			for range 2 {
				if err := f.RecoverRestore(); err != nil {
					t.Fatal(err)
				}
			}
			a, err := os.ReadFile(old)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(fresh)
			if mode == "success" {
				if string(a) != "updated" || string(b) != "new" || err != nil {
					t.Fatal("committed files lost")
				}
			} else if string(a) != "original" || !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("failed publication left a local file")
			}
		})
	}
}

func TestRestoreRecoveryRetainsUndoOnFailure(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	path := filepath.Join(f.Dir, "blocked.limits")
	if err := os.WriteFile(f.undoName(), []byte(`{"replay":"test","before":{"blocked":null}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	stop := filepath.Join(path, "stop")
	if err := os.WriteFile(stop, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.RecoverRestore(); err == nil {
		t.Fatal("incomplete rollback accepted")
	}
	if err := os.Remove(stop); err != nil {
		t.Fatal(err)
	}
	if err := f.RecoverRestore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("missing recovery on retry")
	}
}
