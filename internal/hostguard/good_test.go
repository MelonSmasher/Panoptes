package hostguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// An error means that nothing has changed. So the old text is kept before the new one takes its place.
func TestReplace(t *testing.T) {
	t.Parallel()
	const old, older, next = "old\n", "older\n", "new\n"
	for name, tt := range map[string]struct {
		kept    string // what was kept before, if anything
		inWay   string // a directory with that name is in the way of a file
		file    string // what's there afterwards, and what's kept
		keptNow string
	}{
		"the first time":          {file: next, keptNow: old},
		"another time":            {kept: older, file: next, keptNow: old},
		"it can't be kept":        {inWay: "c.toml.bak", file: old},
		"it can't be written":     {inWay: "c.toml"},
		"nor with something kept": {kept: older, inWay: "c.toml", keptNow: older},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "c.toml")
			for file, text := range map[string]string{path: old, path + ".bak": tt.kept} {
				if filepath.Base(file) == tt.inWay {
					if err := os.Mkdir(file, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if text != "" {
					if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			now := func(file string) string {
				b, err := os.ReadFile(file) //nolint:gosec // it's under the test's own directory
				if err != nil && !errors.Is(err, fs.ErrNotExist) && filepath.Base(file) != tt.inWay {
					t.Fatal(err)
				}
				return string(b)
			}
			back, err := Replace(path, old, next)
			if (err != nil) != (tt.inWay != "") {
				t.Fatalf("error %v", err)
			}
			if got, kept := now(path), now(path+".bak"); got != tt.file || kept != tt.keptNow {
				t.Errorf("the file has %q, and %q is kept; want %q and %q", got, kept, tt.file, tt.keptNow)
			}
			if err != nil {
				return
			}
			if err := back(); err != nil {
				t.Fatal(err)
			}
			if got, kept := now(path), now(path+".bak"); got != old || kept != tt.kept {
				t.Errorf("after going back, the file has %q, and %q is kept; want %q and %q", got, kept, old, tt.kept)
			}
		})
	}
}
