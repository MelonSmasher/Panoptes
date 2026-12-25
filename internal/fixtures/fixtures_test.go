package fixtures

import (
	"encoding/json"
	"io/fs"
	"path"
	"strings"
	"testing"
)

type manifest struct {
	Fixtures []struct {
		Path   string `json:"path"`
		Source string `json:"source"`
	} `json:"fixtures"`
}

// Each lane's directory has a MANIFEST.json that lists every fixture in it, with its
// provenance, and lists nothing that doesn't exist.
func TestManifestsCoverEveryFixture(t *testing.T) {
	t.Parallel()
	dirs, err := fs.ReadDir(FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		t.Run(dir.Name(), func(t *testing.T) {
			t.Parallel()
			checkManifest(t, dir.Name())
		})
	}
}

func checkManifest(t *testing.T, dir string) {
	raw, err := Read(path.Join(dir, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("MANIFEST.json: %v", err)
	}
	listed := map[string]bool{}
	for _, f := range m.Fixtures {
		switch f.Source {
		case "synthetic", "public", "anonymized":
		default:
			t.Errorf("%s: source %q must be synthetic, public or anonymized", f.Path, f.Source)
		}
		listed[f.Path] = true
	}
	sub, err := fs.Sub(FS(), dir)
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "MANIFEST.json" || strings.HasSuffix(p, ".md") {
			return err
		}
		if !listed[p] {
			t.Errorf("%s is not in %s/MANIFEST.json", p, dir)
		}
		delete(listed, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for p := range listed {
		t.Errorf("%s/MANIFEST.json lists %s, which does not exist", dir, p)
	}
}
