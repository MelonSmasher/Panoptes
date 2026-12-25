package api

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// site serves the files of the web UI, which "pnpm build" makes.
type site struct {
	files fs.FS
	index []byte
}

func newSite(files fs.FS) (*site, error) {
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		return nil, fmt.Errorf("api: the web UI: %w", err)
	}
	return &site{files, index}, nil
}

// ServeHTTP serves a file, or the page itself for a path that only the page knows.
func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	asset := strings.HasPrefix(name+"/", "assets/")
	info, err := fs.Stat(s.files, name)
	switch {
	case err == nil && info.Mode().IsRegular() && name != "index.html":
		cache := "no-cache"
		if asset {
			// Their names have a hash in them, so what's in one never changes.
			cache = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cache)
		http.ServeFileFS(w, r, s.files, name) //nolint:gosec // an fs.FS takes no path that leads out of it
	case asset:
		// Whoever has an old page open has to find out, and not get the page for a script.
		http.NotFound(w, r)
	case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrInvalid):
		http.Error(w, "the file can't be read", http.StatusInternalServerError)
	default:
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(s.index)
	}
}
