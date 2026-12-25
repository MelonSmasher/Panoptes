package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSite(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"index.html":           {Data: []byte("<title>Panoptes</title>")},
		"icon.svg":             {Data: []byte("<svg/>")},
		"theme.js":             {Data: []byte("theme")},
		"assets/main-abc.js":   {Data: []byte("script")},
		"assets/fonts/x-1.css": {Data: []byte("style")},
	}
	s, err := New(Config{Web: files, argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	const page, forever = "<title>Panoptes</title>", "public, max-age=31536000, immutable"
	for _, tt := range []struct {
		method, path string
		status       int
		body, cache  string
		kind         string
	}{
		{"GET", "/", 200, page, "no-cache", "text/html"},
		{"GET", "/index.html", 200, page, "no-cache", "text/html"},
		{"GET", "/device/01ABC/timeline", 200, page, "no-cache", "text/html"},
		{"GET", "/search?q=x", 200, page, "no-cache", "text/html"},
		{"GET", "/device/a.b", 200, page, "no-cache", "text/html"},
		{"GET", "/icon.svg", 200, "<svg/>", "no-cache", "image/svg+xml"},
		{"GET", "/theme.js", 200, "theme", "no-cache", "text/javascript"},
		{"GET", "/assets/main-abc.js", 200, "script", forever, "text/javascript"},
		{"GET", "/assets/fonts/x-1.css", 200, "style", forever, "text/css"},
		{"GET", "/assets/main-old.js", 404, "404 page not found", "", "text/plain"},
		{"GET", "/assets/", 404, "404 page not found", "", "text/plain"},
		{"GET", "/assets", 404, "404 page not found", "", "text/plain"},
		{"GET", "/../../etc/passwd", 307, "", "", ""},                            // to a clean path
		{"GET", "/%2e%2e/%2e%2e/etc/passwd", 200, page, "no-cache", "text/html"}, // there's no such file here
		{"HEAD", "/", 200, "", "no-cache", "text/html"},
		{"POST", "/", 405, "method not allowed", "", "text/plain"},
		{"GET", "/api/v1/nope", 404, "404 page not found", "", "text/plain"},
		{"PUT", "/api/v1/lookup/192.0.2.1", 404, "404 page not found", "", "text/plain"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), tt.method, "https://panoptes.example"+tt.path, nil))
		resp := w.Result()
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		what := tt.method + " " + tt.path
		if tt.status == 307 {
			if resp.StatusCode < 300 || resp.StatusCode > 399 || strings.Contains(resp.Header.Get("Location"), "..") {
				t.Errorf("%s: %d to %s", what, resp.StatusCode, resp.Header.Get("Location"))
			}
			continue
		}
		if resp.StatusCode != tt.status || strings.TrimSpace(string(raw)) != tt.body && tt.method != http.MethodHead {
			t.Errorf("%s: %d %q", what, resp.StatusCode, raw)
		}
		if got := resp.Header.Get("Cache-Control"); got != tt.cache {
			t.Errorf("%s: cached with %q", what, got)
		}
		if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, tt.kind) {
			t.Errorf("%s: it's %q", what, got)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Content-Security-Policy") != "frame-ancestors 'none'" || resp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
			t.Errorf("%s: the headers are %v", what, resp.Header)
		}
	}
	if _, err := New(Config{Web: fstest.MapFS{}, argon2: cheap}); err == nil {
		t.Error("a directory without the UI is fine")
	}
}

func TestWithoutASite(t *testing.T) {
	t.Parallel()
	s, err := New(Config{argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if w.Code != 404 {
		t.Errorf("there's a page: %d", w.Code)
	}
}
