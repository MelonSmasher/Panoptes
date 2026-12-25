//go:build integration

package api

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationLogos(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apple.png"), pngOf(t, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) {
		var err error
		if c.Logos, err = readLogos(dir, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	})
	f.networks()
	f.device("acme", "mac", "active")
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'mac', 'maker', 'Apple', 0.95, false, '', '', '[]')`)
	d, err := f.as("acme-member").device("mac")
	if err != nil || d.GetFacts().GetLogo() != "apple" {
		t.Errorf("the device has the logo %q: %v", d.GetFacts().GetLogo(), err)
	}
	get := func(b *browser, path, tag string) reply {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("If-None-Match", tag)
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return reply{resp.StatusCode, resp.Header, string(body)}
	}
	member := f.as("acme-member")
	good := get(member, "/api/v1/logos/apple", "")
	if good.status != http.StatusOK || good.body != string(pngOf(t, 16)) || good.header.Get("Content-Type") != "image/png" ||
		good.header.Get("X-Content-Type-Options") != "nosniff" || good.header.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'; sandbox" {
		t.Errorf("the logo: %d, %d bytes, %v", good.status, len(good.body), good.header)
	}
	if again := get(member, "/api/v1/logos/apple", good.header.Get("ETag")); again.status != http.StatusNotModified || again.body != "" {
		t.Errorf("the same logo again: %d, %d bytes", again.status, len(again.body))
	}
	for _, name := range []string{"windows", "apple.png", "..%2fapple"} {
		if none := get(member, "/api/v1/logos/"+name, ""); none.status != http.StatusNotFound || none.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d", name, none.status)
		}
	}
	gone := f.as("acme-member")
	if _, err := gone.session().SignOut(t.Context(), connect.NewRequest(&apiv1.SignOutRequest{})); err != nil {
		t.Fatal(err)
	}
	if left := get(gone, "/api/v1/logos/apple", ""); left.status != http.StatusUnauthorized {
		t.Errorf("somebody who isn't signed in: %d", left.status)
	}
}
