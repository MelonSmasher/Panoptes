//go:build integration

package api

import (
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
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

// The software and the web technologies of a device have their logos on its page, in the results and beside the values to narrow them down.
func TestIntegrationLogosOfSoftware(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"nginx.png", "jquery.png", "acme.png"} {
		if err := os.WriteFile(filepath.Join(dir, name), pngOf(t, 16), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	x := newIndex(t)
	f := newFixture(t, withIndex(x), func(c *Config) {
		var err error
		if c.Logos, err = readLogos(dir, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	})
	f.networks()
	f.device("acme", "web", "active")
	f.bind("acme", "web", "lan", "192.0.2.44", noon.Add(-time.Hour), "", time.Time{})
	raw, err := proto.Marshal(&enrichv1.Service{Port: 443, Protocol: "http", Product: "nginx", Transport: enrichv1.Transport_TRANSPORT_TCP, Http: &enrichv1.Http{Components: []*enrichv1.HttpComponent{
		{Name: "PHP", Categories: []string{"Programming languages"}}, {Name: "jQuery", Categories: []string{"JavaScript libraries"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.44', 'tcp', 443, 1, 'web', 'http', 'nginx', $1, 'w', now(), now(), now())`, raw)
	x.store(searchable("acme", "web", 0, func(d *indexer.Device) {
		d.Vendors = []string{"Acme"}
		d.Services = []indexer.Service{
			{Port: 443, Transport: "tcp", Protocol: "http", Source: "active", Product: "nginx", FirstSeen: noon, LastSeen: noon, HTTP: &indexer.HTTP{Components: []string{"PHP", "jQuery"}, Categories: []string{"JavaScript libraries", "Programming languages"}}},
			{Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", Product: "Dropbear sshd", FirstSeen: noon, LastSeen: noon},
		}
	}))
	b := f.as("acme-member")
	d, err := b.device("web")
	if err != nil || len(d.GetServices()) != 1 {
		t.Fatalf("%v: %v", d.GetServices(), err)
	}
	var made []string
	for _, one := range d.GetServices()[0].GetTechnologies() {
		made = append(made, one.GetName()+", "+one.GetKind()+", "+one.GetLogo())
	}
	if want := []string{"PHP, Programming languages, ", "jQuery, JavaScript libraries, jquery"}; d.GetServices()[0].GetLogo() != "nginx" || !slices.Equal(made, want) {
		t.Errorf("the page has the logo %q, and %q, want %q", d.GetServices()[0].GetLogo(), made, want)
	}
	resp, ids := b.find(&apiv1.SearchRequest{Facets: []*apiv1.FacetRequest{{Filter: "product", Size: 5}, {Filter: "http.component", Size: 5}, {Filter: "vendor", Size: 5}}})
	if ids != "web" {
		t.Fatalf("the search finds %q", ids)
	}
	logos := map[string]string{}
	for _, facet := range resp.GetFacets() {
		for _, one := range facet.GetBuckets() {
			logos[facet.GetFilter()+" "+one.GetValue()] = one.GetLogo()
		}
	}
	// A vendor has none there: that isn't what was asked for.
	if want := map[string]string{"product nginx": "nginx", "product Dropbear sshd": "", "http.component jQuery": "jquery", "http.component PHP": "", "vendor Acme": ""}; !maps.Equal(logos, want) {
		t.Errorf("the values have the logos %v, want %v", logos, want)
	}
	for _, one := range resp.GetHits()[0].GetServices() {
		if want := map[uint32]string{443: "nginx"}[one.GetService().GetPort()]; one.GetService().GetLogo() != want || len(one.GetService().GetTechnologies()) != 0 {
			t.Errorf("in a result, port %d has the logo %q, and %v", one.GetService().GetPort(), one.GetService().GetLogo(), one.GetService().GetTechnologies())
		}
	}
}
