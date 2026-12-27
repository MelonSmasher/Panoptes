//go:build integration

package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func TestIntegrationSitesOfAWebServer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	web, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: 200}, Ssl: &enrichv1.Ssl{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{"proxy", "pair", "was"} {
		f.device("acme", device, "active")
	}
	for ip, device := range map[string]string{"192.0.2.10": "proxy", "192.0.2.11": "proxy", "192.0.2.12": "pair", "192.0.2.13": "was"} {
		f.bind("acme", device, "lan", ip, noon.Add(-24*time.Hour), "", time.Time{})
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', $1, 'tcp', 443, 1, $2, 'http', $3, 'w-lan', $4, $4, $4)`, ip, device, web, noon)
	}
	site := func(ip, device, name string, status int, title string, like bool, gone any, generation int) {
		f.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_not_after, cert_for_another, like_address, first_seen, last_seen, asked_at, gone_at)
			VALUES ('acme', 'lan', $1, $2, 443, $3, $4, true, $5, $6, '', $7, false, $8, $9, $9, $9, $10)`, ip, name, device, generation, status, title, noon.Add(240*time.Hour), like, noon, gone)
	}
	site("192.0.2.10", "proxy", "wiki.example.com", 200, "Wiki", false, nil, 1)
	site("192.0.2.11", "proxy", "wiki.example.com", 200, "Wiki", false, nil, 1)
	site("192.0.2.12", "pair", "wiki.example.com", 200, "Wiki", false, nil, 1)
	site("192.0.2.13", "was", "wiki.example.com", 200, "Wiki", false, nil, 7) // somebody else's, before
	site("192.0.2.10", "proxy", "git.example.com", 502, "", false, nil, 1)
	site("192.0.2.11", "proxy", "git.example.com", 200, "Git", false, nil, 1)
	site("192.0.2.10", "proxy", "nas.example.com", 200, "NAS", true, nil, 1)
	site("192.0.2.10", "proxy", "old.example.com", 200, "Old", false, noon, 1)

	of := func(device string) (sites, names []string) {
		t.Helper()
		d, err := f.as("acme-member").device(device)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range d.GetServices() {
			for _, v := range s.GetFields() {
				if v.GetFilter() == "http.host" {
					names = append(names, s.GetIp()+" "+v.GetValue())
				}
			}
			for _, one := range s.GetSites() {
				var also []string
				for _, a := range one.GetAlsoAt() {
					also = append(also, strings.TrimSpace(a.GetIp()+" "+a.GetDevice().GetId()))
				}
				sites = append(sites, fmt.Sprint(s.GetIp(), " ", one.GetName(), " ", one.GetStatus(), " ", one.GetTitle(), " ", also))
			}
		}
		return sites, names
	}
	sites, names := of("proxy")
	if want := []string{"192.0.2.10 git.example.com 502  []", "192.0.2.10 wiki.example.com 200 Wiki [192.0.2.11 192.0.2.12 pair]", "192.0.2.11 git.example.com 200 Git []"}; !slices.Equal(sites, want) {
		t.Errorf("the sites are %q, want %q", sites, want)
	}
	if want := []string{"192.0.2.10 git.example.com", "192.0.2.10 wiki.example.com", "192.0.2.10 nas.example.com", "192.0.2.11 git.example.com", "192.0.2.11 wiki.example.com"}; !slices.Equal(names, want) {
		t.Errorf("it's found by %q, want %q", names, want)
	}
	if sites, _ := of("pair"); !slices.Equal(sites, []string{"192.0.2.12 wiki.example.com 200 Wiki [192.0.2.10 proxy 192.0.2.11 proxy]"}) {
		t.Errorf("the other of a pair has %q", sites)
	}
	if sites, names := of("was"); len(sites)+len(names) > 0 {
		t.Errorf("one that has the address of another has %q and %q", sites, names)
	}
}

// Whoever types the name of a site finds the proxy that has it. A script's key, and what's stored, go on finding what they did.
func TestIntegrationSearchForASite(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	web := func(sites ...string) func(*indexer.Device) {
		return func(d *indexer.Device) {
			d.Site = &indexer.Ref{ID: "hq", Name: "HQ"}
			d.Services = []indexer.Service{{Port: 443, Transport: "tcp", Protocol: "http", Source: "active", IP: "192.0.2.7", LastSeen: noon, HTTP: &indexer.HTTP{Status: 200, Host: sites}}, {Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", IP: "192.0.2.7", LastSeen: noon}}
		}
	}
	x.store(searchable("acme", "proxy", 0, web("staging.example.com", "wiki.example.com")), searchable("acme", "other", 0, web()))
	b := f.as("acme-member")
	for text, want := range map[string]string{
		"wiki": "proxy", "wiki.example.com": "proxy", "example.com": "proxy", "-wiki": "other", "port:443 wiki": "proxy", "port:22 wiki": "", "port:443 -staging": "other", "service.text:wiki": "",
		"wiki staging example.com http": "", "wiki staging": "proxy", "http.host:wiki.example.com": "proxy",
	} {
		resp, ids := b.find(&apiv1.SearchRequest{Query: text})
		if ids != want || strings.Contains(resp.GetQuery().GetNormalized(), "http.host") != strings.Contains(text, "http.host") {
			t.Errorf("%s finds %q, written out as %s", text, ids, resp.GetQuery().GetNormalized())
		}
		// The breakdown of the same search counts the same devices.
		if report := call(t, b.search().Report, &apiv1.ReportRequest{Query: text, Filters: []string{"site"}}); report.GetDevices() != uint64(len(resp.GetHits())) {
			t.Errorf("%s finds %d devices, and its breakdown %d", text, len(resp.GetHits()), report.GetDevices())
		}
	}
	_, key := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Name: "script"})
	if got := f.script(key, "search", url.Values{"q": {"wiki"}}); got.status != http.StatusOK || got.ids() != "" {
		t.Errorf("a script finds %d %s", got.status, got.ids())
	}
}
