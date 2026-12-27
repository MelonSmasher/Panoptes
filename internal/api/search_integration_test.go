//go:build integration

package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// index is a search index of the test's own.
type index struct {
	t    *testing.T
	os   *opensearch.Client
	name string
}

func newIndex(t *testing.T) *index {
	t.Helper()
	url := os.Getenv("PANOPTES_TEST_OS")
	if url == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	prefix := os.Getenv("PANOPTES_TEST_PREFIX")
	if prefix == "" {
		prefix = "panoptes_test"
	}
	client, err := opensearch.New(opensearch.Config{URLs: []string{url}})
	if err != nil {
		t.Fatal(err)
	}
	x := &index{t, client, strings.ToLower(prefix + "_api_" + rand.Text())}
	body := hostindex.Index(query.Default(), indexer.Phase)
	settings := body["settings"].(hostindex.Object)
	settings["index.number_of_shards"], settings["index.number_of_replicas"] = 1, 0
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := client.Do(ctx, http.MethodDelete, "/"+x.name, nil, nil); err != nil {
			t.Errorf("removing the test's index: %v", err)
		}
	})
	if err := client.Do(t.Context(), http.MethodPut, "/"+x.name, body, nil); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *index) store(devices ...indexer.Device) {
	x.t.Helper()
	var writes []opensearch.Write
	for _, d := range devices {
		doc, err := json.Marshal(indexer.Project(d))
		if err != nil {
			x.t.Fatal(err)
		}
		writes = append(writes, opensearch.Write{Index: x.name, ID: d.OrgID + "." + d.DeviceID, Version: max(d.Version, 1), Doc: doc})
	}
	for i, err := range x.os.Bulk(x.t.Context(), writes) {
		if err != nil {
			x.t.Fatalf("%s: %v", writes[i].ID, err)
		}
	}
	if err := x.os.Do(x.t.Context(), http.MethodPost, "/"+x.name+"/_refresh", nil, nil); err != nil {
		x.t.Fatal(err)
	}
}

func withIndex(x *index) func(*Config) {
	return func(cfg *Config) { cfg.Search, cfg.Index = x.os, x.name }
}

var (
	noon = newClock().now()
	lan  = indexer.Ref{ID: "lan", Name: "LAN"}
	lab  = indexer.Ref{ID: "lab", Name: "Lab"}
)

func searchable(org, id string, ago time.Duration, edit func(*indexer.Device)) indexer.Device {
	d := indexer.Device{State: indexer.State{Key: indexer.Key{OrgID: org, DeviceID: id}, Version: 1}, FirstSeen: noon.Add(-1000 * time.Hour), LastSeen: noon.Add(-ago)}
	if edit != nil {
		edit(&d)
	}
	return d
}

func has(space indexer.Ref, ip string, open bool) indexer.Binding {
	return indexer.Binding{Space: space, IP: netip.MustParseAddr(ip), Open: open}
}

func (b *browser) search() apiv1connect.SearchServiceClient {
	return apiv1connect.NewSearchServiceClient(b, b.f.web.URL)
}

// find returns the IDs of the devices on a page.
func (b *browser) find(req *apiv1.SearchRequest) (*apiv1.SearchResponse, string) {
	b.f.t.Helper()
	resp, err := b.search().Search(b.f.t.Context(), connect.NewRequest(req))
	if err != nil {
		b.f.t.Fatalf("%s: %v", req.GetQuery(), err)
	}
	var ids []string
	for _, h := range resp.Msg.GetHits() {
		ids = append(ids, h.GetDeviceId())
	}
	return resp.Msg, strings.Join(ids, " ")
}

func TestIntegrationSearch(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	service := func(port int, name, data string) indexer.Service {
		return indexer.Service{Port: port, Transport: "tcp", Protocol: "mdns", Source: "passive", Data: data, MDNS: &indexer.MDNS{Service: "_http._tcp", Name: name}, LastSeen: noon}
	}
	x.store(
		searchable("acme", "printer", time.Hour, func(d *indexer.Device) {
			d.MACs, d.Vendors, d.Tags, d.Site = []string{"00:00:5e:00:53:01"}, []string{"Example Printers"}, []string{"iot"}, &indexer.Ref{ID: "hq", Name: "HQ"}
			d.ProbableVendors = []string{"Example Networks"}
			d.Names = []indexer.Name{{Name: "printer.local", Source: "mdns"}, {Name: "Front desk", Source: "user"}}
			d.Bindings = []indexer.Binding{has(lan, "192.0.2.5", true), has(lab, "198.51.100.5", true)}
			d.Services = []indexer.Service{
				service(80, "a", "first"), service(81, "b", "🦀 <em>Printer</em> status: printer ready"), service(82, "c", "third"),
				service(83, "d", "fourth"), service(84, "e", "fifth"), service(631, "f", "printer"),
			}
		}),
		searchable("acme", "phone", time.Minute, func(d *indexer.Device) { d.Randomized = true }),
		searchable("acme", "ghost", time.Hour, func(d *indexer.Device) { d.Provisional = true }),
		searchable("acme", "old", 45*24*time.Hour, func(d *indexer.Device) {
			d.Stale, d.Bindings = true, []indexer.Binding{has(lan, "192.0.2.9", false)}
		}),
	)
	b := f.as("acme-member")

	// The last seen first, and then by ID.
	resp, ids := b.find(&apiv1.SearchRequest{})
	if ids != "phone ghost printer" || resp.GetDevices() != 3 || resp.GetLastPage() != 1 {
		t.Errorf("everything: %s, %d devices, last page %d", ids, resp.GetDevices(), resp.GetLastPage())
	}
	if _, ids := b.find(&apiv1.SearchRequest{Query: "status:stale"}); ids != "old" {
		t.Errorf("stale devices: %s", ids)
	}

	resp, _ = b.find(&apiv1.SearchRequest{Query: "printer net:198.51.100.0/24"})
	if len(resp.GetHits()) != 1 {
		t.Fatalf("%d devices", len(resp.GetHits()))
	}
	got := resp.GetHits()[0]
	seen := func(s *apiv1.HitService) string {
		var marks []string
		for _, m := range s.GetMarks() {
			marks = append(marks, fmt.Sprint(m.GetStart(), "-", m.GetEnd()))
		}
		return fmt.Sprint(s.GetService().GetPort(), " ", s.GetMatched(), " ", strings.Join(marks, ","))
	}
	var services []string
	for _, s := range got.GetServices() {
		services = append(services, seen(s))
	}
	if diff := cmp.Diff([]string{"81 true 7-14,28-35", "631 true 0-7", "80 false ", "82 false "}, services); diff != "" {
		t.Errorf("the services (-want +got):\n%s", diff)
	}
	want := &apiv1.Hit{
		DeviceId: "printer", Name: "Front desk", Status: apiv1.Status_STATUS_ACTIVE, Site: &apiv1.Named{Id: "hq", Name: "HQ"},
		Vendors: []string{"Example Printers"}, ProbableVendors: []string{"Example Networks"}, Macs: []string{"00:00:5e:00:53:01"}, Tags: []string{"iot"},
		FirstSeenAt: timestamppb.New(noon.Add(-1000 * time.Hour)), LastSeenAt: timestamppb.New(noon.Add(-time.Hour)),
		Addresses: []*apiv1.HitAddress{
			{Ip: "198.51.100.5", AddressSpace: &apiv1.Named{Id: "lab", Name: "Lab"}, Matched: true},
			{Ip: "192.0.2.5", AddressSpace: &apiv1.Named{Id: "lan", Name: "LAN"}},
		},
		AddressCount: 2, Services: got.GetServices(), ServiceCount: 6,
		FoundWords: []*apiv1.FoundWord{{Place: apiv1.FoundWord_PLACE_NAME, Text: "printer.local", Mark: textRange(0, 7)}}, // its other name
	}
	for _, port := range []uint32{80, 81, 82, 83, 84, 631} {
		want.OpenPorts = append(want.OpenPorts, &apiv1.OpenPort{Port: port, Transport: "tcp", Matched: port == 81 || port == 631, Heard: true})
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("the hit (-want +got):\n%s", diff)
	}
}

func TestIntegrationSearchPages(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	var devices []indexer.Device
	for i := range 25 {
		// All seen at the same moment, so only the ID puts them in an order.
		devices = append(devices, searchable("acme", fmt.Sprintf("d%02d", i), 0, nil))
	}
	x.store(devices...)
	b := f.as("acme-member")
	var all []string
	for page := range uint32(3) {
		resp, ids := b.find(&apiv1.SearchRequest{Page: page + 1, PageSize: 10})
		if resp.GetLastPage() != 3 || resp.GetDevices() != 25 {
			t.Errorf("page %d of %d, %d devices", page+1, resp.GetLastPage(), resp.GetDevices())
		}
		all = append(all, strings.Fields(ids)...)
	}
	for i, id := range all {
		if id != devices[i].DeviceID {
			t.Fatalf("the pages have %v", all)
		}
	}
	if len(all) != 25 {
		t.Errorf("the pages have %d devices", len(all))
	}
	for _, page := range []uint32{4, 1000, 1001, 1 << 31} {
		if resp, ids := b.find(&apiv1.SearchRequest{Page: page, PageSize: 10}); ids != "" || resp.GetDevices() != 25 {
			t.Errorf("page %d has %q, of %d devices", page, ids, resp.GetDevices())
		}
	}
	if _, ids := b.find(&apiv1.SearchRequest{}); len(strings.Fields(ids)) != defaultPageSize {
		t.Errorf("a page has %d devices if nobody says", len(strings.Fields(ids)))
	}
	_, err := b.search().Search(t.Context(), connect.NewRequest(&apiv1.SearchRequest{PageSize: 101}))
	wantCode(t, err, connect.CodeInvalidArgument, "a page of 101")
}

func TestIntegrationCountAndFacets(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	vendor := func(name string) func(*indexer.Device) {
		return func(d *indexer.Device) { d.Vendors = []string{name}; d.Tags = []string{"x"} }
	}
	x.store(
		searchable("acme", "a", 0, vendor("Acme")), searchable("acme", "b", 0, vendor("Acme")), searchable("acme", "c", 0, vendor("Example")),
		searchable("other", "d", 0, vendor("Secret Corp")),
	)
	b := f.as("acme-member")
	count := func(req *apiv1.CountRequest) (*apiv1.CountResponse, error) {
		resp, err := b.search().Count(t.Context(), connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	got, err := count(&apiv1.CountRequest{Query: "tag:x", Facets: []*apiv1.FacetRequest{{Filter: "vendor", Size: 5}, {Filter: "status", Size: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []*apiv1.Facet{
		{Filter: "vendor", Buckets: []*apiv1.Facet_Bucket{{Value: "Acme", Devices: 2}, {Value: "Example", Devices: 1}}},
		{Filter: "status", Buckets: []*apiv1.Facet_Bucket{{Value: "active", Devices: 3}}},
	}
	if diff := cmp.Diff(want, got.GetFacets(), protocmp.Transform()); diff != "" || got.GetDevices() != 3 {
		t.Errorf("%d devices, and the facets (-want +got):\n%s", got.GetDevices(), diff)
	}

	// A query with a mistake is an answer. One that asks for the wrong facets isn't.
	got, err = count(&apiv1.CountRequest{Query: "port:x", Facets: []*apiv1.FacetRequest{{Filter: "vendor", Size: 5}}})
	if err != nil || len(got.GetQuery().GetErrors()) != 1 || got.GetDevices() != 0 || got.GetFacets() != nil {
		t.Errorf("a query with a mistake: %v, %v", got, err)
	}
	refused := map[string][]*apiv1.FacetRequest{
		"one that doesn't exist":   {{Filter: "nope", Size: 5}},
		"one that's only a filter": {{Filter: "net", Size: 5}},
		"no size":                  {{Filter: "vendor"}},
		"a huge size":              {{Filter: "vendor", Size: 1001}},
		"the same one twice":       {{Filter: "vendor", Size: 5}, {Filter: "vendor", Size: 6}},
		"a list in one name":       {{Filter: "vendor,port", Size: 5}},
		"no name":                  {{Size: 5}},
		"too many":                 make([]*apiv1.FacetRequest, 21),
	}
	// Those that aren't available yet, as long as there are any.
	for _, f := range query.Default().Fields(indexer.Phase + 1) {
		if f.Phase > indexer.Phase && f.CanFacet() {
			refused[f.Name+", from a later phase"] = []*apiv1.FacetRequest{{Filter: f.Name, Size: 5}}
		}
	}
	for what, facets := range refused {
		_, err := count(&apiv1.CountRequest{Facets: facets})
		wantCode(t, err, connect.CodeInvalidArgument, what)
	}
}

func TestIntegrationOnlyHolder(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.switches()
	holds := func(bindings ...indexer.Binding) func(*indexer.Device) {
		return func(d *indexer.Device) { d.Bindings, d.Stale = bindings, !bindings[0].Open }
	}
	x.store(
		searchable("acme", "now", 0, holds(has(lan, "192.0.2.1", true))),
		searchable("acme", "before", 0, holds(has(lan, "192.0.2.1", false), has(lab, "192.0.2.2", false))),
		searchable("acme", "a", 0, holds(has(lan, "192.0.2.3", true))),
		searchable("acme", "b", 0, holds(has(lab, "192.0.2.3", true))),
		searchable("other", "theirs", 0, holds(has(lan, "192.0.2.4", true), has(lab, "192.0.2.2", true))),
	)
	b := f.as("acme-member")
	for text, want := range map[string]string{
		"192.0.2.1":    "now",    // whoever has it goes before whoever had it
		"192.0.2.2":    "before", // not the other organization's
		"192.0.2.3":    "",       // two address spaces
		"192.0.2.4":    "",
		"192.0.2.99":   "",
		"ip:192.0.2.1": "", // that's a search
		"":             "",
	} {
		if resp, _ := b.find(&apiv1.SearchRequest{Query: text}); resp.GetOnlyHolderDeviceId() != want {
			t.Errorf("%q leads to %q, want %q", text, resp.GetOnlyHolderDeviceId(), want)
		}
	}
	// Where nobody is, it's the switch whose interface names the address, unless two do.
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at) VALUES ('acme', 'old', 'old', '192.0.2.7', 'hq', 'lan', now())`)
	f.exec(`INSERT INTO infrastructure_named_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'core', 'lan', '192.0.2.1', 1, 24), ('acme', 'core', 'lan', '192.0.2.2', 2, 24), ('acme', 'core', 'lan', '192.0.2.3', 3, 24), ('acme', 'core', 'lan', '198.51.100.18', 4, 29),
		('acme', 'core', 'lan', '198.51.100.19', 5, 29), ('acme', 'edge', 'lan', '198.51.100.19', 5, 29), ('acme', 'old', 'lan', '198.51.100.20', 1, 29), ('other', 'core', 'lan', '198.51.100.21', 1, 29)`)
	for text, want := range map[string]string{
		"198.51.100.18":    "core-dev",
		"192.0.2.2":        "core-dev", // somebody had it, and the switch says that it has it now
		"192.0.2.1":        "",         // somebody has it
		"192.0.2.3":        "",
		"198.51.100.19":    "", // two say so
		"198.51.100.20":    "", // it isn't in use any more
		"198.51.100.21":    "", // the other organization's
		"198.51.100.99":    "",
		"ip:198.51.100.18": "",
	} {
		if resp, _ := b.find(&apiv1.SearchRequest{Query: text}); resp.GetNamedByDeviceId() != want {
			t.Errorf("%q is named by %q, want %q", text, resp.GetNamedByDeviceId(), want)
		}
	}
	if resp, ids := b.find(&apiv1.SearchRequest{Query: "192.0.2.3"}); ids != "a b" || resp.GetDevices() != 2 {
		t.Errorf("an address that two have finds %s", ids)
	}
}

// Whatever somebody searches for, they only ever find what's in their own organization.
func TestIntegrationSearchStaysInTheOrganization(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	same := func(d *indexer.Device) {
		d.MACs, d.Vendors, d.Tags = []string{"00:00:5e:00:53:01"}, []string{d.OrgID + " vendor"}, []string{d.OrgID}
		d.Names = []indexer.Name{{Name: d.OrgID + ".local", Source: "mdns"}}
		d.Bindings = []indexer.Binding{has(lan, "192.0.2.1", true)}
		d.Services = []indexer.Service{{Port: 80, Protocol: "mdns", Data: "banner " + d.OrgID}}
	}
	x.store(searchable("acme", "same", 0, same), searchable("other", "same", 0, same), searchable("other", "extra", 0, same))
	b := f.as("acme-member")
	for _, text := range []string{
		"", "192.0.2.1", "00:00:5e:00:53:01", "banner", "banner OR port:80", "all:other OR all:acme", "-tag:acme OR tag:acme", "-tag:other",
		"net:0.0.0.0/0", "status:active,stale", "last_seen:>2000-01-01", "vendor:vendor", "aspace:LAN", "hostname:local", "org_id:other OR port:80", "all:other",
	} {
		resp, err := b.search().Search(t.Context(), connect.NewRequest(&apiv1.SearchRequest{
			Query: text, Facets: []*apiv1.FacetRequest{{Filter: "vendor", Size: 9}, {Filter: "tag", Size: 9}, {Filter: "port", Size: 9}, {Filter: "hostname", Size: 9}},
		}))
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if n := resp.Msg.GetDevices(); n > 1 {
			t.Errorf("%q finds %d devices", text, n)
		}
		for _, h := range resp.Msg.GetHits() {
			if h.GetTags()[0] != "acme" {
				t.Errorf("%q finds %v", text, h)
			}
		}
		for _, facet := range resp.Msg.GetFacets() {
			for _, bucket := range facet.GetBuckets() {
				if strings.Contains(bucket.GetValue(), "other") || bucket.GetDevices() > 1 {
					t.Errorf("%q counts %v", text, bucket)
				}
			}
		}
	}
	if _, ids := f.as("other-member").find(&apiv1.SearchRequest{Query: "banner"}); ids != "extra same" {
		t.Errorf("the other organization finds %q", ids)
	}
}

func TestIntegrationSearchWithoutAnIndex(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	missing := *x
	missing.name += "-missing"
	down, err := opensearch.New(opensearch.Config{URLs: []string{"http://127.0.0.1:9"}})
	if err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string]func(*Config){
		"none is set up": func(*Config) {}, "it's not built yet": withIndex(&missing), "it's down": func(cfg *Config) { cfg.Search = down },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, edit)
			f.organizations()
			b := f.as("acme-member")
			_, err := b.search().Search(t.Context(), connect.NewRequest(&apiv1.SearchRequest{Query: "192.0.2.1"}))
			wantCode(t, err, connect.CodeUnavailable, "searching")
			_, err = b.search().Count(t.Context(), connect.NewRequest(&apiv1.CountRequest{}))
			wantCode(t, err, connect.CodeUnavailable, "counting")
			// Only if it's meant to be like that, the web UI doesn't offer any search. Otherwise it says what's wrong.
			if off := call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSession().GetSearchOff(); off != (what == "none is set up") {
				t.Errorf("search is turned off: %v", off)
			}
			// These need none.
			if _, err := b.search().Parse(t.Context(), connect.NewRequest(&apiv1.ParseRequest{Query: "port:22"})); err != nil {
				t.Error(err)
			}
			if _, err := b.search().ListFilters(t.Context(), connect.NewRequest(&apiv1.ListFiltersRequest{})); err != nil {
				t.Error(err)
			}
		})
	}
}

// Known vulnerabilities belong to the service that has them, and what's suppressed is only found by
// asking for it.
func TestIntegrationSearchVulnerabilities(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	service := func(port int, vulns ...indexer.Vulnerability) indexer.Service {
		return indexer.Service{Port: port, Transport: "tcp", Protocol: "http", Source: "active", IP: "192.0.2.5", LastSeen: noon, Vulns: vulns}
	}
	exploited := indexer.Vulnerability{ID: "CVE-2024-0001", KEV: true, Severity: "critical", Confidence: "likely"}
	accepted := indexer.Vulnerability{ID: "CVE-2024-0002", Severity: "high", Confidence: "likely", Suppressed: true}
	possible := indexer.Vulnerability{ID: "CVE-2024-0003", Severity: "low", Confidence: "possible"}
	x.store(
		searchable("acme", "web", time.Minute, func(d *indexer.Device) {
			d.Services = []indexer.Service{service(80), service(443, accepted), service(8080, possible, exploited)}
		}),
		searchable("acme", "mail", 2*time.Minute, func(d *indexer.Device) { d.Services = []indexer.Service{service(25, possible)} }),
		searchable("acme", "accepted", 3*time.Minute, func(d *indexer.Device) { d.Services = []indexer.Service{service(80, accepted)} }),
		searchable("acme", "phone", 4*time.Minute, nil),
		searchable("globex", "theirs", time.Minute, func(d *indexer.Device) { d.Services = []indexer.Service{service(80, exploited)} }),
	)
	b := f.as("acme-member")
	for text, want := range map[string]string{
		"has_vuln:true": "web mail", "has_vuln:false": "accepted phone", "vuln.kev:true": "web", "vuln:CVE-2024-0003": "web mail",
		"port:8080 vuln:CVE-2024-0001": "web", "port:443 vuln:CVE-2024-0001": "", "vuln.kev:true vuln.severity:low": "",
		"vuln:CVE-2024-0002": "", "vuln:CVE-2024-0002 vuln.suppressed:true": "web accepted", "vuln.confidence:likely": "web",
	} {
		if resp, got := b.find(&apiv1.SearchRequest{Query: text}); got != want || len(resp.GetQuery().GetErrors()) > 0 {
			t.Errorf("%s finds %q, want %q; its mistakes are %v", text, got, want, resp.GetQuery().GetErrors())
		}
	}
	resp, _ := b.find(&apiv1.SearchRequest{Query: "vuln.kev:true"})
	if h := resp.GetHits()[0]; !h.GetHasVuln() || h.GetServices()[0].GetService().GetPort() != 8080 || !h.GetServices()[0].GetMatched() || h.GetServices()[1].GetMatched() {
		t.Errorf("the hit is %v", h)
	}
	ports := func(query string) map[string]string {
		out := map[string]string{}
		resp, _ := b.find(&apiv1.SearchRequest{Query: query})
		for _, h := range resp.GetHits() {
			out[h.GetDeviceId()] = portsOf(h)
		}
		return out
	}
	for query, want := range map[string]map[string]string{
		"":                       {"web": "80/tcp 443/tcp 8080/tcp exploited", "mail": "25/tcp", "accepted": "80/tcp", "phone": ""},
		"port:443,8080":          {"web": "443/tcp matched 80/tcp 8080/tcp matched exploited"},
		"vuln.kev:true":          {"web": "80/tcp 443/tcp 8080/tcp matched exploited"},
		"port:80 has_vuln:false": {"accepted": "80/tcp matched"},
		"-port:25 port:443":      {"web": "443/tcp matched 80/tcp 8080/tcp exploited"},
	} {
		got := ports(query)
		for id := range got { // the order is checked elsewhere
			words := strings.Fields(want[id])
			slices.Sort(words)
			have := strings.Fields(got[id])
			slices.Sort(have)
			if !slices.Equal(words, have) {
				t.Errorf("%s: the ports of %s are %q, want %q", query, id, got[id], want[id])
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s finds %d devices, want %d", query, len(got), len(want))
		}
	}
	if resp, _ := b.find(&apiv1.SearchRequest{Query: "vuln:CVE-2024-0002 vuln.suppressed:true"}); !resp.GetHits()[0].GetHasVuln() || resp.GetHits()[1].GetHasVuln() {
		t.Errorf("has_vuln is wrong in %v", resp.GetHits())
	}
	worst := map[string]string{}
	resp, _ = b.find(&apiv1.SearchRequest{Query: ""})
	for _, h := range resp.GetHits() {
		if w := h.GetWorstVulnerability(); w != nil {
			worst[h.GetDeviceId()] = fmt.Sprint(w.GetCveId(), " ", w.GetSeverity(), " ", w.GetExploited())
		}
	}
	if len(resp.GetHits()) != 4 || !maps.Equal(worst, map[string]string{"web": "CVE-2024-0001 critical true"}) {
		t.Errorf("the worst ones of %d devices are %v, and only web has one for sure", len(resp.GetHits()), worst)
	}

	// Every number in a report is what its query finds.
	report := call(t, b.search().Report, &apiv1.ReportRequest{Filters: []string{"vuln.severity", "vuln"}})
	var rows []string
	for _, row := range report.GetParts().GetRows() {
		for _, inner := range row.GetParts().GetRows() {
			rows = append(rows, fmt.Sprintf("%s %s %d", row.GetValue(), inner.GetValue(), inner.GetDevices()))
			if found, ids := b.find(&apiv1.SearchRequest{Query: inner.GetQuery()}); found.GetDevices() != inner.GetDevices() {
				t.Errorf("%s finds %q, and the report says %d", inner.GetQuery(), ids, inner.GetDevices())
			}
		}
	}
	if want := []string{"low CVE-2024-0003 2", "critical CVE-2024-0001 1"}; !slices.Equal(rows, want) {
		t.Errorf("the report has %q, want %q", rows, want)
	}
}
