//go:build integration

package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

// reply is an HTTP answer that has been read.
type reply struct {
	status int
	header http.Header
	body   string
}

// download gets a file, or the answer that there's none. The error is that it broke off.
func (b *browser) download(query, format, per string) (reply, error) {
	b.f.t.Helper()
	at := b.f.web.URL + "/api/v1/export?" + url.Values{"q": {query}, "format": {format}, "per": {per}}.Encode()
	req, err := http.NewRequestWithContext(b.f.t.Context(), http.MethodGet, at, nil)
	if err != nil {
		b.f.t.Fatal(err)
	}
	resp, err := b.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header, string(body)}, err
}

func (b *browser) file(query, format, per string) string {
	b.f.t.Helper()
	got, err := b.download(query, format, per)
	name := got.header.Get("Content-Disposition")
	if err != nil || got.status != http.StatusOK || got.header.Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(name, `attachment; filename="panoptes-20`) || !strings.HasSuffix(name, "."+format+`"`) {
		b.f.t.Fatalf("%s as %s: %+v, %v", query, format, got, err)
	}
	return got.body
}

func TestIntegrationExport(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	page := func(s indexer.Service) indexer.Service {
		s.HTTP = &indexer.HTTP{Status: 200, Title: "=cmd|' /C calc'!A0", HTML: "<p>secret words</p>"}
		return s
	}
	ssh := indexer.Service{Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", IP: "192.0.2.7", Product: "OpenSSH", Version: "9.6", Data: "SSH-2.0-OpenSSH_9.6\r\n", FirstSeen: noon.Add(-time.Hour), LastSeen: noon}
	web := page(indexer.Service{PassedOn: true, Port: 80, Transport: "tcp", Protocol: "http", Source: "active", IP: "192.0.2.7", FirstSeen: noon.Add(-time.Hour), LastSeen: noon})
	x.store(
		searchable("acme", "nas", 0, func(d *indexer.Device) {
			d.Note = "secret words" // a note can only be searched for
			d.Names, d.Tags, d.Site = []indexer.Name{{Name: "nas", Source: "user"}, {Name: "@nas", Source: "mdns"}}, []string{"a", "b"}, &indexer.Ref{ID: "s-1", Name: "Main Street"}
			on := func(port string, runs *indexer.PortRuns) indexer.Location {
				return indexer.Location{Switch: indexer.SwitchPort{ID: "sw", Name: "core", Port: port}, Port: runs, Since: noon}
			}
			d.Locations = []indexer.Location{on("1", &indexer.PortRuns{Speed: 100, Duplex: "half", Description: "=Lab"}), on("2", &indexer.PortRuns{Speed: 1000, Duplex: "half"}), on("3", nil)}
			d.SNMP.StartedAt = noon.Add(-48 * time.Hour)
			d.Bindings, d.Services = []indexer.Binding{has(lan, "192.0.2.7", true), has(lab, "192.0.2.7", true)}, []indexer.Service{ssh, web}
		}),
		searchable("acme", "tv", time.Hour, func(d *indexer.Device) {
			d.Names, d.Vendors = []indexer.Name{{Name: "-1+1", Source: "mdns"}}, []string{"Example, Inc."}
		}),
		searchable("acme", "old", 1000*time.Hour, nil),
		searchable("other", "foreign", 0, func(d *indexer.Device) { d.Services = []indexer.Service{ssh} }),
	)
	at := func(d time.Duration) string { return noon.Add(-d).UTC().Format(time.RFC3339) }
	member := f.as("acme-member")

	rows := func(query, per string) [][]string {
		t.Helper()
		all, err := csv.NewReader(strings.NewReader(member.file(query, "csv", per))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	want := [][]string{
		deviceColumns,
		{"nas", "nas", "active", "Main Street", "192.0.2.7", "", "", "a, b", "22/tcp, 80/tcp", at(1000 * time.Hour), at(0), "", "", "", "nas", "100, 1000", "half", "'=Lab", at(48 * time.Hour)},
		{"tv", "'-1+1", "active", "", "", "", "Example, Inc.", "", "", at(1000 * time.Hour), at(time.Hour), "", "", "", "'-1+1", "", "", "", ""},
	}
	if got := rows("", "device"); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the devices are\n%q\nwant\n%q", got, want)
	}
	first := []string{"nas", "nas", "Main Street", "192.0.2.7", "22", "tcp", "ssh", "active", "OpenSSH", "9.6", "", "", "", "", "SSH-2.0-OpenSSH_9.6\n", at(time.Hour), at(0), "", "nas", ""}
	second := []string{"nas", "nas", "Main Street", "192.0.2.7", "80", "tcp", "http", "active", "", "", "200", "'=cmd|' /C calc'!A0", "", "", "", at(time.Hour), at(0), "", "nas", "yes"}
	if got, want := rows("hostname:nas", "service"), [][]string{serviceColumns, first, second}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("all services of a device are\n%q\nwant\n%q", got, want)
	}
	if got, want := rows("port:22", "service"), [][]string{serviceColumns, first}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the services with port 22 are\n%q\nwant\n%q", got, want)
	}
	if got := rows("port:23", "service"); len(got) != 1 {
		t.Errorf("a query that finds nothing has the rows %q", got)
	}

	var devices struct {
		Query   string             `json:"query"`
		More    bool               `json:"more"`
		Devices []indexer.Document `json:"devices"`
	}
	body := member.file("", "json", "")
	if err := json.Unmarshal([]byte(body), &devices); err != nil {
		t.Fatal(err)
	}
	if devices.Query != "last_seen:<30d" || devices.More || len(devices.Devices) != 2 || devices.Devices[0].DeviceID != "nas" || len(devices.Devices[0].Services) != 2 || strings.Contains(body, "secret words") {
		t.Errorf("the devices in JSON are %s", body)
	}
	var services struct {
		Services []exportedService `json:"services"`
	}
	if err := json.Unmarshal([]byte(member.file("port:80", "json", "service")), &services); err != nil {
		t.Fatal(err)
	}
	if s := services.Services; len(s) != 1 || s[0].DeviceID != "nas" || s[0].Service.Port != 80 || s[0].Service.HTTP == nil || !s[0].Service.PassedOn {
		t.Errorf("the services in JSON are %+v", s)
	}

	for what, tt := range map[string]struct {
		b                  *browser
		query, format, per string
		status             int
		says               string
	}{
		"signed out":    {f.browser(), "", "csv", "", http.StatusUnauthorized, "sign"},
		"another file":  {member, "", "xlsx", "", http.StatusBadRequest, "either csv or json"},
		"per something": {member, "", "csv", "site", http.StatusBadRequest, "per device or per service"},
		"a mistake":     {member, "port:x", "csv", "", http.StatusBadRequest, "port"},
	} {
		got, err := tt.b.download(tt.query, tt.format, tt.per)
		if err != nil || got.status != tt.status || !strings.Contains(got.body, tt.says) || got.header.Get("Content-Disposition") != "" {
			t.Errorf("%s: %+v, %v", what, got, err)
		}
	}

	for range exporting {
		f.srv.exports <- struct{}{}
	}
	f.srv.exportWait = 50 * time.Millisecond
	if got, _ := member.download("", "csv", ""); got.status != http.StatusTooManyRequests || !strings.Contains(got.body, "still running") {
		t.Errorf("while others are running: %+v", got)
	}
	// It begins by itself once one of them ends.
	f.srv.exportWait = time.Minute
	time.AfterFunc(200*time.Millisecond, func() { <-f.srv.exports })
	member.file("", "csv", "")
	for range exporting - 1 {
		<-f.srv.exports
	}
	if len(f.srv.exports) != 0 {
		t.Errorf("%d exports are still running", len(f.srv.exports))
	}
}

// A file per service has every service that matches, even from a device with as many as the index
// holds. If there are more, the file says so.
func TestIntegrationExportEveryService(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	const room = 4000
	have := map[string]int{"few": 2, "more": 101, "most": room, "over": room + 3}
	var devices []indexer.Device
	for id, n := range have {
		devices = append(devices, searchable("acme", id, 0, func(d *indexer.Device) {
			for port := range n {
				d.Services = append(d.Services, indexer.Service{Port: port + 1, Transport: "tcp", Source: "active", IP: "192.0.2.7", LastSeen: noon})
			}
			if n < room { // and one that doesn't match
				d.Services = append(d.Services, indexer.Service{Port: 9, Transport: "udp", Source: "passive", LastSeen: noon})
			}
		}))
	}
	x.store(devices...)
	member := f.as("acme-member")

	rows, err := csv.NewReader(strings.NewReader(member.file("source:active", "csv", "service"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Services []exportedService `json:"services"`
	}
	if err := json.Unmarshal([]byte(member.file("source:active", "json", "service")), &file); err != nil {
		t.Fatal(err)
	}
	for id, n := range have {
		inRows, inFile := map[string]bool{}, map[int]bool{}
		for _, r := range rows[1:] {
			if r[0] != id {
				continue
			}
			inRows[r[4]] = true
			if (r[slices.Index(serviceColumns, "incomplete")] == "yes") != (n > room) || r[5] != "tcp" {
				t.Fatalf("%s has the row %q", id, r)
			}
		}
		for _, s := range file.Services {
			if s.DeviceID != id {
				continue
			}
			inFile[s.Service.Port] = true
			if s.Incomplete != (n > room) {
				t.Fatalf("%s counts as incomplete: %v", id, s.Incomplete)
			}
		}
		if want := min(n, room); len(inRows) != want || len(inFile) != want {
			t.Errorf("of the %d services of %s, there are %d as CSV and %d as JSON; want %d", n, id, len(inRows), len(inFile), want)
		}
	}
	// A whole device says how many are missing.
	if body := member.file("source:active", "json", "device"); strings.Count(body, `"missing_services":`) != 1 || !strings.Contains(body, `"missing_services":3`) {
		t.Errorf("the devices say %d times that services are missing", strings.Count(body, `"missing_services":`))
	}
}

func TestIntegrationExportPages(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	const all = 2*exportPage + 10
	var devices []indexer.Device
	for i := range all {
		devices = append(devices, searchable("acme", fmt.Sprintf("d%04d", i), time.Duration(i/7)*time.Minute, nil)) // many at the same moment
	}
	x.store(devices...)
	for _, tt := range []struct {
		limit, want int
		more        bool
	}{{all + 1, all, false}, {all, all, false}, {all - 1, all - 1, true}, {2 * exportPage, 2 * exportPage, true}, {3, 3, true}} {
		f := newFixture(t, withIndex(x), func(c *Config) { c.ExportLimit = tt.limit })
		f.organizations()
		var got struct {
			More    bool `json:"more"`
			Devices []struct {
				ID string `json:"device_id"`
			} `json:"devices"`
		}
		if err := json.Unmarshal([]byte(f.as("acme-member").file("", "json", "")), &got); err != nil {
			t.Fatal(err)
		}
		if got.More != tt.more || len(got.Devices) != tt.want {
			t.Errorf("with a limit of %d, there are %d devices, and more: %v", tt.limit, len(got.Devices), got.More)
		}
		for i, d := range got.Devices {
			if want := fmt.Sprintf("d%04d", i); d.ID != want {
				t.Errorf("with a limit of %d, device %d is %s, want %s", tt.limit, i, d.ID, want)
				break
			}
		}
	}
}

// If the index fails in the middle, nobody takes what they have for the whole file.
func TestIntegrationExportBreaksOff(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	var devices []indexer.Device
	for i := range exportPage + 1 {
		devices = append(devices, searchable("acme", fmt.Sprintf("d%04d", i), 0, nil))
	}
	x.store(devices...)
	to, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		t.Fatal(err)
	}
	var pages, broken atomic.Int32
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(to) }}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_search" {
			if pages.Add(1) == broken.Load() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()
	client, err := opensearch.New(opensearch.Config{URLs: []string{front.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Search, c.Index = client, x.name })
	f.organizations()
	member := f.as("acme-member")
	breakAt := func(page int32) {
		pages.Store(0)
		broken.Store(page)
	}
	for _, format := range []string{"csv", "json"} {
		breakAt(2)
		if got, err := member.download("", format, ""); got.status != http.StatusOK || err == nil || got.body == "" {
			t.Errorf("the second page failed, but the %s file is complete: %d, %d bytes", format, got.status, len(got.body))
		}
		breakAt(1)
		if got, err := member.download("", format, ""); got.status != http.StatusInternalServerError || err != nil || got.header.Get("Content-Disposition") != "" {
			t.Errorf("the first page failed: %+v, %v", got, err)
		}
	}
	breakAt(0)
	member.file("", "csv", "")
	if len(f.srv.exports) != 0 {
		t.Errorf("%d exports are still running", len(f.srv.exports))
	}
}

func TestIntegrationExportWithoutAnIndex(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	if got, _ := f.as("acme-member").download("", "csv", ""); got.status != http.StatusServiceUnavailable || !strings.Contains(got.body, "no search index") {
		t.Errorf("without an index: %+v", got)
	}
}
