//go:build integration

package api

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	gocmp "github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func TestIntegrationReport(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	at := func(site string, ago time.Duration, ports ...int) func(*indexer.Device) {
		return func(d *indexer.Device) {
			d.Site, d.FirstSeen = &indexer.Ref{ID: strings.ToLower(site), Name: site}, noon.Add(-ago)
			for _, p := range ports {
				d.Services = append(d.Services, indexer.Service{Port: p, Transport: "tcp", Protocol: map[bool]string{true: "ssh", false: "http"}[p == 22], Source: "passive"})
			}
		}
	}
	x.store(
		searchable("acme", "a", 0, at("Main Street", 300*time.Hour, 22, 80)), searchable("acme", "b", 0, at("Main Street", 30*time.Hour, 80)),
		searchable("acme", "c", 0, at("Annex", 3*time.Hour, 22, 8080)), searchable("acme", "d", 0, nil),
		searchable("other", "e", 0, at("Secret", time.Hour, 23)),
	)
	b := f.as("acme-member").search()
	row := func(value string, devices uint64, query string, parts *apiv1.ReportPart) *apiv1.ReportPart_Row {
		return &apiv1.ReportPart_Row{Value: value, Devices: devices, Query: query, Parts: parts}
	}
	part := func(filter string, more bool, rows ...*apiv1.ReportPart_Row) *apiv1.ReportPart {
		return &apiv1.ReportPart{Filter: filter, Rows: rows, More: more}
	}
	main, annex := `last_seen:<30d site:"Main Street"`, `last_seen:<30d site:Annex`
	got := call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"site", "port"}})
	want := part("site", false,
		row("Main Street", 2, main, part("port", false, row("80", 2, main+" port:80", nil), row("22", 1, main+" port:22", nil))),
		row("Annex", 1, annex, part("port", false, row("22", 1, annex+" port:22", nil), row("8080", 1, annex+" port:8080", nil))),
	)
	if diff := gocmp.Diff(want, got.GetParts(), protocmp.Transform()); diff != "" || got.GetDevices() != 4 {
		t.Errorf("%d devices, and the report (-want +got):\n%s", got.GetDevices(), diff)
	}

	// It's the service on the port that speaks the protocol, and not another one of the device.
	got = call(t, b.Report, &apiv1.ReportRequest{Query: "protocol:ssh", Filters: []string{"port"}, Size: 1})
	if diff := gocmp.Diff(part("port", false, row("22", 2, "protocol:ssh last_seen:<30d port:22", nil)), got.GetParts(), protocmp.Transform()); diff != "" {
		t.Errorf("the ports of SSH (-want +got):\n%s", diff)
	}
	if got := call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"port"}, Size: 1}).GetParts(); !got.GetMore() || len(got.GetRows()) != 1 {
		t.Errorf("one port of several: %v", got)
	}

	// Times come in stretches, and each device is in one of them.
	got = call(t, b.Report, &apiv1.ReportRequest{Query: `site:Annex,"Main Street"`, Filters: []string{"first_seen", "site"}, Size: 5})
	total := uint64(0)
	for _, r := range got.GetParts().GetRows() {
		total += r.GetDevices()
		if n := call(t, b.Count, &apiv1.CountRequest{Query: r.GetQuery()}).GetDevices(); n != r.GetDevices() {
			t.Errorf("%s finds %d devices, and the report says %d", r.GetQuery(), n, r.GetDevices())
		}
		if (r.GetDevices() > 0) != (r.GetParts() != nil) {
			t.Errorf("a stretch with %d devices has the parts %v", r.GetDevices(), r.GetParts())
		}
	}
	if total != 3 {
		t.Errorf("the stretches have %d devices, want 3: %v", total, got.GetParts())
	}

	// A query with a mistake is an answer, and one that finds nothing too.
	if got := call(t, b.Report, &apiv1.ReportRequest{Query: "port:x", Filters: []string{"site"}}); len(got.GetQuery().GetErrors()) != 1 || got.GetParts() != nil {
		t.Errorf("a query with a mistake: %v", got)
	}
	if got := call(t, b.Report, &apiv1.ReportRequest{Query: "port:1", Filters: []string{"site", "port"}}); got.GetDevices() != 0 || got.GetParts() == nil || len(got.GetParts().GetRows()) != 0 {
		t.Errorf("a query that finds nothing: %v", got)
	}
	for what, r := range map[string]*apiv1.ReportRequest{
		"no filter":       {},
		"four of them":    {Filters: []string{"site", "port", "tag", "vendor"}},
		"one twice":       {Filters: []string{"site", "site"}},
		"one without any": {Filters: []string{"net"}},
		"too many values": {Filters: []string{"site"}, Size: 1001},
		"too many by two": {Filters: []string{"site", "port"}, Size: 51},
		"a huge number":   {Filters: []string{"site"}, Size: 1 << 31},
		"one that isn't":  {Filters: []string{"nope"}},
	} {
		_, err := b.Report(t.Context(), connect.NewRequest(r))
		wantCode(t, err, connect.CodeInvalidArgument, what)
	}
}

// One site has had new devices for years, and the other only since this morning. The first ones came at the
// same moment. A column of the two has to mean the same for both.
func TestIntegrationReportsCompareTheSameTimes(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	seen := func(site string, at time.Time) func(*indexer.Device) {
		return func(d *indexer.Device) { d.Site, d.FirstSeen = &indexer.Ref{ID: site, Name: site}, at }
	}
	start := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	x.store(
		searchable("acme", "a", 0, seen("Old", start)), searchable("acme", "b", 0, seen("Old", start.AddDate(1, 2, 0))), searchable("acme", "c", 0, seen("Old", start.AddDate(3, 1, 0))),
		searchable("acme", "d", 0, seen("New", start)), searchable("acme", "e", 0, seen("New", start.AddDate(0, 0, 3))),
	)
	b := f.as("acme-member").search()
	for _, filters := range [][]string{{"site", "first_seen"}, {"status", "site", "first_seen"}} {
		got := call(t, b.Report, &apiv1.ReportRequest{Filters: filters, Size: 5}).GetParts()
		if len(filters) == 3 {
			got = got.GetRows()[0].GetParts()
		}
		columns := map[string][]string{}
		for _, site := range got.GetRows() {
			total := uint64(0)
			for _, r := range site.GetParts().GetRows() {
				columns[site.GetValue()] = append(columns[site.GetValue()], r.GetValue())
				total += r.GetDevices()
				if n := call(t, b.Count, &apiv1.CountRequest{Query: r.GetQuery()}).GetDevices(); n != r.GetDevices() || !strings.Contains(r.GetQuery(), ",<") {
					t.Errorf("%s finds %d devices, and its row says %d", r.GetQuery(), n, r.GetDevices())
				}
			}
			if total != site.GetDevices() {
				t.Errorf("the stretches of %s have %d devices, want %d", site.GetValue(), total, site.GetDevices())
			}
		}
		want := []string{"2023-01-01T00:00:00.000Z", "2024-01-01T00:00:00.000Z", "2025-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z"}
		if diff := gocmp.Diff(map[string][]string{"Old": want, "New": want}, columns); diff != "" {
			t.Errorf("by %v, the stretches are (-want +got):\n%s", filters, diff)
		}
	}
	// A filter that nothing has a time for has no stretches, and the devices still count.
	got := call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"site", "ssl.cert.expires"}})
	if rows := got.GetParts().GetRows(); got.GetDevices() != 5 || len(rows) != 2 || rows[0].GetParts() == nil || len(rows[0].GetParts().GetRows()) != 0 {
		t.Errorf("by a time that nothing has: %v", got)
	}
}

// One certificate that never expires, and one that did in 1970, are among ordinary ones. The report still
// divides the time that the ordinary ones are in, and the numbers are what each row's query finds.
func TestIntegrationReportsWithFarTimes(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	cert := func(site string, expires ...time.Time) func(*indexer.Device) {
		return func(d *indexer.Device) {
			d.Site = &indexer.Ref{ID: site, Name: site}
			for i, at := range expires {
				d.Services = append(d.Services, indexer.Service{Port: 443 + i, Transport: "tcp", Protocol: "http", Source: "active", SSL: &indexer.SSL{Cert: &indexer.Certificate{Expires: at}}})
			}
		}
	}
	on := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	year := noon.Year()
	never := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	x.store(
		searchable("acme", "a", 0, cert("Annex", on(year+1, 1, 5))), searchable("acme", "b", 0, cert("Annex", on(year+1, 2, 5), on(year+1, 4, 5))), searchable("acme", "c", 0, cert("Annex", on(year+1, 3, 5), never)),
		searchable("acme", "d", 0, cert("HQ", on(year+1, 1, 9))), searchable("acme", "e", 0, cert("HQ", never)), searchable("acme", "f", 0, cert("HQ", on(1970, 1, 1))),
		searchable("acme", "g", 0, cert("Lab", never)), searchable("acme", "h", 0, cert("Lab")),
	)
	b := f.as("acme-member").search()
	month := func(m time.Month) string { return fmt.Sprintf("%d-%02d-01T00:00:00.000Z", year+1, int(m)) }
	stretches := []string{" " + month(1), month(1) + " " + month(2), month(2) + " " + month(3), month(3) + " " + month(4), month(4) + " " + month(5), month(5) + " "}
	// check follows every row to the end, and returns the stretches of a part.
	var check func(part *apiv1.ReportPart) []string
	check = func(part *apiv1.ReportPart) (rows []string) {
		t.Helper()
		for _, r := range part.GetRows() {
			if part.GetFilter() == "ssl.cert.expires" {
				rows = append(rows, r.GetValue()+" "+r.GetUntil())
			} else if r.GetUntil() != "" {
				t.Errorf("%s has an end: %v", part.GetFilter(), r)
			}
			if got := call(t, b.Count, &apiv1.CountRequest{Query: r.GetQuery()}); got.GetDevices() != r.GetDevices() || len(got.GetQuery().GetErrors()) != 0 {
				t.Errorf("%s finds %d devices, and its row says %d; %v", r.GetQuery(), got.GetDevices(), r.GetDevices(), got.GetQuery().GetErrors())
			}
			if deeper := check(r.GetParts()); deeper != nil && !slices.Equal(deeper, stretches) {
				t.Errorf("%s has the stretches %q", r.GetValue(), deeper)
			}
		}
		return rows
	}
	devices := func(part *apiv1.ReportPart) (n []uint64) {
		for _, r := range part.GetRows() {
			n = append(n, r.GetDevices())
		}
		return n
	}
	got := call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"ssl.cert.expires", "site"}, Size: 5}).GetParts()
	if rows := check(got); !slices.Equal(rows, stretches) || !slices.Equal(devices(got), []uint64{1, 2, 1, 1, 1, 3}) {
		t.Errorf("by the time and the site: %q with %v devices", rows, devices(got))
	}
	got = call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"site", "ssl.cert.expires"}, Size: 5}).GetParts()
	check(got)
	if n := devices(got.GetRows()[0].GetParts()); len(got.GetRows()) != 3 || !slices.Equal(n, []uint64{0, 1, 1, 1, 1, 1}) {
		t.Errorf("by the site and the time, %s has %v", got.GetRows()[0].GetValue(), n)
	}
	check(call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"status", "site", "ssl.cert.expires"}, Size: 5}).GetParts())
	check(call(t, b.Report, &apiv1.ReportRequest{Filters: []string{"site", "ssl.cert.expires", "port"}, Size: 5}).GetParts())
	// Whoever follows an open row can go on from there.
	last := call(t, b.Report, &apiv1.ReportRequest{Query: "site:Lab", Filters: []string{"ssl.cert.expires"}}).GetParts().GetRows()
	if len(last) != 1 || last[0].GetDevices() != 1 || last[0].GetValue() != "9998-12-31T00:00:00.000Z" || last[0].GetUntil() != "" {
		t.Errorf("if there are only ones that never expire: %v", last)
	}
}

// What a report is broken down by says more about the service that the query describes, and not
// about another one of the device.
func TestIntegrationReportAboutOneService(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	b := f.as("acme-member").search()
	// nginx is on 443 of one device, whose port 80 is something else. It isn't nginx on 80.
	service := func(port int, product string) indexer.Service {
		return indexer.Service{Port: port, Transport: "tcp", Protocol: "http", Product: product, Source: "passive"}
	}
	x.store(
		searchable("acme", "f", 0, func(d *indexer.Device) { d.Services = []indexer.Service{service(443, "nginx"), service(80, "OpenSSH")} }),
		searchable("acme", "g", 0, func(d *indexer.Device) { d.Services = []indexer.Service{service(80, "nginx")} }),
	)
	got := call(t, b.Report, &apiv1.ReportRequest{Query: "port:80,443 product:nginx", Filters: []string{"port", "product"}})
	if n := len(got.GetParts().GetRows()); n != 2 {
		t.Errorf("nginx is on %d ports, want 2: %v", n, got)
	}
	for _, r := range got.GetParts().GetRows() {
		if n := call(t, b.Count, &apiv1.CountRequest{Query: r.GetQuery()}).GetDevices(); n != 1 || r.GetDevices() != 1 {
			t.Errorf("nginx on %s: %d devices, and %s finds %d, want 1", r.GetValue(), r.GetDevices(), r.GetQuery(), n)
		}
		if p := r.GetParts().GetRows(); len(p) != 1 || p[0].GetValue() != "nginx" {
			t.Errorf("on %s, there's %v, want nginx alone", r.GetValue(), p)
		}
	}
}

// Each row of a report leads to as many devices as it says, also if the query is about two services.
func TestIntegrationReportAboutTwoServices(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	b := f.as("acme-member").search()
	service := func(port int, product string) indexer.Service {
		return indexer.Service{Port: port, Transport: "tcp", Protocol: "http", Product: product, Source: "active"}
	}
	x.store(
		searchable("acme", "f", 0, func(d *indexer.Device) {
			d.Services, d.Tags = []indexer.Service{service(443, "nginx"), service(22, "OpenSSH")}, []string{"NAS"}
		}),
		searchable("acme", "g", 0, func(d *indexer.Device) {
			d.Services, d.Tags = []indexer.Service{service(443, "nginx"), service(22, "Dropbear")}, []string{"nas"}
		}),
	)
	for q, want := range map[string]string{"port:443 port:22": "Dropbear 1, OpenSSH 1", "port:22 port:443": "nginx 2"} {
		var got []string
		for _, r := range call(t, b.Report, &apiv1.ReportRequest{Query: q, Filters: []string{"product", "tag"}}).GetParts().GetRows() {
			got = append(got, fmt.Sprint(r.GetValue(), " ", r.GetDevices()))
			if n := call(t, b.Count, &apiv1.CountRequest{Query: r.GetQuery()}).GetDevices(); n != r.GetDevices() {
				t.Errorf("%s: %s has %d, and %s finds %d", q, r.GetValue(), r.GetDevices(), r.GetQuery(), n)
			}
			for _, p := range r.GetParts().GetRows() {
				if n := call(t, b.Count, &apiv1.CountRequest{Query: p.GetQuery()}).GetDevices(); n != p.GetDevices() {
					t.Errorf("%s: %s, tag %s has %d, and %s finds %d", q, r.GetValue(), p.GetValue(), p.GetDevices(), p.GetQuery(), n)
				}
			}
		}
		if got := strings.Join(got, ", "); got != want {
			t.Errorf("%s has %s, want %s", q, got, want)
		}
	}
}

// model is an inventory, and what a report about it has to say.
type model struct {
	devices []indexer.Device
}

// value lists what a device has for a filter. For one about services, only those count that fit.
func (model) values(d indexer.Device, filter string, fits func(indexer.Service) bool) []string {
	var out []string
	add := func(v string) {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	switch filter {
	case "site":
		if d.Site != nil {
			add(d.Site.Name)
		}
	case "status":
		add(map[bool]string{true: "stale", false: "active"}[d.Stale])
	case "tag":
		for _, tag := range d.Tags {
			add(tag)
		}
	default:
		for _, s := range d.Services {
			if fits(s) {
				add(serviceValue(s, filter))
			}
		}
	}
	return out
}

func serviceValue(s indexer.Service, filter string) string {
	return map[string]string{"port": strconv.Itoa(s.Port), "protocol": s.Protocol, "transport": s.Transport}[filter]
}

func (m model) report(devices []indexer.Device, fits func(indexer.Service) bool, filters []string, size int) *apiv1.ReportPart {
	with := map[string][]indexer.Device{}
	for _, d := range devices {
		for _, v := range m.values(d, filters[0], fits) {
			with[v] = append(with[v], d)
		}
	}
	part := &apiv1.ReportPart{Filter: filters[0]}
	for v, list := range with {
		row := &apiv1.ReportPart_Row{Value: v, Devices: uint64(len(list))}
		if len(filters) > 1 {
			narrower := fits
			if slices.Contains([]string{"port", "protocol", "transport"}, filters[0]) {
				narrower = func(s indexer.Service) bool { return fits(s) && serviceValue(s, filters[0]) == v }
			}
			row.Parts = m.report(list, narrower, filters[1:], size)
		}
		part.Rows = append(part.Rows, row)
	}
	slices.SortFunc(part.Rows, func(a, b *apiv1.ReportPart_Row) int {
		x, _ := strconv.Atoi(a.GetValue())
		y, _ := strconv.Atoi(b.GetValue())
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), cmp.Compare(x, y), strings.Compare(a.GetValue(), b.GetValue()))
	})
	if len(part.GetRows()) > size {
		part.Rows, part.More = part.GetRows()[:size], true
	}
	return part
}

// Whatever is asked, a report has the numbers that counting by hand gives, and each of its
// queries finds as many devices as its row says.
func TestIntegrationPropertyReports(t *testing.T) {
	t.Parallel()
	env := func(name string, def int) int {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return n
		}
		return def
	}
	const seedOffset, seedRounds = "PANOPTES_SEED_OFFSET", "PANOPTES_SEED_ROUNDS"
	offset := env(seedOffset, 0)
	for i := range env(seedRounds, 3) {
		seed := offset + i
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			reports(t, rand.New(rand.NewPCG(uint64(seed), 0))) //nolint:gosec // a test has to be repeatable
			if t.Failed() {
				t.Logf("to see this again: %s=%d %s=1", seedOffset, seed, seedRounds)
			}
		})
	}
}

func reports(t *testing.T, r *rand.Rand) {
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	one := func(from ...string) string { return from[r.IntN(len(from))] }
	var m model
	for i := range 5 + r.IntN(40) {
		m.devices = append(m.devices, searchable("acme", fmt.Sprint("d", i), 0, func(d *indexer.Device) {
			if name := one("", "Annex", "Main Street", "HQ"); name != "" {
				d.Site = &indexer.Ref{ID: "id-" + name, Name: name}
			}
			for _, tag := range []string{"iot", "x y", "lab"} {
				if r.IntN(3) == 0 {
					d.Tags = append(d.Tags, tag)
				}
			}
			d.Stale = r.IntN(4) == 0
			taken := map[string]bool{}
			for range r.IntN(5) {
				s := indexer.Service{Port: []int{22, 80, 443, 8080}[r.IntN(4)], Transport: one("tcp", "udp"), Protocol: one("ssh", "http"), Source: "passive"}
				if key := fmt.Sprint(s.Port, s.Transport, s.Protocol); !taken[key] {
					taken[key] = true
					d.Services = append(d.Services, s)
				}
			}
		}))
	}
	x.store(m.devices...)
	b := f.as("acme-member").search()
	for range 30 {
		var text []string
		have, fits := m.devices, func(indexer.Service) bool { return true }
		keep := func(term string, ok func(indexer.Device) bool) {
			text = append(text, term)
			have = slices.DeleteFunc(slices.Clone(have), func(d indexer.Device) bool { return !ok(d) })
		}
		if r.IntN(3) == 0 {
			keep("status:active", func(d indexer.Device) bool { return !d.Stale })
		}
		if r.IntN(3) == 0 {
			keep(`tag:"x y"`, func(d indexer.Device) bool { return slices.Contains(d.Tags, "x y") })
		}
		for _, filter := range []string{"port", "protocol"} {
			if r.IntN(3) > 0 {
				continue
			}
			value := map[string]string{"port": one("22", "80", "22,80", "80,443,8080"), "protocol": one("ssh", "http", "http,ssh")}[filter]
			before := fits
			fits = func(s indexer.Service) bool {
				return before(s) && slices.Contains(strings.Split(value, ","), serviceValue(s, filter))
			}
			keep(filter+":"+value, func(d indexer.Device) bool { return slices.ContainsFunc(d.Services, fits) })
		}
		r.Shuffle(len(text), func(i, j int) { text[i], text[j] = text[j], text[i] })
		filters := []string{"site", "status", "tag", "port", "protocol", "transport"}
		r.Shuffle(len(filters), func(i, j int) { filters[i], filters[j] = filters[j], filters[i] })
		filters = filters[:1+r.IntN(3)]
		size := 1 + r.IntN(6)

		request := &apiv1.ReportRequest{Query: strings.Join(text, " "), Filters: filters, Size: uint32(size)}
		got := call(t, b.Report, request)
		if got.GetDevices() != uint64(len(have)) {
			t.Errorf("%v: %d devices, want %d", request, got.GetDevices(), len(have))
		}
		if diff := gocmp.Diff(m.report(have, fits, filters, size), got.GetParts(), protocmp.Transform(), protocmp.IgnoreFields(&apiv1.ReportPart_Row{}, "query")); diff != "" {
			t.Errorf("%v (-want +got):\n%s", request, diff)
		}
		for part := got.GetParts(); part != nil && len(part.GetRows()) > 0; {
			row := part.GetRows()[r.IntN(len(part.GetRows()))]
			if n := call(t, b.Count, &apiv1.CountRequest{Query: row.GetQuery()}).GetDevices(); n != row.GetDevices() {
				t.Errorf("%v: %s finds %d devices, and its row says %d", request, row.GetQuery(), n, row.GetDevices())
			}
			part = row.GetParts()
		}
	}
}
