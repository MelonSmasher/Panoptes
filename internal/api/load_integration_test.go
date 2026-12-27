//go:build integration

package api

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"os"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

// TestIntegrationSearchLoad measures what a large inventory costs: 100 alert rules, and an export of
// everything. It only runs when it's asked for:
//
//	PANOPTES_LOAD_DEVICES=50000 go test -tags integration -run '^TestIntegrationSearchLoad$' -v ./internal/api/
func TestIntegrationSearchLoad(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_DEVICES"))
	if devices == 0 {
		t.Skip("it takes minutes, so it only runs when it's asked for")
	}
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	start := time.Now()
	for from := 0; from < devices; from += 2000 {
		var some []indexer.Device
		for i := from; i < min(devices, from+2000); i++ {
			some = append(some, searchable("acme", fmt.Sprintf("d%06d", i), time.Duration(i)*time.Second, func(d *indexer.Device) {
				ip := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)
				d.Names, d.Vendors = []indexer.Name{{Name: fmt.Sprintf("host-%d.example.com", i), Source: "dhcp"}}, []string{fmt.Sprintf("Vendor %d", i%40)}
				d.MACs, d.Site = []string{fmt.Sprintf("00:00:5e:%02x:%02x:%02x", i>>16, i>>8&255, i&255)}, &indexer.Ref{ID: fmt.Sprintf("s%d", i%5), Name: fmt.Sprintf("Site %d", i%5)}
				d.Bindings = []indexer.Binding{has(lan, ip, true)}
				for p := range 6 {
					s := indexer.Service{Port: 20 + (i+p*7)%120, Transport: "tcp", Protocol: "http", Source: "active", IP: ip, Product: "nginx", Version: "1.24.0", Data: "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nConnection: close\r\n", FirstSeen: noon, LastSeen: noon}
					s.HTTP = &indexer.HTTP{Status: 200, Title: "Welcome", HTML: "<html><body>a page of a common length, with some words in it</body></html>"}
					d.Services = append(d.Services, s)
				}
			}))
		}
		x.store(some...)
	}
	t.Logf("%d devices were indexed in %v", devices, time.Since(start).Round(time.Second))

	// One rule for each port, which finds a twentieth of the devices, and at most as many as a rule may.
	for i := range maxRules {
		q := fmt.Sprintf("port:%d", 20+i)
		if devices/20 > rules.MaxDevices {
			q += fmt.Sprintf(" site:s%d", i%5)
		}
		f.exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', $1, $1, $2, $2, true)`, fmt.Sprint("s", i), q)
		f.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) VALUES ('acme', $1, $1, $1, 'new', true)`, fmt.Sprint("s", i))
	}
	now := noon
	r := &rules.Runner{Pool: f.pool, Index: rules.Index{Client: x.os, Name: x.name}, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }}
	for _, what := range []string{"the first look", "the second", "the third"} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		if err := r.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		var matches, broken int
		if err := f.pool.QueryRow(t.Context(), `SELECT sum(matches), count(*) FILTER (WHERE problem <> '') FROM alert_rules`).Scan(&matches, &broken); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s at %d rules took %v, with %d matches, %d broken, and %d MB of garbage", what, maxRules, time.Since(start).Round(time.Millisecond), matches, broken, (after.TotalAlloc-before.TotalAlloc)>>20)
		now = now.Add(rules.DefaultEvery)
	}

	b := f.as("acme-member")
	for _, per := range []string{"device", "service"} {
		for _, format := range []string{"csv", "json"} {
			most := uint64(0)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/export?format="+format+"&per="+per, nil)
			if err != nil {
				t.Fatal(err)
			}
			runtime.GC()
			start := time.Now()
			resp, err := b.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			first := time.Since(start)
			var size, rows int64
			body := io.TeeReader(resp.Body, writes(func(n int) {
				if size += int64(n); size/(4<<20) != (size-int64(n))/(4<<20) {
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					most = max(most, m.HeapAlloc)
				}
			}))
			if format == "csv" {
				c := csv.NewReader(body)
				c.ReuseRecord = true
				for {
					if _, err = c.Read(); err != nil {
						break
					}
					rows++
				}
				if err == io.EOF { //nolint:errorlint // it's never wrapped
					err = nil
				}
			} else {
				_, err = io.Copy(io.Discard, body)
			}
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			t.Logf("%s per %s: %.1f MB and %d rows in %v, the first of it after %v, with up to %d MB in memory", format, per, float64(size)/1e6, rows, took.Round(time.Millisecond), first.Round(time.Millisecond), most>>20)
			if want := int64(math.Min(float64(devices), defaultExportLimit)) + 1; format == "csv" && per == "device" && rows != want {
				t.Errorf("there are %d rows, want %d", rows, want)
			}
		}
	}
}

// TestIntegrationResultsLoad measures a page of results: devices with 40 services, and some with as many
// as a document takes. It only runs when it's asked for:
//
//	PANOPTES_LOAD_RESULTS=5000 go test -tags integration -run '^TestIntegrationResultsLoad$' -v ./internal/api/
func TestIntegrationResultsLoad(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_RESULTS"))
	if devices == 0 {
		t.Skip("it takes minutes, so it only runs when it's asked for")
	}
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	for from := 0; from < devices; from += 500 {
		var some []indexer.Device
		for i := from; i < min(devices, from+500); i++ {
			some = append(some, searchable("acme", fmt.Sprintf("d%06d", i), time.Duration(i)*time.Second, func(d *indexer.Device) {
				ip := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)
				d.Bindings = []indexer.Binding{has(lan, ip, true)}
				services := 40
				if i%50 == 7 {
					services = 2000
				}
				for p := range services {
					s := indexer.Service{Port: 20 + p*3, Transport: "tcp", Protocol: "http", Source: "active", IP: ip, Product: "nginx", Version: "1.24.0", Data: "HTTP/1.1 200 OK\r\nServer: nginx\r\n", FirstSeen: noon, LastSeen: noon}
					for v := range 4 {
						s.Vulns = append(s.Vulns, indexer.Vulnerability{ID: fmt.Sprintf("CVE-2024-%04d", v), KEV: v == 0 && p%5 == 0, Severity: "high", Confidence: "likely"})
					}
					d.Services = append(d.Services, s)
				}
			}))
		}
		x.store(some...)
	}
	b := f.as("acme-member")
	for _, q := range []string{"", "port:80", "vuln.kev:true", "nginx"} {
		for _, size := range []uint32{20, 100} {
			var took []time.Duration
			var bytes int
			for range 7 {
				start := time.Now()
				resp, _ := b.find(&apiv1.SearchRequest{Query: q, PageSize: size})
				took = append(took, time.Since(start))
				bytes = proto.Size(resp)
			}
			slices.Sort(took)
			t.Logf("%q with %d on a page: %v, or %v at worst, and %d kB", q, size, took[3].Round(time.Millisecond), took[6].Round(time.Millisecond), bytes>>10)
		}
	}
}

type writes func(int)

func (w writes) Write(p []byte) (int, error) { w(len(p)); return len(p), nil }

// TestIntegrationMapLoad measures the map of one large site: 200 switches with 48 ports each, a
// device on each, and some in many VLANs. Whatever doesn't fit, every switch has to have its share, and
// say what's missing. It only runs when it's asked for, like the one above.
func TestIntegrationMapLoad(t *testing.T) {
	switches, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_SWITCHES"))
	if switches == 0 {
		t.Skip("it only runs when it's asked for")
	}
	f := newFixture(t)
	f.networks()
	f.largeSite(switches)
	b := f.as("acme-member")
	start := time.Now()
	m := call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"})
	took := time.Since(start)
	raw, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ports, vlans := 0, 0
	if len(m.GetNodes()) != min(switches, maxMapNodes) || int(m.GetMoreNodes()) != switches-len(m.GetNodes()) || len(m.GetVlans()) != 40 {
		t.Errorf("there are %d nodes and %d more, with %d VLANs", len(m.GetNodes()), m.GetMoreNodes(), len(m.GetVlans()))
	}
	for _, n := range m.GetNodes() {
		if len(n.GetPorts()) < min(48, maxMapPorts/switches) || len(n.GetPorts())+int(n.GetMorePorts()) != 48 || n.GetDevices() != 48 || len(n.GetVlans()) < min(40, maxMapNodeVLANs/switches) || len(n.GetVlans())+int(n.GetMoreVlans()) != 40 {
			t.Errorf("%s has %d ports and %d more, %d devices, %d VLANs and %d more", n.GetName(), len(n.GetPorts()), n.GetMorePorts(), n.GetDevices(), len(n.GetVlans()), n.GetMoreVlans())
		}
		ports += len(n.GetPorts())
		for _, p := range n.GetPorts() {
			vlans += len(p.GetVlans())
			if all := len(p.GetVlans()) + int(p.GetMoreVlans()); p.GetDevices() != 1 || all != 1 && all != 40 {
				t.Errorf("%s has %d devices on %s, in %d VLANs and %d more", n.GetName(), p.GetDevices(), p.GetPort(), len(p.GetVlans()), p.GetMoreVlans())
			}
		}
	}
	if len(m.GetLinks())+int(m.GetMoreLinks()) != switches-1 || slices.ContainsFunc(m.GetLinks(), func(l *apiv1.TopologyLink) bool {
		return l.GetSeen() != apiv1.TopologyLink_SEEN_BOTH_ENDS || !l.GetCurrent() || slices.Contains(l.GetSources(), forwarding)
	}) {
		t.Errorf("there are %d links and %d more, or one isn't right", len(m.GetLinks()), m.GetMoreLinks())
	}
	if size := proto.Size(m); size > 6e6 {
		t.Errorf("it has %.1f MB", float64(size)/1e6)
	}
	t.Logf("%d switches: %v; %d nodes, %d links, %d ports with %d VLANs; %.1f MB, or %.1f MB as JSON", switches, took.Round(time.Millisecond), len(m.GetNodes()), len(m.GetLinks()), ports, vlans, float64(proto.Size(m))/1e6, float64(len(raw))/1e6)
}

// largeSite makes a site with so many switches in a row, for TestIntegrationMapLoad.
func (f *fixture) largeSite(switches int) {
	f.t.Helper()
	for _, sql := range []string{
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', 'sw' || i || '-device', 1, 'infrastructure', 'active', now(), false, 'hq', now(), now(), now() FROM generate_series(1, $1::integer) i
			UNION ALL SELECT 'acme', 'd' || i || '-' || p, 1, 'mac', 'active', now(), false, 'hq', now(), now(), now() FROM generate_series(1, $1) i, generate_series(1, 48) p`,
		`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256) || ':00:' || to_hex(p))::macaddr, 'd' || i || '-' || p FROM generate_series(1, $1::integer) i, generate_series(1, 48) p`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			SELECT 'acme', 'sw' || i, 'access-switch-' || i, ('10.9.' || i / 256 || '.' || i % 256)::inet, 'hq', 'lan', 'sw' || i || '-device' FROM generate_series(1, $1::integer) i`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, description, answered_at, forwarding_at) SELECT 'acme', 'sw' || i, repeat('Example Switch ', 10), now(), now() FROM generate_series(1, $1::integer) i`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, speed_bps)
			SELECT 'acme', 'sw' || i, 'GigabitEthernet1/0/' || p, p, 6, true, 'room ' || p, 1000000000 FROM generate_series(1, $1::integer) i, generate_series(1, 52) p`,
		`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current, remote_device_id, remote_interface)
			SELECT 'acme', 'sw' || i, 'GigabitEthernet1/0/49', 'lldp', 'n', 'x', now(), now(), true, 'sw' || i + 1, 'GigabitEthernet1/0/50' FROM generate_series(1, $1::integer - 1) i
			UNION ALL SELECT 'acme', 'sw' || i, 'GigabitEthernet1/0/50', 'lldp', 'n', 'x', now(), now(), true, 'sw' || i - 1, 'GigabitEthernet1/0/49' FROM generate_series(2, $1::integer) i`,
		// They're in a row, so each has the addresses of all others on one of two ports.
		`UPDATE infrastructure_state s SET carries = c.carries FROM (
			SELECT i, jsonb_object_agg('sw' || o, jsonb_build_array('GigabitEthernet1/0/' || CASE WHEN o > i THEN 49 ELSE 50 END)) AS carries
			FROM generate_series(1, $1::integer) i, generate_series(1, $1) o WHERE o <> i GROUP BY i) c WHERE s.infrastructure_device_id = 'sw' || c.i`,
		// Every port has one device, and one in ten a server that's in 40 VLANs.
		`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			SELECT 'acme', ('00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256) || ':00:' || to_hex(p))::macaddr, v, 'sw' || i, 'sw' || i || '-device', 'GigabitEthernet1/0/' || p, now(), now(), true
			FROM generate_series(1, $1::integer) i, generate_series(1, 48) p, generate_series(1, CASE p % 10 WHEN 0 THEN 40 ELSE 1 END) v`,
	} {
		f.exec(sql, switches)
	}
}

// TestIntegrationPullLoad measures how long somebody waits for an answer about a cable, a switch and a port of the
// same large site, 9,600 devices with 200 switches. Each switch has everybody else in its forwarding table, on its two
// uplinks, which is nearly two million rows. It only runs when it's asked for, with a Postgres of its own:
//
//	ws soak -- sh -c 'PANOPTES_LOAD_SWITCHES=200 go test -tags integration -run "^TestIntegrationPullLoad$" -v ./internal/api/'
func TestIntegrationPullLoad(t *testing.T) {
	switches, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_SWITCHES"))
	if switches == 0 {
		t.Skip("it only runs when it's asked for")
	}
	pullFromLargeSite(t, switches)
}

// TestIntegrationPullStaysBatched is the same with few switches, and always runs. It goes by what the database has to
// do and not by the time: with five times as many devices, it takes as many queries, and looks into the addresses and
// the tags as often. One look for each device is what took minutes at a large site.
func TestIntegrationPullStaysBatched(t *testing.T) {
	t.Parallel()
	looks := func(switches int) (queries, looks int) {
		f := pullFromLargeSite(t, switches)
		cfg := f.pool.Config().ConnConfig.Copy()
		cfg.Tracer = countsQueries{&queries}
		conn, err := pgx.ConnectConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
		tx, err := conn.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		queries = 0
		in, err := loadPull(t.Context(), tx, "acme", []string{"hq"}, nil, noon)
		if err != nil {
			t.Fatal(err)
		}
		if len(in.owners) != 48*switches {
			t.Errorf("with %d switches, %d devices were read", switches, len(in.owners))
		}
		all := queries
		err = tx.QueryRow(t.Context(), `SELECT sum(coalesce(seq_scan, 0) + coalesce(idx_scan, 0)) FROM pg_stat_xact_user_tables WHERE relname IN ('bindings', 'device_tags')`).Scan(&looks)
		if err != nil {
			t.Fatal(err)
		}
		return all, looks
	}
	fewQueries, fewLooks := looks(4)
	queries, many := looks(20)
	if queries != fewQueries || many != fewLooks || many == 0 {
		t.Errorf("4 switches take %d queries that look %d times for addresses and tags, and 20 switches take %d that look %d times", fewQueries, fewLooks, queries, many)
	}
}

type countsQueries struct{ n *int }

func (c countsQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	*c.n++
	return ctx
}

func (countsQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// pullFromLargeSite makes a large site, and asks about a cable, a switch and a port of it.
func pullFromLargeSite(t *testing.T, switches int) *fixture {
	t.Helper()
	f := newFixture(t)
	f.networks()
	f.largeSite(switches)
	for _, sql := range pullSeed {
		if sql == `ANALYZE` {
			f.exec(sql)
			continue
		}
		f.exec(sql, switches)
	}
	b := f.as("acme-member").topology()
	half := switches / 2
	for _, tt := range []struct {
		what string
		req  *apiv1.WhatIfPulledRequest
		lost int
	}{
		{"a cable in the middle", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: fmt.Sprint("d-sw", half), Port: "GigabitEthernet1/0/49", OtherNodeId: fmt.Sprint("d-sw", half+1), OtherPort: "GigabitEthernet1/0/50"}, 48 * (switches - half)},
		{"the router", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-sw1"}, 48 * switches},
		{"the last switch", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: fmt.Sprint("d-sw", switches)}, 48},
		{"a port", &apiv1.WhatIfPulledRequest{DeviceId: "sw2-device", Port: "GigabitEthernet1/0/10"}, 1},
	} {
		start := time.Now()
		got := call(t, b.WhatIfPulled, tt.req)
		took := time.Since(start)
		listed := 0
		for _, g := range got.GetGroups() {
			listed += len(g.GetList())
		}
		if int(got.GetDevices()) != tt.lost || len(got.GetUnknown()) > 0 {
			t.Errorf("%s: %d devices are lost, want %d, and %v isn't known", tt.what, got.GetDevices(), tt.lost, got.GetUnknown())
		}
		t.Logf("%s, with %d switches: %v; %d devices, %d of them listed, %.0f kB", tt.what, switches, took.Round(time.Millisecond), got.GetDevices(), listed, float64(proto.Size(got))/1e3)
	}
	return f
}

// TestIntegrationPullOverSites pulls cables at one of five sites, with a switch that nobody reads between each two. It has four switches at each,
// and measures how long somebody waits if there are more. That needs a Postgres of its own:
//
//	ws soak -- sh -c 'PANOPTES_LOAD_SWITCHES=200 go test -tags integration -run "^TestIntegrationPullOverSites$" -v ./internal/api/'
func TestIntegrationPullOverSites(t *testing.T) {
	each, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_SWITCHES"))
	if each == 0 {
		t.Parallel()
		each = 4
	}
	const sites = maxPulledSites
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App)
	f.networks()
	start := time.Now()
	f.largeSite(each * sites)
	// They're in one row. Each site has the next few, and between two sites the cable leads to somebody else.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) SELECT 'acme', 'site' || s, 'Site ' || s, 'lan' FROM generate_series(2, $1::integer) s`, sites)
	const siteOf = `(CASE (substr(split_part(%s, '-', 1), %d)::integer - 1) / $1 WHEN 0 THEN 'hq' ELSE 'site' || (substr(split_part(%[1]s, '-', 1), %[2]d)::integer - 1) / $1 + 1 END)`
	f.exec(`UPDATE infrastructure_devices SET site_id = `+fmt.Sprintf(siteOf, "infrastructure_device_id", 3)+` WHERE org_id = 'acme'`, each)
	f.exec(`UPDATE devices SET site_id = `+fmt.Sprintf(siteOf, "device_id", 2)+` WHERE org_id = 'acme' AND device_id ~ '^d[0-9]+-'`, each)
	f.exec(`UPDATE infrastructure_neighbors n SET remote_device_id = NULL, remote_interface = '', mac = ('00:00:5e:00:53:0' || k.k)::macaddr, system_name = 'sw-far-' || k.k, capabilities = '{bridge}'
		FROM generate_series(1, $2::integer - 1) k (k) WHERE (n.infrastructure_device_id, n.port) IN (('sw' || k.k * $1::integer, 'GigabitEthernet1/0/49'), ('sw' || k.k * $1 + 1, 'GigabitEthernet1/0/50'))`, each, sites)
	f.exec(`UPDATE infrastructure_state s SET carries = c.carries FROM (
		SELECT i, jsonb_object_agg('sw' || o, jsonb_build_array('GigabitEthernet1/0/' || CASE WHEN o > i THEN 49 ELSE 50 END)) AS carries
		FROM generate_series(1, $1::integer * $2::integer) i, generate_series((i - 1) / $1 * $1 + 1, ((i - 1) / $1 + 1) * $1) o WHERE o <> i GROUP BY i) c WHERE s.infrastructure_device_id = 'sw' || c.i`, each, sites)
	for _, sql := range pullSeed {
		switch {
		case sql == `ANALYZE`: // the application may not do that
		case strings.HasPrefix(sql, `INSERT INTO forwarding_runs`): // each switch only has those of its own site
			f.exec(strings.Replace(sql, `generate_series(1, $1) o`, `generate_series((i - 1) / $2::integer * $2 + 1, ((i - 1) / $2 + 1) * $2) o`, 1), each*sites, each)
		default:
			f.exec(sql, each*sites)
		}
	}
	base.Analyze(t)
	t.Logf("%d sites with %d switches each were made in %v", sites, each, time.Since(start).Round(time.Second))

	b := f.as("acme-member").topology()
	half := each / 2
	cable := &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: fmt.Sprint("d-sw", half), Port: "GigabitEthernet1/0/49", OtherNodeId: fmt.Sprint("d-sw", half+1), OtherPort: "GigabitEthernet1/0/50"}
	for _, tt := range []struct {
		what      string
		req       *apiv1.WhatIfPulledRequest
		lost, may int
	}{
		{"a cable in the middle of the first site", cable, 0, 48 * (each*sites - half)},
		{"the cable to the first switch in between", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: fmt.Sprint("d-sw", each), Port: "GigabitEthernet1/0/49"}, 0, 48 * each * (sites - 1)},
		{"the router", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-sw1"}, 48 * each * sites, 0},
		{"the last switch, from the last site", &apiv1.WhatIfPulledRequest{SiteId: fmt.Sprint("site", sites), NodeId: fmt.Sprint("d-sw", each*sites)}, 48, 0},
		{"a port", &apiv1.WhatIfPulledRequest{DeviceId: "sw2-device", Port: "GigabitEthernet1/0/10"}, 1, 0},
	} {
		start := time.Now()
		got := call(t, b.WhatIfPulled, tt.req)
		took := time.Since(start)
		may := 0
		for _, u := range got.GetUnknown() {
			if u.GetReason() == apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN {
				may += int(u.GetDevices())
			}
		}
		if int(got.GetDevices()) != tt.lost || may != tt.may || got.GetSitesRead() != 0 {
			t.Errorf("%s: %d devices are lost and %d may be, want %d and %d; %d sites, %v", tt.what, got.GetDevices(), may, tt.lost, tt.may, got.GetSitesRead(), got.GetUnknown())
		}
		t.Logf("%s: %v, %.0f kB", tt.what, took.Round(time.Millisecond), float64(proto.Size(got))/1e3)
	}

	// Where the time goes.
	cfg := f.pool.Config().ConnConfig.Copy()
	slow := &slowQueries{all: map[string]slowQuery{}}
	cfg.Tracer = slow
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	last := time.Now()
	step := func(what string) {
		t.Logf("  %s: %v", what, time.Since(last).Round(time.Millisecond))
		last = time.Now()
	}
	all, also, _, err := connectedSites(t.Context(), tx, "acme", "hq", time.Now())
	if err != nil || len(all) != sites {
		t.Fatal(all, err)
	}
	step("finding the sites")
	if _, _, err := loadWiring(t.Context(), tx, "acme", all, time.Now(), also...); err != nil {
		t.Fatal(err)
	}
	step("reading the wiring, which is a part of the next one")
	in, err := loadPull(t.Context(), tx, "acme", all, also, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	step("reading everything")
	slow.explain(t, f.pool)
	last = time.Now()
	p := newPuller(in)
	step("making the graph")
	if _, err := p.answer(cable); err != nil {
		t.Fatal(err)
	}
	step(fmt.Sprintf("working it out, with %d looks at points", p.steps))
}

// pullSeed is what pullFromLargeSite has on top. No uplink lists VLAN 40, which is in use, so all of them have to be
// asked for who's heard there: that's the most that it can take.
var pullSeed = []string{
	`UPDATE infrastructure_interfaces SET admin_status = 'up', oper_status = 'up', pvid = 1, tagged_vlans = CASE WHEN if_index > 48 THEN (SELECT array_agg(v) FROM generate_series(2, 39) v) ELSE '{}' END, untagged_vlans = '{1}',
		role = CASE WHEN if_index IN (49, 50) THEN 'uplink' ELSE 'edge' END WHERE $1::integer > 0`,
	`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		SELECT 'acme', 'b' || i || '-' || p, 'lan', ('10.' || 16 + i / 256 || '.' || i % 256 || '.' || p + 10)::inet, ('00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256) || ':00:' || to_hex(p))::macaddr, 'd' || i || '-' || p, 1, now(), now(), now(), '15 minutes', '[]'
		FROM generate_series(1, $1::integer) i, generate_series(1, 48) p`,
	`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) SELECT 'acme', 'r', 'hq', 'lan', 'east', 'attached', '10.16.0.0/12', 'eth0' WHERE $1::integer > 0`,
	`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) SELECT 'acme', 'sw1', 'lan', ip::inet, i, 12 FROM (VALUES ('10.31.255.1', 1), ('10.47.255.1', 2)) x (ip, i) WHERE $1::integer > 0`,
	`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) SELECT 'acme', 'lan', ip::inet, 'sw1-device' FROM (VALUES ('10.31.255.1'), ('10.47.255.1')) x (ip) WHERE $1::integer > 0`,
	`UPDATE infrastructure_neighbors SET capabilities = '{bridge,router}' WHERE remote_device_id = 'sw1' AND $1::integer > 0`,
	`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) SELECT 'acme', 'east', 'eth0', '10.31.255.1'::inet, '00:00:5e:00:53:01'::macaddr, now(), 'sw1-device' WHERE $1::integer > 0`,
	`INSERT INTO device_tags (org_id, device_id, tag) SELECT 'acme', 'd' || i || '-1', 'critical' FROM generate_series(1, $1::integer, 10) i`,
	`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at)
		SELECT 'acme', 'sw' || i, ('00:00:' || to_hex(o / 256) || ':' || to_hex(o % 256) || ':00:' || to_hex(p))::macaddr, 1 + p % 40, 'GigabitEthernet1/0/' || CASE WHEN o > i THEN 49 WHEN o < i THEN 50 ELSE p END, now()
		FROM generate_series(1, $1::integer) i, generate_series(1, $1) o, generate_series(1, 48) p`,
	`ANALYZE`,
}
