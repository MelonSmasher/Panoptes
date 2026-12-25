//go:build integration

package api

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// TestMeasureLooksFreePerformance measures readRange, ListRangeAddresses, and CSV export with 50 sibling /24 ranges
// plus an attached /16 and a routed /16 (65,536 addresses each, 16 real /20 networks, 40 days of sweep/router/coverage
// history, and 4,096 active hosts per /16). Run with PANOPTES_BENCH_LOOKSFREE=1.
func TestMeasureLooksFreePerformance(t *testing.T) {
	if os.Getenv("PANOPTES_BENCH_LOOKSFREE") == "" {
		t.Skip("set PANOPTES_BENCH_LOOKSFREE=1 to measure /16 and multi-range timings")
	}
	f := newFixture(t)
	f.networks()
	f.viewer()
	day := func(ago int) string { return daysAgo(float64(ago)).UTC().Format(dayLayout) }

	t0 := time.Now()
	// Two polled routers serving the 50 sibling /24s and both /16s (each split into 16 /20 subnets).
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
		('acme', 'r1', 'r1', '10.1.0.1', 'hq', 'lan', 'east'),
		('acme', 'r2', 'r2', '10.1.0.2', 'hq', 'lan', 'east')`)
	f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES
		('acme', 'r1', $1), ('acme', 'r2', $1)`, daysAgo(300))
	f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
		SELECT 'acme', id, '', $1::text::date - n, 16777215, 16777215, 16777215
		FROM (VALUES ('r1'), ('r2')) v(id), generate_series(0, 39) n`, day(0))
	// Management/outside interface so routers qualify as multi-network routers.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'r1', 'lan', '198.51.100.1', 900, 24),
		('acme', 'r2', 'lan', '198.51.100.2', 900, 24)`)

	bits16 := hostBits(10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25)

	// 1. 50 sibling /24 ranges (10.1.0.0/24 .. 10.1.49.0/24).
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		SELECT 'acme', 'sib-' || g, 'hq', 'lan', 'east', 'attached', ('10.1.' || g || '.0/24')::cidr, 'eth' || g
		FROM generate_series(0, 49) g`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		SELECT 'acme', 'east', 'eth' || g, ('10.1.' || g || '.2')::inet, 24, true, false, $1
		FROM generate_series(0, 49) g`, noon)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
		SELECT 'acme', 'r1', 'lan', ('10.1.' || g || '.1')::inet, 10 + g, 24 FROM generate_series(0, 49) g`)
	f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
		SELECT 'acme', 'lan', ('10.1.' || g || '.0/24')::cidr, 'east', 'arp_sweep', $1::text::date - d, 16777215, 16777215, 16, ARRAY['hq/eth' || g], '{1,2,3,4,5,6,7,8}'
		FROM generate_series(0, 49) g, generate_series(0, 399) d`, day(0))
	f.exec(`INSERT INTO eye_answers (org_id, address_space_id, net, eye_id, how, day, hosts)
		SELECT 'acme', 'lan', ('10.1.' || g || '.0/24')::cidr, 'east', 'arp_sweep', $1::text::date - d, $2::text::bit(256)
		FROM generate_series(0, 49) g, generate_series(0, 39) d`, day(0), bits16)
	f.exec(`INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, context, how, day, hosts)
		SELECT 'acme', 'lan', ('10.1.' || g || '.0/24')::cidr, 'r1', '', 'learned', $1::text::date - d, $2::text::bit(256)
		FROM generate_series(0, 49) g, generate_series(0, 39) d`, day(0), bits16)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'sib-dev-' || g || '-' || h, 1, 'mac', 'active', $1, false, 'hq', $1, $1, $1, $1
		FROM generate_series(0, 49) g, generate_series(10, 25) h`, noon)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		SELECT 'acme', 'sib-b-' || g || '-' || h, 'lan', ('10.1.' || g || '.' || h)::inet,
			('00:00:5e:01:' || lpad(to_hex(g), 2, '0') || ':' || lpad(to_hex(h), 2, '0'))::macaddr,
			'sib-dev-' || g || '-' || h, 1, $1, $1, $1, '15 minutes'
		FROM generate_series(0, 49) g, generate_series(10, 25) h`, noon)
	f.exec(`INSERT INTO address_signs (org_id, address_space_id, ip, seen_on, listed_on)
		SELECT 'acme', 'lan', ('10.1.' || g || '.' || h)::inet, $1::text::date, $1::text::date
		FROM generate_series(0, 49) g, generate_series(10, 25) h`, day(0))

	// 2. Attached /16 (10.100.0.0/16) and routed /16 (10.200.0.0/16), each with 16 real /20 networks,
	//    256 /24s x 40 days of eye_answers and router_answers, and 4,096 active hosts.
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, anchor) VALUES
		('acme', 'slash16-att', 'hq', 'lan', 'east', 'attached', '10.100.0.0/16', 'eth100', NULL),
		('acme', 'slash16-rtd', 'hq', 'lan', 'east', 'routed',   '10.200.0.0/16', NULL,     '10.200.0.1')`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		SELECT 'acme', 'east', 'eth100', ('10.100.' || (s * 16) || '.2')::inet, 20, true, false, $1
		FROM generate_series(0, 15) s`, noon)
	for _, spec := range []struct {
		octet  int
		id     string
		method string
		place  string
	}{
		{100, "slash16-att", "arp_sweep", "hq/eth100"},
		{200, "slash16-rtd", "ip_sweep", "hq/"},
	} {
		f.exec(fmt.Sprintf(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			SELECT 'acme', 'r1', 'lan', ('10.%d.' || (s * 16) || '.1')::inet, %d + s, 20 FROM generate_series(0, 15) s`, spec.octet, spec.octet+100))
		f.exec(fmt.Sprintf(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			SELECT 'acme', 'r2', 'lan', ('10.%d.' || (s * 16) || '.3')::inet, %d + s, 20 FROM generate_series(0, 15) s`, spec.octet, spec.octet+100))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
			SELECT 'acme', 'lan', $1::cidr, 'east', $2, $3::text::date - d, 16777215, 16777215, 4096, ARRAY[$4], '{1,2,3,4,5,6,7,8}'
			FROM generate_series(0, 399) d`, fmt.Sprintf("10.%d.0.0/16", spec.octet), spec.method, day(0), spec.place)
		f.exec(fmt.Sprintf(`INSERT INTO eye_answers (org_id, address_space_id, net, eye_id, how, day, hosts)
			SELECT 'acme', 'lan', ('10.%d.' || b || '.0/24')::cidr, 'east', $1, $2::text::date - d, $3::text::bit(256)
			FROM generate_series(0, 255) b, generate_series(0, 39) d`, spec.octet), spec.method, day(0), bits16)
		f.exec(fmt.Sprintf(`INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, context, how, day, hosts)
			SELECT 'acme', 'lan', ('10.%d.' || b || '.0/24')::cidr, id, '', 'learned', $1::text::date - d, $2::text::bit(256)
			FROM (VALUES ('r1'), ('r2')) v(id), generate_series(0, 255) b, generate_series(0, 39) d`, spec.octet), day(0), bits16)
		f.exec(fmt.Sprintf(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', 's%d-' || b || '-' || h, 1, 'mac', 'active', $1, false, 'hq', $1, $1, $1, $1
			FROM generate_series(0, 255) b, generate_series(10, 25) h`, spec.octet), noon)
		f.exec(fmt.Sprintf(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
			SELECT 'acme', 'sb%d-' || b || '-' || h, 'lan', ('10.%d.' || b || '.' || h)::inet,
				('00:00:5e:%02x:' || lpad(to_hex(b), 2, '0') || ':' || lpad(to_hex(h), 2, '0'))::macaddr,
				's%d-' || b || '-' || h, 1, $1, $1, $1, '15 minutes'
			FROM generate_series(0, 255) b, generate_series(10, 25) h`, spec.octet, spec.octet, spec.octet, spec.octet), noon)
		f.exec(fmt.Sprintf(`INSERT INTO address_signs (org_id, address_space_id, ip, seen_on, listed_on)
			SELECT 'acme', 'lan', ('10.%d.' || b || '.' || h)::inet, $1::text::date, $1::text::date
			FROM generate_series(0, 255) b, generate_series(10, 25) h`, spec.octet), day(0))
	}

	kim := f.as("acme-member").addresses()
	for _, id := range []string{"sib-25", "slash16-att", "slash16-rtd"} {
		call(t, kim.SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: id})
	}
	// Run ANALYZE so Postgres planner has accurate statistics on the synthetic tables.
	f.exec(`ANALYZE`)
	t.Logf("setup complete in %s (50 /24s + attached /16 + routed /16; 22,480 eye_answers, 42,960 router_answers, 8,992 active bindings)", time.Since(t0).Round(time.Millisecond))

	viewer := f.as("acme-viewer")
	measure := func(name string, runs int, fn func()) {
		var durs []time.Duration
		for i := range runs {
			start := time.Now()
			fn()
			d := time.Since(start)
			durs = append(durs, d)
			if i == 0 {
				t.Logf("%-36s cold=%s", name, d.Round(time.Microsecond))
			}
		}
		warm := slices.Clone(durs[1:])
		slices.Sort(warm)
		var sum time.Duration
		for _, d := range warm {
			sum += d
		}
		t.Logf("%-36s warm(n=%d): min=%s median=%s avg=%s max=%s",
			name, len(warm),
			warm[0].Round(time.Microsecond),
			warm[len(warm)/2].Round(time.Microsecond),
			(sum / time.Duration(len(warm))).Round(time.Microsecond),
			warm[len(warm)-1].Round(time.Microsecond))
	}

	measure("readRange /24 (sib-25)", 6, func() {
		if _, err := f.srv.readRange(t.Context(), "acme", "sib-25"); err != nil {
			t.Fatal(err)
		}
	})
	measure("ListRangeAddresses /24 (sib-25)", 6, func() {
		resp := call(t, viewer.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "sib-25"})
		if len(resp.GetLacks()) != 0 {
			t.Fatalf("sib-25 lacks=%v", resp.GetLacks())
		}
	})
	measure("readRange attached /16", 6, func() {
		if _, err := f.srv.readRange(t.Context(), "acme", "slash16-att"); err != nil {
			t.Fatal(err)
		}
	})
	measure("ListRangeAddresses attached /16", 6, func() {
		resp := call(t, viewer.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "slash16-att", Block: "10.100.5.0/24"})
		if len(resp.GetBlocks()) != 256 || len(resp.GetLacks()) != 0 {
			t.Fatalf("attached /16 blocks=%d lacks=%v", len(resp.GetBlocks()), resp.GetLacks())
		}
	})
	measure("readRange routed /16", 6, func() {
		if _, err := f.srv.readRange(t.Context(), "acme", "slash16-rtd"); err != nil {
			t.Fatal(err)
		}
	})
	measure("ListRangeAddresses routed /16", 6, func() {
		resp := call(t, viewer.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "slash16-rtd", Block: "10.200.5.0/24"})
		if len(resp.GetBlocks()) != 256 || len(resp.GetLacks()) != 0 || !resp.GetRouted() {
			t.Fatalf("routed /16 blocks=%d lacks=%v routed=%v", len(resp.GetBlocks()), resp.GetLacks(), resp.GetRouted())
		}
	})
	measure("CSV export routed /16 (65,536 rows)", 4, func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/export/addresses?range_id=slash16-rtd", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := viewer.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("export status=%d err=%v", res.StatusCode, err)
		}
		if lines := bytes.Count(body, []byte{'\n'}); lines != 65537 {
			t.Fatalf("export lines=%d, want 65537", lines)
		}
	})
}
