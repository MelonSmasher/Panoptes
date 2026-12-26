//go:build integration

package api

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// manyPorts makes switches with 50 ports each. Every port has a state, most have somebody who was there, some have errors, and the
// last ones are cables to the next switch, one of which runs at another speed there.
func (f *fixture) manyPorts(switches, cables int) {
	f.t.Helper()
	f.networks()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'sw' || n, 1, 'infrastructure', 'active', $1, false, 'hq', $1, $1, $1 FROM generate_series(1, $2::integer) n`, noon, switches)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		SELECT 'acme', 'p' || n, 'switch ' || n, '10.0.0.0'::inet + n, 'hq', 'lan', 'east', 'sw' || n FROM generate_series(1, $1::integer) n`, switches)
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, forwarding_at) SELECT 'acme', 'p' || n, $1, $1, $1 FROM generate_series(1, $2::integer) n`, noon, switches)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, description, admin_status, oper_status, speed_bps, duplex, pvid, tagged_vlans, untagged_vlans, role, role_reason)
		SELECT 'acme', 'p' || n, '1/0/' || p, p, 6, true, 'GigabitEthernet1/0/' || p, 'up', CASE WHEN p % 3 = 0 THEN 'down' ELSE 'up' END, CASE p WHEN 50 THEN 100000000 * (1 + n % 2) ELSE 1000000000 END, 'full', 30,
			CASE WHEN p > 48 THEN (SELECT array_agg(v) FROM generate_series(31, 130) v) ELSE '{}' END, '{30}', 'edge', ''
		FROM generate_series(1, $1::integer) n, generate_series(1, 50) p`, switches)
	f.exec(`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_after, link_by, link_basis, first_read)
		SELECT org_id, infrastructure_device_id, name, oper_status, oper_status, $1::timestamptz - make_interval(days => if_index::integer * 7), $1::timestamptz - make_interval(days => if_index::integer * 7), '', $1 FROM infrastructure_interfaces`, noon)
	f.exec(`INSERT INTO port_errors (org_id, infrastructure_device_id, port, day, errors, damaged)
		SELECT 'acme', 'p' || n, '1/0/' || p, $1::date - ago, 5, 0 FROM generate_series(1, $2::integer) n, generate_series(5, 50, 5) p, generate_series(0, 60, 6) ago`, noon, switches)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, first_seen, last_seen, current, remote_device_id, remote_interface)
		SELECT 'acme', 'p' || n, '1/0/' || p, 'lldp', 'x', 'y', 'switch', $1, $1, true, 'p' || (n % $2::integer + 1), '1/0/' || p FROM generate_series(1, $2::integer) n, generate_series(51 - $3::integer, 50) p`, noon, switches, cables)
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT 'acme', ('02:00:5e:' || to_hex(n / 65536) || ':' || to_hex(n / 256 % 256) || ':' || to_hex(n % 256))::macaddr, 30, 'p' || (n % $2::integer + 1), 'sw1', '1/0/' || (n / $2::integer % 48 + 1),
			$1::timestamptz - make_interval(mins => n), $1::timestamptz - make_interval(mins => n), $1::timestamptz - make_interval(mins => n), 'moved' FROM generate_series(1, $2::integer * 96) n`, noon, switches)
}

func newManyPorts(t *testing.T, switches, cables int, statistics bool) *fixture {
	t.Helper()
	d := dbtest.New(t)
	leaveAlone(t, d)
	f := newFixtureOn(t, d.App)
	f.manyPorts(switches, cables)
	if statistics {
		analyze(t, d)
	}
	return f
}

// someWanted has each filter once.
func someWanted() map[string]portsWanted {
	since := noon.AddDate(0, 0, -90)
	return map[string]portsWanted{
		"everything": {orgID: "acme"}, "a site": {orgID: "acme", siteID: "hq"}, "a switch": {orgID: "acme", polled: "p7"}, "a text": {orgID: "acme", text: "0/17"}, "a VLAN": {orgID: "acme", vlan: 77},
		"a neighbor": {orgID: "acme", neighbor: "witch"}, "mismatches": {orgID: "acme", mismatches: []int32{1, 2, 3}}, "free ones": {orgID: "acme", freeSince: &since}, "a state": {orgID: "acme", state: 2}, "errors": {orgID: "acme", errorsSince: &since},
	}
}

// However many ports there are, Postgres looks at each of them only a few times. That has to be so without
// statistics too, because after a restore there are none for a while. Then it also goes through small tables
// instead of using an index, such as the one with the switches. What it mustn't do is to go through the ports
// or the cables for each port.
func TestIntegrationManyPorts(t *testing.T) {
	t.Parallel()
	const switches, ports, page = 100, 50 * 100, 1000
	for name, c := range map[string]struct {
		cables     int
		statistics bool
	}{"many cables": {30, true}, "few cables": {4, true}, "many cables, without statistics": {30, false}, "few cables, without statistics": {4, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// "everything" came to 99,345 of these 100,000 rows on 2026-12-26, so the next join in there is one too many.
			each, shown := 20, 50+3*switches
			if !c.statistics {
				each, shown = 20+2*switches, 50+8*switches
			}
			f := newManyPorts(t, switches, c.cables, c.statistics)
			for what, w := range someWanted() {
				sql, args := w.sql(0, maxListedPorts)
				if n := work(t, f.pool, sql, args...); n > each*ports {
					t.Errorf("%s: Postgres looks at %d rows for %d ports, want at most %d", what, n, ports, each*ports)
				}
			}
			sql, args := portsWanted{orgID: "acme"}.sql(0, 1)
			one := work(t, f.pool, sql, args...)
			sql, args = portsWanted{orgID: "acme"}.sql(0, page)
			if n := work(t, f.pool, sql, args...) - one; n > shown*page {
				t.Errorf("Postgres looks at %d rows more to show %d ports, want at most %d", n, page, shown*page)
			}
		})
	}
}
