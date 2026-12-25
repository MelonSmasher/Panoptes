//go:build integration

package api

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationVisitorsSkipOtherLocationHistory(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t))
	f.networks()
	f.device("acme", "switch", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'sw', 'Core', '192.0.2.1', 'hq', 'lan', 'switch')`)
	f.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at)
		VALUES ('acme', 'v', 'lan', '192.0.2.0/24', '{10}', now() - interval '1 day')`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, visitor_since)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', now(), false, now(), now(), now(), CASE WHEN i <= 250 THEN now() END FROM generate_series(1, 1000) i`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id)
		SELECT 'acme', ('0200' || lpad(to_hex(i), 8, '0'))::macaddr, 'd' || i FROM generate_series(1, 1000) i`)
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT 'acme', mac, 10, 'sw', 'switch', '1', at, at, at, 'moved' FROM device_macs,
			(SELECT now() - i * interval '1 hour' AS at FROM generate_series(1, 10) i) x`)
	d.Analyze(t)
	if n := dbtest.Work(t, d.App, visitorNetworksSQL, "acme", "", f.clock.now()); n > 15000 {
		t.Errorf("listing a network with 250 visitors took %d rows", n)
	}
}
