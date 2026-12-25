//go:build integration

package indexer

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// What it takes to read some devices depends on them, and not on how many others there are. Postgres
// decides how to go about it by what it knows of the tables, so this has a few thousand rows in each.
func TestIntegrationReadingSomeDevicesOfMany(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	const devices, batch = 4000, 500
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'One')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', id, 1, 'mac', 'active', now(), false, 'hq', now(), now(), now() FROM d UNION ALL SELECT 'acme', 's' || i, 1, 'infrastructure', 'active', now(), false, 'hq', now(), now(), now() FROM generate_series(1, 100) i`,
		`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', mac, id FROM d`,
		`INSERT INTO device_names (org_id, device_id, source, mac, name, reporter, first_seen, last_seen) SELECT 'acme', id, 'dhcp', mac, 'host-' || i, 'east', now(), now() FROM d`,
		`INSERT INTO dhcp_clients (org_id, mac, address_space_id, vendor_class, vendor_class_at) SELECT 'acme', mac, 'lan', 'example', now() FROM d`,
		`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT 'acme', 'lan', ip, 1 FROM d`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
			SELECT 'acme', 'b' || i, 'lan', ip, mac, id, 1, now(), now(), now(), '30 minutes', '[{"reporter": "east"}]' FROM d`,
		`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
			SELECT 'acme', id, 'mdns', 'tcp', 80, 'x' || i, 'lan', ip, '', 'east', now(), now() FROM d`,
		`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
			SELECT 'acme', 'lan', ip, 'tcp', p, 1, id, '', 'w1', now(), now(), now() FROM d, unnest(ARRAY[22, 80]) p`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			SELECT 'acme', 'sw' || i, 'switch-' || i, '10.9.0.0'::inet + i, 'hq', 'lan', 's' || i FROM generate_series(1, 100) i`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT 'acme', 'sw' || i, now() FROM generate_series(1, 100) i`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) SELECT 'acme', 'sw' || i, '0/' || p, p, 6, true FROM generate_series(1, 100) i, generate_series(1, 48) p`,
		`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			SELECT 'acme', mac, 1, 'sw' || 1 + i % 100, 's' || 1 + i % 100, '0/' || 1 + i / 100, now(), now(), true FROM d`,
		// Switches have dozens of MAC addresses, and a host for virtual machines thousands. By that, Postgres
		// thinks that everyone has a few.
		`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('06:00:00:00:' || to_hex(i) || ':' || to_hex(p))::macaddr, 's' || i FROM generate_series(1, 100) i, generate_series(1, 48) p`,
		`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('0a:00:00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256))::macaddr, 's1' FROM generate_series(1, 3000) i`,
		`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			SELECT 'acme', mac, 1, 'sw1', 's1', '0/1', now(), now(), true FROM device_macs WHERE device_id = 's1'`,
		`INSERT INTO dhcp_clients (org_id, mac, address_space_id, vendor_class, vendor_class_at) SELECT 'acme', mac, 'lan', 'example', now() FROM device_macs WHERE device_id = 's1'`,
	} {
		exec(t, d.App, `WITH d AS (SELECT i, 'd' || i AS id, ('02:00:00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256))::macaddr AS mac, '10.0.0.0'::inet + i AS ip
			FROM generate_series(1, `+strconv.Itoa(devices)+`) i) `+sql)
	}
	d.Analyze(t)
	var orgs, ids []string
	for i := range batch {
		orgs, ids = append(orgs, "acme"), append(ids, fmt.Sprint("d", 1+i*devices/batch))
	}
	for i, p := range parts {
		if n := dbtest.Work(t, d.App, unlimited(p.sql), orgs, ids); n > 25*devices {
			t.Errorf("part %d: Postgres looks at %d rows for %d devices of %d:\n%s", i, n, batch, devices, p.sql)
		} else {
			t.Logf("part %d: %d", i, n)
		}
	}
}

// A batch may have just one changed device, even when every device has a known OS.
func TestIntegrationSupportOfOneDevice(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec(t, d.App, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(t, d.App, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, 3000) i`)
	exec(t, d.App, `INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons)
		SELECT org_id, device_id, 'os', 'ios-xe', '17.1.2', 1, false, 'snmp', 'example', '[]' FROM devices`)
	exec(t, d.Owner(t), `INSERT INTO vuln_support VALUES ('cisco-ios-xe', '17.1', '{"EOL":"2025-01-01"}')`)
	d.Analyze(t)
	if n := dbtest.Work(t, d.App, supportForBatch, []string{"acme"}, []string{"d1"}); n > 500 {
		t.Errorf("reading one support date took %d rows", n)
	}
}
