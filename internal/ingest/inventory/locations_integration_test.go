//go:build integration

package inventory

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationLocationTables(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	seed(t, app)
	must(t, app, insertDevice, "acme", "d1", "infrastructure", "active", "hq", nil)
	must(t, app, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		VALUES ('acme', 'sw1', 'core-1', '192.0.2.1', 'hq', 'lan', 'east', 'd1'), ('acme', 'sw2', 'access-1', '192.0.2.2', 'hq', 'lan', 'east', NULL)`)
	const (
		state = `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, now())`
		port  = `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, role, role_reason, leads_to)
			VALUES ('acme', $1, $2, 1, 6, true, $3, $4, $5)`
		neighbor = `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current, remote_device_id)
			VALUES ('acme', $1, 'p1', $2, '00:00:5e:00:53:02', 'p9', '2026-12-01', $3::text::timestamptz, true, $4)`
		run = `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at, last_at)
			VALUES ('acme', $1, '00:00:5e:00:53:0a', $2, 'p1', '2026-12-01', $3::text::timestamptz)`
		location = `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			VALUES ('acme', '00:00:5e:00:53:0a', $1, 'sw1', $2, 'p1', '2026-12-01', $3::text::timestamptz, true)`
		history = `INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
			VALUES ('acme', '00:00:5e:00:53:0a', 30, 'sw1', 'd1', 'p1', '2026-12-01', '2026-12-02', '2026-12-03', $1)`
	)
	must(t, app, state, "sw1")
	must(t, app, port, "sw1", "p1", "uplink", "neighbor", "sw2")
	must(t, app, neighbor, "sw1", "lldp", "2026-12-02", "sw2")
	must(t, app, run, "sw1", 30, nil)
	must(t, app, location, 30, "d1", "2026-12-02")
	try(t, app, []write{
		{"the state of a device that nobody added", foreignKey, state, []any{"sw3"}},
		{"another port", "", port, []any{"sw1", "p2", "edge", "", nil}},
		{"the same port", unique, port, []any{"sw1", "p1", "edge", "", nil}},
		{"a role that doesn't exist", check, port, []any{"sw1", "p2", "trunk", "", nil}},
		{"a reason that doesn't exist", check, port, []any{"sw1", "p2", "uplink", "because", nil}},
		{"a port that leads to nowhere", foreignKey, port, []any{"sw1", "p2", "uplink", "address", "sw3"}},
		{"a neighbor over both protocols", "", neighbor, []any{"sw1", "cdp", "2026-12-02", nil}},
		{"a neighbor over Extreme's protocol", "", neighbor, []any{"sw1", "edp", "2026-12-02", nil}},
		{"a neighbor over another protocol", check, neighbor, []any{"sw1", "fdp", "2026-12-02", nil}},
		{"a neighbor that was last seen before it was first seen", check, neighbor, []any{"sw1", "cdp", "2026-11-30", nil}},
		{"an address in an unknown VLAN", "", run, []any{"sw1", 0, "2026-12-02"}},
		{"an address in a VLAN that can't be", check, run, []any{"sw1", 4095, nil}},
		{"an address that left before it came", check, run, []any{"sw1", 40, "2026-11-30"}},
		{"a location in another VLAN", "", location, []any{40, "d1", "2026-12-02"}},
		{"two locations in one VLAN", unique, location, []any{30, "d1", "2026-12-02"}},
		{"a location on a switch that isn't in the inventory", foreignKey, location, []any{40, "d9", "2026-12-02"}},
		{"history", "", history, []any{"moved"}},
		{"history for no reason", check, history, []any{""}},
		{"changing history", denied, `UPDATE location_history SET port = 'p2'`, nil},
		{"deleting history", denied, `DELETE FROM location_history`, nil},
		{"a MAC address of an interface twice over", "", `UPDATE infrastructure_interfaces SET mac = '00:00:5e:00:53:02'`, nil},
	})

	// Taking a switch away leaves the others as they are, and the locations for ingest to end.
	must(t, app, `DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'sw2'`)
	must(t, app, `DO $$ BEGIN
		ASSERT (SELECT leads_to IS NULL AND role = 'uplink' FROM infrastructure_interfaces), 'the port still leads to it';
		ASSERT (SELECT remote_device_id IS NULL AND current FROM infrastructure_neighbors), 'the neighbor is still it';
	END $$`)
	must(t, app, `DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'sw1'`)
	must(t, app, `DO $$ BEGIN
		ASSERT NOT EXISTS (SELECT 1 FROM infrastructure_state) AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_neighbors) AND NOT EXISTS (SELECT 1 FROM forwarding_runs), 'something of the switch is left';
		ASSERT (SELECT count(*) = 1 FROM locations), 'the location went with it';
	END $$`)
}
