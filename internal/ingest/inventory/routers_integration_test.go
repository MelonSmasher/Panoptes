//go:build integration

package inventory

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationRouterCacheTables(t *testing.T) {
	t.Parallel()
	app := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, app)
	must(t, app, insertDevice, "acme", "d1", "mac", "active", "hq", nil)
	must(t, app, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'r1', 'router-1', '192.0.2.1', 'hq', 'lan', 'east')`)
	const (
		poll    = `INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', $1, '2026-12-01')`
		day     = `INSERT INTO router_days (org_id, infrastructure_device_id, day, hours) VALUES ('acme', $1, '2026-12-01', $2)`
		listing = `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, floor_at, first_at, last_at, end_at, poll_interval)
			VALUES ('acme', $1, 'r1', $2, $3::text::inet, '00:00:5e:00:53:0a', $4::text::timestamptz, '2026-12-02', $5::text::timestamptz, $6::text::timestamptz, '5 minutes')`
		unsettled = `INSERT INTO unsettled_addresses (org_id, address_space_id, ip, since, announced_device_id) VALUES ('acme', $1, '198.51.100.7', '2026-12-01', $2)`
	)
	must(t, app, poll, "r1")
	must(t, app, day, "r1", 1<<23)
	must(t, app, listing, "l1", "lan", "198.51.100.7", nil, nil, nil)
	must(t, app, unsettled, "lan", "d1")
	try(t, app, []write{
		{"a cache of a device that nobody added", foreignKey, poll, []any{"r2"}},
		{"the same poll", unique, poll, []any{"r1"}},
		{"a day of a device that nobody added", foreignKey, day, []any{"r2", 1}},
		{"the same day", unique, day, []any{"r1", 1}},
		{"one that's over", "", listing, []any{"l2", "lan", "198.51.100.7", "2026-12-01", "2026-12-03", "2026-12-04"}},
		{"another one with the same ID", unique, listing, []any{"l1", "lan", "198.51.100.8", nil, nil, nil}},
		{"one that's over, and nobody knows when it was last seen", check, listing, []any{"l2", "lan", "198.51.100.7", nil, nil, "2026-12-04"}},
		{"one that was over before it began", check, listing, []any{"l2", "lan", "198.51.100.7", nil, "2026-12-01", "2026-12-04"}},
		{"one that began before it could", check, listing, []any{"l2", "lan", "198.51.100.7", "2026-12-02", nil, nil}},
		{"a network", check, listing, []any{"l2", "lan", "198.51.100.0/24", nil, nil, nil}},
		{"another organization's address space", foreignKey, listing, []any{"l2", "o-lan", "198.51.100.7", nil, nil, nil}},
		{"an address that's unsettled already", unique, unsettled, []any{"lan", nil}},
		{"the same one in another address space", "", unsettled, []any{"lab", nil}},
		{"one that was announced for nobody we know", foreignKey, unsettled, []any{"lab", "d9"}},
	})
	must(t, app, `DELETE FROM infrastructure_devices`)
	must(t, app, `DO $$ BEGIN
		ASSERT NOT EXISTS (SELECT 1 FROM router_polls) AND NOT EXISTS (SELECT 1 FROM router_days) AND NOT EXISTS (SELECT 1 FROM router_listings), 'something of the router is left';
	END $$`)
}

// A day only counts an hour in which the cache was read, and not every reading.
func TestIntegrationRouterDayWithoutHours(t *testing.T) {
	t.Parallel()
	app := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, app)
	must(t, app, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'r1', 'router-1', '192.0.2.1', 'hq', 'lan', 'east')`)
	const day = `INSERT INTO router_days (org_id, infrastructure_device_id, day, hours) VALUES ('acme', 'r1', $1::text::date, $2)`
	try(t, app, []write{
		{"a day without a reading", check, day, []any{"2026-12-01", 0}},
		{"a day with 25 hours", check, day, []any{"2026-12-01", 1 << 24}},
		{"a whole day", "", day, []any{"2026-12-01", 1<<24 - 1}},
	})
}
