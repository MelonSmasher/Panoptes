//go:build integration

package inventory

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationInfrastructureTables(t *testing.T) {
	t.Parallel()
	app := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, app)
	must(t, app, insertDevice, "acme", "d1", "infrastructure", "active", "hq", nil)
	const (
		device = `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
			VALUES ('acme', $1, $2, $3::text::inet, $4, $5, $6, $7)`
		vrf      = `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', $1, $2, $3)`
		override = `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', $1, $2, $3)`
	)
	must(t, app, device, "sw1", "core-1", "192.0.2.1", "hq", "lan", "east", "d1")
	must(t, app, vrf, "sw1", "guests", "lab")
	must(t, app, override, "sw1", "Ethernet1", "edge")
	try(t, app, []write{
		{"another switch", "", device, []any{"sw2", "access-1", "192.0.2.2", "hq", "lan", "east", nil}},
		{"one that nobody polls", "", device, []any{"sw2", "access-1", "2001:db8::2", "hq", "lan", nil, nil}},
		{"the same address in another space", "", device, []any{"sw2", "access-1", "192.0.2.1", "hq", "lab", "west", nil}},
		{"the same name", unique, device, []any{"sw2", "core-1", "192.0.2.2", "hq", "lan", "east", nil}},
		{"the same address", unique, device, []any{"sw2", "access-1", "192.0.2.1", "hq", "lan", "east", nil}},
		{"the same place in the inventory", unique, device, []any{"sw2", "access-1", "192.0.2.2", "hq", "lan", "east", "d1"}},
		{"a network as the address", check, device, []any{"sw2", "access-1", "192.0.2.0/24", "hq", "lan", "east", nil}},
		{"an ID with a dot", check, device, []any{"sw.2", "access-1", "192.0.2.2", "hq", "lan", "east", nil}},
		{"an eye that doesn't exist", foreignKey, device, []any{"sw2", "access-1", "192.0.2.2", "hq", "lan", "north", nil}},
		{"another organization's site", foreignKey, device, []any{"sw2", "access-1", "192.0.2.2", "o-hq", "lan", "east", nil}},
		{"a VRF in another organization's address space", foreignKey, vrf, []any{"sw1", "staff", "o-lan"}},
		{"a VRF twice", unique, vrf, []any{"sw1", "guests", "lan"}},
		{"the name and the address of one that's out of service", "", `WITH gone AS (UPDATE infrastructure_devices SET out_of_service_at = now() RETURNING 1)
			SELECT count(*) FROM gone`, nil},
		{"an override that doesn't exist", check, override, []any{"sw1", "Ethernet2", "maybe"}},
		{"taking the switch away, with all that belongs to it", "", `DELETE FROM infrastructure_devices`, nil},
	})
}

// The api tells people which rule they broke by the constraint's name.
func TestIntegrationInfrastructureRulesAreNamed(t *testing.T) {
	t.Parallel()
	app := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, app)
	const device = `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		VALUES ('acme', $1, $2, $3::text::inet, 'hq', 'lan')`
	must(t, app, device, "sw1", "core-1", "192.0.2.1")
	for want, args := range map[string][]any{
		"infrastructure_devices_one_per_address": {"sw2", "access-1", "192.0.2.1"},
		"infrastructure_devices_one_per_name":    {"sw2", "core-1", "192.0.2.2"},
	} {
		_, err := app.Exec(t.Context(), device, args...)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.ConstraintName != want {
			t.Errorf("got %v, want a violation of %s", err, want)
		}
	}
}
