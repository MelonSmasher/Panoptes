//go:build integration

package db_test

import (
	"testing"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// With the upgrade, every switch is asked how its ports are doing, and so is each that comes later. The eyes that read any hear of it, and
// nobody else gets a config because of that.
func TestIntegrationUpgradePortHealthForAll(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	sqlDB := stdlib.OpenDBFromPool(owner)
	defer func() { _ = sqlDB.Close() }()
	p, err := db.NewProvider(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), beforeMigration(t, "_snmp-decoders_port_health_for_all.sql")); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id, config_incomplete_since) VALUES ('acme', 'reads', 'hq', 'Reads', 'lan', NULL), ('acme', 'scans', 'hq', 'Scans', 'lan', NULL), ('acme', 'waits', 'hq', 'Waits', 'lan', '2026-01-02')`)
	add := func(id, address, eye string) {
		t.Helper()
		exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', '` + id + `', '` + id + `', '` + address + `', 'hq', 'lan', nullif('` + eye + `', ''))`)
		exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version) VALUES ('acme', '` + id + `', 'x', 'v2c')`)
	}
	add("core", "192.0.2.1", "reads")
	add("edge", "192.0.2.2", "reads")
	add("attic", "192.0.2.3", "waits")
	add("shelf", "192.0.2.4", "")
	exec(`UPDATE infrastructure_snmp SET port_health = true WHERE infrastructure_device_id = 'edge'`)
	text := func(sql string) (s string) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), sql).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	const on = `SELECT coalesce(string_agg(infrastructure_device_id, ' ' ORDER BY infrastructure_device_id), '') FROM infrastructure_snmp WHERE port_health`
	if got := text(on); got != "edge" {
		t.Fatalf("before the upgrade, it's on for %q", got)
	}
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	add("new", "192.0.2.5", "scans")
	if got := text(on); got != "attic core edge new shelf" {
		t.Errorf("after the upgrade, it's on for %q", got)
	}
	if got := text(`SELECT string_agg(eye_id || ' ' || (config_incomplete_since > '2026-02-01'), ', ' ORDER BY eye_id) FROM eyes WHERE config_incomplete_since IS NOT NULL`); got != "reads true, waits false" {
		t.Errorf("these get a config: %s", got)
	}
}
