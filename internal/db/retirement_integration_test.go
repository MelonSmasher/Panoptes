//go:build integration

package db_test

import (
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The preceding version can bring a switch back and stop it by hand.
// Restoring the retirement column must not undo that decision.
func TestIntegrationRetirementUpgrade(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations(org_id,name) VALUES ('acme','Acme')`)
	exec(`INSERT INTO address_spaces(org_id,address_space_id,name) VALUES ('acme','lan','LAN')`)
	exec(`INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES ('acme','hq','HQ','lan')`)
	exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,site_id,address_space_id,address,out_of_service_at,retired_after)
    SELECT 'acme',k,k,'hq','lan','192.0.2.1',now()-interval '1 day',14 FROM unnest(ARRAY['retired','manual']) k`)
	exec(`INSERT INTO audit_log(org_id,entry_id,at,actor_kind,action,object_kind,object_id,details)
    SELECT org_id,infrastructure_device_id,out_of_service_at,'nobody','switch.out_of_service','switch',infrastructure_device_id,'{"silent_days":14}' FROM infrastructure_devices`)
	if _, err := provider.DownTo(t.Context(), beforeMigration(t, "_api_retire_silent_gear.sql")); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE infrastructure_devices SET out_of_service_at=NULL WHERE infrastructure_device_id='manual'`)
	exec(`UPDATE infrastructure_devices SET out_of_service_at=now() WHERE infrastructure_device_id='manual'`)
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	var kept int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM infrastructure_devices WHERE (infrastructure_device_id='manual' AND retired_after IS NULL) OR (infrastructure_device_id='retired' AND retired_after=14)`).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("stops preserved %d: %v", kept, err)
	}
}
