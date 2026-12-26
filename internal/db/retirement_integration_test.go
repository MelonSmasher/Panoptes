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
    SELECT 'acme',k,k,'hq','lan','192.0.2.1',now()-interval '1 day',14 FROM unnest(ARRAY['retired','manual','kept']) k`)
	exec(`INSERT INTO audit_log(org_id,entry_id,at,actor_kind,action,object_kind,object_id,details)
    SELECT org_id,infrastructure_device_id,out_of_service_at,'nobody','switch.out_of_service','switch',infrastructure_device_id,'{"silent_days":14}' FROM infrastructure_devices`)
	if _, err := provider.DownTo(t.Context(), beforeMigration(t, "_api_retire_silent_gear.sql")); err != nil {
		t.Fatal(err)
	}
	// Before that, a person had kept this one out for good. Since when it's out stays as it was.
	exec(`INSERT INTO audit_log(org_id,entry_id,at,actor_kind,actor_id,action,object_kind,object_id)
    SELECT org_id,'kept by a person',out_of_service_at+interval '1 hour','user','ash','switch.out_of_service','switch',infrastructure_device_id FROM infrastructure_devices WHERE infrastructure_device_id='kept'`)
	exec(`UPDATE infrastructure_devices SET out_of_service_at=NULL WHERE infrastructure_device_id='manual'`)
	exec(`UPDATE infrastructure_devices SET out_of_service_at=now() WHERE infrastructure_device_id='manual'`)
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	var kept int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM infrastructure_devices WHERE (infrastructure_device_id IN ('manual','kept') AND retired_after IS NULL) OR (infrastructure_device_id='retired' AND retired_after=14)`).Scan(&kept); err != nil || kept != 3 {
		t.Fatalf("stops preserved %d: %v", kept, err)
	}
}

// The setting goes on for everybody who has never had it, and the log says so.
func TestIntegrationSilentGearGoesOut(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	want := func(what, sql, want string) {
		t.Helper()
		var got string
		if err := owner.QueryRow(t.Context(), sql).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %s, want %s: %v", what, got, want, err)
		}
	}
	const weeks = `SELECT string_agg(org_id || ' ' || gear_silent_weeks, ',' ORDER BY org_id) FROM organizations`
	if _, err := provider.DownTo(t.Context(), beforeMigration(t, "_api_silent_gear_goes_out.sql")); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO organizations(org_id,name) VALUES ('acme','Acme')`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO organizations(org_id,name,gear_silent_weeks) VALUES ('slow','Slow',5)`); err != nil {
		t.Fatal(err)
	}
	want("before", weeks, "acme 0,slow 5")
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO organizations(org_id,name) VALUES ('new','New')`); err != nil {
		t.Fatal(err)
	}
	want("after", weeks, "acme 2,new 2,slow 5")
	want("in the log", `SELECT string_agg(org_id || ' ' || actor_kind || ' ' || action || ' ' || length(entry_id), ',') FROM audit_log`, "acme nobody gear.goes_out_by_itself 26")
	if _, err := provider.DownTo(t.Context(), beforeMigration(t, "_api_silent_gear_goes_out.sql")); err != nil {
		t.Fatal(err)
	}
	want("back again", weeks, "acme 0,new 0,slow 0")
}
