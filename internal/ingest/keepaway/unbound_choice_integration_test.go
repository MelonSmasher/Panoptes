//go:build integration

package keepaway

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/chosen"
	"github.com/melonsmasher/panoptes/internal/results"
)

// Waiting for a binding must not repeat a refusal that this device already
// received. A later choice for this device says nothing about other MACs.
func TestIntegrationUnboundDeviceKeepsANewerChoice(t *testing.T) {
	t.Parallel()
	for _, owner := range []string{"d-less", "missing"} {
		t.Run(owner, func(t *testing.T) {
			t.Parallel()
			i := installed(t)
			ctx := t.Context()
			if owner == "missing" {
				i.do(`DELETE FROM device_macs WHERE device_id='d-less'`)
			}
			apply := func(tx pgx.Tx) error {
				_, err := decide(ctx, tx, "acme", owner, []byte(`{"off":true,"camera":{"allowed":false,"by":"u","at":"2026-01-01T00:00:00Z"},"vnc":{"allowed":false,"by":"u","at":"2026-01-01T00:00:00Z"},"macs":["00:00:5e:00:53:a1","00:00:5e:00:53:ad"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`))
				return err
			}
			if err := pgx.BeginFunc(ctx, i.pool, apply); err != nil {
				t.Fatal(err)
			}
			found := func(id string) {
				t.Helper()
				if err := pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) error {
					return chosen.Found(ctx, tx, "acme", []string{id}, nil, func(id string, c chosen.Choice) error { return withoutPictures(ctx, tx, "acme", id, c) })
				}); err != nil {
					t.Fatal(err)
				}
			}
			if owner == "missing" {
				i.do(`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:a1','d-less')`)
				found("d-less")
			}
			const scan = `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`
			i.check("the refusal applied before a binding", scan, "1")
			now := i.now()
			if err := pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) error {
				if err := results.Configure(ctx, tx, "acme", "d-less", results.Settings{}, now); err != nil {
					return err
				}
				_, err := results.AllowScreens(ctx, tx, "acme", []identity.DeviceID{"d-less"}, true, "owner", now)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			i.do(`INSERT INTO bindings (org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,last_observed,source_interval)
				VALUES ('acme','found','lan','192.0.2.21','d-less',1,now(),now(),'5 minutes')`)
			found("d-less")
			i.check("the current scan choice wins", scan, "0")
			i.check("the current screen choice wins", `SELECT allowed::text FROM picture_choices WHERE device_id='d-less' AND kind='vnc'`, "true")
			i.check("an independent camera refusal stays in place", `SELECT allowed::text FROM picture_choices WHERE device_id='d-less' AND kind='camera'`, "false")
			i.do(newDevice("sibling", "mac"), `INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:ad','sibling')`)
			found("sibling")
			i.check("other MAC remains restricted", `SELECT count(*)::text FROM enrichment_settings e JOIN picture_choices p USING (org_id,device_id)
				WHERE device_id='sibling' AND e.off AND p.kind='vnc' AND NOT p.allowed`, "1")
		})
	}
}

// D was already known with the first MAC in both copies of the backup. Its
// new choice applies only to D. The other MAC still waits on the next restore.
func TestIntegrationRemainingMACSurvivesAnotherRestore(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"default", "custom interval", "previously off"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, second, latest := installed(t), installed(t), installed(t)
			if name == "previously off" {
				for _, i := range []installation{first, second} {
					i.do(`INSERT INTO enrichment_settings (org_id,device_id,off) VALUES ('acme','d-less',true)`)
				}
			}
			backup := first.now()
			f := File{Dir: t.TempDir()}
			latest.says("device.scans_changed", "d-less",
				`INSERT INTO enrichment_settings (org_id,device_id,off) VALUES ('acme','d-less',true)`,
				`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:ad','d-less')`,
				`INSERT INTO bindings (org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,last_observed,source_interval)
				VALUES ('acme','was','lan','192.0.2.20','d-less',1,now(),now(),'5 minutes')`)
			latest.sync(f)
			first.restore(f, backup)
			ctx := t.Context()
			found := func(i installation, id string) {
				t.Helper()
				if err := pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) error {
					return chosen.Found(ctx, tx, "acme", []string{id}, nil, func(id string, c chosen.Choice) error { return withoutPictures(ctx, tx, "acme", id, c) })
				}); err != nil {
					t.Fatal(err)
				}
			}
			first.check("initial refusal", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`, "1")
			settings := results.Settings{}
			if name == "custom interval" {
				settings.Every = results.MinEvery
			}
			now := first.now()
			if err := pgx.BeginFunc(ctx, first.pool, func(tx pgx.Tx) error {
				return results.Configure(ctx, tx, "acme", "d-less", settings, now)
			}); err != nil {
				t.Fatal(err)
			}
			first.says("device.scans_changed", "d-less")
			first.do(`INSERT INTO bindings (org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,last_observed,source_interval)
				VALUES ('acme','bound','lan','192.0.2.21','d-less',1,now(),now(),'5 minutes')`)
			found(first, "d-less")
			const off = `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`
			first.check("current choice at first binding", off, "0")
			const interval = `SELECT coalesce((SELECT extract(epoch FROM every)::integer::text FROM enrichment_settings WHERE device_id='d-less'),'default')`
			if name == "custom interval" {
				first.check("the current one-hour interval survives binding", interval, "3600")
			}
			first.sync(f)
			second.restore(f, backup)
			second.check("current choice after restore", off, "0")
			// The backup has no explicit interval. Its default could be
			// slower than one hour, so a restore cannot replace it.
			second.check("no increase over the unknown default", interval, "default")
			second.do(newDevice("other", "mac"), `INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:ad','other')`)
			found(second, "other")
			second.check("second device's restriction", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='other' AND off`, "1")
			second.check("first device unaffected", off, "0")
		})
	}
}
