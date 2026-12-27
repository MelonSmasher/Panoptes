//go:build integration

package keepaway

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/chosen"
)

// A move between the two decisions to leave the device alone does not make
// the second decision as old as the first one.
func TestIntegrationDenialFollowsDeviceAfterTwoRestores(t *testing.T) {
	t.Parallel()
	first, middle, latest := installed(t), installed(t), installed(t)
	const binding = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b', 'lan', '`
	const end = `', 'd-again', 1, now(), now(), '5 minutes')`
	first.do(binding + "192.0.2.10" + end)
	a := first.now()
	middle.says("device.scans_changed", "d-again", `DELETE FROM enrichment_settings WHERE device_id = 'd-again'`)
	b := middle.now()
	latest.says("device.scans_changed", "d-again", binding+"192.0.2.11"+end)
	f := File{Dir: t.TempDir()}
	latest.sync(f.next())
	first.restore(f, a)
	middle.restore(f, b)
	middle.check("denial after a move", `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'd-again' AND off`, "1")
}

func TestIntegrationEnablingScansDoesNotEnablePictures(t *testing.T) {
	t.Parallel()
	live, backup := installed(t), installed(t)
	f := File{Dir: t.TempDir()}
	backup.do(`DELETE FROM enrichment_settings WHERE device_id = 'd-again'`,
		`INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) VALUES ('acme','d-again','camera',false,'u',now())`,
		`UPDATE picture_settings SET allowed = true WHERE kind = 'camera'`)
	at := backup.now()
	live.sync(f)
	live.says("device.scans_changed", "d-again", `DELETE FROM enrichment_settings WHERE device_id = 'd-again'`)
	live.sync(f)
	backup.restore(f, at)
	backup.check("explicit camera refusal", `SELECT count(*)::text FROM picture_choices WHERE device_id = 'd-again' AND kind = 'camera' AND NOT allowed`, "1")
}

func TestIntegrationTemporaryDenialsSurviveReplayAsTemporary(t *testing.T) {
	t.Parallel()
	i := installed(t)
	i.do(`INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
		VALUES ('acme','pending',1,'provisional','active',now(),false,now(),now(),now())`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme','pending','lan','192.0.2.20','pending',1,now(),now(),'5 minutes')`)
	apply := func(id, raw string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
			_, err := decide(t.Context(), tx, "acme", id, []byte(raw))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	const original = `"camera":{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"},"macs":["00:00:5e:00:53:04"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`
	apply("absent", `{"off":false,`+original)
	apply("absent", `{"off":true,`+original)
	const borrowed = `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'pending' AND off AND waiting_off`
	i.check("additional scan denial for existing claimant", borrowed, "1")
	apply("pending", `{"vnc":{"allowed":false,"by":"u","at":"2026-02-02T00:00:00Z"}}`)
	i.check("scan denial is still temporary", borrowed, "1")
	i.check("camera denial is still temporary", `SELECT count(*)::text FROM picture_choices WHERE device_id = 'pending' AND kind = 'camera' AND waiting_revision = revision`, "1")
	i.check("VNC denial is independent", `SELECT count(*)::text FROM picture_choices WHERE device_id = 'pending' AND kind = 'vnc' AND NOT allowed AND waiting_revision IS DISTINCT FROM revision`, "1")

	// Once the old device turns up elsewhere, only the owner's VNC refusal remains here.
	i.do(`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:04','d-less')`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme','found','lan','192.0.2.21','d-less',1,now(),now(),'5 minutes')`)
	if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
		return chosen.Found(t.Context(), tx, "acme", []string{"d-less"}, nil, func(id string, c chosen.Choice) error {
			return withoutPictures(t.Context(), tx, "acme", id, c)
		})
	}); err != nil {
		t.Fatal(err)
	}
	i.check("the address is no longer restricted", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='pending' AND off`, "0")
	i.check("only VNC is denied at the address", `SELECT string_agg(kind, ',') FROM picture_choices WHERE device_id='pending' AND NOT allowed`, "vnc")
	i.check("the old device has both restrictions", `SELECT count(*)::text FROM enrichment_settings e JOIN picture_choices p USING (org_id,device_id)
		WHERE device_id='d-less' AND e.off AND NOT e.waiting_off AND p.kind='camera' AND NOT p.allowed AND p.waiting_revision IS DISTINCT FROM p.revision`, "1")
}

// A MAC already in the backup without a binding proves no more about the
// old address than hearing that MAC unbound immediately after restore.
func TestIntegrationRestoringAnUnboundMAC(t *testing.T) {
	t.Parallel()
	i := installed(t)
	i.do(newDevice("pending", "provisional"),
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme','pending','lan','192.0.2.20','pending',1,now(),now(),'5 minutes')`)
	if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
		_, err := decide(t.Context(), tx, "acme", "before", []byte(`{"off":true,"macs":["00:00:5e:00:53:a1"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	i.check("unbound device is restricted", `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'd-less' AND off AND NOT waiting_off`, "1")
	i.check("old address is also held", `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'pending' AND off AND waiting_off`, "1")
}

func TestIntegrationIntervalChangePreservesWaitingRefusal(t *testing.T) {
	t.Parallel()
	i := installed(t)
	i.do(`UPDATE picture_settings SET allowed = true WHERE kind = 'camera'`,
		`INSERT INTO waiting_choices (org_id, device_id, off, profile, camera, macs, places)
		VALUES ('acme','gone',false,'default','{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"}','{00:00:5e:00:53:04}','[]')`)
	if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
		_, err := decide(t.Context(), tx, "acme", "gone", []byte(`{"hours":48,"macs":["00:00:5e:00:53:04"]}`))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	i.do(`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:04','d-less')`)
	if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
		return chosen.Found(t.Context(), tx, "acme", []string{"d-less"}, nil, func(id string, c chosen.Choice) error {
			return withoutPictures(t.Context(), tx, "acme", id, c)
		})
	}); err != nil {
		t.Fatal(err)
	}
	i.check("camera refusal on return", `SELECT count(*)::text FROM picture_choices WHERE device_id='d-less' AND kind='camera' AND NOT allowed`, "1")
}

func TestIntegrationResetReleasesOnlyItsOwnTemporaryHold(t *testing.T) {
	t.Parallel()
	live, backup := installed(t), installed(t)
	f := File{Dir: t.TempDir()}
	live.do(newDevice("absent", "mac"),
		`INSERT INTO enrichment_settings (org_id,device_id,off) VALUES ('acme','absent',true)`)
	live.sync(f)
	backup.do(newDevice("pending", "provisional"), newDevice("shared", "provisional"), newDevice("explicit", "provisional"),
		`INSERT INTO enrichment_settings (org_id,device_id,off,waiting_off) VALUES ('acme','pending',true,true), ('acme','shared',true,true), ('acme','explicit',true,false)`,
		`INSERT INTO waiting_choices (org_id,device_id,off,profile,macs,places,lent)
		VALUES ('acme','absent',true,'default','{00:00:5e:00:53:04}','[]','{pending,shared,explicit}'),
		('acme','other',true,'default','{00:00:5e:00:53:05}','[]','{shared}')`)
	at := backup.now()
	live.says("device.scans_changed", "absent", `DELETE FROM enrichment_settings WHERE device_id='absent'`)
	live.sync(f)
	backup.restore(f, at)
	backup.check("remaining holds", `SELECT string_agg(device_id,',' ORDER BY device_id) FROM enrichment_settings WHERE device_id IN ('pending','shared','explicit') AND off`, "explicit,shared")
	backup.check("remaining owner", `SELECT string_agg(device_id,',') FROM waiting_choices`, "other")
}

func TestIntegrationTemporaryRefusalKeepsPriorPictureDecision(t *testing.T) {
	t.Parallel()
	for _, changed := range []bool{true, false} {
		name := "same revision"
		if changed {
			name = "newer refusal"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			i := installed(t)
			i.do(newDevice("pending", "provisional"),
				`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
					VALUES ('acme','pending','lan','192.0.2.20','pending',1,now(),now(),'5 minutes')`,
				`INSERT INTO picture_choices (org_id, device_id,kind,allowed,said_by,said_at) VALUES ('acme','pending','vnc',true,'original','2026-02-01')`)
			if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
				_, err := decide(t.Context(), tx, "acme", "absent", []byte(`{"vnc":{"allowed":false,"by":"other","at":"2026-02-02T00:00:00Z"},"macs":["00:00:5e:00:53:04"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			const decision = `SELECT coalesce((SELECT concat(allowed,' ',said_by) FROM picture_choices WHERE device_id='pending' AND kind='vnc'),'none')`
			i.check("while the owner is unknown", decision, "f other")
			want := "t original"
			if changed {
				i.do(`UPDATE picture_choices SET revision=DEFAULT, allowed=false, said_by='later', said_at=now() WHERE device_id='pending'`)
				want = "f later"
			}
			i.do(`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:04','d-less')`,
				`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
					VALUES ('acme','found','lan','192.0.2.21','d-less',1,now(),now(),'5 minutes')`)
			if err := pgx.BeginFunc(t.Context(), i.pool, func(tx pgx.Tx) error {
				return chosen.Found(t.Context(), tx, "acme", []string{"d-less"}, nil, func(id string, c chosen.Choice) error { return withoutPictures(t.Context(), tx, "acme", id, c) })
			}); err != nil {
				t.Fatal(err)
			}
			i.check("after the owner is known", decision, want)
			i.check("nothing granted to the actual owner", `SELECT count(*)::text FROM picture_choices WHERE device_id='d-less' AND kind='vnc' AND NOT allowed`, "1")
		})
	}
}

// The first restore maps a refusal to the backup's device ID. A second
// restore knows that ID and MAC, but has no binding for it yet.
func TestIntegrationSameUnboundDeviceKeepsItsPreviousAddress(t *testing.T) {
	t.Parallel()
	earliest, first, latest := installed(t), installed(t), installed(t)
	before := earliest.now()
	first.do(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme','bound','lan','192.0.2.20','d-less',1,now(),now(),'5 minutes')`)
	a := first.now()
	latest.do(newDevice("renamed", "mac"), `UPDATE device_macs SET device_id = 'renamed' WHERE device_id = 'd-less'`)
	latest.says("device.scans_changed", "renamed", `INSERT INTO enrichment_settings (org_id,device_id,off) VALUES ('acme','renamed',true)`)
	f := File{Dir: t.TempDir()}
	latest.sync(f.next())
	first.restore(f, a)
	first.check("refusal moved to the old ID", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`, "1")
	earliest.restore(f, before)
	earliest.check("unbound device stays restricted", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`, "1")
	earliest.do(newDevice("pending", "provisional"), `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme','pending','lan','192.0.2.20','pending',1,now(),now(),'5 minutes')`)
	if err := pgx.BeginFunc(t.Context(), earliest.pool, func(tx pgx.Tx) error {
		return chosen.Seen(t.Context(), tx, "acme", []string{"pending"}, func(id string, c chosen.Choice) error { return withoutPictures(t.Context(), tx, "acme", id, c) })
	}); err != nil {
		t.Fatal(err)
	}
	earliest.check("an answer at the old address is held", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='pending' AND off AND waiting_off`, "1")
	earliest.check("the journal retains the address for a further restore", `SELECT (value->'places' @> '[{"space":"lan","ip":"192.0.2.20"}]')::text FROM (`+strings.ReplaceAll(singleDevices.read, "$1", "'acme'")+`) d(id,value) WHERE id='d-less'`, "true")
}
