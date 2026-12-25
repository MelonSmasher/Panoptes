//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Whether pictures of cameras may be taken, for all of them and for one, and what came of asking.
func TestIntegrationCameraPictures(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for i, d := range []string{"door", "hall", "plain"} {
		f.device("acme", d, "active")
		if d == "plain" {
			continue
		}
		f.bind("acme", d, "lan", []string{"10.0.5.10", "10.0.5.11"}[i], noon, "", time.Time{})
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, screenshot_id, worker_id, first_seen, since, last_seen)
		SELECT org_id, address_space_id, ip, 'tcp', 554, generation, device_id, 'rtsp', '', 'u-' || device_id, 'w1', $1, $1, $1 FROM bindings WHERE org_id = 'acme' AND device_id IN ('door', 'hall')`, noon)
	f.exec(`INSERT INTO camera_looks (org_id, device_id, address_space_id, port, outcome, codec, looked_at) VALUES ('acme', 'door', 'lan', 554, 'no_decoder', 'H.264', $1), ('acme', 'hall', 'lan', 554, 'login', '', $1)`, noon)
	f.viewer()
	state := func(device string) *apiv1.CameraPictures {
		t.Helper()
		return call(t, f.as("acme-viewer").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: device}).GetCameras()
	}
	if c := state("plain"); c != nil {
		t.Errorf("a device without a camera has %v", c)
	}
	if c := state("door"); c.GetAllowed() || c.GetBy() != nil || c.GetUnavailable() || len(c.GetPorts()) != 1 || len(c.GetLooks()) != 1 ||
		c.GetLooks()[0].GetOutcome() != apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_NO_DECODER || c.GetLooks()[0].GetCodec() != "H.264" {
		t.Errorf("at first: %v", c)
	}
	on, off := &apiv1.UpdatePictureSettingsRequest{CamerasAllowed: true}, &apiv1.UpdatePictureSettingsRequest{}
	refused(t, "an editor", f.as("acme-member").scans().UpdatePictureSettings, on, connect.CodePermissionDenied, "")
	b := f.as("acme-admin")
	for range 2 { // the second time, it changes nothing
		if s := call(t, b.scans().UpdatePictureSettings, on).GetSettings(); !s.GetCamerasAllowed() || s.GetBy().GetId() != "acme-admin" || s.GetAt() == nil {
			t.Errorf("for all: %v", s)
		}
	}
	if c := state("door"); !c.GetAllowed() || c.GetBy() != nil {
		t.Errorf("allowed for all: %v", c)
	}
	// Another yes for the one that wanted a login.
	if c := call(t, b.scans().AllowCameraPictures, &apiv1.AllowCameraPicturesRequest{DeviceId: "hall", Allowed: true, RetryOnly: true}).GetCameras(); !c.GetAllowed() || c.GetBy() != nil || len(c.GetLooks()) != 0 {
		t.Errorf("retry changed the default: %v", c)
	}
	versions := func() (door, hall int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT version FROM devices WHERE org_id = 'acme' AND device_id = 'door'), (SELECT version FROM devices WHERE org_id = 'acme' AND device_id = 'hall')`).Scan(&door, &hall); err != nil {
			t.Fatal(err)
		}
		return door, hall
	}
	door, hall := versions()
	if s := call(t, b.scans().UpdatePictureSettings, off).GetSettings(); s.GetCamerasAllowed() {
		t.Errorf("off: %v", s)
	}
	if s := call(t, b.scans().GetPictureSettings, &apiv1.GetPictureSettingsRequest{}).GetSettings(); s.GetCamerasAllowed() || s.GetBy() == nil || s.GetCamerasUnavailable() {
		t.Errorf("read again: %v", s)
	}
	if d, h := versions(); d == door || h == hall {
		t.Errorf("the versions are %d and %d, and were %d and %d", d, h, door, hall)
	}
	refused(t, "a stale retry", b.scans().AllowCameraPictures, &apiv1.AllowCameraPicturesRequest{DeviceId: "hall", Allowed: true, RetryOnly: true}, connect.CodeFailedPrecondition, "no longer allowed")
	var left string
	var changes int
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT coalesce(string_agg(device_id, ' '), '') FROM active_services WHERE screenshot_id IS NOT NULL),
		(SELECT count(*) FROM audit_log WHERE action LIKE '%camera_pictures%')`).Scan(&left, &changes); err != nil || left != "" || changes != 3 {
		t.Errorf("pictures are left at %q, and the log has %d changes, %v", left, changes, err)
	}
}

func TestIntegrationPictureRefusalDuringMerge(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"vnc", "camera"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.networks()
			f.device("acme", "old", "active")
			f.device("acme", "stays", "active")
			api := f.as("acme-admin").scans()
			// Resolve sees the original ID. The merge commits as the setter waits on the device.
			err := f.meanwhile(`WITH merged AS (
				UPDATE devices SET status = 'merged', merged_into = 'stays'
				WHERE org_id = 'acme' AND device_id = 'old' RETURNING org_id, device_id)
				INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at)
				SELECT org_id, device_id, 'stays', now() FROM merged`, nil, func() error {
				if kind == "vnc" {
					_, err := api.AllowVncPictures(t.Context(), connect.NewRequest(&apiv1.AllowVncPicturesRequest{DeviceId: "old"}))
					return err
				}
				_, err := api.AllowCameraPictures(t.Context(), connect.NewRequest(&apiv1.AllowCameraPicturesRequest{DeviceId: "old"}))
				return err
			})
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("a refusal for a changed device needs an explicit conflict, got %v", err)
			}
		})
	}
}

func TestIntegrationPictureRefusalDuringUndo(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"vnc", "camera"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.networks()
			f.device("acme", "old", "active")
			f.device("acme", "stays", "active")
			f.exec(`UPDATE devices SET status='merged',merged_into='stays' WHERE device_id='old'`)
			f.exec(`INSERT INTO device_aliases(org_id,old_device_id,new_device_id,merged_at) VALUES ('acme','old','stays',now())`)
			api := f.as("acme-admin").scans()
			err := f.meanwhile(`WITH locked AS MATERIALIZED (SELECT org_id FROM devices WHERE device_id='stays' FOR UPDATE),
 undone AS (DELETE FROM device_aliases USING locked WHERE device_aliases.org_id=locked.org_id AND old_device_id='old' RETURNING old_device_id)
 UPDATE devices SET status='active',merged_into=NULL WHERE device_id IN (SELECT old_device_id FROM undone)`, nil, func() error {
				if kind == "vnc" {
					_, err := api.AllowVncPictures(t.Context(), connect.NewRequest(&apiv1.AllowVncPicturesRequest{DeviceId: "old"}))
					return err
				}
				_, err := api.AllowCameraPictures(t.Context(), connect.NewRequest(&apiv1.AllowCameraPicturesRequest{DeviceId: "old"}))
				return err
			})
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Errorf("undo redirected a refusal: %v", err)
			}
			var changed bool
			if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM picture_choices WHERE device_id='stays')`).Scan(&changed); err != nil || changed {
				t.Errorf("changed somebody else's choice: %v, %v", changed, err)
			}
		})
	}
}

func TestIntegrationPicturesBeforeCallerAndDeletion(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"vnc", "camera", "all", "delete", "by hand"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.networks()
			f.device("acme", "desk", "active")
			ctx := t.Context()
			admin := f.as("acme-admin")
			api := admin.scans()
			f.exec(`INSERT INTO deletion_settings(org_id,by_hand,set_at) VALUES('acme',true,now())`)
			req := confirmedDeletion(t, admin.devices(), "desk")
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('pictures acme',0))`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var err error
				switch kind {
				case "vnc":
					_, err = api.AllowVncPictures(ctx, connect.NewRequest(&apiv1.AllowVncPicturesRequest{DeviceId: "desk"}))
				case "camera":
					_, err = api.AllowCameraPictures(ctx, connect.NewRequest(&apiv1.AllowCameraPicturesRequest{DeviceId: "desk"}))
				case "all":
					_, err = api.UpdatePictureSettings(ctx, connect.NewRequest(&apiv1.UpdatePictureSettingsRequest{}))
				case "by hand":
					_, err = admin.devices().DeleteDevice(ctx, connect.NewRequest(req))
				case "delete":
					_, err = f.pool.Exec(ctx, `SELECT delete_device('acme','desk','age')`)
				}
				done <- err
			}()
			for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
				select {
				case err := <-done:
					t.Fatalf("passed the picture lock: %v", err)
				default:
				}
				var waits bool
				if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
					t.Fatal(err)
				}
				if waits {
					break
				}
				if time.Since(start) > 15*time.Second {
					t.Fatal("never blocked")
				}
			}
			if kind == "delete" {
				var free bool
				if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('deleting acme',0))`).Scan(&free); err != nil || !free {
					t.Errorf("deletion already owns its lock: %v", err)
				}
			} else if _, err := tx.Exec(ctx, `SELECT FROM users WHERE org_id='acme' AND user_id='acme-admin' FOR UPDATE NOWAIT`); err != nil {
				t.Errorf("caller locked first: %v", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
