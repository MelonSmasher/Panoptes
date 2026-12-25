//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Whether pictures of a VNC screen may be taken, and what came of the last look.
func TestIntegrationVncPictures(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("acme", "plain", "active")
	f.merged("acme", "before", "dev")
	f.bind("acme", "dev", "lan", "10.0.5.10", noon, "", time.Time{})
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, screenshot_id, worker_id, first_seen, since, last_seen)
		SELECT org_id, address_space_id, ip, 'tcp', 5900, generation, device_id, 'vnc', '', 'u1', 'w1', $1, $1, $1 FROM bindings WHERE org_id = 'acme' AND device_id = 'dev'`, noon)
	f.exec(`INSERT INTO screen_looks (org_id, device_id, address_space_id, port, ip, outcome, viewed, reason, width, height, looked_at, job_id, still_there)
		VALUES ('acme', 'dev', 'lan', 5900, '10.0.5.10', 'seen', true, '', 3840, 1080, $1, 'j1', true), ('acme', 'before', 'lan', 5901, '10.0.5.10', 'turned_away', true, 'busy', 0, 0, $1, 'j1', false)`, noon)
	f.viewer()
	state := func(device string) *apiv1.VncPictures {
		t.Helper()
		return call(t, f.as("acme-viewer").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: device}).GetVnc()
	}
	if v := state("plain"); v != nil {
		t.Errorf("a device without VNC has %v", v)
	}
	v := state("before")
	if v.GetAllowed() || v.GetUnavailable() || v.GetBy() != nil || len(v.GetPorts()) != 1 || v.GetPorts()[0] != 5900 || len(v.GetLooks()) != 2 {
		t.Fatalf("got %v", v)
	}
	if a, b := v.GetLooks()[0], v.GetLooks()[1]; a.GetOutcome() != apiv1.VncOutcome_VNC_OUTCOME_SEEN || a.GetWidth() != 3840 || a.GetGone() || a.GetAt() == nil ||
		b.GetOutcome() != apiv1.VncOutcome_VNC_OUTCOME_TURNED_AWAY || b.GetReason() != "busy" || !b.GetGone() {
		t.Errorf("got %v and %v", a, b)
	}

	allow := &apiv1.AllowVncPicturesRequest{DeviceId: "before", Allowed: true}
	refused(t, "an editor", f.as("acme-member").scans().AllowVncPictures, allow, connect.CodePermissionDenied, "")
	b := f.as("acme-admin")
	for range 2 { // the second time, it changes nothing
		if v := call(t, b.scans().AllowVncPictures, allow).GetVnc(); !v.GetAllowed() || v.GetBy().GetId() != "acme-admin" || v.GetAt() == nil || len(v.GetLooks()) != 1 {
			t.Errorf("allowed: %v", v) // the look after which the server was gone is forgotten
		}
	}
	version := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE org_id = 'acme' AND device_id = 'dev'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := version()
	if v := call(t, b.scans().AllowVncPictures, &apiv1.AllowVncPicturesRequest{DeviceId: "dev"}).GetVnc(); v.GetAllowed() || v.GetBy() == nil || len(v.GetLooks()) != 0 {
		t.Errorf("taken back: %v", v)
	}
	if version() == before {
		t.Error("the search index still has the text of the picture")
	}
	var pictures, changes int
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM active_services WHERE screenshot_id IS NOT NULL),
		(SELECT count(*) FROM audit_log WHERE action LIKE 'device.vnc_pictures_%')`).Scan(&pictures, &changes); err != nil || pictures != 0 || changes != 2 {
		t.Errorf("%d pictures are left, and the log has %d changes, %v", pictures, changes, err)
	}
	refused(t, "nobody", b.scans().AllowVncPictures, &apiv1.AllowVncPicturesRequest{DeviceId: "nobody", Allowed: true}, connect.CodeNotFound, "")
}
