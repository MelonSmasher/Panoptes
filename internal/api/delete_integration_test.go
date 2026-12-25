//go:build integration

package api

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	apiv1connect "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func confirmedDeletion(t *testing.T, c apiv1connect.DeviceServiceClient, id string) *apiv1.DeleteDeviceRequest {
	t.Helper()
	p := call(t, c.PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: id})
	return &apiv1.DeleteDeviceRequest{DeviceId: id, PartIds: p.GetPartIds(), OwnershipRevision: p.GetOwnershipRevision()}
}

// An administrator deletes a device for good. The page says before what that takes, and the timeline of whoever was in a
// conflict with it keeps when and where that was.
func TestIntegrationDeletingADevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.device("acme", "phone", "active")
	f.device("acme", "other", "active")
	f.device("acme", "switch", "active")
	f.exec(`UPDATE devices SET last_seen = $1, indexed_last_seen = $1, first_seen = $2 WHERE device_id IN ('phone', 'other')`, noon.Add(-23*time.Hour), noon.Add(-40*24*time.Hour))
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into) VALUES ('acme', 'part', 1, 'mac', 'merged', $1, false, $1, $1, $1, 'phone')`, noon.Add(-30*24*time.Hour))
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'phone', $1)`, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', 'da:a1:19:91:3f:a2', 'phone'), ('acme', '00:00:5e:00:53:02', 'other')`)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'phone', 'dhcp', 'iPhone', $1, $1)`, noon)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'phone', 'sales')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) SELECT 'acme', 'sw', 'sw', '192.0.2.200', s.site_id, 'lan', 'switch' FROM sites s WHERE s.org_id = 'acme' LIMIT 1`)
	f.bind("acme", "phone", "lan", "192.0.2.10", noon.Add(-30*24*time.Hour), "moved", noon.Add(-20*24*time.Hour))
	f.bind("acme", "phone", "lan", "192.0.2.11", noon.Add(-20*24*time.Hour), "", time.Time{})
	host := func(id, mac string) *eventsv1.DeviceIpConflict_Host {
		m := identity.MustParseMAC(mac)
		return &eventsv1.DeviceIpConflict_Host{DeviceId: id, Mac: m[:]}
	}
	at := noon.Add(-10 * 24 * time.Hour)
	b, err := proto.Marshal(&eventsv1.Event{OrgId: "acme", EventId: "conflict", OccurredAt: timestamppb.New(at), DeviceId: proto.String("other"), Detail: &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
		AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 11}, Hosts: []*eventsv1.DeviceIpConflict_Host{host("other", "00:00:5e:00:53:02"), host("phone", "da:a1:19:91:3f:a2")},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'conflict', $1, 'device.ip_conflict', 'other', false, $2)`, at, b)

	viewer, admin := f.as("acme-viewer"), f.as("acme-admin")
	refused(t, "a viewer asks", viewer.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "phone"}, connect.CodePermissionDenied, "administrator")
	refused(t, "a viewer deletes", viewer.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "phone"}, connect.CodePermissionDenied, "administrator")
	if call(t, admin.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "phone"}).GetDevice().GetDeletable() {
		t.Error("its page offers to delete it, and nobody has turned that on")
	}
	refused(t, "an administrator asks before it's on", admin.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "phone"}, connect.CodeFailedPrecondition, "turned off")
	refused(t, "an administrator deletes before it's on", admin.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "phone"}, connect.CodeFailedPrecondition, "turned off")
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, $1)`, noon)
	if !call(t, admin.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "phone"}).GetDevice().GetDeletable() {
		t.Error("its page doesn't offer to delete it, and that's on")
	}
	p := call(t, admin.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "part"})
	if len(p.GetOwnedAddresses()) != 3 || len(p.GetParts()) != 1 || p.GetParts()[0].GetId() != "part" || p.GetDevice().GetId() != "phone" || p.GetDevice().GetName() != "iPhone ·91:3f:a2" || strings.Join(p.GetPartIds(), " ") != "part" || p.GetAddresses() != 2 || p.GetMentions() != 1 || !p.GetHereLately() || p.GetInSettings() || p.GetRows() < 8 {
		t.Errorf("it says before: %v", p)
	}
	if p := call(t, admin.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "switch"}); !p.GetInSettings() {
		t.Error("it doesn't say that a switch is in the settings")
	}
	refused(t, "a switch", admin.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "switch"}, connect.CodeFailedPrecondition, "in the settings")
	refused(t, "a part", admin.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "part"}, connect.CodeFailedPrecondition, "part of another one")

	refused(t, "with another part than the page said", admin.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "phone"}, connect.CodeFailedPrecondition, "Look at what would go once more")
	req := &apiv1.DeleteDeviceRequest{DeviceId: "phone", PartIds: p.GetPartIds()}
	refused(t, "missing revision", admin.devices().DeleteDevice, req, connect.CodeFailedPrecondition, "Look at what would go once more")
	req.OwnershipRevision = p.GetOwnershipRevision()
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme','00:00:5e:00:53:03','phone')`)
	refused(t, "another MAC with the same parts", admin.devices().DeleteDevice, req, connect.CodeFailedPrecondition, "Look at what would go once more")
	if result := call(t, admin.devices().DeleteDevice, confirmedDeletion(t, admin.devices(), "phone")); result.GetStaysDeleted() || !result.GetJournalFailed() {
		t.Error("it says that a restore doesn't bring it back, and there's nowhere to write that down")
	}
	refused(t, "it's gone", admin.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "phone"}, connect.CodeNotFound, "no device")
	refused(t, "a second time", admin.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "phone"}, connect.CodeNotFound, "no device")
	line := call(t, admin.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "other"})
	var conflicts []string
	for _, e := range line.GetEntries() {
		if c := e.GetAddressContested(); c != nil {
			for _, o := range c.GetOthers() {
				conflicts = append(conflicts, c.GetIp()+" with ["+o.GetId()+o.GetName()+"]")
			}
		}
	}
	if strings.Join(conflicts, ", ") != "192.0.2.11 with []" {
		t.Errorf("the other one's timeline says %q", conflicts)
	}
}
