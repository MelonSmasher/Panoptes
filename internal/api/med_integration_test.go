//go:build integration

package api

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// What a telephone says over LLDP-MED is on its own page and at the switch's port. The computer that's plugged into it sees who's on
// its port, and has none of that itself.
func TestIntegrationTelephoneOverLLDPMED(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	seen := noon.Add(-2 * time.Hour)
	for _, org := range []string{"other", "acme"} {
		for id, mac := range map[string]string{"sw": "00:00:5e:00:53:01", "phone": "00:00:5e:00:53:02", "computer": "00:00:5e:00:53:03"} {
			f.device(org, id, "active")
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ($1, $2::text::macaddr, '', $3)`, org, mac, id)
			if id == "sw" {
				f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES ($1, 'i1', 'floor-1', '192.0.2.9', 'hq', 'lan', 'east', 'sw')`, org)
				f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, forwarding_at) VALUES ($1, 'i1', $2, $2, $2)`, org, noon)
				f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, admin_status, oper_status, role) VALUES ($1, 'i1', '1:7', 7, 6, true, 'up', 'up', 'edge')`, org)
			}
		}
		for _, mac := range []string{"00:00:5e:00:53:02", "00:00:5e:00:53:03"} {
			f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, 1, 'i1', 'sw', '1:7', $3, $3, true)`, org, mac, seen)
		}
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, port_mac, med, first_seen, last_seen, current) VALUES
			($1, 'i1', '1:7', 'lldp', '192.0.2.77', '00:00:5e:00:53:02', '00:00:5e:00:53:02', jsonb_build_object('class', 3, 'maker', $1::text, 'model', 'EX 411', 'hardware', '1', 'firmware', '5.9.0', 'software', '5.9.7', 'serial', 'X-77', 'asset', 'A-1'), $2, $2, true),
			($1, 'i1', '1:7', 'lldp', 'plain', '1', NULL, NULL, $2, $2, true)`, org, seen)
		// Somebody on another port says that it's the telephone, and that's no sign of when it said something.
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, port_mac, med, first_seen, last_seen, current) VALUES
			($1, 'i1', '1:9', 'lldp', '192.0.2.78', '00:00:5e:00:53:02', '00:00:5e:00:53:02', '{"model": "x"}', $2, $2, true)`, org, noon)
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, version, clue, rule, reasons) VALUES
			($1, 'phone', 'firmware', '5.9.7', '{}', 0.95, false, '', 'neighbor', '', '[]'), ($1, 'phone', 'serial', 'X-77', '{}', 0.95, false, '', 'neighbor', '', '[{"rule": "tells-its-switch-its-serial-number", "says": "X-77", "strength": 0.95}]'), ($1, 'phone', 'asset', 'A-1', '{}', 0.95, false, '', 'neighbor', '', '[]')`, org)
	}
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'i1', '00:00:5e:00:53:02', 1, '1:7', $1)`, noon)
	b := f.as("acme-member")
	med := &apiv1.Neighbor_Med{
		DeviceClass: 3, Maker: "acme", Model: "EX 411", HardwareRevision: "1", FirmwareRevision: "5.9.0", SoftwareRevision: "5.9.7", SerialNumber: "X-77", AssetId: "A-1", ItsOwn: true,
	}
	at7 := func(where string, list []*apiv1.Neighbor) {
		t.Helper()
		if len(list) != 2 || list[0].GetMed() == nil || list[1].GetMed() != nil {
			t.Fatalf("%s: the neighbors are %v", where, list)
		}
		if diff := cmp.Diff(med, list[0].GetMed(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", where, diff)
		}
	}
	at7("the switch's port", call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "sw"}).GetPorts()[0].GetNeighbors())
	for _, id := range []string{"phone", "computer"} {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.GetLocations()) != 1 {
			t.Fatalf("the %s is in %d places", id, len(d.GetLocations()))
		}
		at7(id, d.GetLocations()[0].GetNeighbors())
		var want *apiv1.Device_Facts
		if id == "phone" {
			fact := func(v string) *apiv1.Device_Fact {
				return &apiv1.Device_Fact{Value: v, ReadAt: at(2 * time.Hour), Source: "neighbor"}
			}
			want = &apiv1.Device_Facts{Firmware: fact("5.9.7"), SerialNumber: fact("X-77"), AssetId: fact("A-1")}
			const rule = "tells-its-switch-its-serial-number"
			want.SerialNumber.Reasons = []*apiv1.Device_Reason{{Rule: rule, Type: "X-77", Why: whyRules()[rule]}}
		}
		if diff := cmp.Diff(want, d.GetFacts(), protocmp.Transform()); diff != "" {
			t.Errorf("the %s (-want +got):\n%s", id, diff)
		}
	}

	// It turns out to be a laptop on a dock: none of that is its own.
	f.exec(`DELETE FROM device_facts WHERE org_id = 'acme' AND device_id = 'phone'`)
	med.ItsOwn = false
	at7("the dock's port", call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "sw"}).GetPorts()[0].GetNeighbors())
	// That its system is known from its description doesn't make the dock's words its own.
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, version, clue, rule, reasons) VALUES
		('acme', 'phone', 'os', 'linux', '{}', 0.95, false, '6.98.7', 'neighbor', 'linux-by-lldp', '[{"rule": "linux-by-lldp", "says": "linux", "strength": 0.95}]')`)
	at7("the dock's port, with a laptop that says its system", call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "sw"}).GetPorts()[0].GetNeighbors())
}
