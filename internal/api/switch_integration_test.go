//go:build integration

package api

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// switches gives both organizations the switches "core" and "edge", which are connected, the
// device "pc" on edge's port 1 behind a phone, and the device "nas" on a LAG of edge's.
func (f *fixture) switches() {
	f.t.Helper()
	f.networks()
	for _, org := range []string{"other", "acme"} {
		for _, id := range []string{"core-dev", "edge-dev", "pc", "nas"} {
			f.device(org, id, "active")
		}
		f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = $1 AND device_id IN ('core-dev', 'edge-dev')`, org)
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, presence) VALUES
			($1, '00:00:5e:00:53:01', '', 'pc', jsonb_build_array(jsonb_build_object('space', 'lan', 'sources', jsonb_build_array(
				jsonb_build_object('method', 'snmp_fdb', 'reporter', 'edge', 'first', $2::timestamptz, 'last', $2::timestamptz))))),
			($1, '00:00:5e:00:53:02', '', 'nas', '[]'), ($1, '00:00:5e:00:53:03', '', 'nas', '[]'), ($1, '00:00:5e:00:53:03', 'lan', 'pc', '[]')`, org, noon)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES
			($1, 'nas', 'mdns', 'nas.local', $2, $2), ($1, 'nas', 'dhcp', 'NAS', $2, $2)`, org, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES
			($1, 'core', $2, '192.0.2.1', 'hq', 'lan', 'east', 'core-dev'), ($1, 'edge', $3, '192.0.2.2', 'hq', 'lan', 'east', 'edge-dev')`, org, org+" core", org+" edge")
		f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, description, location, contact, answered_at, interfaces_at, forwarding_at)
			VALUES ($1, 'edge', 'edge-1', 'Example Switch 8', 'rack 4', $1, $2, $3, $2)`, org, noon, noon.Add(-time.Minute))
		f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ($1, 'edge', 30, $1), ($1, 'edge', 40, '')`, org)
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, description, admin_status, oper_status, speed_bps, pvid,
				tagged_vlans, untagged_vlans, lag, role, role_reason, leads_to) VALUES
			($1, 'edge', '0/10', 10, 6, true, '', 'Port 10', 'up', 'down', 0, NULL, '{}', '{}', NULL, 'unknown', 'waiting', NULL),
			($1, 'edge', '0/2', 2, 6, true, 'to the core', 'Port 2', 'up', 'up', 10000000000, 1, '{30,40}', '{1}', NULL, 'uplink', 'neighbor', 'core'),
			($1, 'edge', '0/1', 1, 6, true, '', 'Port 1', 'up', 'up', 1000000000, 30, '{40}', '{30}', NULL, 'edge', '', NULL),
			($1, 'edge', '0/3', 3, 6, true, '', 'Port 3', 'up', 'up', 1000000000, 30, '{}', '{30}', 'lag1', 'edge', '', NULL),
			($1, 'edge', 'lag1', 54, 161, false, '', 'LAG 1', 'up', 'up', 1000000000, 30, '{}', '{30}', NULL, 'edge', '', NULL)`, org)
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, remote_port_description, mac, system_name, description, capabilities, addresses,
				first_seen, last_seen, current, remote_device_id, remote_interface) VALUES
			($1, 'edge', '0/1', 'lldp', 'a', '1', 'SW', '00:00:5e:00:53:09', 'phone-20', 'Example Phone', '{bridge,telephone}', '{192.0.2.20}', $2, $2, true, NULL, ''),
			($1, 'edge', '0/1', 'lldp', 'b', '1', '', NULL, 'phone-19', '', '{}', '{}', $2, $2, false, NULL, ''),
			($1, 'edge', '0/2', 'lldp', 'c', 'Gi1', '', NULL, 'core-1', '', '{router}', '{}', $2, $2, true, 'core', 'GigabitEthernet1'),
			($1, 'edge', '0/3', 'cdp', 'd', 'eth0', '', NULL, 'nas', '', '{}', '{}', $2, $2, true, NULL, '')`, org, noon)
		f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
			($1, '00:00:5e:00:53:01', 30, 'edge', 'edge-dev', '0/1', $2, $2, true), ($1, '00:00:5e:00:53:02', 0, 'edge', 'edge-dev', 'lag1', $2, $2, false),
			($1, '00:00:5e:00:53:03', 40, 'edge', 'edge-dev', '0/1', $2, $2, true), ($1, '00:00:5e:00:53:0f', 40, 'edge', 'edge-dev', '0/1', $2, $2, false)`, org, noon.Add(-time.Hour))
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason) VALUES
			($1, '00:00:5e:00:53:01', 30, 'core', 'core-dev', '0/7', $2, $3, $4, 'moved'), ($1, '00:00:5e:00:53:01', 30, 'attic', 'edge-dev', '0/9', $2, $2, $3, 'removed'),
			($1, '00:00:5e:00:53:02', 30, 'core', 'core-dev', '0/8', $2, $3, $4, 'infrastructure')`, org, noon.Add(-5*time.Hour), noon.Add(-2*time.Hour), noon.Add(-time.Hour))
	}
}

func TestIntegrationDeviceLocations(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	// Whoever had the port before its link came up isn't on it any more. Of the last two of these, one is behind an access point, and one
	// behind a switch that nobody reads.
	f.exec(`UPDATE infrastructure_interfaces SET speed_bps = 100000000, duplex = 'half', alias = 'Room 2.114' WHERE org_id = 'acme' AND name = '0/1'`)
	f.exec(`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_by, link_basis, first_read) VALUES ('acme', 'edge', '0/3', 'up', 'up', $1, '', $1)`, noon)
	f.device("acme", "guest", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:31', 'guest')`)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, oper_status, speed_bps, duplex) VALUES ('acme', 'edge', '0/4', 4, 6, true, 'Hall', 'up', 1000000000, 'full')`)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
		('acme', 'edge', '0/4', 'lldp', 'z', '1', 'ap-hall', '{wlan_access_point}', $1, $1, true)`, noon)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '00:00:5e:00:53:31', 30, 'edge', 'edge-dev', '0/4', $1, $1, true)`, noon)
	f.device("acme", "bench", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:32', 'bench')`)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, oper_status, speed_bps, duplex, leads_on) VALUES ('acme', 'edge', '0/5', 5, 6, true, 'Workshop', 'up', 1000000000, 'full', true)`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, exact) VALUES ('acme', '00:00:5e:00:53:32', 30, 'edge', 'edge-dev', '0/5', $1, $1, true, true)`, noon)
	b := f.as("acme-member")
	port := func(id, name, port string) *apiv1.PortRef {
		return &apiv1.PortRef{Device: &apiv1.Named{Id: id, Name: name}, Port: port}
	}
	phone := &apiv1.Neighbor{
		Protocol: "lldp", Name: "phone-20", Description: "Example Phone", Capabilities: []string{"bridge", "telephone"}, Port: "1", PortDescription: "SW", Mac: "00:00:5e:00:53:09",
		Ips: []string{"192.0.2.20"}, LastSeenAt: at(0),
	}
	here := port("edge-dev", "acme edge", "0/1")
	want := map[string][]*apiv1.Device_Location{
		"pc": {
			{Port: here, Vlan: proto.Uint32(30), VlanName: "acme", Mac: "00:00:5e:00:53:01", From: at(time.Hour), LastSeenAt: at(0), Current: true, Neighbors: []*apiv1.Neighbor{phone},
				SpeedBps: 100_000_000, Duplex: "half", PortDescription: "Room 2.114"},
			// The address is its own where the switch is, although it's another device's elsewhere.
			{Port: here, Vlan: proto.Uint32(40), Mac: "00:00:5e:00:53:03", From: at(time.Hour), LastSeenAt: at(0), Current: true, Neighbors: []*apiv1.Neighbor{phone},
				SpeedBps: 100_000_000, Duplex: "half", PortDescription: "Room 2.114"},
			{Port: port("core-dev", "acme core", "0/7"), Vlan: proto.Uint32(30), Mac: "00:00:5e:00:53:01", From: at(5 * time.Hour), To: at(time.Hour), LastSeenAt: at(2 * time.Hour)},
			{Port: port("edge-dev", "attic", "0/9"), Vlan: proto.Uint32(30), Mac: "00:00:5e:00:53:01", From: at(5 * time.Hour), To: at(2 * time.Hour), LastSeenAt: at(5 * time.Hour)},
		},
		"nas": {
			{Port: port("edge-dev", "acme edge", "lag1"), Mac: "00:00:5e:00:53:02", From: at(time.Hour), LastSeenAt: at(time.Hour),
				Neighbors: []*apiv1.Neighbor{{Protocol: "cdp", Name: "nas", Port: "eth0", LastSeenAt: at(0)}}},
		},
		"guest": {
			{Port: port("edge-dev", "acme edge", "0/4"), Vlan: proto.Uint32(30), VlanName: "acme", Mac: "00:00:5e:00:53:31", From: at(0), LastSeenAt: at(0), Current: true,
				Neighbors: []*apiv1.Neighbor{{Protocol: "lldp", Name: "ap-hall", Capabilities: []string{"wlan_access_point"}, Port: "1", LastSeenAt: at(0)}},
				Behind:    &apiv1.Behind{Device: &apiv1.Named{Name: "ap-hall"}, AccessPoint: true, NotRead: true}},
		},
		// It was plugged in there before the switch was.
		"bench":    {{Port: port("edge-dev", "acme edge", "0/5"), Vlan: proto.Uint32(30), VlanName: "acme", Mac: "00:00:5e:00:53:32", From: at(0), LastSeenAt: at(0), Current: true}},
		"edge-dev": nil,
	}
	for id, locations := range want {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(locations, d.GetLocations(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", id, diff)
		}
		if d.GetPolled() != (id == "edge-dev") {
			t.Errorf("%s: polled is %v", id, d.GetPolled())
		}
		if d.GetPolled() {
			// The name from the settings is like one that a user set here. Then comes what it calls itself.
			said := []*apiv1.Device_Hostname{{Name: "acme edge", Primary: true}, {Name: "edge-1", Reports: []*apiv1.Report{
				{Method: "snmp_system", Reporter: &apiv1.Named{Id: "edge", Name: "acme edge"}, FirstSeenAt: at(0), LastSeenAt: at(0)}}}}
			if diff := cmp.Diff(said, d.GetHostnames(), protocmp.Transform()); diff != "" {
				t.Errorf("the names (-want +got):\n%s", diff)
			}
			if name, err := deviceNamed(t.Context(), f.pool, "acme", id); err != nil || name != "acme edge" {
				t.Errorf("elsewhere it's called %q, %v", name, err)
			}
		}
		if id == "pc" {
			r := d.GetMacs()[0].GetReports()
			if len(r) != 1 || r[0].GetMethod() != "snmp_fdb" || r[0].GetReporter().GetName() != "acme edge" {
				t.Errorf("who reported the MAC address: %v", r)
			}
		}
	}
}

func TestIntegrationSwitch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	b := f.as("acme-member")
	get := func(id string) (*apiv1.GetSwitchResponse, error) {
		resp, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: id}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	f.exec(`UPDATE infrastructure_state SET started_at = $1 WHERE infrastructure_device_id = 'edge'`, noon.Add(-100*time.Hour))
	f.exec(`UPDATE infrastructure_interfaces SET duplex = 'half' WHERE infrastructure_device_id = 'edge' AND name = '0/1'`)
	f.exec(`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_after, link_by, link_basis, enabled, enabled_after, enabled_by, first_read) VALUES
		('acme', 'edge', '0/1', 'up', 'up', $1::timestamptz - interval '15 minutes', $1, '', true, NULL, $1, $1),
		('acme', 'edge', '0/3', 'up', 'up', NULL, $1, 'first', NULL, NULL, NULL, $1),
		('acme', 'edge', '0/10', 'down', 'down', NULL, $1, 'start', true, $1::timestamptz - interval '1 minute', $1, $1)`, noon)
	f.exec(`INSERT INTO infrastructure_units (org_id, infrastructure_device_id, unit, class, contained_in, name, description, model, serial_number, software_version, firmware_version) VALUES
		('acme', 'edge', 2000, 'chassis', 1, 'Switch 2', 'A switch', 'EX-24', 'EXAMPLE2', '4.5', '1.0'), ('acme', 'edge', 1, 'stack', NULL, 'Stack', '', '', '', '', '')`)
	got, err := get("edge-dev")
	if err != nil {
		t.Fatal(err)
	}
	core := &apiv1.Named{Id: "core-dev", Name: "acme core"}
	nas := &apiv1.Neighbor{Protocol: "cdp", Name: "nas", Port: "eth0", LastSeenAt: at(0)}
	want := &apiv1.GetSwitchResponse{
		Device: &apiv1.Named{Id: "edge-dev", Name: "acme edge"}, SystemName: "edge-1", Description: "Example Switch 8", Location: "rack 4", Contact: "acme",
		AnsweredAt: at(0), PortsReadAt: at(time.Minute), HostsReadAt: at(0), StartedAt: at(100 * time.Hour),
		Units: []*apiv1.GetSwitchResponse_Unit{
			{Kind: "stack", Number: 1, Name: "Stack"},
			{Kind: "chassis", Number: 2000, Within: 1, Name: "Switch 2", Description: "A switch", Model: "EX-24", SerialNumber: "EXAMPLE2", SoftwareVersion: "4.5", FirmwareVersion: "1.0"},
		},
		Vlans: []*apiv1.GetSwitchResponse_Vlan{{Id: 30, Name: "acme"}, {Id: 40}},
		Ports: []*apiv1.GetSwitchResponse_Port{
			{Name: "0/1", Description: "Port 1", Physical: true, AdminStatus: "up", Status: "up", SpeedBps: 1_000_000_000, Pvid: proto.Uint32(30), TaggedVlans: []uint32{40}, UntaggedVlans: []uint32{30},
				Role: apiv1.GetSwitchResponse_ROLE_EDGE, AttachedCount: 1, // in two VLANs
				Duplex: "half", LinkSince: &apiv1.Since{After: at(15 * time.Minute), By: at(0)}, AdminStatusSince: &apiv1.Since{By: at(0), Basis: apiv1.Since_BASIS_FIRST_READ},
				Neighbors: []*apiv1.Neighbor{{
					Protocol: "lldp", Name: "phone-20", Description: "Example Phone", Capabilities: []string{"bridge", "telephone"}, Port: "1", PortDescription: "SW", Mac: "00:00:5e:00:53:09",
					Ips: []string{"192.0.2.20"}, LastSeenAt: at(0),
				}},
				PluggedIn: &apiv1.GetSwitchResponse_PluggedIn{Device: &apiv1.Named{Name: "phone-20"}, Behind: 1},
				Attached: []*apiv1.GetSwitchResponse_Attached{
					{Device: &apiv1.Named{Id: "pc", Name: "00:00:5e:00:53:01"}, Mac: "00:00:5e:00:53:01", Vlan: proto.Uint32(30), Current: true, LastSeenAt: at(0)},
					{Device: &apiv1.Named{Id: "pc", Name: "00:00:5e:00:53:01"}, Mac: "00:00:5e:00:53:03", Vlan: proto.Uint32(40), Current: true, LastSeenAt: at(0)},
					{Device: &apiv1.Named{}, Mac: "00:00:5e:00:53:0f", Vlan: proto.Uint32(40), LastSeenAt: at(time.Hour)},
				}},
			{Name: "0/2", Description: "Port 2", Alias: "to the core", Physical: true, AdminStatus: "up", Status: "up", SpeedBps: 10_000_000_000, Pvid: proto.Uint32(1), TaggedVlans: []uint32{30, 40}, UntaggedVlans: []uint32{1},
				Role: apiv1.GetSwitchResponse_ROLE_UPLINK, RoleReason: "neighbor", LeadsTo: core, PluggedIn: &apiv1.GetSwitchResponse_PluggedIn{Device: core, Read: true},
				Neighbors: []*apiv1.Neighbor{{Protocol: "lldp", Name: "core-1", Capabilities: []string{"router"}, Port: "Gi1", Device: &apiv1.PortRef{Device: core, Port: "GigabitEthernet1"}, LastSeenAt: at(0)}}},
			{Name: "0/3", Description: "Port 3", Physical: true, AdminStatus: "up", Status: "up", SpeedBps: 1_000_000_000, Pvid: proto.Uint32(30), UntaggedVlans: []uint32{30}, Lag: "lag1",
				Role: apiv1.GetSwitchResponse_ROLE_EDGE, Neighbors: []*apiv1.Neighbor{nas}, LinkSince: &apiv1.Since{By: at(0), Basis: apiv1.Since_BASIS_FIRST_READ}},
			{Name: "0/10", Description: "Port 10", Physical: true, AdminStatus: "up", Status: "down", RoleReason: "waiting",
				LinkSince: &apiv1.Since{By: at(0), Basis: apiv1.Since_BASIS_SWITCH_STARTED}, AdminStatusSince: &apiv1.Since{After: at(time.Minute), By: at(0)}},
			{Name: "lag1", Description: "LAG 1", AdminStatus: "up", Status: "up", SpeedBps: 1_000_000_000, Pvid: proto.Uint32(30), UntaggedVlans: []uint32{30}, Role: apiv1.GetSwitchResponse_ROLE_EDGE,
				Neighbors: []*apiv1.Neighbor{nas},
				Attached:  []*apiv1.GetSwitchResponse_Attached{{Device: &apiv1.Named{Id: "nas", Name: "NAS"}, Mac: "00:00:5e:00:53:02", LastSeenAt: at(time.Hour)}}},
		},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}

	// A busy port lists only some of its devices, and says how many there are.
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		SELECT 'acme', ('02:00:5e:00:00:' || lpad(to_hex(n), 2, '0'))::macaddr, 30, 'edge', 'edge-dev', '0/10', $1, $1, true FROM generate_series(1, 100) n`, noon)
	if got, err = get("edge-dev"); err != nil {
		t.Fatal(err)
	}
	if p := got.GetPorts()[3]; len(p.GetAttached()) != maxAttached || p.GetAttachedCount() != 100 {
		t.Errorf("a busy port has %d of %d devices", len(p.GetAttached()), p.GetAttachedCount())
	}
	// One that hasn't answered yet has no ports.
	if got, err = get("core-dev"); err != nil || got.GetDevice().GetName() != "acme core" || len(got.GetPorts()) > 0 || got.GetAnsweredAt() != nil {
		t.Errorf("a switch that hasn't answered: %v, %v", got, err)
	}
	_, err = get("pc")
	wantCode(t, err, connect.CodeFailedPrecondition, "a device that isn't a switch")
	_, err = get("nobody")
	wantCode(t, err, connect.CodeNotFound, "a device that doesn't exist")
}

func TestIntegrationTimelineOfAMove(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	from := &eventsv1.Location{SwitchDeviceId: "core-dev", Port: "0/7", Vlan: proto.Uint32(30)}
	to := &eventsv1.Location{SwitchDeviceId: "edge-dev", Port: "0/1"}
	for i, ev := range []*eventsv1.Event{
		{Detail: &eventsv1.Event_DeviceMoved{DeviceMoved: &eventsv1.DeviceMoved{From: from, To: to, Roamed: true}}},
		{Detail: &eventsv1.Event_DeviceVlanChanged{DeviceVlanChanged: &eventsv1.DeviceVlanChanged{From: from, To: to}}},
		{Detail: &eventsv1.Event_DeviceNewOnPort{DeviceNewOnPort: &eventsv1.DeviceNewOnPort{Location: to}}},
		{Detail: &eventsv1.Event_SwitchOnPort{SwitchOnPort: &eventsv1.SwitchOnPort{Location: to, ByCrowd: true, WasType: "printer"}}},
		{Detail: &eventsv1.Event_SwitchOnPort{SwitchOnPort: &eventsv1.SwitchOnPort{Location: to, Computer: true, LeadsToDeviceId: "core-dev", Unasked: true}}},
	} {
		ev.OrgId, ev.EventId, ev.DeviceId, ev.OccurredAt = "acme", fmt.Sprint("e", i), proto.String("pc"), at(time.Duration(i)*time.Hour)
		f.event(ev)
	}
	resp, err := f.as("acme-member").devices().ListTimeline(t.Context(), connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: "pc"}))
	if err != nil {
		t.Fatal(err)
	}
	a := &apiv1.PortRef{Device: &apiv1.Named{Id: "core-dev", Name: "acme core"}, Port: "0/7"}
	b := &apiv1.PortRef{Device: &apiv1.Named{Id: "edge-dev", Name: "acme edge"}, Port: "0/1"}
	want := []*apiv1.TimelineEntry{
		{At: at(0), What: &apiv1.TimelineEntry_Moved_{Moved: &apiv1.TimelineEntry_Moved{From: a, FromVlan: proto.Uint32(30), To: b, Roamed: true}}},
		{At: at(time.Hour), What: &apiv1.TimelineEntry_VlanChanged{VlanChanged: &apiv1.TimelineEntry_Moved{From: a, FromVlan: proto.Uint32(30), To: b}}},
		{At: at(2 * time.Hour), What: &apiv1.TimelineEntry_NewOnPort{NewOnPort: &apiv1.TimelineEntry_Moved{To: b}}},
		{At: at(3 * time.Hour), What: &apiv1.TimelineEntry_SwitchOnPort_{SwitchOnPort: &apiv1.TimelineEntry_SwitchOnPort{Port: b, ByCrowd: true, WasType: "printer"}}},
		{At: at(4 * time.Hour), What: &apiv1.TimelineEntry_SwitchOnPort_{SwitchOnPort: &apiv1.TimelineEntry_SwitchOnPort{Port: b, Computer: true, LeadsTo: a.GetDevice(), Unasked: true}}},
	}
	if diff := cmp.Diff(want, resp.Msg.GetEntries(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestLookupSaysWhereADeviceIs(t *testing.T) {
	t.Parallel()
	vlan := 30
	d := indexer.Document{Locations: []indexer.Location{
		{Switch: indexer.SwitchPort{ID: "edge-dev", Name: "edge", Port: "0/1"}, VLAN: &vlan}, {Switch: indexer.SwitchPort{ID: "edge-dev", Name: "edge", Port: "0/2"}},
	}}
	got := holder{}.result(d).Locations
	want := []lookupLocation{{indexer.Ref{ID: "edge-dev", Name: "edge"}, "0/1", &vlan}, {indexer.Ref{ID: "edge-dev", Name: "edge"}, "0/2", nil}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// A polled device is known by the address that it's polled at, although it got others since.
func TestIntegrationTheFirstAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.bind("acme", "edge-dev", "lan", "192.0.2.2", noon.Add(-2*time.Hour), "", time.Time{})
	f.bind("acme", "edge-dev", "lan", "10.1.0.1", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "edge-dev", "lan", "10.0.0.1", noon.Add(-3*time.Hour), "taken", noon.Add(-time.Minute))
	d, err := f.as("acme-member").device("edge-dev")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range d.GetBindings() {
		got = append(got, b.GetIp())
	}
	if want := []string{"192.0.2.2", "10.1.0.1", "10.0.0.1"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A phone that announces itself on a port is a device in the inventory, if the switch has its MAC there too.
func TestIntegrationKnownNeighbors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.device("acme", "phone-dev", "active")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'phone-dev', 'user', 'reception', $1, $1)`, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, presence) VALUES ('acme', '00:00:5e:00:53:09', '', 'phone-dev', '[]')`)
	want := func(what string, known *apiv1.Named) {
		t.Helper()
		resp, err := f.as("acme-member").devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range resp.Msg.GetPorts() {
			for _, n := range p.GetNeighbors() {
				if p.GetName() == "0/1" {
					if diff := cmp.Diff(known, n.GetKnown(), protocmp.Transform()); diff != "" {
						t.Errorf("%s (-want +got):\n%s", what, diff)
					}
				} else if n.GetKnown() != nil {
					t.Errorf("%s: on %s, there's %v", what, p.GetName(), n)
				}
			}
		}
	}
	reception := &apiv1.Named{Id: "phone-dev", Name: "reception"}
	want("a MAC that's only announced", nil)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '00:00:5e:00:53:09', 40, '0/3', $1)`, noon)
	want("on another port", nil)
	f.exec(`UPDATE forwarding_runs SET port = '0/1'`)
	want("on its port", reception)
	f.exec(`UPDATE forwarding_runs SET last_at = first_at`)
	want("not any more", nil)
	f.exec(`UPDATE forwarding_runs SET last_at = NULL`)
	f.exec(`UPDATE infrastructure_neighbors SET mac = NULL, neighbor = '192.0.2.20', remote_port = '00:00:5e:00:53:09', port_mac = '00:00:5e:00:53:09' WHERE org_id = 'acme' AND neighbor = 'a'`)
	want("by the MAC of its port", reception)
}

// Extreme's switches have a part number where others have the model.
func TestIntegrationSwitchOfExtreme(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.exec(`UPDATE infrastructure_state SET object_id = '1.3.6.1.4.1.1916.2.999' WHERE infrastructure_device_id = 'edge'`)
	f.exec(`INSERT INTO infrastructure_units (org_id, infrastructure_device_id, unit, class, description, model) VALUES ('acme', 'edge', 1, 'chassis', 'X000-24t', '800999-00-01'), ('acme', 'edge', 2, 'module', 'Switch', '800999-00-02')`)
	resp, err := f.as("acme-member").devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if u := resp.Msg.GetUnits(); len(u) != 2 || u[0].GetModel() != "X000-24t (800999-00-01)" || u[1].GetModel() != "800999-00-02" {
		t.Errorf("it's made of %v", u)
	}
}

// A switch's VLANs come with its own addresses in them, also while they're down.
func TestIntegrationSwitchHasAddressesInItsVLANs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	for _, org := range []string{"other", "acme"} {
		f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ($1, 'edge', 4001, 'xlink')`, org)
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, admin_status, oper_status) VALUES
			($1, 'edge', 'xlink rtif(198.51.100.18/29)', 101, 136, false, 'up', 'up'), ($1, 'edge', 'Vlan40', 102, 53, false, 'up', 'down'), ($1, 'edge', 'loop rtif(203.0.113.200/32)', 103, 136, false, 'up', 'up')`, org)
	}
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'edge', 'lan', '203.0.113.1', 102, 25), ('acme', 'edge', 'lan', '2001:db8::1', 102, 64), ('other', 'edge', 'lan', '10.9.9.1', 101, 24)`)
	f.exec(`INSERT INTO infrastructure_named_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'edge', 'lan', '198.51.100.18', 101, 29), ('acme', 'edge', 'lan', '203.0.113.200', 103, 32), ('other', 'edge', 'lan', '10.9.9.2', 101, 24)`)
	resp, err := f.as("acme-member").devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	want := []*apiv1.GetSwitchResponse_Vlan{
		{Id: 30, Name: "acme"},
		{Id: 40, Addresses: []*apiv1.GetSwitchResponse_VlanAddress{{Address: "203.0.113.1/25", Down: true}, {Address: "2001:db8::1/64", Down: true}}},
		{Id: 4001, Name: "xlink", Addresses: []*apiv1.GetSwitchResponse_VlanAddress{{Address: "198.51.100.18/29"}}},
	}
	if diff := cmp.Diff(want, resp.Msg.GetVlans(), protocmp.Transform()); diff != "" {
		t.Errorf("its VLANs (-want +got):\n%s", diff)
	}
}
