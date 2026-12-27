//go:build integration

package api

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A switch's own page and the list of all ports name the same one first, and count the others the same.
func TestIntegrationWhatIsPluggedIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, oper_status) VALUES ('acme', 'edge', '0/4', 4, 6, true, 'up')`)
	for id, mac := range map[string]string{"ap": "00:00:5e:00:53:30", "guest": "00:00:5e:00:53:31", "visitor": "00:00:5e:00:53:32"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, presence) VALUES ('acme', $1, '', $2, '[]')`, mac, id)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'user', $1, $2, $2)`, id, noon)
	}
	on := func(mac string) {
		f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1, 30, 'edge', 'edge-dev', '0/4', $2, $2, true)`, mac, noon)
	}
	on("00:00:5e:00:53:31")
	on("00:00:5e:00:53:32")
	b := f.as("acme-member")
	want := func(what string, want *apiv1.GetSwitchResponse_PluggedIn) {
		t.Helper()
		own, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
		if err != nil {
			t.Fatal(err)
		}
		all, err := b.ports().ListPorts(t.Context(), connect.NewRequest(&apiv1.ListPortsRequest{Text: "0/4"}))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]*apiv1.GetSwitchResponse_PluggedIn{}
		for _, p := range own.Msg.GetPorts() {
			if p.GetName() == "0/4" {
				got["its own page"] = p.GetPluggedIn()
			}
		}
		for _, p := range all.Msg.GetPorts() {
			got["the list"] = p.GetPort().GetPluggedIn()
		}
		if diff := cmp.Diff(map[string]*apiv1.GetSwitchResponse_PluggedIn{"its own page": want, "the list": want}, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	neighbor := func(protocol, name, capabilities, mac string) {
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, mac, first_seen, last_seen, current)
			VALUES ('acme', 'edge', '0/4', $1, $2, '1', $2, $3::text::text[], nullif($4, '')::macaddr, $5, $5, true)`, protocol, name, capabilities, mac, noon)
	}
	named := func(id, name string, behind uint32) *apiv1.GetSwitchResponse_PluggedIn {
		return &apiv1.GetSwitchResponse_PluggedIn{Device: &apiv1.Named{Id: id, Name: name}, Behind: behind}
	}

	want("nobody announces anything", nil)
	neighbor("cdp", "guest", "{}", "")
	want("a computer that says its name isn't what others are behind", nil)
	f.exec(`DELETE FROM infrastructure_neighbors WHERE port = '0/4'`)

	neighbor("lldp", "ap-hall.example.com", "{bridge,wlan_access_point}", "00:00:5e:00:53:30")
	want("an access point that isn't on the port itself", named("", "ap-hall.example.com", 2))
	neighbor("cdp", "AP-Hall", "{wlan_access_point}", "")
	want("the same over CDP", named("", "ap-hall.example.com", 2))
	on("00:00:5e:00:53:30")
	want("it's one of three, and nobody knows yet that it's the one", named("", "ap-hall.example.com", 2))
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '00:00:5e:00:53:30', 30, '0/4', $1)`, noon)
	want("it's in the inventory", named("ap", "ap", 2))

	f.exec(`UPDATE infrastructure_neighbors SET remote_device_id = 'core' WHERE port = '0/4'`)
	read := &apiv1.GetSwitchResponse_PluggedIn{Device: &apiv1.Named{Id: "core-dev", Name: "acme core"}, Read: true, Behind: 2}
	want("an eye reads it", read)
	neighbor("lldp", "ap-attic", "{wlan_access_point}", "00:00:5e:00:53:40")
	want("two on a cable have something in between", nil)
	f.exec(`UPDATE infrastructure_interfaces SET role = 'uplink' WHERE name = '0/4'`)
	read.Behind = 0
	want("everybody is behind an uplink", read)
}
