//go:build integration

package api

import (
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A switch that lists the MACs and addresses of others as its own hides nobody: not on the map, not among
// the switches that could be added, and nobody waits for it.
func TestIntegrationSwitchesAreNotJustBelieved(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.annexes()
	now := f.clock.now()
	f.device("acme", "ap", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:aa', 'ap')`)
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eth0', 'lldp', 'x', '1', '00:00:5e:00:53:aa', 'ap-1', '{bridge,wlan_access_point}', '{10.0.0.77}', $1, $1)`, now.Add(-time.Minute))
	f.waits("acme", "lan", "10.0.5.10", 50*time.Minute) // for border-1, which was read before that
	check := func(what string, routers int) {
		t.Helper()
		var names []string
		for _, n := range call(t, f.as("acme-member").topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}).GetNodes() {
			names = append(names, n.GetName())
		}
		found := 0
		for _, n := range names {
			if n == "ap-1" {
				found++
			}
		}
		if found != 1 {
			t.Errorf("%s, the map has %q, want ap-1 on it", what, names)
		}
		s := call(t, f.as("acme-admin").infrastructure().ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions()
		if len(s) != 1 || s[0].GetSettings().GetName() != "ap-1" {
			t.Errorf("%s, it suggests %v, want ap-1", what, s)
		}
		w := call(t, f.as("acme-member").devices().ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{})
		if len(w.GetRouters()) != routers {
			t.Errorf("%s, addresses wait for %v, want %d routers", what, w.GetRouters(), routers)
		}
	}
	check("before", 1)

	// Another switch claims the access point's MAC and address, and one in the network that only border-1 has.
	f.device("acme", "liar-dev", "active")
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = 'acme' AND device_id = 'liar-dev'`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		VALUES ('acme', 'liar', 'liar', '10.0.0.9', 'hq', 'lan', 'east', 'liar-dev')`)
	f.exec(`INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', 'liar', $1)`, noon.Add(-2*time.Hour))
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'liar', '0/9', 9, 6, true, '00:00:5e:00:53:aa')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'liar', 'lan', '10.0.0.77', 9, 24), ('acme', 'liar', 'lan', '10.0.5.2', 9, 24)`)
	check("when a switch claims all of that", 1)

	// What's believed counts.
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '10.0.5.2', 'liar-dev')`)
	if w := call(t, f.as("acme-member").devices().ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{}); len(w.GetRouters()) != 2 {
		t.Errorf("with an address of its own there, addresses wait for %v", w.GetRouters())
	}
}
