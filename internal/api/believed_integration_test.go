//go:build integration

package api

import (
	"slices"
	"strings"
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

// An eye hears a core over LLDP, whose MAC address belongs to another device in the inventory: to a gateway, at an address that the core
// doesn't list. If it calls itself what the core does, or what people call the core, it's the core, on the port that it says by number alone.
// Then nobody suggests to add it either. Neither the MAC address nor the name is enough alone.
func TestIntegrationAnEyeHearsACore(t *testing.T) {
	t.Parallel()
	const itsMAC, another = "00:00:5e:00:53:aa", "00:00:5e:00:53:ab"
	for name, tt := range map[string]struct {
		mac, says string
		also      bool // another polled device lists the address, too
		it        bool
	}{
		"its MAC address and its name":              {mac: itsMAC, says: "CORE-1", it: true},
		"its MAC address and what people call it":   {mac: itsMAC, says: "main", it: true},
		"only its MAC address":                      {mac: itsMAC, says: "server-7"},
		"only its name":                             {mac: another, says: "core-1"},
		"a MAC address that two list, and its name": {mac: itsMAC, says: "core-1", also: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.annexes()
			f.device("acme", "gateway", "active")
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'gateway')`, itsMAC)
			for id, address := range map[string]string{"core": "10.0.0.9", "other": "10.0.0.8"} {
				f.device("acme", id+"-dev", "active")
				f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = 'acme' AND device_id = $1`, id+"-dev")
				f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
					VALUES ('acme', $1, CASE $1::text WHEN 'core' THEN 'Main' ELSE $1 END, $2, 'hq', 'lan', 'east', $1 || '-dev')`, id, address)
			}
			f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ('acme', 'core', 'core-1.example.com', $1)`, f.clock.now())
			f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES
				('acme', 'core', '1:5', 1005, 6, true, $1), ('acme', 'core', '1:23', 1023, 6, true, $1), ('acme', 'core', 'vlan:23', 2023, 53, false, $1)`, itsMAC)
			if tt.also {
				f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'other', '1:1', 1001, 6, true, $1)`, itsMAC)
			}
			f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
				VALUES ('acme', 'east', 'eth0', 'lldp', 'x', '23', $1, $2, '{bridge,router}', '{10.0.0.77}', $3, $3)`, tt.mac, tt.says, f.clock.now().Add(-time.Minute))
			m := call(t, f.as("acme-member").topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"})
			links := drawn(m)
			stranger := slices.ContainsFunc(m.GetNodes(), func(n *apiv1.TopologyNode) bool { return n.GetName() == tt.says && !n.GetPolled() })
			if linked := strings.Contains(links, "d-core 1:23 - e-east eth0 lldp x1"); linked != tt.it || stranger == tt.it {
				t.Errorf("the map has these links: %s, and a stranger of that name: %v", links, stranger)
			}
			s := call(t, f.as("acme-admin").infrastructure().ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions()
			if suggested := slices.ContainsFunc(s, func(x *apiv1.InfrastructureSuggestion) bool { return x.GetSettings().GetName() == tt.says }); suggested && tt.it || !suggested && tt.says == "server-7" {
				t.Errorf("it suggests %v", s)
			}
		})
	}
}
