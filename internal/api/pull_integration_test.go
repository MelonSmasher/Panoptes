//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationWhatIfPulled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	b := f.as("acme-member").topology()
	ask := func(req *apiv1.WhatIfPulledRequest) *apiv1.WhatIfPulledResponse {
		t.Helper()
		return call(t, b.WhatIfPulled, req)
	}
	want := func(what string, req *apiv1.WhatIfPulledRequest, want string) *apiv1.WhatIfPulledResponse {
		t.Helper()
		got := ask(req)
		if s := outcomeOf(got); s != want {
			t.Errorf("%s:\ngot  %s\nwant %s", what, s, want)
		}
		return got
	}
	// Where the eye is isn't known until later. That's said each time, before whether something is down.
	const lost = "; acme East? hears 192.0.2.0/24 reads acme core acme edge"
	uplink := &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-edge", Port: "0/2"}

	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '00:00:5e:00:53:01', 30, '0/1', $1), ('other', 'edge', '00:00:5e:00:53:01', 30, '0/1', $1)`, noon)

	// Nobody has an address yet, and then nobody routes.
	want("without addresses", uplink, "1 lost; behind it acme edge 1; acme East? hears  reads acme core acme edge")
	f.bind("acme", "pc", "lan", "192.0.2.50", noon, "", noon)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0')`)
	want("without a gateway", uplink, "1 lost; behind it acme edge 1"+lost)

	// Both have an address in the network, and only one of them says that it routes.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'core', 'lan', '192.0.2.1', 1, 24), ('acme', 'edge', 'lan', '192.0.2.2', 1, 24)`)
	f.exec(`UPDATE devices SET known = true WHERE org_id = 'acme' AND device_id = 'pc'`)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'pc', 'Critical')`)
	got := want("the uplink", uplink, "1 lost; to acme core; behind it acme edge 1"+lost)
	if got.GetCritical() != 1 || got.GetKnown() != 1 || len(got.GetGroups()) != 1 || got.GetGroups()[0].GetList()[0].GetDevice().GetName() == "" || got.GetGroups()[0].GetQuery() != "switch:edge-dev" {
		t.Errorf("the list is %v", got)
	}
	want("the switch by its device", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev"}, "1 lost; to acme core"+lost)
	want("the port", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/1"}, "1 lost; to acme core"+lost)
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'down' WHERE org_id = 'acme' AND name = '0/2'`)
	want("the uplink when it's down", uplink, "0 lost"+lost+"; down")
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'up' WHERE org_id = 'acme' AND name = '0/2'`)

	// VLAN 30 isn't on the uplink any more, as the switch has it. But somebody is heard there in it.
	f.exec(`UPDATE infrastructure_interfaces SET tagged_vlans = '{77}' WHERE org_id = 'acme' AND name = '0/2'`)
	want("without the VLAN", uplink, "1 lost; to acme core; behind it acme edge 1"+lost)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '02:00:5e:00:00:99', 30, '0/2', $1)`, noon)
	want("with somebody in the VLAN", uplink, "1 lost; to acme core; behind it acme edge 1"+lost)

	// The table says what they are, and in which VLAN.
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'pc', 'printer', 0.9, 'x', '[]', 1, $1)`, noon)
	got = ask(uplink)
	if g := got.GetGroups(); len(g) != 1 || len(g[0].GetKinds()) != 1 || g[0].GetKinds()[0].GetType() != "printer" || g[0].GetKinds()[0].GetDevices() != 1 || g[0].GetList()[0].GetType() != "printer" || !slices.Contains(g[0].GetVlans(), 30) || g[0].GetDeviceId() != "edge-dev" {
		t.Errorf("the table's row is %v", g)
	}

	// Nobody knows the port of a phone, and the core hears it on the cable. Then it's behind it.
	f.device("acme", "phone", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:51', 'phone')`)
	f.bind("acme", "phone", "lan", "192.0.2.71", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = '02:00:5e:00:00:51' WHERE device_id = 'phone'`)
	want("somebody that no switch hears", uplink, "1 lost; to acme core; behind it acme edge 1; 1 no_place"+lost)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'core', '02:00:5e:00:00:51', 30, 'GigabitEthernet1', $1)`, noon)
	want("the core hears it on the cable", uplink, "2 lost; to acme core; behind it acme edge 2"+lost)
	f.exec(`UPDATE forwarding_runs SET port = 'Gi5' WHERE mac = '02:00:5e:00:00:51'`)
	want("the core hears it elsewhere", uplink, "1 lost; to acme core; behind it acme edge 1"+lost)
	f.exec(`UPDATE forwarding_runs SET last_at = first_at, port = 'GigabitEthernet1' WHERE mac = '02:00:5e:00:00:51'`)
	want("the core doesn't hear it any more", uplink, "1 lost; to acme core; behind it acme edge 1; 1 no_place"+lost)
	f.exec(`DELETE FROM forwarding_runs WHERE mac = '02:00:5e:00:00:51'`)
	f.exec(`DELETE FROM bindings WHERE device_id = 'phone'`)

	// A printer that hasn't said anything for a while keeps its place, for as long as it has its address. Whoever has
	// an address and no place is only counted as that.
	f.device("acme", "printer", "active")
	f.device("acme", "tablet", "active")
	f.device("acme", "left", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:21', 'printer'), ('acme', '02:00:5e:00:00:22', 'tablet'), ('acme', '02:00:5e:00:00:23', 'left')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
		('acme', '02:00:5e:00:00:21', 30, 'edge', 'edge-dev', '0/5', $1, $1, false), ('acme', '02:00:5e:00:00:23', 30, 'edge', 'edge-dev', '0/5', $1, $1, false)`, noon)
	f.bind("acme", "printer", "lan", "192.0.2.61", noon, "", noon)
	f.bind("acme", "tablet", "lan", "192.0.2.62", noon, "", noon)
	f.bind("acme", "left", "lan", "192.0.2.63", noon, "absent", noon)
	f.exec(`UPDATE bindings b SET mac = m.mac FROM device_macs m WHERE m.org_id = 'acme' AND m.device_id = b.device_id AND b.device_id IN ('printer', 'tablet', 'left')`)
	want("a quiet printer's port", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/5"}, "1 lost; to acme core; 1 quiet; 1 no_place"+lost)
	// Hours later the eye's sweeps haven't found it any more, and only the router still has it. Somebody who passes on
	// its name hasn't seen it.
	quietPort := &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/5"}
	sources := func(json string) {
		t.Helper()
		f.exec(`UPDATE bindings SET sources = $1::jsonb WHERE device_id = 'printer'`, json)
	}
	const cached = "at least 0 lost; 1 only a router knows; 1 no_place" + lost
	sources(`[{"method": "arp_sweep", "last": "` + noon.Add(-61*time.Minute).Format(time.RFC3339) + `"}, {"method": "snmp_neighbors", "last": "` + noon.Format(time.RFC3339) + `"}, {"method": "mdns_name", "last": "` + noon.Format(time.RFC3339) + `"}]`)
	want("a printer that only the router still has", quietPort, cached)
	f.exec(`UPDATE ranges SET sweep_every = '40 minutes' WHERE range_id = 'r'`)
	want("the same where the sweeps are farther apart", quietPort, "1 lost; to acme core; 1 quiet; 1 no_place"+lost)
	sources(`[{"method": "arp", "last": "` + noon.Add(-10*time.Minute).Format(time.RFC3339) + `"}]`)
	want("one that an eye has heard", quietPort, "1 lost; to acme core; 1 quiet; 1 no_place"+lost)
	f.exec(`DELETE FROM bindings WHERE device_id IN ('printer', 'tablet')`)

	// Behind a router that nobody reads, devices are only known by their addresses.
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'far', 'hq', 'lan', 'east', 'routed', '198.51.100.0/24', '198.51.100.1')`)
	f.device("acme", "far", "active")
	f.exec(`UPDATE devices SET kind = 'provisional' WHERE device_id = 'far'`)
	f.bind("acme", "far", "lan", "198.51.100.7", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = NULL WHERE device_id = 'far'`)
	want("somebody known by the address alone", uplink, "1 lost; to acme core; behind it acme edge 1; 1 no_place"+lost)
	f.exec(`DELETE FROM bindings WHERE device_id = 'far'`)

	// On the far side of the router is the provider's own, which nobody but the router knows.
	f.device("acme", "provider", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:41', 'provider')`)
	f.bind("acme", "provider", "lan", "203.0.113.1", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = '02:00:5e:00:00:41', sources = '[{"method": "snmp_neighbors", "reporter": "core"}]' WHERE device_id = 'provider'`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'core', 'lan', '203.0.113.2', 2, 24)`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '203.0.113.2', 'core-dev')`)
	want("a switch on this side of it", uplink, "1 lost; to acme core; behind it acme edge 1"+lost)
	want("the router, with somebody beyond it", &apiv1.WhatIfPulledRequest{DeviceId: "core-dev"}, "at least 1 lost; to acme core; behind it acme edge 1"+lost)
	f.exec(`UPDATE bindings SET sources = '[{"method": "arp_sweep", "reporter": "east"}]' WHERE device_id = 'provider'`)
	want("the same once an eye has met it", &apiv1.WhatIfPulledRequest{DeviceId: "core-dev"}, "at least 1 lost; to acme core; behind it acme edge 1; 1 no_place"+lost)
	f.exec(`DELETE FROM bindings WHERE device_id = 'provider'`)
	f.exec(`DELETE FROM infrastructure_addresses WHERE ip = '203.0.113.2'`)

	// The core is at another site, and the router behind it at a third.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan'), ('acme', 'mill', 'Mill', 'lan')`)
	f.exec(`UPDATE infrastructure_devices SET site_id = 'annex' WHERE org_id = 'acme' AND infrastructure_device_id = 'core'`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'gw', 'gw-mill', '192.0.2.9', 'mill', 'lan', 'east')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'gw', 'lan', '192.0.2.9', 1, 24)`)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current, remote_device_id, remote_interface)
		VALUES ('acme', 'core', 'Gi2', 'lldp', 'g', 'e0', 'gw', '{router}', $1, $1, true, 'gw', 'e0')`, noon)
	f.exec(`UPDATE infrastructure_neighbors SET capabilities = '{bridge}' WHERE org_id = 'acme' AND remote_device_id = 'core'`)
	want("a router two sites away", uplink, "1 lost; to gw-mill; behind it acme edge 1"+lost+" gw-mill")

	// An eye names its gateway, which nobody polls, and an eye is on the switch itself.
	f.exec(`UPDATE infrastructure_neighbors SET capabilities = '{bridge}' WHERE org_id = 'acme' AND remote_device_id = 'gw'`)
	f.device("acme", "gateway", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:07', 'gateway')`)
	f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', 'eth0', '192.0.2.7', '02:00:5e:00:00:07', $1, 'gateway')`, noon)
	want("a gateway that isn't placed", uplink, "1 lost; behind it acme edge 1; acme East? hears 192.0.2.0/24 reads acme core acme edge gw-mill; which side has the gateway?")
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '02:00:5e:00:00:07', 30, 'core', 'core-dev', 'Gi7', $1, $1, true)`, noon)
	f.exec(`INSERT INTO eye_cards (org_id, eye_id, mac, since) VALUES ('acme', 'east', '02:00:5e:00:00:08', $1)`, noon)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '02:00:5e:00:00:08', 30, 'edge', 'edge-dev', '0/9', $1, $1, true)`, noon)
	got = want("a gateway that isn't polled", uplink, "1 lost; to 02:00:5e:00:00:07; behind it acme edge 1; acme East hears 192.0.2.0/24 reads acme core acme edge gw-mill")
	if g := got.GetGateways()[0]; g.GetNodeId() != "d-core" || g.GetPort() != "Gi7" {
		t.Errorf("the gateway is %v", g)
	}

	// The eye has named another one since, which is on the switch itself. It remembers the first one for a month.
	f.device("acme", "firewall", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:31', 'firewall')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '02:00:5e:00:00:31', 30, 'edge', 'edge-dev', '0/12', $1, $1, true)`, noon)
	f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', 'eth0', '192.0.2.8', '02:00:5e:00:00:31', $1, 'firewall')`, noon.Add(2*time.Hour))
	want("a gateway that isn't one any more", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/12"}, "at least 2 lost; to 02:00:5e:00:00:31; behind it acme core 1, acme edge 1, gw-mill 0; acme East hears 192.0.2.0/24 reads acme core acme edge gw-mill")
	f.exec(`DELETE FROM eye_gateways WHERE device_id = 'firewall'`)

	// A port that waits for something passes nothing on.
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'dormant' WHERE org_id = 'acme' AND name = '0/2'`)
	if got := ask(uplink); !got.GetDown() || got.GetDevices() != 0 {
		t.Errorf("a dormant uplink: %s", outcomeOf(got))
	}

	for _, req := range []*apiv1.WhatIfPulledRequest{{SiteId: "hq", NodeId: "d-none"}, {DeviceId: "pc"}, {SiteId: "none", NodeId: "d-edge"}, {}} {
		refused(t, "something that isn't there", b.WhatIfPulled, req, connect.CodeNotFound, "")
	}
	if got := call(t, f.as("other-member").topology().WhatIfPulled, uplink); outcomeOf(got) != "1 lost; behind it other edge 1; other East? hears  reads other core other edge" {
		t.Errorf("in the other organization: %s", outcomeOf(got))
	}
}

// One eye is at both ends of the uplink. Either its own report or the
// switch's table and the current address on the card can locate each network.
func TestIntegrationWhatIfPulledEyeCoverage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0'),
		('acme', 'lab', 'hq', 'lan', 'east', 'attached', '198.51.100.0/24', 'eth1')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'core', 'lan', '192.0.2.1', 1, 24), ('acme', 'core', 'lan', '198.51.100.1', 2, 24)`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '198.51.100.1', 'core-dev')`)
	b := f.as("acme-member").topology()
	check := func(from string) {
		t.Helper()
		got := call(t, b.WhatIfPulled, &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-edge", Port: "0/2"})
		eyes := got.GetEyes()
		if len(eyes) != 1 || !eyes[0].GetOnlyHears() || eyes[0].GetName() != "acme East" || !slices.Equal(eyes[0].GetNetworks(), []string{labNet}) {
			t.Errorf("%s: expected loss of lab coverage only, got %v", from, eyes)
		}
	}
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen) VALUES
		('acme', 'east', 'eth0', 'lldp', 'c', 'Gi5', 'core-1', '{router}', '{192.0.2.1}', $1, $1),
		('acme', 'east', 'eth1', 'lldp', 'e', 'Port 8', 'edge-1', '{bridge}', '{192.0.2.2}', $1, $1)`, noon)
	check("the eye names its interfaces")
	f.exec(`DELETE FROM eye_neighbors WHERE org_id='acme'`)
	f.device("acme", "eye-host", "active")
	f.exec(`INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:21','eye-host'),('acme','00:00:5e:00:53:22','eye-host')`)
	f.exec(`INSERT INTO eye_cards (org_id, eye_id, mac, since) VALUES ('acme','east','00:00:5e:00:53:21',$1), ('acme','east','00:00:5e:00:53:22',$1)`, noon)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
		('acme','00:00:5e:00:53:21',30,'core','core-dev','Gi5',$1,$1,true),('acme','00:00:5e:00:53:22',40,'edge','edge-dev','0/8',$1,$1,true)`, noon)
	f.bind("acme", "eye-host", "lan", "192.0.2.80", noon, "", noon)
	f.bind("acme", "eye-host", "lan", "198.51.100.80", noon, "", noon)
	f.exec(`UPDATE bindings SET mac=CASE ip WHEN '192.0.2.80' THEN '00:00:5e:00:53:21'::macaddr ELSE '00:00:5e:00:53:22'::macaddr END WHERE device_id='eye-host'`)
	check("the switch knows the cards")
}
