//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// recordedVLANs are answers of this server that the page is tried with. After a change of what the page gets:
// PANOPTES_RECORD=1 go test -tags integration -run TestIntegrationVLANOffRecorded ./internal/api
const recordedVLANs = "../../web/src/pages/map/data/recorded/vlan-off.json"

// smallPlace makes a building up: a core with three switches. The servers are in VLAN 20, the clients in VLAN 10, and an access point has VLAN 30 for
// guests. VLAN 88 is on a switch that doesn't say who's on it.
func smallPlace(f *fixture) {
	f.networks()
	f.exec(`UPDATE sites SET name = 'Main' WHERE org_id = 'acme'`)
	f.exec(`UPDATE eyes SET name = 'eye-main' WHERE org_id = 'acme'`)
	n := 0
	// add makes a device, with its MAC address, its address and where it's plugged in. on is "switch port vlan", or empty.
	add := func(id, kind, ip string, on ...string) {
		n++
		mac := fmt.Sprintf("02:00:5e:00:60:%02x", n)
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $1, $2, $2)`, id, noon)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, mac, id)
		if kind != "" {
			f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 0.95, 'x', '[]', 1, $3)`, id, kind, noon)
		}
		if ip != "" {
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
				VALUES ('acme', $1, 'lan', $2, $3, $1, 1, $4, $5, $5, '15 minutes', jsonb_build_array(jsonb_build_object('method', 'arp', 'reporter', 'east', 'first', $4::timestamptz, 'last', $5::timestamptz)))`, id, ip, mac, noon.Add(-24*time.Hour), noon)
		}
		for _, at := range on {
			var sw, port string
			var vlan int
			if _, err := fmt.Sscan(at, &sw, &port, &vlan); err != nil {
				f.t.Fatal(err)
			}
			f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1, $2, $3, $3, $4, $5, $6, true)`, mac, vlan, sw, port, noon.Add(-24*time.Hour), noon)
			f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', $1, $2, $3, $4, $5)`, sw, mac, vlan, port, noon)
			// The core hears everybody on the cable to their switch.
			if up := map[string]string{"sw-server-01": "1:1", "sw-annex-04": "1:6"}[sw]; up != "" {
				f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'core-north', $1, $2, $3, $4)`, mac, vlan, up, noon)
			}
		}
	}

	for i, sw := range []struct{ id, port string }{{"core-north", ""}, {"sw-server-01", "1:1"}, {"sw-annex-04", "1:6"}, {"sw-library-02", "1:9"}} {
		f.device("acme", sw.id, "active")
		f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = 'acme' AND device_id = $1`, sw.id)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $1, $2, $2)`, sw.id, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES ('acme', $1, $1, '10.99.0.1'::inet + $2::integer, 'hq', 'lan', 'east', $1)`, sw.id, i)
		f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, description, location, contact, answered_at, interfaces_at, forwarding_at) VALUES ('acme', $1, $1, 'Northgate NX-48', '', '', $2, $2, $2)`, sw.id, noon)
		if sw.port == "" {
			continue
		}
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, description, capabilities, addresses, first_seen, last_seen, current, remote_device_id, remote_interface) VALUES
			('acme', $1, '1:49', 'lldp', 'core', $2, 'core-north', '', '{bridge}', '{}', $3, $3, true, 'core-north', $2), ('acme', 'core-north', $2, 'lldp', $1, '1:49', $1, '', '{bridge}', '{}', $3, $3, true, $1, '1:49')`, sw.id, sw.port, noon)
	}
	index := 0
	port := func(sw, name, role, leadsTo string, untagged, tagged []int32) {
		index++
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, description, admin_status, oper_status, speed_bps, tagged_vlans, untagged_vlans, role, role_reason, leads_to)
			VALUES ('acme', $1, $2, $3, 6, true, '', '', 'up', 'up', 1000000000, $4, $5, $6, 'neighbor', nullif($7, ''))`, sw, name, index, tagged, untagged, role, leadsTo)
	}
	port("core-north", "1:1", "uplink", "sw-server-01", []int32{99}, []int32{10, 20})
	port("core-north", "1:6", "uplink", "sw-annex-04", []int32{99}, []int32{10, 30})
	port("core-north", "1:9", "uplink", "sw-library-02", []int32{99}, []int32{88})
	port("sw-server-01", "1:49", "uplink", "core-north", []int32{99}, []int32{10, 20})
	port("sw-annex-04", "1:49", "uplink", "core-north", []int32{99}, []int32{10, 30})
	port("sw-library-02", "1:49", "uplink", "core-north", []int32{99}, []int32{88})
	port("sw-library-02", "1:5", "edge", "", []int32{88}, []int32{})
	for _, p := range []string{"1:3", "1:7", "1:9", "1:12"} {
		port("sw-server-01", p, "edge", "", []int32{20}, []int32{})
	}
	for _, p := range []string{"1:3", "1:7", "1:8"} {
		port("sw-annex-04", p, "edge", "", []int32{10}, []int32{})
	}
	port("sw-annex-04", "1:43", "edge", "", []int32{10}, []int32{30})
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) SELECT 'acme', d, v, n FROM (VALUES ('core-north', 10, 'clients'), ('core-north', 20, 'servers'), ('core-north', 30, 'guests'), ('core-north', 88, 'old'), ('sw-library-02', 88, 'old')) x (d, v, n)`)

	// The core routes, and the eye names it as the gateway of both networks.
	for i, net := range []struct {
		vlan           int
		ip, cidr, name string
	}{{10, "10.10.0.1", "10.10.0.0/24", "eth0"}, {20, "10.20.0.1", "10.20.0.0/24", "eth1"}} {
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, description, admin_status, oper_status, speed_bps) VALUES ('acme', 'core-north', $1, $2, 53, false, '', '', 'up', 'up', 0)`, fmt.Sprint("Vlan", net.vlan), 1000+i)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'core-north', 'lan', $1, $2, 24)`, net.ip, 1000+i)
		f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2, $1)`, net.name, net.cidr)
		f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', $1, $2, '00:00:5e:00:53:01', $3, 'core-north')`, net.name, net.ip, noon)
	}

	add("dc-01", computer, "10.20.0.10", "sw-server-01 1:3 20")
	add("dhcp-1", computer, "10.20.0.12", "sw-server-01 1:7 20")
	add("nps-01", computer, "10.20.0.14", "sw-server-01 1:9 20")
	add("files-01", computer, "10.20.0.31", "sw-server-01 1:12 20")
	add("desk-annex-02", computer, "10.10.0.42", "sw-annex-04 1:3 10")
	add("desk-annex-11", computer, "10.10.0.51", "sw-annex-04 1:7 10")
	add("prn-annex", "printer", "10.10.0.60", "sw-annex-04 1:8 10")
	add("ap-annex-03", "WAP", "10.10.0.70", "sw-annex-04 1:43 10")
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, description, capabilities, addresses, first_seen, last_seen, current)
		SELECT 'acme', 'sw-annex-04', '1:43', 'lldp', 'ap', 'eth0', mac, 'ap-annex-03', '', '{wlan_access_point}', '{10.10.0.70}', $1, $1, true FROM device_macs WHERE device_id = 'ap-annex-03'`, noon)
	f.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 30, 'Guests')`)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'dc-01', 'critical')`)
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) SELECT 'acme', 'lan', ip::inet, 'tcp', port, 1, id, protocol, '', 'w1', $1, $1, $1
		FROM (VALUES ('10.20.0.10', 88, 'dc-01', ''), ('10.20.0.10', 389, 'dc-01', ''), ('10.20.0.31', 445, 'files-01', 'smb')) x (ip, port, id, protocol)`, noon)

	// One server gives the clients their addresses, and those of another building. Where the other one is, nobody knows.
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from, sent_from_since) VALUES ('acme', 'one', 'dhcp-1', 'lan', 'a', $1, '10.20.0.12', $1), ('acme', 'two', 'dhcp-02', 'lan', 'b', $1, NULL, NULL)`, noon)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, read_at, dns, gateways, some_differ, given_at)
		SELECT 'acme', 'one', n::cidr, host(network(n::cidr) + 10)::inet, host(network(n::cidr) + 200)::inet, true, false, used, 9, 0, $1, '{10.20.0.10}', '{}', false, $1 FROM (VALUES ('10.10.0.0/24', 97), ('10.30.0.0/24', 140), ('10.20.0.0/24', 3)) x (n, used)`, noon)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash, heard, sent_from, sent_from_since) VALUES ('acme', 'nps', 'nps-01', 'd', $1, '10.20.0.14', $1)`, noon)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) SELECT 'acme', 'nps', mac, 'computer', device_id, device_id, $1, $1, true, '{}' FROM device_macs WHERE device_id LIKE 'desk-%'`, noon)
}

func TestIntegrationVLANOffRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	smallPlace(f)
	b := f.as("acme-member").topology()
	answers := map[string]json.RawMessage{}
	for name, req := range map[string]*apiv1.WhatIfPulledRequest{
		"servers":      {SiteId: "hq", Vlan: 20},
		"clients":      {SiteId: "hq", NodeId: "d-core-north", Port: "1:6", OtherNodeId: "d-sw-annex-04", OtherPort: "1:49", Vlan: 10},
		"access point": {DeviceId: "sw-annex-04", Port: "1:43", Vlan: 30},
		"unsaid":       {SiteId: "hq", Vlan: 88},
	} {
		raw, err := protojson.Marshal(call(t, b.WhatIfPulled, req))
		if err != nil {
			t.Fatal(err)
		}
		answers[name] = json.RawMessage(regexp.MustCompile(`"\d{4}-\d\d-\d\dT[\d:.]+Z"`).ReplaceAll(raw, []byte(`"2026-03-01T12:00:00Z"`)))
	}
	now, err := json.MarshalIndent(answers, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	now = append(now, '\n')
	if os.Getenv("PANOPTES_RECORD") != "" {
		if err := os.WriteFile(recordedVLANs, now, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	before, err := os.ReadFile(recordedVLANs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, now) {
		t.Errorf("the server answers something else than what the page is tried with. Record it again, and run the web tests:\n%s", now)
	}
}
