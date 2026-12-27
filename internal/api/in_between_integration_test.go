//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The way from one site to the other goes through a switch in a building that nobody watches.
func TestIntegrationSwitchInBetween(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'south', 'South', 'lan')`)
	f.exec(`UPDATE infrastructure_devices SET site_id = 'south' WHERE org_id = 'acme' AND infrastructure_device_id = 'core'`)
	f.exec(`DELETE FROM infrastructure_neighbors WHERE org_id = 'acme' AND remote_device_id IS NOT NULL`)
	hears := func(device, port, farPort string) {
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, first_seen, last_seen, current)
			VALUES ('acme', $1, $2, 'lldp', 'far', $3, '00:04:96:00:53:10', 'SW_FAR_01.far.example', '{bridge,router}', $4, $4, true)`, device, port, farPort, noon)
	}
	hears("edge", "0/10", "Te1/0/5")
	b := f.as("acme-member")
	type seen struct {
		drawn, device string
		sites         []string
	}
	look := func(site string) (s seen) {
		t.Helper()
		got := call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: site})
		s.drawn = drawn(got)
		for _, n := range got.GetNodes() {
			if strings.HasPrefix(n.GetNodeId(), "u-") {
				s.device = n.GetDevice().GetId()
			}
		}
		var err error
		if s.sites, _, _, err = connectedSites(t.Context(), f.pool, "acme", site, noon); err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := func(what, site, drawn, device string, sites ...string) {
		t.Helper()
		if s := look(site); s.drawn != drawn || s.device != device || !slices.Equal(s.sites, sites) {
			t.Errorf("%s: it's %+v, and not %s, %q, %v", what, s, drawn, device, sites)
		}
		// Its own page and the list of ports lead to the same device.
		ports := call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "edge-dev"}).GetPorts()
		i := slices.IndexFunc(ports, func(p *apiv1.GetSwitchResponse_Port) bool { return p.GetName() == "0/10" })
		if n := ports[i].GetNeighbors(); len(n) != 1 || n[0].GetName() != "SW_FAR_01.far.example" || n[0].GetPort() != "Te1/0/5" || n[0].GetDevice() != nil || n[0].GetKnown().GetId() != device {
			t.Errorf("%s: on the switch's page, it's %v", what, n)
		}
	}
	const north, south = "d-edge 0/10 - u Te1/0/5 lldp x1", "d-core Gi22 - u Te2/0/14 lldp x1"
	want("only one hears it", "hq", north, "", "hq")
	hears("core", "Gi22", "Te2/0/14")
	want("both hear it", "hq", north+"; "+south, "", "hq", "south")
	want("from the other site", "south", south+"; "+north, "", "south", "hq")

	// A pull goes on through it, and finds the switch by what the map calls it. That can come from an address that only the other site hears.
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'up' WHERE org_id = 'acme' AND name = '0/10'`)
	pull := func(what string) {
		t.Helper()
		id := ""
		for _, n := range call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}).GetNodes() {
			if strings.HasPrefix(n.GetNodeId(), "u-") {
				id = n.GetNodeId()
			}
		}
		for _, req := range []*apiv1.WhatIfPulledRequest{{SiteId: "hq", NodeId: id}, {SiteId: "hq", NodeId: "d-edge", Port: "0/10", OtherNodeId: id, OtherPort: "Te1/0/5"}} {
			if _, err := b.topology().WhatIfPulled(t.Context(), connect.NewRequest(req)); err != nil {
				t.Errorf("%s: pulling %v: %v", what, req, err)
			}
		}
	}
	pull("both only hear its MAC address")
	for _, address := range []string{"192.0.2.78", "2001:db8::78"} {
		f.exec(`UPDATE infrastructure_neighbors SET addresses = ARRAY[$1::inet] WHERE org_id = 'acme' AND port = 'Gi22'`, address)
		pull("the other site hears " + address)
	}
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, addresses, first_seen, last_seen, current)
		VALUES ('acme', 'core', 'Gi22', 'cdp', 'far', '14', '00:04:96:00:53:10', '{192.0.2.3}', $1, $1, true)`, noon)
	pull("the other site also hears it without a name")
	f.exec(`DELETE FROM infrastructure_neighbors WHERE org_id = 'acme' AND protocol = 'cdp' AND port = 'Gi22' AND neighbor = 'far'`)
	f.exec(`UPDATE infrastructure_neighbors SET addresses = '{}' WHERE org_id = 'acme' AND port = 'Gi22'`)

	// Five sites are read at most, the nearest first.
	for _, site := range []string{"s3", "s4", "s5", "s6", "s7"} {
		f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', $1, $1, 'lan')`, site)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, ('203.0.113.' || right($1, 1))::inet, $1, 'lan', 'east')`, site)
	}
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current, remote_device_id, remote_interface)
		SELECT 'acme', a, '1', 'lldp', b, '2', b, '{bridge}', $1, $1, true, b, '2' FROM (VALUES ('core', 's3'), ('s3', 's4'), ('s4', 's5'), ('s5', 's6'), ('s6', 's7')) x (a, b)`, noon)
	if sites, _, more, err := connectedSites(t.Context(), f.pool, "acme", "hq", noon); err != nil || !more || !slices.Equal(sites, []string{"hq", "south", "s3", "s4", "s5"}) {
		t.Errorf("of seven sites, it reads %v, %v, %v", sites, more, err)
	}
	if got := call(t, b.topology().WhatIfPulled, &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-edge"}); got.GetSitesRead() != 5 {
		t.Errorf("it says that it looked at %d sites", got.GetSitesRead())
	}
	f.exec(`DELETE FROM infrastructure_neighbors WHERE org_id = 'acme' AND remote_device_id IS NOT NULL`)
	f.exec(`DELETE FROM infrastructure_devices WHERE org_id = 'acme' AND site_id LIKE 's_'`)

	// An eye can be the one that hears it here. It remembers for a month, and the map only believes the last two hours.
	f.exec(`UPDATE infrastructure_neighbors SET current = false WHERE org_id = 'acme' AND port = '0/10'`)
	hear := func(last time.Time) string {
		f.exec(`DELETE FROM eye_neighbors WHERE org_id = 'acme'`)
		f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, first_seen, last_seen)
			VALUES ('acme', 'east', 'eth0', 'lldp', 'far', 'Te1/0/9', '00:04:96:00:53:10', 'SW_FAR_01.far.example', '{bridge}', $1, $1)`, last)
		return look("hq").drawn
	}
	if s := hear(noon.Add(-time.Minute)); !strings.Contains(s, south) {
		t.Errorf("an eye hears it, and there's %s", s)
	}
	if s := hear(noon.Add(-7 * 24 * time.Hour)); strings.Contains(s, "d-core") {
		t.Errorf("an eye heard it a week ago, and there's %s", s)
	}
	if s := look("hq"); !slices.Equal(s.sites, []string{"hq"}) {
		t.Errorf("an eye heard it a week ago, and a pull goes on to %v", s.sites)
	}
	f.exec(`DELETE FROM eye_neighbors WHERE org_id = 'acme'`)
	f.exec(`UPDATE infrastructure_neighbors SET current = true WHERE org_id = 'acme' AND port = '0/10'`)

	// Who's at the address that it announces can be somebody else.
	f.device("acme", "far-dev", "active")
	f.device("acme", "laptop", "active")
	f.exec(`UPDATE infrastructure_neighbors SET addresses = '{192.0.2.77}' WHERE system_name = 'SW_FAR_01.far.example'`)
	f.bind("acme", "laptop", "lan", "192.0.2.77", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = '00:03:93:00:53:01' WHERE org_id = 'acme' AND device_id = 'laptop'`)
	want("a laptop at its address", "hq", north+"; "+south, "", "hq", "south")
	f.exec(`UPDATE bindings SET mac = '00:04:96:00:53:20', device_id = 'far-dev' WHERE org_id = 'acme' AND device_id = 'laptop'`)
	want("by its address", "hq", north+"; "+south, "far-dev", "hq", "south")
	f.exec(`UPDATE bindings SET contested = true WHERE org_id = 'acme' AND device_id = 'far-dev'`)
	want("two claim the address", "hq", north+"; "+south, "", "hq", "south")
	f.exec(`UPDATE bindings SET contested = false WHERE org_id = 'acme' AND device_id = 'far-dev'`)
	// One that's hidden has the MAC address, and is in nobody's way.
	f.device("acme", "old", "retired")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:04:96:00:53:10', 'old')`)
	want("a hidden device has the MAC address", "hq", north+"; "+south, "far-dev", "hq", "south")
	f.exec(`DELETE FROM device_macs WHERE org_id = 'acme' AND device_id = 'old'`)
	// Gear that's read says itself who it is.
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		VALUES ('acme', 'read', 'sw-read', '192.0.2.99', 'south', 'lan', 'east', 'far-dev')`)
	want("gear that's read", "hq", north+"; "+south, "", "hq", "south")
	f.exec(`DELETE FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = 'read'`)
	// It announces another address on each side, and that one is a device by itself. Each side leads to its own.
	f.device("acme", "far-dev-2", "active")
	f.exec(`UPDATE infrastructure_neighbors SET addresses = '{192.0.2.78}' WHERE org_id = 'acme' AND port = 'Gi22'`)
	f.bind("acme", "far-dev-2", "lan", "192.0.2.78", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = '00:04:96:00:53:21' WHERE org_id = 'acme' AND device_id = 'far-dev-2'`)
	want("with an address on each side", "hq", north+"; "+south, "far-dev", "hq", "south")
	if s := look("south"); s.device != "far-dev-2" {
		t.Errorf("from the other side, it's %s", s.device)
	}
	f.exec(`DELETE FROM bindings WHERE org_id = 'acme' AND device_id = 'far-dev-2'`)
	f.exec(`DELETE FROM bindings WHERE org_id = 'acme' AND device_id = 'far-dev'`)
	want("not there any more", "hq", north+"; "+south, "", "hq", "south")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:04:96:00:53:10', 'far-dev')`)
	want("by its MAC address", "hq", north+"; "+south, "far-dev", "hq", "south")

	f.exec(`DELETE FROM device_macs WHERE org_id = 'acme' AND device_id = 'far-dev'`)

	// The building gets a site of its own, and nobody reads anything there. The address that it announces to the south is a device there, and nobody
	// knows the one that it announces to the north.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'middle', 'Middle', 'lan')`)
	f.exec(`UPDATE devices SET site_id = 'middle' WHERE org_id = 'acme' AND device_id = 'far-dev'`)
	f.exec(`UPDATE infrastructure_neighbors SET addresses = '{192.0.2.76}' WHERE org_id = 'acme' AND port = '0/10'`)
	f.bind("acme", "far-dev", "lan", "192.0.2.78", noon, "", noon)
	f.exec(`UPDATE bindings SET mac = '00:04:96:00:53:21' WHERE org_id = 'acme' AND device_id = 'far-dev'`)
	middle := call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "middle"})
	if s := drawn(middle); s != south+"; "+north && s != north+"; "+south {
		t.Errorf("from the building in between, there's %s", s)
	}
	for _, n := range middle.GetNodes() {
		switch far := strings.HasPrefix(n.GetNodeId(), "u-"); {
		case far && (n.GetDevice().GetId() != "far-dev" || n.GetOtherSite() != nil || n.GetName() != "SW_FAR_01.far.example"), !far && n.GetOtherSite() == nil:
			t.Errorf("from the building in between, there's %v", n)
		}
	}
	if len(middle.GetNodes()) != 3 {
		t.Errorf("the building in between has %d nodes", len(middle.GetNodes()))
	}
	if s := look("hq"); s.drawn != north+"; "+south || s.device != "far-dev" {
		t.Errorf("from the north, it's %+v", s)
	}
	if s := look("south"); s.drawn != south+"; "+north || s.device != "far-dev" {
		t.Errorf("from the south, it's %+v", s)
	}
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'empty', 'Empty', 'lan')`)
	if got := call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "empty"}); len(got.GetNodes())+len(got.GetLinks()) != 0 {
		t.Errorf("a site with nothing has %v", got)
	}
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:04:96:00:53:10', 'far-dev')`)

	f.exec(`UPDATE infrastructure_neighbors SET system_name = 'SW_FAR_02' WHERE org_id = 'acme' AND port = 'Gi22'`)
	want("another switch with the same MAC address", "hq", north, "far-dev", "hq")
	// The other organization hears nothing of it.
	if s := drawn(call(t, f.as("other-member").topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"})); strings.Contains(s, "0/10") {
		t.Errorf("in the other organization, there's %s", s)
	}
}
