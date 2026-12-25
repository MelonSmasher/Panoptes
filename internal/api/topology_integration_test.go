//go:build integration

package api

import (
	"maps"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) topology() apiv1connect.TopologyServiceClient {
	return apiv1connect.NewTopologyServiceClient(b, b.f.web.URL)
}

func TestIntegrationTopology(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	// An access point that nobody polls, and which is in the inventory, and an eye that hears a switch.
	f.device("acme", "ap", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:aa', 'ap')`)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'edge', '0/10', 'lldp', 'x', 'eth0', '00:00:5e:00:53:aa', 'ap-1', '{bridge,wlan_access_point}', $1, $1, true)`, noon)
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eth0', 'lldp', 'e', 'Port 10', 'edge-1', '{bridge}', '{192.0.2.2}', $1, $1)`, noon)
	b := f.as("acme-member").topology()

	sites := call(t, b.ListTopologySites, &apiv1.ListTopologySitesRequest{}).GetSites()
	hq := &apiv1.Named{Id: "hq", Name: "acme HQ"}
	if diff := cmp.Diff([]*apiv1.TopologySite{{Site: hq, Polled: 2, Devices: 1}, {Site: &apiv1.Named{Id: "annex", Name: "Annex"}}}, sites, protocmp.Transform()); diff != "" {
		t.Errorf("the sites (-want +got):\n%s", diff)
	}

	got := call(t, b.GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"})
	if v := got.GetNodes()[0].GetVlans(); len(v) != 2 || v[1].GetVlan() != 40 || v[1].GetDevices() != 1 || parseSaved(v[1].GetQuery()).Normalized != parseSaved("switch:edge-dev vlan:40").Normalized {
		t.Errorf("the first switch's VLANs are %v", v)
	}
	port := `switch:edge-dev switch.port:"0/1"`
	if d := parseSaved(port); d.Err() != nil {
		t.Fatal(d.Err())
	}
	nodes := map[string]*apiv1.TopologyNode{}
	ids := map[string]string{}
	for _, n := range got.GetNodes() {
		nodes[n.GetName()], ids[n.GetNodeId()] = n, n.GetName()
	}
	edge := nodes["acme edge"]
	if len(got.GetNodes()) != 4 || edge.GetKind() != apiv1.TopologyNode_KIND_SWITCH || !edge.GetPolled() || edge.GetDevices() != 1 || edge.GetDevice().GetId() != "edge-dev" || edge.GetStale() ||
		nodes["acme core"].GetKind() != apiv1.TopologyNode_KIND_ROUTER || nodes["ap-1"].GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT || nodes["ap-1"].GetPolled() ||
		nodes["ap-1"].GetDevice().GetId() != "ap" || nodes["acme East"].GetKind() != apiv1.TopologyNode_KIND_EYE {
		t.Errorf("the nodes are %v", got.GetNodes())
	}
	want := []*apiv1.TopologyPort{
		{Port: "0/1", Devices: 1, Query: edge.GetPorts()[0].GetQuery(), Neighbors: []string{"phone-20"}, Vlans: []*apiv1.TopologyVlan{
			{Vlan: proto.Uint32(30), Name: "acme", Devices: 1, Query: edge.GetPorts()[0].GetQuery() + " vlan:30"}, {Vlan: proto.Uint32(40), Devices: 1, Query: edge.GetPorts()[0].GetQuery() + " vlan:40"},
		}},
		{Port: "lag1", Query: edge.GetPorts()[1].GetQuery(), Neighbors: []string{"nas"}},
	}
	if diff := cmp.Diff(want, edge.GetPorts(), protocmp.Transform()); diff != "" || parseSaved(edge.GetPorts()[0].GetQuery()).Normalized != parseSaved(port).Normalized {
		t.Errorf("edge's ports (-want +got):\n%s\n%s", diff, edge.GetPorts()[0].GetQuery())
	}
	links := map[string]*apiv1.TopologyLink{}
	for _, l := range got.GetLinks() {
		other := l.GetB()
		if ids[other.GetNodeId()] == "acme edge" {
			other = l.GetA()
		}
		links[ids[other.GetNodeId()]] = l
	}
	if l := links["acme core"]; len(got.GetLinks()) != 3 || l.GetSeen() != apiv1.TopologyLink_SEEN_ONE_END || !l.GetCurrent() || l.GetCables() != 1 || max(l.GetA().GetSpeedBps(), l.GetB().GetSpeedBps()) != 10_000_000_000 {
		t.Errorf("the links are %v", got.GetLinks())
	}
	if l := links["acme East"]; l.GetA().GetPort() != "0/10" || l.GetB().GetPort() != "eth0" {
		t.Errorf("the eye's link is %v", l)
	}
	if v := got.GetVlans(); len(v) != 2 || v[0].GetVlan() != 30 || v[0].GetName() != "acme" || v[0].GetQuery() != "site:hq vlan:30" {
		t.Errorf("the VLANs are %v", v)
	}

	// From the other side, and after a long silence.
	f.exec(`UPDATE infrastructure_devices SET site_id = 'annex' WHERE org_id = 'acme' AND infrastructure_device_id = 'core'`)
	f.clock.advance(3 * time.Hour)
	got = call(t, b.GetTopology, &apiv1.GetTopologyRequest{SiteId: "annex"})
	if n := got.GetNodes(); len(n) != 2 || n[0].GetName() != "acme core" || n[1].GetOtherSite().GetId() != "hq" || !n[1].GetStale() || len(n[1].GetPorts()) != 0 || len(got.GetLinks()) != 1 {
		t.Errorf("the annex has %v", got)
	}

	// Two that announce nothing, at a site of their own. One has the other's address.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'm1', 'mill-1', '203.0.113.1', 'mill', 'lan', 'east'), ('acme', 'm2', 'mill-2', '203.0.113.2', 'annex', 'lan', 'east')`)
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, forwarding_at, carries)
		VALUES ('acme', 'm1', $1, $1, '{}'), ('acme', 'm2', $1, $1, '{"m1": ["7"], "removed": ["7"]}')`, noon.Add(3*time.Hour))
	got = call(t, b.GetTopology, &apiv1.GetTopologyRequest{SiteId: "mill"})
	if l := drawn(got); l != "d-m1 ? - d-m2 7 forwarding x1" {
		t.Errorf("the mill has %s", l)
	}

	// An eye hears somebody on an interface that's in another address space than its site.
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'dmz', 'hq', 'dmz', 'east', 'attached', '203.0.113.0/24', 'eth7')`)
	f.exec(`UPDATE infrastructure_devices SET address_space_id = 'dmz' WHERE infrastructure_device_id = 'm1'`)
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eth7', 'lldp', 'm', '3', 'mill-1', '{bridge}', '{203.0.113.1}', $1, $1), ('acme', 'east', 'eth0', 'lldp', 'm', '3', 'x', '{bridge}', '{203.0.113.1}', $1, $1)`, noon.Add(3*time.Hour))
	got = call(t, b.GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"})
	if l := drawn(got); !strings.Contains(l, "d-m1 ? - e-east eth7") || strings.Contains(l, "d-m1 ? - e-east eth0") {
		t.Errorf("with an eye in the DMZ, the links are %s", l)
	}
	refused(t, "no such site", b.GetTopology, &apiv1.GetTopologyRequest{SiteId: "x"}, connect.CodeNotFound, "site")
}

// What's drawn as a switch is one. All of these have answered for their forwarding table, and a gateway with
// ports of its own says that it bridges as well as routes.
func TestIntegrationKindsOnTheMap(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.office()
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, forwarding_at) SELECT 'acme', id, $1, $1 FROM unnest(ARRAY['core', 'attic', 'hall']) id`, noon)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'core', '02:00:5e:00:00:03', 1, '0/2', $1)`, noon)
	kinds := func() map[string]apiv1.TopologyNode_Kind {
		got := map[string]apiv1.TopologyNode_Kind{}
		for _, n := range call(t, f.as("acme-member").topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}).GetNodes() {
			if n.GetPolled() {
				got[n.GetName()] = n.GetKind()
			}
		}
		return got
	}
	const router, ap, sw = apiv1.TopologyNode_KIND_ROUTER, apiv1.TopologyNode_KIND_ACCESS_POINT, apiv1.TopologyNode_KIND_SWITCH
	if got, want := kinds(), (map[string]apiv1.TopologyNode_Kind{"Core": sw, "Attic": ap, "Hall": router}); !maps.Equal(got, want) {
		t.Errorf("by its type, or else by what its table has: got %v, want %v", got, want)
	}
	f.exec(`UPDATE infrastructure_neighbors SET capabilities = '{bridge,router}'`)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'hall-dev', 'broadband router', 0.9, 'x', '[]', 1, $1)`, noon)
	if got, want := kinds(), (map[string]apiv1.TopologyNode_Kind{"Core": sw, "Attic": ap, "Hall": router}); !maps.Equal(got, want) {
		t.Errorf("when they say that they bridge: got %v, want %v", got, want)
	}
}
