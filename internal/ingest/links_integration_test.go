//go:build integration

package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// nd is a neighbor advertisement: this MAC has this address.
func (w *world) nd(at time.Time, mac, ip string) *envelopev1.Envelope {
	return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, mac, ip, func(p *envelopev1.PassiveEvent) {
		p.Event = &envelopev1.PassiveEvent_Ndp{Ndp: &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborAdvertisement{
			NeighborAdvertisement: &envelopev1.NdpNeighborAdvertisement{TargetIp: addr(ip), TargetLinkMac: hw(mac)},
		}}}
	})
}

// probe is a run of IPv6 probes on an interface that this MAC answered.
func (w *world) probe(at time.Time, iface, mac, ip string) *envelopev1.Envelope {
	target := &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: iface, AddressSpaceId: proto.String("lan")}}}
	return w.run("east", at, envelopev1.Method_METHOD_IPV6_PROBE, target, func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_Ipv6Probe{Ipv6Probe: &envelopev1.Ipv6ProbeRows{Rows: []*envelopev1.Ipv6ProbeRow{{
			Ip: addr(ip), Mac: hw(mac), Probe: envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION, RepliedAt: timestamppb.New(at.Add(time.Second)),
		}}}}
	})
}

// servers adds a second VLAN, where macC has 203.0.113.5.
func (w *world) servers(t *testing.T, i *Ingest) {
	t.Helper()
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'servers', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan40')`)
	w.deliver(t, i, on("vlan40", w.arp(w.at(0), macC, "203.0.113.5")))
}

// An address that's in no range is on the link where it answers.
func TestIntegrationAddressesStayOnTheirLink(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "2001:db8:40::5"
	holds := func(what, mac string) {
		t.Helper()
		w.want(t, what, `SELECT mac AS a FROM bindings WHERE ip = '`+ip+`' AND closed_at IS NULL`, mac)
	}
	w.deliver(t, i, w.nd(w.at(0), macB, ip))
	holds("before anyone has answered, whoever says so", macB)
	w.deliver(t, i, w.probe(w.at(5), "vlan40", macC, ip))
	holds("then the one that answers", macC)
	w.deliver(t, i, w.nd(w.at(10), macB, ip))
	w.deliver(t, i, w.probe(w.at(15), "vlan30", macB, ip))
	holds("whatever others say, or answer, on another link", macC)
	w.deliver(t, i, on("vlan40", w.nd(w.at(20), macA, ip)))
	holds("until someone on the same link has it", macA)
	w.want(t, "where the address is", `SELECT host(ip) AS a, link AS b FROM address_links`, ip+" east/vlan40")
	w.want(t, "who's there", `SELECT mac AS a FROM device_macs ORDER BY 1`, macA, macB, macC)
}

// Names and services belong to whoever has an address, as long as that's on the link where they
// were announced.
func TestIntegrationAnnouncementsStayOnTheirLink(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.servers(t, i)
	const alive, byebye = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE
	const ip, location = "203.0.113.5", "http://203.0.113.5:8200/"
	names := `SELECT m.mac AS a, n.source AS b, n.name AS c FROM device_macs m JOIN device_names n USING (device_id) ORDER BY 1, 2`
	list := `SELECT m.mac AS a, protocol AS b, port AS c FROM passive_services JOIN device_macs m USING (device_id) ORDER BY 1, 2, 3`

	// From another VLAN, with the address of the server as the sender's.
	other := []*envelopev1.Envelope{
		w.mdns(w.at(1), macB, ip, srv(631, 120), txt("x"), host(ip)),
		w.ssdp(w.at(1), macB, ip, alive, "uuid:1", location),
		w.passive(w.at(1), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, macB, ip, func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Netbios{Netbios: &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION,
				Names: []*envelopev1.NetbiosName{{Name: "FILES", Suffix: 0x20}},
			}}
		}),
	}
	w.deliver(t, i, other...)
	w.want(t, "names from another VLAN", names)
	w.want(t, "services from another VLAN", list)

	// From its own.
	w.deliver(t, i, on("vlan40", w.mdns(w.at(2), macC, ip, srv(631, 120), txt("x"), host(ip))), on("vlan40", w.ssdp(w.at(2), macC, ip, alive, "uuid:1", location)))
	want := []string{macC + " mdns 631", macC + " upnp 1900"}
	w.want(t, "its name", names, macC+" mdns printer-1.local")
	w.want(t, "its services", list, want...)

	// A goodbye ends them only there. That goes for announcements from before it too.
	bye := func(at time.Time, mac string) []*envelopev1.Envelope {
		return []*envelopev1.Envelope{w.mdns(at, mac, ip, srv(631, 0)), w.ssdp(at, mac, ip, byebye, "uuid:1", "")}
	}
	w.deliver(t, i, bye(w.at(3), macB)...)
	w.want(t, "the services after a goodbye on another VLAN", list, want...)
	w.deliver(t, i, append(bye(w.at(5), macB), on("vlan40", w.mdns(w.at(4), macC, ip, srv(631, 120), txt("y"), host(ip))))...)
	w.want(t, "what it said before that goodbye", `SELECT data LIKE '%y%' AS a FROM passive_services WHERE protocol = 'mdns'`, "true")
	for _, env := range bye(w.at(6), macC) {
		w.deliver(t, i, on("vlan40", env))
	}
	w.want(t, "the services after its own goodbye", list)
}
