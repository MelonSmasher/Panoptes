//go:build integration

package ingest

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// Virtual gateways: what routers share an address with.
const (
	vrrp10  = "00:00:5e:00:01:0a"
	hsrp5   = "00:00:0c:07:ac:05"
	glbp3   = "00:07:b4:00:03:01" // the first forwarder of its group
	glbp3b  = "00:07:b4:00:03:02"
	vrrp10v = "00:00:5e:00:02:0a" // for IPv6

	newGatewayEvents = `SELECT baseline AS a, device_id IS NULL AS b, count(*) AS c FROM events WHERE type = 'gateway.new' GROUP BY 1, 2 ORDER BY 1`
)

func TestIntegrationNewVirtualGateway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", vrrp10+" 192.0.2.1"))
	w.want(t, "one that was there from the start", newGatewayEvents, "true true 1")
	w.deliver(t, i, w.sweep(w.at(30), macA+" 192.0.2.10", vrrp10+" 192.0.2.1"), w.arp(w.at(31), vrrp10, "192.0.2.1"))
	w.want(t, "while it's still there", newGatewayEvents, "true true 1")

	heard := w.arp(w.at(40), hsrp5, "192.0.2.3")
	w.deliver(t, i, heard)
	w.deliver(t, i, heard, w.arp(w.at(41), hsrp5, "192.0.2.3"))
	w.want(t, "a new one", newGatewayEvents, "false true 1", "true true 1")
	g := w.lastEvent(t, "gateway.new").GetGatewayNew()
	if hex.EncodeToString(g.GetIp()) != "c0000203" || hex.EncodeToString(g.GetMac()) != "00000c07ac05" || g.GetGateway().GetProtocol() != eventsv1.VirtualGateway_PROTOCOL_HSRP1 || g.GetGateway().GetGroup() != 5 ||
		g.GetAddressSpaceId() != "lan" || g.GetEyeId() != "east" || g.GetInterface() != "vlan30" || g.PluggedIn != nil {
		t.Errorf("the event says %v", g)
	}

	// The same group at another address is another gateway, and so is another group at the same one. The
	// forwarders of a GLBP group are one.
	w.deliver(t, i, w.arp(w.at(50), hsrp5, "192.0.2.4"), w.arp(w.at(51), glbp3, "192.0.2.3"), w.arp(w.at(52), glbp3b, "192.0.2.3"), w.nd(w.at(53), vrrp10v, "fe80::1"))
	w.want(t, "all of them", `SELECT host(ip) AS a, protocol AS b, group_number AS c, baseline AS d FROM virtual_gateways ORDER BY ip, protocol`,
		"192.0.2.1 vrrp 10 true", "192.0.2.3 glbp 3 false", "192.0.2.3 hsrp 5 false", "192.0.2.4 hsrp 5 false", "fe80::1 vrrp 10 false")
	w.want(t, "their events", newGatewayEvents, "false true 4", "true true 1")
}

// A device can say of any address that a virtual gateway has it. The event says who did, and where that one
// is. It doesn't get to send an alert each time.
func TestIntegrationMadeUpGateways(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.deliver(t, i, w.sweep(w.at(-60), pc+" 192.0.2.50"), w.sweep(w.at(-30), pc+" 192.0.2.50"))
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	for n := range 60 {
		env := w.arp(w.at(10).Add(time.Duration(n)*time.Second), fmt.Sprintf("00:00:5e:00:01:%02x", n), fmt.Sprintf("192.0.2.%d", 100+n))
		env.GetPassive().Source.Mac = hw(pc)
		w.deliver(t, i, env)
	}
	w.want(t, "the events", newGatewayEvents, fmt.Sprintf("false false %d", newGateways))
	w.want(t, "who they're about", `SELECT DISTINCT m.mac AS a FROM events e JOIN device_macs m USING (device_id) WHERE type = 'gateway.new'`, pc)
	g := w.lastEvent(t, "gateway.new").GetGatewayNew()
	w.want(t, "the switch", `SELECT name AS a FROM infrastructure_devices WHERE device_id = '`+g.GetPluggedIn().GetSwitchDeviceId()+`'`, "access-1")
	if g.GetPluggedIn().GetPort() != "0/1" || g.GetPluggedIn().GetVlan() != 30 || hex.EncodeToString(g.GetSaidBy()) != "00005e005321" {
		t.Errorf("the event says %v", g)
	}
	// That takes no room from other interfaces. Nothing is swept on this one, so it's in its baseline.
	w.deliver(t, i, on("vlan40", w.arp(w.at(15), hsrp5, "203.0.113.3")))
	w.want(t, "the events after one on another interface", newGatewayEvents, fmt.Sprintf("false false %d", newGateways), "true true 1")
}

// A router that's read knows the gateways in networks that no eye is in.
func TestIntegrationVirtualGatewayBehindARouter(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	r.cache["198.51.100.254"] = vrrp10
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	r.cache["198.51.100.253"] = hsrp5
	w.one(t, i, n.read(t, w, w.at(5), "router-1")...)
	w.want(t, "the events", newGatewayEvents, "false true 1", "true true 1")
	g := w.lastEvent(t, "gateway.new").GetGatewayNew()
	if g.GetGateway().GetGroup() != 5 || g.GetEyeId() != "east" || g.GetInterface() != "" {
		t.Errorf("the event says %v", g)
	}
}
