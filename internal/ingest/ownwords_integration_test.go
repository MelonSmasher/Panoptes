//go:build integration

package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Only what a device says itself counts for its type: neither what others say about it, nor what it
// repeats for others.
func TestIntegrationOwnWords(t *testing.T) {
	t.Parallel()
	const said = `SELECT mac AS a, kind AS b, name AS c, said ->> 'service' AS d, said ->> 'class' AS e FROM device_announcements ORDER BY 1, 2, 3`
	const macX = "02:00:5e:00:00:99"
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macX, "192.0.2.99"), w.arp(w.at(0), macR, "192.0.2.1"))

	w.deliver(t, i, w.mdns(w.at(1), macX, "192.0.2.99", srv(631, 120), txt("Example"), host("192.0.2.10")))
	w.want(t, "that it's in the inventory", `SELECT count(*) AS a FROM passive_services`, "1")
	w.want(t, "after another machine announced a service for it", said)
	w.deliver(t, i, w.ssdp(w.at(1), macX, "192.0.2.99", envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, "uuid:1", "http://192.0.2.10/"))
	w.want(t, "after another machine announced it over SSDP", said)

	request := envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST
	forged := w.dhcp(w.at(2), request, macA, func(d *envelopev1.DhcpEvent) { d.VendorClass = proto.String("PS5") })
	forged.GetPassive().Source.Mac = hw(macX)
	w.deliver(t, i, forged)
	w.want(t, "after another machine asked for an address in its name", said)

	w.deliver(t, i, w.dhcp(w.at(3), request, macA, func(d *envelopev1.DhcpEvent) { d.VendorClass = proto.String("MSFT 5.0") }))
	w.deliver(t, i, w.mdns(w.at(3), macA, "192.0.2.10", srv(631, 120), txt("Example"), host("192.0.2.10")))
	w.want(t, "its own words", `SELECT mac AS a, kind AS b, coalesce(said ->> 'service', said ->> 'class') AS c FROM device_announcements ORDER BY 2`,
		macA+" dhcp MSFT 5.0", macA+" mdns _ipp._tcp")

	// The gateway is known to repeat things once it has repeated one. Then somebody elsewhere
	// announces a service at the gateway's own address, and the gateway repeats that.
	w.deliver(t, i, w.mdns(w.at(4), macR, "192.0.2.1", srv(631, 120), txt("Example"), host("192.0.2.10")))
	w.deliver(t, i, w.mdns(w.at(5), macR, "192.0.2.1", srv(80, 120), txt("Example"), host("192.0.2.1")))
	w.want(t, "what the gateway says about itself", `SELECT count(*) AS a FROM device_announcements WHERE mac = '`+macR+`'`, "0")
}
