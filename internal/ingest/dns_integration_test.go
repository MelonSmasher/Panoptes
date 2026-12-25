//go:build integration

package ingest

import (
	"fmt"
	"net/netip"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// DHCP servers and routers name the DNS servers of a network. Each is kept once, and nobody can fill the list for good.
func TestIntegrationNamedDNSServers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	list := func(ips ...string) (out [][]byte) {
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip).AsSlice())
		}
		return out
	}
	dhcp := func(minute float64, ips ...string) *envelopev1.Envelope {
		return w.passive(w.at(minute), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, macB, "192.0.2.1", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: &envelopev1.DhcpEvent{Type: envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK, DnsServerIps: list(ips...)}}
		})
	}
	router := func(minute float64, ips ...string) *envelopev1.Envelope {
		return w.passive(w.at(minute), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, macB, "fe80::1", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Ndp{Ndp: &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_RouterAdvertisement{RouterAdvertisement: &envelopev1.NdpRouterAdvertisement{DnsServerIps: list(ips...)}}}}
		})
	}
	servers := `SELECT host(ip) AS a FROM named_dns_servers ORDER BY ip`
	w.deliver(t, i, dhcp(1, "192.0.2.53", "0.0.0.0", "127.0.0.1"))
	w.deliver(t, i, router(2, "2001:db8::53", "fe80::1"))
	w.want(t, "who was named", servers, "192.0.2.53", "2001:db8::53")
	written := `SELECT xmin::text AS a FROM named_dns_servers WHERE ip = '192.0.2.53'`
	var before, after string
	read := func(to *string) {
		if err := w.pool.QueryRow(t.Context(), written).Scan(to); err != nil {
			t.Fatal(err)
		}
	}
	read(&before)
	w.deliver(t, i, dhcp(3, "192.0.2.53"))
	if read(&after); before != after {
		t.Error("each lease writes it again")
	}
	w.deliver(t, i, dhcp(70, "192.0.2.53"))
	if read(&after); before == after {
		t.Error("it isn't written after more than an hour")
	}
	for n := range maxNamed + 10 {
		w.deliver(t, i, dhcp(71, fmt.Sprint("198.51.100.", n+1)))
	}
	w.want(t, "how many there are", `SELECT count(*) AS a FROM named_dns_servers`, fmt.Sprint(maxNamed))
	// A real one that's named again takes the place of the oldest, whoever has filled the list.
	w.deliver(t, i, dhcp(72, "192.0.2.54"))
	w.want(t, "a new one", `SELECT host(ip) AS a FROM named_dns_servers WHERE ip = '192.0.2.54'`, "192.0.2.54")
	w.want(t, "how many there are now", `SELECT count(*) AS a FROM named_dns_servers`, fmt.Sprint(maxNamed))
	// Clients don't name any.
	w.deliver(t, i, w.passive(w.at(73), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, macB, "0.0.0.0", func(p *envelopev1.PassiveEvent) {
		p.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: &envelopev1.DhcpEvent{Type: envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, DnsServerIps: list("192.0.2.66")}}
	}))
	w.want(t, "what a client says", `SELECT count(*) AS a FROM named_dns_servers WHERE ip = '192.0.2.66'`, "0")
}
