//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Anybody can answer in the name of a DHCP server. What it gives only counts from whoever has the server's address, or a router's there.
func TestIntegrationWhatDHCPGives(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.start = w.start.Add(-48 * time.Hour) // two days that are over
	w.onOneDay(60)
	i := w.ingest(t, Config{DHCPSightings: 1})
	const router, stranger = "00:00:5e:00:53:01", "00:00:5e:00:53:66"
	list := func(ips ...string) (out [][]byte) {
		for _, ip := range ips {
			out = append(out, addr(ip))
		}
		return out
	}
	answer := func(minute float64, from, server, client string, dns ...string) *envelopev1.Envelope {
		return w.passive(w.at(minute), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, from, "", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: &envelopev1.DhcpEvent{Type: ack, ClientMac: hw(macA), YourIp: addr(client), ServerIp: addr(server), DnsServerIps: list(dns...), RouterIps: list("192.0.2.1")}}
		})
	}
	const all = `SELECT server AS a, network AS b, what AS c, host(ip) AS d, given_on - ($$%s$$)::date AS e FROM dhcp_given ORDER BY 1, 2, 3, ip`
	given := func(what string, want ...string) {
		t.Helper()
		w.want(t, what, fmt.Sprintf(all, w.at(0).UTC().Format("2006-01-02")), want...)
	}
	w.deliver(t, i, answer(1, router, "192.0.2.1", "192.0.2.10", "192.0.2.53"))
	given("from somebody that nobody knows yet")
	w.deliver(t, i, w.arp(w.at(2), router, "192.0.2.1"), w.arp(w.at(2.1), stranger, "192.0.2.66"))
	w.deliver(t, i, answer(3, router, "192.0.2.1", "192.0.2.10", "192.0.2.53", "0.0.0.0", "127.0.0.1"))
	first := []string{"192.0.2.1 192.0.2.0/24 dns 192.0.2.53 0", "192.0.2.1 192.0.2.0/24 gateway 192.0.2.1 0"}
	given("from the server itself", first...)

	w.deliver(t, i, answer(4, stranger, "192.0.2.1", "192.0.2.10", "192.0.2.66"))
	given("from a stranger in its name", first...)
	w.deliver(t, i, answer(5, stranger, "192.0.2.66", "192.0.2.10", "192.0.2.66"))
	given("from a server that doesn't belong there", first...)
	w.deliver(t, i, answer(6, router, "192.0.2.1", "10.9.9.10", "10.9.9.53"))
	given("for a network that a relay passes on", first...)

	written := func() string {
		return fmt.Sprint(w.query(t, `SELECT array_agg(xmin::text ORDER BY what, ip) AS a FROM dhcp_given`))
	}
	before := written()
	w.deliver(t, i, answer(7, router, "192.0.2.1", "192.0.2.11", "192.0.2.53"))
	if written() != before {
		t.Error("each lease writes it again")
	}
	w.deliver(t, i, answer(8, router, "192.0.2.1", "192.0.2.11", "192.0.2.54"))
	given("another one on the same day", first[0], "192.0.2.1 192.0.2.0/24 dns 192.0.2.54 0", first[1])
	const day = 24 * 60
	w.deliver(t, i, w.arp(w.at(day+1), router, "192.0.2.1"), answer(day+2, router, "192.0.2.1", "192.0.2.11", "192.0.2.54"))
	given("the day after", "192.0.2.1 192.0.2.0/24 dns 192.0.2.54 1", "192.0.2.1 192.0.2.0/24 gateway 192.0.2.1 1")

	// A server in another network. Its answers come from the router, which the eye names as its gateway.
	w.exec(t, `INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', '198.51.100.9', true, now(), now())`)
	const relayed = "00:00:5e:00:53:02"
	w.deliver(t, i, answer(day+3, relayed, "198.51.100.9", "192.0.2.12", "198.51.100.53"))
	w.want(t, "from somebody who isn't known as a router", `SELECT count(*) AS a FROM dhcp_given WHERE server = '198.51.100.9'`, "0")
	w.exec(t, `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'vlan30', '192.0.2.2', $1, now())`, relayed)
	w.deliver(t, i, answer(day+4, relayed, "198.51.100.9", "192.0.2.12", "198.51.100.53"))
	w.want(t, "from the gateway", `SELECT what AS a, host(ip) AS b FROM dhcp_given WHERE server = '198.51.100.9' ORDER BY 1`, "dns 198.51.100.53", "gateway 192.0.2.1")

	var many []string
	for n := range 20 {
		many = append(many, fmt.Sprint("203.0.113.", n+1))
	}
	w.deliver(t, i, answer(day+5, router, "192.0.2.1", "192.0.2.11", many...), answer(day+6, router, "192.0.2.1", "192.0.2.11", many...))
	w.want(t, "how many there can be", `SELECT count(*) AS a FROM dhcp_given WHERE server = '192.0.2.1' AND what = 'dns'`, fmt.Sprint(givenEach))
	w.exec(t, `DELETE FROM dhcp_servers WHERE server = '192.0.2.1'`)
	w.want(t, "once the server is forgotten", `SELECT count(*) AS a FROM dhcp_given WHERE server = '192.0.2.1'`, "0")
}
