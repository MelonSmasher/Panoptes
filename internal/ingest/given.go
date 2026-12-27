package ingest

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
)

// given is an address that a DHCP server gives to the devices of a network.
type given struct {
	eye, iface, space string
	// server is the one that the message names, and mac whoever sent it.
	server, mac string
	network     netip.Prefix
	what        string // dns or gateway
	ip          netip.Addr
}

// givenEach is how many DNS servers and how many gateways of a server are kept for a network.
const givenEach = 8

// addGiven takes in what a DHCP server gives to a client. Whether it's really that server is for noteGiven. A relay passes answers on
// for other networks too, so the client's address says which one it's about.
func (e *evidence) addGiven(h heard, d *envelopev1.DhcpEvent) {
	server, client := ipOf(d.GetServerIp()), ipOf(d.GetYourIp())
	if !client.IsValid() || client.IsUnspecified() {
		client = ipOf(d.GetClientIp()) // it has its address, and only asked for the rest
	}
	if !server.IsValid() || server.IsUnspecified() || !client.IsValid() || h.srcMAC.IsZero() {
		return
	}
	i := slices.IndexFunc(e.net.ranges, func(r rangeRow) bool {
		return r.Attached && r.Eye == h.eye && r.Interface == h.iface && r.Prefix.Contains(client)
	})
	if i < 0 {
		return
	}
	at, _ := hold(h.at, h.received)
	for what, list := range map[string][][]byte{"dns": d.GetDnsServerIps(), "gateway": d.GetRouterIps()} {
		for _, raw := range list {
			if ip := ipOf(raw); leases.CanBeGiven(ip) {
				g := given{h.eye, h.iface, h.space, server.String(), h.srcMAC.String(), e.net.ranges[i].Prefix, what, ip}
				e.given[g] = max(e.given[g], at.UTC().Format(dateLayout))
			}
		}
	}
}

// noteGiven keeps what DHCP servers give to the devices of a network, on the last day that each of them said something. So one that
// has been replaced is gone a day later.
//
// Anybody on a network can answer in a server's name. It only counts if the server belongs there (see dhcpServer.write), and if whoever
// sent it is known to have the server's address, or that of a router there, which passes on what the server says. It comes after
// the servers.
func (e *evidence) noteGiven(ctx context.Context, tx pgx.Tx) error {
	if len(e.given) == 0 {
		return nil
	}
	all := slices.SortedFunc(maps.Keys(e.given), func(a, b given) int {
		return cmp.Or(strings.Compare(a.eye, b.eye), strings.Compare(a.iface, b.iface), strings.Compare(a.server, b.server), strings.Compare(a.network.String(), b.network.String()),
			strings.Compare(a.what, b.what), a.ip.Compare(b.ip), strings.Compare(a.mac, b.mac))
	})
	var eyes, ifaces, spaces, servers, macs, whats, days []string
	var networks []netip.Prefix
	var ips []netip.Addr
	take := func(list []given, day func(int) string) {
		eyes, ifaces, spaces, servers, macs, whats, days, networks, ips = nil, nil, nil, nil, nil, nil, nil, nil, nil
		for i, g := range list {
			eyes, ifaces, spaces, servers, macs = append(eyes, g.eye), append(ifaces, g.iface), append(spaces, g.space), append(servers, g.server), append(macs, g.mac)
			whats, days, networks, ips = append(whats, g.what), append(days, day(i)), append(networks, g.network), append(ips, g.ip)
		}
	}
	take(all, func(i int) string { return e.given[all[i]] })
	// A day after today is from a clock that was ahead, and nothing would take its place for as long.
	today := e.trusted.UTC().Format(dateLayout)
	// Nearly every answer says what the last one did. So this only reads, and mostly finds nothing.
	rows, _ := tx.Query(ctx, `
		WITH said AS (
			SELECT * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]::macaddr[], $7::cidr[], $8::text[], $9::inet[], $10::text[]::date[]) AS s (eye, iface, space, server, mac, network, what, ip, day)
		), believed AS (
			SELECT DISTINCT s.eye, s.iface, s.server, s.network, s.what, s.ip, s.day FROM said s
			JOIN dhcp_servers d ON d.org_id = $1 AND d.eye_id = s.eye AND d.interface = s.iface AND d.server = s.server AND d.allowed
			WHERE EXISTS (SELECT 1 FROM eye_gateways g WHERE g.org_id = $1 AND g.eye_id = s.eye AND g.interface = s.iface AND g.mac = s.mac)
				OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = s.space AND b.mac = s.mac AND b.closed_at IS NULL AND NOT b.contested
					AND (host(b.ip) = s.server OR b.ip << s.network AND EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
						WHERE a.org_id = $1 AND a.address_space_id = s.space AND a.ip = b.ip AND `+inventory.InService("i")+`)))
		), newest AS (
			SELECT *, max(day) OVER (PARTITION BY eye, iface, server, network, what) AS last FROM believed
		)
		SELECT eye, iface, server, network, what, ip, day::text FROM newest n WHERE day = last
			AND NOT EXISTS (SELECT 1 FROM dhcp_given g WHERE g.org_id = $1 AND g.eye_id = n.eye AND g.interface = n.iface AND g.server = n.server AND g.network = n.network AND g.what = n.what
				AND (g.given_on > n.day AND g.given_on <= $11::text::date OR g.given_on = n.day AND g.ip = n.ip))
		ORDER BY 1, 2, 3, 4, 5, 6`, string(e.batch.Org), eyes, ifaces, spaces, servers, macs, networks, whats, ips, days, today)
	var news []given
	var on []string
	var g given
	var day string
	if _, err := pgx.ForEachRow(rows, []any{&g.eye, &g.iface, &g.server, &g.network, &g.what, &g.ip, &day}, func() error {
		news, on = append(news, g), append(on, day)
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: looking at what DHCP gives: %w", err)
	}
	if len(news) == 0 {
		return nil
	}
	take(news, func(i int) string { return on[i] })
	args := []any{string(e.batch.Org), eyes, ifaces, servers, networks, whats, ips, days}
	const said = `unnest($2::text[], $3::text[], $4::text[], $5::cidr[], $6::text[], $7::inet[], $8::text[]::date[]) AS s (eye, iface, server, network, what, ip, day)`
	if _, err := tx.Exec(ctx, `DELETE FROM dhcp_given g USING `+said+`
		WHERE g.org_id = $1 AND g.eye_id = s.eye AND g.interface = s.iface AND g.server = s.server AND g.network = s.network AND g.what = s.what AND (g.given_on < s.day OR g.given_on > $9::text::date)`, append(args, today)...); err != nil {
		return fmt.Errorf("ingest: dropping what DHCP gave before: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO dhcp_given (org_id, eye_id, interface, server, network, what, ip, given_on)
		SELECT $1, s.eye, s.iface, s.server, s.network, s.what, s.ip, s.day
		FROM (SELECT *, row_number() OVER (PARTITION BY eye, iface, server, network, what ORDER BY ip) AS nr FROM `+said+`) s
		WHERE s.nr + (SELECT count(*) FROM dhcp_given g WHERE g.org_id = $1 AND g.eye_id = s.eye AND g.interface = s.iface AND g.server = s.server AND g.network = s.network AND g.what = s.what) <= $9
		ORDER BY 2, 3, 4, 5, 6, 7 ON CONFLICT DO NOTHING`, append(args, givenEach)...); err != nil {
		return fmt.Errorf("ingest: noting what DHCP gives: %w", err)
	}
	return nil
}
