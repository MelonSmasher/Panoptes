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
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// askersEach is how many of those who ask for an address are kept.
	askersEach = 5
	// asksEach is for how many addresses one of them is kept. Somebody with that many goes through all addresses, and
	// then it says nothing about any of them.
	asksEach = 21
	// gatewaysNamed is how many routers DHCP can name on an interface. Anybody there can pretend to be a server.
	gatewaysNamed = 20
)

// question is somebody who asks by ARP who has an address.
type question struct {
	space  string
	ip     netip.Addr
	mac    identity.MAC
	sender netip.Addr
}

// named is a router that a DHCP server gave to a client.
type named struct {
	eye, iface string
	ip         netip.Addr
}

// ask notes that somebody wants to reach an address. That isn't so for a host that checks whether it may take
// one, or that says what it has.
func (e *evidence) ask(h heard, mac identity.MAC, sender, target netip.Addr) {
	target, sender = target.Unmap(), sender.Unmap()
	if mac.IsZero() || !target.Is4() || !sender.IsValid() || sender.IsUnspecified() || sender == target ||
		len(e.net.covering(h.space, target)) == 0 || e.net.elsewhere(h.eye, h.iface, h.space, target) {
		return
	}
	at, _ := hold(h.at, h.received)
	if at.Before(e.batch.Now.Add(-inventory.LookedKept)) {
		return
	}
	q := question{h.space, target, mac, sender}
	e.asked[q] = max(e.asked[q], at.UTC().Format(dateLayout))
}

// noteAskers writes down who asked for what: once a day for each of them and each address.
func (e *evidence) noteAskers(ctx context.Context, tx pgx.Tx) error {
	if len(e.asked) == 0 {
		return nil
	}
	list := slices.SortedFunc(maps.Keys(e.asked), func(a, b question) int {
		return cmp.Or(strings.Compare(a.space, b.space), a.ip.Compare(b.ip), slices.Compare(a.mac[:], b.mac[:]), a.sender.Compare(b.sender))
	})
	var spaces, macs, days []string
	var ips, senders []netip.Addr
	for _, q := range list {
		spaces, ips, macs, senders, days = append(spaces, q.space), append(ips, q.ip), append(macs, q.mac.String()), append(senders, q.sender), append(days, e.asked[q])
	}
	// An eye asks for every address, and another one hears that. Whoever is new has to find room, both at the
	// address and among what they've asked for. At the address, those who haven't asked for longest make room.
	done, err := tx.Exec(ctx, `
		INSERT INTO address_askers AS a (org_id, address_space_id, ip, mac, asked_on)
		SELECT $1::text, k.space, k.ip, k.mac, k.day
		FROM (SELECT u.space, u.ip, u.mac::macaddr AS mac, max(u.day::date) AS day, row_number() OVER (PARTITION BY u.space, u.mac ORDER BY u.ip) AS nth
			FROM unnest($2::text[], $3::inet[], $4::text[], $5::inet[], $6::text[]) u (space, ip, mac, sender, day)
			WHERE NOT EXISTS (SELECT 1 FROM eye_addresses y WHERE y.org_id = $1 AND y.ip = u.sender)
			GROUP BY u.space, u.ip, u.mac) k
		LEFT JOIN address_askers o ON o.org_id = $1 AND o.address_space_id = k.space AND o.ip = k.ip AND o.mac = k.mac
		WHERE o.asked_on < k.day OR o.asked_on IS NULL
			AND (SELECT count(*) FROM address_askers x WHERE x.org_id = $1 AND x.address_space_id = k.space AND x.mac = k.mac) + k.nth <= $7
			AND (SELECT count(*) FROM address_askers x WHERE x.org_id = $1 AND x.address_space_id = k.space AND x.ip = k.ip AND x.asked_on >= k.day) < $8
		ORDER BY k.space, k.ip, k.mac
		ON CONFLICT (org_id, address_space_id, ip, mac) DO UPDATE SET asked_on = greatest(a.asked_on, EXCLUDED.asked_on)`,
		string(e.batch.Org), spaces, ips, macs, senders, days, asksEach, askersEach)
	if err != nil {
		return fmt.Errorf("ingest: writing down who asks for an address: %w", err)
	}
	if done.RowsAffected() == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM address_askers a USING (
			SELECT x.address_space_id, x.ip, x.mac, row_number() OVER (PARTITION BY x.address_space_id, x.ip ORDER BY x.asked_on DESC, x.mac) AS nth
			FROM address_askers x JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::inet[]) u (space, ip)) k ON x.address_space_id = k.space AND x.ip = k.ip
			WHERE x.org_id = $1) old
		WHERE a.org_id = $1 AND a.address_space_id = old.address_space_id AND a.ip = old.ip AND a.mac = old.mac AND old.nth > $4`,
		string(e.batch.Org), spaces, ips, askersEach); err != nil {
		return fmt.Errorf("ingest: forgetting who asked for an address: %w", err)
	}
	return nil
}

// signDHCP notes what a DHCP message says about addresses, whoever it's for: which one a client wants or gets,
// that somebody else has one, and who the routers are.
func (e *evidence) signDHCP(h heard, d *envelopev1.DhcpEvent) {
	// A relay passes these on from other networks, so the address needn't be one from here.
	lease := func(ip netip.Addr) {
		if ip.IsValid() {
			e.sign(leased, h.space, ip, h.at, h.received)
		}
	}
	switch d.GetType() {
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST: // a client that renews says it in the other field
		lease(ipOf(d.GetRequestedIp()))
		lease(ipOf(d.GetClientIp()))
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK:
		lease(ipOf(d.GetYourIp()))
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DECLINE: // the client has found somebody there
		e.signHeard(seen, h, ipOf(d.GetRequestedIp()))
	}
	switch d.GetType() {
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_OFFER, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK:
		at, _ := hold(h.at, h.received)
		for _, raw := range d.GetRouterIps() {
			if ip := ipOf(raw).Unmap(); ip.Is4() && !ip.IsUnspecified() {
				n := named{h.eye, h.iface, ip}
				e.routers[n] = max(e.routers[n], at.UTC().Format(dateLayout))
			}
		}
	}
}

// noteDHCPGateways writes down which routers DHCP names.
func (e *evidence) noteDHCPGateways(ctx context.Context, tx pgx.Tx) error {
	for _, n := range slices.SortedFunc(maps.Keys(e.routers), func(a, b named) int {
		return cmp.Or(strings.Compare(a.eye, b.eye), strings.Compare(a.iface, b.iface), a.ip.Compare(b.ip))
	}) {
		if _, err := tx.Exec(ctx, `
			INSERT INTO dhcp_gateways AS g (org_id, eye_id, interface, ip, named_on)
			SELECT $1::text, $2::text, $3::text, $4::inet, $5::text::date
			WHERE coalesce((SELECT named_on < $5::text::date FROM dhcp_gateways WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND ip = $4),
				(SELECT count(*) FROM dhcp_gateways WHERE org_id = $1 AND eye_id = $2 AND interface = $3) < $6)
			ON CONFLICT (org_id, eye_id, interface, ip) DO UPDATE SET named_on = greatest(g.named_on, EXCLUDED.named_on)`,
			string(e.batch.Org), n.eye, n.iface, n.ip, e.routers[n], gatewaysNamed); err != nil {
			return fmt.Errorf("ingest: writing down which router DHCP names: %w", err)
		}
	}
	return nil
}
