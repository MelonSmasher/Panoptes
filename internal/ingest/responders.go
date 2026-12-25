package ingest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

// The kinds of machines that speak for others.
const (
	proxyARP  = "proxy_arp"
	reflector = "reflector"
)

// reflectorFor is how long a machine counts as a reflector after it last repeated something.
const reflectorFor = 24 * time.Hour

// loadResponders returns the MACs that speak for others now. Only another sweep of the same range can show that
// one has stopped answering ARP for others. So once there's no such range, it's not known any more.
func loadResponders(ctx context.Context, tx pgx.Tx, org string, now time.Time) (proxies, reflectors map[place]bool, err error) {
	proxies, reflectors = map[place]bool{}, map[place]bool{}
	rows, _ := tx.Query(ctx, `SELECT address_space_id, kind, mac FROM responders s WHERE org_id = $1 AND CASE kind WHEN $2 THEN `+inventory.StillSwept+` ELSE last_seen > $3 END`,
		org, proxyARP, now.Add(-reflectorFor))
	var space, kind string
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&space, &kind, &mac}, func() error {
		p := place{space, macOf(mac)}
		if kind == proxyARP {
			proxies[p] = true
		} else {
			reflectors[p] = true
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("ingest: loading the responders: %w", err)
	}
	return proxies, reflectors, nil
}

// findProxies looks for MACs that answer for many addresses in an ARP sweep, and flags them
// before anything is made of their answers. One that answers for less than half as many in a
// later complete sweep of the same range isn't one any more.
func (e *evidence) findProxies(ctx context.Context, tx pgx.Tx, r *run) error {
	rows := r.rows.GetArpSweep()
	if rows == nil {
		return nil
	}
	answers := map[identity.MAC]map[netip.Addr]bool{}
	for _, row := range rows.GetRows() {
		mac, ip := macOf(row.GetMac()), ipOf(row.GetIp())
		if !r.rng.Prefix.Contains(ip) {
			continue
		}
		if answers[mac] == nil {
			answers[mac] = map[netip.Addr]bool{}
		}
		answers[mac][ip] = true
	}
	for mac, ips := range answers {
		p := place{r.rng.Space, mac}
		if len(ips) >= e.cfg.ProxyARPAddresses {
			e.proxies[p] = true
			if err := flag(ctx, tx, r.origin, p, proxyARP, r.rng.ID, len(ips), r.finished); err != nil {
				return err
			}
		}
	}
	if !r.header.GetComplete() {
		return nil
	}
	var few []string
	for p := range e.proxies {
		if p.space == r.rng.Space && len(answers[p.mac]) < (e.cfg.ProxyARPAddresses+1)/2 {
			few = append(few, p.mac.String())
		}
	}
	done, _ := tx.Query(ctx, `DELETE FROM responders WHERE org_id = $1 AND address_space_id = $2 AND kind = $3 AND target = $4
		AND mac = ANY($5::macaddr[]) AND last_seen < $6 RETURNING mac`, r.org, r.rng.Space, proxyARP, r.rng.ID, few, r.started)
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(done, []any{&mac}, func() error {
		delete(e.proxies, place{r.rng.Space, macOf(mac)})
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: clearing a responder: %w", err)
	}
	return nil
}

// ownWord is how much later than its flag something has to be to count as the word of a MAC that answers for
// others. It gives what the MAC had answered until then the time to arrive.
const ownWord = time.Minute

// findOwn finds out which addresses in a run are those of MACs that answer for others, but answer for these
// because they have them. Since they were found out, their replies don't count, neither to runs nor to anybody
// else. So if they have been seen at an address since, it's because they spoke from there. From then on, their
// replies for it are as good as anybody's.
//
// Only what names the MAC counts: an answer to somebody else's IP sweep says that the address is in use, and not by whom.
func (e *evidence) findOwn(ctx context.Context, tx pgx.Tx, r *run) error {
	var macs []string
	var ips []netip.Addr
	add := func(mac, ip []byte) {
		if m := macOf(mac); e.proxies[place{r.rng.Space, m}] {
			macs, ips = append(macs, m.String()), append(ips, ipOf(ip))
		}
	}
	for _, row := range r.rows.GetArpSweep().GetRows() {
		add(row.GetMac(), row.GetIp())
	}
	for _, row := range r.rows.GetArpRefresh().GetRows() {
		if row.GetRepliedAt() != nil {
			add(row.GetMac(), row.GetIp())
		}
	}
	if len(macs) == 0 {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT b.mac, b.ip FROM unnest($3::text[]::macaddr[], $4::inet[]) AS k (mac, ip)
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = $2 AND b.ip = k.ip AND b.mac = k.mac AND b.closed_at IS NULL
		JOIN responders s ON s.org_id = $1 AND s.address_space_id = $2 AND s.kind = $5 AND s.mac = k.mac
		WHERE b.last_bound > s.since + $6::interval`, r.org, r.rng.Space, macs, ips, proxyARP, ownWord)
	var mac net.HardwareAddr
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&mac, &ip}, func() error {
		e.own[held{place{r.rng.Space, macOf(mac)}, ip}] = true
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out which addresses a responder has: %w", err)
	}
	return nil
}

func flag(ctx context.Context, tx pgx.Tx, o origin, p place, kind, target string, addresses int, at time.Time) error {
	if _, err := tx.Exec(ctx, `INSERT INTO responders AS r (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen)
		VALUES ($1, $2, $3, $4::text::macaddr, $5, $6, $7, $8, $8)
		ON CONFLICT (org_id, address_space_id, kind, mac) DO UPDATE SET eye_id = EXCLUDED.eye_id, target = EXCLUDED.target,
			addresses = EXCLUDED.addresses, last_seen = EXCLUDED.last_seen, since = least(r.since, EXCLUDED.since)
		WHERE r.last_seen <= EXCLUDED.last_seen`, o.org, p.space, kind, p.mac.String(), o.eye, target, addresses, at); err != nil {
		return fmt.Errorf("ingest: flagging a responder: %w", err)
	}
	return nil
}

// nameHosts reads the host names in the batch's mDNS messages, and finds out which senders
// only repeat what they heard elsewhere. A name belongs to whoever has the address, and
// doesn't count if someone else passed it on.
func (e *evidence) nameHosts(ctx context.Context, tx pgx.Tx, reflectors map[place]bool) error {
	own, err := e.ownAddresses(ctx, tx)
	if err != nil {
		return err
	}
	borrowed, err := e.borrowed(ctx, tx)
	if err != nil {
		return err
	}
	for n, a := range e.services {
		if a.netbios.elsewhere && e.local(a.heard, a.srcIP) {
			e.name(a.heard, identity.NameNetBIOS, a.netbios.name, identity.MAC{}, a.srcIP, false)
		}
		sender := placeOf(a.heard)
		mine := func(ip netip.Addr) bool {
			return ip.Unmap() == a.srcIP.Unmap() && !borrowed[n] || slices.Contains(own[n], ip.Unmap())
		}
		if borrowed[n] {
			e.ignore("somebody_elses_address")
			e.nameOwn(a, mine)
			continue
		}
		repeated := 0
		if _, ok := ssdp.Relayed(a.srcIP, mine, a.ssdp); ok {
			repeated = 1
		}
		m := a.mdns.GetMessage()
		relayed := mdns.Relayed(a.srcIP, mine, m)
		if repeated += len(relayed); repeated > 0 {
			reflectors[sender] = true
			if err := flag(ctx, tx, a.origin, sender, reflector, a.iface, repeated, a.when()); err != nil {
				return err
			}
		}
		for _, h := range mdns.Hosts(m) {
			reflected := slices.ContainsFunc(relayed, func(x mdns.Host) bool { return x.Name == h.Name }) ||
				reflectors[sender] && !slices.ContainsFunc(h.Addrs, mine)
			for _, ip := range h.Addrs {
				if k := a.key(ip); k.Bindable() && e.local(a.heard, ip) {
					e.name(a.heard, identity.NameMDNS, clean(mdns.HostName(h.Name)), identity.MAC{}, ip, reflected)
				}
			}
		}
	}
	return nil
}

// nameOwn takes the names out of an mDNS message that are for the sender's own addresses.
func (e *evidence) nameOwn(a announcement, mine func(netip.Addr) bool) {
	for _, h := range mdns.Hosts(a.mdns.GetMessage()) {
		for _, ip := range h.Addrs {
			if k := a.key(ip); k.Bindable() && e.local(a.heard, ip) {
				e.name(a.heard, identity.NameMDNS, clean(mdns.HostName(h.Name)), identity.MAC{}, ip, !mine(ip))
			}
		}
	}
}

// borrowed returns the announcements whose packets come from an address that somebody else has.
// Anybody can write any sender into a packet, so that says nothing about whose words they are.
func (e *evidence) borrowed(ctx context.Context, tx pgx.Tx) (map[int]bool, error) {
	out := map[int]bool{}
	var index []int32
	var spaces, macs []string
	var ips []netip.Addr
	var times []time.Time
	for n, a := range e.services {
		if !a.srcMAC.IsZero() && a.srcIP.IsValid() {
			index, spaces, ips = append(index, int32(n)), append(spaces, a.space), append(ips, a.srcIP.Unmap()) //nolint:gosec // a batch is small
			macs, times = append(macs, a.srcMAC.String()), append(times, a.when())
		}
	}
	if len(index) == 0 {
		return out, nil
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT p.n FROM unnest($2::integer[], $3::text[], $4::inet[], $5::macaddr[], $6::timestamptz[]) AS p (n, space, ip, mac, at)
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = p.space AND b.ip = p.ip AND b.closed_at IS NULL AND b.mac IS NOT NULL AND b.mac <> p.mac
			AND b.last_observed >= p.at - $7::interval
		WHERE NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = b.device_id AND m.mac = p.mac)`,
		string(e.batch.Org), index, spaces, ips, macs, times, ownFor)
	var n int32
	if _, err := pgx.ForEachRow(rows, []any{&n}, func() error { out[int(n)] = true; return nil }); err != nil {
		return nil, fmt.Errorf("ingest: finding out whose addresses the senders use: %w", err)
	}
	return out, nil
}

// ownFor is how long before and after a message its sender counts as having an address.
const ownFor = 30 * time.Minute

// ownAddresses returns, for each announcement, the addresses that its sender's device is known
// to have had around that time.
func (e *evidence) ownAddresses(ctx context.Context, tx pgx.Tx) (map[int][]netip.Addr, error) {
	own := map[int][]netip.Addr{}
	var index []int32
	var spaces, macs []string
	var times []time.Time
	for n, a := range e.services {
		if !a.srcMAC.IsZero() {
			index, spaces = append(index, int32(n)), append(spaces, a.space) //nolint:gosec // a batch is small
			macs, times = append(macs, a.srcMAC.String()), append(times, a.when())
		}
	}
	if len(index) == 0 {
		return own, nil
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT p.n, b.ip FROM unnest($2::integer[], $3::text[], $4::macaddr[], $5::timestamptz[]) AS p (n, space, mac, at)
		JOIN device_macs m ON m.org_id = $1 AND m.mac = p.mac AND m.address_space_id IN ('', p.space)
		JOIN bindings b ON b.org_id = $1 AND b.device_id = m.device_id AND b.address_space_id = p.space
			AND b.opened_at <= p.at + $6::interval AND (b.closed_at IS NULL OR b.closed_at >= p.at - $6::interval)`,
		string(e.batch.Org), index, spaces, macs, times, ownFor)
	var n int32
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&n, &ip}, func() error {
		own[int(n)] = append(own[int(n)], ip)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: loading the senders' addresses: %w", err)
	}
	return own, nil
}
