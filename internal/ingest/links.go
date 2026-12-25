package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Whoever is on a link can put any address into a packet. So what's heard on a link only counts
// for the addresses that can be there:
//
//   - An address in a range is where the range says: on the interface that it's attached to, or
//     behind a router. See network.elsewhere.
//   - Any other address is on the link where it last answered a probe. For linkKept after that,
//     nothing that comes from another link says anything about it, not even an answer.
//
// What's left of such a packet is that its sender is there. This is all decided before the
// identity engine gets the evidence, so nothing of a claim that doesn't count is ever on record.
//
// If an address that has never answered anyone is claimed on two links, the newest claim counts,
// until one of them answers a probe. Eyes probe the IPv6 addresses that they hear of, so that
// doesn't take long.

// linkKept is how long an answer proves where an address is. Addresses hardly ever move to
// another network, and a host that's still there answers far more often.
const linkKept = 24 * time.Hour

// home is the link that an address is on.
type home struct {
	link string
	at   time.Time // when it last answered there
}

// linkOf names the link that an eye's interface is on. Two eyes in one network, each with a range
// for it, are on one link.
func (n *network) linkOf(eye, iface, space string) string {
	var first netip.Prefix
	for _, r := range n.ranges {
		if r.Attached && r.Eye == eye && r.Interface == iface && r.Space == space && (!first.IsValid() || r.Prefix.Compare(first) < 0) {
			first = r.Prefix
		}
	}
	if first.IsValid() {
		return "net " + first.String()
	}
	return eye + "/" + iface
}

// onLink reports whether a method's evidence comes from an interface, and names an address that
// nobody has checked against a range yet.
func onLink(m identity.Method) bool {
	switch m {
	case identity.MethodIPv6Probe, identity.MethodNeighborTable, identity.MethodARP, identity.MethodND, identity.MethodDHCP, identity.MethodDHCPv6:
		return true
	}
	return false
}

// keyOf returns the key of an address whose link has to be remembered, or false if there's none:
// a range has it, or it's only good on one link anyway.
func (e *evidence) keyOf(space string, ip netip.Addr) (identity.AddrKey, bool) {
	k := identity.AddrKey{Space: identity.SpaceID(space), IP: ip.Unmap()}
	return k, ip.IsValid() && !ip.IsUnspecified() && k.Bindable() && len(e.net.covering(space, k.IP)) == 0
}

// settleLinks takes the addresses out of the evidence that are on another link, and remembers
// where the others answered.
func (e *evidence) settleLinks(ctx context.Context, tx pgx.Tx) error {
	type claim struct {
		o    *identity.Observation
		key  identity.AddrKey
		link string
		at   time.Time
	}
	var claims []claim
	var keys []identity.AddrKey
	for i := range e.batch.Observations {
		o := &e.batch.Observations[i]
		if !onLink(o.Method) {
			continue
		}
		k, ok := e.keyOf(string(o.Space), o.IP)
		if !ok {
			continue
		}
		eye, iface, _ := strings.Cut(string(o.Link), "/")
		at, _ := hold(o.ObservedAt, o.ReceivedAt)
		claims, keys = append(claims, claim{o, k, e.net.linkOf(eye, iface, string(o.Space)), at}), append(keys, k)
	}
	for _, a := range e.services {
		for _, ip := range a.named() {
			if k, ok := e.keyOf(a.space, ip); ok {
				keys = append(keys, k)
			}
		}
	}
	if err := e.loadHomes(ctx, tx, keys); err != nil {
		return err
	}
	slices.SortStableFunc(claims, func(a, b claim) int { return a.at.Compare(b.at) })
	moved := map[identity.AddrKey]bool{}
	for _, c := range claims {
		h := e.homes[c.key]
		switch {
		case h.keeps(c.link, c.at):
			e.ignore("address_elsewhere")
			c.o.IP = netip.Addr{}
		case c.o.Method.ConfirmsAlive() && c.at.After(h.at):
			e.homes[c.key] = home{c.link, c.at}
			moved[c.key] = true
		}
	}
	return e.saveHomes(ctx, tx, moved)
}

// keeps reports whether an address was proven to be on another link than this one, around that
// time.
func (h home) keeps(link string, at time.Time) bool {
	return h.link != "" && h.link != link && at.Sub(h.at).Abs() < linkKept
}

// loadHomes reads where addresses are, except for those that it has read already.
func (e *evidence) loadHomes(ctx context.Context, tx pgx.Tx, keys []identity.AddrKey) error {
	var spaces []string
	var ips []netip.Addr
	for _, k := range keys {
		if _, known := e.homes[k]; !known {
			e.homes[k] = home{}
			spaces, ips = append(spaces, string(k.Space)), append(ips, k.IP)
		}
	}
	if len(ips) == 0 {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT l.address_space_id, l.ip, l.link, l.answered_at
		FROM unnest($2::text[], $3::inet[]) AS k (space, ip) JOIN address_links l ON l.org_id = $1 AND l.address_space_id = k.space AND l.ip = k.ip`,
		string(e.batch.Org), spaces, ips)
	var k identity.AddrKey
	var h home
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP, &h.link, &h.at}, func() error {
		h.at = h.at.UTC()
		e.homes[k] = h
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out where addresses are: %w", err)
	}
	return nil
}

func (e *evidence) saveHomes(ctx context.Context, tx pgx.Tx, which map[identity.AddrKey]bool) error {
	var spaces, links []string
	var ips []netip.Addr
	var times []time.Time
	for k := range which {
		h := e.homes[k]
		spaces, ips, links, times = append(spaces, string(k.Space)), append(ips, k.IP), append(links, h.link), append(times, h.at)
	}
	if len(ips) == 0 {
		return nil
	}
	// In one order, so that two processes can't wait for each other.
	if _, err := tx.Exec(ctx, `INSERT INTO address_links AS l (org_id, address_space_id, ip, link, answered_at)
		SELECT $1, n.space, n.ip, n.link, n.at FROM unnest($2::text[], $3::inet[], $4::text[], $5::timestamptz[]) AS n (space, ip, link, at) ORDER BY 2, 3
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET link = EXCLUDED.link, answered_at = EXCLUDED.answered_at
		WHERE l.answered_at < EXCLUDED.answered_at AND (l.link = EXCLUDED.link OR l.answered_at <= EXCLUDED.answered_at - $6::interval)`,
		string(e.batch.Org), spaces, ips, links, times, linkKept); err != nil {
		return fmt.Errorf("ingest: noting where addresses are: %w", err)
	}
	return nil
}

// local reports whether what was heard can be about an address: it isn't known to be on another
// link. The address's home has to be loaded.
func (e *evidence) local(h heard, ip netip.Addr) bool {
	if e.net.elsewhere(h.eye, h.iface, h.space, ip) {
		return false
	}
	k, ok := e.keyOf(h.space, ip)
	at, _ := hold(h.at, h.received)
	return !ok || !e.homes[k].keeps(e.net.linkOf(h.eye, h.iface, h.space), at)
}

func (e *evidence) loadHomesOf(ctx context.Context, tx pgx.Tx, h heard, ips []netip.Addr) error {
	var keys []identity.AddrKey
	for _, ip := range ips {
		if k, ok := e.keyOf(h.space, ip); ok {
			keys = append(keys, k)
		}
	}
	return e.loadHomes(ctx, tx, keys)
}

// locals returns the addresses that what was heard can be about. It loads their homes.
func (e *evidence) locals(ctx context.Context, tx pgx.Tx, h heard, ips []netip.Addr) ([]netip.Addr, error) {
	if err := e.loadHomesOf(ctx, tx, h, ips); err != nil {
		return nil, err
	}
	out := []netip.Addr{}
	for _, ip := range ips {
		if e.local(h, ip) {
			out = append(out, ip)
		} else {
			e.ignore("address_elsewhere")
		}
	}
	return out, nil
}
