package api

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/looksfree"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/senders"
)

// What DHCP servers give out, by the lists that they send themselves. This only reads what's known. What follows from it is in
// looksfree.Lists.

// readLists reads what every DHCP server that's known in the range has said about its networks.
func (r *listedRange) readLists(ctx context.Context, tx pgx.Tx, orgID string) error {
	// Also of a network that's switched off: that has to be said lately, too.
	rows, _ := tx.Query(ctx, `SELECT c.server_id, s.name, c.network, c.first_ip, c.last_ip, coalesce(c.excluded_firsts, '{}'), coalesce(c.excluded_lasts, '{}'), coalesce(c.kept, '{}'), NOT c.active, c.paired, c.complete_at
		FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id) WHERE c.org_id = $1 AND s.address_space_id = $2 AND c.network && $3::cidr AND s.removed_at IS NULL`, orgID, r.space.id, r.net)
	scopes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s looksfree.Scope, err error) {
		var firsts, lasts []netip.Addr
		var said *time.Time
		if err := row.Scan(&s.Server, &s.Name, &s.Net, &s.All.First, &s.All.Last, &firsts, &lasts, &s.Kept, &s.Off, &s.Shared, &said); err != nil {
			return s, err
		}
		for i, first := range firsts {
			s.Excluded = append(s.Excluded, looksfree.Span{First: first, Last: lasts[i]})
		}
		if said != nil {
			s.Said = *said
		}
		return s, nil
	})
	if err != nil {
		return fmt.Errorf("reading what DHCP servers say: %w", err)
	}
	if len(scopes) == 0 {
		return nil
	}
	// A larger network than the range counts as a whole: whoever gives out addresses in its other half can do that in this one, too.
	around := []netip.Prefix{r.net}
	for _, s := range scopes {
		if s.Net.Bits() < r.net.Bits() && !slices.Contains(around, s.Net) {
			around = append(around, s.Net)
		}
	}
	heard, err := r.readHeard(ctx, tx, orgID, around)
	if err != nil {
		return err
	}
	leasing, err := r.readLeasing(ctx, tx, orgID, around, scopes)
	if err != nil {
		return err
	}
	r.free.Lists = looksfree.Lists(scopes, append(heard, leasing...), r.now)
	return nil
}

// readHeard reads which DHCP servers eyes have heard there within a month.
func (r *listedRange) readHeard(ctx context.Context, tx pgx.Tx, orgID string, around []netip.Prefix) ([]looksfree.Heard, error) {
	rows, _ := tx.Query(ctx, `SELECT g.cidr, s.server, max(s.last_seen) FROM dhcp_servers s JOIN ranges g ON g.org_id = s.org_id AND g.eye_id = s.eye_id AND g.interface = s.interface
		WHERE s.org_id = $1 AND g.address_space_id = $2 AND g.kind = 'attached' AND g.cidr && ANY ($3::cidr[]) AND s.server LIKE '%.%' AND s.last_seen >= $4 GROUP BY 1, 2 ORDER BY 1, 2`,
		orgID, r.space.id, around, r.now.AddDate(0, 0, -looksfree.Days))
	var ips []netip.Addr
	heard, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (h looksfree.Heard, err error) {
		if err := row.Scan(&h.Net, &h.Name, &h.At); err != nil {
			return h, err
		}
		ip, err := netip.ParseAddr(h.Name)
		ips = append(ips, ip)
		return h, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading which DHCP servers were heard: %w", err)
	}
	if len(heard) > 0 {
		who, err := leases.Holders(ctx, tx, orgID, r.space.id, ips)
		if err != nil {
			return nil, err
		}
		servers, err := senders.Find(ctx, tx, orgID, r.isProxy)
		if err != nil {
			return nil, err
		}
		for i := range heard {
			// If it can be two of them, nobody knows which one it is, and neither speaks for the other.
			fit := slices.DeleteFunc(slices.Clone(servers), func(s senders.Server) bool {
				return s.Kind != senders.DHCP || !s.InSpace(r.space.id) || !s.SendsFrom(ips[i]) && (s.Device == "" || s.Device != who[ips[i]])
			})
			if len(fit) == 1 {
				heard[i].Server, heard[i].Name = fit[0].ID, fit[0].Name
			}
		}
	}

	return heard, nil
}

// readLeasing reads which servers send leases from there, but nothing about the network, such as with an older script. Postgres only gives out the
// leases: without statistics, as on a new installation, it would compare each of them with every network.
func (r *listedRange) readLeasing(ctx context.Context, tx pgx.Tx, orgID string, around []netip.Prefix, scopes []looksfree.Scope) (out []looksfree.Heard, err error) {
	type network struct {
		server string
		net    netip.Prefix
	}
	described, sizes := map[network]bool{}, map[int]bool{}
	for _, s := range scopes {
		described[network{s.Server, s.Net}], sizes[s.Net.Bits()] = true, true
	}
	rows, _ := tx.Query(ctx, `SELECT l.server_id, s.name, l.ip FROM dhcp_leases l JOIN lease_servers s USING (org_id, server_id)
		WHERE l.org_id = $1 AND s.address_space_id = $2 AND s.removed_at IS NULL AND l.ip <<= ANY ($3::cidr[])`, orgID, r.space.id, around)
	seen := map[network]bool{}
	var h looksfree.Heard
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&h.Server, &h.Name, &ip}, func() error {
		for bits := range sizes {
			if net, err := ip.Prefix(bits); err == nil && described[network{h.Server, net}] {
				return nil
			}
		}
		h.Net = netip.PrefixFrom(ip, 24).Masked()
		if n := (network{h.Server, h.Net}); !seen[n] {
			seen[n], out = true, append(out, h)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading who has leases there: %w", err)
	}
	return out, nil
}

// readGivenAs reads which addresses of the range DHCP gives to devices as their gateway or as a DNS server. Those are somebody's, also if nobody
// answers there now.
func (r *listedRange) readGivenAs(ctx context.Context, tx pgx.Tx, orgID string) error {
	gateways, dns, err := leases.GivenIn(ctx, tx, orgID, r.space.id, r.net, r.now)
	if err != nil {
		return err
	}
	is := func(as apiv1.AddressStretch_Doubt, ips []netip.Addr) {
		for _, ip := range ips {
			if r.signs[ip] == nil {
				r.signs[ip] = &signsOf{}
			}
			r.signs[ip].givenAs = as
		}
	}
	is(apiv1.AddressStretch_DOUBT_DNS_SERVER, dns)
	is(apiv1.AddressStretch_DOUBT_GATEWAY, gateways) // it can be both, and that's the one that everybody needs
	return nil
}

// listsAt returns the networks of the servers' lists that an address is in. Most ranges have many of them, and nearly all questions are about
// the next address, so it remembers the lists of the current /24. Treat the result as read-only.
func (r *listedRange) listsAt(ip netip.Addr) (out []*looksfree.List) {
	if !r.near.IsValid() || !r.near.Contains(ip) {
		r.near, r.nearLists = netip.PrefixFrom(ip, 24).Masked(), nil
		for i := range r.free.Lists {
			if l := &r.free.Lists[i]; l.Net.Overlaps(r.near) {
				r.nearLists = append(r.nearLists, l)
			}
		}
	}
	// A block usually has just one list. A narrower list can still
	// leave out some addresses in the block.
	if len(r.nearLists) == 1 {
		if r.nearLists[0].Net.Contains(ip) {
			return r.nearLists
		}
		return nil
	}
	for _, l := range r.nearLists {
		if l.Net.Contains(ip) {
			out = append(out, l)
		}
	}
	return out
}

// givenOut is whether DHCP gives out an address: as somebody has said, for as long as that counts, and otherwise by the servers' lists. A list
// that's too old says nothing either way.
func (r *listedRange) givenOut(ip netip.Addr, s *signsOf) bool {
	if r.free != nil {
		if lists := r.listsAt(ip); len(lists) > 0 && !r.wordCounts(ip) {
			return slices.ContainsFunc(lists, func(l *looksfree.List) bool { return l.Gives(ip) })
		}
	}
	return s != nil && s.dhcp
}

// wordCounts is whether somebody has said what DHCP gives out, and that still counts at an address. It's the same wherever the same is known.
func (r *listedRange) wordCounts(ip netip.Addr) bool {
	if r.dhcpPart == nil {
		return false
	}
	key, cacheable := r.quietKey(ip)
	if !cacheable {
		return r.free.WordCounts(ip)
	}
	counts, known := r.words[key]
	if !known {
		if r.words == nil {
			r.words = map[quietKey]bool{}
		}
		counts = r.free.WordCounts(ip)
		r.words[key] = counts
	}
	return counts
}

// dhcpListed is what the servers' lists say of a block, or nil if there are none, or if it's somebody's word that counts.
func (r *listedRange) dhcpListed(block netip.Prefix) *apiv1.DhcpListed {
	var out *apiv1.DhcpListed
	var spans []looksfree.Span
	for i := range r.free.Lists {
		l := &r.free.Lists[i]
		if !l.Net.Overlaps(block) {
			continue
		}
		shared := block
		if l.Net.Bits() > block.Bits() {
			shared = l.Net
		}
		ip := shared.Addr()
		if shared.Bits() < 31 {
			ip = ip.Next() // the first one can be the network's own
		}
		if r.wordCounts(ip) {
			continue
		}
		if out == nil {
			out = &apiv1.DhcpListed{}
		}
		spans = append(spans, l.Within(block)...)
		for _, s := range l.Servers {
			if !slices.ContainsFunc(out.Servers, func(o *apiv1.Named) bool { return o.GetId() == s.ID }) {
				out.Servers = append(out.Servers, &apiv1.Named{Id: s.ID, Name: s.Name})
			}
		}
		for _, name := range l.Others {
			if name != "" && !slices.Contains(out.Others, name) {
				out.Others = append(out.Others, name)
			}
		}
	}
	for _, s := range looksfree.Joined(spans) {
		out.Spans = append(out.Spans, &apiv1.AddressSpan{First: s.First.String(), Last: s.Last.String()})
	}
	return out
}
