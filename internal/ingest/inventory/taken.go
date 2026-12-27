package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Taken is all that speaks against an address being free. Which of it counts, and whether anybody has looked there
// lately, is up to whoever asks: that it's empty only means that nothing is known.
type Taken struct {
	// Bound: a device has it, even one that's gone quiet, or a virtual gateway does. It's also set if several have it.
	Bound bool
	// LastBound is when somebody last lost it. Zero: nobody ever has.
	LastBound time.Time
	// Router: it's an address of a polled device, the gateway of an eye, or the anchor of a range.
	Router bool
	// Eye: an eye has said that it's an address of its host.
	Eye bool
	// Claimed: somebody new has shown up at it, and waits to be believed.
	Claimed bool
	// Listed: a router has it in its ARP or neighbor cache now. Known: one has had it at any time.
	Listed, Known bool
	// Answered is when it last answered an IP sweep. That can also have been a router or firewall. Zero: never.
	Answered time.Time
	// Named: DHCP or a router has named it as a DNS server.
	Named bool
	// Excluded: nobody may touch it.
	Excluded bool
	// Edge: it's the first or last address of a range, or of a network that a polled device is on.
	Edge bool
}

// TakenAddresses returns what's known about addresses, in one address space. Each of them is in the answer.
func TakenAddresses(ctx context.Context, q db.Querier, org identity.OrgID, space identity.SpaceID, ips []netip.Addr) (map[netip.Addr]Taken, error) {
	rows, _ := q.Query(ctx, `
		WITH asked AS (SELECT DISTINCT ip FROM unnest($3::inet[]) AS t (ip)),
		networks AS (
			SELECT cidr FROM ranges WHERE org_id = $1 AND address_space_id = $2
			UNION SELECT network(set_masklen(ip, prefix_length)) FROM infrastructure_addresses WHERE org_id = $1 AND address_space_id = $2 AND prefix_length > 0
			UNION SELECT network(set_masklen(ip, prefix_length)) FROM infrastructure_named_addresses WHERE org_id = $1 AND address_space_id = $2)
		SELECT t.ip,
			EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = t.ip AND b.closed_at IS NULL),
			greatest((SELECT max(b.closed_at) FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = t.ip),
				(SELECT max(b.closed_at) FROM binding_history b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = t.ip)),
			EXISTS (SELECT 1 FROM infrastructure_addresses a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = t.ip)
				OR EXISTS (SELECT 1 FROM infrastructure_named_addresses a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = t.ip)
				OR EXISTS (SELECT 1 FROM eye_gateways g WHERE g.org_id = $1 AND g.ip = t.ip)
				OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = $2 AND r.anchor = t.ip),
			EXISTS (SELECT 1 FROM eye_addresses e WHERE e.org_id = $1 AND e.ip = t.ip),
			EXISTS (SELECT 1 FROM addresses a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = t.ip AND a.claim_since IS NOT NULL),
			EXISTS (SELECT 1 FROM router_listings l WHERE l.org_id = $1 AND l.address_space_id = $2 AND l.ip = t.ip AND l.end_at IS NULL),
			EXISTS (SELECT 1 FROM router_listings l WHERE l.org_id = $1 AND l.address_space_id = $2 AND l.ip = t.ip),
			(SELECT p.answered_at FROM address_probes p WHERE p.org_id = $1 AND p.address_space_id = $2 AND p.ip = t.ip),
			EXISTS (SELECT 1 FROM named_dns_servers n WHERE n.org_id = $1 AND n.address_space_id = $2 AND n.ip = t.ip),
			EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = $2) AND x.cidr >>= t.ip),
			EXISTS (SELECT 1 FROM networks n WHERE family(n.cidr) = 4 AND masklen(n.cidr) < 31 AND host(t.ip) IN (host(network(n.cidr)), host(broadcast(n.cidr))))
		FROM asked t`, org, space, ips)
	out := map[netip.Addr]Taken{}
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var ip netip.Addr
		var t Taken
		var lost, answered *time.Time
		if err := row.Scan(&ip, &t.Bound, &lost, &t.Router, &t.Eye, &t.Claimed, &t.Listed, &t.Known, &answered, &t.Named, &t.Excluded, &t.Edge); err != nil {
			return struct{}{}, err
		}
		if lost != nil {
			t.LastBound = *lost
		}
		if answered != nil {
			t.Answered = *answered
		}
		out[ip.Unmap()] = t
		return struct{}{}, nil
	}); err != nil {
		return nil, fmt.Errorf("inventory: finding out who has addresses: %w", err)
	}
	return out, nil
}
