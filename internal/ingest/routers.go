package ingest

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// routerSilent is how long a router's cache can go without being read before nobody waits for
// it any more. It's as long as the engine lets an answer wait. If it were shorter, every host
// behind a router would become a new device while the router can't be read.
const routerSilent = 24 * time.Hour

// servedRange is a routed range that a polled router is connected to, by one of its caches.
type servedRange struct {
	Range  string
	Table  identity.Table
	Newest *time.Time // the last time that the cache was read in full
}

// loadServed returns which caches have the hosts of each routed range: those of the routers with
// an address in it, for the address space that it's in.
func loadServed(ctx context.Context, q db.Querier, org string) ([]servedRange, error) {
	rows, _ := q.Query(ctx, `SELECT range_id, infrastructure_device_id, context, polled_at FROM range_routers WHERE org_id = $1 ORDER BY 1, 2, 3`, org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s servedRange, err error) {
		return s, row.Scan(&s.Range, &s.Table.Router, &s.Table.Context, &s.Newest)
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: loading which routers serve the ranges: %w", err)
	}
	return list, nil
}

// readBy reports whether a router's cache that was being read at a time has the MACs of a range's
// hosts. It goes by the evidence's own time, because that can arrive hours late.
func (n *network) readBy(rangeID string, at time.Time) bool {
	return slices.ContainsFunc(n.served, func(s servedRange) bool {
		return s.Range == rangeID && s.Newest != nil && at.Sub(*s.Newest) <= routerSilent
	})
}

// takeCache hands a reading of a router's ARP or neighbor cache to the identity engine. It
// keeps them in order by itself, so it gets all of them.
func (s *switches) takeCache(ctx context.Context, p *polled, instance string, rows *envelopev1.SnmpNeighborsRows, at, received time.Time) error {
	table := identity.Table{Router: p.ID, Context: instance}
	var before bool
	if err := s.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM router_polls WHERE org_id = $1 AND infrastructure_device_id = $2 AND context = $3 AND polled_at < $4)`,
		s.org, p.ID, instance, at).Scan(&before); err != nil {
		return fmt.Errorf("ingest: looking for earlier readings of a router: %w", err)
	}
	before = before || slices.ContainsFunc(s.evidence.batch.CachePolls, func(o identity.CachePoll) bool { return o.Table == table && o.StartedAt.Before(at) })
	poll := identity.CachePoll{Table: table, StartedAt: at, ReceivedAt: received, Interval: max(p.Neighbors, defaultIntervals["snmp_neighbors"]), Baseline: !before}

	own := ""
	if vrf, ok := strings.CutPrefix(instance, "vrf "); !ok {
		own = p.Space
	} else if own = p.VRFs[vrf]; own == "" {
		s.evidence.ignore("unknown_vrf")
		return nil
	}
	spaces := map[string]bool{own: true}
	heldAt, _ := hold(at, received)
	var entries []statedEntry
	var said absence.Said
	var hosts []reached
	// leftOut are the entries that say nothing of a host now, though the router has them. Without a space, their VRF is unknown.
	var leftOut []identity.CacheEntry
	leave := func(row *envelopev1.RouterNeighborRow, space string) {
		leftOut = append(leftOut, identity.CacheEntry{Space: identity.SpaceID(space), IP: ipOf(row.GetIp()).Unmap(), MAC: macOf(row.GetMac())})
	}
	for _, row := range rows.GetEntries() {
		switch row.GetType() {
		case envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_INVALID, envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL:
		default: // whoever entered one by hand means to use it
			space := own
			if vrf := row.GetVrf(); vrf != "" {
				space = p.VRFs[vrf]
			}
			how := howLearned
			if row.GetType() == envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_STATIC {
				how = howEntered
				k := identity.AddrKey{Space: identity.SpaceID(space), IP: ipOf(row.GetIp()).Unmap()}
				if s.evidence.sign(entered, space, k.IP, at, received) {
					s.evidence.entries[k] = macOf(row.GetMac())
				}
			}
			s.evidence.signBy(witness{router: p.ID, context: instance, how: how}, listed, space, ipOf(row.GetIp()), at, at, received)
			// An entry by hand always counts as reachable. In the other states, the router isn't sure itself.
			if how == howLearned && row.GetState() == envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE {
				hosts = append(hosts, reached{p.ID, instance, space, ipOf(row.GetIp()), macOf(row.GetMac()), heldAt})
			}
		}
		space := own
		if vrf := row.GetVrf(); vrf != "" {
			space = p.VRFs[vrf]
		}
		switch row.GetType() {
		case envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_INVALID:
			continue // the router doesn't use it any more
		case envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_STATIC, envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL:
			leave(row, space)
			continue // it's no evidence that anyone is there
		}
		if space == "" {
			s.evidence.ignore("unknown_vrf")
			leave(row, space)
			continue
		}
		spaces[space] = true
		x := identity.CacheEntry{Space: identity.SpaceID(space), IP: ipOf(row.GetIp()).Unmap(), MAC: macOf(row.GetMac())}
		// Only for IPv4 is it written down whom a router reaches (see noteReached).
		x.Reached = x.IP.Is4() && row.GetState() == envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE
		if x.IP.Is4() {
			// Without a range, nobody writes down whom it reaches. If there's one some day, it starts then.
			noted := !s.evidence.proxies[place{space, x.MAC}] && len(s.net.covering(space, x.IP)) > 0
			entries, said = append(entries, statedEntry{space, x.IP, x.MAC, row.State != nil && noted}), says(said, row.State)
		}
		if s.evidence.proxies[place{space, x.MAC}] {
			s.evidence.ignore("proxy_arp")
			leave(row, space)
			continue
		}
		x.Site = identity.SiteID(s.net.siteOf(space, x.IP, p.Site))
		poll.Entries = append(poll.Entries, x)
	}
	means, err := s.noteStates(ctx, p.ID, instance, entries, said, heldAt, poll.Interval)
	if err != nil {
		return err
	}
	// Only a dynamic IPv4 REACHABLE entry proves this cache reports reachability for IPv4 hosts: IPv6 NUD, static/local
	// entries, or STALE-only entries never feed router_reached/hidden_hosts. And the router has to have called some entry something
	// else, if not in this reading, then in an earlier one: on a small network, everybody can be reachable for days. Extreme's EXOS,
	// for one, calls every entry reachable for as long as it has it, so that says nothing of the host.
	if means && said.Reached {
		s.evidence.told = append(s.evidence.told, stated{p.ID, instance, heldAt})
	}
	for _, h := range hosts {
		if means {
			s.evidence.reach(h)
		}
	}
	for i := range poll.Entries {
		poll.Entries[i].Reached = poll.Entries[i].Reached && means
	}
	if err := s.dropRemembered(ctx, &poll, leftOut, heldAt); err != nil {
		return err
	}
	s.evidence.batch.CachePolls = append(s.evidence.batch.CachePolls, poll)
	for _, space := range slices.Sorted(maps.Keys(spaces)) {
		if err := s.watch(ctx, p, identity.MethodSNMPNeighbors, space, at); err != nil {
			return err
		}
	}
	return nil
}

// siteOf returns the site of an address: that of the smallest range that has it, or else.
func (n *network) siteOf(space string, ip netip.Addr, or string) string {
	bits := -1
	for _, r := range n.covering(space, ip) {
		if r.Prefix.Bits() > bits {
			or, bits = r.Site, r.Prefix.Bits()
		}
	}
	return or
}

// giveChances says for which ranges every router that serves them has been read by now. An
// answer to an IP sweep makes the router look up the host's MAC, so whoever answered before all
// of these readings, and is in none of them, has no MAC that anyone could find out.
func (s *switches) giveChances() {
	b := &s.evidence.batch
	if len(b.CachePolls) == 0 {
		return
	}
	newest := map[identity.Table]time.Time{}
	var last time.Time
	for _, p := range b.CachePolls {
		last = latestOf(last, p.StartedAt)
		newest[p.Table] = latestOf(newest[p.Table], p.StartedAt)
	}
	since, touched := map[string]time.Time{}, map[string]bool{}
	for _, r := range s.net.served {
		at, now := newest[r.Table]
		if r.Newest != nil {
			at = latestOf(at, *r.Newest)
		}
		if at.IsZero() || last.Sub(at) > routerSilent {
			continue // nobody waits for this one
		}
		if first, ok := since[r.Range]; !ok || at.Before(first) {
			since[r.Range] = at
		}
		touched[r.Range] = touched[r.Range] || now
	}
	for _, r := range s.net.ranges {
		if touched[r.ID] {
			// It has to be a moment before the first of the readings.
			b.Chances = append(b.Chances, identity.Chance{Space: identity.SpaceID(r.Space), Prefix: r.Prefix, Since: since[r.ID].Add(-time.Microsecond)})
		}
	}
}
