package ingest

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Each key has one owner. A released key can be assigned to someone
// else in the same transaction.
type claimSet struct {
	keys   []identity.AddrKey
	owners []string
}

type claimPlan struct {
	clear, assign claimSet
	early         map[string]*claimSet
	lookups       []identity.AddrKey
	checkLookups  bool
}

func (p *claimPlan) keys() []identity.AddrKey {
	if p == nil {
		return nil
	}
	keys := append(append(p.clear.keys, p.assign.keys...), p.lookups...)
	for _, set := range p.early {
		keys = append(keys, set.keys...)
	}
	return keys
}

const clearTargets = `SELECT a.org_id, a.address_space_id, a.ip, a.router_device_id AS device_id FROM addresses a WHERE ` + clearOwner

// The second statement selects its winners after the first has released
// stale addresses. Project the same result without making any changes.
const previewOwners = `WITH released AS MATERIALIZED (` + clearTargets + `),
 winners AS (` + chooseOwner + `
 AND NOT EXISTS (SELECT 1 FROM released r WHERE r.address_space_id = o.address_space_id AND r.ip = o.ip)` + ownerOrder + `)
 SELECT 'clear', address_space_id, ip, device_id FROM released
 UNION ALL SELECT 'assign', address_space_id, ip, device_id FROM winners`

// Multiple open bindings at one address still cause one release.
var earlyTargets = `SELECT DISTINCT a.org_id, a.address_space_id, a.ip, a.router_device_id AS device_id FROM addresses a, ` + letHosts + ` AND a.router_device_id = $2 AND $3::interval IS NOT NULL`

// Split owners release their addresses before claimAddresses. A row
// already released is no longer a clear target, and is free for a winner.
var previewAfterSplit = `WITH earlier AS MATERIALIZED (
	SELECT DISTINCT a.org_id, a.address_space_id, a.ip, a.router_device_id AS device_id FROM addresses a, ` + letHosts + ` AND a.router_device_id = ANY($4::text[])
), released AS MATERIALIZED (` + clearTargets + `
 AND NOT EXISTS (SELECT 1 FROM earlier e WHERE e.address_space_id=a.address_space_id AND e.ip=a.ip)),
 winners AS (` + chooseOwner + `
 AND NOT EXISTS (SELECT 1 FROM earlier e WHERE e.address_space_id=o.address_space_id AND e.ip=o.ip)
 AND NOT EXISTS (SELECT 1 FROM released r WHERE r.address_space_id=o.address_space_id AND r.ip=o.ip)` + ownerOrder + `)
 SELECT 'early', address_space_id,ip,device_id FROM earlier
 UNION ALL SELECT 'clear', address_space_id,ip,device_id FROM released
 UNION ALL SELECT 'assign',address_space_id,ip,device_id FROM winners`

// previewClaims is only for a whole sequence of already enrolled devices
// whose readings cannot change who owns a MAC, link another device or
// change eligibility of an address learned from a management network.
func (s *switches) previewClaims(ctx context.Context) (*claimPlan, error) {
	var ids []string
	for _, p := range s.devices {
		if p.answered.IsZero() {
			continue
		}
		if p.Device == "" || len(p.macs) > 0 || p.ByNetwork || p.displaced {
			return nil, nil
		}
		ids = append(ids, p.Device)
	}
	if len(ids) < 2 {
		return nil, nil
	}
	var stable bool
	var shared []string
	if err := s.QueryRow(ctx, `SELECT bool_and(d.kind IS NOT DISTINCT FROM 'infrastructure' AND d.merged_into IS NULL),
    array_agg(k.id) FILTER (WHERE EXISTS (SELECT 1 FROM device_macs m JOIN device_macs other USING (org_id, mac)
           WHERE m.org_id = $1 AND m.device_id = k.id AND other.device_id <> k.id))
    FROM unnest($2::text[]) AS k(id) LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = k.id`, s.org, ids).Scan(&stable, &shared); err != nil {
		return nil, fmt.Errorf("ingest: checking the owners of the saved polls: %w", err)
	}
	if !stable {
		return nil, nil
	}
	plan := &claimPlan{}
	query, args := previewOwners, []any{s.org, s.evidence.batch.Now, maybeOff}
	if len(shared) > 0 {
		// Follow settlement order. The first poll may remove a sibling's
		// obsolete name, so the next must see that change.
		roots := make(map[identity.DeviceID]identity.DeviceID, len(ids))
		for _, id := range ids {
			roots[identity.DeviceID(id)] = identity.DeviceID(id)
		}
		split := make(map[string]bool, len(shared))
		for _, id := range shared {
			if split[id] { // Multiple readings for the same owner.
				return nil, nil
			}
			split[id] = true
		}
		plan.early = make(map[string]*claimSet)
		var prior inventory.SplitNames
		var overlap bool
		for _, key := range slices.Sorted(maps.Keys(s.devices)) {
			p := s.devices[key]
			if p.answered.IsZero() || !split[p.Device] {
				continue
			}
			poll := s.ownerPoll(p)
			if _, err := s.judged(ctx, p, &poll); err != nil {
				return nil, err
			}
			changes, loaded, err := s.ChangesSibling(ctx, s.engine, poll, s.evidence.batch.Now, &prior)
			if err != nil {
				return nil, err
			}
			for _, id := range loaded {
				if root, ok := roots[id]; ok && root != poll.Device {
					overlap = true
				}
				roots[id] = poll.Device
			}
			if changes {
				plan.early[p.Device] = &claimSet{}
			}
		}
		// A merged sibling can point at an owner outside the sequence.
		if overlap && prior.Alias {
			return nil, nil
		}
		if len(plan.early) > 0 {
			query, args = previewAfterSplit, append(args, slices.Sorted(maps.Keys(plan.early)))
		}
	}
	rows, _ := s.Query(ctx, query, args...)
	var action, space, id string
	var ip netip.Addr
	_, err := pgx.ForEachRow(rows, []any{&action, &space, &ip, &id}, func() error {
		change := &plan.clear
		switch action {
		case "early":
			change = plan.early[id]
		case "assign":
			change = &plan.assign
		}
		change.keys = append(change.keys, identity.AddrKey{Space: identity.SpaceID(space), IP: ip})
		change.owners = append(change.owners, id)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: planning the router addresses: %w", err)
	}
	plan.lookups, plan.checkLookups, err = s.savedLookups(ctx)
	return plan, err
}

func (s *switches) repeatedCache() bool {
	return slices.ContainsFunc(s.evidence.batch.CachePolls, func(p identity.CachePoll) bool {
		return !p.Baseline && len(p.Entries) > 0
	})
}

// savedLookups covers saved lookups or an isolated group of router
// cache readings. Other evidence can introduce or remove keys.
func (s *switches) savedLookups(ctx context.Context) ([]identity.AddrKey, bool, error) {
	e := s.evidence
	b := e.batch
	if s.hasAbsence || len(b.Observations)+len(b.Sweeps)+len(b.Chances)+len(b.Names) != 0 ||
		len(e.services)+len(e.chassis)+len(e.askers)+len(e.grants)+len(e.hearsay)+len(s.heard) != 0 {
		return nil, false, nil
	}
	for _, p := range s.devices {
		if len(p.listed) != 0 {
			return nil, false, nil
		}
	}
	if len(b.CachePolls) > 0 {
		if len(b.Lookups) != 0 {
			return nil, false, nil
		}
		// Compute the same opportunities as work, on a copy. The
		// authoritative loader checks all keys again after settlement.
		s.giveChances(&b)
		keys, err := s.PlanCacheAddresses(ctx, s.engine.Keys(b))
		if err != nil {
			return nil, false, err
		}
		if s.repeatedCache() {
			// admitNew can still remove entries. Only existing
			// rows may be reserved. A blank reservation could make a
			// new address look known and bypass its admission limit.
			missing := make(map[identity.AddrKey]candidate, len(keys))
			for _, k := range keys {
				missing[k] = candidate{}
			}
			if err := e.dropKnownAddresses(ctx, s.Tx, missing); err != nil {
				return nil, false, err
			}
			if len(missing) > 0 {
				return nil, false, nil
			}
		}
		return keys, true, nil
	}
	if len(b.Lookups) == 0 {
		return nil, false, nil
	}
	// Even one lookup selects every pending claim due by the batch
	// time. Reserve these in the same order as the explicit addresses.
	keys := s.engine.Keys(b)
	rows, _ := s.Query(ctx, `SELECT address_space_id, ip FROM addresses
		WHERE org_id = $1 AND claim_since IS NOT NULL AND claim_hold_until <= $2`, s.org, keys.DueBy)
	var k identity.AddrKey
	_, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP}, func() error {
		keys.Addrs = append(keys.Addrs, k)
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("ingest: planning the pending claims for saved lookups: %w", err)
	}
	// Even failed lookups run the final address query. It may see
	// a newly due claim that was absent from an empty preview.
	return keys.Addrs, true, nil
}

func (p *claimPlan) write(ctx context.Context, s *switches) error {
	if err := p.clear.apply(ctx, s, clearTargets, false, s.evidence.batch.Now); err != nil {
		return err
	}
	return p.assign.apply(ctx, s, chooseOwner+ownerOrder, true, s.evidence.batch.Now)
}

// Each statement still chooses its own targets on its own snapshot. Only
// exact key and owner matches can reach the write. Both sets have at most
// one owner per key, so comparing their intersection to each count finds
// additions, omissions and changed winners. A mismatch rolls back both
// statements. Missing rows were reserved in the sorted address batch.
func (c claimSet) apply(ctx context.Context, s *switches, selector string, assign bool, subject any) error {
	if len(c.keys) == 0 {
		// With no reserved keys in this set even one new result needs a retry.
		var found bool
		if err := s.QueryRow(ctx, `SELECT count(*) <> 0 FROM (`+selector+`) AS actual`, s.org, subject, maybeOff).Scan(&found); err != nil {
			return fmt.Errorf("ingest: checking for new router addresses: %w", err)
		}
		if found {
			return identity.ErrBindingsChanged
		}
		return nil
	}
	spaces, ips := make([]string, len(c.keys)), make([]netip.Addr, len(c.keys))
	for i, k := range c.keys {
		spaces[i], ips[i] = string(k.Space), k.IP
	}
	var selected, written int
	err := s.QueryRow(ctx, `WITH actual AS MATERIALIZED (`+selector+`),
 planned AS (SELECT * FROM unnest($4::text[], $5::inet[], $6::text[]) p (address_space_id, ip, device_id)),
 changed AS (
   UPDATE addresses a SET router_device_id = CASE WHEN $7 THEN t.device_id END
   FROM actual t JOIN planned p USING (address_space_id, ip, device_id)
   WHERE a.org_id = $1 AND a.address_space_id = t.address_space_id AND a.ip = t.ip
     AND a.router_device_id IS NOT DISTINCT FROM CASE WHEN NOT $7 THEN t.device_id END
   RETURNING 1
 )
 SELECT (SELECT count(*) FROM actual), (SELECT count(*) FROM changed)`,
		s.org, subject, maybeOff, spaces, ips, c.owners, assign).Scan(&selected, &written)
	if err != nil {
		return fmt.Errorf("ingest: giving routers their addresses: %w", err)
	}
	if selected != len(c.keys) || written != len(c.keys) {
		return identity.ErrBindingsChanged
	}
	return nil
}
