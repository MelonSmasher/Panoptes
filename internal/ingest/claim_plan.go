package ingest

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Each key has one owner. A released key can be assigned to someone
// else in the same transaction.
type claimSet struct {
	keys   []identity.AddrKey
	owners []string
}

type claimPlan struct {
	clear, assign claimSet
}

func (p *claimPlan) keys() []identity.AddrKey {
	if p == nil {
		return nil
	}
	return append(p.clear.keys, p.assign.keys...)
}

const clearTargets = `SELECT a.org_id, a.address_space_id, a.ip, a.router_device_id AS device_id FROM addresses a WHERE ` + clearOwner

// The second statement selects its winners after the first has released
// stale addresses. Project the same result without making any changes.
const previewOwners = `WITH released AS MATERIALIZED (` + clearTargets + `),
 winners AS (` + chooseOwner + `
 AND NOT EXISTS (SELECT 1 FROM released r WHERE r.address_space_id = o.address_space_id AND r.ip = o.ip)` + ownerOrder + `)
 SELECT false, address_space_id, ip, device_id FROM released
 UNION ALL SELECT true, address_space_id, ip, device_id FROM winners`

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
	// Even with no new interface MACs, a split MAC loads the other
	// device. Updating a name there can cause enroll to call letGo and
	// release an address before our two planned writes.
	var stable bool
	if err := s.QueryRow(ctx, `SELECT NOT EXISTS (
    SELECT 1 FROM unnest($2::text[]) AS k(id) LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = k.id
    WHERE d.kind IS DISTINCT FROM 'infrastructure' OR d.merged_into IS NOT NULL
       OR EXISTS (SELECT 1 FROM device_macs m JOIN device_macs other USING (org_id, mac)
           WHERE m.org_id = $1 AND m.device_id = k.id AND other.device_id <> k.id))`, s.org, ids).Scan(&stable); err != nil {
		return nil, fmt.Errorf("ingest: checking the owners of the saved polls: %w", err)
	}
	if !stable {
		return nil, nil
	}
	plan := &claimPlan{}
	rows, _ := s.Query(ctx, previewOwners, s.org, s.evidence.batch.Now, maybeOff)
	var assign bool
	var space, id string
	var ip netip.Addr
	_, err := pgx.ForEachRow(rows, []any{&assign, &space, &ip, &id}, func() error {
		change := &plan.clear
		if assign {
			change = &plan.assign
		}
		change.keys = append(change.keys, identity.AddrKey{Space: identity.SpaceID(space), IP: ip})
		change.owners = append(change.owners, id)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: planning the router addresses: %w", err)
	}
	return plan, nil
}

func (p *claimPlan) write(ctx context.Context, s *switches) error {
	if err := p.clear.apply(ctx, s, clearTargets, false); err != nil {
		return err
	}
	return p.assign.apply(ctx, s, chooseOwner+ownerOrder, true)
}

// Each statement still chooses its own targets on its own snapshot. Only
// exact key and owner matches can reach the write. Both sets have at most
// one owner per key, so comparing their intersection to each count finds
// additions, omissions and changed winners. A mismatch rolls back both
// statements. Missing rows were reserved in the sorted address batch.
func (c claimSet) apply(ctx context.Context, s *switches, selector string, assign bool) error {
	if len(c.keys) == 0 {
		// With no reserved keys in this set even one new result needs a retry.
		var found bool
		if err := s.QueryRow(ctx, `SELECT count(*) <> 0 FROM (`+selector+`) AS actual`, s.org, s.evidence.batch.Now, maybeOff).Scan(&found); err != nil {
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
		s.org, s.evidence.batch.Now, maybeOff, spaces, ips, c.owners, assign).Scan(&selected, &written)
	if err != nil {
		return fmt.Errorf("ingest: giving routers their addresses: %w", err)
	}
	if selected != len(c.keys) || written != len(c.keys) {
		return identity.ErrBindingsChanged
	}
	return nil
}
