package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// archiveBatch is how many bindings one transaction moves.
const archiveBatch = 1000

// Archive moves the closed bindings that no evidence from after a time can concern to
// binding_history, and forgets the evidence and coverage from before it. The last binding of
// each address stays, and so does each device's last known one in every address space.
func (s *Store) Archive(ctx context.Context, org identity.OrgID, before time.Time) error {
	for moved := archiveBatch; moved == archiveBatch; {
		err := s.Update(ctx, org, func(ctx context.Context, tx *Tx) error {
			// Whoever has the address locked is working with its bindings, so those wait for the
			// next time.
			tag, err := tx.Exec(ctx, `
				WITH old AS (
					SELECT b.binding_id FROM bindings b
					JOIN addresses a ON a.org_id = b.org_id AND a.address_space_id = b.address_space_id AND a.ip = b.ip
					WHERE b.org_id = $1 AND b.closed_at IS NOT NULL AND b.relevant_until < $2
						AND (b.close_reason IN ('contested', 'merged') OR EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = b.org_id
							AND o.address_space_id = b.address_space_id AND o.ip = b.ip AND o.closed_at IS NOT NULL
							AND o.close_reason NOT IN ('contested', 'merged')
							AND (o.closed_at > b.closed_at OR (o.closed_at = b.closed_at AND o.binding_id COLLATE "C" < b.binding_id COLLATE "C"))))
						AND (b.device_id IS NULL OR b.close_reason = 'contested' OR EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = b.org_id
							AND o.device_id = b.device_id AND o.address_space_id = b.address_space_id AND family(o.ip) = family(b.ip)
							AND o.closed_at IS NOT NULL AND o.close_reason <> 'contested'
							AND (o.last_held > b.last_held OR (o.last_held = b.last_held AND o.binding_id COLLATE "C" < b.binding_id COLLATE "C"))))
					ORDER BY b.relevant_until LIMIT $3
					FOR UPDATE OF a SKIP LOCKED),
				gone AS (DELETE FROM bindings b USING old WHERE b.org_id = $1 AND b.binding_id = old.binding_id RETURNING b.*)
				INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at,
					close_reason, last_observed, last_confirmed_alive, sources, lookups)
				SELECT org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at,
					close_reason, last_observed, last_confirmed_alive, sources, lookups FROM gone
				ON CONFLICT DO NOTHING`, org, before, archiveBatch)
			if err != nil {
				return fmt.Errorf("inventory: archiving bindings: %w", err)
			}
			moved = int(tag.RowsAffected())
			return nil
		})
		if err != nil {
			return err
		}
	}
	for _, sql := range []string{
		`DELETE FROM arp_sweeps s WHERE org_id = $1 AND started_at < $2 AND (
			SELECT count(*) FROM arp_sweeps n
			WHERE n.org_id = $1 AND n.range_id = s.range_id
				AND (n.started_at > s.started_at OR (n.started_at = s.started_at AND n.snapshot_id > s.snapshot_id))
		) >= 3`,
		`DELETE FROM arp_coverage WHERE org_id = $1 AND covered_until < $2
			AND NOT (ended_silent AND EXISTS (SELECT 1 FROM infrastructure_devices d
				JOIN infrastructure_snmp sn USING (org_id, infrastructure_device_id)
				WHERE d.org_id = arp_coverage.org_id AND d.address_space_id = arp_coverage.address_space_id
					AND d.address <<= arp_coverage.cidr AND NOT (d.address <<= ANY (arp_coverage.skipped))
					AND sn.contest_held_at IS NOT NULL AND arp_coverage.covered_until >= sn.contest_held_at))`,
	} {
		if _, err := s.pool.Exec(ctx, sql, org, before); err != nil {
			return fmt.Errorf("inventory: forgetting old sweeps: %w", err)
		}
	}
	return nil
}
