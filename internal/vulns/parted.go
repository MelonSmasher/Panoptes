package vulns

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Parted is for a device that a user split off from another one, or that they got back from a merge. People have
// heard of its vulnerabilities as the other one's, so none of them is news. Everything else follows from its
// services: see package results. It comes after that.
//
// What somebody has suppressed since a time, or at all if that's zero, was about both. So it also counts for the
// services that have gone along, and for what the device runs itself: nobody knows yet which of the two that is.
func Parted(ctx context.Context, tx pgx.Tx, org identity.OrgID, from, to identity.DeviceID, since time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev, told_possible, epss_high)
		SELECT org_id, $3, cve_id, first_seen, told_new, told_kev, told_possible, epss_high FROM vuln_device_cves WHERE org_id = $1 AND device_id = $2 ORDER BY cve_id
		ON CONFLICT DO NOTHING`, org, from, to); err != nil {
		return fmt.Errorf("vulns: copying what people know of device %s: %w", from, err)
	}
	// What both were last known to run has just been divided, or was only the other one's as long as they were merged. If neither has had
	// an address lately, nothing else says that there's something to do.
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_queue AS q (org_id, device_id, rematch, baseline)
		SELECT $1, d.device_id, true, true FROM devices d WHERE d.org_id = $1 AND d.device_id IN ($2, $3)
			AND (EXISTS (SELECT 1 FROM device_last_scans l WHERE l.org_id = $1 AND l.device_id = d.device_id)
				OR EXISTS (SELECT 1 FROM vuln_device_matches m WHERE m.org_id = $1 AND m.device_id = d.device_id)) ORDER BY 1, 2
		`+again, org, from, to); err != nil {
		return fmt.Errorf("vulns: having devices %s and %s compared again: %w", from, to, err)
	}
	rows, _ := tx.Query(ctx, `SELECT cve_id, port, reason, note, created_by, created_at, expires_at FROM vuln_suppressions s WHERE org_id = $1 AND device_id = $2 AND ended_at IS NULL AND created_at >= $4
			AND (EXISTS (SELECT 1 FROM active_services a WHERE a.org_id = $1 AND a.device_id = $3 AND (s.port IS NULL OR a.port = s.port)
				AND EXISTS (SELECT 1 FROM vuln_matches m WHERE m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port) = (a.address_space_id, a.ip, a.transport, a.port) AND m.cve_id = s.cve_id))
				OR EXISTS (SELECT 1 FROM device_last_services l WHERE l.org_id = $1 AND l.device_id = $3 AND (s.port IS NULL OR l.port = s.port)
					AND EXISTS (SELECT 1 FROM vuln_device_matches m WHERE m.org_id = $1 AND m.device_id = $2
						AND m.subject_key = l.address_space_id || ' ' || host(l.ip) || ' ' || l.transport || ' ' || l.port AND m.cve_id = s.cve_id))
				OR s.port IS NULL AND EXISTS (SELECT 1 FROM vuln_device_matches m WHERE m.org_id = $1 AND m.device_id = $2 AND m.kind = 'system' AND m.cve_id = s.cve_id))
		ORDER BY suppression_id`, org, from, to, since)
	type suppressed struct {
		cve, reason, note, by string
		port                  *int
		at                    time.Time
		until                 *time.Time
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s suppressed, err error) {
		return s, row.Scan(&s.cve, &s.port, &s.reason, &s.note, &s.by, &s.at, &s.until)
	})
	if err != nil {
		return fmt.Errorf("vulns: reading what was suppressed for device %s: %w", from, err)
	}
	for _, s := range list {
		if _, err := tx.Exec(ctx, `INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, note, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING`, org, db.NewID(), to, s.cve, s.port, s.reason, s.note, s.by, s.at, s.until); err != nil {
			return fmt.Errorf("vulns: suppressing %s for device %s too: %w", s.cve, to, err)
		}
	}
	return nil
}
