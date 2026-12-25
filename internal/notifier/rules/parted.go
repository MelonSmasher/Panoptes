package rules

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Parted is for a device that a user split off from another one, or that they got back from a merge. What the
// alert rules have found on it was the other one's, so nobody is told again. What isn't there is forgotten in
// time, like anything that a rule doesn't find any more.
func Parted(ctx context.Context, tx pgx.Tx, orgID, from, to string) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO alert_rule_matches (org_id, rule_id, device_id, place, told_at, gone_at)
		SELECT m.org_id, m.rule_id, $3, m.place, max(m.told_at), CASE WHEN bool_and(m.gone_at IS NOT NULL) THEN max(m.gone_at) END FROM alert_rule_matches m
		WHERE m.org_id = $1 AND m.device_id = $2 GROUP BY 1, 2, 4 ORDER BY 2, 4
		ON CONFLICT DO NOTHING`, orgID, from, to); err != nil {
		return fmt.Errorf("copying what alert rules have found: %w", err)
	}
	return nil
}
