package deletion

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// RulesOf returns how long an organization keeps its devices, and whether they're deleted by themselves after that. If it
// hasn't set anything, they aren't, and the rules are the ones that it would begin with.
func RulesOf(ctx context.Context, q db.Querier, org string) (r Rules, on bool, err error) {
	var kept, randomized int
	rows, err := q.Query(ctx, `SELECT kept_days, randomized_days, by_age FROM deletion_settings WHERE org_id = $1`, org)
	if err != nil {
		return Rules{}, false, fmt.Errorf("deletion: %w", err)
	}
	_, err = pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (struct{}, error) { return struct{}{}, row.Scan(&kept, &randomized, &on) })
	if errors.Is(err, pgx.ErrNoRows) {
		return Rules{Kept: DefaultKept, Randomized: DefaultRandomized}, false, nil
	}
	if err != nil {
		return Rules{}, false, fmt.Errorf("deletion: %w", err)
	}
	return Rules{Kept: time.Duration(kept) * 24 * time.Hour, Randomized: time.Duration(randomized) * 24 * time.Hour}, on, nil
}

// Allowed returns whether devices are deleted by themselves in an organization, and whether its administrators can delete them.
func Allowed(ctx context.Context, q db.Querier, org string) (byAge, byHand bool, err error) {
	if err := q.QueryRow(ctx, `SELECT coalesce(bool_or(by_age), false), coalesce(bool_or(by_hand), false) FROM deletion_settings WHERE org_id = $1`, org).Scan(&byAge, &byHand); err != nil {
		return false, false, fmt.Errorf("deletion: %w", err)
	}
	return byAge, byHand, nil
}

// BatchLimit is how many orders one automatic run can try, including refusals.
const BatchLimit = 500

// Old returns devices that nobody has seen for as long as the organization keeps them, at most so many, the longest ago
// first. Each is looked at again when it's deleted.
func Old(ctx context.Context, q db.Querier, org string, now time.Time, limit int) ([]Order, error) {
	r, on, err := RulesOf(ctx, q, org)
	if err != nil || !on {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT device_id FROM (`+old+`) x WHERE NOT meant AND NOT alerted LIMIT $6`, org, now, r.Kept, r.Randomized, false, limit)
	if err != nil {
		return nil, fmt.Errorf("deletion: finding old devices: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Order, error) {
		o := Order{Org: org, How: ByAge}
		return o, row.Scan(&o.Device)
	})
	if err != nil {
		return nil, fmt.Errorf("deletion: finding old devices: %w", err)
	}
	return out, nil
}
