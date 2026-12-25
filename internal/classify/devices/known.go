package devices

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
)

// strong is how sure one reason by itself has to be, for a device to be known to be something. Two guesses add up to more
// than that, and are still guesses: small boxes that are made into something else look like a computer in two or three ways.
const strong = 0.85

// KnownToBe says whether a device is one of these types for certain: a person said so, or the rules say it without
// "probably", and one of the reasons is strong by itself. One whose type is unknown or guessed isn't. Computers and servers
// are both classify.General.
func KnownToBe(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, org, device string, types ...string) (is bool, err error) {
	err = q.QueryRow(ctx, `SELECT type = ANY ($3) AND (chosen OR confidence >= $4::real AND EXISTS (SELECT 1 FROM jsonb_array_elements(reasons) r
			WHERE r ->> 'type' = type AND NOT coalesce((r ->> 'overruled')::boolean, false) AND (r ->> 'strength')::real >= $5::real))
		FROM device_types_now WHERE org_id = $1 AND device_id = $2 AND type IS NOT NULL`,
		org, device, types, classify.Certainly, strong).Scan(&is)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return is, err
}
