package deletion

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Outlook is what would be gone by some time.
type Outlook struct {
	At time.Time
	// Goes are the IDs of the devices, those first that nobody has seen for longest.
	Goes []string
	// Meant and Alerted are how many are as old, and stay.
	Meant, Alerted int
}

// Foresee says which devices would be gone by a time, if old ones were deleted by themselves. It goes by those that aren't here
// now, as if none of them came back: with those that are here, everything would be gone at some time, and that says nothing. It
// changes nothing.
func Foresee(ctx context.Context, tx pgx.Tx, org string, at, now time.Time, rules Rules) (*Outlook, error) {
	o := &Outlook{At: at}
	// Filter before ordering so active devices never need a watched-day or alert check.
	rows, _ := tx.Query(ctx, `SELECT x.device_id, x.meant, x.alerted,
		EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = ANY (device_parts($1, x.device_id)))
		OR EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.switch_device_id = ANY (device_parts($1, x.device_id)))
		FROM (`+candidates+` AND d.status IN ('stale', 'retired')) x ORDER BY x.last_seen, x.device_id`, org, at, rules.Kept, rules.Randomized, at.After(now))
	var id string
	var meant, alerted, inUse bool
	attempts := 0
	if _, err := pgx.ForEachRow(rows, []any{&id, &meant, &alerted, &inUse}, func() error {
		// Old limits orders before delete_device checks the whole merged device for network use.
		// Later forecasts cover multiple runs.
		if !meant && !alerted {
			attempts++
			if !at.After(now) && attempts > BatchLimit {
				return nil
			}
		}
		switch {
		case meant || inUse:
			o.Meant++
		case alerted:
			o.Alerted++
		default:
			o.Goes = append(o.Goes, id)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("deletion: foreseeing which devices go: %w", err)
	}
	return o, nil
}
