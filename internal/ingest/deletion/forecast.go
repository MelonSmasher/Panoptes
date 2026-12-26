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
	// Held are as old, and wait because nobody is looking at their network now. For a time that's further off, there are none.
	Held []string
	// Known are as old, and only stay because something still knows them: see device_stays. That ends some day.
	Known []string
	// Alerted are as old, and stay because of an alert. That ends too.
	Alerted []string
	// Meant is how many others are as old, and stay.
	Meant int
}

// Foresee says which devices would be gone by a time, if old ones were deleted by themselves. It goes by those that aren't here
// now, as if none of them came back: with those that are here, everything would be gone at some time, and that says nothing. It
// changes nothing. If more would go than one run can delete, all of them are counted: the next runs are an hour apart.
func Foresee(ctx context.Context, tx pgx.Tx, org string, at, now time.Time, rules Rules) (*Outlook, error) {
	o := &Outlook{At: at}
	// Filter before ordering so active devices never need a watched-day or alert check.
	rows, _ := tx.Query(ctx, counted+kept+`SELECT x.device_id, $6 AND x.held, is_kept($1, x.device_id), coalesce(x.until > $2::timestamptz, false), is_alerted($1, x.device_id, $2::timestamptz),
		EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = ANY (device_parts($1, x.device_id)))
		OR EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.switch_device_id = ANY (device_parts($1, x.device_id)))
		FROM (`+candidates+` AND d.status IN ('stale', 'retired')) x`+byAge, org, at, rules.Kept, rules.Randomized, at.After(now), soon(at, now))
	var id string
	var held, meant, known, alerted, inUse bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &held, &meant, &known, &alerted, &inUse}, func() error {
		switch {
		case meant || inUse:
			o.Meant++
		case alerted:
			o.Alerted = append(o.Alerted, id)
		case known:
			o.Known = append(o.Known, id)
		case held:
			o.Held = append(o.Held, id)
		default:
			o.Goes = append(o.Goes, id)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("deletion: foreseeing which devices go: %w", err)
	}
	return o, nil
}
