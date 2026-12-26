package deletion

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Rules say how long a device stays after it was last seen.
type Rules struct {
	// Kept is for most of them. It's how long history is kept, so that nothing is left that a device could come back with.
	Kept time.Duration
	// Randomized is for those that make up their MAC address.
	Randomized time.Duration
}

// DefaultRandomized is how long a device that makes up its MAC address stays after it was last seen, unless the settings say
// otherwise.
const DefaultRandomized = 450 * 24 * time.Hour

// DefaultKept is the same for the others.
const DefaultKept = 800 * 24 * time.Hour

// Report is what would go. Nothing has been deleted.
type Report struct {
	// At is the time that it's for.
	At time.Time
	// Devices would go, the one that nobody has seen for longest first.
	Devices []Device
	// Meant are as old, and stay because people have done something with them. Alerted stay because of an alert.
	Meant, Alerted int
	// Stores has the number of rows in each table that go or change with them.
	Stores []Rows
}

// Device is one that would go.
type Device struct {
	ID         string
	LastSeen   time.Time
	Randomized bool
}

// Rows are how many there are in a table.
type Rows struct {
	Store
	Rows int64
}

// old finds the devices that nobody has seen for long enough. $1 is the organization, $2 the time, $3 and $4 are how long
// devices stay, and $5 says that it's about a time to come: by then, all of those are hidden.
//
// Devices that became a part of another one go with that. A device is never deleted before it's hidden, whatever the rules
// say: lists would still have it, or had it until a week ago. And only days count on which somebody was watching.
const old = candidates + byAge

const candidates = `SELECT d.device_id, d.last_seen, d.randomized, is_kept(d.org_id, d.device_id) AS meant,
		is_alerted(d.org_id, d.device_id, $2::timestamptz) AS alerted
	FROM devices d
		CROSS JOIN LATERAL (SELECT CASE WHEN d.randomized THEN least($3::interval, $4::interval) ELSE $3::interval END AS long) x
	WHERE d.org_id = $1 AND (d.status = 'retired' AND ($5 OR d.status_at < $2::timestamptz - interval '7 days') OR $5 AND d.status IN ('active', 'stale', 'provisional'))
		AND d.last_seen < $2::timestamptz - x.long AND d.unwatched_by = '{}'
		AND watched_since(d.org_id, d.site_id, d.last_seen, d.device_id) + CASE WHEN $5 THEN extract(day FROM $2::timestamptz - now()) ELSE 0 END >= extract(epoch FROM x.long) / 86400`

const byAge = ` ORDER BY d.last_seen, d.device_id`

// Look says what would go at a time, and changes nothing. For a time to come it's as if nobody saw any device again
// until then, so it says what the rules would do with what's there now.
//
// It reads whole tables. Give it a transaction of its own that's read only, with a limit on how long it may take.
func Look(ctx context.Context, tx pgx.Tx, org string, at, now time.Time, rules Rules) (*Report, error) {
	if rules.Kept <= 0 || rules.Randomized <= 0 {
		return nil, fmt.Errorf("deletion: devices have to stay for some time, and not for %s and %s", rules.Kept, rules.Randomized)
	}
	r := &Report{At: at}
	rows, _ := tx.Query(ctx, old, org, at, rules.Kept, rules.Randomized, at.After(now))
	var ids []string
	var d Device
	var meant, alerted bool
	if _, err := pgx.ForEachRow(rows, []any{&d.ID, &d.LastSeen, &d.Randomized, &meant, &alerted}, func() error {
		switch {
		case meant:
			r.Meant++
		case alerted:
			r.Alerted++
		default:
			r.Devices, ids = append(r.Devices, d), append(ids, d.ID)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("deletion: finding old devices: %w", err)
	}
	if len(ids) == 0 {
		return r, nil
	}
	var err error
	r.Stores, err = Count(ctx, tx, org, ids)
	return r, err
}

// Count says how many rows go or change with these devices, and leaves out the tables that have none.
func Count(ctx context.Context, tx pgx.Tx, org string, ids []string) ([]Rows, error) {
	sql, stores := counting()
	counts := make([]int64, len(stores))
	into := make([]any, len(stores))
	for i := range counts {
		into[i] = &counts[i]
	}
	if err := tx.QueryRow(ctx, sql, org, ids).Scan(into...); err != nil {
		return nil, fmt.Errorf("deletion: counting what's about them: %w", err)
	}
	var out []Rows
	for i, s := range stores {
		if counts[i] > 0 {
			out = append(out, Rows{s, counts[i]})
		}
	}
	return out, nil
}

// counting is one query that counts the rows in each store that go or change.
func counting() (sql string, stores []Store) {
	var b strings.Builder
	b.WriteString("WITH " + relations + "\nSELECT ")
	for _, s := range Stores {
		if s.Of == "" {
			continue
		}
		if len(stores) > 0 {
			b.WriteString(",\n\t")
		}
		b.WriteString("(SELECT count(*) FROM " + s.Table + " t WHERE t.org_id = $1 AND " + s.Of + ")")
		stores = append(stores, s)
	}
	return b.String(), stores
}
