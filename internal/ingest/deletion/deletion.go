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
// devices stay, and $5 says that it's about a time to come: by then, all of those are hidden. $6 leaves out those that are held.
//
// Devices that became a part of another one go with that. A device is never deleted before it's hidden, whatever the rules
// say: lists would still have it, or had it until a week ago. And only days count on which somebody was watching.
const old = counted + kept + `SELECT x.device_id, x.last_seen, x.randomized, ` + whetherKept + ` FROM (` + candidates + `) x WHERE NOT ($6 AND x.held)` + byAge

// whetherKept says for a candidate x whether it stays because people have done something with it, or because of an alert.
const whetherKept = `is_kept($1, x.device_id) OR coalesce(x.until > $2::timestamptz, false) AS meant, is_alerted($1, x.device_id, $2::timestamptz) AS alerted`

// held is for one that nobody would see now if it were back: nobody has looked at its network since yesterday, or an eye there isn't heard, and a
// sighting may still be on its way.
const candidates = `SELECT d.device_id, d.last_seen, d.randomized, kept.until,
		NOT watched.lately OR d.site_id = ANY (ARRAY(SELECT e.site_id FROM silent_eyes($1, now()) e)) AS held
	FROM devices d LEFT JOIN kept USING (device_id)
		CROSS JOIN LATERAL (SELECT CASE WHEN d.randomized THEN least($3::interval, $4::interval) ELSE $3::interval END AS long) x` + watched + `
	WHERE d.org_id = $1 AND (d.status = 'retired' AND ($5 OR d.status_at < $2::timestamptz - interval '7 days') OR $5 AND d.status IN ('active', 'stale', 'provisional'))
		AND d.last_seen < $2::timestamptz - x.long AND d.unwatched_by = '{}'
		AND watched.days + CASE WHEN $5 THEN extract(day FROM $2::timestamptz - now()) ELSE 0 END >= extract(epoch FROM x.long) / 86400`

const byAge = ` ORDER BY x.last_seen, x.device_id`

// counted and watched are what the functions watched_since and watched_lately say, for many devices d at once. Those go through all days
// again for each. They're asked once more when a device is deleted. kept has until when some stay though nobody has seen them.
const (
	counted = `WITH counted AS MATERIALIZED (SELECT * FROM counted_days($1))`
	kept    = `, kept AS MATERIALIZED (SELECT s.device_id, max(s.until) AS until FROM device_stays s WHERE s.org_id = $1 AND s.until > least(now(), $2::timestamptz) GROUP BY 1) `
	watched = `
		CROSS JOIN LATERAL (SELECT ARRAY(SELECT l.infrastructure_device_id FROM device_macs m JOIN locations l USING (org_id, mac)
			WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND l.last_seen >= d.last_seen
				AND NOT EXISTS (SELECT FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.device_id <> d.device_id)) AS ids) switches
		LEFT JOIN LATERAL (SELECT b.address_space_id AS space, b.ip FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id
			ORDER BY b.last_held DESC NULLS LAST, b.binding_id LIMIT 1) address ON true
		CROSS JOIN LATERAL (SELECT CASE WHEN d.site_id IS NOT NULL AND (address.ip IS NOT NULL OR switches.ids <> '{}') THEN coalesce(bit_count(substring(bit_or(c.days)
				FROM 1 FOR greatest((now() AT TIME ZONE 'UTC')::date - (d.last_seen AT TIME ZONE 'UTC')::date, 0))), 0) END AS days,
				coalesce(bit_count(substring(bit_or(c.days) FROM 1 FOR 2)), 0) > 0 AS lately
			FROM counted c WHERE c.site_id = d.site_id AND (c.address_space_id = address.space AND address.ip <<= c.network AND NOT (address.ip <<= ANY (c.skipped)) OR c.switch_id = ANY (switches.ids))) watched`
)

// soon reports whether a time is so near that those that are held won't go by then. By one further off, somebody will be looking there
// again.
func soon(at, now time.Time) bool { return at.Sub(now) <= Notice }

// Look says what would go at a time, and changes nothing. For a time to come it's as if nobody saw any device again
// until then, so it says what the rules would do with what's there now.
//
// It reads whole tables. Give it a transaction of its own that's read only, with a limit on how long it may take.
func Look(ctx context.Context, tx pgx.Tx, org string, at, now time.Time, rules Rules) (*Report, error) {
	if rules.Kept <= 0 || rules.Randomized <= 0 {
		return nil, fmt.Errorf("deletion: devices have to stay for some time, and not for %s and %s", rules.Kept, rules.Randomized)
	}
	r := &Report{At: at}
	rows, _ := tx.Query(ctx, old, org, at, rules.Kept, rules.Randomized, at.After(now), soon(at, now))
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
