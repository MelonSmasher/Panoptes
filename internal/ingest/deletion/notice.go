package deletion

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// Notice is how long before old devices go people are told.
	Notice = 7 * 24 * time.Hour
	// forgotten is after how long without any deletion people are told again before the next one.
	forgotten = 30 * 24 * time.Hour
	// every is how often there's a run, with room for one that's a little early.
	every = 55 * time.Minute
	// RunFor is how long one run can take. Whatever is left goes in the next one: other things wait for it meanwhile.
	RunFor = time.Minute
	// ChooseFor is how long it can take to find those that go, or to count them.
	ChooseFor = 30 * time.Second
)

// State is what's known of the deletion by age in an organization.
type State struct {
	// Announced is when people were told. Nil: they have to be, before anything goes.
	Announced *time.Time
	// Ran is when the last run was, and Deleted how many it deleted.
	Ran     *time.Time
	Deleted int
	// Total is how many have gone by age, and Last when the last one did.
	Total int64
	Last  *time.Time
	// Told is when people were told last of some that an earlier notice couldn't count.
	Told *time.Time
}

// StateOf reads it.
func StateOf(ctx context.Context, q db.Querier, org string) (s State, err error) {
	if err := q.QueryRow(ctx, `SELECT s.announced_at, s.ran_at, coalesce(s.ran_deleted, 0), g.n, g.last, (SELECT max(h.told_at) FROM deletion_held h WHERE h.org_id = $1)
		FROM (SELECT count(*) AS n, max(deleted_at) AS last FROM deleted_devices WHERE org_id = $1 AND how = 'age' AND part_of IS NULL) g
			LEFT JOIN deletion_state s ON s.org_id = $1`, org).Scan(&s.Announced, &s.Ran, &s.Deleted, &s.Total, &s.Last, &s.Told); err != nil {
		return State{}, fmt.Errorf("deletion: what people were told: %w", err)
	}
	return s, nil
}

// From returns from when on old devices can go, because people were told a week before. ok is false if they have to be told first: they never
// were, or nothing has gone for so long that nobody thinks of it any more. That's also so if the clock has jumped.
func (s State) From(now time.Time) (from time.Time, ok bool) {
	if s.Announced == nil || s.Announced.After(now) {
		return time.Time{}, false
	}
	from = s.Announced.Add(Notice)
	lately := from
	if s.Last != nil && s.Last.After(lately) && !s.Last.After(now) {
		lately = *s.Last
	}
	if s.Told != nil && !s.Told.After(now) && s.Told.Add(Notice).After(lately) {
		lately = s.Told.Add(Notice)
	}
	return from, now.Sub(lately) < forgotten
}

// Due reports whether it's time for a run.
func (s State) Due(now time.Time) bool {
	from, ok := s.From(now)
	return ok && !now.Before(from) && (s.Ran == nil || s.Ran.After(now) || now.Sub(*s.Ran) >= every)
}

// LockRules holds the switch while a message is being written. The settings may have changed since the forecast.
func LockRules(ctx context.Context, tx pgx.Tx, org string) (Rules, bool, error) {
	var kept, randomized int
	err := tx.QueryRow(ctx, `SELECT kept_days, randomized_days FROM deletion_settings WHERE org_id = $1 AND by_age FOR SHARE`, org).Scan(&kept, &randomized)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rules{}, false, nil
	}
	if err != nil {
		return Rules{}, false, fmt.Errorf("deletion: holding the settings: %w", err)
	}
	return Rules{Kept: time.Duration(kept) * 24 * time.Hour, Randomized: time.Duration(randomized) * 24 * time.Hour}, true, nil
}

// HoldNotice checks that this run's notice still holds, and keeps it until this device is done. Turning deletion
// back on or shortening the wait clears the notice, even if a run already has its list of devices.
func HoldNotice(ctx context.Context, tx pgx.Tx, org string, announced *time.Time) (bool, error) {
	tag, err := tx.Exec(ctx, `SELECT FROM deletion_state WHERE org_id = $1 AND announced_at = $2 FOR SHARE`, org, announced)
	if err != nil {
		return false, fmt.Errorf("deletion: holding the notice: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// WouldReach reports whether anybody would get a notice. It has no site, so it goes to the enabled channels that hear of silent eyes at all
// sites, as the page says.
func WouldReach(ctx context.Context, q db.Querier, org string) (heard bool, err error) {
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM notification_subscriptions s JOIN notification_channels c USING (org_id, channel_id)
		WHERE s.org_id = $1 AND s.trigger = 'eye_offline' AND s.all_sites AND c.enabled AND c.deleted_at IS NULL)`, org).Scan(&heard); err != nil {
		return false, fmt.Errorf("deletion: who would be told: %w", err)
	}
	return heard, nil
}

// Unannounced returns the devices that a notice couldn't count, and none has since.
func Unannounced(ctx context.Context, q db.Querier, org string, now time.Time) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT device_id FROM deletion_held WHERE org_id = $1 AND (told_at IS NULL OR told_at > $2) ORDER BY device_id COLLATE "C"`, org, now)
	if err != nil {
		return nil, fmt.Errorf("deletion: whom no notice has counted: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("deletion: whom no notice has counted: %w", err)
	}
	return ids, nil
}

// NoteStaying notes down those that would go within a week if something didn't still know them, or if there weren't an alert about them. Once that's
// over, nobody will have heard of them, so they wait for a notice of their own.
func NoteStaying(ctx context.Context, q db.Querier, org string, now time.Time, rules Rules) error {
	if _, err := q.Exec(ctx, counted+kept+`INSERT INTO deletion_held (org_id, device_id) SELECT $1, x.device_id FROM (`+candidates+`
			AND d.status IN ('stale', 'retired')) x WHERE (x.until > $6::timestamptz OR is_alerted($1, x.device_id, $6::timestamptz)) AND NOT is_kept($1, x.device_id) ON CONFLICT DO NOTHING`,
		org, now.Add(Notice), rules.Kept, rules.Randomized, true, now); err != nil {
		return fmt.Errorf("deletion: noting who stays for now: %w", err)
	}
	return nil
}

// AnnounceHeld notes that a notice counts them now, so they have a week from now on.
func AnnounceHeld(ctx context.Context, tx pgx.Tx, org string, devices []string, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE deletion_held SET told_at = $3 WHERE org_id = $1 AND device_id = ANY ($2)`, org, devices, now); err != nil {
		return fmt.Errorf("deletion: noting what people were told: %w", err)
	}
	return nil
}

// Announce notes that people are told now, and whom the notice couldn't count: those wait for one of their own.
func Announce(ctx context.Context, tx pgx.Tx, org string, now time.Time, held []string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO deletion_state (org_id, announced_at) VALUES ($1, $2) ON CONFLICT (org_id) DO UPDATE SET announced_at = EXCLUDED.announced_at`, org, now); err != nil {
		return fmt.Errorf("deletion: noting what people were told: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM deletion_held WHERE org_id = $1`, org); err != nil {
		return fmt.Errorf("deletion: noting who waits: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deletion_held (org_id, device_id) SELECT $1, unnest($2::text[])`, org, held); err != nil {
		return fmt.Errorf("deletion: noting who waits: %w", err)
	}
	return nil
}

// Ran notes that there was a run.
func Ran(ctx context.Context, q db.Querier, org string, now time.Time, deleted int) error {
	if _, err := q.Exec(ctx, `INSERT INTO deletion_state (org_id, ran_at, ran_deleted) VALUES ($1, $2, $3) ON CONFLICT (org_id) DO UPDATE SET ran_at = EXCLUDED.ran_at, ran_deleted = EXCLUDED.ran_deleted`, org, now, deleted); err != nil {
		return fmt.Errorf("deletion: noting a run: %w", err)
	}
	return nil
}

// Day is how many old devices went on a day, in UTC.
type Day struct {
	Day     time.Time
	Devices int64
}

// Untold returns the days that are over and on which old devices went, if people weren't told yet, and notes that they are now.
func Untold(ctx context.Context, tx pgx.Tx, org string, now time.Time) ([]Day, error) {
	rows, _ := tx.Query(ctx, `SELECT (x.deleted_at AT TIME ZONE 'UTC')::date AS day, count(*) FROM deleted_devices x LEFT JOIN deletion_state s ON s.org_id = x.org_id
		WHERE x.org_id = $1 AND x.how = 'age' AND x.part_of IS NULL AND x.deleted_at < date_trunc('day', $2::timestamptz, 'UTC')
			AND (s.told_until IS NULL OR x.deleted_at >= (s.told_until + 1)::timestamp AT TIME ZONE 'UTC') GROUP BY 1 ORDER BY 1`, org, now)
	days, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Day])
	if err != nil {
		return nil, fmt.Errorf("deletion: how many went on a day: %w", err)
	}
	if len(days) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deletion_state (org_id, told_until) VALUES ($1, $2) ON CONFLICT (org_id) DO UPDATE SET told_until = EXCLUDED.told_until`, org, days[len(days)-1].Day); err != nil {
		return nil, fmt.Errorf("deletion: noting what people were told: %w", err)
	}
	return days, nil
}

// First returns when the first of the devices that aren't here now can go, or a certain one, if nobody sees it until then and all eyes
// go on watching. Nil: none can. It doesn't know whether deleting is turned on, nor what people were told.
func First(ctx context.Context, q db.Querier, org, device string, now time.Time, rules Rules) (*time.Time, error) {
	var at *time.Time
	// Where nobody knows which network a device was in, no day counts, and it stays. Whether people want one is only asked of the
	// next one in line until the answer is no, since that takes the longest.
	err := q.QueryRow(ctx, counted+kept+`SELECT d.at FROM (SELECT d.org_id, d.device_id, greatest($2::timestamptz, d.last_seen + x.long,
				CASE WHEN d.status = 'retired' THEN d.status_at + interval '7 days' END, kept.until,
				(SELECT coalesce(h.told_at, $2::timestamptz) + interval '7 days' FROM deletion_held h WHERE h.org_id = d.org_id AND h.device_id = d.device_id),
				$2::timestamptz + (extract(epoch FROM x.long) / 86400 - watched.days) * interval '1 day') AS at
			FROM devices d LEFT JOIN kept USING (device_id) CROSS JOIN LATERAL (SELECT CASE WHEN d.randomized THEN least($3::interval, $4::interval) ELSE $3::interval END AS long) x`+watched+`
			WHERE d.org_id = $1 AND d.status IN ('stale', 'retired') AND ($5 = '' OR d.device_id = $5) AND d.unwatched_by = '{}' AND watched.days IS NOT NULL
			ORDER BY at OFFSET 0) d
		WHERE NOT is_kept(d.org_id, d.device_id) AND NOT is_alerted(d.org_id, d.device_id, d.at) AND NOT `+usedAsGear+` LIMIT 1`, org, now, rules.Kept, rules.Randomized, device).Scan(&at)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("deletion: when the first devices go: %w", err)
	}
	return at, nil
}

// usedAsGear says whether a device d, or a part of it, is in the settings or has others plugged in.
const usedAsGear = `(EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = d.org_id AND i.device_id = ANY (device_parts(d.org_id, d.device_id)))
	OR EXISTS (SELECT 1 FROM locations l WHERE l.org_id = d.org_id AND l.switch_device_id = ANY (device_parts(d.org_id, d.device_id))))`

// WatchedFrom returns the first day that counts anywhere, or nil if none does yet.
func WatchedFrom(ctx context.Context, q db.Querier, org string) (day *time.Time, err error) {
	if err := q.QueryRow(ctx, `SELECT min(w.day) FROM watched_days w WHERE w.org_id = $1 AND bit_count(w.hours::bit(24)) >= 6
		AND EXISTS (SELECT 1 FROM network_watches n WHERE n.org_id = w.org_id AND n.site_id = w.site_id AND n.day = w.day)`, org).Scan(&day); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("deletion: since when days count: %w", err)
	}
	return day, nil
}

// Paused is an eye that isn't heard, with a site that it looks at. As long as it isn't, nothing goes there.
type Paused struct {
	Site, SiteName, Eye, EyeName string
	// Since is when it was heard last. Nil: it never was.
	Since *time.Time
}

// PausedBy returns those eyes.
func PausedBy(ctx context.Context, q db.Querier, org string, now time.Time) ([]Paused, error) {
	rows, err := q.Query(ctx, `SELECT s.site_id, s.name, e.eye_id, e.name, x.heard_until FROM silent_eyes($1, $2) x
		JOIN eyes e ON e.org_id = $1 AND e.eye_id = x.eye_id JOIN sites s ON s.org_id = $1 AND s.site_id = x.site_id
		WHERE NOT coalesce(x.heard_until > $2::timestamptz - interval '1 hour' AND x.heard_until <= $2::timestamptz + interval '1 minute', false) -- one that's just back is heard
		ORDER BY lower(s.name), lower(e.name), e.eye_id`, org, now)
	if err != nil {
		return nil, fmt.Errorf("deletion: looking for silent eyes: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Paused])
	if err != nil {
		return nil, fmt.Errorf("deletion: looking for silent eyes: %w", err)
	}
	return out, nil
}
