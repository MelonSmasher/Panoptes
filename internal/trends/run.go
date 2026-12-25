package trends

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
)

const (
	// DefaultEvery is how often today is counted, and MinEvery the least that's allowed.
	DefaultEvery, MinEvery = time.Hour, time.Minute
	// DefaultKept is how long the numbers stay.
	DefaultKept = 2 * 366 * 24 * time.Hour

	// A day is counted for the last time once it's been over for settle, and every eye that's online has
	// told of the next one. If that's not until late, the day stays the way it is: by then, too much
	// else has changed.
	settle, late = 5 * time.Minute, 2 * time.Hour

	// lookBack is for how many days evidence can still arrive that changes their numbers. Together with
	// goneAfter, it has to be shorter than ingest keeps device_days, by a day.
	lookBack = 6

	tick      = time.Minute
	countTime = 5 * time.Minute

	// runLock is the advisory lock that lets one process at a time count.
	runLock int64 = 0x70616e6f_00000801
)

// Counter counts every organization's days.
type Counter struct {
	Pool *pgxpool.Pool
	// Search is for the tracked searches. Without it, they have no numbers.
	Search *opensearch.Client
	// Index is what to search. Default indexer.Alias.
	Index string
	Log   *slog.Logger
	// Every is how often today is counted. Default DefaultEvery.
	Every time.Duration
	// Kept is how long the numbers stay. Default DefaultKept.
	Kept time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time

	// told is what the index still has to show of yesterday, by organization.
	told map[string]*told
}

func (c *Counter) now() time.Time {
	if c.Now == nil {
		return time.Now().UTC()
	}
	return c.Now().UTC()
}

// Run counts whenever it's time, until ctx is cancelled. It rides out failures of Postgres and of
// the index. Only one process at a time does anything.
func (c *Counter) Run(ctx context.Context) error {
	last := ""
	for {
		err := db.Alone(ctx, c.Pool, runLock, c.Look)
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case err == nil:
			last = ""
		case err.Error() != last:
			last = err.Error()
			c.Log.WarnContext(ctx, "couldn't count everything for the trends; trying again", "error", err)
		}
		t := time.NewTimer(tick)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// Look counts what's due in every organization. What fails in one doesn't stop the others.
func (c *Counter) Look(ctx context.Context) error {
	rows, _ := c.Pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY org_id`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("trends: listing the organizations: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		now := c.now()
		heard, err := c.heard(ctx, org, now)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		problems = append(problems, c.inventory(ctx, org, now, heard), c.searches(ctx, org, now, heard))
	}
	return errors.Join(problems...)
}

// heard reports whether every eye has told of today, apart from those that are known to be offline. If
// the server was down, or is behind, it hasn't read all about yesterday before that. An eye tells of a
// sweep once it has ended, so one that began before midnight can come after what's from right after it.
func (c *Counter) heard(ctx context.Context, org string, now time.Time) (yes bool, err error) {
	if err := c.Pool.QueryRow(ctx, `
		SELECT NOT EXISTS (SELECT 1 FROM eye_reception r JOIN eye_keys k USING (org_id, eye_id) WHERE r.org_id = $1 AND r.heard_until < $2 AND k.revoked_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM eye_outages o WHERE o.org_id = $1 AND o.eye_id = r.eye_id AND o.ended_at IS NULL))`, org, DayOf(now).Start().Add(settle)).Scan(&yes); err != nil {
		return false, fmt.Errorf("trends: looking at what the eyes have told: %w", err)
	}
	return yes, nil
}

// what says which days to count, by what's there already.
type what struct {
	// Today is when today was counted. Nil: it wasn't yet.
	Today *time.Time
	// Yesterday has numbers, and they aren't the last ones.
	Yesterday bool
	// Heard is what Counter.heard says.
	Heard bool
}

// due returns the days to count. Yesterday is for the last time.
func (c *Counter) due(w what, now time.Time) (days []Day) {
	today := DayOf(now)
	if over := now.Sub(today.Start()); w.Yesterday && w.Heard && over >= settle && over < late {
		days = append(days, today-1)
	}
	// What's later than now was counted while the clock was ahead. A moment can be another one's clock.
	if w.Today == nil || now.Sub(*w.Today) >= cmp.Or(c.Every, DefaultEvery) || w.Today.Sub(now) > time.Minute {
		days = append(days, today)
	}
	return days
}

// inventory counts the built-in series, if it's time.
func (c *Counter) inventory(ctx context.Context, org string, now time.Time, heard bool) error {
	ctx, cancel := context.WithTimeout(ctx, countTime)
	defer cancel()
	today := DayOf(now)
	w := what{Heard: heard}
	if err := c.Pool.QueryRow(ctx, `
		SELECT max(counted_at) FILTER (WHERE day = $2::date), coalesce(bool_or(NOT complete) FILTER (WHERE day = $2::date - 1), false)
		FROM trend_days WHERE org_id = $1 AND day >= $2::date - 1`, org, today.Start()).Scan(&w.Today, &w.Yesterday); err != nil {
		return fmt.Errorf("trends: looking at what's there: %w", err)
	}
	days := c.due(w, now)
	if slices.Contains(days, today) { // which is every hour
		until := today - 1
		if w.Yesterday && now.Sub(today.Start()) < late {
			until-- // it's still going to be counted for the last time
		}
		more, err := c.toldLate(ctx, org, today-lookBack, until)
		if err != nil {
			return err
		}
		for _, day := range more {
			if err := pgx.BeginFunc(ctx, c.Pool, func(tx pgx.Tx) error { return storeInventory(ctx, tx, org, day, now, true) }); err != nil {
				return err
			}
		}
	}
	for _, day := range days {
		if err := pgx.BeginFunc(ctx, c.Pool, func(tx pgx.Tx) error { return storeInventory(ctx, tx, org, day, now, false) }); err != nil {
			return err
		}
	}
	if w.Today == nil {
		return c.tidy(ctx, org, today)
	}
	return nil
}

// toldLate returns the days with numbers for which devices were added since they were counted. An eye
// that was offline tells what it has seen once it's back.
func (c *Counter) toldLate(ctx context.Context, org string, from, until Day) ([]Day, error) {
	rows, _ := c.Pool.Query(ctx, `
		WITH n AS MATERIALIZED (SELECT day, count(*) AS n FROM device_days WHERE org_id = $1 AND day BETWEEN $2::date - $4::integer AND $3::date GROUP BY 1)
		SELECT day FROM trend_days d WHERE org_id = $1 AND day BETWEEN $2::date AND $3::date
			AND seen_rows <> (SELECT coalesce(sum(n.n), 0) FROM n WHERE n.day BETWEEN d.day - $4::integer AND d.day) ORDER BY day`, org, from.Start(), until.Start(), goneAfter)
	days, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Day, error) {
		var day time.Time
		err := row.Scan(&day)
		return DayOf(day), err
	})
	if err != nil {
		return nil, fmt.Errorf("trends: looking for late evidence: %w", err)
	}
	return days, nil
}

// storeInventory counts a day and keeps the numbers. again means that it was over before, and that only
// who was there has changed.
func storeInventory(ctx context.Context, tx pgx.Tx, org string, day Day, now time.Time, again bool) error {
	seen, err := seenRows(ctx, tx, org, day) // first, so that what comes in between makes a difference the next time
	if err != nil {
		return err
	}
	outages, err := countOutages(ctx, tx, org, day, now)
	if err != nil {
		return err
	}
	all, err := countInventory(ctx, tx, org, day, now)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO trend_days AS d (org_id, day, counted_at, complete, outages, seen_rows) VALUES ($1, $2::date, $3, $4, $5, $6)
		ON CONFLICT (org_id, day) DO UPDATE SET counted_at = $3, complete = d.complete OR $4, outages = $5, seen_rows = $6`,
		org, day.Start(), now, day < DayOf(now) && !again, outages, seen); err != nil {
		return fmt.Errorf("trends: storing a day: %w", err)
	}
	for _, s := range builtIn {
		if again && s.found {
			continue
		}
		n := all[s.ID]
		if _, err := tx.Exec(ctx, `
			INSERT INTO trend_counts (org_id, series, day, counts, cut) VALUES ($1, $2, $3::date, $4, $5)
			ON CONFLICT (org_id, series, day) DO UPDATE SET counts = $4, cut = $5`, org, s.ID, day.Start(), n.json(), n.cut); err != nil {
			return fmt.Errorf("trends: storing a day: %w", err)
		}
	}
	return nil
}

// tidy removes what's old enough.
func (c *Counter) tidy(ctx context.Context, org string, today Day) error {
	oldest := today - Day(cmp.Or(c.Kept, DefaultKept)/(24*time.Hour)) //nolint:gosec // the role allows a hundred years at most
	for _, table := range []string{"trend_days", "trend_search_counts"} {
		if _, err := c.Pool.Exec(ctx, `DELETE FROM `+table+` WHERE org_id = $1 AND day < $2::date`, org, oldest.Start()); err != nil {
			return fmt.Errorf("trends: removing old numbers: %w", err)
		}
	}
	return nil
}

// tracked is a search that somebody wants to have counted.
type tracked struct {
	ID, Normalized string
	Filters        []string
	// Changed is when somebody last asked for it.
	Changed time.Time
	// Was is what the search was when it was last counted, or nil.
	Was *string
	what
	// Before is what yesterday's numbers are about, and By how they're broken down. Neither changes
	// any more, whatever has become of the search.
	Before *string
	By     []string
}

// searches counts the tracked searches that are due.
func (c *Counter) searches(ctx context.Context, org string, now time.Time, heard bool) error {
	today := DayOf(now)
	rows, _ := c.Pool.Query(ctx, `
		SELECT t.search_id, s.normalized, t.filters, t.changed_at,
			(SELECT q.normalized FROM trend_search_queries q WHERE q.org_id = t.org_id AND q.search_id = t.search_id ORDER BY q.day DESC LIMIT 1),
			(SELECT n.counted_at FROM trend_search_counts n WHERE n.org_id = t.org_id AND n.search_id = t.search_id AND n.filter = '' AND n.day = $2::date),
			EXISTS (SELECT 1 FROM trend_search_counts n WHERE n.org_id = t.org_id AND n.search_id = t.search_id AND n.filter = '' AND n.day = $2::date - 1 AND NOT n.complete),
			(SELECT q.normalized FROM trend_search_queries q WHERE q.org_id = t.org_id AND q.search_id = t.search_id AND q.day < $2::date ORDER BY q.day DESC LIMIT 1),
			ARRAY(SELECT n.filter FROM trend_search_counts n WHERE n.org_id = t.org_id AND n.search_id = t.search_id AND n.filter <> '' AND n.day = $2::date - 1)
		FROM trend_searches t JOIN saved_searches s USING (org_id, search_id) WHERE t.org_id = $1 ORDER BY t.search_id`, org, today.Start())
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (t tracked, err error) {
		return t, row.Scan(&t.ID, &t.Normalized, &t.Filters, &t.Changed, &t.Was, &t.Today, &t.Yesterday, &t.Before, &t.By)
	})
	if err != nil {
		return fmt.Errorf("trends: listing the tracked searches: %w", err)
	}
	var problems []error
	if heard && slices.ContainsFunc(list, func(t tracked) bool {
		return slices.Contains(c.due(what{Today: &now, Yesterday: t.Yesterday, Heard: true}, now), today-1)
	}) {
		// The index comes after the database. What it hasn't heard of yet would be missing for good.
		if heard, err = c.indexed(ctx, org, now); err != nil {
			problems = append(problems, err)
		}
	}
	for _, t := range list {
		t.Heard = heard
		if t.Was != nil && *t.Was != t.Normalized {
			t.Today = nil // it's another search now, and starts over
		}
		if t.Today != nil && t.Changed.After(*t.Today) {
			t.Today = nil // a filter could be new
		}
		for _, day := range c.due(t.what, now) {
			if day < today && t.Before == nil {
				continue // nobody knows what it was
			}
			err := c.search(ctx, org, t, day, now)
			if err == nil {
				continue
			}
			problems = append(problems, fmt.Errorf("trends: counting the search %s: %w", t.ID, err))
			if errors.Is(err, errNoIndex) || ctx.Err() != nil {
				return errors.Join(problems...) // it's the same for the others
			}
		}
	}
	return errors.Join(problems...)
}

// search counts one search on one day. If it's the search's own fault that this fails, people get to
// see why.
func (c *Counter) search(ctx context.Context, org string, t tracked, day Day, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, countTime)
	defer cancel()
	if day < DayOf(now) {
		return c.lastSearch(ctx, org, t, day, now)
	}
	all, err := countSearch(ctx, c.Search, cmp.Or(c.Index, indexer.Alias), org, t.Normalized, t.Filters, day, now)
	if broken := (*brokenError)(nil); err == nil || errors.As(err, &broken) {
		why := ""
		if broken != nil {
			why = broken.why
		}
		if _, err := c.Pool.Exec(context.WithoutCancel(ctx), `UPDATE trend_searches SET problem = $3 WHERE org_id = $1 AND search_id = $2 AND problem <> $3`, org, t.ID, why); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, c.Pool, func(tx pgx.Tx) error {
		// It may have been changed while the index was busy. The next look is about what it is now. The lock
		// keeps it from changing until this is stored: a filter that's dropped meanwhile would leave numbers.
		still, err := tx.Exec(ctx, `
			SELECT FROM trend_searches t JOIN saved_searches s USING (org_id, search_id)
			WHERE t.org_id = $1 AND t.search_id = $2 AND t.filters = $3 AND s.normalized = $4 FOR SHARE OF t`, org, t.ID, t.Filters, t.Normalized)
		if err != nil || still.RowsAffected() == 0 {
			return err
		}
		if t.Was == nil || *t.Was != t.Normalized {
			if _, err := tx.Exec(ctx, `
				INSERT INTO trend_search_queries (org_id, search_id, day, normalized, meaning) VALUES ($1, $2, $3::date, $4, $5)
				ON CONFLICT (org_id, search_id, day) DO UPDATE SET normalized = $4, meaning = $5`, org, t.ID, day.Start(), t.Normalized, query.Meaning); err != nil {
				return err
			}
		}
		for filter, n := range all {
			if _, err := tx.Exec(ctx, `
				INSERT INTO trend_search_counts (org_id, search_id, filter, day, counted_at, complete, counts, cut) VALUES ($1, $2, $3, $4::date, $5, false, $6, $7)
				ON CONFLICT (org_id, search_id, filter, day) DO UPDATE SET counted_at = $5, counts = $6, cut = $7`, org, t.ID, filter, day.Start(), now, n.json(), n.cut); err != nil {
				return err
			}
		}
		return nil
	})
}

// lastSearch counts a day that's over for the last time, with the search that its numbers are about.
func (c *Counter) lastSearch(ctx context.Context, org string, t tracked, day Day, now time.Time) error {
	all, err := countSearch(ctx, c.Search, cmp.Or(c.Index, indexer.Alias), org, *t.Before, t.By, day, now)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, c.Pool, func(tx pgx.Tx) error {
		for filter, n := range all {
			// If somebody has dropped the filter or the search in the meantime, there's no row left.
			if _, err := tx.Exec(ctx, `
				UPDATE trend_search_counts SET counted_at = $5, complete = true, counts = $6, cut = $7
				WHERE org_id = $1 AND search_id = $2 AND filter = $3 AND day = $4::date AND NOT complete`, org, t.ID, filter, day.Start(), now, n.json(), n.cut); err != nil {
				return err
			}
		}
		return nil
	})
}
