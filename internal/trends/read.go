package trends

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Outage is an eye that was offline for a part of a day.
type Outage struct {
	EyeID   string `json:"eye"`
	SiteID  string `json:"site"`
	Minutes uint32 `json:"minutes"`
}

// Counted is a day of a series.
type Counted struct {
	Day Day
	// At is when it was counted for the last time. It's zero if nobody did, and then there are no
	// numbers.
	At time.Time
	// Complete means that all of the day is in there.
	Complete bool
	Outages  []Outage

	counts map[string]int64
	cut    bool
}

// Devices returns the number for a value. It's false if that isn't known: the day has no numbers, or
// the value was too rare that day to be kept.
func (c *Counted) Devices(value string) (int64, bool) {
	n, ok := c.counts[value]
	return n, ok || c.counts != nil && !c.cut
}

// Values are the ones that the day has numbers for, in no order.
func (c *Counted) Values() []string {
	var all []string
	for v := range c.counts {
		all = append(all, v)
	}
	return all
}

// Read returns a built-in series from one day to another, both included. Every day is there.
func Read(ctx context.Context, q db.Querier, orgID, series string, from, until Day) ([]Counted, error) {
	return read(ctx, q, from, until, `
		SELECT d.day, d.counted_at, d.complete, d.outages, n.counts, coalesce(n.cut, false) FROM trend_days d
		LEFT JOIN trend_counts n ON n.org_id = d.org_id AND n.day = d.day AND n.series = $4
		WHERE d.org_id = $1 AND d.day BETWEEN $2::date AND $3::date`, orgID, from.Start(), until.Start(), series)
}

// ReadSearch returns the same for a tracked search and one of its filters, or for "", its total.
func ReadSearch(ctx context.Context, q db.Querier, orgID, searchID, filter string, from, until Day) ([]Counted, error) {
	return read(ctx, q, from, until, `
		SELECT day, n.counted_at, coalesce(n.complete, false), coalesce(d.outages, '[]'), n.counts, coalesce(n.cut, false)
		FROM (SELECT * FROM trend_days WHERE org_id = $1 AND day BETWEEN $2::date AND $3::date) d
		FULL JOIN (SELECT * FROM trend_search_counts WHERE org_id = $1 AND search_id = $4 AND filter = $5 AND day BETWEEN $2::date AND $3::date) n USING (day)`,
		orgID, from.Start(), until.Start(), searchID, filter)
}

func read(ctx context.Context, q db.Querier, from, until Day, sql string, args ...any) ([]Counted, error) {
	days := make([]Counted, until-from+1)
	for i := range days {
		days[i].Day = from + Day(i) //nolint:gosec // it's no more than there are days
	}
	rows, _ := q.Query(ctx, sql, args...)
	var day time.Time
	var at *time.Time
	var complete, cut bool
	var outages, counts []byte
	if _, err := pgx.ForEachRow(rows, []any{&day, &at, &complete, &outages, &counts, &cut}, func() error {
		c := &days[DayOf(day)-from]
		if at != nil && counts != nil { // or else it was before there was such a series
			c.At, c.Complete, c.cut = at.UTC(), complete, cut
			if err := json.Unmarshal(counts, &c.counts); err != nil {
				return err
			}
		}
		return json.Unmarshal(outages, &c.Outages)
	}); err != nil {
		return nil, fmt.Errorf("trends: reading days: %w", err)
	}
	return days, nil
}

// Pair has the numbers of two days.
type Pair struct{ Before, After Counted }

// ReadPairs returns the numbers of two days for everything that has any: the built-in series by their
// IDs, and some tracked searches by theirs and by the filter.
func ReadPairs(ctx context.Context, q db.Querier, orgID string, searches []string, before, after Day) (map[[2]string]*Pair, error) {
	rows, _ := q.Query(ctx, `
		SELECT n.series, '', d.day, d.counted_at, d.complete, n.counts, n.cut FROM trend_days d JOIN trend_counts n USING (org_id, day)
		WHERE d.org_id = $1 AND d.day IN ($3::date, $4::date)
		UNION ALL SELECT search_id, filter, day, counted_at, complete, counts, cut FROM trend_search_counts
		WHERE org_id = $1 AND day IN ($3::date, $4::date) AND search_id = ANY ($2)`, orgID, searches, before.Start(), after.Start())
	pairs := map[[2]string]*Pair{}
	var id, filter string
	var day time.Time
	var one Counted
	var counts []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &filter, &day, &one.At, &one.Complete, &counts, &one.cut}, func() error {
		key := [2]string{id, filter}
		if pairs[key] == nil {
			pairs[key] = &Pair{Counted{Day: before}, Counted{Day: after}}
		}
		c := one
		c.Day, c.At = DayOf(day), one.At.UTC()
		if err := json.Unmarshal(counts, &c.counts); err != nil {
			return err
		}
		if c.Day == before {
			pairs[key].Before = c
		} else {
			pairs[key].After = c
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("trends: reading two days: %w", err)
	}
	return pairs, nil
}

// Fold puts values together that only differ in their case, as a search does, over all days of some
// periods: under the spelling that the last day with any has. It returns what a value is called then.
func Fold(periods ...[]Counted) func(value string) string {
	type spelling struct {
		as      string
		day     Day
		devices int64
	}
	names := map[string]spelling{}
	for _, days := range periods {
		for i := range days {
			for v, n := range days[i].counts {
				have, ok := names[strings.ToLower(v)]
				if !ok || cmp.Or(cmp.Compare(days[i].Day, have.day), cmp.Compare(n, have.devices), cmp.Compare(have.as, v)) > 0 {
					names[strings.ToLower(v)] = spelling{v, days[i].Day, n}
				}
			}
		}
	}
	name := func(v string) string {
		if s, ok := names[strings.ToLower(v)]; ok {
			return s.as
		}
		return v
	}
	for _, days := range periods {
		for i := range days {
			if days[i].counts == nil {
				continue
			}
			folded := make(map[string]int64, len(days[i].counts))
			for v, n := range days[i].counts {
				folded[name(v)] += n
			}
			days[i].counts = folded
		}
	}
	return name
}

// Top returns the values that a series has the most devices for over some days. The few of a series
// that has only those are always all there, in their own order.
func Top(few []string, days []Counted, most int) []string {
	if few != nil {
		return few
	}
	total := map[string]int64{}
	for i := range days {
		for v, n := range days[i].counts {
			total[v] += n
		}
	}
	var all []string
	for v := range total {
		all = append(all, v)
	}
	slices.SortFunc(all, func(a, b string) int { return cmp.Or(cmp.Compare(total[b], total[a]), cmp.Compare(a, b)) })
	return all[:min(len(all), most)]
}

// Change is a day on which a tracked search became another one, and what it was from then on.
type Change struct {
	Day   Day
	Query string
}

// Changes returns what a tracked search was, the oldest first: what it was at the start of a period,
// and whatever else it became in it. A day on which it was changed, and changed back, isn't one.
func Changes(ctx context.Context, q db.Querier, orgID, searchID string, from, until Day) ([]Change, error) {
	rows, _ := q.Query(ctx, `
		SELECT day, normalized FROM trend_search_queries WHERE org_id = $1 AND search_id = $2 AND day <= $4::date
			AND day >= coalesce((SELECT max(day) FROM trend_search_queries WHERE org_id = $1 AND search_id = $2 AND day <= $3::date), $3::date) ORDER BY day`,
		orgID, searchID, from.Start(), until.Start())
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Change, error) {
		var c Change
		var day time.Time
		err := row.Scan(&day, &c.Query)
		c.Day = DayOf(day)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("trends: reading what a search was: %w", err)
	}
	return slices.CompactFunc(list, func(a, b Change) bool { return a.Query == b.Query }), nil
}

// Changed returns which of some tracked searches were something else on one day than on another.
func Changed(ctx context.Context, q db.Querier, orgID string, searches []string, one, other Day) ([]string, error) {
	const was = `(SELECT q.normalized FROM trend_search_queries q WHERE q.org_id = $1 AND q.search_id = s.id AND q.day <= `
	rows, _ := q.Query(ctx, `SELECT s.id FROM unnest($2::text[]) s (id) WHERE `+was+`$3::date ORDER BY q.day DESC LIMIT 1) IS DISTINCT FROM `+was+`$4::date ORDER BY q.day DESC LIMIT 1)`,
		orgID, searches, one.Start(), other.Start())
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("trends: comparing what searches were: %w", err)
	}
	return list, nil
}

// Span is the first and the last day that a series has numbers for.
type Span struct{ First, Last Day }

// Spans returns the span of the built-in series, and that of each tracked search. Nil, or nothing:
// there are no numbers yet.
func Spans(ctx context.Context, q db.Querier, orgID string) (inventory *Span, searches map[string]Span, err error) {
	fail := func(err error) (*Span, map[string]Span, error) {
		return nil, nil, fmt.Errorf("trends: looking for the first and the last day: %w", err)
	}
	var first, last *time.Time
	if err := q.QueryRow(ctx, `SELECT min(day), max(day) FROM trend_days WHERE org_id = $1`, orgID).Scan(&first, &last); err != nil {
		return fail(err)
	}
	if first != nil {
		inventory = &Span{DayOf(*first), DayOf(*last)}
	}
	// The first and the last row of each in the index, instead of all rows of all years.
	const end = `(SELECT n.day FROM trend_search_counts n WHERE n.org_id = $1 AND n.search_id = t.search_id AND n.filter = '' ORDER BY n.day `
	rows, _ := q.Query(ctx, `SELECT * FROM (SELECT t.search_id, `+end+`LIMIT 1) AS first, `+end+`DESC LIMIT 1) AS last FROM trend_searches t WHERE t.org_id = $1) s WHERE first IS NOT NULL`, orgID)
	searches = map[string]Span{}
	var id string
	var from, until time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &from, &until}, func() error {
		searches[id] = Span{DayOf(from), DayOf(until)}
		return nil
	}); err != nil {
		return fail(err)
	}
	return inventory, searches, nil
}

// MaxTracked is how many searches an organization can have counted.
const MaxTracked = 100

var (
	// ErrTooMany means that there are MaxTracked searches already.
	ErrTooMany = errors.New("trends: too many searches are tracked")
	// ErrTooManyFilters means that a search would be broken down by more than MaxFilters.
	ErrTooManyFilters = errors.New("trends: too many filters")
)

// Track has a saved search counted from now on, broken down by some filters. If it is already, those are
// added to what it has: only Drop takes any away. The caller has checked them with Filters.
func Track(ctx context.Context, tx pgx.Tx, orgID, searchID string, filters []string, now time.Time) error {
	if filters == nil {
		filters = []string{}
	}
	// Two that come at once take turns, so that both count.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM organizations WHERE org_id = $1 FOR NO KEY UPDATE`, orgID); err != nil {
		return fmt.Errorf("trends: tracking a search: %w", err)
	}
	var n int
	if err := tx.QueryRow(ctx, `
		INSERT INTO trend_searches AS t (org_id, search_id, filters, changed_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (org_id, search_id) DO UPDATE SET filters = t.filters || ARRAY(SELECT f FROM unnest($3::text[]) WITH ORDINALITY x (f, i) WHERE f <> ALL (t.filters) ORDER BY i), changed_at = $4
		RETURNING cardinality(filters)`, orgID, searchID, filters, now).Scan(&n); err != nil {
		return fmt.Errorf("trends: tracking a search: %w", err)
	}
	if n > MaxFilters {
		return ErrTooManyFilters
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM trend_searches WHERE org_id = $1`, orgID).Scan(&n); err != nil {
		return fmt.Errorf("trends: tracking a search: %w", err)
	}
	if n > MaxTracked {
		return ErrTooMany
	}
	return nil
}

// Drop stops breaking a tracked search down by some filters, and forgets their numbers.
func Drop(ctx context.Context, tx pgx.Tx, orgID, searchID string, filters []string) error {
	if len(filters) == 0 {
		return nil
	}
	for _, sql := range []string{
		`UPDATE trend_searches SET filters = ARRAY(SELECT f FROM unnest(filters) WITH ORDINALITY x (f, i) WHERE f <> ALL ($3) ORDER BY i) WHERE org_id = $1 AND search_id = $2`,
		`DELETE FROM trend_search_counts WHERE org_id = $1 AND search_id = $2 AND filter <> '' AND filter = ANY ($3)`,
	} {
		if _, err := tx.Exec(ctx, sql, orgID, searchID, filters); err != nil {
			return fmt.Errorf("trends: forgetting a filter: %w", err)
		}
	}
	return nil
}

// Untrack stops that, and forgets the numbers. It reports whether the search was tracked.
func Untrack(ctx context.Context, tx pgx.Tx, orgID, searchID string) (bool, error) {
	done, err := tx.Exec(ctx, `DELETE FROM trend_searches WHERE org_id = $1 AND search_id = $2`, orgID, searchID)
	if err != nil {
		return false, fmt.Errorf("trends: forgetting a search: %w", err)
	}
	return done.RowsAffected() > 0, nil
}
