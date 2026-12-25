package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Trusted returns the time to go by for whether something is so old that it's deleted. It's the database's, and never later than the last
// day on which there was no doubt about its clock, nor than now, which is what this program thinks. See clock_state.
func Trusted(ctx context.Context, q db.Querier, now time.Time) (time.Time, error) {
	var at time.Time
	if err := q.QueryRow(ctx, "SELECT trusted_now()").Scan(&at); err != nil {
		return time.Time{}, fmt.Errorf("inventory: whether the clock can be trusted: %w", err)
	}
	if now.Before(at) {
		return now, nil
	}
	return at, nil
}

// TrustedAtFirst is Trusted for what can be undone, such as hiding a device: in the first days, when there's no trusted day yet and no reason for
// doubt either, it's the time of the database, or this program's if that's earlier. It isn't for deleting any history.
func TrustedAtFirst(ctx context.Context, q db.Querier, now time.Time) (time.Time, error) {
	var at time.Time
	if err := q.QueryRow(ctx, "SELECT trusted_at_first(now())").Scan(&at); err != nil {
		return time.Time{}, fmt.Errorf("inventory: whether the clock can be trusted: %w", err)
	}
	if now.Before(at) {
		return now, nil
	}
	return at, nil
}

// Clock is what's known of the database's clock.
type Clock struct {
	Now time.Time
	// Cutoff is the time to go by for whether something is old. See Trusted.
	Cutoff time.Time
	// Trusted is the last day without doubt, in UTC. Nil: there was none yet, so nothing is old.
	Trusted *time.Time
	// Doubt says whether there's any. Then either a person has to say that the date is right, or Panoptes has to be running on so many more days.
	Doubt, Person bool
	Days          int
}

// LookAtClock has the database look at its clock, and returns what it knows. Whoever is about to have something old deleted does that first,
// and not in a transaction that holds anything else.
func LookAtClock(ctx context.Context, q db.Querier) (Clock, error) {
	if _, err := q.Exec(ctx, "SELECT observe_clock()"); err != nil {
		return Clock{}, fmt.Errorf("inventory: looking at the clock: %w", err)
	}
	return ReadClock(ctx, q)
}

// ReadClock returns what the database knew when it looked at its clock last, which is every few seconds while ingest is running.
func ReadClock(ctx context.Context, q db.Querier) (c Clock, err error) {
	if err := q.QueryRow(ctx, `SELECT now(), trusted_now(), trusted, watched IS NOT NULL, person, CASE WHEN person THEN 0 ELSE greatest(8 - coalesce(watched, 8), 0) END FROM clock_state`).
		Scan(&c.Now, &c.Cutoff, &c.Trusted, &c.Doubt, &c.Person, &c.Days); err != nil {
		return c, fmt.Errorf("inventory: looking at the clock: %w", err)
	}
	return c, nil
}

// String says what the matter is, for people.
func (c Clock) String() string {
	today := "the database says it's " + c.Now.UTC().Format(time.DateOnly) + " in UTC"
	if !c.Doubt {
		return today + ", and what's old is judged by " + c.Cutoff.UTC().Format(time.DateTime) + " UTC"
	}
	until := ", and it isn't known yet whether that's right. Until then, no history is deleted"
	if c.Trusted != nil {
		until = ", but the last day without doubt was " + c.Trusted.Format(time.DateOnly) + ". Until that's settled, only history that was too old by then is deleted"
	}
	if c.Person {
		return today + until + ". Somebody has to say that the date in UTC is right"
	}
	return fmt.Sprintf("%s%s. Panoptes has to be running on %d more days", today, until, c.Days)
}
