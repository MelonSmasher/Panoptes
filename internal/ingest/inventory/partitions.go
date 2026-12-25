package inventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// EvidenceKept is how long raw evidence stays: longer than the rules look back, which is
	// identity.Config.Horizon, because an eye's outbox can deliver late.
	EvidenceKept = 14 * 24 * time.Hour
	// KnownDays is for how many days, with today, it's known whether a device was there. The device
	// page shows as many. DaysKept is how long it's kept on which days one was seen.
	KnownDays = 90
	DaysKept  = KnownDays * 24 * time.Hour
	// MissedKept is how long it's kept what eyes missed: when they were offline, and what they've lost.
	// Without that, a device seems to have been away on days when nobody was looking. So it stays for
	// longer than anyone looks back, whatever the settings say. An eye can also tell late of a day.
	MissedKept = DaysKept + 7*24*time.Hour
	// LookedKept is how long it's kept who looked where, and who was there: longer than a year, so that what's only on
	// once a year is known.
	LookedKept = 400 * 24 * time.Hour

	// DefaultHistoryKept is how long history stays unless the settings say otherwise.
	DefaultHistoryKept = 2 * 365 * 24 * time.Hour
)

// Retention says how long to keep what's stored by time.
type Retention struct {
	// History is for the timeline and the events log. Zero means DefaultHistoryKept.
	History time.Duration
}

// table is one that's partitioned by time.
type table struct {
	name, step string
	keep       func(Retention) time.Duration
}

func evidence(Retention) time.Duration  { return EvidenceKept }
func history(r Retention) time.Duration { return r.History }

var tables = []table{
	{"sightings", "day", evidence},
	{"address_answers", "month", history},
	{"binding_history", "month", history},
	{"device_name_history", "month", history},
	{"passive_service_history", "month", history},
	{"location_history", "month", history},
	{"events", "month", history},
	{"collection_runs", "month", evidence}, // only the absence rules read these, and they're many
}

// MaintainPartitions makes the partitions that are needed soon, and drops those whose time is
// up. Run it when ingest starts and at least once a day. If it fails, nothing is lost: it
// works days ahead, and a row without a partition of its own still has a place.
func MaintainPartitions(ctx context.Context, q db.Querier, r Retention) error {
	if r.History == 0 {
		r.History = DefaultHistoryKept
	}
	if _, err := LookAtClock(ctx, q); err != nil {
		return err
	}
	var errs []error
	for _, t := range tables {
		// Each on its own, so that one that's busy doesn't hold up the others.
		if _, err := q.Exec(ctx, "SELECT maintain_partitions($1, $2, $3)", t.name, t.step, t.keep(r)); err != nil {
			errs = append(errs, fmt.Errorf("inventory: the partitions of %s: %w", t.name, err))
		}
	}
	return errors.Join(errs...)
}

// MaintainPartitionsOf does the same for one table of somebody else's, by the month. keep is a time.Duration, or what Postgres takes for an interval.
func MaintainPartitionsOf(ctx context.Context, q db.Querier, table string, keep any) error {
	if _, err := LookAtClock(ctx, q); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "SELECT maintain_partitions($1, 'month', $2::interval)", table, keep); err != nil {
		return fmt.Errorf("inventory: the partitions of %s: %w", table, err)
	}
	return nil
}
