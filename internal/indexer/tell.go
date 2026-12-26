package indexer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// Why searches don't work at all.
const (
	NoAnswer = "OpenSearch doesn't answer"
	NoIndex  = "there's no search index"
	NoSearch = "OpenSearch can't read the search index"
)

// What people have been told of last, as it's stored. "" means that all is well. After searches didn't work, it's differs until a
// comparison has shown that the index has everything.
const (
	isAway  = "away"
	differs = "differs"
)

// away notes whether searches work, and has people told if they haven't for a while. Once they do again, the index is compared, and
// that tells people when all is well. problem is NoAnswer, NoIndex, NoSearch, or "" if they work.
func (x *Indexer) away(ctx context.Context, problem string) error {
	err := pgx.BeginFunc(ctx, x.pool, func(tx pgx.Tx) error {
		now := time.Now().UTC().Truncate(time.Microsecond)
		var since *time.Time
		var told string
		err := tx.QueryRow(ctx, `SELECT away_since, told FROM search_comparison`).Scan(&since, &told)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch {
		case problem == "" && since == nil:
			return nil
		case problem == "":
			_, err := tx.Exec(ctx, `UPDATE search_comparison SET away_since = NULL, told = CASE told WHEN $1 THEN $2 ELSE told END,
				requested_at = CASE told WHEN $1 THEN $3 ELSE requested_at END`, isAway, differs, now)
			return err
		case since == nil || since.After(now): // or the clock was ahead
			_, err := tx.Exec(ctx, `INSERT INTO search_comparison (singleton, away_since) VALUES (true, $1) ON CONFLICT (singleton) DO UPDATE SET away_since = $1`, now)
			return err
		case told != isAway && now.Sub(*since) >= awayFor:
			return x.tell(ctx, tx, now, isAway, nil, problem, *since)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("indexer: noting whether searches work: %w", err)
	}
	return nil
}

// tell has people told of one thing about the index, and remembers which. That can be what a comparison has found, or since when
// searches don't work, and why. If what is "", all is well again.
func (x *Indexer) tell(ctx context.Context, tx pgx.Tx, now time.Time, what string, c *Comparison, problem string, since time.Time) error {
	if err := outbox.Everywhere(ctx, tx, now, func(string) (*eventsv1.Event, error) {
		if what == "" {
			return &eventsv1.Event{Detail: &eventsv1.Event_SearchReliable{SearchReliable: &eventsv1.SearchReliable{}}}, nil
		}
		d := &eventsv1.SearchUnreliable{Problem: problem}
		if c != nil {
			d.Devices, d.Missing, d.Old, d.Extra, d.Again = c.Devices, c.Missing, c.Old, c.Extra, c.Again
		} else {
			d.Since = timestamppb.New(since)
		}
		return &eventsv1.Event{Detail: &eventsv1.Event_SearchUnreliable{SearchUnreliable: d}}, nil
	}); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE search_comparison SET told = $1`, what)
	return err
}

// AskToCompare has the index compared with the database as soon as possible.
func AskToCompare(ctx context.Context, q db.Querier) error {
	if _, err := q.Exec(ctx, `INSERT INTO search_comparison (singleton, requested_at) VALUES (true, clock_timestamp())
		ON CONFLICT (singleton) DO UPDATE SET requested_at = EXCLUDED.requested_at`); err != nil {
		return fmt.Errorf("indexer: asking for a comparison: %w", err)
	}
	return nil
}
