package relay

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// Every stream has a limit, so that nothing that's made up in quantity can fill the disk that all
// of Panoptes is on. What happens at the limit is in streams. Long before that, people are told.

const (
	// fillingAt is how full a stream has to be for people to be told, and emptiedAt how empty
	// before they're told again.
	fillingAt, emptiedAt = 0.7, 0.5
	// tellAgain is how long they aren't told again, whatever happens, also after a restart.
	tellAgain = 24 * time.Hour
)

// watchFilling tells people about streams that are filling up.
func (r *Relay) watchFilling(ctx context.Context, streams []*jetstream.StreamInfo) error {
	for _, s := range streams {
		if s.Config.MaxBytes <= 0 {
			continue
		}
		full := float64(s.State.Bytes) / float64(s.Config.MaxBytes)
		if full < emptiedAt {
			delete(r.filling, s.Config.Name)
		}
		if full < fillingAt || r.filling[s.Config.Name] {
			continue
		}
		r.log.WarnContext(ctx, "a stream is filling up, because its reader can't keep up or has stopped",
			"stream", s.Config.Name, "bytes", s.State.Bytes, "max_bytes", s.Config.MaxBytes)
		if err := r.tellFilling(ctx, &eventsv1.BusFilling{
			Stream: s.Config.Name, Bytes: s.State.Bytes, MaxBytes: uint64(s.Config.MaxBytes), //nolint:gosec // it's positive
		}); err != nil {
			return err
		}
		r.filling[s.Config.Name] = true
	}
	return nil
}

func (r *Relay) tellFilling(ctx context.Context, what *eventsv1.BusFilling) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// Several relays can notice it at the same time.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, lockClass+1, what.GetStream()); err != nil {
			return fmt.Errorf("relay: %w", err)
		}
		rows, _ := tx.Query(ctx, `SELECT org_id FROM organizations ORDER BY 1`)
		orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("relay: listing the organizations: %w", err)
		}
		now := time.Now()
		b := &outbox.Batch{}
		for _, org := range orgs {
			rows, _ := tx.Query(ctx, `SELECT event FROM events WHERE org_id = $1 AND type = 'bus.filling' AND occurred_at > $2 AND occurred_at < $3`,
				org, now.Add(-tellAgain), now.Add(tellAgain)) // later than that, it's from while the clock was ahead
			told, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
				var raw []byte
				if err := row.Scan(&raw); err != nil {
					return "", err
				}
				var ev eventsv1.Event
				err := proto.Unmarshal(raw, &ev)
				return ev.GetBusFilling().GetStream(), err
			})
			if err != nil {
				return fmt.Errorf("relay: looking for what people were told: %w", err)
			}
			for _, stream := range told {
				if stream == what.GetStream() {
					return nil
				}
			}
			ev := &eventsv1.Event{
				EventId: db.NewID(), OrgId: org, OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_BusFilling{BusFilling: what},
			}
			raw, err := proto.Marshal(ev)
			if err != nil {
				return fmt.Errorf("relay: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, 'bus.filling', $4)`,
				org, ev.GetEventId(), now, raw); err != nil {
				return fmt.Errorf("relay: logging that a stream is filling up: %w", err)
			}
			b.Event(ev)
		}
		return b.Write(ctx, tx)
	})
}
