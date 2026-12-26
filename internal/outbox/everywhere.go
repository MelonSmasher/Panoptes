package outbox

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Everywhere logs an event in every organization, and publishes it. That's for what's about the whole installation. about
// returns it for one of them, with only its detail.
func Everywhere(ctx context.Context, tx pgx.Tx, at time.Time, about func(org string) (*eventsv1.Event, error)) error {
	rows, _ := tx.Query(ctx, "SELECT org_id FROM organizations ORDER BY 1")
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("outbox: listing the organizations: %w", err)
	}
	b := &Batch{}
	for _, org := range orgs {
		ev, err := about(org)
		if err != nil {
			return err
		}
		ev.EventId, ev.OrgId, ev.OccurredAt = db.NewID(), org, timestamppb.New(at)
		raw, err := proto.Marshal(ev)
		if err != nil {
			return fmt.Errorf("outbox: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)",
			org, ev.GetEventId(), at, wire.EventType(ev), raw); err != nil {
			return fmt.Errorf("outbox: logging an event: %w", err)
		}
		b.Event(ev)
	}
	return b.Write(ctx, tx)
}
