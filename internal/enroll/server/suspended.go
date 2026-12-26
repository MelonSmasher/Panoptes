package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// keepSuspensions is how long the suspensions of the past are kept. The JWTs from before one have long
// run out by then.
const keepSuspensions = 90 * 24 * time.Hour

// tellSuspended has people told about eyes and workers that were shut out for flooding the message bus, or
// for logging in there under another name.
// The role nats-auth does that, and can't write events.
func (f *Finisher) tellSuspended(ctx context.Context) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		// Several processes can look at the same time, and each of these is told once.
		rows, err := tx.Query(ctx, `
			UPDATE bus_suspensions u SET told_at = now() WHERE told_at IS NULL
			RETURNING org_id, since, until, messages_per_second, bytes_per_second, heartbeats, other_name, coalesce(eye_id, ''), coalesce(worker_id, ''),
				coalesce((SELECT name FROM eyes e WHERE e.org_id = u.org_id AND e.eye_id = u.eye_id), (SELECT name FROM workers w WHERE w.org_id = u.org_id AND w.worker_id = u.worker_id)),
				coalesce((SELECT site_id FROM eyes e WHERE e.org_id = u.org_id AND e.eye_id = u.eye_id), '')`)
		if err != nil {
			return fmt.Errorf("enroll: looking for suspensions: %w", err)
		}
		var all []*eventsv1.Event
		var since, until time.Time
		var rate uint32
		var size uint64
		var heartbeats, otherName bool
		var org, eye, worker, name, site string
		if _, err := pgx.ForEachRow(rows, []any{&org, &since, &until, &rate, &size, &heartbeats, &otherName, &eye, &worker, &name, &site}, func() error {
			about := &eventsv1.BusSuspended{Name: name, SiteId: site, Until: timestamppb.New(until), OtherName: otherName}
			if !otherName {
				about.MessagesPerSecond, about.BytesPerSecond, about.Heartbeats = rate, size, heartbeats
			}
			if eye != "" {
				about.Who = &eventsv1.BusSuspended_EyeId{EyeId: eye}
			} else {
				about.Who = &eventsv1.BusSuspended_WorkerId{WorkerId: worker}
			}
			all = append(all, &eventsv1.Event{OrgId: org, OccurredAt: timestamppb.New(since), Detail: &eventsv1.Event_BusSuspended{BusSuspended: about}})
			return nil
		}); err != nil {
			return fmt.Errorf("enroll: looking for suspensions: %w", err)
		}
		if len(all) == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, `DELETE FROM bus_suspensions WHERE since < now() - $1::interval`, keepSuspensions)
		return errors.Join(err, Tell(ctx, tx, all))
	})
}

// tell puts events in the log, and has people told about them.
func Tell(ctx context.Context, tx pgx.Tx, events []*eventsv1.Event) error {
	var out outbox.Batch
	for _, ev := range events {
		out.Event(ev) // this gives it its ID
		raw, err := proto.Marshal(ev)
		if err != nil {
			return fmt.Errorf("enroll: encoding an event: %w", err)
		}
		var devID *string
		if ev.DeviceId != nil && *ev.DeviceId != "" {
			devID = ev.DeviceId
		}
		if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ($1, $2, $3, $4, $5, $6)`,
			ev.GetOrgId(), ev.GetEventId(), ev.GetOccurredAt().AsTime(), wire.EventType(ev), devID, raw); err != nil {
			return fmt.Errorf("enroll: logging an event: %w", err)
		}
	}
	return out.Write(ctx, tx)
}
