package server

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// unguardedAfter is how long the message bus can go without anybody looking for floods until people are
// told. The guard notes every minute that it looks.
const unguardedAfter = 5 * time.Minute

// tellUnguarded has people told when nobody looks for floods on the message bus any more, and when
// somebody does again. The guard is in the role nats-auth, in a process of its own. If that's what is gone,
// it can't tell anybody.
func (f *Finisher) tellUnguarded(ctx context.Context) error {
	if f.Consumers != nil && !f.Consumers.JS.Conn().IsConnected() {
		return nil // then there's no bus to guard, and that's another matter
	}
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bus_guard (org_id) SELECT org_id FROM organizations ON CONFLICT DO NOTHING`); err != nil {
			return fmt.Errorf("enroll: looking for the guard of the bus: %w", err)
		}
		// Several processes can look at the same time, and only one of them changes a row.
		rows, err := tx.Query(ctx, `
			UPDATE bus_guard SET told = NOT told
			WHERE told <> (greatest(looked_at, expected_since) < now() - $1::interval) RETURNING org_id, told, looked_at`, unguardedAfter)
		if err != nil {
			return fmt.Errorf("enroll: looking for the guard of the bus: %w", err)
		}
		var all []*eventsv1.Event
		var org string
		var gone bool
		var last *time.Time
		if _, err := pgx.ForEachRow(rows, []any{&org, &gone, &last}, func() error {
			ev := &eventsv1.Event{OrgId: org, OccurredAt: timestamppb.Now()}
			if gone {
				about := &eventsv1.BusUnguarded{}
				if last != nil {
					about.LastLookedAt = timestamppb.New(*last)
				}
				ev.Detail = &eventsv1.Event_BusUnguarded{BusUnguarded: about}
			} else {
				ev.Detail = &eventsv1.Event_BusGuarded{BusGuarded: &eventsv1.BusGuarded{}}
			}
			all = append(all, ev)
			return nil
		}); err != nil {
			return fmt.Errorf("enroll: looking for the guard of the bus: %w", err)
		}
		return Tell(ctx, tx, all)
	})
}

// tellUnguardedWorkers has people told when the firewall guard on a worker's host hasn't held the worker back
// for unguardedAfter, and when it does again. A new version of hostguard takes less time than that. A worker that's
// been revoked reaches nothing, and one that has gone offline says nothing new.
func (f *Finisher) tellUnguardedWorkers(ctx context.Context) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		// Several processes can look at the same time, and only one of them changes a row.
		rows, err := tx.Query(ctx, `
			UPDATE workers w SET guard_told = NOT guard_told
			WHERE guard_told <> (guard_problem <> '') AND (guard_told OR guard_problem_since < now() - $1::interval)
				AND EXISTS (SELECT FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL)
			RETURNING org_id, worker_id, name, guard_problem, guard_problem_since, guard_told`, unguardedAfter)
		if err != nil {
			return fmt.Errorf("enroll: looking for workers without a guard: %w", err)
		}
		var all []*eventsv1.Event
		var org, worker, name, problem string
		var since *time.Time
		var gone bool
		if _, err := pgx.ForEachRow(rows, []any{&org, &worker, &name, &problem, &since, &gone}, func() error {
			ev := &eventsv1.Event{OrgId: org, OccurredAt: timestamppb.Now()}
			if gone {
				ev.Detail = &eventsv1.Event_WorkerUnguarded{WorkerUnguarded: &eventsv1.WorkerUnguarded{WorkerId: worker, Name: name, Problem: problem, Since: timestamppb.New(*since)}}
			} else {
				ev.Detail = &eventsv1.Event_WorkerGuarded{WorkerGuarded: &eventsv1.WorkerGuarded{WorkerId: worker, Name: name}}
			}
			all = append(all, ev)
			return nil
		}); err != nil {
			return fmt.Errorf("enroll: looking for workers without a guard: %w", err)
		}
		return Tell(ctx, tx, all)
	})
}
