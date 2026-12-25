package disk

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/roles"
)

const (
	defaultEvery = time.Hour
	// retry is how soon to try again if it didn't work.
	retry = time.Minute
	// measureFor is how long measuring may take.
	measureFor = time.Minute
	// samplesKept is longer than anybody looks back, for a person who wonders what happened.
	samplesKept = 30 * 24 * time.Hour
	// watchLock lets one process at a time measure and tell.
	watchLock int64 = 0x70616e6f_00000401
)

// Watcher is the role.
type Watcher struct {
	Pool    *pgxpool.Pool
	Measure func(ctx context.Context, now time.Time) ([]Sample, error)
	Every   time.Duration
	Log     *slog.Logger
	Now     func() time.Time
}

// Role is the watcher as a central service. It reads the settings for the database and for NATS,
// those of NewMeter, and
//
//	PANOPTES_DISK_EVERY  how often to measure (default 1h)
func Role() roles.Role {
	return roles.Role{
		Name:    "disk",
		Summary: "watches how much room there is for the data, and has people told in time",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			every := env.Settings.Duration("DISK_EVERY", defaultEvery)
			pool, dbErr := env.DB()
			nc, natsErr := env.NATS()
			if err := errors.Join(dbErr, natsErr); err != nil {
				return nil, err
			}
			m, err := NewMeter(env.Settings, pool, nc)
			if err != nil {
				return nil, err
			}
			return (&Watcher{Pool: pool, Measure: m.Measure, Every: every, Log: env.Log, Now: time.Now}).Run, nil
		},
	}
}

// Run watches until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) error {
	last := ""
	for {
		wait, msg := w.Every, ""
		if err := w.once(ctx); err != nil && ctx.Err() == nil {
			wait, msg = min(retry, w.Every), err.Error()
			if msg != last {
				w.Log.WarnContext(ctx, "can't tell how much room there is everywhere", "error", err)
			}
		}
		last = msg
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// once measures, unless somebody has just done it, and tells people what they need to know.
func (w *Watcher) once(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, measureFor)
	defer cancel()
	now := w.Now()
	samples, measuring := w.Measure(ctx, now)
	err := pgx.BeginFunc(ctx, w.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", watchLock); err != nil {
			return fmt.Errorf("disk: %w", err)
		}
		// What was measured while the clock was ahead goes too. Nothing else would be stored until it gets there.
		if _, err := tx.Exec(ctx, "DELETE FROM disk_samples WHERE measured_at < $1 OR measured_at > $2", now.Add(-samplesKept), now.Add(w.Every)); err != nil {
			return fmt.Errorf("disk: deleting old measurements: %w", err)
		}
		for _, s := range samples {
			// With several processes, or after a restart, there would be more than are of use.
			if _, err := tx.Exec(ctx, `INSERT INTO disk_samples (disk, measured_at, holds, total_bytes, free_bytes, parts)
				SELECT $1, $2, $3, $4, $5, $6 WHERE NOT EXISTS (SELECT FROM disk_samples WHERE disk = $1 AND measured_at > $7)`,
				s.Holds[0], s.At, s.Holds, s.Total, s.Free, s.Parts, now.Add(-w.Every/2)); err != nil {
				return fmt.Errorf("disk: storing a measurement: %w", err)
			}
			if err := w.tell(ctx, tx, s); err != nil {
				return err
			}
		}
		return nil
	})
	return errors.Join(measuring, err)
}

// Look returns what's to be said about a disk, with what's known from earlier.
func Look(ctx context.Context, q db.Querier, s Sample) (f Forecast, told Level, err error) {
	err = q.QueryRow(ctx, "SELECT told FROM disk_alarms WHERE disk = $1", s.Holds[0]).Scan(&told)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return f, Fine, fmt.Errorf("disk: %w", err)
	}
	rows, _ := q.Query(ctx, `SELECT measured_at, holds, total_bytes, free_bytes, parts FROM disk_samples
		WHERE disk = $1 AND measured_at >= $2 AND measured_at < $3 ORDER BY measured_at`, s.Holds[0], s.At.Add(-paceOver), s.At)
	samples, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Sample])
	if err != nil {
		return f, Fine, fmt.Errorf("disk: reading the measurements: %w", err)
	}
	return Judge(append(samples, s), told), told, nil
}

func (w *Watcher) tell(ctx context.Context, tx pgx.Tx, s Sample) error {
	f, told, err := Look(ctx, tx, s)
	if err != nil {
		return err
	}
	switch {
	case f.Level > told:
		detail := &eventsv1.DiskFilling{
			Holds: s.Holds, TotalBytes: uint64(s.Total), FreeBytes: uint64(max(s.Free, 0)), Urgent: f.Level == Urgent, //nolint:gosec // not negative
			Fastest: f.Fastest, FastestBytesPerDay: uint64(max(f.PerDay, 0)), //nolint:gosec // not negative
		}
		if !math.IsInf(f.Days, 1) {
			detail.DaysLeft = proto.Uint32(uint32(f.Days))
		}
		w.Log.WarnContext(ctx, "a disk is filling up", filling(s, f)...)
		if err := announce(ctx, tx, s.At, "disk.filling", func(org string) (*eventsv1.Event, error) {
			// An organization isn't told of the eyes of another.
			d := proto.CloneOf(detail)
			var err error
			d.LoudEyes, err = loudEyes(ctx, tx, org, s.At)
			return &eventsv1.Event{Detail: &eventsv1.Event_DiskFilling{DiskFilling: d}}, err
		}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO disk_alarms (disk, told, told_at) VALUES ($1, $2, $3)
			ON CONFLICT (disk) DO UPDATE SET told = EXCLUDED.told, told_at = EXCLUDED.told_at`, s.Holds[0], f.Level, s.At)
	case f.Level == Fine && told > Fine:
		w.Log.InfoContext(ctx, "there's room again on a disk", "holds", s.Holds, "free_bytes", s.Free, "total_bytes", s.Total)
		if err := announce(ctx, tx, s.At, "disk.freed", func(string) (*eventsv1.Event, error) {
			return &eventsv1.Event{Detail: &eventsv1.Event_DiskFreed{DiskFreed: &eventsv1.DiskFreed{
				Holds: s.Holds, TotalBytes: uint64(s.Total), FreeBytes: uint64(max(s.Free, 0)), //nolint:gosec // not negative
			}}}, nil
		}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM disk_alarms WHERE disk = $1", s.Holds[0])
	}
	if err != nil {
		return fmt.Errorf("disk: remembering what people were told: %w", err)
	}
	return nil
}

// filling is what the log says about a disk that's filling up. If nobody can tell how soon it's full, it leaves that
// out: JSON has no number for it, and the line would have an error in its place.
func filling(s Sample, f Forecast) []any {
	about := []any{"holds", s.Holds, "free_bytes", s.Free, "total_bytes", s.Total}
	if !math.IsInf(f.Days, 1) {
		about = append(about, "days_left", int(f.Days))
	}
	if f.Fastest != "" {
		about = append(about, "fastest", f.Fastest)
	}
	return about
}

// announce logs an event in every organization, and publishes it.
func announce(ctx context.Context, tx pgx.Tx, at time.Time, kind string, about func(org string) (*eventsv1.Event, error)) error {
	rows, _ := tx.Query(ctx, "SELECT org_id FROM organizations ORDER BY 1")
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("disk: listing the organizations: %w", err)
	}
	b := &outbox.Batch{}
	for _, org := range orgs {
		ev, err := about(org)
		if err != nil {
			return err
		}
		ev.EventId, ev.OrgId, ev.OccurredAt = db.NewID(), org, timestamppb.New(at)
		raw, err := proto.Marshal(ev)
		if err != nil {
			return fmt.Errorf("disk: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)",
			org, ev.GetEventId(), at, kind, raw); err != nil {
			return fmt.Errorf("disk: logging an event: %w", err)
		}
		b.Event(ev)
	}
	return b.Write(ctx, tx)
}

// Eyes have an allowance, which fills up again far faster than an ordinary eye uses it. One that has
// less than half of it left, or that had to be paused, has sent a lot. This is half of the default.
const loudBelow = ingest.DefaultEyeBytes / 2

// loudEyes returns the eyes of an organization that have sent a lot lately.
func loudEyes(ctx context.Context, q db.Querier, org string, now time.Time) ([]*eventsv1.LoudEye, error) {
	// An eye has several allowances: for what it looks up, and for each interface that it listens on.
	rows, _ := q.Query(ctx, `SELECT e.eye_id, e.name FROM eyes e LEFT JOIN eye_allowances a ON a.org_id = e.org_id AND a.eye_id = e.eye_id
		WHERE e.org_id = $1 AND (EXISTS (SELECT FROM eye_pauses p WHERE p.org_id = e.org_id AND p.eye_id = e.eye_id AND p.paused_until > $2)
			OR a.filled_at > $3 AND a.bytes < coalesce(a.at_once / 2, $4))
		GROUP BY e.eye_id, e.name ORDER BY min(a.bytes), e.name LIMIT 5`, org, now.Add(-paceOver), now.Add(-2*time.Hour), loudBelow)
	eyes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.LoudEye, error) {
		e := &eventsv1.LoudEye{}
		return e, row.Scan(&e.EyeId, &e.Name)
	})
	if err != nil {
		return nil, fmt.Errorf("disk: looking for eyes that send a lot: %w", err)
	}
	return eyes, nil
}
