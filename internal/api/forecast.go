package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// The forecasts look so far ahead. Devices stay for more than a year or two, so anything sooner would say little.
	aYear, threeYears = 365 * 24 * time.Hour, 3 * 365 * 24 * time.Hour
	// namedFirst is how many devices each has with their names.
	namedFirst = 5
	// foreseeingTakes is how long all of it may take, and firstTakes how long finding the first one may. What isn't found by then is left
	// out: that it's on, and what holds it up, is said in any case.
	foreseeingTakes, firstTakes = 20 * time.Second, 5 * time.Second
)

// ForecastDeletion implements the service.
func (s settingsService) ForecastDeletion(ctx context.Context, _ *connect.Request[apiv1.ForecastDeletionRequest]) (*connect.Response[apiv1.ForecastDeletionResponse], error) {
	org, now := caller(ctx).orgID, s.now()
	resp := &apiv1.ForecastDeletionResponse{}
	until := time.Now().Add(foreseeingTakes)
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", foreseeingTakes.Milliseconds())); err != nil {
			return err
		}
		var err error
		if resp.ByAge, resp.ByHand, err = deletion.Allowed(ctx, tx, org); err != nil {
			return err
		}
		rules, _, err := deletion.RulesOf(ctx, tx, org)
		if err != nil {
			return err
		}
		resp.KeptDays, resp.RandomizedDays = uint32(rules.Kept/(24*time.Hour)), uint32(min(rules.Kept, rules.Randomized)/(24*time.Hour)) //nolint:gosec // some years at most
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE org_id = $1 AND status <> 'merged'`, org).Scan(&resp.Devices); err != nil {
			return fmt.Errorf("counting devices: %w", err)
		}
		if err := s.aboutRuns(ctx, tx, org, now, rules, resp); err != nil {
			return err
		}
		clock, err := inventory.ReadClock(ctx, tx)
		if err != nil {
			return err
		}
		if clock.Doubt {
			resp.Clock = &apiv1.ForecastDeletionResponse_DoubtedClock{Day: clock.Now.UTC().Format(time.DateOnly), Days: uint32(clock.Days), Person: clock.Person} //nolint:gosec // eight at most
			if clock.Trusted != nil {
				resp.Clock.Trusted = clock.Trusted.Format(time.DateOnly)
			}
		}
		for _, ahead := range []time.Duration{0, aYear, threeYears} {
			var o *deletion.Outlook
			late, err := notLonger(ctx, tx, time.Until(until), func(tx pgx.Tx) (err error) {
				o, err = deletion.Foresee(ctx, tx, org, now.Add(ahead), now, rules)
				return err
			})
			if err != nil {
				return err
			}
			if late {
				resp.Incomplete = true
				break
			}
			resp.Waiting += uint64(len(o.Held))
			f := &apiv1.ForecastDeletionResponse_Forecast{At: timestamp(&o.At), Goes: uint64(len(o.Goes)), Kept: uint64(o.Meant + len(o.Known)), Alerted: uint64(len(o.Alerted))} //nolint:gosec // they're counts
			for _, id := range o.Goes[:min(len(o.Goes), namedFirst)] {
				name, err := deviceNamed(ctx, tx, org, id)
				if err != nil {
					return err
				}
				f.First = append(f.First, &apiv1.Named{Id: id, Name: name})
			}
			resp.Forecasts = append(resp.Forecasts, f)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// notLonger asks for something that may take so long. If it's late, that's no error, and the transaction can go on.
func notLonger(ctx context.Context, tx pgx.Tx, long time.Duration, ask func(tx pgx.Tx) error) (late bool, err error) {
	err = pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", max(long.Milliseconds(), 1))); err != nil {
			return err
		}
		return ask(tx)
	})
	var pe *pgconn.PgError
	if ctx.Err() == nil && errors.As(err, &pe) && pe.Code == "57014" { // query_canceled
		return true, nil
	}
	return false, err
}

// aboutRuns adds when the first devices go, what has gone, and what holds it up.
func (s settingsService) aboutRuns(ctx context.Context, tx pgx.Tx, org string, now time.Time, rules deletion.Rules, resp *apiv1.ForecastDeletionResponse) error {
	state, err := deletion.StateOf(ctx, tx, org)
	if err != nil {
		return err
	}
	resp.RanAt, resp.RanDeleted, resp.Deleted, resp.MostAtOnce = timestamp(state.Ran), uint32(state.Deleted), uint64(state.Total), deletion.BatchLimit //nolint:gosec // they're counts
	var first *time.Time
	if resp.Incomplete, err = notLonger(ctx, tx, firstTakes, func(tx pgx.Tx) (err error) {
		first, err = deletion.First(ctx, tx, org, "", now, rules)
		return err
	}); err != nil {
		return err
	}
	resp.FirstAt = timestamp(afterNotice(first, state, now))
	counted, err := deletion.WatchedFrom(ctx, tx, org)
	if err != nil {
		return err
	}
	resp.CountedFrom = timestamp(counted)
	paused, err := deletion.PausedBy(ctx, tx, org, now)
	for _, p := range paused {
		resp.Paused = append(resp.Paused, &apiv1.ForecastDeletionResponse_Paused{Site: &apiv1.Named{Id: p.Site, Name: p.SiteName}, Eye: &apiv1.Named{Id: p.Eye, Name: p.EyeName}, Since: timestamp(p.Since)})
	}
	return err
}

// afterNotice puts a time off until people have had their week.
func afterNotice(at *time.Time, state deletion.State, now time.Time) *time.Time {
	if at == nil {
		return nil
	}
	from, told := state.From(now)
	if !told {
		from = now.Add(deletion.Notice)
	}
	if at.Before(from) {
		return &from
	}
	return at
}

// goesAt returns when a device is deleted by itself at the earliest. Nil: it isn't.
func (s *Server) goesAt(ctx context.Context, org, id string) (*time.Time, error) {
	rules, on, err := deletion.RulesOf(ctx, s.pool, org)
	if err != nil || !on {
		return nil, err
	}
	now := s.now()
	state, err := deletion.StateOf(ctx, s.pool, org)
	if err != nil {
		return nil, err
	}
	at, err := deletion.First(ctx, s.pool, org, id, now, rules)
	return afterNotice(at, state, now), err
}

// ConfirmClock implements the service.
func (s settingsService) ConfirmClock(ctx context.Context, req *connect.Request[apiv1.ConfirmClockRequest]) (*connect.Response[apiv1.ConfirmClockResponse], error) {
	who := caller(ctx)
	day, err := time.Parse(time.DateOnly, req.Msg.GetDay())
	if err != nil {
		return nil, refuse(connect.CodeInvalidArgument, "%q isn't a date such as 2026-12-24", cut(req.Msg.GetDay()))
	}
	if err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		var same bool
		var here time.Time
		if err := tx.QueryRow(ctx, `SELECT confirm_clock($1), now()`, day).Scan(&same, &here); err != nil {
			return fmt.Errorf("confirming the date: %w", err)
		}
		if !same {
			return refuse(connect.CodeFailedPrecondition, "you say that it's %s, and this server has %s. If yours is right, the server's clock is wrong and has to be put right first. Nothing was confirmed", day.Format(time.DateOnly), here.UTC().Format(time.DateOnly))
		}
		// There's one clock for all organizations, so each can read that somebody has said so, though not who that was.
		rows, _ := tx.Query(ctx, `SELECT org_id FROM organizations WHERE org_id <> $1 ORDER BY 1`, who.orgID)
		others, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("listing organizations: %w", err)
		}
		for _, org := range others {
			if err := s.writeLogged(ctx, tx, org, "nobody", "", "", logged{"clock.confirmed", day.Format(time.DateOnly), day.Format(time.DateOnly), nil}); err != nil {
				return err
			}
		}
		return s.record(ctx, tx, logged{"clock.confirmed", day.Format(time.DateOnly), day.Format(time.DateOnly), nil})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "somebody has said that the date is right", "day", day.Format(time.DateOnly), "by", who.id)
	return connect.NewResponse(&apiv1.ConfirmClockResponse{}), nil
}
