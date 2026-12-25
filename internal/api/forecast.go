package api

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// foreseen is how far the forecasts look ahead.
	halfAYear, twoYears = 182 * 24 * time.Hour, 730 * 24 * time.Hour
	// namedFirst is how many devices each has with their names.
	namedFirst = 5
	// foreseeingTakes is how long it may take.
	foreseeingTakes = 20 * time.Second
)

// ForecastDeletion implements the service.
func (s settingsService) ForecastDeletion(ctx context.Context, _ *connect.Request[apiv1.ForecastDeletionRequest]) (*connect.Response[apiv1.ForecastDeletionResponse], error) {
	org, now := caller(ctx).orgID, s.now()
	resp := &apiv1.ForecastDeletionResponse{}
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
		for _, ahead := range []time.Duration{0, halfAYear, twoYears} {
			o, err := deletion.Foresee(ctx, tx, org, now.Add(ahead), now, rules)
			if err != nil {
				return err
			}
			f := &apiv1.ForecastDeletionResponse_Forecast{At: timestamp(&o.At), Goes: uint64(len(o.Goes)), Kept: uint64(o.Meant), Alerted: uint64(o.Alerted)} //nolint:gosec // they're counts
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
