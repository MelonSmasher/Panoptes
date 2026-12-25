package api

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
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
