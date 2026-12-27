//go:build integration

package ingest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A second transaction hears from a quiet address after the first has
// selected it. NOWAIT also catches the old binding-first lock without a hang.
type heardWhileDeciding struct {
	absence.Loader
	heard func(context.Context) error
}

func (l *heardWhileDeciding) Bindings(ctx context.Context, q absence.Query) ([]identity.Binding, error) {
	rows, err := l.Loader.Bindings(ctx, q)
	if err == nil && len(rows) > 0 && l.heard != nil {
		err = l.heard(ctx)
		l.heard = nil
	}
	return rows, err
}

func TestIntegrationAbsenceRechecksBeforeClosing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{Freshness: 5 * time.Minute})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	for m := 0.0; m < 12; m += 0.5 {
		w.deliver(t, i, w.arp(w.at(m), macR, "192.0.2.1"))
	}
	now := w.at(7)
	tries := 0
	err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		tries++
		l := &heardWhileDeciding{Loader: tx.Absence(now)}
		if tries == 1 {
			l.heard = func(ctx context.Context) error {
				return pgx.BeginFunc(ctx, w.pool, func(other pgx.Tx) error {
					var id string
					if err := other.QueryRow(ctx, `SELECT binding_id FROM bindings WHERE org_id = 'acme' AND ip = '192.0.2.10' AND closed_at IS NULL FOR UPDATE NOWAIT`).Scan(&id); err != nil {
						return fmt.Errorf("locking quiet binding during discovery: %w", err)
					}
					_, err := other.Exec(ctx, `UPDATE bindings SET last_observed = $2 WHERE org_id = 'acme' AND binding_id = $1`, id, w.at(6))
					return err
				})
			}
		}
		return i.decideAbsence(ctx, tx, l, "acme", now, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	if tries != 2 {
		t.Fatalf("got %d transactions, want one retry after fresh evidence", tries)
	}
	w.has(t, "after the late observation", "192.0.2.10", macA+" open ")
	w.want(t, "no false absence", `SELECT status FROM devices JOIN device_macs USING (org_id, device_id) WHERE mac = '`+macA+`'`, "active")
}
