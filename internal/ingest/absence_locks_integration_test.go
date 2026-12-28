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

// The sweep first locks the address that answered. If the absence
// decision needs another writer's address, the retry must wait before
// reclaiming the first one. Otherwise the two writers can deadlock.
func TestIntegrationBusyAddressAfterSweep(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const here = macR + " 192.0.2.140"
	w.deliver(t, i, w.sweep(w.at(0), here, macA+" 192.0.2.80", macB+" 192.0.2.90"))
	w.deliver(t, i, w.sweep(w.at(30), here))
	w.has(t, "one miss", "192.0.2.80", macA+" open ")
	env := w.sweep(w.at(90), here)
	m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	hold, err := w.seen.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(t.Context()) }()
	const lock = `SELECT 1 FROM addresses WHERE org_id='acme' AND address_space_id='lan' AND ip=$1::text::inet FOR UPDATE NOWAIT`
	if tag, err := hold.Exec(ctx, lock, "192.0.2.90"); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("locking the missing address: %v", err)
	}
	del := &delivery{message: m}
	done := make(chan error, 1)
	go func() { done <- i.apply(ctx, "acme", []*delivery{del}) }()
	for {
		select {
		case err := <-done:
			t.Fatalf("sweep ended before the address wait: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
		var blocked bool
		if err := w.seen.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, hold.Conn().PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
	}
	// The second miss closes both .80 and .90. Waiting for .90 must
	// not retain either .80 or the address that answered.
	tag, lockErr := hold.Exec(ctx, `SELECT 1 FROM addresses WHERE org_id='acme' AND address_space_id='lan'
        AND ip IN ('192.0.2.80','192.0.2.140') FOR UPDATE NOWAIT`)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if del.refused != nil {
		t.Fatal(del.refused)
	}
	if lockErr != nil || tag.RowsAffected() != 2 {
		t.Errorf("retained an address during the wait: %v", lockErr)
	}
	w.has(t, "two misses", "192.0.2.80", macA+" absent 91")
	w.has(t, "two misses", "192.0.2.90", macB+" absent 91")
	w.has(t, "answered throughout", "192.0.2.140", macR+" open ")
	w.want(t, "one record per sweep", "SELECT count(*) FROM collection_runs", "3")
}
