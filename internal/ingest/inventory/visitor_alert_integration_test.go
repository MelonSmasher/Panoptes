//go:build integration

package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationOfficeVisitEndsAlertProtection(t *testing.T) {
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store, engine := New(dbtest.AppOf(pool), Config{}), realEngine(t)
	visit := func(at time.Time) {
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error { return applyTo(ctx, engine, tx, seen(macs[0], ips[0], at)) }); err != nil {
			t.Fatal(err)
		}
	}
	visit(start)
	if _, err := pool.Exec(t.Context(), `UPDATE devices SET visitor_since=$1, alerted_until=now()+interval '1 day' WHERE org_id='acme'`, start); err != nil {
		t.Fatal(err)
	}
	visit(start.Add(time.Minute))
	var joined bool
	if err := pool.QueryRow(t.Context(), `SELECT joined_at IS NOT NULL AND visitor_since IS NULL AND alerted_until IS NULL FROM devices WHERE org_id='acme'`).Scan(&joined); err != nil || !joined {
		t.Fatalf("office visit cleared the deadline: %v, %v", joined, err)
	}
}
