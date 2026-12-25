//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// A whole-block result must lock all of the job's addresses before lockBlockStateIf
// locks the device via deletion.Held; otherwise a concurrent transaction that locks
// addresses before devices (such as delete_device_checked) deadlocks.
func TestIntegrationAddressesBeforeDevices(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		outcome enrichv1.JobOutcome
	}{
		{"final part", complete},
		{"middle part", enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("one", home, usualTwo)
			w.step(day)
			j := w.block("one")
			res := w.blockResult(j, tc.outcome, 1024, usualTwo, nil, false, false, false, false)

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			deadlocks := func() int64 {
				t.Helper()
				if _, err := w.pool.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
					t.Fatal(err)
				}
				var n int64
				if err := w.pool.QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := deadlocks()

			tx, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if _, err := tx.Exec(ctx, `SELECT FROM addresses WHERE org_id = 'acme' AND address_space_id = 'lan' AND ip = $1 FOR UPDATE`, home); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() {
				done <- w.r.apply(ctx, res, w.now)
			}()

			// Wait until apply is blocked on the addresses row lock.
			for {
				var waiting bool
				if err := w.pool.QueryRow(ctx, `SELECT EXISTS (
					SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid)
					WHERE a.datname = current_database() AND NOT l.granted
				)`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("apply returned before waiting on addresses: %v", err)
				case <-ctx.Done():
					t.Fatal("timed out waiting for apply to block on addresses")
				case <-time.After(10 * time.Millisecond):
				}
			}

			// Canonical order (as in delete_device_checked): addresses first, then devices FOR UPDATE.
			if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = 'acme' AND device_id = 'one' FOR UPDATE`); err != nil {
				t.Fatalf("canonical addresses -> devices order failed (deadlock): %v", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("apply failed: %v", err)
			}
			// Flush/poll stats briefly in case apply was chosen as the deadlock victim and retried.
			if after := deadlocks(); after != before {
				t.Fatalf("deadlocks increased from %d to %d (apply locked devices before addresses)", before, after)
			}
		})
	}
}
