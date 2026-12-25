//go:build integration

package results

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// When a worker can reach a target again, Configure must still be able
// to change the schedule while the answer waits for the device.
func TestIntegrationNearAnswerLockOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.exec("DELETE FROM owned_networks")
	w.bind("d1", "lan", "2001:db8:5::7")
	w.exec(`UPDATE bindings SET sources = '[{"method": "nd", "reporter": "east"}]'`)
	j := proto.CloneOf(w.ask("d1", "lan"))
	j.Targets = j.GetNearTargets()
	res := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, ports{22: ssh("9.6")}, nil, nil)
	w.exec("UPDATE enrichment_schedule SET too_far_at = now()")
	ctx := t.Context()
	tx, err := w.r.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT FROM devices WHERE org_id='acme' AND device_id='d1' FOR NO KEY UPDATE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.r.apply(ctx, res, w.now) }()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var waiting bool
		if err := w.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", int32(tx.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("answer never waited for the device")
		}
	}
	if _, err := tx.Exec(ctx, "SELECT FROM enrichment_schedule WHERE org_id='acme' AND device_id='d1' FOR UPDATE NOWAIT"); err != nil {
		t.Errorf("answer already holds the schedule: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.want("reachable again", "SELECT too_far_at IS NULL FROM enrichment_schedule", "true")
}
