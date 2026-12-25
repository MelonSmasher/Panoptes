//go:build integration

package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationVisitorBatch(t *testing.T) {
	t.Parallel()
	t.Run("unmark after read", func(t *testing.T) { t.Parallel(); markDuringBatch(t, true) })
	t.Run("edit after read", func(t *testing.T) { t.Parallel(); markDuringBatch(t, false) })
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "before read", true: "retry"}[retry], func(t *testing.T) {
			t.Parallel()
			d := dbtest.New(t)
			w := newWorldOn(t, d)
			i := w.ingest(t, Config{})
			w.guests(t, i)
			w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20"))
			w.mark(t, "v", "203.0.113.0/24", "{50}", w.at(1))
			w.review(t, i, 2)
			if retry {
				if _, err := d.Owner(t).Exec(t.Context(), `CREATE SEQUENCE batch_attempt;
 CREATE FUNCTION retry_batch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
 BEGIN IF nextval('batch_attempt')=1 THEN RAISE serialization_failure; END IF; RETURN NEW; END $$;
 CREATE TRIGGER retry_batch BEFORE UPDATE ON devices FOR EACH ROW EXECUTE FUNCTION retry_batch()`); err != nil {
					t.Fatal(err)
				}
			}
			attempts := 0
			i.cfg.Now = func() time.Time {
				attempts++
				if attempts == 1 && !retry || attempts == 2 && retry {
					w.exec(t, `UPDATE visitor_networks SET removed_at=$1`, w.at(20))
				}
				return w.at(10)
			}
			w.one(t, i, w.arp(w.at(9), macA, "192.0.2.20"))
			w.want(t, "no second announcement", `SELECT count(*) FROM events WHERE type='device.new' AND NOT baseline`, "1")
			w.want(t, "the API clock is ahead", `SELECT count(*) FROM visitor_networks`, "0")
			w.want(t, "ordinary before the reading", whoVisits, macA+" ours ")
		})
	}
}

// Stop the batch at its first device write, after it has read the marks.
// An administrator's edit must wait until that transaction commits.
func markDuringBatch(t *testing.T, remove bool) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v", "203.0.113.0/24", "{50}", w.at(0))
	w.review(t, i, 1)
	// Only so that it ends if nothing ever blocks. Next to others, 15 seconds can be too short.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner := d.Owner(t)
	gate, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(ctx) }()
	if _, err = gate.Exec(ctx, `LOCK TABLE devices IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	env := w.sweepGuests(w.at(2), macA+" 203.0.113.20")
	m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- i.apply(ctx, "acme", []*delivery{{message: m}}) }()
	for {
		var blocked bool
		if err := gate.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE relation='devices'::regclass AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND NOT granted)`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("batch ended early: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	edit := `UPDATE visitor_networks SET vlans='{51}', reviewed_at=NULL`
	if remove {
		edit = `UPDATE visitor_networks SET removed_at=marked_at`
	}
	admin, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Rollback(ctx) }()
	if _, err = admin.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = admin.Exec(ctx, edit)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "55P03" {
		t.Errorf("edit during the batch: %v, want lock timeout", err)
	}
	if err := admin.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.exec(t, edit)
	w.review(t, i, 3)
	want := macA + " visitor active"
	if remove {
		want = macA + " ours active"
	}
	w.want(t, "after the edit", whoIsWhat, want)
}

func TestIntegrationVisitorAlertsBeforeExpiry(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen,visitor_since)
 SELECT 'acme','guest'||n,1,'mac','active',$1,false,$1,$1,$1,$1 FROM generate_series(1,503) n`, w.at(-1500))
	w.exec(t, `UPDATE devices SET status='merged',merged_into='guest1' WHERE device_id='guest502'`)
	w.exec(t, `UPDATE devices SET visitor_since=NULL,alerted_until=$1 WHERE device_id='guest503'`, w.at(-10))
	w.exec(t, `INSERT INTO alerts(org_id,alert_id,type,created_at,content) SELECT org_id,device_id,'alert',$1,json_build_object('event',json_build_object('trigger','new_vuln','device',json_build_object('id',device_id))) FROM devices`, w.at(-5))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := i.reviewVisitors(ctx, "acme", w.at(0)); err != nil {
		t.Fatal(err)
	}
	if err := i.expireDevices(ctx, "acme", w.at(0)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "every guest is protected", `SELECT count(*) FROM devices WHERE status='active' AND alerted_until>now()`, "501")
	w.want(t, "no retirements or merged protection", `SELECT device_id FROM devices WHERE status='retired' OR status='merged' AND alerted_until IS NOT NULL`)
}
