//go:build integration

package deletion

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// The forecast asks is_alerted once per candidate. EXPLAIN of the forecast
// hides the scans inside that function, so count the tuples in its transaction.
func TestIntegrationForecastSkipsUnrelatedAlerts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "old", "retired", false, 900*day, nil)
	f.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content)
		SELECT 'acme', 'a' || n, 'alert', now(), json_build_object('event', json_build_object('device', json_build_object('id', 'd' || n)))
		FROM generate_series(1, 3000) n`)
	if _, err := f.owner.Exec(t.Context(), "ANALYZE alerts"); err != nil {
		t.Fatal(err)
	}
	err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
		o, err := Foresee(t.Context(), tx, "acme", now, now, rules)
		if err != nil {
			return err
		}
		if len(o.Goes) != 1 || o.Goes[0] != "old" {
			t.Fatalf("unexpected forecast: %+v", o)
		}
		var read int64
		if err := tx.QueryRow(t.Context(), `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relid = 'alerts'::regclass`).Scan(&read); err != nil {
			return err
		}
		if read > 10 {
			t.Errorf("read %d unrelated alerts for one device", read)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Active devices do not appear even in the two-year forecast. In particular,
// don't count the days that somebody watched each of them.
func TestIntegrationForecastSkipsActiveDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'active', now(), false, now() - interval '10 days', now() - interval '10 days', now() - interval '10 days'
		FROM generate_series(1, 100) n`)
	err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
		o, err := Foresee(t.Context(), tx, "acme", now.Add(730*day), now, rules)
		if err != nil {
			return err
		}
		if len(o.Goes) != 0 {
			t.Fatalf("unexpected forecast: %+v", o)
		}
		var read int64
		if err := tx.QueryRow(t.Context(), `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relid = 'watched_days'::regclass`).Scan(&read); err != nil {
			return err
		}
		if read != 0 {
			t.Errorf("read %d watched days for active devices", read)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
