//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationScanRetries(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"device.scan_requested", "device.scans_changed", "device.scan_cancelled"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			d := dbtest.New(t)
			f := newFixtureOn(t, d.App)
			f.networks()
			f.device("acme", "dev", "active")
			f.bind("acme", "dev", "lan", "192.0.2.10", f.clock.now(), "", time.Time{})
			f.exec("INSERT INTO owned_networks (org_id,cidr) VALUES ('acme','192.0.2.0/24')")
			f.staffed("lan")
			b := f.as("acme-admin").scans()
			if action == "device.scan_cancelled" {
				call(t, b.ScanNow, &apiv1.ScanNowRequest{DeviceId: "dev"})
			}
			f.srv.changed = newLimiter(1, time.Hour, f.clock.now)
			// The call holds the caller FOR SHARE. Stop it after it spent
			// its allowance, then ask for the caller FOR UPDATE.
			if _, err := d.Owner(t).Exec(ctx, `
				CREATE FUNCTION public.stop_scan() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN PERFORM pg_advisory_xact_lock(871); RETURN NEW; END $$;
				CREATE TRIGGER stop_scan AFTER INSERT ON public.audit_log FOR EACH ROW EXECUTE FUNCTION public.stop_scan()`); err != nil {
				t.Fatal(err)
			}
			conn, err := pgx.Connect(ctx, d.SuperURL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close(ctx) }()
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "SET LOCAL deadlock_timeout='30s'; SELECT pg_advisory_xact_lock(871)"); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var callErr error
				switch action {
				case "device.scan_requested":
					_, callErr = b.ScanNow(ctx, connect.NewRequest(&apiv1.ScanNowRequest{DeviceId: "dev"}))
				case "device.scans_changed":
					_, callErr = b.UpdateScanSettings(ctx, connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "dev", Settings: &apiv1.ScanSettings{EveryHours: 9}}))
				case "device.scan_cancelled":
					_, callErr = b.CancelScan(ctx, connect.NewRequest(&apiv1.CancelScanRequest{DeviceId: "dev"}))
				}
				done <- callErr
			}()
			for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
				select {
				case err := <-done:
					t.Fatalf("call returned before waiting: %v", err)
				default:
				}
				var waiting bool
				if err := f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", int32(conn.PgConn().PID())).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				if time.Since(start) > 10*time.Second {
					t.Fatal("never waited for the audit row")
				}
			}
			if _, err := tx.Exec(ctx, "SELECT FROM users WHERE user_id='acme-admin' FOR UPDATE"); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err, f.log.String())
			}
			if _, ok := f.srv.changed.take("acme-admin", 1); ok {
				t.Fatal("did not charge the change")
			}
			state := map[string]string{
				"device.scan_requested": "SELECT FROM enrichment_schedule WHERE asked_at IS NOT NULL AND reason='requested'",
				"device.scans_changed":  "SELECT FROM enrichment_settings WHERE every=interval '9 hours'",
				"device.scan_cancelled": "SELECT FROM enrichment_schedule WHERE asked_at IS NULL AND reason='scheduled'",
			}[action]
			var once bool
			if err := f.pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM audit_log WHERE action=$1)=1 AND (SELECT count(*) FROM ("+state+") s)=1", action).Scan(&once); err != nil || !once {
				t.Fatalf("expected one change and one audit row: %v, %v", once, err)
			}
		})
	}
}
