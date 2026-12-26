//go:build integration

package api

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// endedOnce makes a call whose transaction Postgres ends once, at its very end, because it and another one wait for each other. By
// then it has to hold the lock of the switches, so that ingest and the others who write about them can't come in between.
// table is one that the call writes to.
func endedOnce(t *testing.T, d *dbtest.DB, table string, call func() error) error {
	t.Helper()
	ctx := t.Context()
	// Wait at COMMIT, so that even what's asked last, like whether to import, has happened.
	name := pgx.Identifier{"public", table}.Sanitize()
	if _, err := d.Owner(t).Exec(ctx, `
		CREATE FUNCTION public.stop_switch() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_advisory_xact_lock(872); RETURN NULL; END $$;
		CREATE CONSTRAINT TRIGGER stop_switch AFTER INSERT OR UPDATE OR DELETE ON `+name+`
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.stop_switch()`); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET LOCAL deadlock_timeout='30s'; SELECT pg_advisory_xact_lock(872)"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- call() }()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("the call returned before its commit: %v", err)
		default:
		}
		var waiting bool
		if err := d.App.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", int32(conn.PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the call never waited at its commit")
		}
	}
	var free bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended('switches acme',0))").Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free {
		t.Error("it doesn't hold the lock of the switches")
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('settings acme',0))"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return <-done
}

func TestIntegrationSwitchRetries(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"added", "changed", "deleted", "out_of_service", "brought_back", "import"} {
		t.Run(op, func(t *testing.T) {
			ctx := t.Context()
			d := dbtest.New(t)
			f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
			f.networks()
			onlyAcme(t, d)
			eye := f.enrolled("acme", "east")
			b := f.as("acme-admin").infrastructure()
			create := &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}
			var id string
			if op != "added" && op != "import" {
				id = call(t, b.CreateInfrastructureDevice, create).GetDevice().GetInfrastructureDeviceId()
			}
			if op == "brought_back" {
				call(t, b.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			}
			f.srv.changed = newLimiter(1, time.Hour, f.clock.now)
			before, confirmations := eye.config().GetVersion(), 0
			err := endedOnce(t, d, "infrastructure_devices", func() error {
				switch op {
				case "added":
					_, err := b.CreateInfrastructureDevice(ctx, connect.NewRequest(create))
					return err
				case "changed":
					_, err := b.UpdateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "Renamed", "10.0.0.1")}))
					return err
				case "deleted":
					_, err := b.DeleteInfrastructureDevice(ctx, connect.NewRequest(&apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id}))
					return err
				case "out_of_service":
					_, err := b.TakeInfrastructureDeviceOutOfService(ctx, connect.NewRequest(&apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id}))
					return err
				case "brought_back":
					_, err := b.BringInfrastructureDeviceBack(ctx, connect.NewRequest(&apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: id}))
					return err
				}
				i := &SwitchImport{infrastructureService{f.srv}}
				results, err := i.Run(ctx, []ImportedSwitch{imported("10.0.0.1", "Core")}, "acme East", func([]ImportResult, []byte) bool { confirmations++; return true })
				if err == nil && (len(results) != 1 || results[0].State != ImportAdded) {
					err = fmt.Errorf("unexpected import result %v", results)
				}
				return err
			})
			if err != nil {
				t.Fatal(err, f.log.String())
			}
			action := "switch." + op
			if op == "import" {
				action = "switch.added"
				if confirmations != 1 {
					t.Fatalf("confirmed %d times", confirmations)
				}
			} else if _, ok := f.srv.changed.take("acme-admin", 1); ok {
				t.Fatal("change was not charged")
			}
			var audits, messages int
			if err := f.pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM audit_log WHERE action=$1),(SELECT count(*) FROM outbox WHERE subject=$2)", action, wire.EyeConfigSubject("acme", "east")).Scan(&audits, &messages); err != nil {
				t.Fatal(err)
			}
			if audits != 1 || eye.config().GetVersion() != before+1 || uint64(messages) != before+1 {
				t.Fatalf("audit rows %d, messages %d, version before %d, after %d", audits, messages, before, eye.config().GetVersion())
			}
		})
	}
}

// Other secrets for a login are written for each switch that has it, and that it was read before is forgotten. Ingest writes about both as well, so
// it takes turns with that, and is tried again.
func TestIntegrationALoginChangesInTurn(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
	f.networks()
	onlyAcme(t, d)
	eye := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v3("shared")}).GetLogin().GetLoginId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}}})
	before := eye.config().GetVersion()
	if err := endedOnce(t, d, "infrastructure_snmp", func() error {
		_, err := s.UpdateSnmpLogin(t.Context(), connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v3("other")}))
		return err
	}); err != nil {
		t.Fatal(err, f.log.String())
	}
	if after := eye.config(); after.GetVersion() != before+1 || after.GetInfrastructureDevices()[0].GetLoginChange().GetNewCredentials().GetUser().GetName() != "other" {
		t.Errorf("before it, the config was version %d, and now it's %v", before, after)
	}
	onlyOne(t, d, "audit_log WHERE action = 'snmp_login.changed'")
}

// Both presses start tries or end them, which ingest writes to as well. So they take turns with it, and are tried again too. What the
// first try has noted doesn't count for the second.
func TestIntegrationPressesAreTriedAgain(t *testing.T) {
	t.Parallel()
	t.Run("SNMPv3", func(t *testing.T) {
		t.Parallel()
		d := dbtest.New(t)
		y := newYardOn(t, d)
		y.there(1, "10.0.0.1", true)
		y.answers("10.0.0.1", engineNo(1))
		req := y.pressing(y.list())
		var resp *apiv1.ReadGearResponse
		if err := endedOnce(t, d, "management_networks", func() error {
			r, err := y.s.ReadGear(t.Context(), connect.NewRequest(req))
			if err == nil {
				resp = r.Msg
			}
			return err
		}); err != nil {
			t.Fatal(err, y.log.String())
		}
		if resp.GetReading() != 1 || len(resp.GetChanged()) != 0 {
			t.Errorf("the press says %v", resp)
		}
		y.tries("after the press", "10.0.0.1")
		onlyOne(t, d, "audit_log WHERE action = 'management_network.gear_chosen'", "gear_tries")
	})
	t.Run("SNMPv2c", func(t *testing.T) {
		t.Parallel()
		d := dbtest.New(t)
		p := newPressingOn(t, d, false)
		req := p.request()
		var resp *apiv1.ReadGearOverV2CResponse
		if err := endedOnce(t, d, "infrastructure_devices", func() error {
			r, err := p.b.infrastructure().ReadGearOverV2C(t.Context(), connect.NewRequest(req))
			if err == nil {
				resp = r.Msg
			}
			return err
		}); err != nil {
			t.Fatal(err, p.log.String())
		}
		if resp.GetReading() != 1 || len(resp.GetNotRead()) != 0 {
			t.Errorf("the press says %v", resp)
		}
		onlyOne(t, d, "audit_log WHERE action = 'switch.read_by_press'", "infrastructure_devices")
	})
}

func onlyOne(t *testing.T, d *dbtest.DB, from ...string) {
	t.Helper()
	for _, rows := range from {
		var n int
		if err := d.App.QueryRow(t.Context(), "SELECT count(*) FROM "+rows).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("there are %d of %s, want 1", n, rows)
		}
	}
}
