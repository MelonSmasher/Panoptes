//go:build integration

package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// The first attempt locks a before it finds b busy. Both that lock
// and the temporary wait lock must be gone before resolving the MAC
// again. Its owner can change while we wait.
func TestIntegrationBusySweepOwner(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	for _, id := range []string{"a", "b", "c"} {
		must(t, app, insertDevice, "acme", id, "mac", "active", "hq", nil)
	}
	mac := identity.MustParseMAC("00:00:5e:00:53:01")
	must(t, app, `INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES ('acme',$1::text::macaddr,'','b')`, mac.String())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(t.Context()) }()
	const lock = `SELECT 1 FROM devices WHERE org_id='acme' AND device_id=$1 FOR NO KEY UPDATE NOWAIT`
	if _, err := hold.Exec(ctx, lock, "b"); err != nil {
		t.Fatal(err)
	}
	var busy *BusyDevice
	attempts := 0
	err = w.store.Update(ctx, org, func(ctx context.Context, tx *Tx) error {
		attempts++
		if attempts == 2 {
			if _, err := hold.Exec(ctx, lock, "a"); err != nil {
				t.Fatalf("earlier device remained locked: %v", err)
			}
			if _, err := hold.Exec(ctx, `UPDATE device_macs SET device_id='c' WHERE org_id='acme' AND device_id='b'`); err != nil {
				t.Fatal(err)
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := busy.Wait(ctx, tx); err != nil {
				return err
			}
			if _, err := app.Exec(ctx, lock, "b"); err != nil {
				t.Fatalf("wait lock was not released: %v", err)
			}
		}
		devices, err := tx.SweepDevices(ctx, org, []identity.MAC{mac}, []identity.DeviceID{"a"})
		if attempts == 1 {
			if !errors.As(err, &busy) || busy.id != "b" || len(devices) != 0 {
				t.Fatalf("got %d devices, %v, want conflict with b", len(devices), err)
			}
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if len(devices) != 2 || devices[0].ID != "a" || devices[1].ID != "c" {
			t.Errorf("changed MAC owner was not read again: %v", devices)
		}
		for _, id := range []string{"a", "c"} {
			if _, err := app.Exec(ctx, lock, id); codeOf(err) != "55P03" {
				t.Errorf("missing lock on %s: %v", id, err)
			}
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("got %d attempts, want one retry: %v", attempts, err)
	}
}
