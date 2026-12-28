//go:build integration

package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func TestIntegrationPollAddressSet(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	must(t, app, insertDevice, "acme", "one", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "two", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "three", "mac", "active", "hq", nil)
	must(t, app, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id)
		VALUES ('acme','00:00:5e:00:53:01','','two')`)
	must(t, app, insertBinding, "b1", "lan", "192.0.2.1", "two", nil, nil)
	must(t, app, `INSERT INTO addresses (org_id,address_space_id,ip,generation) VALUES ('acme','lan','192.0.2.1',3)`)
	m := identity.MustParseMAC("00:00:5e:00:53:01")
	first := identity.Poll{Org: org, Device: "one"}
	second := identity.Poll{Org: org, MACs: []identity.MAC{m}}
	run := func(change func()) {
		t.Helper()
		tries := 0
		err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			tries++
			plan, err := tx.PlanPolls(ctx, []identity.DeviceID{first.Device}, second.MACs)
			if err != nil {
				return err
			}
			if _, err := w.pg.LoadPoll(ctx, plan, first); err != nil {
				return err
			}
			if tries == 1 {
				if change != nil {
					change()
				} else {
					// A competing transaction cannot acquire even a key-share
					// lock on the second address while we hold the first device.
					_, err := app.Exec(ctx, `SELECT 1 FROM addresses WHERE org_id='acme' AND ip='192.0.2.1' FOR KEY SHARE NOWAIT`)
					if codeOf(err) != "55P03" {
						t.Fatalf("second address was not locked for update: %v", err)
					}
				}
			}
			if _, err := w.pg.LoadPoll(ctx, plan, second); err != nil {
				return err
			}
			return plan.Check()
		})
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if change != nil {
			want = 2
		}
		if tries != want {
			t.Fatalf("got %d attempts, want %d", tries, want)
		}
	}
	run(nil)
	// An owner gains an address after the preview. It needs to be
	// locked on a new attempt before either device.
	run(func() { must(t, app, insertBinding, "b2", "lan", "192.0.2.2", "two", nil, nil) })
	must(t, app, insertBinding, "b3", "lan", "192.0.2.3", "two", nil, nil)
	// A missing third row was reserved, but a concurrent move means
	// no poll needs it anymore. No placeholder may survive the retry.
	run(func() {
		must(t, app, `UPDATE device_macs SET device_id='three' WHERE org_id='acme' AND device_id='two'`)
	})
	var n int
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM addresses WHERE org_id='acme'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("got %d addresses, want two: %v", n, err)
	}
}

func TestIntegrationPollMissingAddresses(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	// Each of these polls needs a different blank address row. Learning
	// only one new key per attempt would exhaust the retry budget.
	var ids []identity.DeviceID
	for j := range attempts + 2 {
		id := fmt.Sprintf("owner-%d", j)
		ids = append(ids, identity.DeviceID(id))
		must(t, app, insertDevice, "acme", id, "mac", "active", "hq", nil)
		must(t, app, insertBinding, id, "lan", fmt.Sprintf("192.0.2.%d", j+1), id, nil, nil)
	}
	tries := 0
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tries++
		plan, err := tx.PlanPolls(ctx, ids, nil)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := w.pg.LoadPoll(ctx, plan, identity.Poll{Org: org, Device: id}); err != nil {
				return err
			}
		}
		return plan.Check()
	})
	if err != nil || tries != 1 {
		t.Fatalf("loading %d polls in %d attempts: %v", len(ids), tries, err)
	}
	var n int
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM addresses WHERE org_id='acme'`).Scan(&n); err != nil || n != len(ids) {
		t.Fatalf("got %d addresses, want %d: %v", n, len(ids), err)
	}
}

// Even an empty cache table can settle a claim before its hold ends.
// A newly visible claim must restart the transaction before it is read.
func TestIntegrationCacheClaimAfterPreview(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	keys := identity.Keys{
		Org: org, DueBy: start,
		Tables:  []identity.TableSince{{Table: identity.Table{Router: "r1"}, Since: start}},
		Chances: []identity.Chance{{Space: "lan", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Since: start}},
	}
	tries := 0
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tries++
		addrs, err := tx.PlanCacheAddresses(ctx, keys)
		if err != nil {
			return err
		}
		plan, err := tx.PlanPolls(ctx, nil, nil, addrs...)
		if err != nil {
			return err
		}
		plan.ExpectCache(nil)
		if tries == 1 {
			must(t, app, `INSERT INTO addresses (org_id,address_space_id,ip,claim_since,claim_last,claim_hold_until)
                VALUES ('acme','lan','192.0.2.40',$1,$1,$2)`, start, start.Add(time.Hour))
		}
		rows, planned, err := tx.PlannedLookups(ctx, keys)
		if err != nil {
			return err
		}
		if !planned || len(rows) != 1 || rows[0].Key.IP != netip.MustParseAddr("192.0.2.40") {
			t.Errorf("cache claim missing from planned read: planned=%t rows=%v", planned, rows)
		}
		return nil
	})
	if err != nil || tries != 2 {
		t.Fatalf("got %d attempts, want one retry: %v", tries, err)
	}
}

// A row that was visible to the cache preview can disappear before
// reservation. The retry must leave no blank behind from the first try.
func TestIntegrationDeletedCacheAddress(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	const insert = `INSERT INTO addresses (org_id,address_space_id,ip) VALUES ('acme','lan','192.0.2.40')`
	must(t, app, insert)
	key := identity.AddrKey{Space: "lan", IP: netip.MustParseAddr("192.0.2.40")}
	tries := 0
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tries++
		if tries == 1 {
			must(t, app, `DELETE FROM addresses WHERE org_id='acme' AND ip='192.0.2.40'`)
		} else {
			// A previous failed attempt must have rolled back its insert.
			must(t, app, insert)
		}
		plan, err := tx.PlanPolls(ctx, nil, nil, key)
		if err != nil {
			return err
		}
		if err := plan.RequireExisting([]identity.AddrKey{key}); err != nil {
			return err
		}
		return plan.Check(key)
	})
	if err != nil || tries != 2 {
		t.Fatalf("got %d attempts, want one retry: %v", tries, err)
	}
}
