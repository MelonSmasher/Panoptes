//go:build integration

package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// Ingest has read that an address is a device's, and somebody deletes the device before it reads that one. Then everything is read
// again, because nothing may be made of an address that points to nobody.
func TestIntegrationADeviceIsDeletedBetweenTwoReads(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	deletiontest.Allow(t, d.App, "acme")
	for _, id := range []string{"going", "staying"} {
		must(t, d.App, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, id)
	}
	read := func(ctx context.Context, tx *Tx, ids ...identity.DeviceID) []identity.Device {
		devices, err := tx.Devices(ctx, "acme", nil, ids)
		if err != nil {
			t.Fatal(err)
		}
		return devices
	}
	times := 0
	if err := New(d.App, Config{}).Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		if times++; times == 1 {
			deletiontest.Delete(t, d.App, "acme", "going")
			_, err := tx.Devices(ctx, "acme", nil, []identity.DeviceID{"going", "staying"})
			return err
		}
		if got := read(ctx, tx, "staying"); len(got) != 1 {
			t.Errorf("there are %d devices, want the one that stays", len(got))
		}
		return nil
	}); err != nil || times != 2 {
		t.Errorf("it's done %d times, want twice (%v)", times, err)
	}
	// One that never was isn't waited for.
	times = 0
	if err := New(d.App, Config{}).Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		times++
		if got := read(ctx, tx, "nobody", "staying"); len(got) != 1 {
			t.Errorf("there are %d devices, want one", len(got))
		}
		return nil
	}); err != nil || times != 1 {
		t.Errorf("it's done %d times, want once (%v)", times, err)
	}
}

func TestIntegrationWriteParted(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	now := time.Now().UTC().Truncate(time.Second)
	must(t, d.App, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'gear', 1, 'infrastructure', 'active', $1, false, $1, $1, $1),
		       ('acme', 'host1', 1, 'mac', 'active', $1, false, $1, $1, $1)`, now)
	must(t, d.App, `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '192.0.2.20', 'gear')`)
	must(t, d.App, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b1', 'lan', '192.0.2.20', '00:00:5e:00:53:13', 'gear', 1, $1, $1, $1, '5 minutes')`, now)

	if err := New(d.App, Config{}).Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		return tx.Write(ctx, &identity.Changes{
			Parted: [][2]identity.DeviceID{{"gear", "host1"}},
			Devices: []identity.DeviceChange{{
				Device: identity.Device{
					ID: "host2", Org: "acme", Kind: identity.KindMAC, Status: identity.StatusActive,
					StatusAt: now, FirstSeen: now, LastSeen: now, IndexedLastSeen: now, Version: 1,
					MACs: []identity.DeviceMAC{{MAC: identity.MustParseMAC("00:00:5e:00:53:13")}},
				},
			}},
		})
	}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"host1", "host2"} {
		var n int
		if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM parted_devices WHERE org_id='acme' AND device_id=$1 AND other_device_id='gear'`, host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("parted_devices(%s, gear) count = %d, want 1", host, n)
		}
	}
}
