//go:build integration

package inventory

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// The second read of bindings must never turn into a wait for an address
// while holding a device. Force the two ways it can turn up a new address.
type orderedDeviceLoader struct {
	*Tx
	t             *testing.T
	locked        bool
	batches       [][]identity.AddrKey
	beforeDevices func()
}

func (l *orderedDeviceLoader) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	l.batches = append(l.batches, slices.Clone(keys.Addrs))
	if l.locked {
		l.t.Errorf("asked for %v after locking a device", keys.Addrs)
	}
	return l.Tx.Addresses(ctx, keys)
}

func (l *orderedDeviceLoader) Devices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	if !l.locked && l.beforeDevices != nil {
		l.beforeDevices()
	}
	l.locked = true
	return l.Tx.Devices(ctx, org, macs, ids)
}

func TestIntegrationPlanDeviceAddresses(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	w := newTwin(t, app)
	must(t, app, insertDevice, "acme", "one", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "two", "mac", "active", "branch", nil)
	must(t, app, insertDevice, "acme", "old", "mac", "merged", nil, "one")
	must(t, app, insertDevice, "acme", "older", "mac", "merged", nil, "old")
	must(t, app, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES
        ('acme','00:00:5e:00:53:01','','one'),('acme','00:00:5e:00:53:01','lab','two')`)
	must(t, app, insertBinding, "b1", "lan", "192.0.2.1", "one", nil, nil)
	must(t, app, insertBinding, "b2", "lab", "192.0.2.2", "two", "2026-12-02", "taken")
	for _, id := range []identity.DeviceID{"older", "one"} {
		tries := 0
		err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			tries++
			l := &orderedDeviceLoader{Tx: tx, t: t}
			if id == "one" && tries == 1 {
				l.beforeDevices = func() {
					// Another transaction adds a binding between discovery and locking.
					must(t, app, insertBinding, "b3", "lab", "192.0.2.3", "two", nil, nil)
				}
			}
			_, err := w.pg.LoadDevices(ctx, l, org, id)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if id == "one" {
			want = 2
		}
		if tries != want {
			t.Errorf("loading %s took %d transactions, want %d", id, tries, want)
		}
	}

	// Undo also knows the address in the merge record. It sorts *after*
	// the sibling's addresses and must be locked in the same batch.
	key := func(space identity.SpaceID, ip string) identity.AddrKey {
		return identity.AddrKey{Space: space, IP: netip.MustParseAddr(ip)}
	}
	original := key("lan", "192.0.2.1")
	record := &identity.Record{Held: []identity.Binding{{ID: "b1", Addr: original}}}
	tries := 0
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tries++
		l := &orderedDeviceLoader{Tx: tx, t: t}
		want := []identity.AddrKey{key("lab", "192.0.2.2"), key("lab", "192.0.2.3"), original}
		if tries == 1 {
			l.beforeDevices = func() {
				// A contested binding belongs to the undo record's device.
				// Only the undo reread sees it, never CurrentBindings.
				must(t, app, insertBinding, "b4", "lan", "192.0.2.4", "one", "2026-12-02", "contested")
			}
		} else {
			want = append(want, key("lan", "192.0.2.4"))
		}
		_, err := w.pg.LoadUnmerge(ctx, l, org, "one", "old", record, start)
		if len(l.batches) != 1 || !slices.Equal(l.batches[0], want) {
			t.Errorf("address lock batches %v, want a single batch %v", l.batches, want)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if tries != 2 {
		t.Errorf("undo took %d transactions, want 2", tries)
	}
}
