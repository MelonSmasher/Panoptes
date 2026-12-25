//go:build integration

package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// moveOut has everything that the first site had move to another one, so that nothing stops somebody
// from deleting it, and deletes it.
func (w *world) moveOut(t testing.TB) {
	t.Helper()
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'branch', 'Branch', 'lan')`)
	for _, table := range []string{"ranges", "eyes", "infrastructure_devices"} {
		w.exec(t, `UPDATE `+table+` SET site_id = 'branch' WHERE site_id = 'hq'`)
	}
	w.exec(t, `DELETE FROM sites WHERE site_id = 'hq'`)
}

const whereTheyAre = `SELECT host(b.ip) AS a, d.kind AS b, d.site_id AS c FROM bindings b JOIN devices d USING (org_id, device_id)
	WHERE b.closed_at IS NULL AND b.ip << '198.51.100.0/24' AND d.kind <> 'infrastructure' ORDER BY b.ip`

// An answer waits for its MAC, and meanwhile somebody deletes the site that it was given at. The device that
// it becomes has none then, and nothing else waits for it.
func TestIntegrationASiteGoesWhileAnAnswerWaits(t *testing.T) {
	t.Parallel()
	var now time.Time
	w, n, i := behindARouter(t, Config{Now: func() time.Time { return now }})
	now = w.at(1)
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	now = w.at(11)
	w.one(t, i, w.answers(w.at(10), "198.51.100.10"))
	w.want(t, "who's there while the answer waits", whereTheyAre)
	w.want(t, "what waits", `SELECT host(ip) AS a FROM addresses WHERE claim_since IS NOT NULL`, "198.51.100.10")
	w.moveOut(t)

	// The next message of anybody is what the wait ends with.
	now = w.at(60 * 48)
	w.one(t, i, w.arp(now.Add(-time.Minute), macA, "192.0.2.10"))
	w.want(t, "the devices", `SELECT kind AS a, site_id AS b FROM devices WHERE kind <> 'infrastructure' ORDER BY 1`, "mac branch", "provisional -")
	w.want(t, "who's there afterwards", whereTheyAre, "198.51.100.10 provisional -")
}

// A router lists a host all the time, and somebody deletes the site that it was first listed at.
func TestIntegrationASiteGoesWhileARouterListsAHost(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	read := func(minutes float64) {
		t.Helper()
		w.one(t, i, only(n.read(t, w, w.at(minutes), "router-1"), cache)...)
	}
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	n.boxes["router-1"].cache["198.51.100.10"] = farA
	read(5)
	w.want(t, "where the host is", whereTheyAre, "198.51.100.10 mac hq")
	w.moveOut(t)
	read(10)
	w.want(t, "where the host is afterwards", whereTheyAre, "198.51.100.10 mac branch")
}

// Two of a host's MACs are split up after the site that both were seen at is gone.
func TestIntegrationASiteGoesBeforeASplit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.one(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(1), macB, "192.0.2.11"))
	ids := w.query(t, `SELECT device_id AS a FROM device_macs ORDER BY mac`)
	a, b := identity.DeviceID(ids[0]), identity.DeviceID(ids[1])
	operate := func(what string, fn func(st *identity.State) (*identity.Changes, error)) {
		t.Helper()
		if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			st, err := i.engine.LoadDevices(ctx, tx, "acme", a, b)
			if err != nil {
				return err
			}
			ch, err := fn(st)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	operate("a merge", func(st *identity.State) (*identity.Changes, error) { return i.engine.Merge(st, a, b, w.at(2)) })
	w.moveOut(t)
	operate("a split", func(st *identity.State) (*identity.Changes, error) {
		_, ch, err := i.engine.Split(st, b, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: identity.MustParseMAC(macA)}}}, w.at(3))
		return ch, err
	})
	w.want(t, "the devices", `SELECT m.mac AS a, d.site_id AS b FROM device_macs m JOIN devices d USING (org_id, device_id) ORDER BY 1`, macA+" -", macB+" -")
}
