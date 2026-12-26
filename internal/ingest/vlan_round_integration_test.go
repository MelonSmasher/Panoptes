//go:build integration

package ingest

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

func TestIntegrationOneReadingOfTheVLANs(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "core-1", "access-1")
	n.reads(t, w, i, 60, "core-1", "access-1")
	const waiting = `SELECT context AS a FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL ORDER BY 1`
	const at = `SELECT port AS a FROM locations WHERE mac = '` + pc + `' AND current`
	const polls = `SELECT count(*) AS a FROM forwarding_polls WHERE infrastructure_device_id = 'access-1'`
	round := func(minute float64, port int) []*envelopev1.Envelope {
		n.plug(pc, "access-1", port, 30)
		return only(n.read(t, w, w.at(minute), "access-1"), fdb)
	}
	late := round(180, 3)
	first := round(200, 4)
	w.one(t, i, about(first, 30, 1)...)
	// The same table, with a different message ID, is still one table.
	w.one(t, i, about(round(200, 4), 30)...)
	w.want(t, "the incomplete reading waits", waiting, "vlan 1", "vlan 30")
	w.want(t, "nothing half read", polls, "6")
	w.want(t, "no move yet", at, "0/1")

	// The eye never delivered VLAN 40. The next reading starts at that VLAN, after a restart.
	i = w.ingest(t, Config{Now: n.time})
	next := round(210, 5)
	w.one(t, i, about(next, 40)...)
	w.want(t, "two tables of the previous reading", polls, "8")
	w.want(t, "the move at the previous reading", at, "0/4")
	w.want(t, "only the next reading waits", waiting, "vlan 40")
	w.one(t, i, about(first, 40)...)
	w.want(t, "the late table cannot release the next reading", waiting, "vlan 40")
	w.one(t, i, about(next, 30)...)
	w.want(t, "still no move", at, "0/4")
	w.one(t, i, about(next, 1)...)
	w.want(t, "the last table releases the whole switch", at, "0/5")
	w.want(t, "nothing waits", waiting)
	w.want(t, "all the tables", polls, "12")

	w.one(t, i, late...)
	w.want(t, "late readings go into history", polls, "15")
	w.want(t, "a late table cannot move the device back", at, "0/5")
	w.want(t, "no new reading started", waiting)

	old := about(round(220, 3), 30)
	for _, e := range old {
		v := e.GetSnapshot().GetHeader().GetTarget().GetDevice().GetContext()
		v.VlanCount, v.VlanRound = 0, nil
	}
	w.one(t, i, old...)
	w.want(t, "an older eye sends independent tables", at, "0/3")
}

// The stream delivers a snapshot at a time. Deferring the location changes alone would still
// rebuild the whole network once per VLAN.
func TestIntegrationRewireOnceForAllVLANs(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "core-1", "access-1")
	tables := only(n.read(t, w, w.at(60), "access-1"), fdb)
	if len(tables) != 3 {
		t.Fatalf("got %d VLANs, want 3", len(tables))
	}
	for j, env := range tables {
		if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			if err := lockSwitches(ctx, tx, "acme"); err != nil {
				return err
			}
			net, err := loadNetwork(ctx, tx, "acme")
			if err != nil {
				return err
			}
			s := newSwitches(tx, "acme", net, i.engineFor(net), newEvidence("acme", n.time(), net, &i.cfg, nil))
			r := newRun(origin{"acme", "hq", "east"}, env.GetConfigVersion(), env.GetCreatedAt().AsTime(), env.GetSnapshot())
			if err := s.work(ctx, []*run{r}); err != nil {
				return err
			}
			if (s.wiring != nil) != (j == len(tables)-1) {
				t.Errorf("rewired on table %d of %d: %v", j+1, len(tables), s.wiring != nil)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntegrationUnfinishedVLANs(t *testing.T) {
	t.Parallel()
	const where = `SELECT port AS a FROM locations WHERE mac = '` + pc + `' AND current`
	const pending = `SELECT context AS a FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL`
	start := func(t *testing.T) (*world, *lan, *Ingest, []*envelopev1.Envelope) {
		t.Helper()
		w, n := newWorld(t), cisco()
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "core-1", "access-1")
		n.plug(pc, "access-1", 4, 30)
		return w, n, i, only(n.read(t, w, w.at(200), "access-1"), fdb)
	}
	t.Run("renumbered", func(t *testing.T) {
		t.Parallel()
		w, n, i, tables := start(t)
		w.one(t, i, about(tables, 30)...)
		w.want(t, "still waiting", pending, "vlan 30")
		n.boxes["access-1"].first++
		w.one(t, i, only(n.read(t, w, w.at(205), "access-1"), interfaces)...)
		w.want(t, "finished before renumbering", pending)
		w.want(t, "the old index still meant port four", where, "0/4")
		w.one(t, i, only(n.read(t, w, w.at(206), "access-1"), fdb)...)
		w.want(t, "still there", where, "0/4")
		w.want(t, "no spurious stay", `SELECT port AS a FROM location_history WHERE mac = '`+pc+`' AND port <> '0/1'`)
	})
	t.Run("no next reading", func(t *testing.T) {
		t.Parallel()
		w, n, i, tables := start(t)
		w.one(t, i, about(tables, 30)...)
		i = w.ingest(t, Config{Now: n.time})
		for _, m := range []float64{211, 221, 240} {
			n.now = w.at(m)
			if err := i.reviewSwitches(t.Context(), "acme", n.now); err != nil {
				t.Fatal(err)
			}
			if m == 211 {
				w.want(t, "one table is still due", pending, "vlan 30")
			} else {
				w.want(t, "no table is waiting", pending)
				w.want(t, "the switch never answered again", where, "0/4")
			}
		}
		w.want(t, "one move", `SELECT count(*) AS a FROM location_history WHERE mac = '`+pc+`'`, "1")
	})
	t.Run("deleted while waiting", func(t *testing.T) {
		t.Parallel()
		d := dbtest.New(t)
		w, n := newWorldOn(t, d), cisco()
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "core-1", "access-1")
		n.plug(pc, "access-1", 4, 30)
		tables := only(n.read(t, w, w.at(20), "access-1"), fdb)
		w.one(t, i, about(tables, 30)...)
		w.deletes(t, d, pc)
		n.now = w.at(45)
		if err := i.reviewSwitches(t.Context(), "acme", n.now); err != nil {
			t.Fatal(err)
		}
		w.want(t, "the waiting table was applied", pending)
		w.want(t, "a deleted address stays deleted", `SELECT mac AS a FROM forwarding_runs WHERE mac = '`+pc+`'`)
		w.want(t, "no new device", `SELECT mac AS a FROM device_macs WHERE mac = '`+pc+`'`)
	})
	t.Run("a table that can't be read", func(t *testing.T) {
		t.Parallel()
		w, n, i, tables := start(t)
		w.one(t, i, about(tables, 1, 30)...)
		w.exec(t, `UPDATE infrastructure_snapshots SET snapshot = '\xff' WHERE vlan_round IS NOT NULL AND context = 'vlan 1'`)
		w.one(t, i, about(tables, 40)...)
		w.want(t, "none waits for good", pending)
		w.want(t, "the others count", where, "0/4")
		n.plug(pc, "access-1", 6, 30)
		w.one(t, i, only(n.read(t, w, w.at(210), "access-1"), interfaces, fdb)...)
		w.want(t, "the switch goes on", where, "0/6")
	})
	t.Run("out of service, and a switch that can't be finished", func(t *testing.T) {
		t.Parallel()
		d := dbtest.New(t)
		w, n := newWorldOn(t, d), cisco()
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "core-1", "access-1")
		w.one(t, i, about(only(n.read(t, w, w.at(200), "access-1"), fdb), 30)...)
		w.one(t, i, about(only(n.read(t, w, w.at(200), "core-1"), fdb), 30)...)
		if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'made up'; END $$;
			CREATE TRIGGER fails BEFORE UPDATE ON infrastructure_snapshots FOR EACH ROW WHEN (OLD.infrastructure_device_id = 'core-1') EXECUTE FUNCTION fails()`); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE infrastructure_device_id = 'access-1'`, w.at(205))
		n.now = w.at(240)
		if err := i.reviewSwitches(t.Context(), "acme", n.now); err == nil {
			t.Error("nobody hears of a switch that can't be finished")
		}
		w.want(t, "the review went on", `SELECT DISTINCT infrastructure_device_id AS a FROM locations WHERE current AND infrastructure_device_id = 'access-1'`)
		n.now = n.now.Add(8 * 24 * time.Hour)
		if err := i.tidySwitches(t.Context(), "acme", n.now); err != nil {
			t.Fatal(err)
		}
		w.want(t, "nobody will ever finish the one that's out of service", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL`, "core-1")
	})
	t.Run("the eye's clock is ahead", func(t *testing.T) {
		t.Parallel()
		w, n, i, tables := start(t)
		ahead := func(e *envelopev1.Envelope) { // and it arrives when it really does
			h := e.GetSnapshot().Header
			for _, at := range []*timestamppb.Timestamp{h.StartedAt, h.CompletedAt, h.Target.GetDevice().Context.VlanRound} {
				at.Seconds += 3600
			}
		}
		for _, e := range tables {
			ahead(e)
		}
		w.one(t, i, about(tables, 30, 1)...)
		w.want(t, "they wait, as from any other eye", `SELECT count(*) AS a FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL`, "2")
		w.one(t, i, about(tables, 40)...)
		w.want(t, "none waits any more", pending)
		w.want(t, "it's one reading", `SELECT count(*) AS a, count(DISTINCT vlan_round) AS b FROM forwarding_polls
			WHERE infrastructure_device_id = 'access-1' AND polled_at > (SELECT min(polled_at) + interval '1 hour' FROM forwarding_polls)`, "3 1")
		w.want(t, "where it is", where, "0/4")
		// Somebody sets the clock, while a table waits that has a time that's still to come.
		n.plug(pc, "access-1", 5, 30)
		next := only(n.read(t, w, w.at(210), "access-1"), fdb)
		for _, e := range next {
			ahead(e)
		}
		w.one(t, i, about(next, 30)...)
		w.want(t, "it waits", pending, "vlan 30")
		n.plug(pc, "access-1", 6, 30)
		w.one(t, i, about(only(n.read(t, w, w.at(220), "access-1"), fdb), 30)...)
		w.want(t, "the one before is finished", where, "0/5")
		w.want(t, "and the new one waits", pending, "vlan 30")
	})
	t.Run("backlog", func(t *testing.T) {
		t.Parallel()
		w, n, i, tables := start(t)
		n.now = n.now.Add(8 * 24 * time.Hour)
		w.one(t, i, tables...)
		w.want(t, "the complete reading survived a week on the bus", where, "0/4")
		w.want(t, "the tables are in history", `SELECT count(*) AS a FROM forwarding_polls WHERE infrastructure_device_id = 'access-1'`, "6")
	})
}

func TestIntegrationSlowVLANsCountTogether(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "core-1")
	n.reads(t, w, i, 60, "access-1", "core-1")
	for h := range 10 {
		n.plug(macNo(h), "access-1", 5, []int{1, 40}[h%2])
	}
	n.boxes["access-1"].gone = []int{30} // it ends in the middle of the next reading
	for _, m := range []float64{200, 210} {
		all := n.read(t, w, w.at(m), "access-1")
		w.one(t, i, only(slices.Clone(all), interfaces)...)
		tables := only(all, fdb)
		last := about(tables, 40)[0]
		last.GetSnapshot().Header.StartedAt.Seconds += 75
		last.GetSnapshot().Header.CompletedAt.Seconds += 75
		last.CreatedAt.Seconds += 75
		n.now = w.at(m + 2)
		w.one(t, i, tables...)
	}
	w.want(t, "the VLAN that's gone ended in one of them", `SELECT count(*) AS a, count(vlan_round) AS b FROM forwarding_polls
		WHERE infrastructure_device_id = 'access-1' AND context = 'vlan 30' AND polled_at > (SELECT min(polled_at) + interval '2 hours' FROM forwarding_polls)`, "1 1")
	w.want(t, "one crowd from two slow walks", aboutPorts, "loud")
	w.want(t, "all ten behind the port", `SELECT count(*) AS a FROM locations WHERE port = '0/5' AND NOT exact`, "10")
}
