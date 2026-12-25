//go:build integration

package ingest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationMarkDuringReview(t *testing.T) {
	t.Parallel()
	for _, remove := range []bool{false, true} {
		t.Run(map[bool]string{true: "removed", false: "changed"}[remove], func(t *testing.T) { t.Parallel(); markDuringReview(t, remove) })
	}
}

func markDuringReview(t *testing.T, remove bool) {
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	n.plug(macA, "access-1", 3, 30)
	n.plug(macB, "access-1", 4, 60)
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.mark(t, "v1", "203.0.113.0/24", "{30,50}", w.at(1))
	w.review(t, i, 2)
	w.want(t, "wrong VLAN", whoIsWhat, macA+" visitor active", macB+" ours active")
	w.mark(t, "v2", "10.0.0.0/24", "{60}", w.at(3))
	// Commit the edit with the first admission, just before the next batch.
	edit := "vlans='{50}', reviewed_at=NULL"
	if remove {
		edit = "removed_at=marked_at"
	}
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION change_mark() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN UPDATE visitor_networks SET `+edit+` WHERE org_id='acme' AND visitor_network_id='v1'; RETURN NULL; END $$;
 CREATE TRIGGER change_mark AFTER UPDATE OF visitor_since ON devices FOR EACH ROW WHEN (NEW.visitor_since IS NOT NULL AND OLD.visitor_since IS NULL) EXECUTE FUNCTION change_mark()`); err != nil {
		t.Fatal(err)
	}
	w.review(t, i, 4)
	w.review(t, i, 5)
	w.want(t, "after edit", whoIsWhat, macA+" ours active", macB+" visitor active")
}

func TestIntegrationCorrectedUnknownVLAN(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	n.plug(macA, "access-1", 3, 30)
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.mark(t, "v1", "203.0.113.0/24", "{30,50}", w.at(1))
	w.mark(t, "v2", "10.0.0.0/24", "{}", w.at(1))
	w.review(t, i, 2)
	w.want(t, "wrong VLAN", whoIsWhat, macA+" visitor active")
	w.exec(t, `UPDATE visitor_networks SET vlans='{50}', reviewed_at=NULL WHERE visitor_network_id='v1'`)
	w.review(t, i, 3)
	n.plug(macA, "access-1", 3, 50)
	w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1")...)
	w.want(t, "visiting later", whoIsWhat, macA+" ours active")
}
func TestIntegrationMergedUntold(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.one(t, i, w.arp(w.at(0), macA, "192.0.2.11"), w.arp(w.at(0), macB, "192.0.2.12"))
	w.exec(t, `UPDATE devices SET unplaced=true,untold=true`)
	w.merges(t, i, macA, macB, w.at(1))
	w.want(t, "no announcement for merged row", `SELECT count(*) AS a FROM devices WHERE status='merged' AND untold`, "0")
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,randomized,indexed_last_seen,kind,status,status_at,first_seen,last_seen,merged_into,untold,unplaced)
 SELECT org_id,'old-'||g,version,randomized,indexed_last_seen,kind,status,status_at,first_seen,last_seen,merged_into,true,true FROM devices CROSS JOIN generate_series(1,200) g WHERE status='merged'`)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := i.tellUnsure(ctx, "acme", w.at(30)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "told the surviving device", `SELECT count(*) AS a FROM devices WHERE status<>'merged' AND untold`, "0")
}
func TestIntegrationLateAfterCorrection(t *testing.T) {
	t.Parallel()
	for _, before := range []bool{false, true} {
		for _, offset := range []float64{-1, 0, 1} {
			t.Run(fmt.Sprintf("before=%t/offset=%g", before, offset), func(t *testing.T) { t.Parallel(); lateCorrection(t, before, offset) })
		}
	}
}

func lateCorrection(t *testing.T, before bool, offset float64) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20"))
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(1))
	w.review(t, i, 2)
	w.one(t, i, w.guestsSwept(60)...)
	if err := i.expireDevices(t.Context(), "acme", w.at(1441)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "hidden over weekend", whoIsWhat, macA+" visitor retired")
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,randomized,indexed_last_seen,kind,status,status_at,first_seen,last_seen,visitor_since)
 SELECT org_id,'old',version,false,indexed_last_seen,'provisional',status,status_at,first_seen,last_seen,visitor_since FROM devices WHERE status='retired' LIMIT 1`)
	const at = 3 * 1440
	w.exec(t, `UPDATE visitor_networks SET removed_at=$1`, w.at(at-2))
	arrive := func() { w.one(t, i, w.arp(w.at(at+offset), macA, "192.0.2.20")) }
	if before {
		arrive()
	}
	w.review(t, i, at)
	arrive()
	arrive()
	w.want(t, "after delayed readings", whoIsWhat, macA+" ours active")
	w.want(t, "one return", `SELECT a,b FROM (`+loud+`) e WHERE b='`+macA+`' AND a IN ('device.returned','device.new') ORDER BY a`, "device.new "+macA, "device.returned "+macA)
	w.want(t, "provisional stays retired", `SELECT status AS a FROM devices WHERE device_id='old'`, "retired")
}
