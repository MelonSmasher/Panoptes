//go:build integration

package ingest

import (
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// withoutVLANs makes readings those of a switch that doesn't say which VLAN anybody is in.
func withoutVLANs(envs []*envelopev1.Envelope) []*envelopev1.Envelope {
	for _, env := range envs {
		c := env.GetSnapshot()
		if rows := c.GetSnmpInterfaces(); rows != nil {
			rows.Vlans = nil
			for _, p := range rows.BridgePorts {
				p.Pvid = nil
			}
		}
		if rows := c.GetSnmpFdb(); rows != nil {
			rows.Table, rows.Vlans = envelopev1.FdbTable_FDB_TABLE_BRIDGE, nil
			for _, e := range rows.Entries {
				e.FdbId = nil
			}
		}
	}
	return envs
}

// A location also ends when its switch goes out of service, or its device is hidden. If the switch didn't tell the VLAN any more
// by then, the history still has the one from before.
func TestIntegrationHistoryKeepsTheVLANHoweverALocationEnds(t *testing.T) {
	t.Parallel()
	for reason, end := range map[string]string{
		endRemoved: `UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'access-1'`,
		endRetired: `WITH hidden AS (UPDATE devices SET status = 'retired' WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '` + pc + `'))
			UPDATE locations SET current = false WHERE mac = '` + pc + `'`,
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
			w.one(t, i, n.read(t, w, w.at(10), "access-1")...)
			w.one(t, i, withoutVLANs(n.read(t, w, w.at(75), "access-1"))...)
			w.want(t, "while the switch doesn't tell", `SELECT vlan AS a, last_known_vlan AS b FROM locations WHERE mac = '`+pc+`'`, "0 30")
			w.exec(t, `DELETE FROM forwarding_runs WHERE mac = '`+pc+`'`) // after two days
			w.exec(t, end)
			if err := i.reviewSwitches(t.Context(), "acme", w.at(80)); err != nil {
				t.Fatal(err)
			}
			w.want(t, "where it was", `SELECT vlan AS a, port AS b, end_reason AS c, ended_at > since AS d FROM location_history WHERE mac = '`+pc+`' AND infrastructure_device_id = 'access-1' ORDER BY ended_at`,
				"30 0/1 "+reason+" true", "0 0/1 "+reason+" true")
		})
	}
}

// Whoever was in the office isn't a visitor, also if all that's left of that is the VLAN from before its switch stopped telling.
func TestIntegrationAVLANFromBeforeCountsForVisitors(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	w.guests(t, i)
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.one(t, i, withoutVLANs(n.read(t, w, w.at(75), "access-1"))...)
	w.one(t, i, on("vlan50", w.arp(w.at(76), pc, "203.0.113.20")), on("vlan50", w.arp(w.at(76), guestPhone, "203.0.113.21")))
	w.exec(t, `DELETE FROM forwarding_runs WHERE vlan > 0`) // after two days
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(80))
	w.review(t, i, 81)
	w.want(t, "who visits", `SELECT m.mac AS a, d.visitor_since IS NOT NULL AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac IN ('`+pc+`', '`+guestPhone+`') ORDER BY 1`,
		pc+" false", guestPhone+" true")
}

// Two switches in networks that a router keeps apart: whoever goes from one to the other isn't heard by the first one any more. If the
// second one doesn't tell VLANs, the device is there from the next reading on all the same, and not only after an hour.
func TestIntegrationMovedToASwitchWithoutVLANs(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	i := w.ingest(t, Config{})
	n.add("here-1", 1)
	n.add("there-1", 2)
	n.plug(pc, "here-1", 1, 30)
	n.register(t, w, "here-1", "there-1")
	w.one(t, i, n.read(t, w, w.at(0), "here-1")...)
	w.one(t, i, withoutVLANs(n.read(t, w, w.at(1), "there-1"))...)
	n.plug(pc, "there-1", 3, 30)
	w.one(t, i, n.read(t, w, w.at(15), "here-1")...)
	w.one(t, i, withoutVLANs(n.read(t, w, w.at(16), "there-1"))...)
	w.want(t, "where it is", `SELECT infrastructure_device_id AS a, port AS b, vlan AS c, current AS d FROM locations WHERE mac = '`+pc+`'`, "there-1 0/3 0 true")
	w.want(t, "who's told", `SELECT count(*) AS a FROM events e JOIN device_macs m USING (device_id) WHERE type = 'device.moved' AND m.mac = '`+pc+`'`, "1")
}
