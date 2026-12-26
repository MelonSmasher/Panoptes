//go:build integration

package ingest

import (
	"slices"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Between two switches that are read is one that nobody reads and that says nothing, and somebody is on it. Both have them on the port to
// the other one, or one doesn't have them at all. They're somewhere behind that port then, and nobody is told of anything.
func TestIntegrationBetweenTwoSwitches(t *testing.T) {
	t.Parallel()
	const guest = "00:00:5e:10:00:77"
	const where = `SELECT infrastructure_device_id || ':' || port AS a, exact AS b, current AS c FROM locations WHERE mac = '` + guest + `'`
	const news = `SELECT type AS a FROM events e JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '` + guest + `' AND type <> 'device.new' AND NOT baseline`
	t.Run("a leftover on a shared LAG", leftoverOnASharedLAG)
	for name, both := range map[string]bool{"both have them": true, "only one has them": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			n.add("access-1", 1)
			n.add("core-1", 2)
			n.boxes["cheap"] = &box{name: "cheap", number: 9, quiet: true}
			n.connect("access-1", 7, "cheap", 1)
			n.connect("cheap", 2, "core-1", 8)
			n.plug(pc, "access-1", 1, 30)
			n.plug(printer, "core-1", 1, 30)
			i := w.ingest(t, Config{Now: n.time})
			reads := func(minutes ...float64) {
				t.Helper()
				for _, m := range minutes {
					for _, name := range []string{"access-1", "core-1"} {
						if len(w.query(t, `SELECT 1 AS a FROM infrastructure_devices WHERE infrastructure_device_id = '`+name+`'`)) == 0 {
							n.registerAt(t, w, w.at(m-1), name)
						}
						envs := n.read(t, w, w.at(m), name)
						for _, env := range envs {
							if x := env.GetSnapshot().GetSnmpFdb(); x != nil && name == "core-1" && !both {
								x.Entries = slices.DeleteFunc(x.Entries, func(e *envelopev1.FdbRow) bool { return macOf(e.Mac).String() == guest })
							}
						}
						w.one(t, i, envs...)
					}
					if err := i.reviewSwitches(t.Context(), "acme", w.at(m+2)); err != nil {
						t.Fatal(err)
					}
				}
			}
			reads(0, 60, 70)
			w.want(t, "each leads to the other", `SELECT infrastructure_device_id AS a, leads_to AS b, role_reason AS c FROM infrastructure_interfaces WHERE role = 'uplink' ORDER BY 1`, "access-1 core-1 address", "core-1 access-1 address")
			n.plug(guest, "cheap", 5, 30)
			reads(100, 130)
			w.want(t, "in the first hour", where)
			reads(165)
			w.want(t, "after that", where, "access-1:0/7 false true")
			reads(170, 175)
			w.want(t, "it stays there", where, "access-1:0/7 false true")
			w.want(t, "nobody is told", news)
			n.plug(guest, "core-1", 3, 30)
			both = true
			reads(180, 185)
			w.want(t, "plugged in at the other one", where, "core-1:0/3 true true")
			w.want(t, "where it was isn't its port", `SELECT count(*) AS a FROM location_history WHERE mac = '`+guest+`' AND exact`, "0")
		})
	}
}

// leftoverOnASharedLAG: two switches share a LAG, and something that nobody reads is on it, with a third switch behind that. If only one of the two has an
// address there, it's a leftover in its table, and nobody has to be there.
func leftoverOnASharedLAG(t *testing.T) {
	t.Parallel()
	const guest = "00:00:5e:10:00:77"
	const where = `SELECT infrastructure_device_id || ':' || port AS a, exact AS b FROM locations WHERE mac = '` + guest + `'`
	w, n := newWorld(t), newLAN()
	names := []string{"access-1", "access-2", "core-1"}
	for k, name := range names {
		b := n.add(name, k+1)
		if name != "core-1" {
			b.lag = []int{3, 4}
			n.connect(name, 3, "cheap", k+1)
		}
		n.plug(macNo(100+k), name, 1, 30)
	}
	n.boxes["cheap"] = &box{name: "cheap", number: 9, quiet: true}
	n.connect("cheap", 8, "core-1", 8)
	n.connect("access-1", 8, "access-2", 8) // as two that share a LAG always have
	i := w.ingest(t, Config{Now: n.time})
	paired, leftover := false, true
	reads := func(minutes ...float64) {
		t.Helper()
		for _, m := range minutes {
			for _, name := range names {
				if len(w.query(t, `SELECT 1 AS a FROM infrastructure_devices WHERE infrastructure_device_id = '`+name+`'`)) == 0 {
					n.registerAt(t, w, w.at(m-1), name)
				}
				envs := n.read(t, w, w.at(m), name)
				if paired { // what the network says about LAGs isn't read again
					envs = only(envs, lldp, fdb)
				}
				for _, env := range envs {
					if x := env.GetSnapshot().GetSnmpFdb(); x != nil && name != "access-1" && leftover {
						x.Entries = slices.DeleteFunc(x.Entries, func(e *envelopev1.FdbRow) bool { return macOf(e.Mac).String() == guest })
					}
				}
				w.one(t, i, envs...)
			}
			if err := i.reviewSwitches(t.Context(), "acme", w.at(m+2)); err != nil {
				t.Fatal(err)
			}
		}
	}
	reads(0)
	w.exec(t, `UPDATE infrastructure_interfaces SET mlag_id = 7 WHERE name = 'lag1'`)
	w.exec(t, `UPDATE infrastructure_state SET mlag_peers = CASE infrastructure_device_id WHEN 'access-1' THEN '[{"name": "access-2", "ip": "192.0.2.2"}]' WHEN 'access-2' THEN '[{"name": "access-1", "ip": "192.0.2.1"}]' ELSE mlag_peers END::jsonb`)
	paired = true
	reads(60, 70)
	w.want(t, "they share an uplink", `SELECT infrastructure_device_id AS a, leads_to AS b, twin_device AS c FROM infrastructure_interfaces WHERE name = 'lag1' AND role = 'uplink' ORDER BY 1`, "access-1 core-1 access-2", "access-2 core-1 access-1")
	n.plug(guest, "cheap", 5, 30)
	reads(100, 130, 165, 170)
	w.want(t, "only one of them has it", where)
	leftover = false
	reads(175)
	w.want(t, "both have it", where, "access-1:lag1 false")
}
