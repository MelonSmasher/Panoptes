//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A core is polled at one address, and an eye has it for the gateway of another network, at an address that the core doesn't list. All its
// interfaces have one MAC address, so that belongs to the gateway. Two switches hear the core all the same, and the core hears them: one
// cable goes to each, and at the core those two are a LAG. All of them announce their ports by number alone.
//
// For the first hours, nobody can tell that it's the core, as it was before an update. Once somebody can, the links are right with the next
// forwarding table of any switch. Nothing has happened then, so nobody is told of anything, and the MAC address stays the gateway's.
//
// The other core only says that it's a router, hears nobody, and nobody has the address of any switch in a forwarding table. Then nothing
// shows until the update that there's a switch on those ports, and a device on the core can seem to be on one of them. The table that's right
// at last can also be the core's own, and have that device again after it was quiet. That's no news either.
func TestIntegrationBothEndsSaySo(t *testing.T) {
	t.Parallel()
	const itsMAC, gatewayAt, elsewhere = "00:00:5e:00:53:aa", "192.0.2.254", "198.51.100.1"
	const links = `SELECT infrastructure_device_id || ' ' || port AS a, coalesce(remote_device_id, 'nobody') || ' ' || remote_interface AS b FROM infrastructure_neighbors ORDER BY 1, 2`
	const whose = `SELECT d.kind AS a, i.name AS b FROM device_macs m JOIN devices d USING (org_id, device_id) LEFT JOIN infrastructure_devices i USING (org_id, device_id) WHERE m.mac = '` + itsMAC + `'`
	const where = `SELECT infrastructure_device_id || ':' || port AS a FROM locations WHERE mac = '` + pc2 + `'`
	fromTheCore := []string{"core-1 1:1 pair-1 1:7", "core-1 1:2 pair-2 1:7"}
	for name, tt := range map[string]struct {
		hidden bool
		first  string // whose table comes first after the update
	}{
		"a switch": {false, "access-1"}, "a router that nobody sees": {true, "access-1"}, "a router whose own table comes first": {true, "core-1"},
	} {
		hidden := tt.hidden
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			w.onOneDay(500)
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			names := []string{"access-1", "pair-1", "pair-2", "core-1"} // in the order in which they're read
			for k, name := range names {
				b := n.add(name, k+1)
				b.first, b.numbers, b.names, b.quiet = 1001, true, map[int]string{}, hidden
				for port := range 8 {
					b.names[port+1] = fmt.Sprint("1:", port+1)
				}
			}
			core := n.boxes["core-1"]
			core.oneMAC, core.announces, core.lag = itsMAC, elsewhere, []int{1, 2}
			core.calls = "somebody" // nobody can tell yet
			if hidden {
				core.says = []byte{0x08, 0x00}
			}
			n.connect("core-1", 1, "pair-1", 7)
			n.connect("core-1", 2, "pair-2", 7)
			n.connect("pair-1", 8, "access-1", 1)
			n.plug(pc, "access-1", 3, 30)
			n.plug(printer, "pair-2", 3, 30)
			n.plug(macNo(1), "core-1", 3, 30)
			n.plug(macNo(2), "core-1", 3, 30)
			// One that only has the core's name, and one that only has its MAC address.
			named, copied := n.add("named", 7), n.add("copied", 8)
			named.calls, named.announces, named.quiet = "core-1", "198.51.100.7", true
			copied.answers, copied.announces, copied.quiet = itsMAC, elsewhere, true
			n.connect("pair-2", 5, "named", 8)
			n.connect("pair-2", 6, "copied", 8)
			n.registerAt(t, w, w.at(-5000), names...)
			quiet := false // the core has forgotten the last device on it for a moment
			read := func(minutes ...float64) {
				t.Helper()
				for _, minute := range minutes {
					clock = w.at(minute + 2)
					envs := n.read(t, w, w.at(minute), names...)
					for _, env := range envs {
						c := env.GetSnapshot()
						device := c.GetHeader().GetTarget().GetDevice().GetInfrastructureDeviceId()
						if x := c.GetSnmpLldp(); x != nil && hidden && device == "core-1" {
							x.Neighbors = nil
						}
						if x := c.GetSnmpFdb(); x != nil && quiet && device == "core-1" {
							x.Entries = slices.DeleteFunc(x.Entries, func(e *envelopev1.FdbRow) bool { return macOf(e.Mac).String() == pc2 })
						}
						if x := c.GetSnmpFdb(); x != nil && hidden && device == "pair-1" { // it has the last one there, and none of the others
							x.Entries = slices.DeleteFunc(x.Entries, func(e *envelopev1.FdbRow) bool {
								return slices.Contains([]string{printer, macNo(1), macNo(2)}, macOf(e.Mac).String())
							})
						}
					}
					w.one(t, i, envs...)
				}
			}
			w.one(t, i, w.sweep(w.at(0), itsMAC+" "+gatewayAt))
			read(5, 20, 120)
			n.plug(pc2, "core-1", 3, 30)
			read(200)
			quiet = tt.first == "core-1"
			read(215)
			quiet = false
			w.want(t, "whose the core's MAC address is", whose, "mac -")
			const wrong = `SELECT infrastructure_device_id || ':' || name AS a, role AS b, role_reason AS c, leads_to AS d FROM infrastructure_interfaces WHERE name = '1:7' AND infrastructure_device_id LIKE 'pair-%' ORDER BY 1`
			if hidden {
				w.want(t, "what the ports to the core seem to be", wrong, "pair-1:1:7 edge  -", "pair-2:1:7 edge  -")
				w.want(t, "where a device on the core seems to be", where, "pair-1:1:7")
			} else {
				w.want(t, "what the ports to the core seem to be", wrong, "pair-1:1:7 uplink address pair-2", "pair-2:1:7 uplink address access-1")
			}

			// From here on, somebody can.
			core.calls = ""
			w.exec(t, `UPDATE infrastructure_neighbors SET system_name = CASE system_name WHEN 'somebody' THEN 'core-1' ELSE system_name END, remote_interface = ''`)
			told := w.query(t, news)
			clock = w.at(222)
			w.one(t, i, only(n.read(t, w, w.at(220), tt.first), fdb)...)
			want := []string{
				"access-1 1:1 pair-1 1:8", "pair-1 1:7 core-1 1:1", "pair-1 1:8 access-1 1:1",
				"pair-2 1:5 nobody ", "pair-2 1:6 nobody ", "pair-2 1:7 core-1 1:2",
			}
			ports := []string{
				"access-1:1:1 uplink neighbor pair-1", "core-1:1:1 uplink neighbor pair-1", "core-1:1:2 uplink neighbor pair-1", "core-1:lag1 uplink neighbor pair-1",
				"pair-1:1:7 uplink neighbor core-1", "pair-1:1:8 uplink neighbor access-1", "pair-2:1:7 uplink neighbor core-1",
			} // also if the core hears nobody: the pair says so
			if !hidden {
				want = slices.Insert(want, 1, fromTheCore...)
			}
			check := func(when string) {
				t.Helper()
				w.want(t, "the links "+when, links, want...)
				w.want(t, "what the ports lead to "+when, whatPortsAre, ports...)
				w.want(t, "where the device on the core is "+when, where, "core-1:1:3")
				w.want(t, "what people are told "+when, news, told...)
				w.want(t, "whose the core's MAC address is "+when, whose, "mac -")
			}
			check("with the next table")
			read(235, 300, 400, 415)
			check("hours later")
		})
	}
}
