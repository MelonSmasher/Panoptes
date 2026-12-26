//go:build integration

package ingest

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	pcAt      = "192.0.2.77"
	printerAt = "192.0.2.78"
	made      = "02:00:5e:01:00:63" // another MAC of core-1's own
)

// whoHas says what the device with a MAC is, and who has the PC's address.
const whoHas = `SELECT d.kind AS a, d.status AS b, coalesce((SELECT string_agg(coalesce(b.close_reason, 'open'), ',' ORDER BY b.opened_at) FROM bindings b WHERE b.device_id = d.device_id AND b.ip = '` + pcAt + `'), 'never') AS c
	FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '` + pc + `'`

// A switch that lists the MACs of others as its own took over their devices,
// and with their addresses in its list too, everything that was seen of them. That's no different for
// a host that nothing speaks for at the moment.
func TestIntegrationSwitchListsWhatIsNotItsOwn(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		claims [][2]string
		// plug puts the host somewhere, if it's on a switch. Without a place, no switch knows it.
		plug func(n *lan)
		// then is what happens before the switch claims it.
		then func(n *lan)
		// old is set if the switch has been read for days by then.
		old, took bool
	}{
		"a host on another switch, with its address": {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "access-1", 3, 1) }},
		"a host on its own port":                     {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "core-1", 3, 1) }},
		"one that's quiet": {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "access-1", 3, 1) },
			then: func(n *lan) { n.hosts[pc].quiet = true }},
		"one on its own port, that it leaves out": {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "core-1", 3, 1) },
			then: func(n *lan) { n.hosts[pc].quiet = true }},
		"one that no switch has ever had":              {claims: [][2]string{{pc, pcAt}}, old: true},
		"a guest that no switch knows":                 {claims: [][2]string{{pc, ""}}},
		"its MAC, with another host's address":         {claims: [][2]string{{pc, printerAt}}, plug: func(n *lan) { n.plug(pc, "access-1", 3, 1) }},
		"only its address":                             {claims: [][2]string{{made, pcAt}}, old: true},
		"an interface that was seen by itself":         {claims: [][2]string{{pc, pcAt}}, took: true},
		"one on the port that leads to the device":     {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "access-1", 7, 1) }, took: true},
		"what leads to the device, and has gone quiet": {claims: [][2]string{{pc, pcAt}}, plug: func(n *lan) { n.plug(pc, "access-1", 7, 1) }, then: func(n *lan) { n.hosts[pc].quiet = true }, took: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			delete(n.hosts, pc)
			if tt.plug != nil {
				tt.plug(n)
			}
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-5000), "core-1", "access-1")
			core := n.boxes["core-1"].mac(0) + " 192.0.2.1"
			pcIs, printerIs := pc+" "+pcAt, printer+" "+printerAt
			sweep := func(minute float64, pairs ...string) {
				t.Helper()
				clock = w.at(minute + 2)
				w.one(t, i, w.sweep(w.at(minute), append(pairs, core)...))
			}
			last := math.Inf(-1)
			read := func(minute float64) {
				t.Helper()
				clock = w.at(minute + 1)
				tables := n.read(t, w, w.at(minute), "access-1", "core-1")
				if minute-last < 60 { // nothing has happened to the cables, nor to what the switches are called
					tables = only(tables, interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES, fdb)
				} else {
					last = minute
				}
				w.one(t, i, tables...)
			}
			if tt.old {
				read(-2000)
			}
			sweep(0, pcIs, printerIs)
			read(5)
			w.want(t, "before it lists anybody else", whoHas, "mac active open")
			if tt.then != nil {
				tt.then(n)
			}
			read(200)
			n.boxes["core-1"].claims = tt.claims
			read(400)
			read(415)
			if tt.took {
				w.want(t, "an interface of the switch", whoHas, "infrastructure active open")
				return
			}
			w.want(t, "the host", whoHas, "mac active open")
			sweep(420, pcIs, printerIs)
			w.want(t, "when it was seen last", `SELECT d.last_seen >= $$`+w.at(420).Format(time.RFC3339)+`$$ AS a FROM device_macs m JOIN devices d USING (device_id) WHERE m.mac = '`+pc+`'`, "true")
			w.want(t, "the switches' own addresses", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`, "192.0.2.1", "192.0.2.2")
			const said = `SELECT host(b.ip) AS a FROM bindings b JOIN devices d USING (org_id, device_id), jsonb_array_elements(b.sources) s WHERE d.kind = 'mac' AND s ->> 'reporter' IN ('core-1', 'access-1') AND s ->> 'method' = 'snmp_addresses'`
			w.want(t, "hosts that the switch has confirmed", said)
			if h := n.hosts[pc]; h != nil {
				w.want(t, "where it's plugged in", `SELECT infrastructure_device_id AS a, port AS b FROM locations WHERE mac = '`+pc+`'`, map[string]string{"access-1": "access-1 0/3", "core-1": "core-1 0/3"}[h.box])
				w.want(t, "what its port is", `SELECT role AS a, leads_to AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = '`+h.box+`' AND name = '0/3'`, "edge -")
			}

			if tt.claims[0][0] == pc {
				w.want(t, "what's told of it", `SELECT count(*) AS a FROM events WHERE type = 'switch.claims_host'`, "1")
				ev := w.lastEvent(t, "switch.claims_host")
				claim := ev.GetSwitchClaimsHost()
				if claim.GetInfrastructureDeviceId() != "core-1" || claim.GetInterface() != "claim0" || !slices.Equal(claim.GetMac(), hw(pc)) || claim.GetClaimedDeviceId() == "" || claim.GetClaimedDeviceId() == ev.GetDeviceId() {
					t.Errorf("the claim is told as %v", ev)
				}
				if h := n.hosts[pc]; (h != nil) != (claim.GetPluggedIn() != nil) || h != nil && claim.GetPluggedIn().GetPort() != "0/3" {
					t.Errorf("the host is plugged in at %v", claim.GetPluggedIn())
				}
			}

			// It can still go, however often the switch says that it has it.
			read(430)
			sweep(450, printerIs)
			read(460)
			sweep(480, printerIs)
			read(490)
			w.want(t, "the host when it's gone", whoHas, "mac active absent")
			read(1200)
			w.want(t, "in the morning, before it's switched on", whoHas, "mac active absent")
			sweep(1210, pcIs, printerIs)
			w.want(t, "when it's back", whoHas, "mac active absent,open")
			w.want(t, "contests, and addresses that seem to have changed", `SELECT type AS a FROM events WHERE type IN ('device.ip_conflict', 'device.ip_changed', 'device.merged')`)
			w.want(t, "the printer", `SELECT coalesce(close_reason, 'open') AS a FROM bindings WHERE ip = '`+printerAt+`' ORDER BY opened_at`, "open")
		})
	}
}

// A switch that has been read for days gets another interface while nobody can read it. It's known as a
// device by then. It's only the switch's if it had just turned up: otherwise, a switch that's silent on
// purpose could take whoever has turned up meanwhile.
func TestIntegrationNewInterfaceAfterASilence(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		seen, back float64 // in hours
		took       bool
	}{
		"it has just turned up":                {9, 10, true},
		"it has been around for hours":         {5, 10, false},
		"it has just turned up, after days":    {89, 90, true},
		"it has been around for a day or more": {20, 90, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			delete(n.hosts, pc)
			w.start = w.start.Add(-96 * time.Hour)
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-3000), "core-1")
			core := n.boxes["core-1"]
			read := func(hour float64) {
				t.Helper()
				clock = w.at(hour*60 + 1)
				w.one(t, i, n.read(t, w, w.at(hour*60), "core-1")...)
			}
			read(-48)
			read(0)
			clock = w.at(tt.seen*60 + 2)
			w.one(t, i, w.sweep(w.at(tt.seen*60), pc+" "+pcAt, core.mac(0)+" 192.0.2.1"))
			core.claims = [][2]string{{pc, pcAt}}
			read(tt.back)
			read(tt.back + 0.25)
			w.want(t, "whose it is", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (device_id) WHERE m.mac = '`+pc+`'`, map[bool]string{true: "infrastructure", false: "mac"}[tt.took])
		})
	}
}

// Whatever a switch put on the interface that answers was its own, even what's plugged
// in at another switch, one host after the other.
func TestIntegrationSwitchAnswersWithSomebodysMAC(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, w.sweep(w.at(-1), n.boxes["core-1"].mac(0)+" 192.0.2.1"))
	w.one(t, i, n.read(t, w, w.at(0), "access-1", "core-1")...)
	const kinds = `SELECT m.mac AS a, d.kind AS b FROM device_macs m JOIN devices d USING (device_id) WHERE m.mac IN ('` + pc + `', '` + pc2 + `') ORDER BY 1`
	w.want(t, "the hosts on the other switch", kinds, pc+" mac", pc2+" mac")
	core := n.boxes["core-1"]
	for m, mac := range []string{pc, pc2} {
		core.claims = [][2]string{{mac, core.ip}}
		w.one(t, i, n.read(t, w, w.at(15*float64(m+1)), "core-1")...)
		w.want(t, "the hosts when the switch answers with "+mac, kinds, pc+" mac", pc2+" mac")
	}
}

// atAddress is who has had an address: the MAC, the kind of device, and how it ended.
func atAddress(ip string) string {
	return `SELECT b.mac AS a, coalesce(d.kind, 'gateway') AS b, coalesce(b.close_reason, 'open') AS c, b.generation AS d FROM bindings b LEFT JOIN devices d USING (org_id, device_id)
		WHERE b.ip = '` + ip + `' ORDER BY b.opened_at`
}

// A router that lists the address of a virtual gateway took it at every reading, and
// the next sweep gave it back.
func TestIntegrationRouterListsAVirtualGateway(t *testing.T) {
	t.Parallel()
	const gateway, virtual = "192.0.2.254", "00:00:5e:00:01:07"
	for name, polledAt := range map[string]string{"the router has an address of its own": "192.0.2.1", "it's polled at the gateway's": gateway} {
		for _, readFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, and it's read first: %v", name, readFirst), func(t *testing.T) {
				t.Parallel()
				w, n := newWorld(t), office()
				clock := w.at(0)
				i := w.ingest(t, Config{Now: func() time.Time { return clock }})
				core := n.boxes["core-1"]
				core.ip = polledAt
				core.claims = [][2]string{{core.mac(0), gateway}} // on the interface that has its own
				n.registerAt(t, w, w.at(-10), "core-1")
				sweep := func(minute float64) {
					t.Helper()
					clock = w.at(minute + 2)
					w.one(t, i, w.sweep(w.at(minute), core.mac(0)+" 192.0.2.1", virtual+" "+gateway))
				}
				read := func(minute float64) {
					t.Helper()
					clock = w.at(minute + 2)
					w.one(t, i, n.read(t, w, w.at(minute), "core-1")...)
				}
				if readFirst {
					read(0)
				}
				sweep(10)
				was := w.query(t, atAddress(gateway))
				if last := was[len(was)-1]; !strings.HasPrefix(last, virtual+" gateway open") {
					t.Fatalf("who has the gateway's address: %v", was)
				}
				for hour := 1.0; hour <= 3; hour++ {
					read(60 * hour)
					w.want(t, "who has the gateway's address when the router was read", atAddress(gateway), was...)
					sweep(60*hour + 10)
					w.want(t, "who has the gateway's address after a sweep", atAddress(gateway), was...)
				}
				if polledAt != gateway {
					w.want(t, "the routers' own addresses", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`, "192.0.2.1")
				}
			})
		}
	}
}

// A host that turned up for the first time at an address that a switch lists was taken
// for a part of the switch, for good. So a switch could keep everybody new out of the inventory.
func TestIntegrationNewHostAtAnAddressThatASwitchLists(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	core := n.boxes["core-1"]
	core.claims = [][2]string{{made, "192.0.2.50"}, {"02:00:5e:01:00:64", "192.0.2.51"}, {"02:00:5e:01:00:65", "192.0.2.52"}}
	w.one(t, i, n.read(t, w, at(0), "core-1")...)
	const switches = `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`
	w.want(t, "what the switch lists", switches, "192.0.2.1", "192.0.2.50", "192.0.2.51", "192.0.2.52")

	// One is seen in a sweep, and the other one announces itself.
	w.one(t, i, w.sweep(at(10), core.mac(0)+" 192.0.2.1", macA+" 192.0.2.50"), w.arp(at(11), macB, "192.0.2.51"))
	w.one(t, i, n.read(t, w, at(60), "core-1")...)
	w.want(t, "who has the first address", atAddress("192.0.2.50"), made+" infrastructure taken 1", macA+" mac open 2")
	w.want(t, "who has the second", atAddress("192.0.2.51"), "02:00:5e:01:00:64 infrastructure taken 1", macB+" mac open 2")
	w.want(t, "what's left for the switch", switches, "192.0.2.1", "192.0.2.52")
	// What isn't a host's MAC shows nothing.
	w.one(t, i, w.arp(at(70), "01:00:5e:00:00:05", "192.0.2.52"), w.arp(at(71), "ff:ff:ff:ff:ff:ff", "192.0.2.52"))
	w.want(t, "what's left for the switch after that", switches, "192.0.2.1", "192.0.2.52")
}

// Some switches don't list the MACs of all their interfaces. One that answers where the switch is polled
// is its own all the same, and it can have the switch's other addresses too.
func TestIntegrationSwitchDoesNotListAMAC(t *testing.T) {
	t.Parallel()
	const unlisted, second = "02:00:5e:01:00:aa", "192.0.2.50"
	for _, together := range []bool{true, false} {
		w, n := newWorld(t), office()
		clock := w.at(0)
		i := w.ingest(t, Config{Now: func() time.Time { return clock }})
		n.registerAt(t, w, w.at(-10), "core-1")
		at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
		n.boxes["core-1"].claims = [][2]string{{made, second}}
		w.one(t, i, n.read(t, w, at(0), "core-1")...)
		if together {
			w.one(t, i, w.sweep(at(10), unlisted+" 192.0.2.1", unlisted+" "+second))
		} else {
			w.one(t, i, w.sweep(at(10), unlisted+" 192.0.2.1"), w.arp(at(20), unlisted, second))
		}
		w.one(t, i, n.read(t, w, at(60), "core-1")...)
		w.one(t, i, w.sweep(at(70), unlisted+" 192.0.2.1", unlisted+" "+second))
		w.want(t, "the switch's addresses", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`, "192.0.2.1", second)
		w.want(t, "the devices", `SELECT kind AS a, count(*) AS b FROM devices WHERE status = 'active' AND device_id IN (SELECT device_id FROM bindings) GROUP BY 1`, "infrastructure 1")
	}
}

// A switch was given another address, and a printer got its old one. An hour and a half later, the
// printer was taken for the switch. A switch that still answers there with a MAC that it doesn't list is another matter.
func TestIntegrationSomebodyGetsASwitchesOldAddress(t *testing.T) {
	t.Parallel()
	for name, answers := range map[string]bool{"it has left": false, "it still answers there": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			core := n.boxes["core-1"].mac(0)
			w.one(t, i, w.sweep(at(0), core+" 192.0.2.1", printer+" "+printerAt))
			w.one(t, i, n.read(t, w, at(3), "core-1")...)
			for minute := 20.0; minute <= 200; minute += 30 {
				w.one(t, i, w.sweep(at(minute), printer+" 192.0.2.1"))
				if answers {
					w.one(t, i, n.read(t, w, at(minute+5), "core-1")...)
				}
			}
			if !answers { // otherwise, the switch tells that it hears the printer
				w.want(t, "the printer, and whether it was seen as itself at the end", `SELECT d.kind AS a, d.last_seen >= $$`+w.at(200).Format(time.RFC3339)+`$$ AS b FROM device_macs m JOIN devices d USING (device_id) WHERE m.mac = '`+printer+`'`, "mac true")
			}
			holder := []string{"mac true"}
			if answers {
				holder = []string{"infrastructure true"}
			}
			w.want(t, "who has the address, and whether that's with the printer's MAC", `SELECT d.kind AS a, b.mac = '`+printer+`' AS b FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, holder...)
			w.want(t, "what the switch had with the printer's MAC", `SELECT count(*) > 0 AS a FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND d.kind = 'infrastructure' AND b.mac = '`+printer+`'`, strconv.FormatBool(answers))
		})
	}
}

// When somebody else's MAC was taken out of a switch's address, the switch got the one from before that,
// although another device has that one by now.
func TestIntegrationSwitchDoesNotGetSomebodysMACBack(t *testing.T) {
	t.Parallel()
	const first = "02:00:5e:01:00:aa"
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	const holder = `SELECT d.kind AS a, coalesce(b.mac::text, 'none') AS b FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`
	w.one(t, i, n.read(t, w, at(0), "core-1")...)
	w.one(t, i, w.sweep(at(3), first+" 192.0.2.1", printer+" "+printerAt))
	w.want(t, "who has the address", holder, "infrastructure "+first)
	w.one(t, i, n.read(t, w, at(50), "core-1")...) // or else it would have left by the time that the printer comes
	w.one(t, i, w.sweep(at(100), printer+" 192.0.2.1"))
	w.one(t, i, n.read(t, w, at(105), "core-1")...)
	w.one(t, i, w.sweep(at(130), printer+" 192.0.2.1", first+" "+pcAt))
	w.want(t, "who has the address when somebody else is taken for the switch", holder, "infrastructure "+printer)
	w.want(t, "whose the first MAC is now", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (device_id) WHERE m.mac = '`+first+`'`, "mac")
	w.doesNotAnswer(t, "core-1", w.at(150), "timeout: nobody")
	w.one(t, i, w.sweep(at(300), printer+" 192.0.2.1"))
	w.want(t, "who has the address in the end", holder, "mac "+printer)
	w.want(t, "how often the switch still has somebody's MAC there", `SELECT count(*) AS a FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND d.kind = 'infrastructure' AND b.mac IN ('`+first+`', '`+printer+`')`, "0")
}

// After a power cut, another switch had the address that a switch is read at, and a host was there as
// well. What was in dispute there seemed to be over, so the login went to whoever answered first. That's so whatever
// has happened to the switch's record, and whatever the other one says when it's read there.
func TestIntegrationAnotherSwitchGetsASwitchesAddress(t *testing.T) {
	t.Parallel()
	const its = ` WHERE infrastructure_device_id = 'core-1'`
	type story struct {
		*fight
		core           *box
		mine, theirs   string // the MACs that answer for the two switches
		sweep          func(from, to float64, macs ...string)
		withoutAddress func(minute float64) // reads core-1, but not its list of addresses
	}
	dispute := func(t *testing.T, s *story) { s.turns(t, [2]string{"east", "east"}, [2]string{s.mine, macA}, "core-1") }
	for name, tt := range map[string]struct {
		play func(t *testing.T, s *story)
		at   string // at whom the other one's MAC is filed there in the end
	}{
		"it's gone": {func(t *testing.T, s *story) {
			s.read(t, -30, "core-1")
			dispute(t, s)
			s.sweep(125, 400, s.theirs, macA)
		}, "access-1"},
		"it's taken out of service, and brought back": {func(t *testing.T, s *story) {
			s.read(t, -30, "core-1")
			dispute(t, s)
			s.sweep(125, 160, s.theirs, macA)
			s.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1`+its, s.at(170))
			s.sweep(185, 400, s.theirs, macA)
			s.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = last_poller_eye_id`+its)
		}, "access-1"},
		"it's just been added": {func(t *testing.T, s *story) { s.sweep(5, 160, s.theirs, macA) }, "access-1"},
		"it's deleted, and added again": {func(t *testing.T, s *story) {
			s.read(t, -30, "core-1")
			dispute(t, s)
			s.exec(t, `DELETE FROM infrastructure_devices`+its)
			s.sweep(125, 250, s.theirs, macA)
			s.n.registerAt(t, s.world, s.at(251), "core-1")
			s.sweep(275, 400, s.theirs, macA)
		}, "access-1"},
		"its list of addresses can't be read": {func(t *testing.T, s *story) {
			s.withoutAddress(-45)
			s.withoutAddress(-30)
			s.want(t, "whose the address is", `SELECT i.name AS a FROM addresses a JOIN infrastructure_devices i ON i.device_id = a.router_device_id WHERE a.ip = '192.0.2.1'`, "core-1")
			s.sweep(5, 160, s.mine, macA)
			s.sweep(185, 400, s.theirs, macA)
		}, "access-1"},
		"the other one is read there once, and then both are there": {func(t *testing.T, s *story) {
			s.read(t, -30, "core-1")
			s.sweep(0, 40, s.mine)
			s.core.number = 2 // so it has all of the other one's MACs
			s.read(t, 50, "core-1")
			s.core.number = 1
			s.sweep(60, 300, s.mine, s.theirs)
		}, "access-1"},
		"it lists the other one's MAC, but nobody has signed that": {func(t *testing.T, s *story) {
			s.core.claims = [][2]string{{s.theirs, ""}}
			s.read(t, -30, "core-1")
			s.sweep(0, 300, s.mine, s.theirs)
		}, "access-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFight(t, "192.0.2.1", "access-1")
			s := &story{fight: f, core: f.n.boxes["core-1"], theirs: f.n.boxes["access-1"].mac(0)}
			s.mine = s.core.mac(0)
			s.sweep = func(from, to float64, macs ...string) {
				t.Helper()
				for minute := from; minute <= to; minute += 30 {
					var pairs []string
					for _, m := range macs {
						pairs = append(pairs, m+" "+f.ip)
					}
					f.clock = f.at(minute + 2)
					f.one(t, f.i, f.sweep(f.at(minute), pairs...))
					if err := f.i.reviewSwitches(t.Context(), "acme", f.clock); err != nil {
						t.Fatal(err)
					}
				}
			}
			s.withoutAddress = func(minute float64) {
				t.Helper()
				f.clock = f.at(minute + 1)
				f.one(t, f.i, only(f.n.read(t, f.world, f.at(minute), "core-1"), envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, fdb)...)
			}
			f.read(t, -40, "access-1")
			f.n.registerAt(t, f.world, f.at(-35), "core-1")
			tt.play(t, s)
			f.want(t, "whether it's in dispute", `SELECT contested AS a FROM bindings WHERE ip = '192.0.2.1' AND closed_at IS NULL`, "true")
			f.want(t, "at whom the other's MAC is filed", `SELECT DISTINCT s.name AS a FROM bindings b JOIN infrastructure_devices s USING (org_id, device_id)
				WHERE b.ip = '192.0.2.1' AND (b.mac = '`+s.theirs+`' OR b.earlier_macs @> ARRAY['`+s.theirs+`'::macaddr])`, tt.at)
		})
	}
}

// A host has the address where a switch is read, and turns up at another one that the switch lists. If the switch has
// answered since the host got the first one, the host's MAC is one that the switch doesn't list, so the other address
// stays the switch's as well. If it hasn't, the switch has left, and the host has both.
func TestIntegrationWhoHasASwitchesOtherAddress(t *testing.T) {
	t.Parallel()
	const unlisted, second = "02:00:5e:01:00:aa", "192.0.2.50"
	for name, tt := range map[string]struct{ answers, together bool }{
		"the switch has answered since":              {true, false},
		"it hasn't":                                  {false, false},
		"it has, and one sweep finds the host twice": {true, true},
		"it hasn't, and one sweep does":              {false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			n.boxes["core-1"].claims = [][2]string{{made, second}}
			w.one(t, i, w.sweep(at(0), unlisted+" "+pcAt))
			w.one(t, i, n.read(t, w, at(3), "core-1")...)
			const others = `SELECT i.name AS a FROM addresses a JOIN infrastructure_devices i ON i.device_id = a.router_device_id WHERE a.ip = '` + second + `'`
			w.want(t, "whose the other address is", others, "core-1")
			w.one(t, i, w.sweep(at(100), unlisted+" 192.0.2.1"))
			w.want(t, "who has the first one", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, "mac")
			if tt.answers {
				w.one(t, i, only(n.read(t, w, at(105), "core-1"), envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces)...)
			}
			if tt.together {
				w.one(t, i, w.sweep(at(110), unlisted+" 192.0.2.1", unlisted+" "+second))
			} else {
				w.one(t, i, w.arp(at(110), unlisted, second))
			}
			var want []string
			if tt.answers {
				want = []string{"core-1"}
			}
			w.want(t, "whose the other address is once the host was seen there", others, want...)
		})
	}
}

// A switch answers at all of its addresses with a MAC that it doesn't list, and that had been a device before. Its list of
// addresses can't be read for hours, but it goes on answering, so all of them stay its own.
func TestIntegrationASwitchKeepsItsAddressesWithoutANewList(t *testing.T) {
	t.Parallel()
	const unlisted, second = "02:00:5e:01:00:aa", "192.0.2.50"
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	n.boxes["core-1"].claims = [][2]string{{made, second}}
	const holders = `SELECT host(b.ip) AS a, d.kind AS b, b.mac = '` + unlisted + `' AS c FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip IN ('192.0.2.1', '` + second + `') ORDER BY b.ip`
	both := []string{"192.0.2.1 infrastructure true", second + " infrastructure true"}
	w.one(t, i, w.sweep(at(0), unlisted+" "+pcAt))
	w.one(t, i, n.read(t, w, at(3), "core-1")...)
	w.one(t, i, w.sweep(at(10), unlisted+" 192.0.2.1", unlisted+" "+second))
	w.one(t, i, n.read(t, w, at(20), "core-1")...)
	w.one(t, i, w.sweep(at(30), unlisted+" 192.0.2.1", unlisted+" "+second))
	w.one(t, i, n.read(t, w, at(40), "core-1")...)
	w.want(t, "who has them at first", holders, both...)
	for minute := 60.0; minute <= 300; minute += 30 {
		w.one(t, i, only(n.read(t, w, at(minute), "core-1"), envelopev1.Method_METHOD_SNMP_SYSTEM)...)
		w.one(t, i, w.sweep(at(minute+5), unlisted+" 192.0.2.1", unlisted+" "+second))
		w.want(t, fmt.Sprintf("who has them at minute %v", minute+5), holders, both...)
	}
	w.want(t, "whose they are", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY ip`, "192.0.2.1", second)
}

// Somebody changes the passphrase of such a switch. After an hour and a half, nobody can tell any more that it's the switch
// that answers there with that MAC. Once the passphrase is right again, the switch gets all of its addresses back by itself.
func TestIntegrationASwitchGetsItsAddressesBack(t *testing.T) {
	t.Parallel()
	const unlisted, second = "02:00:5e:01:00:aa", "192.0.2.50"
	for name, together := range map[string]bool{"one sweep finds both": true, "they're heard one by one": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			n.boxes["core-1"].claims = [][2]string{{made, second}}
			const holders = `SELECT host(b.ip) AS a, d.kind AS b, b.mac = '` + unlisted + `' AS c FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip IN ('192.0.2.1', '` + second + `') ORDER BY b.ip`
			sweep := func(minute float64) {
				t.Helper()
				if together || minute < 60 { // how it gets them in the first place is another story
					w.one(t, i, w.sweep(at(minute), unlisted+" 192.0.2.1", unlisted+" "+second))
				} else {
					w.one(t, i, w.arp(at(minute), unlisted, "192.0.2.1"), w.arp(at(minute+1), unlisted, second))
				}
			}
			w.one(t, i, w.sweep(at(0), unlisted+" "+pcAt))
			w.one(t, i, n.read(t, w, at(3), "core-1")...)
			sweep(10)
			w.one(t, i, n.read(t, w, at(20), "core-1")...)
			sweep(30)
			w.one(t, i, n.read(t, w, at(40), "core-1")...)
			w.want(t, "who has them at first", holders, "192.0.2.1 infrastructure true", second+" infrastructure true")
			w.doesNotAnswer(t, "core-1", w.at(60), "auth: wrong digest")
			for minute := 65.0; minute <= 185; minute += 30 {
				sweep(minute)
			}
			w.want(t, "who has them while the passphrase is wrong", holders, "192.0.2.1 mac true", second+" mac true")
			for minute := 200.0; minute <= 260; minute += 30 {
				w.one(t, i, n.read(t, w, at(minute), "core-1")...)
				sweep(minute + 15)
			}
			w.want(t, "who has them once it's right again", holders, "192.0.2.1 infrastructure true", second+" infrastructure true")
		})
	}
}

// A displaced switch isn't at its address, whether that's in its list or it was only read there. It doesn't get the
// address back either, and what's read there instead can have it.
func TestIntegrationADisplacedSwitchHasNoAddress(t *testing.T) {
	t.Parallel()
	for name, list := range map[string]bool{"by its list": true, "because it was read there": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			for n := 1; n <= 2; n++ {
				id := fmt.Sprintf("d%d", n)
				w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'infrastructure', 'active', now(), false, now(), now(), now())`, id)
			}
			add := func(id, device string) {
				t.Helper()
				w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES ('acme', $1, $1, '192.0.2.1', 'hq', 'lan', 'east', $2)`, id, device)
			}
			is := func(what string, want ...string) {
				t.Helper()
				tx, err := w.pool.Begin(t.Context())
				if err == nil {
					if err = claimAddresses(t.Context(), tx, "acme", w.at(0)); err == nil {
						err = tx.Commit(t.Context())
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				w.want(t, what, `SELECT router_device_id AS a FROM addresses WHERE ip = '192.0.2.1' AND router_device_id IS NOT NULL`, want...)
			}
			add("sw1", "d1")
			if list {
				w.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'sw1', 'lan', '192.0.2.1', 1, 24)`)
			}
			is("in use", "d1")
			w.exec(t, `UPDATE infrastructure_devices SET displaced_at = now() WHERE infrastructure_device_id = 'sw1'`)
			is("displaced")
			add("sw2", "d2")
			is("another one is read there", "d2")
			w.exec(t, `UPDATE infrastructure_devices SET address = '192.0.2.9', displaced_at = NULL WHERE infrastructure_device_id = 'sw1'`)
			is("it has turned up elsewhere", "d2")
		})
	}
}

// A switch found by a network that answers behind a forwarder doesn't list the forwarder's address
// as its own. claimAddresses gave it the address back anyway, so the forwarder lost its address and its sightings went
// into the switch.
func TestIntegrationForwardedSwitchDoesNotTakeForwardersAddress(t *testing.T) {
	t.Parallel()
	const forwarderAt, switchAt = "192.0.2.50", "198.51.100.1"
	for name, tt := range map[string]struct {
		byNetwork    bool
		lists        string // address the switch returns in snmp_addresses
		withoutFirst bool   // read twice without snmp_addresses first, then with them
		wantClaimed  []string
	}{
		"by network, lists its own address":        {byNetwork: true, lists: switchAt, wantClaimed: []string{switchAt}},
		"by network, read without addresses first": {byNetwork: true, lists: switchAt, withoutFirst: true, wantClaimed: []string{switchAt}},
		"by network, lists only loopback":          {byNetwork: true, lists: "127.0.0.1"},
		"added by hand, lists another address":     {byNetwork: false, lists: switchAt, wantClaimed: []string{forwarderAt, switchAt}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			core := n.boxes["core-1"]
			core.ip = tt.lists
			core.answers = "00:00:5e:00:53:01"
			n.registerAt(t, w, w.at(-20), "core-1")
			w.exec(t, `UPDATE infrastructure_devices SET address = $1::text::inet, by_network = $2 WHERE infrastructure_device_id = 'core-1'`, forwarderAt, tt.byNetwork)
			engineID := []byte("\x80\x00\x7e\xd9\x04core")
			// stillIt requires a hardware row and a signed engine for by_network devices, as tender.admit writes.
			w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, identity_at, port_macs, engine_id, engine_boots, engine_started_at)
				VALUES ('acme', 'core-1', $1, $1, $1, ARRAY[$2::text::macaddr], $3, 3, $1)`, w.at(-20), core.answers, engineID)
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			signed := func(minute float64, keep ...envelopev1.Method) {
				t.Helper()
				tables := n.read(t, w, at(minute), "core-1")
				if len(keep) > 0 {
					tables = only(tables, keep...)
				}
				for _, env := range tables {
					secs := uint32(1200 + int(minute)*60) //nolint:gosec // minute is small and positive
					env.GetSnapshot().GetHeader().SnmpEngine = &envelopev1.SnmpEngine{Id: engineID, Boots: 3, Seconds: secs}
				}
				w.one(t, i, tables...)
			}

			w.one(t, i, w.sweep(at(0), pc+" "+forwarderAt))
			if tt.withoutFirst {
				signed(2, envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, fdb)
				signed(5, envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, fdb)
				w.want(t, "before its addresses are read", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`, forwarderAt)
			}
			signed(10)
			w.one(t, i, w.sweep(at(40), pc+" "+forwarderAt))
			signed(45)
			w.one(t, i, w.sweep(at(70), pc+" "+forwarderAt))

			w.want(t, "the switch's addresses", `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`, tt.wantClaimed...)
			w.want(t, "the switch's device was created and read", `SELECT d.device_id IS NOT NULL AND t.addresses_at IS NOT NULL AS a FROM infrastructure_devices d JOIN infrastructure_state t USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'core-1'`, "true")
			if !tt.byNetwork {
				return
			}
			w.want(t, "the forwarder at its address", `SELECT d.kind AS a, coalesce(b.close_reason, 'open') AS b, b.mac = '`+pc+`' AS c
				FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '`+forwarderAt+`' AND b.closed_at IS NULL`, "mac open true")
			w.want(t, "whether the switch ever got the forwarder's MAC there", `SELECT count(*) AS a FROM bindings b JOIN devices d USING (org_id, device_id)
				WHERE b.ip = '`+forwarderAt+`' AND d.kind = 'infrastructure' AND b.mac = '`+pc+`'`, "0")
		})
	}
}

// doesNotAnswer notes that an eye asked a device what it is, and what came of it.
func (w *world) doesNotAnswer(t testing.TB, id string, at time.Time, problem string) {
	t.Helper()
	w.exec(t, `INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
		VALUES ('acme', 'east', 'snmp_system', 'device', $1, $2, $2, $2, false, $3)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_started_at = EXCLUDED.last_started_at, last_completed_at = EXCLUDED.last_completed_at, last_ok = false, last_error = EXCLUDED.last_error`,
		id, at, problem)
}

// An access point breaks, and a printer that nobody has seen before gets its address. It was taken for the access point
// for as long as that one's record named the address. If the access point answers there again after that, the address is its
// own again, and the other device stays what it is, without one.
func TestIntegrationSomebodyNewGetsAnAccessPointsAddress(t *testing.T) {
	t.Parallel()
	const (
		newcomer = "00:00:5e:00:53:66"
		holder   = `SELECT d.kind AS a, b.mac = '` + newcomer + `' AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`
	)
	for name, tt := range map[string]struct {
		why  string // it isn't read any more
		want string
		back bool
	}{
		"it doesn't answer":                              {"", "mac true", false},
		"it answers again":                               {"", "mac true", true},
		"its community string is only for another MAC":   {"other_mac", "mac true", false},
		"its community string isn't sent without a MAC":  {"not_seen_now", "infrastructure true", false},
		"its login is held back for some other reason":   {"excluded", "infrastructure true", false},
		"its eye is off, and it was asked before that":   {"eye", "infrastructure true", false},
		"its eye can't reach it, whoever may be there":   {"path", "infrastructure true", false},
		"it gives everything but one table, and is read": {"table", "infrastructure true", false},
		"it has just answered all but one table":         {"just answered", "infrastructure true", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			w.start = w.start.Add(-48 * time.Hour)
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, version, credentials) VALUES ('acme', 'core-1', 'v2c', '\x01')`)
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			w.one(t, i, n.read(t, w, at(0), "core-1")...)
			if tt.why == "just answered" {
				w.one(t, i, n.read(t, w, at(195), "core-1")...)
			}

			w.one(t, i, w.sweep(at(200), newcomer+" 192.0.2.1"))
			w.want(t, "who has the address at first", holder, "infrastructure true")
			switch tt.why {
			case "":
				w.doesNotAnswer(t, "core-1", w.at(210), "timeout: nobody")
			case "eye":
				w.doesNotAnswer(t, "core-1", w.at(190), "timeout: nobody")
			case "path":
				w.doesNotAnswer(t, "core-1", w.at(210), "path: no route")
			case "just answered":
				w.exec(t, `INSERT INTO infrastructure_contact AS c (org_id, infrastructure_device_id, unanswered_at) VALUES ('acme', 'core-1', $1)
					ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET unanswered_at = EXCLUDED.unanswered_at`, w.at(210))
			case "table":
				w.exec(t, `UPDATE collection_coverage SET last_started_at = $1, last_ok = false, last_error = 'timeout: nobody' WHERE target = 'core-1' AND method = 'snmp_fdb'`, w.at(210))
			default:
				w.exec(t, `UPDATE infrastructure_snmp SET withheld = $1, withheld_since = $2`, tt.why, w.at(201))
			}
			for _, minute := range []float64{230, 260, 295} {
				w.one(t, i, w.sweep(at(minute), newcomer+" 192.0.2.1"))
			}
			w.want(t, "who has it an hour and a half later", holder, tt.want)
			if !tt.back {
				return
			}
			for minute := 310.0; minute <= 550; minute += 30 {
				w.one(t, i, n.read(t, w, at(minute), "core-1")...)
				w.one(t, i, w.sweep(at(minute+15), newcomer+" 192.0.2.1"))
				w.want(t, "whose address it is once the access point has answered", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, "infrastructure")
			}
			w.want(t, "who has it in the end", holder, "infrastructure true")
			w.want(t, "what the other device still has", `SELECT d.kind AS a, d.status AS b, (SELECT count(*) FROM bindings b WHERE b.device_id = d.device_id AND b.closed_at IS NULL) AS c FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+newcomer+`'`, "mac active 0")
			w.want(t, "what was made one", `SELECT count(*) AS a FROM device_aliases`, "0")
		})
	}
}

// A switch doesn't answer, and later its eye has no way to it for hours. That it didn't answer is still known. So whoever has
// its address, as another eye sees, gets a device of its own.
func TestIntegrationASwitchDidNotAnswerBeforeItsEyeLostTheWay(t *testing.T) {
	t.Parallel()
	const newcomer = "00:00:5e:00:53:67"
	for name, first := range map[string]envelopev1.SnapshotErrorCode{
		"it was silent":              envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT,
		"it turned the login down":   envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH,
		"nobody ever got through it": envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			fails := func(minute float64, code envelopev1.SnapshotErrorCode) {
				t.Helper()
				for _, env := range only(n.read(t, w, at(minute), "core-1"), envelopev1.Method_METHOD_SNMP_SYSTEM) {
					env.GetSnapshot().Rows, env.GetSnapshot().Header.SnmpEngine = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}, nil
					w.one(t, i, w.failed(env, code))
				}
			}
			w.one(t, i, n.read(t, w, at(0), "core-1")...)
			w.one(t, i, w.sweep(at(200), newcomer+" 192.0.2.1"))
			fails(210, first)
			for minute := 220.0; minute <= 280; minute += 30 {
				fails(minute, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE)
				w.one(t, i, w.sweep(at(minute+10), newcomer+" 192.0.2.1"))
			}
			w.one(t, i, w.sweep(at(320), newcomer+" 192.0.2.1"))
			want := "mac"
			if first == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE {
				want = "infrastructure"
			}
			w.want(t, "who has the address", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, want)
		})
	}
}

// Somebody has broken into a switch. It goes on answering, but at its own address it says that it has the MAC of a server that has
// had another address for long, and it lists that one, too. The server keeps it.
func TestIntegrationASwitchDoesNotGetAServersAddress(t *testing.T) {
	t.Parallel()
	const server, theirs = "00:00:5e:00:53:68", "192.0.2.50"
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	for minute := 0.0; minute <= 180; minute += 30 {
		w.one(t, i, w.sweep(at(minute), server+" "+theirs))
		w.one(t, i, n.read(t, w, at(minute+5), "core-1")...)
	}
	n.boxes["core-1"].claims = [][2]string{{made, theirs}}
	for minute := 210.0; minute <= 510; minute += 30 {
		w.one(t, i, w.sweep(at(minute), server+" 192.0.2.1", server+" "+theirs))
		w.one(t, i, n.read(t, w, at(minute+5), "core-1")...)
	}
	w.want(t, "whose MAC the switch has at its own address", `SELECT d.kind AS a, b.mac = '`+server+`' AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, "infrastructure true")
	w.want(t, "who has the server's address", `SELECT d.kind AS a, b.opened_at < $$`+w.at(30).Format(time.RFC3339)+`$$ AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '`+theirs+`' AND b.closed_at IS NULL`, "mac true")
	w.want(t, "whose it is", `SELECT router_device_id IS NULL AS a FROM addresses WHERE ip = '`+theirs+`'`, "true")
}

// A switch was off for hours, and is back with a MAC that it never lists, while its passphrase is wrong. So that MAC becomes a
// device of its own, at both of the switch's addresses. Once the passphrase is right, the switch gets both back by itself.
func TestIntegrationASwitchIsBackWithAnotherMAC(t *testing.T) {
	t.Parallel()
	const unlisted, second = "02:00:5e:01:00:ab", "192.0.2.50"
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	n.boxes["core-1"].claims = [][2]string{{made, second}}
	const holders = `SELECT host(b.ip) AS a, d.kind AS b, b.mac = '` + unlisted + `' AS c FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip IN ('192.0.2.1', '` + second + `') ORDER BY b.ip`
	w.one(t, i, n.read(t, w, at(0), "core-1")...)
	for minute := 200.0; minute <= 320; minute += 30 {
		w.one(t, i, w.sweep(at(minute), unlisted+" 192.0.2.1", unlisted+" "+second))
		w.doesNotAnswer(t, "core-1", w.at(minute+5), "auth: wrong digest")
	}
	w.want(t, "who has them while the passphrase is wrong", holders, "192.0.2.1 mac true", second+" mac true")
	for minute := 340.0; minute <= 640; minute += 30 {
		w.one(t, i, n.read(t, w, at(minute), "core-1")...)
		w.one(t, i, w.sweep(at(minute+15), unlisted+" 192.0.2.1", unlisted+" "+second))
	}
	w.want(t, "who has them once it's right again", holders, "192.0.2.1 infrastructure true", second+" infrastructure true")
	w.want(t, "what the other device still has", `SELECT d.kind AS a, (SELECT count(*) FROM bindings b WHERE b.device_id = d.device_id AND b.closed_at IS NULL) AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+unlisted+`'`, "mac 0")
}

// A switch answers with a MAC that it doesn't list, and that had been a device before. While nobody can ask the switch, that
// says nothing about whether it's still there, so its address stays its own until a reading has failed.
func TestIntegrationASwitchThatNobodyAsksKeepsItsAddress(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	const holder = `SELECT d.kind AS a, b.mac = '` + printer + `' AS b FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`
	w.one(t, i, w.sweep(at(0), printer+" "+printerAt))
	w.one(t, i, n.read(t, w, at(3), "core-1")...)
	w.one(t, i, w.sweep(at(10), printer+" 192.0.2.1"))
	w.one(t, i, n.read(t, w, at(20), "core-1")...)
	w.one(t, i, w.sweep(at(30), printer+" 192.0.2.1"))
	w.want(t, "who has the address while it answers", holder, "infrastructure true")
	w.one(t, i, n.read(t, w, at(40), "core-1")...)
	w.one(t, i, w.sweep(at(150), printer+" 192.0.2.1"))
	w.want(t, "who has it when nobody has asked for two hours", holder, "infrastructure true")
	w.doesNotAnswer(t, "core-1", w.at(155), "path: no route")
	w.one(t, i, w.sweep(at(180), printer+" 192.0.2.1"))
	w.want(t, "who has it when the eye couldn't get there", holder, "infrastructure true")
	w.doesNotAnswer(t, "core-1", w.at(185), "timeout: nobody")
	w.one(t, i, w.sweep(at(210), printer+" 192.0.2.1"))
	w.want(t, "who has it once it hasn't answered", holder, "mac true")
}

// A switch rests for two days, because reading it is too much for it: it's only asked what it is. Meanwhile, an eye that
// doesn't sweep there hears somebody else once at its address. It goes on answering there, so the address is still its own.
func TestIntegrationASwitchThatIsReadLessKeepsItsAddress(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	w.start = w.start.Add(-72 * time.Hour)
	i := w.ingest(t, Config{})
	n.registerAt(t, w, w.at(-60), "core-1", "access-1")
	for _, at := range []float64{0, 30, 60} {
		w.one(t, i, n.read(t, w, w.at(at), "core-1", "access-1")...)
	}
	const (
		stranger = "00:00:5e:00:53:e7"
		holder   = `SELECT host(b.ip) AS a, coalesce(d.name, 'somebody else') AS b, b.contested AS c FROM bindings b LEFT JOIN infrastructure_devices d ON d.org_id = b.org_id AND d.device_id = b.device_id
			WHERE b.closed_at IS NULL AND b.ip = '192.0.2.2'`
	)
	w.want(t, "who has the address at first", holder, "192.0.2.2 access-1 false")
	w.one(t, i, w.arp(w.at(70), stranger, "192.0.2.177")) // a device of its own, at another address
	for minutes := 90; minutes <= 50*60; minutes += 30 {
		if minutes > 14*60 && minutes%60 != 0 {
			continue // the stranger was heard four hours ago
		}
		at := float64(minutes)
		w.one(t, i, only(n.read(t, w, w.at(at), "access-1"), envelopev1.Method_METHOD_SNMP_SYSTEM)...)
		if minutes == 10*60 {
			w.one(t, i, w.arp(w.at(at+5), stranger, "192.0.2.2"))
		}
		if minutes%360 == 0 {
			if err := i.reviewSwitches(t.Context(), "acme", w.at(at+1)); err != nil {
				t.Fatal(err)
			}
		}
		if got := w.query(t, holder); !slices.Equal(got, []string{"192.0.2.2 access-1 false"}) {
			t.Fatalf("minute %d: the address is with %q", minutes, got)
		}
	}
	w.want(t, "who has it after two days", holder, "192.0.2.2 access-1 false")
	w.want(t, "where the switch's device is", `SELECT DISTINCT d.name AS a, v.status AS b FROM infrastructure_devices d JOIN devices v USING (org_id, device_id) WHERE d.name = 'access-1'`, "access-1 active")
}

// Two switches surely have a MAC in common if the list of the one that's read is signed by the engine that its login is
// for, and has MACs of its own as well. Then there's nothing in dispute between them.
func TestIntegrationTwoSwitchesHaveAMACInCommon(t *testing.T) {
	t.Parallel()
	f := newFight(t, "192.0.2.1", "core-1", "access-1")
	core, theirs := f.n.boxes["core-1"], f.n.boxes["access-1"].mac(0)
	core.answers = "00:00:5e:00:53:01" // maker-assigned unicast MAC, so its signed interface list counts as its own
	f.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'core-1', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	f.read(t, -40, "access-1")
	core.claims = [][2]string{{theirs, ""}}
	signed := func(minute float64) {
		t.Helper()
		f.clock = f.at(minute + 1)
		tables := f.n.read(t, f.world, f.at(minute), "core-1")
		for _, env := range tables {
			env.GetSnapshot().GetHeader().SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04core"), Boots: 3, Seconds: 600}
		}
		f.one(t, f.i, tables...)
	}
	signed(-30)
	for minute := 0.0; minute < 200; minute += 30 {
		f.clock = f.at(minute + 2)
		f.one(t, f.i, f.sweep(f.at(minute), core.mac(0)+" "+f.ip, theirs+" "+f.ip))
		signed(minute + 5)
	}
	f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "0 0")
	f.want(t, "who has the address", `SELECT i.name AS a, b.contested AS b FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`, "core-1 false")
}

// A switch that nobody polls announces its address to its neighbor. A polled switch elsewhere lists the same
// address, though it's the other one's. It mustn't be taken for the neighbor: the port would seem to lead to
// it, and the hosts behind the port would have no place.
func TestIntegrationSwitchListsANeighborsAddress(t *testing.T) {
	t.Parallel()
	for name, answers := range map[string]bool{"an eye has seen whose it is": true, "nobody has": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.add("core-1", 1)
			n.add("liar", 3)
			stranger := n.add("stranger", 4)
			stranger.announces = stranger.ip
			n.connect("core-1", 8, "stranger", 1)
			n.connect("core-1", 7, "liar", 1)
			n.plug(pc, "stranger", 3, 30)
			n.boxes["liar"].claims = [][2]string{{made, stranger.ip}}
			n.registerAt(t, w, w.at(-10), "core-1", "liar")
			if answers {
				clock = w.at(1)
				w.one(t, i, w.sweep(w.at(0), stranger.mac(0)+" "+stranger.ip))
			}
			for m := 10.0; m <= 60; m += 25 {
				clock = w.at(m + 1)
				w.one(t, i, n.read(t, w, w.at(m), "core-1", "liar")...)
			}
			want := map[bool]string{true: "- edge", false: "liar uplink"}[answers]
			w.want(t, "who the neighbor is, and what the port is", `SELECT n.remote_device_id AS a, i.role AS b FROM infrastructure_neighbors n
				JOIN infrastructure_interfaces i ON i.infrastructure_device_id = n.infrastructure_device_id AND i.name = n.port WHERE n.infrastructure_device_id = 'core-1' AND n.port = '0/8'`, want)
		})
	}
}

// What others see decides about an address that a switch lists.
func TestIntegrationOthersSeeWhoHasAnAddress(t *testing.T) {
	t.Parallel()
	const switches = `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY 1`
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	core := n.boxes["core-1"]
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	w.one(t, i, w.sweep(at(0), pc+" "+pcAt))
	w.one(t, i, n.read(t, w, at(5), "core-1")...)

	// The host at an address is replaced by an interface of the switch.
	w.one(t, i, w.sweep(at(30)), w.sweep(at(60)))
	core.claims = [][2]string{{made, pcAt}, {"02:00:5e:01:00:64", printerAt}}
	w.one(t, i, n.read(t, w, at(65), "core-1")...)
	w.want(t, "the last host may be off", switches, "192.0.2.1", printerAt)
	w.one(t, i, w.sweep(at(90), made+" "+pcAt))
	w.want(t, "an eye sees the switch there", switches, "192.0.2.1", pcAt, printerAt)
	w.want(t, "who has it", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (device_id) WHERE b.ip = '`+pcAt+`' AND b.closed_at IS NULL`, "infrastructure")

	// A host that's known from elsewhere turns up at an address that nobody had.
	w.one(t, i, w.sweep(at(120), printer+" 192.0.2.99", made+" "+pcAt), w.sweep(at(150), printer+" "+printerAt, made+" "+pcAt))
	w.want(t, "a host is seen at another one", switches, "192.0.2.1", pcAt)
	w.one(t, i, n.read(t, w, at(155), "core-1")...)
	w.want(t, "whatever the switch goes on to say", switches, "192.0.2.1", pcAt)
	w.want(t, "who has that one", `SELECT m.mac AS a FROM bindings b JOIN device_macs m USING (device_id) WHERE b.ip = '`+printerAt+`' AND b.closed_at IS NULL`, printer)
}

// A router without a forwarding table doesn't turn the port that it's on into one that leads to a switch.
// So its second interface seems to be plugged in there. That the first one is there too says that it
// isn't, also when both have been quiet for a few minutes.
func TestIntegrationSecondInterfaceOfAQuietRouter(t *testing.T) {
	t.Parallel()
	for _, alone := range []bool{false, true} {
		w, n := newWorld(t), newLAN()
		r := n.add("router-1", 1)
		r.silent, r.says = true, nil
		n.add("access-1", 2)
		n.connect("router-1", 1, "access-1", 7)
		port := 7
		if alone { // then nothing says that it's the router's
			port = 3
		}
		n.plug(pc, "access-1", port, 1)
		clock := w.at(0)
		i := w.ingest(t, Config{Now: func() time.Time { return clock }})
		n.registerAt(t, w, w.at(-10), "access-1", "router-1")
		at := func(minute float64) time.Time { clock = w.at(minute + 1); return w.at(minute) }
		w.one(t, i, w.sweep(at(0), pc+" "+pcAt, r.mac(0)+" 192.0.2.1"))
		w.one(t, i, n.read(t, w, at(5), "access-1", "router-1")...)
		w.want(t, "where the second interface seems to be", `SELECT infrastructure_device_id || ':' || port AS a FROM locations WHERE mac = '`+pc+`'`, map[bool]string{false: "access-1:0/7", true: "access-1:0/3"}[alone])

		r.quiet, n.hosts[pc].quiet = true, true
		w.one(t, i, n.read(t, w, at(20), "access-1")...)
		r.claims = [][2]string{{pc, pcAt}}
		w.one(t, i, n.read(t, w, at(25), "router-1")...)
		w.want(t, "whose it is", whoHas, map[bool]string{false: "infrastructure active open", true: "mac active open"}[alone])
	}
}

// One neighbor that calls a switch an access point doesn't make the moves on it roaming.
func TestIntegrationWhoSaysItIsAnAccessPoint(t *testing.T) {
	t.Parallel()
	for _, all := range []bool{false, true} {
		w, n := newWorld(t), office()
		n.add("liar", 3).hears = map[string][]byte{"core-1": isAP}
		n.connect("core-1", 6, "liar", 1)
		if all {
			n.boxes["access-1"].hears = map[string][]byte{"core-1": isAP}
		}
		i := w.ingest(t, Config{FirstCycle: time.Minute})
		n.register(t, w, "core-1", "access-1", "liar")
		w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1", "liar")...)
		n.plug(printer, "core-1", 2, 30)
		w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1", "liar")...)
		if ev := w.lastEvent(t, "device.moved").GetDeviceMoved(); ev.GetRoamed() != all || ev.GetTo().GetPort() != "0/2" {
			t.Errorf("if all neighbors say so: %v, the printer's move is %v", all, ev)
		}
	}
}
