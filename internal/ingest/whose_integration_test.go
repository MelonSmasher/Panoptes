//go:build integration

package ingest

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A device that boots asks whether anybody has its address, from 0.0.0.0. Broken in review: that was taken for
// an address of its own, and its interface became a device.
func TestIntegrationSwitchProbesItsAddress(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	core := n.boxes["core-1"]
	const vlan = "02:00:5e:01:01:07"
	core.claims = [][2]string{{vlan, "203.0.113.1"}}
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	for m := 0.0; m <= 600; m += 60 {
		w.one(t, i, w.sweep(at(m), core.mac(0)+" 192.0.2.1"))
		for _, mac := range []string{core.mac(1), core.mac(0), vlan} {
			for _, ip := range []string{"0.0.0.0", "169.254.7.7"} {
				w.one(t, i, w.arp(at(m+3), mac, ip))
			}
		}
		w.one(t, i, n.read(t, w, at(m+5), "core-1", "access-1")...)
	}
	w.want(t, "what its interfaces are", kindsOf(core.mac(0), core.mac(1), vlan), core.mac(0)+" infrastructure", core.mac(1)+" infrastructure", vlan+" infrastructure")
	w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
}

// Anybody who gave a name to a switch's address, the switch included, vouched for whichever
// MAC the switch said that it had there.
func TestIntegrationANameVouchesForNobody(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	delete(n.hosts, pc)
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	core := n.boxes["core-1"]
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	core.claims = [][2]string{{pc, core.ip}}
	w.one(t, i, n.read(t, w, at(0), "core-1", "access-1")...)
	w.one(t, i, w.mdns(at(5), core.mac(0), core.ip, host(core.ip)))
	w.one(t, i, n.read(t, w, at(30), "core-1", "access-1")...)
	name := "front-desk"
	for m := 60.0; m <= 600; m += 60 {
		w.one(t, i, w.sweep(at(m), core.mac(0)+" 192.0.2.1"))
		w.one(t, i, w.dhcp(at(m+3), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, pc, func(d *envelopev1.DhcpEvent) { d.Hostname = &name }))
		w.one(t, i, n.read(t, w, at(m+5), "core-1", "access-1")...)
	}
	w.want(t, "the host", kindsOf(pc), pc+" mac")
}

// A switch calls itself what a host is called, and lists its MAC and its address. If the host is there already, under
// its name, it stays a device of its own. If nobody has seen it yet, the switch gets it and keeps it: an honest switch
// that gets an address by DHCP under its own name looks just like that. A person can take the host out again, and no
// reading brings it back.
func TestIntegrationSwitchCopiesTheNameOfAHost(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		there  bool // whether the host was there before the switch
		unseen bool // whether no eye sees what answers for the switch
	}{
		"the host was there before":                                   {there: true},
		"the host was there before, and no eye sees the switch":       {there: true, unseen: true},
		"nobody had seen the host":                                    {},
		"nobody had seen the host, and no eye sees the switch either": {unseen: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			delete(n.hosts, pc)
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core, called := n.boxes["core-1"], "front-desk"
			core.sysName, core.claims = called, [][2]string{{pc, pcAt}}
			at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
			play := func(from, to, every float64) {
				t.Helper()
				for m := from; m <= to; m += every {
					pairs := []string{n.boxes["access-1"].mac(0) + " 192.0.2.2"}
					if !tt.unseen {
						pairs = append(pairs, core.mac(0)+" 192.0.2.1")
					}
					if tt.there || m >= 120 {
						pairs = append(pairs, pc+" "+pcAt)
					}
					w.one(t, i, w.sweep(at(m), pairs...))
					if tt.there || m >= 120 {
						w.one(t, i, w.dhcp(at(m+3), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, pc, func(d *envelopev1.DhcpEvent) { d.Hostname = &called }))
					}
					if !tt.there || m >= 120 {
						w.one(t, i, n.read(t, w, at(m+5), "core-1", "access-1")...)
					}
				}
			}
			play(0, 600, 60)
			const splits = `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`
			if tt.there {
				w.want(t, "the host", kindsOf(pc), pc+" mac")
				w.want(t, "how often devices were taken apart", splits, "0")
				return
			}
			w.want(t, "the host", kindsOf(pc), pc+" infrastructure")
			if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				var id identity.DeviceID
				if err := tx.QueryRow(ctx, `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, pc).Scan((*string)(&id)); err != nil {
					return err
				}
				st, err := i.engine.LoadDevices(ctx, tx, "acme", id)
				if err != nil {
					return err
				}
				_, ch, err := i.engine.Split(st, id, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: identity.MustParseMAC(pc)}}}, clock)
				if err != nil {
					return err
				}
				return tx.Write(ctx, ch)
			}); err != nil {
				t.Fatal(err)
			}
			play(660, 1200, 60) // the switch is still new
			w.want(t, "the host after a person has taken it out", kindsOf(pc), pc+" mac")
			play(1260, 2340, 180)
			play(2400, 2400, 60)
			w.want(t, "the host a day later", kindsOf(pc), pc+" mac")
			w.want(t, "its address", `SELECT host(ip) AS a FROM bindings b JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+pc+`' AND b.closed_at IS NULL`, pcAt)
			w.want(t, "how often devices were taken apart", `SELECT count(DISTINCT occurred_at) AS a FROM events WHERE type = 'device.updated'`, "1")
		})
	}
}

// Whoever answered for a router's second address before the router did had it for good, and
// nobody heard of it.
func TestIntegrationSomebodyHadARoutersAddressFirst(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]bool{"before the router was polled": false, "after a gap": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFight(t, "192.0.2.254", "core-1")
			core := f.n.boxes["core-1"]
			core.claims = [][2]string{{core.mac(0), f.ip}}
			if late {
				f.read(t, -55, "core-1")
				f.seen(t, -50, "east", core.mac(0), f.ip)
				for m := 60.0; m <= 200; m += 10 {
					f.seen(t, m, "east", macA, f.ip)
				}
			} else {
				f.seen(t, -58, "east", macA, f.ip)
				f.read(t, -55, "core-1")
				f.seen(t, -40, "east", macA, f.ip)
			}
			for m := 210.0; m <= 400; m += 10 {
				f.seen(t, m, "east", core.mac(0), f.ip)
				f.seen(t, m+5, "east", macA, f.ip)
				if int(m)%60 == 0 {
					f.read(t, m+7, "core-1")
				}
			}
			f.want(t, "conflicts", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
			f.want(t, "who has the address", `SELECT i.name AS a FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip = '192.0.2.254'`, "core-1")
		})
	}
}

// A switch whose card was replaced lost its address, or its new card stayed a stranger, if
// that was cabled to another port, or if the switch wasn't read for a few hours.
func TestIntegrationSwitchGetsAnotherCard(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ listed, moved, read bool }{{true, false, true}, {true, true, true}, {true, true, false}, {false, false, true}} {
		t.Run(fmt.Sprintf("listed %v, on another port %v, read right away %v", tt.listed, tt.moved, tt.read), func(t *testing.T) {
			t.Parallel()
			f := newFight(t, "192.0.2.1", "core-1", "access-1")
			core := f.n.boxes["core-1"]
			core.says, core.quiet = nil, true
			core.answers = "00:00:5e:00:53:80"
			was, is := core.answers, "00:00:5e:00:53:f1"
			f.n.plug(was, "access-1", 4, 1)
			f.read(t, -30, "core-1", "access-1")
			for m := 0.0; m < 60; m += 10 {
				f.seen(t, m, "east", was, f.ip)
			}
			delete(f.n.hosts, was)
			f.n.plug(is, "access-1", map[bool]int{false: 4, true: 5}[tt.moved], 1)
			if tt.listed {
				core.answers = is
			}
			for m := 60.0; m < 900; m += 30 {
				f.clock = f.at(m + 1)
				f.one(t, f.i, f.sweep(f.at(m), is+" "+f.ip))
				f.seen(t, m+5, "east", is, f.ip)
				if int(m)%60 == 0 {
					f.read(t, m+7, "access-1")
					if tt.read || m >= 300 {
						f.read(t, m+9, "core-1")
					}
				}
				f.clock = f.at(m + 20)
				for _, step := range []step{f.i.syncCoverage, f.i.noticeQuiet, f.i.reviewSwitches} {
					if err := step(t.Context(), "acme", f.clock); err != nil {
						t.Fatal(err)
					}
				}
			}
			f.want(t, "conflicts", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "0")
			f.want(t, "who has the address", `SELECT i.name AS a, b.mac AS b, b.last_observed > '`+f.at(850).Format(time.RFC3339)+`' AS c FROM bindings b
				LEFT JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip = '192.0.2.1'`, "core-1 "+is+" true")
			if tt.listed {
				f.want(t, "whose the new one is", kindsOf(is), is+" infrastructure")
			}
			f.want(t, "how many contested rows there are", `SELECT count(*) <= 2 AS a FROM bindings WHERE close_reason = 'contested'`, "true")
		})
	}
}

// A device that's polled at its loopback is never seen answering there. Then all of its MACs
// that another switch had on a port became devices.
func TestIntegrationSwitchIsPolledAtItsLoopback(t *testing.T) {
	t.Parallel()
	for _, alone := range []bool{false, true} {
		t.Run(fmt.Sprintf("without a table: %v", alone), func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			core.says, core.loopback, core.silent = nil, true, alone
			const vlan = "02:00:5e:01:01:07"
			core.claims = [][2]string{{vlan, "203.0.113.1"}}
			n.plug(vlan, "access-1", 7, 30)
			at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
			for m := 0.0; m <= 1800; m += 60 {
				w.one(t, i, w.sweep(at(m), n.boxes["access-1"].mac(0)+" 192.0.2.2"))
				w.one(t, i, n.read(t, w, at(m+5), "core-1", "access-1")...)
				if err := i.reviewSwitches(t.Context(), "acme", at(m+8)); err != nil {
					t.Fatal(err)
				}
			}
			w.want(t, "what its interfaces are", kindsOf(core.mac(0), vlan), core.mac(0)+" infrastructure", vlan+" infrastructure")
			w.want(t, "what the port to it is", `SELECT role AS a, leads_to AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/7'`, map[bool]string{false: "uplink core-1", true: "edge -"}[alone])
			w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
		})
	}
}

// A gateway is polled in a network where no eye is. An eye has long known it as a host, by one of its legs in
// another network. It's one device from the first reading on, with everything that was known of the host, and an
// interface that it gets later is its own as well. Nor does it fall apart once an eye sees what answers.
//
// If the host goes by a name that only the gateway itself says is its own, it could be a lying switch that has copied
// that name. So the host stays, and people are asked. If its MAC is kin to what answers, that's settled as soon as an
// eye sees what answers.
func TestIntegrationGatewayIsPolledInAnotherNetwork(t *testing.T) {
	t.Parallel()
	const answers = "00:00:5e:00:53:80"
	for name, tt := range map[string]struct {
		legs    [2]string // the one that the eye sees, and one that it doesn't
		later   string    // an interface for a new VLAN
		ports   bool      // whether each leg has a port of its own, and not all of them the same
		sysName string    // what it calls itself, if that isn't what the user calls it, and what the eye hears
	}{
		"kin, on one port":                          {legs: [2]string{"00:00:5e:00:53:81", "00:00:5e:00:53:82"}, later: "02:00:5e:00:53:80"},
		"kin, on a port each":                       {legs: [2]string{"00:00:5e:00:53:81", "00:00:5e:00:53:82"}, later: "02:00:5e:00:53:80", ports: true},
		"cards of other makers, on one port":        {legs: [2]string{"00:00:5e:00:53:d1", "00:00:5e:00:53:21"}, later: "06:00:5e:00:53:11"},
		"cards of other makers, on a port each":     {legs: [2]string{"00:00:5e:00:53:d1", "00:00:5e:00:53:21"}, later: "06:00:5e:00:53:11", ports: true},
		"kin, and it goes by another name":          {legs: [2]string{"00:00:5e:00:53:81", "00:00:5e:00:53:82"}, later: "02:00:5e:00:53:80", sysName: "edge-7"},
		"other makers, and it goes by another name": {legs: [2]string{"00:00:5e:00:53:d1", "00:00:5e:00:53:21"}, later: "06:00:5e:00:53:11", ports: true, sysName: "edge-7"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const day = 24 * 60.0
			w, n := newWorld(t), newLAN()
			w.start = w.start.Add(-20 * 24 * time.Hour)
			gw := n.add("gateway", 9)
			gw.silent, gw.says, gw.answers, gw.sysName = true, nil, answers, tt.sysName
			gw.claims = [][2]string{{tt.legs[0], "192.0.2.61"}, {tt.legs[1], "203.0.113.1"}}
			n.add("switch", 2)
			port := func(k int) int {
				if tt.ports {
					return 1 + k
				}
				return 1
			}
			for k, mac := range []string{answers, tt.legs[0], tt.legs[1]} {
				n.plug(mac, "switch", port(k), 1+k)
			}
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			pairs := []string{tt.legs[0] + " 192.0.2.61"}
			var was []string
			play := func(from, to, every float64, names ...string) {
				t.Helper()
				for m := from; m < to; m += every {
					clock = w.at(m + 1)
					w.one(t, i, w.sweep(w.at(m), pairs...))
					if tt.sysName != "" {
						w.one(t, i, w.dhcp(w.at(m+0.5), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, tt.legs[0], func(d *envelopev1.DhcpEvent) { d.Hostname = &tt.sysName }))
					}
					clock = w.at(m + 3)
					w.one(t, i, n.read(t, w, w.at(m+2), names...)...)
					for _, step := range []step{i.syncCoverage, i.noticeQuiet, i.reviewSwitches} {
						if err := step(t.Context(), "acme", clock); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			own := func(when string, macs ...string) {
				t.Helper()
				if tt.sysName != "" {
					devices := "2"
					if len(pairs) == 3 && !tt.ports {
						devices = "1"
					}
					w.want(t, "how many devices it is "+when, `SELECT count(DISTINCT device_id) AS a FROM device_macs WHERE mac IN ('`+strings.Join(macs, "', '")+`')`, devices)
					w.want(t, "whether it's the gateway's others that are one "+when, `SELECT count(DISTINCT device_id) AS a FROM device_macs WHERE mac IN ('`+strings.Join(slices.DeleteFunc(slices.Clone(macs), func(m string) bool { return m == tt.legs[0] }), "', '")+`')`, "1")
					if devices == "2" {
						w.want(t, "what people are asked "+when, `SELECT mac AS a, host(listed_ip) AS b FROM infrastructure_claims WHERE listed_ip IS NOT NULL`, tt.legs[0]+" 192.0.2.61")
					}
					return
				}
				var want []string
				for _, mac := range slices.Sorted(slices.Values(macs)) {
					want = append(want, mac+" "+was[0])
				}
				w.want(t, "who it is "+when, `SELECT m.mac AS a, m.device_id AS b FROM device_macs m WHERE m.mac IN ('`+strings.Join(macs, "', '")+`') ORDER BY 1`, want...)
			}
			n.registerAt(t, w, w.at(-10), "switch")
			play(0, 10*day, 2*day, "switch")
			play(10*day-720, 10*day, 720, "switch")
			was = w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = '`+tt.legs[0]+`'`)
			n.registerAt(t, w, w.at(10*day-1), "gateway")
			play(10*day, 10*day+60, 10, "switch", "gateway")
			own("in the first hour", append([]string{answers}, tt.legs[:]...)...)
			play(10*day+60, 17*day, day, "switch", "gateway")
			play(17*day-660, 17*day, 660, "switch", "gateway")
			own("after a week", append([]string{answers}, tt.legs[:]...)...)

			n.plug(tt.later, "switch", port(3), 40)
			pairs = append(pairs, tt.later+" 192.0.2.65")
			play(17*day, 17*day+30, 30, "switch")
			gw.claims = append(gw.claims, [2]string{tt.later, "192.0.2.65"})
			play(17*day+30, 18*day, 120, "switch", "gateway")
			all := []string{answers, tt.legs[0], tt.legs[1], tt.later}
			own("with another interface", all...)

			pairs = append(pairs, answers+" "+gw.ip)
			play(18*day, 19*day, 120, "switch", "gateway")
			play(19*day-60, 19*day, 60, "switch", "gateway")
			own("once an eye sees what answers", all...)
			if tt.sysName == "" {
				w.want(t, "the devices", `SELECT kind AS a, count(*) AS b FROM devices WHERE status <> 'merged' GROUP BY 1`, "infrastructure 2")
			}
			w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
			w.want(t, "conflicts", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "0")
		})
	}
}

// A firewall is plugged into a switch by a bundle, and the switch has each of its MACs on another
// member. That looked like two places, so it was there twice.
func TestIntegrationFirewallOnABundle(t *testing.T) {
	t.Parallel()
	const answers, leg = "00:00:5e:00:53:80", "00:00:5e:00:53:d1"
	for _, bundled := range []bool{true, false} {
		t.Run(fmt.Sprintf("bundled %v", bundled), func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			fw := n.add("firewall", 1)
			fw.silent, fw.says, fw.answers = true, nil, answers
			fw.claims = [][2]string{{leg, "192.0.2.61"}}
			sw := n.add("switch", 2)
			sw.members = true
			if bundled {
				sw.lag = []int{1, 2}
			}
			n.plug(answers, "switch", 1, 1)
			n.plug(leg, "switch", 2, 1)
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "switch")
			for m := 0.0; m <= 300; m += 60 {
				names := []string{"switch"}
				if m >= 120 {
					names = append(names, "firewall")
				}
				if m == 120 {
					n.registerAt(t, w, w.at(m-1), "firewall")
				}
				clock = w.at(m + 3)
				w.one(t, i, w.sweep(w.at(m), answers+" 192.0.2.1", leg+" 192.0.2.61"))
				clock = w.at(m + 10)
				w.one(t, i, n.read(t, w, w.at(m+5), names...)...)
			}
			w.want(t, "what they are", kindsOf(answers, leg), answers+" infrastructure", leg+" "+map[bool]string{true: "infrastructure", false: "mac"}[bundled])
		})
	}
}

// Where nobody can tell whose a MAC is, people are asked, if an eye has seen it at an address that the device lists.
// That's what's left of a firewall with cards of several makers that's added after its switch.
func TestIntegrationPeopleAreAskedWhoseAMACIs(t *testing.T) {
	t.Parallel()
	const answers, leg, own = "00:00:5e:00:53:80", "00:00:5e:00:53:d1", "00:00:5e:00:53:21"
	w, n := newWorld(t), newLAN()
	fw := n.add("firewall", 1)
	fw.silent, fw.says, fw.answers = true, nil, answers
	fw.claims = [][2]string{{leg, "192.0.2.61"}, {own, "192.0.2.62"}}
	n.add("switch", 2)
	n.plug(answers, "switch", 1, 1)
	n.plug(leg, "switch", 2, 1)
	n.plug(own, "switch", 3, 1)
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "switch")
	name := "printer"
	for m := 0.0; m <= 300; m += 60 {
		if m == 120 {
			n.registerAt(t, w, w.at(m-1), "firewall")
		}
		clock = w.at(m + 3)
		w.one(t, i, w.sweep(w.at(m), answers+" 192.0.2.1", leg+" 192.0.2.61", own+" 192.0.2.62"))
		w.one(t, i, w.dhcp(w.at(m+1), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, own, func(d *envelopev1.DhcpEvent) { d.Hostname = &name }))
		clock = w.at(m + 10)
		names := []string{"switch", "firewall"}
		if m < 120 {
			names = names[:1]
		}
		w.one(t, i, n.read(t, w, w.at(m+5), names...)...)
	}
	const asked = `SELECT mac AS a, listed_space_id AS b, host(listed_ip) AS c FROM infrastructure_claims ORDER BY 1`
	w.want(t, "what people are asked", asked, own+" - -", leg+" lan 192.0.2.61")
	fw.claims[0][1] = ""
	clock = w.at(360)
	w.one(t, i, n.read(t, w, w.at(355), "firewall")...)
	w.want(t, "what they are if it stops listing the address", asked, own+" - -", leg+" - -")
}

// beforeSightings makes the tables what they were before anybody kept where interfaces have been seen.
func (w *world) beforeSightings(t *testing.T) {
	t.Helper()
	for _, table := range []string{"interface_sightings", "infrastructure_former_addresses", "infrastructure_former_macs"} {
		w.exec(t, `DELETE FROM `+table)
	}
	w.exec(t, `UPDATE infrastructure_state SET interfaces_before = NULL, addresses_before = NULL`)
}

// fill runs what a migration does to the rows that are there: all of it from some words on.
func (w *world) fill(t *testing.T, migration, from string) {
	t.Helper()
	files, err := fs.Glob(db.Migrations(), "*_"+migration+".sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration: %v, %v", files, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), filepath.Base(files[0]))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(raw), from)
	up, _, down := strings.Cut(rest, "-- +goose Down")
	if !found || !down {
		t.Fatalf("%s doesn't have %q", migration, from)
	}
	w.exec(t, from+up)
}

// Before the upgrade, a name was enough to vouch for the MAC that a switch said it had where it's
// polled. The upgrade took that over as if an eye had seen it there, so a host with a name of its own never came back.
func TestIntegrationUpgradeVouchesForNobody(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	delete(n.hosts, pc)
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	core, access := n.boxes["core-1"], n.boxes["access-1"]
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	core.claims = [][2]string{{pc, core.ip}}
	w.one(t, i, w.sweep(at(-5), access.mac(0)+" 192.0.2.2"))
	w.one(t, i, n.read(t, w, at(0), "core-1", "access-1")...)
	w.one(t, i, w.mdns(at(5), core.mac(0), core.ip, host(core.ip)))
	w.one(t, i, n.read(t, w, at(30), "core-1", "access-1")...)
	w.want(t, "the host before the upgrade", kindsOf(pc), pc+" infrastructure")

	w.beforeSightings(t)
	w.exec(t, `UPDATE infrastructure_state SET answered_mac = CASE infrastructure_device_id WHEN 'core-1' THEN $1 ELSE $2 END::text::macaddr`, pc, access.mac(0))
	w.fill(t, "ingest_whose_macs", "INSERT INTO interface_sightings")
	w.fill(t, "ingest_seen_after", "DELETE FROM interface_sightings")
	w.want(t, "where interfaces were seen", `SELECT mac AS a, host(ip) AS b, round(extract(epoch FROM last_at - '`+w.at(0).Format(time.RFC3339)+`') / 60) AS c FROM interface_sightings`, access.mac(0)+" 192.0.2.2 -5")

	name := "front-desk"
	for m := 60.0; m <= 600; m += 60 {
		w.one(t, i, w.sweep(at(m), access.mac(0)+" 192.0.2.2"))
		w.one(t, i, w.dhcp(at(m+3), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, pc, func(d *envelopev1.DhcpEvent) { d.Hostname = &name }))
		w.one(t, i, n.read(t, w, at(m+5), "core-1", "access-1")...)
	}
	w.want(t, "the host", kindsOf(pc), pc+" mac")
}

// Somebody has given a device another address, and it hadn't answered there when Panoptes was upgraded. Nobody has
// seen its MAC there.
func TestIntegrationUpgradeAfterAnotherAddress(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	core := n.boxes["core-1"]
	w.one(t, i, w.sweep(w.at(0), core.mac(0)+" 192.0.2.1"))
	clock = w.at(10)
	w.one(t, i, n.read(t, w, w.at(5), "core-1")...)
	w.exec(t, `UPDATE infrastructure_devices SET address = '192.0.2.77'`)
	w.beforeSightings(t)
	w.exec(t, `UPDATE infrastructure_state SET answered_mac = $1::text::macaddr`, core.mac(0))
	w.fill(t, "ingest_whose_macs", "INSERT INTO interface_sightings")
	w.fill(t, "ingest_seen_after", "DELETE FROM interface_sightings")
	w.want(t, "where it was seen", `SELECT host(ip) AS a FROM interface_sightings`, "192.0.2.1")
}

// An eye had seen two of a switch's MACs where it's polled, one after the other. The upgrade made the one
// that had answered lately the first, and what's kin to that one the switch's.
func TestIntegrationUpgradeKeepsWhoWasFirst(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	core := n.boxes["core-1"]
	const second = "00:00:5e:00:53:c1"
	core.claims = [][2]string{{second, ""}}
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	w.one(t, i, n.read(t, w, at(-5), "core-1")...)
	for m := 0.0; m <= 450; m += 90 {
		w.one(t, i, w.sweep(at(m), map[bool]string{true: core.mac(0), false: second}[m < 200]+" "+core.ip))
	}
	const sightings = `SELECT mac AS a, round(extract(epoch FROM first_at - '%[1]s') / 60) AS b, round(extract(epoch FROM last_at - '%[1]s') / 60) AS c FROM interface_sightings ORDER BY first_at`
	seen := fmt.Sprintf(sightings, w.at(0).Format(time.RFC3339))
	want := []string{core.mac(0) + " 0 180", second + " 270 450"}
	w.want(t, "who was seen there", seen, want...)
	w.beforeSightings(t)
	w.exec(t, `UPDATE infrastructure_state SET answered_mac = $1::text::macaddr`, second)
	w.fill(t, "ingest_whose_macs", "INSERT INTO interface_sightings")
	w.fill(t, "ingest_seen_after", "DELETE FROM interface_sightings")
	w.want(t, "who was seen there, after the upgrade", seen, want...)
}

// A switch left out one of its interfaces for two readings, and an eye saw it between the two. That
// was enough for the interface to become a device, for good. It takes two readings after it was seen.
func TestIntegrationInterfaceIsLeftOutForAWhile(t *testing.T) {
	t.Parallel()
	const vlan = "06:00:5e:00:53:11"
	for name, tt := range map[string]struct {
		back  float64 // when it lists the interface again
		quiet bool    // whether nobody sees the interface until shortly before that
		want  string
	}{
		"for two readings": {back: 1920, want: "infrastructure"},
		"for two readings, and it's off for most of that": {back: 1920, quiet: true, want: "infrastructure"},
		"for three": {back: 1980, want: "mac"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
			for m := 0.0; m <= 2400; m += 60 {
				if m < 1500 && int(m)%120 != 0 {
					continue // the first day only makes the switch old enough
				}
				core.claims = [][2]string{{vlan, "192.0.2.61"}}
				if m >= 1800 && m < tt.back {
					core.claims = nil
				}
				w.one(t, i, n.read(t, w, at(m), "core-1", "access-1")...)
				pairs := []string{core.mac(0) + " 192.0.2.1", vlan + " 192.0.2.61"}
				if tt.quiet && m == 1800 {
					pairs = pairs[:1]
				}
				w.one(t, i, w.sweep(at(m+30), pairs...))
				w.one(t, i, only(n.read(t, w, at(m+35), "core-1"), envelopev1.Method_METHOD_SNMP_ADDRESSES)...) // that's no reading of its interfaces
			}
			w.want(t, "what the interface is", kindsOf(vlan), vlan+" "+tt.want)
		})
	}
}

// An address that a switch had once listed made whoever used it later look like the switch.
func TestIntegrationSomebodyGetsAFormerAddress(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]bool{"seen there before the switch lost it": true, "seen there since": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			delete(n.hosts, pc)
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			const other = "06:00:5e:00:53:11"
			at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
			for m := 0.0; m <= 900; m += 60 {
				core.claims = [][2]string{{pc, "192.0.2.61"}, {other, "192.0.2.62"}}
				if m >= 300 {
					core.claims[1][1] = "192.0.2.63"
				}
				pairs := []string{core.mac(0) + " 192.0.2.1"}
				switch {
				case m < 300 && !before:
					pairs = append(pairs, other+" 192.0.2.62")
				case m < 300 || m > 360:
					pairs = append(pairs, pc+" 192.0.2.62")
				}
				w.one(t, i, n.read(t, w, at(m), "core-1", "access-1")...)
				w.one(t, i, w.sweep(at(m+30), pairs...))
			}
			w.want(t, "whose the MAC is", kindsOf(pc), pc+" "+map[bool]string{true: "infrastructure", false: "mac"}[before])
		})
	}
}

// A switch listed an address, dropped it, listed it again and dropped it once more. An interface that was
// seen there for the first time in between looked like somebody who had come after the switch.
func TestIntegrationAddressIsListedTwice(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	core := n.boxes["core-1"]
	const vlan, other = "06:00:5e:00:53:11", "06:00:5e:00:53:12"
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	for m := 0.0; m <= 1200; m += 60 {
		core.claims = [][2]string{{vlan, "192.0.2.61"}, {other, "192.0.2.62"}}
		if m >= 240 && m < 480 || m >= 720 {
			core.claims[1][1] = "192.0.2.63"
		}
		pairs := []string{core.mac(0) + " 192.0.2.1"}
		switch {
		case m < 240:
			pairs = append(pairs, other+" 192.0.2.62")
		case m >= 540:
			pairs = append(pairs, vlan+" 192.0.2.62")
		}
		w.one(t, i, n.read(t, w, at(m), "core-1", "access-1")...)
		w.one(t, i, w.sweep(at(m+30), pairs...))
	}
	w.want(t, "whose the interface is", kindsOf(vlan), vlan+" infrastructure")
}

// Panoptes is upgraded. What the devices have stays theirs, however they came by it: a gateway with more addresses
// than MACs, and access points with many radios that nobody has ever seen.
func TestIntegrationUpgradeMovesNoMAC(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	gw := n.add("gateway", 9)
	gw.silent, gw.says, gw.answers, gw.sysName = true, nil, "00:00:5e:00:53:80", "edge-7"
	pairs := []string{n.boxes["core-1"].mac(0) + " 192.0.2.1"}
	for k := range 14 { // on ten interfaces, some of them without a network that an eye sees
		mac := []string{"00:00:5e:00:53:81", "00:00:5e:00:53:d1", "02:00:5e:00:53:80", "06:00:5e:00:53:11", "00:00:5e:00:53:80"}[k%5]
		ip := fmt.Sprintf("%s.%d", []string{"192.0.2", "198.51.100", "203.0.113"}[k%3], 61+k)
		gw.claims = append(gw.claims, [2]string{mac, ip})
		if strings.HasPrefix(ip, "192.0.2.") {
			pairs = append(pairs, mac+" "+ip)
		}
	}
	for _, name := range []string{"ap-1", "ap-2"} {
		ap := n.add(name, 20+len(n.boxes))
		ap.silent, ap.says, ap.sysName = true, isAP, "radio-"+name
		n.connect(name, 1, "access-1", len(n.boxes)-2)
		for k := range 10 {
			ap.claims = append(ap.claims, [2]string{fmt.Sprintf("0a:00:5e:%02x:01:%02x", ap.number, k), ""})
		}
		pairs = append(pairs, ap.mac(0)+" "+ap.ip)
	}
	names := []string{"core-1", "access-1", "gateway", "ap-1", "ap-2"}
	n.registerAt(t, w, w.at(-10), names...)
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	play := func(minutes ...float64) {
		t.Helper()
		for _, m := range minutes {
			clock = w.at(m + 3)
			w.one(t, i, w.sweep(w.at(m), pairs...))
			w.one(t, i, w.dhcp(w.at(m+1), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, "06:00:5e:00:53:11", func(d *envelopev1.DhcpEvent) { d.Hostname = &gw.sysName }))
			clock = w.at(m + 10)
			w.one(t, i, n.read(t, w, w.at(m+5), names...)...)
		}
	}
	play(0, 60, 120, 180, 240)
	// Some came to a device by rules that were different: a host that has an address and a name of its own.
	w.exec(t, `UPDATE device_macs SET device_id = (SELECT device_id FROM infrastructure_devices WHERE infrastructure_device_id = 'gateway') WHERE mac = $1::text::macaddr`, pc)
	n.boxes["gateway"].claims = append(n.boxes["gateway"].claims, [2]string{pc, "192.0.2.90"})
	const has = `SELECT d.infrastructure_device_id AS a, count(*) AS b, md5(string_agg(m.mac::text, ',' ORDER BY m.mac)) AS c FROM infrastructure_devices d JOIN device_macs m USING (org_id, device_id) GROUP BY 1 ORDER BY 1`
	was := w.query(t, has)
	if len(was) != len(names) || !strings.HasPrefix(was[2], "ap-2 19 ") {
		t.Fatalf("what the devices have: %v", was)
	}

	w.beforeSightings(t)
	w.fill(t, "ingest_whose_macs", "INSERT INTO interface_sightings")
	w.fill(t, "ingest_seen_after", "DELETE FROM interface_sightings")
	w.want(t, "whether anything is known", `SELECT count(*) > 5 AS a FROM interface_sightings`, "true")

	play(300)
	w.want(t, "what they have after the first reading", has, was...)
	play(360, 420, 540, 660, 780, 840)
	w.want(t, "what they have after ten hours", has, was...)
	w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
}

// Where a MAC has been seen is only kept if a polled device lists it, only if an eye has seen a packet with both, and
// not for ever. What had been seen before the device listed it counts too.
func TestIntegrationWhereInterfacesWereSeen(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	core := n.boxes["core-1"]
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	w.one(t, i, w.sweep(at(0), pc+" 192.0.2.98", printer+" 192.0.2.99"))
	w.one(t, i, w.sweep(at(240)), w.sweep(at(480)), w.sweep(at(481), pc+" "+pcAt)) // it has another address by now
	const sightings = `SELECT mac AS a, host(ip) AS b, round(extract(epoch FROM first_at - '%[1]s') / 60) AS c, round(extract(epoch FROM last_at - '%[1]s') / 60) AS d FROM interface_sightings ORDER BY 1, 2`
	was := fmt.Sprintf(sightings, w.at(0).Format(time.RFC3339))
	w.want(t, "before anybody lists them", was)

	core.claims = [][2]string{{pc, pcAt}, {"00:00:5e:00:01:07", "192.0.2.97"}}
	w.one(t, i, n.read(t, w, at(490), "core-1")...)
	w.want(t, "where the host has been until now", was, pc+" "+pcAt+" 481 481", pc+" 192.0.2.98 0 0")
	w.one(t, i, w.sweep(at(500), pc+" "+pcAt, printer+" 192.0.2.99", core.mac(0)+" 192.0.2.1", "00:00:5e:00:01:07 192.0.2.97"))
	w.one(t, i, w.sweep(at(600), pc+" "+pcAt))
	w.one(t, i, w.arp(at(601), pc, "0.0.0.0"), w.arp(at(602), pc, "169.254.7.7"), w.mdns(at(603), pc, "192.0.2.50", host("192.0.2.50")), w.answers(at(604), "192.0.2.51"))
	want := []string{pc + " " + pcAt + " 481 600", pc + " 192.0.2.98 0 0", core.mac(0) + " 192.0.2.1 500 500"}
	w.want(t, "what eyes have seen since", was, want...)

	// Its host can use as many addresses as it likes.
	for k := range 130 {
		w.one(t, i, w.arp(at(610+float64(k)/10), pc, fmt.Sprintf("192.0.2.%d", 100+k)))
	}
	w.want(t, "how many are kept", `SELECT count(*) AS a FROM interface_sightings WHERE mac = '`+pc+`'`, "100")
	core.claims[0][1] = "192.0.2.254"
	w.one(t, i, n.read(t, w, at(640), "core-1")...)
	w.one(t, i, w.arp(at(650), pc, "192.0.2.253"), w.arp(at(651), pc, "192.0.2.254"))
	w.want(t, "one more that the switch lists", `SELECT host(ip) AS a FROM interface_sightings WHERE ip >= '192.0.2.250'`, "192.0.2.254")
	w.want(t, "what the switch has stopped listing", `SELECT host(ip) AS a FROM infrastructure_former_addresses`, pcAt)

	if err := i.tidySwitches(t.Context(), "acme", w.at(500).Add(sightingsKept)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "a month later", `SELECT count(*) FILTER (WHERE ip = '192.0.2.98') AS a, count(*) > 50 AS b FROM interface_sightings`, "0 true")
	// It has taken the host in, and stops listing it. The host stays until somebody sees it again.
	tidied := func(what string, m float64, want ...string) {
		t.Helper()
		if err := i.tidySwitches(t.Context(), "acme", w.at(m)); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT (SELECT count(*) > 0 FROM interface_sightings WHERE mac = '`+pc+`') AS a, (SELECT count(*) FROM infrastructure_former_macs) AS b,
			(SELECT kind FROM devices JOIN device_macs USING (org_id, device_id) WHERE mac = '`+pc+`') AS c`, want...)
	}
	core.claims = nil
	for _, m := range []float64{700, 760, 820} {
		w.one(t, i, n.read(t, w, at(m), "core-1")...)
	}
	tidied("while the device still has it", 820, "true 1 infrastructure")
	w.one(t, i, w.arp(at(830), pc, "192.0.2.254"))
	w.one(t, i, n.read(t, w, at(880), "core-1")...)
	tidied("after a single reading", 880, "true 1 infrastructure")
	w.one(t, i, n.read(t, w, at(940), "core-1")...)
	tidied("what's left once nobody has or lists it", 940, "false 0 mac")
}

// A switch lists a MAC, and then its interfaces can't be read any more. The host with that MAC turned
// up later, and became a device. Days after that, the switch lists its address, too, and got it as if it were new.
func TestIntegrationHostIsntNewForGood(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	delete(n.hosts, pc)
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	core := n.boxes["core-1"]
	core.claims = [][2]string{{core.mac(1), "192.0.2.61"}, {pc, ""}}
	at := func(m float64) time.Time { clock = w.at(m + 2); return w.at(m) }
	play := func(from, to float64, interfaces bool, pairs ...string) {
		t.Helper()
		for m := from; m <= to; m += 60 {
			w.one(t, i, w.sweep(at(m), append(pairs, core.mac(0)+" 192.0.2.1", core.mac(1)+" 192.0.2.61")...))
			envs := n.read(t, w, at(m+5), "core-1")
			if !interfaces {
				envs = only(envs, envelopev1.Method_METHOD_SNMP_ADDRESSES)
			}
			w.one(t, i, envs...)
		}
	}
	play(0, 1500, true)
	w.want(t, "whose it is before anybody has seen it", kindsOf(pc), pc+" infrastructure")
	play(1560, 1800, false, pc+" "+pcAt)
	w.want(t, "the host once it's there", kindsOf(pc), pc+" mac")
	core.claims[1][1] = pcAt
	play(4680, 4800, false, pc+" "+pcAt)
	w.want(t, "the host two days later", kindsOf(pc), pc+" mac")
}
