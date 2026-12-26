//go:build integration

package ingest

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// kindsOf says what the devices with some MACs are.
func kindsOf(macs ...string) string {
	return `SELECT m.mac AS a, d.kind AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac IN ('` + strings.Join(macs, "', '") + `') ORDER BY 1`
}

// A firewall that sends no LLDP and has no forwarding table, with each of its legs on a port of its own of a
// polled switch. That looks like four hosts. It's one device if its MACs are next to each other, whichever
// of the two was added first, and otherwise if it was there before the switch.
func TestIntegrationFirewallWithLegsOnOneSwitch(t *testing.T) {
	t.Parallel()
	near, apart := []string{"00:00:5e:00:53:81", "00:00:5e:00:53:82", "00:00:5e:00:53:83"}, []string{"00:00:5e:00:53:d1", "00:00:5e:00:53:e1", "00:00:5e:00:53:f1"}
	for name, tt := range map[string]struct {
		legs              []string
		firewall, switch1 float64 // when they're added, in minutes
		bare              bool    // whether the last leg has no address
		apart             int     // how many legs are devices of their own in the end
	}{
		"the firewall first": {near, 0, 180, false, 0},
		"the switch first":   {near, 180, 0, false, 0},
		"both at once":       {near, 0, 0, false, 0},
		"the switch first, and one leg has no address":            {near, 180, 0, true, 0},
		"the firewall first, and one leg has no address":          {near, 0, 180, true, 0},
		"cards of different makers, the firewall first":           {apart, 0, 180, false, 0},
		"cards of different makers, and a leg without an address": {apart, 0, 180, true, 0},
		"cards of different makers, the switch first":             {apart, 180, 0, false, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			fw := n.add("firewall", 1)
			fw.silent, fw.says, fw.answers = true, nil, "00:00:5e:00:53:80"
			n.add("switch", 2)
			n.plug(fw.answers, "switch", 1, 1)
			pairs := []string{fw.answers + " 192.0.2.1"}
			for i, leg := range tt.legs {
				n.plug(leg, "switch", 2+i, 1)
				ip := fmt.Sprintf("192.0.2.%d", 61+i)
				if tt.bare && i == 2 {
					ip = ""
				} else {
					pairs = append(pairs, leg+" "+ip)
				}
				fw.claims = append(fw.claims, [2]string{leg, ip})
			}
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(tt.firewall-1), "firewall")
			n.registerAt(t, w, w.at(tt.switch1-1), "switch")
			for _, m := range []float64{0, 60, 120, 180, 240, 300, 420, 600} {
				clock = w.at(m + 3)
				w.one(t, i, w.sweep(w.at(m), pairs...))
				for _, b := range []struct {
					name  string
					added float64
				}{{"firewall", tt.firewall}, {"switch", tt.switch1}} {
					if m >= b.added {
						clock = w.at(m + 10)
						w.one(t, i, n.read(t, w, w.at(m+5), b.name)...)
					}
				}
				clock = w.at(m + 12)
				if err := i.reviewSwitches(t.Context(), "acme", clock); err != nil {
					t.Fatal(err)
				}
			}
			var want []string
			for i, leg := range tt.legs {
				want = append(want, leg+" "+map[bool]string{false: "infrastructure", true: "mac"}[i >= len(tt.legs)-tt.apart])
			}
			w.want(t, "what the legs are", kindsOf(tt.legs...), want...)
			w.want(t, "the devices", `SELECT count(*) AS a FROM devices WHERE status IN ('active', 'stale')`, fmt.Sprint(2+tt.apart))
		})
	}
}

// The engine can't tell that the legs of a firewall that's added after its switch are one device if they have
// cards of different makers. A user can. What they say stays, also for a leg at an address that the firewall
// doesn't list, and until they take it back.
func TestIntegrationUserMergesTheLegsOfAFirewall(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	legs := []string{"00:00:5e:00:53:d1", "00:00:5e:00:53:e1", "00:00:5e:00:53:f1"}
	fw := n.add("firewall", 1)
	fw.silent, fw.says, fw.answers = true, nil, "00:00:5e:00:53:80"
	n.add("switch", 2)
	n.plug(fw.answers, "switch", 1, 1)
	pairs := []string{fw.answers + " 192.0.2.1"}
	for i, leg := range legs {
		n.plug(leg, "switch", 2+i, 1)
		listed := fmt.Sprintf("192.0.2.%d", 61+i)
		if i == 2 {
			listed = "198.51.100.77"
		}
		pairs, fw.claims = append(pairs, fmt.Sprintf("%s 192.0.2.%d", leg, 61+i)), append(fw.claims, [2]string{leg, listed})
	}
	var clock time.Time
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-1), "switch")
	n.registerAt(t, w, w.at(59), "firewall")
	owner := func(mac string) (id identity.DeviceID) {
		t.Helper()
		if err := w.seen.QueryRow(t.Context(), `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, mac).Scan((*string)(&id)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	decide := func(ids []identity.DeviceID, op func(st *identity.State) (*identity.Changes, error)) {
		t.Helper()
		if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			st, err := i.engine.LoadDevices(ctx, tx, "acme", ids...)
			if err != nil {
				return err
			}
			ch, err := op(st)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		}); err != nil {
			t.Fatal(err)
		}
	}
	const devices = `SELECT count(*) AS a FROM devices WHERE status IN ('active', 'stale')`
	var were []identity.DeviceID
	for m := 0.0; m <= 690; m += 60 {
		clock = w.at(m + 3)
		w.one(t, i, w.sweep(w.at(m), pairs...))
		clock = w.at(m + 10)
		names := []string{"switch", "firewall"}
		if m < 60 {
			names = names[:1]
		}
		w.one(t, i, n.read(t, w, w.at(m+5), names...)...)
		clock = w.at(m + 12)
		if err := i.reviewSwitches(t.Context(), "acme", clock); err != nil {
			t.Fatal(err)
		}
		switch m {
		case 180:
			w.want(t, "what the legs are without a user", kindsOf(legs...), legs[0]+" mac", legs[1]+" mac", legs[2]+" mac")
			for _, leg := range legs {
				from, into := owner(leg), owner(fw.answers)
				were = append(were, from)
				decide([]identity.DeviceID{from, into}, func(st *identity.State) (*identity.Changes, error) { return i.engine.Merge(st, from, into, clock) })
			}
		case 540:
			w.want(t, "what they are after 6 hours", kindsOf(legs...), legs[0]+" infrastructure", legs[1]+" infrastructure", legs[2]+" infrastructure")
			w.want(t, "the devices", devices, "2")
			w.want(t, "where they were last seen", `SELECT host(b.ip) AS a FROM bindings b JOIN devices d USING (org_id, device_id)
				WHERE b.closed_at IS NULL AND d.kind = 'infrastructure' AND b.last_observed >= '`+w.at(m).Format(time.RFC3339)+`' AND b.mac = ANY('{`+strings.Join(legs, ",")+`}') ORDER BY b.ip`,
				"192.0.2.61", "192.0.2.62", "192.0.2.63", "198.51.100.77") // the last one only the firewall says
			for k, leg := range legs {
				off := identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: identity.MustParseMAC(leg)}}}
				decide(were[k:k+1], func(st *identity.State) (*identity.Changes, error) {
					return i.engine.Unmerge(st, were[k], off, identity.Past{}, clock)
				})
			}
		}
	}
	w.want(t, "what they are after the user took it back", kindsOf(legs...), legs[0]+" mac", legs[1]+" mac", legs[2]+" mac")
	w.want(t, "the devices", devices, "5")
	for k, leg := range legs {
		if id := owner(leg); id != were[k] {
			t.Errorf("%s is %s's, want %s's as before", leg, id, were[k])
		}
	}
}

// A switch can list a MAC before anybody has seen its host, and then the host seems to be a part of the
// switch. Broken in review: it stayed that for good. It's a device of its own as soon as others know better.
func TestIntegrationHostComesBackFromASwitch(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		address string // which the switch lists for the MAC
		stops   bool   // whether it stops listing it
		seenAt  string // where sweeps see the host
		plugged bool   // whether another switch has it on a port
		own     bool   // whether it's on a port of the switch itself
		named   string
		copied  bool // whether the switch calls itself that too
		unseen  bool // whether nobody ever sees what answers for the switch
		lldp    bool // whether it's plugged in at another switch, and says so
		more    bool // whether it lists another address besides
		back    bool
	}{
		"it's seen at another address":                          {address: pcAt, seenAt: "192.0.2.99", back: true},
		"the same, and nobody sees what answers for the switch": {address: pcAt, seenAt: "192.0.2.99", unseen: true, back: true},
		"it's seen at the only address that the switch lists":   {address: "192.0.2.1", seenAt: "192.0.2.99", more: true, unseen: true, back: true},
		"it says its name": {address: pcAt, seenAt: pcAt, named: "front-desk", back: true},
		"it says its name, and nobody sees what answers for the switch": {address: "192.0.2.1", unseen: true, named: "front-desk", back: true},
		"the switch stops listing it":                                   {address: pcAt, stops: true, seenAt: pcAt, back: true},
		// These can't be told from an interface of an honest device, such as a firewall's leg. So they stay (see
		// docs/decisions/20261223-ingest-whose-a-mac-is.md).
		"it's only plugged in at another switch":                             {plugged: true},
		"it's plugged in there, and the switch lists another address":        {address: printerAt, plugged: true},
		"it's plugged in there, and the switch says that it answers with it": {address: "192.0.2.1", plugged: true},
		"it's on a port of the switch itself":                                {own: true},
		"it announces itself to another switch":                              {lldp: true},
		"the switch lists its address too":                                   {address: pcAt, seenAt: pcAt, plugged: true},
		"it says the switch's own name":                                      {address: pcAt, seenAt: pcAt, named: "core-1.example.net"},
		"the switch lists its address too, and has copied its name":          {address: pcAt, seenAt: pcAt, named: "front-desk", copied: true},
		"the switch has copied its name, and it's seen at another address":   {address: pcAt, seenAt: "192.0.2.99", named: "front-desk", copied: true, back: true},
		"the switch lists none but the address that it's polled at":          {address: "192.0.2.1", seenAt: "192.0.2.99"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			delete(n.hosts, pc)
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			core.claims = [][2]string{{pc, tt.address}}
			if tt.more {
				core.claims = append(core.claims, [2]string{made, printerAt})
			}
			if tt.copied {
				core.sysName = tt.named
			}
			for _, m := range []float64{0, 60, 120, 180, 240, 360, 480, 600} {
				clock = w.at(m + 3)
				pairs := []string{core.mac(0) + " 192.0.2.1"}
				if tt.unseen {
					pairs = nil
				}
				if m >= 60 {
					if tt.lldp && m < 120 {
						phone := n.add("phone", 9)
						phone.answers, phone.says = pc, isPhone
						n.connect("phone", 1, "access-1", 3)
					}
					if tt.plugged {
						n.plug(pc, "access-1", 3, 1)
					}
					if tt.own {
						n.plug(pc, "core-1", 3, 1)
					}
					if tt.seenAt != "" {
						pairs = append(pairs, pc+" "+tt.seenAt)
					}
					if tt.stops && m >= 120 {
						core.claims = nil
					}
				}
				w.one(t, i, w.sweep(w.at(m), pairs...))
				if tt.named != "" && m >= 120 {
					w.one(t, i, w.dhcp(w.at(m+2), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, pc, func(d *envelopev1.DhcpEvent) { d.Hostname = &tt.named }))
				}
				clock = w.at(m + 10)
				w.one(t, i, n.read(t, w, w.at(m+5), "core-1", "access-1")...)
				if m == 0 {
					w.want(t, "before anybody has seen it", kindsOf(pc), pc+" infrastructure")
				}
				for _, step := range []step{i.syncCoverage, i.noticeQuiet, i.reviewSwitches} {
					if err := step(t.Context(), "acme", clock); err != nil {
						t.Fatal(err)
					}
				}
			}
			if !tt.back {
				w.want(t, "what it is", kindsOf(pc), pc+" infrastructure")
				return
			}
			w.want(t, "what it is", kindsOf(pc), pc+" mac")
			w.want(t, "the switch's MACs", `SELECT count(*) > 1 AS a, bool_or(m.mac = '`+pc+`') AS b FROM device_macs m JOIN infrastructure_devices d USING (org_id, device_id) WHERE d.name = 'core-1'`, "true false")
			var addresses []string
			if tt.seenAt != "" {
				addresses = append(addresses, tt.seenAt)
			}
			w.want(t, "its address", `SELECT host(ip) AS a FROM bindings b JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+pc+`' AND b.closed_at IS NULL`, addresses...)
			if at := map[bool]string{false: "access-1", true: "core-1"}[tt.own]; tt.plugged || tt.own || tt.lldp {
				w.want(t, "where it's plugged in", `SELECT infrastructure_device_id || ':' || port AS a FROM locations WHERE mac = '`+pc+`'`, at+":0/3")
				w.want(t, "what its port is", `SELECT role AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = '`+at+`' AND name = '0/3'`, "edge")
			}
		})
	}
}

// A switch whose management port is cabled into itself, or into another switch, learns one of its own MACs on
// a port. It stays one device.
func TestIntegrationSwitchIsPluggedIntoItself(t *testing.T) {
	t.Parallel()
	const answers, next, apart = "00:00:5e:00:53:80", "00:00:5e:00:53:81", "00:00:5e:00:53:e0"
	for name, tt := range map[string]struct {
		mgmt, address, into string
	}{
		"into itself": {next, "", "core-1"},
		"into itself, with a MAC of another maker":         {apart, "192.0.2.61", "core-1"},
		"into another switch":                              {next, "", "access-1"},
		"into another switch, with a MAC of another maker": {apart, "192.0.2.61", "access-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			core.answers = answers
			core.claims = [][2]string{{tt.mgmt, tt.address}}
			n.plug(tt.mgmt, tt.into, 4, 1)
			pairs := []string{answers + " 192.0.2.1"}
			if tt.address != "" {
				pairs = append(pairs, tt.mgmt+" "+tt.address)
			}
			for m := 0.0; m <= 600; m += 60 {
				clock = w.at(m + 3)
				w.one(t, i, w.sweep(w.at(m), pairs...))
				clock = w.at(m + 10)
				w.one(t, i, n.read(t, w, w.at(m+5), "core-1", "access-1")...)
				if err := i.reviewSwitches(t.Context(), "acme", clock); err != nil {
					t.Fatal(err)
				}
			}
			w.want(t, "what its MACs are", kindsOf(answers, tt.mgmt), answers+" infrastructure", tt.mgmt+" infrastructure")
			w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
		})
	}
}

// The interfaces of a virtual firewall are all on the port of its host, with made-up MACs, and nobody has seen
// most of them at an address. It's the same for a gateway with an interface for each VLAN on one cable, and
// maybe another port besides. Broken once: such a device stays one when the switch has forgotten the MAC that
// answers for a while, and after an outage.
func TestIntegrationLegsOnOneCableStayTogether(t *testing.T) {
	t.Parallel()
	for name, legs := range map[string][]string{ // the first one answers, and the last one has a port of its own
		"a virtual firewall":   {"bc:24:11:00:53:80", "bc:24:11:00:61:12", "bc:24:11:00:7a:e1", "bc:24:11:00:9f:03", ""},
		"a gateway with VLANs": {"00:00:5e:00:53:80", "02:00:5e:00:53:80", "06:00:5e:00:53:80", "0a:00:5e:00:53:80", "00:00:5e:00:53:81"},
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); legsStayTogether(t, legs) })
	}
}

func legsStayTogether(t *testing.T, all []string) {
	answers, legs, port := all[0], all[1:4], all[4]
	for name, tt := range map[string]struct {
		quiet, off [2]float64 // when the switch has forgotten the one that answers, and when nothing answers
		swept      bool       // whether any eye sees it at all
	}{
		"the switch forgets it":                            {quiet: [2]float64{300, 420}, swept: true},
		"it's off for hours":                               {off: [2]float64{240, 600}, swept: true},
		"it's off, and nobody ever sweeps it":              {off: [2]float64{240, 600}},
		"the switch forgets it, and nobody ever sweeps it": {quiet: [2]float64{300, 420}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			fw := n.add("firewall", 1)
			fw.silent, fw.says, fw.answers = true, nil, answers
			fw.claims = [][2]string{{legs[0], "203.0.113.1"}, {legs[1], ""}, {legs[2], "198.51.100.77"}}
			n.add("switch", 2)
			for k, mac := range all[:4] {
				n.plug(mac, "switch", 1, []int{1, 30, 40, 50}[k])
			}
			if port != "" {
				fw.claims = append(fw.claims, [2]string{port, ""})
				n.plug(port, "switch", 5, 1)
			}
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "firewall", "switch")
			within := func(m float64, x [2]float64) bool { return m >= x[0] && m < x[1] }
			for m := 0.0; m <= 900; m += 30 {
				off := within(m, tt.off)
				for _, h := range n.hosts {
					h.quiet = off
				}
				n.hosts[answers].quiet = off || within(m, tt.quiet)
				clock = w.at(m + 3)
				if tt.swept && !off {
					w.one(t, i, w.sweep(w.at(m), answers+" 192.0.2.1"))
				} else {
					w.one(t, i, w.sweep(w.at(m)))
				}
				names := []string{"switch", "firewall"}
				if !tt.swept {
					// Where nobody has ever seen it, a port that the switch knew first stays a device of its own: the
					// firewall only has its own word for it then.
					names = []string{"firewall", "switch"}
				}
				if off {
					names = []string{"switch"}
				}
				clock = w.at(m + 10)
				w.one(t, i, n.read(t, w, w.at(m+5), names...)...)
				for _, step := range []step{i.syncCoverage, i.noticeQuiet, i.reviewSwitches} {
					if err := step(t.Context(), "acme", clock); err != nil {
						t.Fatal(err)
					}
				}
			}
			w.want(t, "the devices", `SELECT kind AS a, count(*) AS b FROM devices WHERE status <> 'merged' GROUP BY 1`, "infrastructure 2")
			w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
		})
	}
}

// Honest switches, for what's judged by more than their word: one that gets its addresses by DHCP under a name
// that isn't the one that a user has given it, and one that no eye ever sees, because it's behind a router.
func TestIntegrationSwitchKeepsItsOwnInterfaces(t *testing.T) {
	t.Parallel()
	const answers, next, vlan = "00:00:5e:00:53:80", "00:00:5e:00:53:81", "02:00:5e:00:53:80"
	for name, tt := range map[string]struct {
		second string            // another interface of it, with an address
		named  map[string]string // the names that are heard from its interfaces
		unseen bool              // whether nobody ever sees what answers
		mute   bool              // whether it sends no LLDP
		alone  bool              // whether there are no hosts on it either, as on a firewall
	}{
		"its management interface has another address":                {second: next, named: map[string]string{next: "sw-lab"}},
		"an interface for a VLAN has another address":                 {second: vlan, named: map[string]string{vlan: "sw-lab"}},
		"it's behind a router":                                        {second: next, unseen: true},
		"it's behind a router, and it's heard by its name":            {second: next, unseen: true, named: map[string]string{answers: "sw-lab", next: "sw-lab"}},
		"it's behind a router, and sends no LLDP":                     {second: next, unseen: true, mute: true},
		"it's behind a router, sends no LLDP, and is heard by a name": {second: vlan, unseen: true, mute: true, named: map[string]string{answers: "sw-lab"}},
		"it's behind a router, sends no LLDP, and nothing is on it":   {unseen: true, mute: true, alone: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			var clock time.Time
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1", "access-1")
			core := n.boxes["core-1"]
			core.answers, core.sysName, core.silent = answers, "sw-lab", tt.alone
			if tt.second != "" {
				core.claims = [][2]string{{tt.second, "192.0.2.61"}}
			}
			if tt.mute {
				core.says = nil
			}
			if tt.alone {
				delete(n.hosts, printer)
			}
			play := func(unseen bool, minutes ...float64) {
				t.Helper()
				for _, m := range minutes {
					clock = w.at(m + 3)
					var pairs []string
					if !unseen {
						pairs = append(pairs, answers+" 192.0.2.1")
						if tt.second != "" {
							pairs = append(pairs, tt.second+" 192.0.2.61")
						}
					}
					w.one(t, i, w.sweep(w.at(m), pairs...))
					for mac, name := range tt.named {
						w.one(t, i, w.dhcp(w.at(m+2), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, mac, func(d *envelopev1.DhcpEvent) { d.Hostname = &name }))
					}
					clock = w.at(m + 10)
					w.one(t, i, n.read(t, w, w.at(m+5), "access-1", "core-1")...)
					for _, step := range []step{i.syncCoverage, i.noticeQuiet, i.reviewSwitches} {
						if err := step(t.Context(), "acme", clock); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			play(tt.unseen, 0, 60, 120, 180, 240, 360, 480, 600)
			if tt.unseen {
				play(false, 660, 720, 780, 840, 900)
			}
			want := []string{answers + " infrastructure"}
			if tt.second != "" {
				want = append(want, tt.second+" infrastructure")
			}
			w.want(t, "what its interfaces are", kindsOf(answers, cmp.Or(tt.second, answers)), slices.Sorted(slices.Values(want))...)
			w.want(t, "how often devices were taken apart", `SELECT count(*) AS a FROM events WHERE type = 'device.updated'`, "0")
		})
	}
}
