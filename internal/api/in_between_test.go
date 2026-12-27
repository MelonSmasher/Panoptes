package api

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Two sites hear the same switch, and nobody reads it. Each one's map has it once, with the other site's core behind it.
func TestMapSwitchInBetween(t *testing.T) {
	t.Parallel()
	const far, name = "00:00:5e:00:53:71", "SW_FAR_01.far.example"
	south := &apiv1.Named{Id: "south", Name: "South"}
	sites := func(more func(in *mapInput)) *mapInput {
		in := mapSwitches("a", "b")
		in.devices[1].site = south
		in.stranger("a", "1:1", "lldp", far, "Te1/0/5", name, "bridge", "router")
		more(in)
		return in
	}
	// The other core says the name without the domain, over another protocol.
	both := func(in *mapInput) { in.stranger("b", "1:22", "cdp", far, "Te2/0/14", "sw_far_01", "bridge", "router") }
	const north = "d-a 1:1 - u Te1/0/5 lldp x1"
	for _, tt := range []struct {
		what string
		make func(in *mapInput)
		want string
	}{
		{"both hear it", both, north + "; d-b 1:22 - u Te2/0/14 cdp x1"},
		{"only this one does", func(*mapInput) {}, north},
		{"the other one doesn't any more", func(in *mapInput) { both(in); in.talkers[1].current = false }, north},
		{"the MAC address is the same, and the name isn't", func(in *mapInput) { both(in); in.talkers[1].name = "SW_FAR_02" }, north},
		{"the name is the same, and the MAC address isn't", func(in *mapInput) { both(in); in.talkers[1].mac[5]++ }, north},
		{"it has no name", func(in *mapInput) { both(in); in.talkers[0].name, in.talkers[1].name = "", "" }, north},
		{"it's named as it came", func(in *mapInput) { both(in); in.talkers[0].name, in.talkers[1].name = "Switch", "switch" }, north},
		{"it's named as anything could be", func(in *mapInput) {
			both(in)
			in.talkers[0].name, in.talkers[1].name = "localhost", "localhost.example"
		}, north},
		{"a desk phone that only says that it bridges", func(in *mapInput) { both(in); in.talkers[0].medClass, in.talkers[1].medClass = 3, 3 }, north},
		{"it's an access point", func(in *mapInput) {
			both(in)
			in.talkers[0].capabilities, in.talkers[1].capabilities = []string{"bridge", "wlan_access_point"}, []string{"bridge", "wlan_access_point"}
		}, north},
		{"the other one also hears somebody else", func(in *mapInput) {
			both(in)
			in.stranger("b", "1:23", "lldp", "00:00:5e:00:53:72", "7", "sw-south-lab", "bridge")
		}, north + "; d-b 1:22 - u Te2/0/14 cdp x1"},
	} {
		in := sites(tt.make)
		got := drawMap(in)
		if s := drawn(got); s != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.what, s, tt.want)
		}
		strangers := 0
		for _, n := range got.GetNodes() {
			switch {
			case strings.HasPrefix(n.GetNodeId(), "u-"):
				strangers++
				if n.GetOtherSite() != nil || n.GetPolled() {
					t.Errorf("%s: it's %v", tt.what, n)
				}
			case n.GetNodeId() == "d-b" && n.GetOtherSite().GetId() != "south":
				t.Errorf("%s: the other core is %v", tt.what, n)
			}
		}
		if strangers != 1 {
			t.Errorf("%s: there are %d of it", tt.what, strangers)
		}
	}

	in := sites(both)
	in.site = south
	if s := drawn(drawMap(in)); s != "d-b 1:22 - u Te2/0/14 cdp x1; "+north {
		t.Errorf("from the other site, it's %s", s)
	}
	// It can be in the inventory of one site only.
	in = sites(both)
	in.talkers[1].space = "south"
	in.inventory = map[mapMAC]*apiv1.Named{{"south", far}: {Id: "far-dev", Name: "far"}}
	for _, n := range drawMap(in).GetNodes() {
		if strings.HasPrefix(n.GetNodeId(), "u-") && n.GetDevice().GetId() != "far-dev" {
			t.Errorf("its device is %v", n.GetDevice())
		}
	}
	// A MAC address that isn't one machine's alone says nothing: none, everybody's, a group's, one that somebody made up, and those that routers share.
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:80:c2:00:00:0e", "02:00:5e:00:53:71", "00:00:5e:00:01:07", "00:00:0c:07:ac:07", "00:00:0c:9f:f0:07", "00:07:b4:00:07:01"} {
		in := sites(both)
		in.talkers[0].mac, _ = net.ParseMAC(mac)
		in.talkers[1].mac = in.talkers[0].mac
		if s := drawn(drawMap(in)); s != north {
			t.Errorf("with %s, it's %s", mac, s)
		}
	}
	// It's the same node for a pull, which goes by what one site hears. And what the other site says of its addresses doesn't make two strangers here one.
	in = sites(func(*mapInput) {})
	in.talkers[0].addresses = []netip.Addr{netip.MustParseAddr("192.0.2.77")}
	in.stranger("a", "1:2", "lldp", "00:00:5e:00:53:75", "3", "sw-lab", "bridge").addresses = []netip.Addr{netip.MustParseAddr("192.0.2.78")}
	alone := wireMap(in).nodes
	both(in)
	in.talkers[2].addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.78")}
	joined := wireMap(in).nodes
	if len(joined) != len(alone)+1 {
		t.Errorf("there are %d nodes, and %d without the other site", len(joined), len(alone))
	}
	for id := range alone {
		if joined[id] == nil {
			t.Errorf("%s isn't there any more", id)
		}
	}

	// It announces another address at each end, and each is a device by itself in the inventory.
	in = sites(both)
	in.talkers[0].known, in.talkers[1].known = &apiv1.Named{Id: "one"}, &apiv1.Named{Id: "other"}
	for site, want := range map[*apiv1.Named]string{in.site: "one", south: "other"} {
		in.site = site
		for _, n := range drawMap(in).GetNodes() {
			if strings.HasPrefix(n.GetNodeId(), "u-") && n.GetDevice().GetId() != want {
				t.Errorf("at %s, its device is %v", site.GetId(), n.GetDevice())
			}
		}
	}

	// The building in between has a site of its own by now, whose switches hear it too.
	in = sites(both)
	middle := &apiv1.Named{Id: "middle", Name: "Middle"}
	in.devices = append(in.devices, mapDevice{id: "c", name: "Switch c", lastSeen: &mapTime, switching: true, site: middle})
	in.stranger("c", "48", "lldp", far, "Te1/0/1", name, "bridge", "router")
	in.site = middle
	if s := drawn(drawMap(in)); s != "d-c 48 - u Te1/0/1 lldp x1; d-a 1:1 - u Te1/0/5 lldp x1; d-b 1:22 - u Te2/0/14 cdp x1" {
		t.Errorf("from the building in between, it's %s", s)
	}
	// And somebody reads it.
	in = sites(both)
	in.talkers[0].remote, in.talkers[1].remote, in.talkers[0].remotePort, in.talkers[1].remotePort = "m", "m", "Te1/0/5", "Te2/0/14"
	in.devices = append(in.devices, mapDevice{id: "m", name: "far", lastSeen: &mapTime, switching: true, site: middle})
	in.site = middle
	got := drawMap(in)
	if s := drawn(got); s != "d-m Te1/0/5 - d-a 1:1 lldp x1; d-m Te2/0/14 - d-b 1:22 cdp x1" || len(got.GetNodes()) != 3 {
		t.Errorf("once it's read, it's %s, with %d nodes", s, len(got.GetNodes()))
	}
}

// up says that cables can be in some ports, and that they're up.
func (in *pullInput) upOn(node string, ports ...string) {
	for _, p := range ports {
		s := in.states[place{"d-" + node, p}]
		s.physical = true
		in.states[place{"d-" + node, p}] = s
	}
}

// What can be said about a pull if a switch that nobody reads is on the way. The numbers are those of the cases in the rules.
func TestWhatIfPulledInBetween(t *testing.T) {
	t.Parallel()
	const far, name = "00:00:5e:00:53:71", "sw-far"
	hears := func(in *pullInput, by, port, farPort string) {
		in.stranger(by, port, "lldp", far, farPort, name, "bridge", "router")
	}
	// The gateway is the core in the north, which has other ports. In the south, there's a core with 3 devices and a switch behind it with 4.
	sites := func(more ...func(in *pullInput)) *pullInput {
		in := pullable("north", "south", "hall")
		in.router("north", officeNet)
		hears(in, "north", "1:1", "Te1/0/5")
		hears(in, "south", "1:22", "Te2/0/14")
		in.upOn("north", "1:1", "1:2", "9")
		in.cable("south", "2", "hall", "1")
		in.plugIn(2, "north", "9", officeNet, 1)
		in.plugIn(3, "south", "9", officeNet, 1)
		in.plugIn(4, "hall", "9", officeNet, 1)
		for _, f := range more {
			f(in)
		}
		return in
	}
	eye := func(in *pullInput) {
		in.eyes = []pulledEye{{id: "x", name: "eye-south", at: []pulledMAC{{at: place{"d-south", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
	}
	realCable := func(in *pullInput) { in.cable("north", "1:2", "south", "1:2") }
	// Only VLAN 10 is on the cable to the switch in between. In VLAN 20, there are 5 devices in the south.
	oneVLAN := func(in *pullInput) {
		realCable(in)
		in.vlansOn("south", "1:22", 10)
		in.vlansOn("north", "1:1", 10)
		in.macs = in.macs[:2]
		in.plugIn(5, "south", "9", officeNet, 20)
	}
	firewall := func(in *pullInput) {
		in.devices[0].typ, in.addresses = "", map[string][]spaceNet{}
		in.named("192.0.2.1", "north", "1:7")
		in.upOn("north", "1:7")
	}
	// Most cores are switches that route, and an eye says that they're the gateway.
	routing := func(in *pullInput) {
		in.devices[0].typ = "switch"
		in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "north", node: "d-north"}}
	}
	// One site: the core is the gateway, then a switch, then the one that nobody reads, then another switch.
	oneSite := func(more ...func(in *pullInput)) *pullInput {
		in := pullable("core", "b", "c")
		in.router("core", officeNet)
		in.cable("core", "1", "b", "1")
		hears(in, "b", "2", "1")
		hears(in, "c", "2", "2")
		in.upOn("core", "1", "2")
		in.plugIn(3, "b", "9", officeNet, 1)
		in.plugIn(4, "c", "9", officeNet, 1)
		for _, f := range more {
			f(in)
		}
		return in
	}
	for _, tt := range []struct {
		what string
		in   *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
		// maybe are the machines and eyes that may be cut off because of it.
		maybe string
	}{
		{"1: the only gateway itself", sites(eye), node("north"), "at least 9 lost; to north; behind it hall 4, south 3, sw-far 0; eye-south hears 192.0.2.0/24 reads", ""},
		{"2: the port of a gateway that nobody reads", sites(firewall), port("north", "1:7"), "at least 9 lost; to gw; behind it hall 4, south 3, north 2, sw-far 0", ""},
		{"3: one of two that share the address, and the other one is behind it", sites(func(in *pullInput) {
			in.devices = append(in.devices, mapDevice{id: "twin", name: "Switch twin", device: &apiv1.Named{Id: "twin-dev"}, lastSeen: &mapTime, switching: true, learned: true, site: in.site})
			in.router("twin", officeNet)
			hears(in, "twin", "1", "3")
			in.named("192.0.2.254", "", "").virtual = true
		}), node("north"), "2 lost; to north; to twin; behind it hall 0, south 0; 7 between 192.0.2.0/24", "hall south"},
		{"4: a real cable beside it", sites(realCable, eye), port("north", "1:2"), "0 lost; behind it hall 0, south 0; 7 between 192.0.2.0/24; eye-south? hears 192.0.2.0/24 reads", "hall south eye-south"},
		{"5: and another real one", sites(realCable, func(in *pullInput) { in.cable("north", "1:3", "south", "1:3") }), port("north", "1:2"), "0 lost; 7 another way; 7 with unknown VLANs; through south 1:3 to north", ""},
		{"6: it carries one of two VLANs", sites(oneVLAN, func(in *pullInput) { in.plugIn(6, "south", "8", officeNet, 10) }), port("north", "1:2"), "5 lost; to north; behind it south 5, hall 0; 6 between 192.0.2.0/24", "south hall"},
		{"7 with an eye, and another real cable that doesn't carry it either", sites(oneVLAN, eye, func(in *pullInput) {
			in.eyes[0].at[0].vlan = 20
			in.cable("north", "1:3", "south", "1:3")
			in.vlansOn("north", "1:3", 10)
			in.vlansOn("south", "1:3", 10)
		}), port("north", "1:2"), "5 lost; to north; behind it south 5; no VLAN 20 on south 1:3; eye-south hears 192.0.2.0/24 reads", ""},
		{"7: it doesn't carry theirs", sites(oneVLAN), port("north", "1:2"), "5 lost; to north; behind it south 5, hall 0", "hall"},
		{"8: the cable to it, at the gateway's end", sites(eye), port("north", "1:1"), "0 lost; behind it hall 0, south 0, sw-far 0; 7 between 192.0.2.0/24; eye-south? hears 192.0.2.0/24 reads", "hall south sw-far eye-south"},
		{"9: the cable at the other end", sites(), port("south", "1:22"), "7 lost; to north; behind it hall 4, south 3", ""},
		{"11: the cable from the core to the next switch", oneSite(), between("core", "1", "b", "1"), "0 lost; behind it b 0, c 0, sw-far 0; 7 between 192.0.2.0/24", "b c sw-far"},
		{"11b: and the core has no other port that's up", oneSite(func(in *pullInput) { in.states[place{"d-core", "2"}] = portState{physical: true, down: true} }), between("core", "1", "b", "1"), "at least 7 lost; to core; behind it c 4, b 3, sw-far 0", ""},
		{"11c: the port of a firewall on the core", oneSite(func(in *pullInput) {
			in.devices[0].typ, in.addresses = "", map[string][]spaceNet{}
			in.named("192.0.2.1", "core", "7")
		}), port("core", "7"), "at least 7 lost; to gw; behind it c 4, b 3, core 0, sw-far 0", ""},
		{"14: on two ports, one lost and one unclear", sites(func(in *pullInput) {
			in.macs = in.macs[:2]
			in.owners["both"] = pulledDevice{name: "both"}
			in.vlansOn("south", "1:22", 10)
			realCable(in)
			in.also("both", "south", "5", officeNet, 20)
			in.also("both", "south", "6", officeNet, 10)
		}), port("north", "1:2"), "0 lost; behind it hall 0, south 0; 1 between 192.0.2.0/24", "hall south"},
		{"1 with a core that's a switch", sites(routing), node("north"), "at least 9 lost; to north; behind it hall 4, south 3, sw-far 0", ""},
		{"4 with a core that's a switch", sites(routing, realCable), port("north", "1:2"), "0 lost; behind it hall 0, south 0; 7 between 192.0.2.0/24", "hall south"},
		{"8 with a core that's a switch", sites(routing), port("north", "1:1"), "0 lost; behind it hall 0, south 0, sw-far 0; 7 between 192.0.2.0/24", "hall south sw-far"},
		{"9 with a core that's a switch", sites(routing), port("south", "1:22"), "7 lost; to north; behind it hall 4, south 3", ""},
		// Whoever has a way that's read doesn't depend on it.
		{"its cable, and there's a real one", sites(realCable), port("north", "1:1"), "0 lost", ""},
		{"somebody else's port", sites(), port("north", "9"), "2 lost; to north", ""},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		if s := outcomeOf(got); s != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.what, s, tt.want)
		}
		var maybe []string
		for _, m := range got.GetBehind() {
			if m.GetWayUnknown() && m.GetThrough() == name {
				maybe = append(maybe, strings.TrimPrefix(m.GetName(), "Switch "))
			}
		}
		for _, e := range got.GetEyes() {
			if e.GetUnknown() && e.GetThrough() == name {
				maybe = append(maybe, e.GetName())
			}
		}
		if s := strings.Join(maybe, " "); s != tt.maybe {
			t.Errorf("%s: %q may be cut off, and not %q", tt.what, s, tt.maybe)
		}
	}

	// 10: the switch itself can't be a way any more once it's what's pulled.
	in, id := sites(), ""
	for n := range wireAll(in).nodes {
		if strings.HasPrefix(n, "u-") {
			id = n
		}
	}
	if got, err := whatIfPulled(in, &apiv1.WhatIfPulledRequest{NodeId: id}); err != nil || got.GetDevices() != 7 || len(got.GetUnknown()) != 0 {
		t.Errorf("10: the switch itself: %s, %v", outcomeOf(got), err)
	}
}

// 12: at two sites, only what's certainly the same is one. A name that everything has, or an address that two have, joins nothing.
func TestWhatIfPulledTwoSites(t *testing.T) {
	t.Parallel()
	for name, joined := range map[string]bool{"sw-far": true, "switch": false, "localhost": false} {
		in := pullable("north", "south")
		in.devices[1].site = &apiv1.Named{Id: "south"}
		in.router("north", officeNet)
		in.upOn("north", "1", "2")
		for i, by := range []string{"north", "south"} {
			in.stranger(by, "1", "lldp", "00:00:5e:00:53:71", fmt.Sprint(i), name, "bridge").addresses = []netip.Addr{netip.MustParseAddr("192.0.2.77")}
		}
		in.plugIn(3, "south", "9", officeNet, 1)
		got, err := whatIfPulled(in, port("north", "1"))
		if err != nil {
			t.Fatal(err)
		}
		if between := slices.ContainsFunc(got.GetUnknown(), func(u *apiv1.WhatIfPulledResponse_Unknown) bool {
			return u.GetReason() == apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN
		}); between != joined {
			t.Errorf("with %q at both sites, it's %s", name, outcomeOf(got))
		}
	}
}

// 15: a cable that leads to a site that wasn't looked at can lead anywhere.
func TestWhatIfPulledManySites(t *testing.T) {
	t.Parallel()
	in := pullable("a", "b", "c")
	in.router("a", officeNet)
	in.upOn("a", "1", "2")
	in.cable("a", "1", "b", "1")
	in.cable("b", "2", "c", "1")
	in.plugIn(3, "b", "9", officeNet, 1)
	in.devices[2].site = &apiv1.Named{Id: "sixth", Name: "Sixth"}
	if got, err := whatIfPulled(in, port("a", "1")); err != nil || got.GetDevices() != 3 || got.GetSitesRead() != 0 {
		t.Errorf("with all sites, it's %s, %v", outcomeOf(got), err)
	}
	in.sites = []string{"hq"}
	got, err := whatIfPulled(in, port("a", "1"))
	if err != nil || got.GetDevices() != 0 || got.GetSitesRead() != 1 || len(got.GetUnknown()) != 1 || got.GetUnknown()[0].GetThrough() != "Switch c" {
		t.Errorf("with a site that wasn't looked at, it's %s, %v", outcomeOf(got), err)
	}
	// Whatever is counted, there can be more at the others.
	if got, err := whatIfPulled(in, port("b", "9")); err != nil || got.GetDevices() != 3 || !got.GetAtLeast() {
		t.Errorf("a port there: %s, %v", outcomeOf(got), err)
	}
}

// Somebody can have several gateways. A way over what's read is enough, and only such a way is said to be one.
func TestWhatIfPulledSeveralGateways(t *testing.T) {
	t.Parallel()
	const far, name = "00:00:5e:00:53:71", "sw-far"
	// s has 3 devices, and all of the others have other ports that are up.
	from := func(ids []string, more ...func(in *pullInput)) *pullInput {
		in := pullable(append([]string{"s"}, ids...)...)
		in.router("g1", officeNet)
		in.router("g2", officeNet)
		in.plugIn(3, "s", "9", officeNet, 1)
		for _, id := range ids {
			in.upOn(id, "1", "2", "3", "8")
		}
		for _, f := range more {
			f(in)
		}
		return in
	}
	cable := func(a, aPort, b, bPort string) func(in *pullInput) {
		return func(in *pullInput) { in.cable(a, aPort, b, bPort) }
	}
	unread := func(by ...string) func(in *pullInput) {
		return func(in *pullInput) {
			for i, at := range by {
				in.stranger(at, "7", "lldp", far, fmt.Sprint(i+1), name, "bridge")
			}
		}
	}
	only := func(id, port string) func(in *pullInput) {
		return func(in *pullInput) {
			for at, s := range in.states {
				if at.node == "d-"+id && at.port != port {
					s.down = true
					in.states[at] = s
				}
			}
		}
	}
	two := []string{"g1", "g2"}
	three := []string{"b", "g1", "g2"}
	both := []func(in *pullInput){cable("s", "1", "b", "1"), cable("b", "2", "g1", "1"), cable("b", "3", "g2", "1"), unread("s", "h")}
	four := []string{"b", "g1", "g2", "h"}
	for _, tt := range []struct {
		what string
		in   *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"G1: one of two that are read", from(two, cable("s", "1", "g1", "1"), cable("s", "2", "g2", "1"), unread("s", "g2")), node("g1"), "0 lost; 3 another gateway"},
		{"G2: the cable to one, with the unread one as its second way", from(two, cable("s", "1", "g1", "1"), cable("s", "2", "g2", "1"), unread("s", "g2")), between("s", "2", "g2", "1"), "0 lost; 3 another gateway"},
		{"G3: the way to both", from(four, both...), between("s", "1", "b", "1"), "0 lost; behind it h 0, s 0, sw-far 0; 3 between 192.0.2.0/24"},
		{"G4: the way to both, and neither has another one", from(four, append(slices.Clone(both), only("g1", "1"), only("g2", "1"))...), node("b"), "at least 3 lost; to g1; to g2; behind it s 3, h 0, sw-far 0"},
		{"G5: the only one that's read", from(two, cable("s", "1", "g1", "1"), unread("s", "g2")), between("s", "1", "g1", "1"), "0 lost; behind it s 0; 3 between 192.0.2.0/24"},
		{"G6: the way through the unread one", from(two, cable("s", "1", "g1", "1"), unread("s", "g2")), port("s", "7"), "0 lost; 3 another gateway"},
		{"G7: a detour to the unread one", from(three, cable("s", "1", "g1", "1"), cable("s", "2", "b", "1"), unread("s", "b", "g2")), between("s", "2", "b", "1"), "0 lost; behind it b 0"},
		{"G8: a second way that's read", from(three, cable("s", "1", "g1", "1"), cable("s", "2", "b", "1"), cable("b", "2", "g1", "2"), unread("s", "g2")), between("s", "1", "g1", "1"), "0 lost; 3 another way; 3 with unknown VLANs; through s 2 to b"},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		if s := outcomeOf(got); s != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.what, s, tt.want)
		}
	}
}

// Two sites, and each one's core is its gateway. Whatever is pulled between them, everybody keeps their own. If it was the last way, the sites lose each other.
func TestWhatIfPulledBetweenTwoCores(t *testing.T) {
	t.Parallel()
	sites := func(real bool) *pullInput {
		in := pullable("north", "n2", "south", "s2")
		in.devices[0].site, in.devices[1].site = &apiv1.Named{Id: "hq", Name: "North"}, &apiv1.Named{Id: "hq", Name: "North"}
		for i, id := range []string{"south", "s2"} {
			in.devices[i+2].site = &apiv1.Named{Id: "south", Name: "South"}
			in.spaces["d-"+id] = "lan"
		}
		in.router("north", officeNet)
		in.router("south", labNet)
		in.cable("north", "2", "n2", "1")
		in.cable("south", "2", "s2", "1")
		for i, id := range []string{"north", "south"} {
			in.upOn(id, "1", "2", "3", "9")
			in.stranger(id, "1", "lldp", "00:00:5e:00:53:71", fmt.Sprint(i+1), "sw-far", "bridge", "router")
		}
		if real {
			in.cable("north", "3", "south", "3")
		}
		in.plugIn(3, "n2", "9", officeNet, 1)
		in.plugIn(4, "s2", "9", labNet, 2)
		hears := func(id, at, network string, vlan int) pulledEye {
			return pulledEye{id: id, name: id, at: []pulledMAC{{at: place{"d-" + at, "8"}, vlan: vlan}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(network)}}}
		}
		in.eyes = []pulledEye{hears("eye-north", "n2", officeNet, 1), hears("eye-south", "s2", labNet, 2), {id: "eye-both", name: "eye-both", at: []pulledMAC{{at: place{"d-s2", "7"}}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}, {"lan", netip.MustParsePrefix(labNet)}}}, hears("eye-deaf", "s2", "203.0.113.0/24", 0)}
		return in
	}
	for _, tt := range []struct {
		what string
		real bool
		pull *apiv1.WhatIfPulledRequest
	}{
		{"O1: the unread one's cable in the north", true, port("north", "1")},
		{"O2: its cable in the south", true, port("south", "1")},
		{"O3: the real cable", true, between("north", "3", "south", "3")},
		{"O4: its cable in the north, without a real one", false, port("north", "1")},
		{"O5: its cable in the south, without a real one", false, port("south", "1")},
	} {
		got, err := whatIfPulled(sites(tt.real), tt.pull)
		if err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		want := "0 lost"
		if strings.Contains(tt.what, "without a real one") {
			want += "; apart North; and South"
		}
		if s := outcomeOf(got); s != want {
			t.Errorf("%s: %s", tt.what, s)
		}
	}
	// Pulling a core is about the devices and the eyes of its own site only.
	got, err := whatIfPulled(sites(true), node("south"))
	if s := outcomeOf(got); err != nil || got.GetDevices() != 4 || strings.Contains(s, "eye-north") || strings.Contains(s, "n2") {
		t.Errorf("a core: %s, %v", s, err)
	}
}

// A server is on b and c with one LAG, and is only heard on b. b has no way left in its VLAN, and c is still on the one that nobody reads.
func TestWhatIfPulledTwinInBetween(t *testing.T) {
	t.Parallel()
	in := pullable("core", "m", "b", "c")
	in.router("core", officeNet)
	in.upOn("core", "1", "7", "8")
	in.cable("core", "1", "m", "1")
	in.cable("m", "2", "b", "1")
	in.cable("m", "3", "c", "1")
	in.cable("b", "48", "c", "48")
	in.vlansOn("b", "48", 2)
	in.vlansOn("c", "48", 2)
	for _, by := range []string{"core", "c"} {
		in.stranger(by, "7", "lldp", "00:00:5e:00:53:71", by, "sw-far", "bridge")
	}
	in.plugIn(1, "b", "lag7", officeNet, 1)
	in.states[place{"d-b", "lag7"}], in.states[place{"d-c", "lag9"}] = portState{mlag: 7}, portState{mlag: 7}
	got, err := whatIfPulled(in, node("m"))
	if s := outcomeOf(got); err != nil || got.GetDevices() != 0 || !strings.Contains(s, "1 between 192.0.2.0/24") {
		t.Errorf("it's %s, %v", s, err)
	}
}

// On a port with two that nobody reads, a pull takes the one that was picked, each time.
func TestSameNode(t *testing.T) {
	t.Parallel()
	in := mapSwitches("a", "b")
	in.devices[1].site = &apiv1.Named{Id: "south"}
	for i := range 6 {
		in.stranger("a", "1", "lldp", fmt.Sprintf("00:00:5e:00:53:%02x", i+1), "1", fmt.Sprint("sw-", i), "bridge")
	}
	in.stranger("b", "1", "lldp", "00:00:5e:00:53:03", "2", "sw-2", "bridge").addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	small := wireMap(in)
	all := *in
	all.everywhere = true
	large := wireMap(&all)
	for id, n := range small.nodes {
		for range 5 {
			if got := large.nodes[sameNode(small, large, id)]; got.GetName() != n.GetName() {
				t.Fatalf("instead of %s, it's %s", n.GetName(), got.GetName())
			}
		}
	}
}
