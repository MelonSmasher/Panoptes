package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// campus is a core with two access switches. It never says who's on its ports. Hardly any gateway is known, and the access switches say that they route.
// The annex has 9 devices in two VLANs, with 3 access points, and the hall has 40.
func campus(more ...func(in *pullInput)) *pullInput {
	in := pullable("core", "annex", "hall")
	in.devices[0].learned = false
	in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix("203.0.113.0/24")})
	in.cable("core", "1:6", "annex", "1:49")
	in.cable("core", "1:7", "hall", "1:49")
	for i := range in.talkers {
		in.talkers[i].capabilities = []string{"bridge", "router"}
	}
	for _, id := range []string{"annex", "hall"} {
		in.gets(id, officeNet, labNet, "203.0.113.0/24")
		in.vlansOn(id, "1:49", 10, 20, 30)
	}
	for _, p := range []string{"1:6", "1:7"} {
		in.vlansOn("core", p, 10, 20, 30)
	}
	in.plugIn(5, "annex", "1:3", officeNet, 10)
	in.plugIn(4, "annex", "1:4", labNet, 20)
	in.macs[8].addresses = nil
	in.plugIn(30, "hall", "1:3", officeNet, 10)
	in.plugIn(10, "hall", "1:4", labNet, 20)
	for i := range 3 {
		in.vlansOn("annex", fmt.Sprint("1:4", i+1), 30)
		in.stranger("annex", fmt.Sprint("1:4", i+1), "lldp", fmt.Sprint("00:00:5e:00:53:a", i), "1", fmt.Sprint("ap-", i+1), "bridge", "wlan_access_point")
	}
	for _, f := range more {
		f(in)
	}
	return in
}

// It's about what's behind the cable, and whatever isn't known about everybody else isn't said.
func TestWhatIfPulledWithoutGateways(t *testing.T) {
	t.Parallel()
	const annex = "; behind it annex 9, ap-1 0, ap-2 0, ap-3 0"
	const side = "; which side has the gateway?" // the access switches claim as much as each other
	eye := func(in *pullInput) {
		in.eyes = []pulledEye{{id: "x", name: "eye-annex", at: []pulledMAC{{at: place{"d-annex", "1:9"}, vlan: 10}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
	}
	many := func(in *pullInput) { // by now it routes for all that there is
		for i := range 6 {
			in.gets("core", fmt.Sprintf("198.18.%d.0/24", i))
		}
	}
	for _, tt := range []struct {
		what string
		in   *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"the only cable", campus(), between("core", "1:6", "annex", "1:49"), "9 lost" + annex + side},
		{"from its other end", campus(), between("annex", "1:49", "core", "1:6"), "9 lost" + annex + side},
		{"the port at the core", campus(), port("core", "1:6"), "9 lost" + annex + side},
		{"the port at the annex", campus(), port("annex", "1:49"), "9 lost" + annex + side},
		{"the core routes for many networks", campus(many), between("core", "1:6", "annex", "1:49"), "9 lost" + annex},
		{"with an eye behind it", campus(eye), between("core", "1:6", "annex", "1:49"), "9 lost" + annex + "; eye-annex hears 192.0.2.0/24 reads" + side},
		{"the cable to where most are", campus(), between("core", "1:7", "hall", "1:49"), "40 lost; behind it hall 40" + side},
		{"a large switch at the end of a cable itself", campus(), node("hall"), "40 lost" + side},
		{"the same, and the core routes for many networks", campus(many), between("core", "1:7", "hall", "1:49"), "40 lost; behind it hall 40"},
		{"the core itself", campus(many), node("core"), "at least 49 lost; behind it hall 40, annex 9, ap-1 0, ap-2 0, ap-3 0"},
		{"the switch at its end", campus(), node("annex"), "9 lost; behind it ap-1 0, ap-2 0, ap-3 0" + side},
		{"one of its ports", campus(), port("annex", "1:4"), "4 lost"},
		{"an access point's port", campus(), port("annex", "1:42"), "0 lost; behind it ap-2 0"},
		{"a second cable", campus(func(in *pullInput) { in.cable("core", "1:8", "annex", "1:50") }), between("core", "1:6", "annex", "1:49"), "0 lost; 9 another way; 9 with unknown VLANs; through annex 1:50 to core"},
		{"a second cable without VLAN 20", campus(func(in *pullInput) {
			in.cable("core", "1:8", "annex", "1:50")
			in.vlansOn("core", "1:8", 10)
			in.vlansOn("annex", "1:50", 10)
		}), between("core", "1:6", "annex", "1:49"), "4 lost; behind it annex 4; 5 another way; through annex 1:50 to core with its VLANs; no VLAN 20 on annex 1:50; which side has the gateway?"},
		{"some are in a VLAN that isn't on the uplink's list", campus(func(in *pullInput) { in.vlansOn("annex", "1:49", 10) }), port("annex", "1:49"), "9 lost" + annex + side},
		{"the VLANs aren't on the core's list", campus(func(in *pullInput) { in.vlansOn("core", "1:6", 1) }), between("core", "1:6", "annex", "1:49"), "9 lost" + annex + side},
		{"the way that's left leads through one that nobody reads", campus(func(in *pullInput) {
			for _, by := range []string{"core", "annex"} {
				in.stranger(by, "1:50", "lldp", "00:00:5e:00:53:71", by, "sw-far", "bridge")
			}
		}), between("core", "1:6", "annex", "1:49"), "0 lost; behind it annex 0, ap-1 0, ap-2 0, ap-3 0; 5 between 192.0.2.0/24; 4 between 198.51.100.0/24"},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		if s := outcomeOf(got); s != tt.want {
			t.Errorf("%s:\n        got  %s\n        want %s", tt.what, s, tt.want)
		}
	}

	// What the page's table says.
	got, err := whatIfPulled(campus(), between("core", "1:6", "annex", "1:49"))
	if err != nil {
		t.Fatal(err)
	}
	if g := got.GetGroups(); len(g) != 1 || !slices.Equal(g[0].GetVlans(), []uint32{10, 20}) || !slices.Equal(g[0].GetList()[8].GetVlans(), []uint32{20}) || g[0].GetList()[8].GetPort() != "1:4" {
		t.Errorf("the devices are %v", g)
	}
	for _, m := range got.GetBehind() {
		if n, ok := strings.CutPrefix(m.GetName(), "ap-"); ok && (m.GetPort() != "1:4"+n || m.GetOn() != "Switch annex" || !slices.Equal(m.GetVlans(), []uint32{30})) {
			t.Errorf("an access point is %v", m)
		}
	}
}

// In a row of switches, only the first one routes. Without it, the others keep each other, and whether that's any use to them depends on whether it's the
// gateway.
func TestWhatIfPulledOnlyRouter(t *testing.T) {
	t.Parallel()
	row := func() *pullInput {
		in := pullable("a", "b", "c", "d")
		in.gets("a", officeNet, labNet, "203.0.113.0/24")
		for i, id := range []string{"b", "c", "d"} {
			in.cable(string(rune('a'+i)), "1", id, "2")
			in.plugIn(4, id, "9", officeNet, 1)
		}
		for i := range in.talkers {
			in.talkers[i].capabilities = []string{"bridge", "router"}
		}
		return in
	}
	for want, in := range map[string]*pullInput{
		"0 lost; which side has the gateway?": row(), // three switches are still together, and two or three networks are no proof
		"12 lost; to a; behind it b 4, c 4, d 4": func() *pullInput {
			in := row()
			in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "a", node: "d-a"}}
			return in
		}(),
	} {
		got, err := whatIfPulled(in, node("a"))
		if s := outcomeOf(got); err != nil || s != want {
			t.Errorf("got  %s, %v\nwant %s", s, err, want)
		}
	}
}

// A small place: r routes between two or three networks, and nobody names it as a gateway. x has more devices than all others.
func TestWhatIfPulledSmallPlace(t *testing.T) {
	t.Parallel()
	place := func(byType bool, own, claims int) *pullInput {
		in, nets := pullable("r", "x", "y"), []string{officeNet, labNet, "203.0.113.0/24"}
		if in.gets("r", nets[:own]...); byType {
			in.router("r")
		}
		in.gets("x", nets[:claims]...)
		in.gets("y", nets[:claims]...)
		in.cable("r", "1", "x", "1")
		in.cable("r", "2", "y", "1")
		for i := range in.talkers {
			in.talkers[i].capabilities = []string{"bridge", "router"}
		}
		in.plugIn(9, "x", "9", officeNet, 10)
		in.plugIn(3, "y", "9", labNet, 20)
		return in
	}
	for _, tt := range []struct {
		what        string
		byType      bool
		own, claims int
		gateway     string
	}{
		{"a router by its type", true, 2, 0, "; to r"},
		{"a switch that routes, and the others don't", false, 2, 0, ""},
		{"it does so for more networks", false, 3, 2, ""},
		{"the others claim as many", false, 2, 2, ""},
		{"the others claim more", false, 2, 3, ""},
	} {
		for _, pull := range []struct {
			req  *apiv1.WhatIfPulledRequest
			want string
		}{
			{between("r", "1", "x", "1"), "9 lost" + tt.gateway + "; behind it x 9"},
			{between("r", "2", "y", "1"), "3 lost" + tt.gateway + "; behind it y 3"},
			{node("r"), "12 lost" + tt.gateway + "; behind it x 9, y 3"},
			{node("x"), "9 lost" + tt.gateway},
		} {
			got, err := whatIfPulled(place(tt.byType, tt.own, tt.claims), pull.req)
			if tt.claims >= tt.own {
				pull.want += "; which side has the gateway?"
			}
			if s := outcomeOf(got); err != nil || s != pull.want {
				t.Errorf("%s, %v:\n        got  %s, %v\n        want %s", tt.what, pull.req, s, err, pull.want)
			}
		}
	}
}

// Somebody has an address, and nobody knows the port. A forwarding table can still tell on which side of the cable they are.
func TestWhatIfPulledWithoutPlace(t *testing.T) {
	t.Parallel()
	on := func(ports ...string) (heard []hearing) {
		for _, p := range ports {
			node, port, _ := strings.Cut(p, " ")
			heard = append(heard, hearing{place{"d-" + node, port}, 0})
		}
		return heard
	}
	learned := func(in *pullInput) { in.devices[0].learned = true }
	cable := between("core", "1:6", "annex", "1:49")
	for _, tt := range []struct {
		what string
		who  pulledMAC
		more func(in *pullInput)
		pull *apiv1.WhatIfPulledRequest
		// 1: cut off, 0: isn't mentioned, -1: isn't counted.
		want int
	}{
		{"nobody hears it", pulledMAC{}, learned, cable, -1},
		{"the core hears it on that cable", pulledMAC{heard: on("core 1:6")}, learned, cable, 1},
		{"the core hears it on another one", pulledMAC{heard: on("core 1:7")}, learned, cable, 0},
		{"the core hears it on a port of its own", pulledMAC{heard: on("core 1:20")}, learned, cable, 0},
		{"only the annex hears it, from the core", pulledMAC{heard: on("annex 1:49")}, learned, cable, 0},
		{"only the annex hears it, on a port of its own", pulledMAC{heard: on("annex 1:20")}, learned, cable, 1},
		{"the hall hears it from the core, and the core on that cable", pulledMAC{heard: on("hall 1:49", "core 1:6")}, learned, cable, 1},
		{"only the hall hears it, from the core", pulledMAC{heard: on("hall 1:49")}, learned, cable, -1},
		{"it's at another site", pulledMAC{site: "elsewhere"}, learned, cable, -0},
		{"it's at this one", pulledMAC{site: "hq"}, learned, cable, -1},
		{"it's in a VLAN that isn't on the cable", pulledMAC{addresses: []spaceAddress{{"lan", netip.MustParseAddr("203.0.113.9")}}}, func(in *pullInput) {
			in.plugIn(3, "hall", "1:5", "203.0.113.0/24", 40)
		}, cable, 0},
		{"it's in one that is", pulledMAC{addresses: []spaceAddress{{"lan", netip.MustParseAddr("192.0.2.9")}}}, learned, cable, -1},
		{"only a router has it, and it's the provider's", pulledMAC{foreign: true}, learned, cable, 0},
		{"the port of somebody else", pulledMAC{heard: on("core 1:7")}, learned, port("annex", "1:3"), 0},
		{"there's another way", pulledMAC{}, func(in *pullInput) { in.cable("core", "1:8", "annex", "1:50") }, cable, 0},
		{"the annex itself", pulledMAC{heard: on("core 1:6")}, learned, node("annex"), 1},
	} {
		in := campus(tt.more)
		in.site = &apiv1.Named{Id: "hq"}
		for i := range in.devices {
			in.devices[i].site = in.site
		}
		before, err := whatIfPulled(in, tt.pull)
		if err != nil {
			t.Fatal(err)
		}
		in = campus(tt.more)
		in.site = &apiv1.Named{Id: "hq"}
		for i := range in.devices {
			in.devices[i].site = in.site
		}
		tt.who.device = "lost"
		in.owners["lost"] = pulledDevice{}
		in.placeless = []pulledMAC{tt.who}
		got, err := whatIfPulled(in, tt.pull)
		if err != nil {
			t.Fatal(err)
		}
		is := int(got.GetDevices()) - int(before.GetDevices())
		for _, u := range got.GetUnknown() {
			if u.GetReason() == apiv1.WhatIfPulledResponse_Unknown_REASON_NO_PLACE {
				is -= int(u.GetDevices())
			}
		}
		if is != tt.want {
			t.Errorf("%s: it's %d, and not %d: %s", tt.what, is, tt.want, outcomeOf(got))
		}
		if g := got.GetGroups(); tt.want == 1 && (len(g) != 1 || g[0].GetNodeId() != "d-annex" || int(g[0].GetDevices()) != 10) {
			t.Errorf("%s: it's listed as %v", tt.what, g)
		}
	}
}

// Somebody else's gateway that's still there is no use to those who lose their own, whatever the switches say about their VLANs.
func TestWhatIfPulledOthersGateway(t *testing.T) {
	t.Parallel()
	in := pullable("r", "x", "q")
	in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "r", node: "d-r"}}
	in.router("q", labNet)
	in.cable("r", "1", "x", "1")
	in.cable("x", "2", "q", "1")
	in.vlansOn("r", "1", 10)
	in.vlansOn("x", "1", 10)
	in.plugIn(9, "x", "9", officeNet, 20)
	got, err := whatIfPulled(in, between("r", "1", "x", "1"))
	if s := outcomeOf(got); err != nil || got.GetDevices() != 9 || !strings.HasPrefix(s, "9 lost; to r; behind it x 9") {
		t.Errorf("it's %s, %v", s, err)
	}
}

// There are two cables, and VLAN 20 is only on the one that's pulled. Nobody knows the port of anybody in it, but the core hears them there.
func TestWhatIfPulledOneVLANWithoutPlace(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		what   string
		vlan   int
		heard  bool
		placed bool
		want   string
	}{
		{"in the VLAN that's only on that cable", 20, true, false, "4 lost; to core; behind it x 4; no VLAN 20 on x 2"},
		{"the same, with others on the switch", 20, true, true, "4 lost; to core; behind it x 4; 3 another way; through x 2 to core with its VLANs; no VLAN 20 on x 2"},
		{"in the VLAN that's on both", 10, true, false, "0 lost"},
		{"no switch hears them", 20, false, true, "0 lost; 3 another way; through x 2 to core with its VLANs"},
	} {
		in := pullable("core", "x")
		in.gets("core", officeNet, labNet)
		in.gateways = []namedGateway{
			{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "core", node: "d-core"}, {spaceAddress: spaceAddress{"lan", netip.MustParseAddr("198.51.100.1")}, name: "core", node: "d-core"},
		}
		in.cable("core", "1", "x", "1")
		in.cable("core", "2", "x", "2")
		for _, id := range []string{"core", "x"} {
			in.vlansOn(id, "1", 10, 20)
			in.vlansOn(id, "2", 10)
		}
		if tt.placed {
			in.plugIn(3, "x", "9", officeNet, 10)
		}
		for i := range 4 {
			ip := netip.MustParseAddr("198.51.100.1")
			if tt.vlan == 10 {
				ip = netip.MustParseAddr("192.0.2.1")
			}
			for range i + 8 {
				ip = ip.Next()
			}
			who := pulledMAC{device: fmt.Sprint("lost", i), addresses: []spaceAddress{{"lan", ip}}}
			if tt.heard {
				who.heard = []hearing{{place{"d-core", "1"}, tt.vlan}}
			}
			in.placeless = append(in.placeless, who)
		}
		got, err := whatIfPulled(in, between("core", "1", "x", "1"))
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// An access switch has an address in two networks to be managed by. On the other side, there's a campus, and a firewall that nobody sees.
func TestWhatIfPulledCampusWithoutGateway(t *testing.T) {
	t.Parallel()
	in := func() *pullInput {
		ids := []string{"access", "m0", "m1", "m2", "m3", "m4", "m5"}
		in := pullable(ids...)
		in.gets("access", officeNet, labNet)
		in.cable("m0", "1", "access", "1")
		in.plugIn(5, "access", "9", officeNet, 1)
		for i, id := range ids[2:] {
			in.cable("m0", fmt.Sprint(i+2), id, "1")
			in.plugIn(20, id, "9", officeNet, 1)
		}
		for i := range in.talkers {
			if in.talkers[i].remote == "access" {
				in.talkers[i].capabilities = []string{"bridge", "router"}
			}
		}
		return in
	}
	for want, req := range map[string]*apiv1.WhatIfPulledRequest{
		"5 lost; behind it access 5; which side has the gateway?": between("m0", "1", "access", "1"),
		"5 lost; which side has the gateway?":                     node("access"),
	} {
		if got, err := whatIfPulled(in(), req); err != nil || outcomeOf(got) != want {
			t.Errorf("got  %s, %v\nwant %s", outcomeOf(got), err, want)
		}
	}
	// One that says that it routes, and nothing about any network, says even less.
	one := in()
	one.addresses = map[string][]spaceNet{}
	if got, err := whatIfPulled(one, between("m0", "1", "access", "1")); err != nil || !strings.HasPrefix(outcomeOf(got), "5 lost; behind it access 5") {
		t.Errorf("it only says that it routes: %s, %v", outcomeOf(got), err)
	}
}

// A switch that only says that it routes can be a second core: with four networks, and half as many as the one with the most. At another site, it keeps
// its own. At the same one, it's only the stronger of the two that counts.
func TestWhatIfPulledClaims(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		core, access int
		apart        bool
		want         string
	}{
		{4, 3, true, "5 lost; behind it access 5"},
		{8, 4, true, "0 lost; apart ; and South"},
		{9, 4, true, "5 lost; behind it access 5"},
		{8, 4, false, "5 lost; behind it access 5"},
		{10, 5, false, "5 lost; behind it access 5"},
	} {
		in := pullable("core", "access", "other")
		for i := range tt.core {
			in.gets("core", fmt.Sprintf("198.18.%d.0/24", i))
		}
		for i := range tt.access {
			in.gets("access", fmt.Sprintf("198.18.%d.0/24", i))
		}
		if tt.apart {
			in.devices[1].site = &apiv1.Named{Id: "south", Name: "South"}
		}
		in.networks = nil
		in.cable("core", "1", "access", "1")
		in.cable("core", "2", "other", "1")
		for i := range in.talkers {
			in.talkers[i].capabilities = []string{"bridge", "router"}
		}
		in.plugIn(5, "access", "9", "198.18.0.0/24", 1)
		in.plugIn(2, "other", "9", "203.0.113.0/24", 1)
		got, err := whatIfPulled(in, between("core", "1", "access", "1"))
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%d networks against %d, at another site: %v:\n        got  %s, %v\n        want %s", tt.core, tt.access, tt.apart, s, err, tt.want)
		}
	}
}

// Two switches share the gateway's address, and each routes between two networks only. Without one of them, the other one is still there.
func TestWhatIfPulledSharedBySwitches(t *testing.T) {
	t.Parallel()
	for want, req := range map[string]*apiv1.WhatIfPulledRequest{
		"0 lost": node("a"),
		"3 lost": node("c"),
	} {
		in := pullable("a", "b", "c")
		in.gets("a", officeNet, labNet)
		in.gets("b", officeNet, labNet)
		in.cable("a", "1", "c", "1")
		in.cable("b", "1", "c", "2")
		in.cable("a", "2", "b", "2")
		for i := range in.talkers {
			in.talkers[i].capabilities = []string{"bridge", "router"}
		}
		in.plugIn(3, "c", "9", officeNet, 1)
		in.named("192.0.2.254", "", "").virtual = true
		if got, err := whatIfPulled(in, req); err != nil || !strings.HasPrefix(outcomeOf(got), want) {
			t.Errorf("got  %s, %v\nwant %s", outcomeOf(got), err, want)
		}
	}
}

// The cables that are left can lack the VLAN, and a router that's left can be the wrong one.
func TestWhatIfPulledNoUse(t *testing.T) {
	t.Parallel()
	named := func(in *pullInput, id, ip string) {
		in.gateways = append(in.gateways, namedGateway{spaceAddress: spaceAddress{"lan", netip.MustParseAddr(ip)}, name: id, node: "d-" + id})
	}
	lab := func(network string) *pullInput {
		in := pullable("core", "annex", "gw-lab", "hall")
		in.router("core", officeNet, "198.18.0.0/24")
		in.router("gw-lab", labNet)
		in.cable("core", "1", "annex", "1")
		in.cable("core", "2", "hall", "1")
		in.cable("annex", "2", "gw-lab", "1")
		in.plugIn(30, "annex", "9", network, 1)
		in.plugIn(50, "hall", "9", officeNet, 1)
		return in
	}
	for _, tt := range []struct {
		what string
		make func() *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"neither cable has the VLAN on its list, and one of them is pulled", func() *pullInput {
			in := pullable("core", "annex")
			named(in, "core", "192.0.2.1")
			for _, p := range []string{"1", "2"} {
				in.cable("core", p, "annex", p)
				in.vlansOn("core", p, 10)
				in.vlansOn("annex", p, 10)
			}
			in.plugIn(9, "annex", "9", officeNet, 20)
			return in
		}, between("core", "1", "annex", "1"), "9 lost; to core; behind it annex 9; no VLAN 20 on annex 2"},
		{"the same, and nobody knows their gateway", func() *pullInput {
			in := pullable("core", "annex", "hall")
			for _, p := range []string{"1", "2"} {
				in.cable("core", p, "annex", p)
				in.vlansOn("core", p, 10)
				in.vlansOn("annex", p, 10)
			}
			in.cable("core", "3", "hall", "1")
			in.plugIn(9, "annex", "9", officeNet, 20)
			in.plugIn(40, "hall", "9", labNet, 10)
			return in
		}, between("core", "1", "annex", "1"), "9 lost; behind it annex 9; no VLAN 20 on annex 2"},
		{"two switches behind an uplink that doesn't list their VLAN", func() *pullInput {
			in := pullable("core", "annex", "closet", "hall")
			in.cable("core", "1", "annex", "1")
			in.cable("annex", "2", "closet", "1")
			in.cable("core", "3", "hall", "1")
			in.vlansOn("core", "1", 10)
			in.vlansOn("annex", "1", 10)
			in.plugIn(4, "annex", "9", officeNet, 20)
			in.plugIn(5, "closet", "9", officeNet, 20)
			in.plugIn(40, "hall", "9", labNet, 10)
			in.router("core", labNet)
			return in
		}, between("core", "1", "annex", "1"), "9 lost; behind it closet 5, annex 4"},
		{"a lab's router behind the switch", func() *pullInput { return lab("203.0.113.0/24") }, between("core", "1", "annex", "1"), "30 lost; behind it annex 30, gw-lab 0"},
		{"the lab's own devices keep it", func() *pullInput { return lab(labNet) }, between("core", "1", "annex", "1"), "0 lost; behind it annex 0, gw-lab 0"},
		{"a firewall that most have for their gateway, and a switch that routes for five networks", func() *pullInput {
			in := pullable("core", "annex", "closet")
			in.cable("core", "1", "annex", "1")
			in.cable("annex", "2", "closet", "1")
			in.named("192.0.2.1", "core", "7")
			for i := range 5 {
				in.gets("annex", fmt.Sprintf("198.18.%d.0/24", i))
			}
			for i := range in.talkers {
				in.talkers[i].capabilities = []string{"bridge", "router"}
			}
			in.plugIn(20, "core", "9", officeNet, 1)
			in.plugIn(30, "annex", "9", "203.0.113.0/24", 1)
			return in
		}, between("core", "1", "annex", "1"), "30 lost; behind it annex 30, closet 0"},
		{"the gateway is on the side with fewer devices, and the others claim more", func() *pullInput {
			in := pullable("a", "b")
			in.cable("a", "1", "b", "1")
			in.named("192.0.2.1", "a", "7")
			in.gets("b", "198.18.0.0/24", "198.18.1.0/24", "198.18.2.0/24")
			for i := range in.talkers {
				in.talkers[i].capabilities = []string{"bridge", "router"}
			}
			in.plugIn(10, "b", "9", labNet, 1)
			return in
		}, between("a", "1", "b", "1"), "10 lost; behind it b 10"},
		{"a switch in the middle that says nothing about routing", func() *pullInput {
			in := pullable("m", "l", "r")
			in.cable("m", "1", "l", "1")
			in.cable("m", "2", "r", "1")
			in.plugIn(2, "l", "9", officeNet, 1)
			in.plugIn(2, "r", "9", officeNet, 1)
			return in
		}, node("m"), "4 lost; behind it l 2, r 2; which side has the gateway?"},
	} {
		got, err := whatIfPulled(tt.make(), tt.pull)
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// Something on a port says nothing, and nobody knows the ports of those behind it. Two switches hear them.
func TestWhatIfPulledSilentThing(t *testing.T) {
	t.Parallel()
	for heardThere, want := range map[bool]string{true: "15 lost; to core", false: "0 lost; 15 no_place"} {
		in := pullable("core", "annex")
		in.router("core", officeNet)
		in.cable("core", "1:6", "annex", "1:49")
		in.upOn("annex", "1:42", "1:49")
		in.ports = append(in.ports, mapPort{device: "annex", name: "1:42"})
		for i := range 15 {
			who := pulledMAC{device: fmt.Sprint("behind", i), addresses: []spaceAddress{{"lan", netip.AddrFrom4([4]byte{192, 0, 2, byte(20 + i)})}}, heard: []hearing{{place{"d-core", "1:6"}, 1}}}
			if heardThere {
				who.heard = append(who.heard, hearing{place{"d-annex", "1:42"}, 1})
			}
			in.placeless = append(in.placeless, who)
		}
		if got, err := whatIfPulled(in, port("annex", "1:42")); err != nil || outcomeOf(got) != want {
			t.Errorf("got  %s, %v\nwant %s", outcomeOf(got), err, want)
		}
	}
}

// The only known way of an eye is one that spanning tree blocks, so it must have another one. Nobody can say what becomes of it.
func TestWhatIfPulledEyeBehindBlocked(t *testing.T) {
	t.Parallel()
	in := pullable("core", "annex", "attic")
	in.router("core", officeNet)
	in.cable("core", "1", "annex", "1")
	in.cable("annex", "2", "attic", "1")
	in.ports = append(in.ports, mapPort{device: "annex", name: "2", stpState: "blocking"})
	in.eyes = []pulledEye{{id: "x", name: "eye-attic", at: []pulledMAC{{at: place{"d-attic", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
	got, err := whatIfPulled(in, between("core", "1", "annex", "1"))
	if err != nil || len(got.GetEyes()) != 1 || !got.GetEyes()[0].GetUnknown() {
		t.Errorf("it's %s, %v", outcomeOf(got), err)
	}
}

// Two sites that lose each other, though everybody keeps a gateway.
func TestWhatIfPulledApart(t *testing.T) {
	t.Parallel()
	sites := func(gateway bool, more ...func(in *pullInput)) *pullInput {
		in := pullable("north", "n2", "south", "s2")
		for i := range in.devices {
			in.devices[i].site = &apiv1.Named{Id: []string{"n", "s"}[i/2], Name: []string{"North", "South"}[i/2]}
		}
		in.router("north", officeNet)
		if gateway {
			in.router("south", labNet)
		}
		in.cable("north", "2", "n2", "1")
		in.cable("south", "2", "s2", "1")
		in.cable("north", "3", "south", "3")
		in.plugIn(3, "n2", "9", officeNet, 1)
		in.plugIn(4, "s2", "9", labNet, 2)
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
	}{
		{"the cable between them", sites(true), between("north", "3", "south", "3"), "0 lost; apart North; and South"},
		{"its port", sites(true), port("south", "3"), "0 lost; apart North; and South"},
		{"one of them has no gateway", sites(false), between("north", "3", "south", "3"), "4 lost; behind it s2 4, south 0"},
		{"there's a second one", sites(true, func(in *pullInput) { in.cable("north", "4", "south", "4") }), between("north", "3", "south", "3"), "0 lost"},
		{"a cable at one of them", sites(true), between("north", "2", "n2", "1"), "3 lost; to north; behind it n2 3"},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if err != nil {
			t.Fatal(err)
		}
		if s := outcomeOf(got); s != tt.want {
			t.Errorf("%s:\n        got  %s\n        want %s", tt.what, s, tt.want)
		}
	}
}
