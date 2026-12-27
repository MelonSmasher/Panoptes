package api

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

const twenty = "203.0.113.0/24" // the network of VLAN 20

// inVLAN makes what's read about a VLAN from what's read for a pull. Each switch has those on its own ports in its table.
func inVLAN(in *pullInput, vlan int, more ...func(v *vlanInput)) *vlanInput {
	v := &vlanInput{
		pullInput: in, vlan: vlan, heard: map[place]map[string]bool{}, networks: map[int][]vlanNetwork{}, tagged: map[place]bool{}, untagged: map[place]bool{}, phones: map[string]bool{}, held: map[string][]spaceAddress{}, seen: map[string][]spaceAddress{},
		types: map[string]string{}, nextHops: map[string][]spaceAddress{}, tellsWifi: map[string][]string{}, homes: map[string][]spaceNet{}, others: map[place][]quietDevice{},
	}
	in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(twenty)})
	for at, s := range in.states {
		v.tagged[at] = s.vlans[vlan]
	}
	for _, x := range in.macs {
		if x.vlan == vlan && !x.quiet {
			v.hears(strings.TrimPrefix(x.at.node, "d-"), x.at.port, x.device)
		}
	}
	for _, f := range more {
		f(v)
	}
	return v
}

// hears says that a switch has some devices in its table on a port.
func (v *vlanInput) hears(node, port string, devices ...string) {
	at := place{"d-" + node, port}
	if v.heard[at] == nil {
		v.heard[at] = map[string]bool{}
	}
	for _, id := range devices {
		v.heard[at][id] = true
	}
}

// trunk is a cable that lists some VLANs at both ends.
func (in *pullInput) trunk(a, aPort, b, bPort string, vlans ...int) {
	in.cable(a, aPort, b, bPort)
	in.vlansOn(a, aPort, vlans...)
	in.vlansOn(b, bPort, vlans...)
}

// stp says what spanning tree does with a cable, at both ends.
func (in *pullInput) stp(state string, ends ...string) {
	for i := 0; i < len(ends); i += 2 {
		in.ports = append(in.ports, mapPort{device: ends[i], name: ends[i+1], stpState: state})
	}
}

func (in *pullInput) isAt(at map[string]string) {
	for i := range in.devices {
		if site := at[in.devices[i].id]; site != "" {
			in.devices[i].site = &apiv1.Named{Id: site, Name: site}
		}
	}
}

func offIn(vlan int, req *apiv1.WhatIfPulledRequest) *apiv1.WhatIfPulledRequest {
	req.Vlan = asCount(vlan)
	return req
}

// vlanOutcome writes an answer in short.
func vlanOutcome(r *apiv1.WhatIfPulledResponse) string {
	var out []string
	add := func(n uint32, what string) {
		if n > 0 {
			out = append(out, fmt.Sprint(n, " ", what))
		}
	}
	v := r.GetVlanOff()
	if r.GetAtLeast() {
		out = append(out, "at least")
	}
	add(r.GetDevices(), "cut off")
	add(v.GetLose(), "lose it")
	add(v.GetLoseRestUnknown(), "rest unknown")
	add(v.GetMayLose(), "may")
	if v.GetNobody() != apiv1.WhatIfPulledResponse_NOBODY_UNSPECIFIED {
		out = append(out, "nobody "+strings.ToLower(strings.TrimPrefix(v.GetNobody().String(), "NOBODY_")))
	}
	if v.GetTwoParts() {
		out = append(out, "two parts")
	}
	for _, g := range r.GetGroups() {
		s := fmt.Sprintf("on %s %d", or(g.GetName(), "?"), g.GetDevices())
		if g.GetPart() != 0 {
			s += fmt.Sprint(" part ", g.GetPart())
		}
		if g.GetMay() {
			s += "?"
		}
		out = append(out, s)
	}
	for _, x := range v.GetRouters() {
		s := "link " + x.GetMachine().GetName()
		if x.GetDefaultRoute() {
			s += " by default"
		}
		out = append(out, s)
	}
	if m := v.GetManaged(); m != nil {
		s := fmt.Sprintf("managed %d+%d", m.GetSwitches(), m.GetAccessPoints())
		if n := m.GetMaySwitches() + m.GetMayAccessPoints(); n > 0 {
			s += fmt.Sprintf(" and %d may", n)
		}
		for _, x := range m.GetList() {
			s += " " + x.GetName()
			if x.GetWayUnknown() {
				s += "?"
			}
		}
		out = append(out, s)
	}
	for _, w := range v.GetWifi() {
		out = append(out, fmt.Sprintf("Wi-Fi %s on %d", w.GetName(), w.GetOn().GetAccessPoints()))
	}
	for _, e := range r.GetEyes() {
		s := e.GetName()
		if e.GetUnknown() {
			s += "?"
		}
		if e.GetOnlyHears() {
			s += " only hears"
		}
		if e.GetOnlyOne() {
			s += " alone"
		}
		out = append(out, s)
	}
	for _, s := range v.GetScopes() {
		out = append(out, fmt.Sprintf("%d given out in %s", s.GetGivenOut(), s.GetNetwork()))
	}
	add(v.GetQuietPorts().GetPorts(), "quiet ports")
	for _, p := range v.GetOtherParts() {
		out = append(out, fmt.Sprintf("also at %s %d", p.GetSites()[0].GetName(), p.GetDevices()))
	}
	if len(v.GetMayGoOnTo()) > 0 {
		out = append(out, "may go on to "+strings.Join(v.GetMayGoOnTo(), ", "))
	}
	if v.GetUntagged() {
		out = append(out, "untagged")
	}
	if r.GetDown() {
		out = append(out, "down")
	}
	return strings.ReplaceAll(strings.Join(out, "; "), "Switch ", "")
}

// 1. The VLAN is taken off a trunk, and another one has it, too. core has the gateway, and 9 devices are on far.
func TestVLANOffAnotherWay(t *testing.T) {
	t.Parallel()
	ring := func(more ...func(in *pullInput)) *vlanInput {
		in := pullable("core", "far", "mid")
		in.router("core", twenty)
		in.trunk("core", "1", "far", "1", 10, 20)
		in.trunk("core", "2", "mid", "1", 10, 20)
		in.trunk("mid", "2", "far", "2", 10, 20)
		in.plugIn(9, "far", "9", twenty, 20)
		in.plugIn(4, "mid", "9", twenty, 20)
		for _, f := range more {
			f(in)
		}
		return inVLAN(in, 20, func(v *vlanInput) {
			for _, x := range in.macs[:9] {
				v.hears("core", "1", x.device)
			}
		})
	}
	forwarding := func(in *pullInput) { in.stp("forwarding", "core", "1", "far", "1", "core", "2", "mid", "1") }
	for _, tt := range []struct {
		what string
		in   *vlanInput
		want string
		ask  *apiv1.WhatIfPulledRequest
	}{
		{"spanning tree blocks it", ring(forwarding, func(in *pullInput) { in.stp("blocking", "far", "2") }), "9 cut off; on far 9", nil},
		{"there are several trees", ring(forwarding, func(in *pullInput) { in.stp("blocking", "far", "2"); in.devices[2].stpMultipleTrees = true }), "9 may; on far 9?", nil},
		{"nobody knows its state", ring(), "9 may; on far 9?", nil},
		{"it's forwarding", ring(forwarding, func(in *pullInput) { in.stp("forwarding", "mid", "2", "far", "2") }), "nobody proven", nil},
		{"one end doesn't list its VLANs", ring(forwarding, func(in *pullInput) {
			in.stp("forwarding", "mid", "2", "far", "2")
			delete(in.states, place{"d-mid", "2"})
		}), "9 may; on far 9?", nil},
		{"it lists others only", ring(forwarding, func(in *pullInput) {
			in.stp("forwarding", "mid", "2", "far", "2")
			in.vlansOn("mid", "2", 10)
		}), "9 cut off; on far 9", nil},
		{"somebody goes through it of whom nobody knows where that is", func() *vlanInput {
			v := ring(forwarding, func(in *pullInput) { in.stp("forwarding", "mid", "2", "far", "2") })
			v.hears("core", "1", "ghost")
			return v
		}(), "nobody seen", nil},
		// Both ends are as far from the core, and only the table says that far goes there through mid.
		{"a table has the gateway on the picked port", func() *vlanInput {
			v := ring()
			for id := range v.heard[place{"d-core", "1"}] {
				v.hears("mid", "2", id)
			}
			v.hears("far", "2", v.devices[0].device.GetId())
			return v
		}(), "9 may; on far 9?", between("far", "2", "mid", "2")},
	} {
		if tt.ask == nil {
			tt.ask = between("core", "1", "far", "1")
		}
		o, err := whatIfVLANOff(tt.in, offIn(20, tt.ask))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		if s := vlanOutcome(o.say(nil)); s != tt.want {
			t.Errorf("%s:\n        got  %s\n        want %s", tt.what, s, tt.want)
		}
	}
}

// vlanCase is one question and its answer.
type vlanCase struct {
	what string
	in   *vlanInput
	ask  *apiv1.WhatIfPulledRequest
	want string
}

func checkVLANOff(t *testing.T, list []vlanCase) {
	t.Helper()
	for _, tt := range list {
		o, err := whatIfVLANOff(tt.in, offIn(tt.in.vlan, tt.ask))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		if s := vlanOutcome(o.say(nil)); s != tt.want {
			t.Errorf("%s:\n        got  %s\n        want %s", tt.what, s, tt.want)
		}
	}
}

func own(node, network, ip string) func(v *vlanInput) {
	return func(v *vlanInput) {
		p := netip.MustParsePrefix(network)
		at := spaceNet{"lan", netip.PrefixFrom(netip.MustParseAddr(ip), p.Bits())}
		v.addresses["d-"+node] = append(v.addresses["d-"+node], at)
		v.networks[v.vlan] = append(v.networks[v.vlan], vlanNetwork{"d-" + node, at})
	}
}

// 2. A link with two routers, and nobody else.
func TestVLANOffLink(t *testing.T) {
	t.Parallel()
	const link = "198.51.100.0/30"
	routers := func(second string, more ...func(v *vlanInput)) *vlanInput {
		in := pullable("north", "south")
		in.router("north", officeNet)
		if second != "" {
			in.router("south", twenty)
		}
		in.trunk("north", "1", "south", "1", 10, 99)
		v := inVLAN(in, 99, own("north", link, "198.51.100.1"), own("south", link, "198.51.100.2"))
		v.off99(more)
		return v
	}
	byDefault := func(v *vlanInput) {
		v.nextHops["d-south"] = []spaceAddress{{"lan", netip.MustParseAddr("198.51.100.1")}}
	}
	checkVLANOff(t, []vlanCase{
		{"all of it, and a default route goes through", routers("router", byDefault), node("north"), "nobody seen; link north; link south by default"},
		{"only a historical location", routers("router", byDefault, func(v *vlanInput) {
			v.macs = append(v.macs, pulledMAC{at: place{"d-north", "7"}, device: "former", vlan: 99, quiet: true})
		}), between("north", "1", "south", "1"), "nobody seen; link north; link south by default"},
		{"taken off the cable", routers("router", byDefault), between("north", "1", "south", "1"), "nobody seen; link north; link south by default"},
		{"one is a switch with few networks", routers(""), node("north"), "nobody seen; link north; link south"},
		{"they share a virtual gateway, so it isn't a link between them", func() *vlanInput {
			v := routers("router")
			v.addresses["d-north"], v.addresses["d-south"], v.networks[99] = nil, nil, nil
			own("north", "198.51.100.0/24", "198.51.100.2")(v)
			own("south", "198.51.100.0/24", "198.51.100.3")(v)
			v.named("198.51.100.1", "", "").virtual = true
			return v
		}(), node("north"), "nobody seen"},
		{"in a larger network, one is only the other's next hop", func() *vlanInput {
			v := routers("")
			v.addresses["d-north"], v.addresses["d-south"], v.networks[99] = nil, nil, nil
			own("north", "198.51.100.0/24", "198.51.100.1")(v)
			own("south", "198.51.100.0/24", "198.51.100.2")(v)
			v.nextHops["d-north"] = []spaceAddress{{"lan", netip.MustParseAddr("198.51.100.2")}}
			return v
		}(), node("north"), "nobody seen; link north by default; link south"},
		{"one refuses its forwarding table", routers("router", func(v *vlanInput) { v.devices[0].learned = false }), node("north"), "at least; nobody knows; link north; link south"},
	})
}

func (v *vlanInput) off99(more []func(v *vlanInput)) {
	for _, f := range more {
		f(v)
	}
}

// 3. The VLAN that switches are managed in. Those on them in another VLAN aren't touched.
func TestVLANOffManagement(t *testing.T) {
	t.Parallel()
	in := pullable("core", "a", "b")
	in.router("core", officeNet)
	in.trunk("core", "1", "a", "1", 10, 99)
	in.trunk("core", "2", "b", "1", 10, 99)
	in.plugIn(9, "a", "9", officeNet, 10)
	for i := range in.devices {
		in.devices[i].address = fmt.Sprintf("198.51.100.%d", i+1)
	}
	in.stranger("a", "7", "lldp", "00:00:5e:00:53:71", "1", "ap-1", "bridge", "wlan_access_point").addresses = []netip.Addr{netip.MustParseAddr("198.51.100.71")}
	in.vlansOn("a", "7", 99)
	v := func() *vlanInput {
		copyIn := *in
		copyIn.addresses = maps.Clone(in.addresses)
		return inVLAN(&copyIn, 99, own("core", "198.51.100.0/24", "198.51.100.1"))
	}
	checkVLANOff(t, []vlanCase{
		{"all of it", v(), node("core"), "nobody seen; managed 3+1 a b core ap-1"},
		{"for one of them", v(), between("core", "1", "a", "1"), "nobody seen; managed 1+1 a ap-1"},
		{"one doesn't list its VLANs", func() *vlanInput {
			v := v()
			v.states = maps.Clone(v.states)
			delete(v.states, place{"d-a", "1"})
			return v
		}(), node("core"), "nobody seen; managed 2+0 and 2 may b core a? ap-1?"},
		{"one lists others only, and is read there all the same", func() *vlanInput {
			v := v()
			v.states = maps.Clone(v.states)
			v.states[place{"d-b", "1"}] = portState{read: true, vlans: map[int]bool{10: true}}
			return v
		}(), node("core"), "nobody seen; managed 2+1 and 1 may a core ap-1 b?"},
	})
}

// 4. The same number in several places.
func TestVLANOffParts(t *testing.T) {
	t.Parallel()
	three := func(more ...func(in *pullInput)) *vlanInput {
		in := pullable("north", "south", "west")
		in.isAt(map[string]string{"north": "North", "south": "South", "west": "West"})
		in.trunk("north", "1", "south", "1", 10, 20)
		in.vlansOn("west", "9", 20)
		in.plugIn(9, "north", "9", twenty, 20)
		in.plugIn(4, "south", "9", twenty, 20)
		in.plugIn(2, "west", "9", twenty, 20)
		for _, f := range more {
			f(in)
		}
		return inVLAN(in, 20)
	}
	between10 := func(in *pullInput) { in.vlansOn("north", "1", 10); in.vlansOn("south", "1", 10) }
	silent := func(in *pullInput) { delete(in.states, place{"d-south", "1"}) }
	checkVLANOff(t, []vlanCase{
		{"two of three are connected", three(), node("north"), "13 cut off; on north 9; on south 4; also at West 2"},
		{"the third one", three(), node("west"), "2 cut off; on west 2; also at North 13"},
		{"no switch is given", three(), &apiv1.WhatIfPulledRequest{}, "13 cut off; on north 9; on south 4; also at West 2"},
		{"the cable between them lists others", three(between10), node("north"), "9 cut off; on north 9; also at South 4; also at West 2"},
		{"one end lists nothing, and somebody is behind it", three(silent), node("north"), "9 cut off; 4 may; on north 9; on south 4?; also at West 2"},
		{"it lists nothing, and nothing is known behind it", three(silent, func(in *pullInput) {
			for i := range in.macs {
				if in.macs[i].at.node == "d-south" {
					in.macs[i].vlan, in.macs[i].addresses = 10, nil
				}
			}
		}), node("north"), "9 cut off; on north 9; also at West 2; may go on to south"},
		{"a switch that nobody reads is between them", three(func(in *pullInput) {
			in.talkers = nil
			in.vlansOn("north", "1", 20)
			in.vlansOn("south", "1", 20)
			in.stranger("north", "1", "lldp", "00:00:5e:00:53:71", "1", "sw-far", "bridge")
			in.stranger("south", "1", "lldp", "00:00:5e:00:53:71", "2", "sw-far", "bridge")
		}), node("north"), "9 cut off; 4 may; on north 9; on south 4?; also at West 2; may go on to sw-far"},
	})
}

// 5 and 6. What else a device has.
func TestVLANOffWhatElse(t *testing.T) {
	t.Parallel()
	one := func(vlan int, more func(in *pullInput, v *vlanInput)) *vlanInput {
		in := pullable("sw")
		in.vlansOn("sw", "9", 10, 20, 30)
		in.vlansOn("sw", "8", 10, 20, 30)
		in.owners["x"] = pulledDevice{name: "x"}
		v := inVLAN(in, vlan, own("sw", map[int]string{10: officeNet, 20: twenty, 30: labNet}[vlan], map[int]string{10: "192.0.2.1", 20: "203.0.113.1", 30: "198.51.100.1"}[vlan]))
		more(in, v)
		return v
	}
	is := func(in *pullInput, port string, vlan int, addresses ...string) {
		x := pulledMAC{device: "x", at: place{"d-sw", port}, vlan: vlan}
		for _, a := range addresses {
			x.addresses = append(x.addresses, spaceAddress{"lan", netip.MustParseAddr(a)})
		}
		in.macs = append(in.macs, x)
	}
	checkVLANOff(t, []vlanCase{
		{"nothing else", one(20, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9") }), node("sw"), "1 cut off; on sw 1"},
		{"a management network that stays", one(20, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9"); is(in, "8", 30, "198.51.100.9") }), node("sw"), "1 lose it; on sw 1"},
		{"another connection, of which nothing is known", one(20, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9"); is(in, "8", 30) }), node("sw"), "1 rest unknown; on sw 1"},
		{"two addresses in the same VLAN", one(20, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9", "203.0.113.10") }), node("sw"), "1 cut off; on sw 1"},
		{"another address, and nobody hears it there", one(20, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9", "198.51.100.9") }), node("sw"), "1 cut off; on sw 1"},
		{"an eye hears it there", one(20, func(in *pullInput, v *vlanInput) {
			is(in, "9", 20, "203.0.113.9")
			v.seen["x"] = []spaceAddress{{"lan", netip.MustParseAddr("198.51.100.9")}}
		}), node("sw"), "1 lose it; on sw 1"},
		{"a phone that starts up in the data VLAN", one(20, func(in *pullInput, v *vlanInput) {
			is(in, "9", 20, "203.0.113.9")
			is(in, "9", 10)
			v.phones["x"] = true
		}), node("sw"), "1 cut off; on sw 1"},
		{"the phone's data VLAN", one(10, func(in *pullInput, v *vlanInput) {
			is(in, "9", 20, "203.0.113.9")
			is(in, "9", 10)
			v.phones["x"] = true
			v.networks[20] = []vlanNetwork{{"d-sw", spaceNet{"lan", netip.MustParsePrefix(twenty)}}}
		}), node("sw"), "1 lose it; on sw 1"},
		{"the storage of a server that has its address elsewhere", one(30, func(in *pullInput, _ *vlanInput) { is(in, "9", 20, "203.0.113.9"); is(in, "9", 30) }), node("sw"), "1 lose it; on sw 1"},
		{"it was in it before, and is elsewhere now", one(20, func(in *pullInput, _ *vlanInput) {
			is(in, "9", 20, "203.0.113.9")
			in.macs[0].quiet = true
			is(in, "8", 30, "198.51.100.9")
		}), node("sw"), "nobody seen"},
	})
}

// 7. Half of a pair of switches.
func TestVLANOffHalfOfAPair(t *testing.T) {
	t.Parallel()
	cores := func(more func(in *pullInput)) *vlanInput {
		in := pullable("core-1", "core-2", "a", "b", "c")
		in.router("core-1", twenty)
		in.router("core-2", twenty)
		in.trunk("core-1", "48", "core-2", "48", 10, 20)
		for i, id := range []string{"a", "b", "c"} {
			in.trunk("core-1", fmt.Sprint(i+1), id, "1", 10, 20)
			in.trunk("core-2", fmt.Sprint(i+1), id, "2", 10, 20)
			in.plugIn(5, id, "9", twenty, 20)
		}
		more(in)
		return inVLAN(in, 20, own("core-1", twenty, "203.0.113.1"), own("core-2", twenty, "203.0.113.2"), func(v *vlanInput) {
			for _, x := range in.macs[:5] {
				v.hears("core-1", "1", x.device)
			}
		})
	}
	pair := func(in *pullInput) {
		for _, id := range []string{"core-1", "core-2"} {
			s := in.states[place{"d-" + id, "1"}]
			s.mlag = 7
			in.states[place{"d-" + id, "1"}] = s
		}
	}
	host := pullable("core-1", "core-2")
	host.trunk("core-1", "48", "core-2", "48", 10, 20)
	host.plugIn(1, "core-1", "7", twenty, 20)
	host.states[place{"d-core-1", "7"}] = portState{mlag: 7, read: true, vlans: map[int]bool{20: true}}
	host.states[place{"d-core-2", "7"}] = portState{mlag: 7, read: true, vlans: map[int]bool{20: true}}
	// Nobody tells who goes from core to a. b has two ways as well, and none of them needs a.
	mesh := pullable("core", "a", "b", "x")
	mesh.router("core", twenty)
	mesh.trunk("core", "1", "a", "1", 10, 20)
	mesh.trunk("core", "2", "b", "1", 10, 20)
	mesh.trunk("core", "3", "x", "1", 10, 20)
	mesh.trunk("a", "2", "x", "2", 10, 20)
	mesh.trunk("b", "2", "x", "3", 10, 20)
	mesh.plugIn(5, "a", "9", twenty, 20)
	mesh.plugIn(4, "b", "9", twenty, 20)
	mesh.devices[0].learned, mesh.devices[1].learned = false, false
	checkVLANOff(t, []vlanCase{
		{"only the switch behind it may lose it", inVLAN(mesh, 20, own("core", twenty, "203.0.113.1")), between("core", "1", "a", "1"), "at least; 5 may; on a 5?"},
		{"no state is known, and only the one behind the port may lose it", cores(func(*pullInput) {}), port("core-1", "1"), "5 may; on a 5?"},
		{"it's half of a pair", cores(pair), port("core-1", "1"), "5 may; on a 5?"},
		{"only the sibling heard the clients", func() *vlanInput {
			v := cores(pair)
			at := place{"d-core-1", "1"}
			v.heard[place{"d-core-2", "1"}] = v.heard[at]
			delete(v.heard, at)
			return v
		}(), port("core-1", "1"), "5 may; on a 5?"},
		{"the paired cable from the access switch", cores(func(in *pullInput) { pair(in); in.stp("forwarding", "core-2", "1", "a", "2") }), between("a", "1", "core-1", "1"), "5 may; on a 5?"},
		{"forwarding sibling still shares the load", cores(func(in *pullInput) { pair(in); in.stp("forwarding", "core-2", "1", "a", "2") }), port("core-1", "1"), "5 may; on a 5?"},
		{"neither end has a table", func() *vlanInput {
			v := cores(func(in *pullInput) { in.devices[0].learned, in.devices[2].learned = false, false })
			clear(v.heard)
			return v
		}(), port("core-1", "1"), "at least; 5 may; on a 5?"},
		{"neither end has a table, and it's asked at the other end", func() *vlanInput {
			v := cores(func(in *pullInput) { in.devices[0].learned, in.devices[2].learned = false, false })
			clear(v.heard)
			return v
		}(), port("a", "1"), "at least; 5 may; on a 5?"},
		{"spanning tree blocks the picked one, and neither end has a table", func() *vlanInput {
			v := cores(func(in *pullInput) {
				in.devices[0].learned, in.devices[2].learned = false, false
				in.stp("blocking", "a", "1")
			})
			clear(v.heard)
			return v
		}(), port("a", "1"), "nobody knows"},
		{"spanning tree blocks the picked one", func() *vlanInput {
			v := cores(func(in *pullInput) { in.stp("blocking", "a", "1") })
			delete(v.heard, place{"d-core-1", "1"})
			return v
		}(), port("a", "1"), "nobody seen"},
		{"a host heard on both halves", func() *vlanInput {
			both := *host
			x := host.macs[0]
			x.at = place{"d-core-2", "7"}
			both.macs = []pulledMAC{host.macs[0], x}
			return inVLAN(&both, 20)
		}(), port("core-1", "7"), "1 may; on core-1 1?"},
		{"a host on a pair", inVLAN(host, 20), port("core-1", "7"), "1 may; on core-1 1?"},
	})
}

// 8. A core that never says who's on it.
func TestVLANOffSilentCore(t *testing.T) {
	t.Parallel()
	silent := func(devices int) *vlanInput {
		in := pullable("core", "a")
		in.devices[0].learned = false
		in.trunk("core", "1", "a", "1", 10, 20)
		in.plugIn(devices, "a", "9", twenty, 20)
		return inVLAN(in, 20)
	}
	checkVLANOff(t, []vlanCase{
		{"with others", silent(3), node("core"), "at least; 3 cut off; on a 3"},
		{"with nobody", silent(0), node("core"), "at least; nobody knows"},
	})
}

// 9. A VLAN without a gateway falls into two parts.
func TestVLANOffTwoParts(t *testing.T) {
	t.Parallel()
	storage := func() *vlanInput {
		in := pullable("a", "b")
		in.trunk("a", "1", "b", "1", 10, 20)
		in.plugIn(10, "a", "9", twenty, 20)
		in.plugIn(1, "b", "9", twenty, 20)
		return inVLAN(in, 20)
	}
	checkVLANOff(t, []vlanCase{
		{"each side keeps a gateway", func() *vlanInput {
			v := storage()
			v.router("a", twenty)
			v.router("b", twenty)
			own("a", twenty, "203.0.113.1")(v)
			own("b", twenty, "203.0.113.2")(v)
			return v
		}(), between("a", "1", "b", "1"), "two parts; on a 10 part 2; on b 1 part 1; link a; link b"},
		{"the cable between them", storage(), between("a", "1", "b", "1"), "two parts; on a 10 part 2; on b 1 part 1"},
		{"the same, asked at its other end", storage(), between("b", "1", "a", "1"), "two parts; on a 10 part 2; on b 1 part 1"},
		{"the port of one", storage(), port("b", "9"), "1 cut off; on b 1"},
		{"the port of an access point", func() *vlanInput {
			v := storage()
			v.stranger("b", "7", "lldp", "00:00:5e:00:53:71", "1", "ap-1", "bridge", "wlan_access_point")
			v.vlansOn("b", "7", 10, 20)
			v.wifi = []vlanWifi{{v.devices[0].site.GetId(), "Guests"}}
			return v
		}(), port("b", "7"), "nobody seen; Wi-Fi Guests on 1"},
	})
}

// 11. The name of a Wi-Fi that nobody is on, and the VLAN is taken off two switches further up.
func TestVLANOffWifi(t *testing.T) {
	t.Parallel()
	in := pullable("core", "mid", "edge")
	in.router("core", twenty)
	in.trunk("core", "1", "mid", "1", 10, 20)
	in.trunk("mid", "2", "edge", "1", 10, 20)
	in.stranger("edge", "7", "lldp", "00:00:5e:00:53:71", "1", "ap-1", "bridge", "wlan_access_point")
	in.vlansOn("edge", "7", 10, 20)
	in.stranger("mid", "7", "lldp", "00:00:5e:00:53:72", "1", "ap-2", "bridge", "wlan_access_point")
	in.vlansOn("mid", "7", 10)
	in.vlansOn("edge", "9", 20)
	in.ports = append(in.ports, mapPort{device: "edge", name: "9"})
	v := func() *vlanInput {
		return inVLAN(in, 20, own("core", twenty, "203.0.113.1"), func(v *vlanInput) { v.wifi = []vlanWifi{{in.devices[0].site.GetId(), "Guests"}} })
	}
	checkVLANOff(t, []vlanCase{
		{"further up", v(), between("core", "1", "mid", "1"), "nobody seen; Wi-Fi Guests on 1"},
		{"all of it", v(), node("core"), "nobody seen; Wi-Fi Guests on 1"},
		{"the port of the other one", v(), port("edge", "9"), "nobody seen"},
		{"one says that it doesn't have that name", func() *vlanInput {
			in := pullable("core", "ap")
			in.devices[1].typ = "WAP"
			in.trunk("core", "1", "ap", "1", 10, 20)
			v := inVLAN(in, 20, own("core", twenty, "203.0.113.1"))
			v.wifi, v.tellsWifi["d-ap"] = []vlanWifi{{in.devices[0].site.GetId(), "Guests"}, {in.devices[0].site.GetId(), "Staff"}}, []string{"Staff"}
			return v
		}(), node("core"), "nobody seen; Wi-Fi Guests on 0; Wi-Fi Staff on 1"},
	})
}

// The eyes: one is only in VLAN 20, and the other one hears it next to its own network.
func TestVLANOffEyes(t *testing.T) {
	t.Parallel()
	eyes := func(more ...func(v *vlanInput)) *vlanInput {
		in := pullable("core", "a")
		in.router("core", twenty)
		in.trunk("core", "1", "a", "1", 10, 20)
		n := func(net string) spaceNet { return spaceNet{"lan", netip.MustParsePrefix(net)} }
		in.eyes = []pulledEye{
			{id: "one", name: "eye-one", at: []pulledMAC{{at: place{"d-a", "7"}, vlan: 20}}, hears: []spaceNet{n(twenty)}, reads: []string{"core"}},
			{id: "two", name: "eye-two", at: []pulledMAC{{at: place{"d-core", "7"}, vlan: 20}, {at: place{"d-core", "7"}, vlan: 10}}, hears: []spaceNet{n(officeNet), n(twenty)}},
		}
		return inVLAN(in, 20, append(more, own("core", twenty, "203.0.113.1"), func(v *vlanInput) { v.homes["two"] = []spaceNet{n(officeNet)} })...)
	}
	checkVLANOff(t, []vlanCase{
		{"all of it", eyes(), node("core"), "nobody seen; eye-one alone; eye-two only hears alone"},
		{"it has a gateway in both", eyes(func(v *vlanInput) {
			v.homes["one"] = []spaceNet{{"lan", netip.MustParsePrefix(twenty)}, {"lan", netip.MustParsePrefix(officeNet)}}
		}), node("core"), "nobody seen; eye-one only hears alone; eye-two only hears alone"},
		{"off the cable to one", eyes(), between("core", "1", "a", "1"), "nobody seen; eye-one"},
	})
}

// 12. 1,400 desk ports have the voice VLAN, and no phone. They're one row, with the machine that's in several VLANs first.
func TestVLANOffQuietPorts(t *testing.T) {
	t.Parallel()
	in := pullable("a")
	v := inVLAN(in, 20, func(v *vlanInput) {
		for i := range 1400 {
			at := place{"d-a", fmt.Sprint("1/", i)}
			in.states[at] = portState{read: true, vlans: map[int]bool{20: true}}
			v.tagged[at] = true
			v.others[at] = []quietDevice{{id: fmt.Sprintf("pc%04d", i), vlans: 1}}
		}
		v.others[place{"d-a", "1/700"}] = []quietDevice{{id: "hypervisor", vlans: 9}}
	})
	o, err := whatIfVLANOff(v, offIn(20, node("a")))
	if err != nil {
		t.Fatal(err)
	}
	got := o.say(nil)
	quiet := got.GetVlanOff().GetQuietPorts()
	if s := vlanOutcome(got); s != "nobody seen; 1400 quiet ports" || len(quiet.GetList()) != maxQuietPorts || quiet.GetList()[0].GetDevice().GetDevice().GetId() != "hypervisor" {
		t.Errorf("it's %s, and first %v", s, quiet.GetList()[0])
	}
}

// 12. 1,500 devices, and three servers among them that others need. The servers stand by themselves, and in no group.
func TestVLANOffServersFirst(t *testing.T) {
	t.Parallel()
	in := pullable("a")
	in.plugIn(1503, "a", "9", twenty, 20)
	o, err := whatIfVLANOff(inVLAN(in, 20), offIn(20, node("a")))
	if err != nil {
		t.Fatal(err)
	}
	got := o.say(&vlanNeeds{first: []neededDevice{{id: "pc1500", services: []offered{offersDHCP}, needs: []need{{from: fromScopes, number: 14, shared: theOnlyOne}}}, {id: "pc1501"}, {id: "pc1502"}}})
	servers := got.GetVlanOff().GetServers()
	if s := vlanOutcome(got); s != "1503 cut off; on a 1500" || len(servers) != 3 || servers[0].GetOn() != "Switch a" || servers[0].GetDevice().GetPort() != "9" || servers[0].GetNeeds()[0].GetNumber() != 14 {
		t.Errorf("it's %s, and first %v", s, servers)
	}
}

// Somebody whose port isn't known goes by the address, if the network is in one part only at their site.
func TestVLANOffWithoutPlace(t *testing.T) {
	t.Parallel()
	in := func(more func(in *pullInput)) *vlanInput {
		in := pullable("north", "north-2", "south")
		in.isAt(map[string]string{"north": "North", "north-2": "North", "south": "South"})
		in.trunk("north", "1", "north-2", "1", 10, 20)
		in.plugIn(3, "north", "9", twenty, 20)
		in.plugIn(2, "south", "9", twenty, 20)
		in.placeless = []pulledMAC{{device: "x", site: "North", addresses: []spaceAddress{{"lan", netip.MustParseAddr("203.0.113.99")}}}}
		more(in)
		return inVLAN(in, 20, own("north", twenty, "203.0.113.1"), own("south", twenty, "203.0.113.1"))
	}
	checkVLANOff(t, []vlanCase{
		{"at its site", in(func(*pullInput) {}), node("north"), "4 cut off; on north 3; on ? 1; also at South 2"},
		{"at the other one", in(func(*pullInput) {}), node("south"), "2 cut off; on south 2; also at North 3"},
		{"its site has two parts", in(func(in *pullInput) { in.vlansOn("north", "1", 10); in.vlansOn("north-2", "7", 20) }), node("north"), "3 cut off; on north 3; also at South 2; also at North 0"},
		{"asked for the other part there", in(func(in *pullInput) { in.vlansOn("north", "1", 10); in.vlansOn("north-2", "7", 20) }), node("north-2"), "nobody seen; also at North 3; also at South 2"},
	})
}

// Whatever the network looks like: who loses VLAN 20 is found out with a search of its own. For all of it, that's whoever is connected in it, and "may" if
// a cable's end lists nothing. For one cable, it's whoever has no way left to the only gateway.
func TestPropertyVLANOff(t *testing.T) {
	t.Parallel()
	const says, others, nothing = 0, 1, 2 // what an end of a cable lists: VLAN 20, others only, nothing
	for seed := range uint64(1500) {
		r := rand.New(rand.NewPCG(seed, 23)) //nolint:gosec // it has to be the same again
		type cable struct {
			ends  [4]string
			lists [2]int
		}
		var ids []string
		for i := range 2 + r.IntN(6) {
			ids = append(ids, fmt.Sprint("s", i))
		}
		ports, cables := map[string]int{}, []cable{}
		join := func(a, b string) {
			ports[a]++
			ports[b]++
			c := cable{ends: [4]string{a, fmt.Sprint(ports[a]), b, fmt.Sprint(ports[b])}}
			for i := range c.lists {
				c.lists[i] = []int{says, says, says, says, says, others, nothing}[r.IntN(7)]
			}
			cables = append(cables, c)
		}
		for i, id := range ids[1:] {
			if r.IntN(8) > 0 {
				join(ids[r.IntN(i+1)], id)
			}
		}
		for range r.IntN(3) {
			if a, b := ids[r.IntN(len(ids))], ids[r.IntN(len(ids))]; a != b {
				join(a, b)
			}
		}
		gateway, on := ids[r.IntN(len(ids))], map[string]string{}
		for i := range 1 + r.IntN(6) {
			on[fmt.Sprint("pc", i)] = ids[r.IntN(len(ids))]
		}
		build := func() *vlanInput {
			in := pullable(ids...)
			in.router(gateway, twenty)
			for _, c := range cables {
				in.cable(c.ends[0], c.ends[1], c.ends[2], c.ends[3])
				for i, how := range c.lists {
					switch how {
					case says:
						in.vlansOn(c.ends[2*i], c.ends[2*i+1], 10, 20)
					case others:
						in.vlansOn(c.ends[2*i], c.ends[2*i+1], 10)
					}
				}
			}
			for id, at := range on {
				in.owners[id] = pulledDevice{name: id}
				in.also(id, at, "30", twenty, 20)
			}
			for _, id := range ids {
				in.vlansOn(id, "31", 20) // all of them have it
			}
			return inVLAN(in, 20, own(gateway, twenty, "203.0.113.1"))
		}
		// reach goes along the cables that have it at both ends for sure, or that could, without one of them.
		reach := func(from string, sure bool, without int) map[string]bool {
			seen := map[string]bool{from: true}
			for changed := true; changed; {
				changed = false
				for i, c := range cables {
					if i == without || c.lists[0] == others || c.lists[1] == others || sure && (c.lists[0] == nothing || c.lists[1] == nothing) || seen[c.ends[0]] == seen[c.ends[2]] {
						continue
					}
					// Routers pass it on if they list it on a port, and here, all do.
					seen[c.ends[0]], seen[c.ends[2]], changed = true, true, true
				}
			}
			return seen
		}
		check := func(what string, req *apiv1.WhatIfPulledRequest, want func(at string) string) bool {
			o, err := whatIfVLANOff(build(), offIn(20, req))
			if err != nil {
				t.Errorf("network %d, %s: %v", seed, what, err)
				return false
			}
			is, got := map[string]string{}, o.say(nil)
			for _, g := range got.GetGroups() {
				for _, d := range g.GetList() {
					is[d.GetDevice().GetId()] = map[bool]string{false: "cut off", true: "may"}[g.GetMay()]
				}
			}
			for id, at := range on {
				if w := want(at); w != "any" && is[id] != w {
					t.Errorf("network %d, %s: %s on %s should be %q, and it's %q: %s\ncables %v, gateway at %s, devices %v", seed, what, id, at, w, is[id], vlanOutcome(got), cables, gateway, on)
					return false
				}
			}
			return true
		}
		for _, id := range ids {
			is, may := reach(id, true, -1), reach(id, false, -1)
			if !check("all from "+id, node(id), func(at string) string {
				return map[bool]string{true: "cut off", false: map[bool]string{true: "may", false: ""}[may[at]]}[is[at]]
			}) {
				return
			}
		}
		for i, c := range cables {
			if c.lists[0] == others || c.lists[1] == others {
				continue
			}
			before, after := reach(gateway, false, -1), reach(gateway, false, i)
			if !check(fmt.Sprint("cable ", c.ends), between(c.ends[0], c.ends[1], c.ends[2], c.ends[3]), func(at string) string {
				switch {
				case !before[c.ends[0]] || !before[at]:
					return "any" // no gateway is known there
				case !after[at]:
					return "cut off"
				}
				return "" // it has another way, and no table has it on that cable
			}) {
				return
			}
		}
	}
}

// The core is the gateway of two VLANs. If one of them is off, only that one's address and network are named.
func TestVLANOffGatewayOfSeveral(t *testing.T) {
	t.Parallel()
	in := pullable("core")
	in.router("core", officeNet)
	o, err := whatIfVLANOff(inVLAN(in, 20, own("core", twenty, "203.0.113.1")), offIn(20, node("core")))
	if err != nil {
		t.Fatal(err)
	}
	if g := o.say(nil).GetGateways(); len(g) != 1 || g[0].GetAddress() != "203.0.113.1" || len(g[0].GetNetworks()) != 1 || g[0].GetNetworks()[0] != twenty || !g[0].GetPulled() {
		t.Errorf("it's %v", g)
	}
}

// An access point that nobody reads doesn't say its address. The inventory knows it.
func TestVLANOffManagedByInventory(t *testing.T) {
	t.Parallel()
	in := pullable("core", "a")
	in.trunk("core", "1", "a", "1", 10, 20)
	in.stranger("a", "7", "lldp", "00:00:5e:00:53:71", "1", "ap-1", "bridge", "wlan_access_point").known = &apiv1.Named{Id: "ap", Name: "ap-1"}
	in.vlansOn("a", "7", 10, 20)
	v := inVLAN(in, 20, own("core", twenty, "203.0.113.1"), func(v *vlanInput) {
		v.held["ap"] = []spaceAddress{{"lan", netip.MustParseAddr("203.0.113.71")}}
	})
	checkVLANOff(t, []vlanCase{{"all of it", v, node("core"), "nobody seen; managed 0+1 ap-1"}})
}

// It isn't about five sites, as a pull is.
func TestVLANOffManySites(t *testing.T) {
	t.Parallel()
	var ids []string
	at := map[string]string{}
	for i := range 7 {
		id := fmt.Sprint("s", i)
		ids, at[id] = append(ids, id), fmt.Sprint("Site ", i)
	}
	in := pullable(ids...)
	in.isAt(at)
	for i := range 6 {
		in.trunk(ids[i], "1", ids[i+1], "2", 10, 20)
	}
	in.plugIn(2, "s0", "9", twenty, 20)
	in.plugIn(3, "s6", "9", twenty, 20)
	o, err := whatIfVLANOff(inVLAN(in, 20), offIn(20, node("s0")))
	if err != nil {
		t.Fatal(err)
	}
	if got := o.say(nil); vlanOutcome(got) != "5 cut off; on s6 3; on s0 2" || len(got.GetVlanOff().GetSites()) != 7 {
		t.Errorf("it's %s, at %v", vlanOutcome(got), got.GetVlanOff().GetSites())
	}
}

func TestVLANOffPrefixPairs(t *testing.T) {
	x, y := netip.MustParsePrefix(twenty), netip.MustParsePrefix("192.0.2.0/24")
	spaces, nets := vlanPrefixes([]vlanNetwork{
		{"a", spaceNet{"A", x}}, {"b", spaceNet{"B", y}}, {"c", spaceNet{"A", y}},
		{"d", spaceNet{"A", netip.MustParsePrefix("192.0.2.1/24")}},
	})
	if len(nets) != 3 || len(spaces) != 3 || spaces[2] != "A" || nets[2] != y {
		t.Fatalf("want (A,X), (B,Y), (A,Y) once each, got %v %v", spaces, nets)
	}
}

func TestVLANOffServerOverflow(t *testing.T) {
	needs := &vlanNeeds{first: make([]neededDevice, maxVLANServers)}
	needs.first = append(needs.first, neededDevice{id: "dns9"}, neededDevice{id: "dns10"})
	var list []*apiv1.WhatIfPulledResponse_Device
	for _, id := range []string{"a", "b", "dns10", "dns9"} {
		list = append(list, &apiv1.WhatIfPulledResponse_Device{Device: &apiv1.Named{Id: id}})
	}
	prioritizeServers(list, needs.serverRanks())
	for i, id := range []string{"dns9", "dns10", "a", "b"} {
		if list[i].GetDevice().GetId() != id {
			t.Fatalf("position %d: want %s, got %v", i, id, list[i])
		}
	}
}

func TestVLANOffWifiUnknownPath(t *testing.T) {
	t.Parallel()
	in := pullable("core", "mid", "edge")
	in.router("core", twenty)
	in.trunk("core", "1", "edge", "1", 10, 20)
	in.trunk("core", "2", "mid", "1", 10, 20)
	in.trunk("mid", "2", "edge", "2", 10, 20)
	in.stranger("edge", "7", "lldp", "00:00:5e:00:53:71", "1", "ap-1", "bridge", "wlan_access_point")
	in.vlansOn("edge", "7", 10, 20)
	in.stranger("mid", "7", "lldp", "00:00:5e:00:53:72", "1", "ap-2", "bridge", "wlan_access_point")
	in.vlansOn("mid", "7", 10, 20)
	v := inVLAN(in, 20, own("core", twenty, "203.0.113.1"))
	v.wifi = []vlanWifi{{in.devices[0].site.GetId(), "Guests"}}
	// The port also heard an unidentified MAC. An access point without a device ID on
	// the unaffected branch isn't known to be that MAC.
	v.hears("core", "1", "other", "")
	o, err := whatIfVLANOff(v, offIn(20, port("core", "1")))
	if err != nil {
		t.Fatal(err)
	}
	wifi := o.say(nil).GetVlanOff().GetWifi()
	if len(wifi) != 1 || wifi[0].GetOn().GetMayAccessPoints() != 1 || wifi[0].GetOn().GetAccessPoints() != 0 {
		t.Fatalf("expected one possible loss and no definite loss, got %v", wifi)
	}
}

func TestVLANOffNinthServerKeepsService(t *testing.T) {
	t.Parallel()
	in := pullable("edge")
	in.plugIn(10, "edge", "9", twenty, 20)
	o, err := whatIfVLANOff(inVLAN(in, 20), offIn(20, node("edge")))
	if err != nil {
		t.Fatal(err)
	}
	needs := &vlanNeeds{}
	for _, x := range in.macs[:9] {
		needs.first = append(needs.first, neededDevice{id: x.device, services: []offered{offersDNS}})
	}
	r := o.say(needs)
	for _, g := range r.GetGroups() {
		for _, d := range g.GetList() {
			if d.GetDevice().GetId() == needs.first[8].id && slices.Contains(d.GetServices(), apiv1.WhatIfPulledResponse_Device_SERVICE_DNS) {
				return
			}
		}
	}
	t.Fatal("ninth DNS server missing from grouped services")
}

func TestVLANOffSplitFromEitherSite(t *testing.T) {
	t.Parallel()
	for _, ends := range [][2]string{{"a", "b"}, {"b", "a"}} {
		in := pullable("a", "b")
		in.devices[1].site = &apiv1.Named{Id: "remote", Name: "Remote"}
		in.router("a", twenty)
		in.router("b", twenty)
		in.trunk("a", "1", "b", "1", 10, 20)
		in.placeless = []pulledMAC{{device: "x", site: "remote", addresses: []spaceAddress{{"lan", netip.MustParseAddr("203.0.113.99")}}}}
		v := inVLAN(in, 20, own("a", twenty, "203.0.113.1"), own("b", twenty, "203.0.113.2"))
		o, err := whatIfVLANOff(v, offIn(20, between(ends[0], "1", ends[1], "1")))
		if err != nil {
			t.Fatal(err)
		}
		if !o.off.GetTwoParts() {
			t.Errorf("split missed from %s", ends[0])
		}
	}
}
