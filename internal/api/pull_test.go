package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

const officeNet, labNet = "192.0.2.0/24", "198.51.100.0/24"

// pullable are switches of one site, each of which says who's on its ports.
func pullable(ids ...string) *pullInput {
	in := &pullInput{
		mapInput: mapSwitches(ids...), states: map[place]portState{}, owners: map[string]pulledDevice{}, addresses: map[string][]spaceNet{},
		eyeDevices: map[string]bool{}, stacks: map[string]uint32{}, spaces: map[string]string{}, critical: map[string]bool{},
	}
	for _, id := range ids {
		in.spaces["d-"+id] = "lan"
	}
	for i := range in.devices {
		in.devices[i].learned = true
	}
	in.networks = []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}, {"lan", netip.MustParsePrefix(labNet)}}
	return in
}

// cable connects two switches, and both say so.
func (in *pullInput) cable(a, aPort, b, bPort string) {
	in.hears(a, aPort, "lldp", b, bPort, true)
	in.hears(b, bPort, "lldp", a, aPort, true)
}

// plugIn puts so many devices on a port, in a network and a VLAN.
func (in *pullInput) plugIn(n int, node, port, network string, vlan int) {
	for range n {
		id := fmt.Sprintf("pc%04d", len(in.owners))
		in.owners[id] = pulledDevice{name: id}
		in.also(id, node, port, network, vlan)
	}
}

// also puts a device on a port, with an address of its own.
func (in *pullInput) also(id, node, port, network string, vlan int) {
	ip := netip.MustParsePrefix(network).Addr()
	for range len(in.macs)%200 + 20 {
		ip = ip.Next()
	}
	in.macs = append(in.macs, pulledMAC{device: id, at: place{"d-" + node, port}, vlan: vlan, addresses: []spaceAddress{{"lan", ip}}})
}

// router makes a polled device the router of some networks, by its type.
func (in *pullInput) router(id string, networks ...string) {
	for i := range in.devices {
		if in.devices[i].id == id {
			in.devices[i].typ = "router"
		}
	}
	in.gets(id, networks...)
}

// gets gives a polled device an address in some networks.
func (in *pullInput) gets(id string, networks ...string) {
	for _, n := range networks {
		p := netip.MustParsePrefix(n)
		in.addresses["d-"+id] = append(in.addresses["d-"+id], spaceNet{"lan", netip.PrefixFrom(p.Addr().Next(), p.Bits())})
	}
}

// named is a gateway that an eye names, and that nobody polls.
func (in *pullInput) named(ip, node, port string) *namedGateway {
	g := namedGateway{spaceAddress: spaceAddress{"lan", netip.MustParseAddr(ip)}, name: "gw"}
	if node != "" {
		g.at = &pulledMAC{at: place{"d-" + node, port}}
	}
	in.gateways = append(in.gateways, g)
	return &in.gateways[len(in.gateways)-1]
}

func (in *pullInput) down(node, port string) {
	in.states[place{"d-" + node, port}] = portState{down: true}
}

// vlansOn says which VLANs are on a port.
func (in *pullInput) vlansOn(node, port string, vlans ...int) {
	s := portState{read: true, vlans: map[int]bool{}}
	for _, v := range vlans {
		s.vlans[v] = true
	}
	in.states[place{"d-" + node, port}] = s
}

func (in *pullInput) lag(node, lag string, ports ...string) {
	for _, p := range ports {
		in.ports = append(in.ports, mapPort{device: node, name: p, lag: lag})
	}
	in.ports = append(in.ports, mapPort{device: node, name: lag})
}

// outcomeOf writes an answer in short.
func outcomeOf(r *apiv1.WhatIfPulledResponse) string {
	var out []string
	add := func(n uint32, format string, args ...any) {
		if n > 0 {
			out = append(out, fmt.Sprintf(format, args...))
		}
	}
	least := ""
	if r.GetAtLeast() {
		least = "at least "
	}
	add(1, "%s%d lost", least, r.GetDevices())
	for _, g := range r.GetGateways() {
		add(g.GetLostBy(), "to %s", g.GetName())
	}
	var behind []string
	for _, m := range r.GetBehind() {
		if !m.GetPicked() {
			behind = append(behind, fmt.Sprintf("%s %d", m.GetName(), m.GetDevices()))
		}
	}
	add(asCount(len(behind)), "behind it %s", strings.Join(behind, ", "))
	add(r.GetQuiet(), "%d quiet", r.GetQuiet())
	add(r.GetOnlyRouterKnows(), "%d only a router knows", r.GetOnlyRouterKnows())
	for _, m := range r.GetBehind() {
		if m.GetCritical() {
			out = append(out, m.GetName()+" is critical")
		}
	}
	for _, m := range r.GetGoesBy() {
		out = append(out, "going by "+m.GetName())
	}
	add(r.GetStillHasRouter(), "%d with a router", r.GetStillHasRouter())
	add(r.GetAnotherWay(), "%d another way", r.GetAnotherWay())
	add(r.GetMaybeAnotherWay(), "%d maybe", r.GetMaybeAnotherWay())
	add(r.GetAnotherWayVlansUnknown(), "%d with unknown VLANs", r.GetAnotherWayVlansUnknown())
	for _, w := range r.GetWays() {
		way := fmt.Sprintf("through %s %s to %s", w.GetName(), or(w.GetPort(), "?"), w.GetTo())
		if w.GetWorkedOut() {
			way += " worked out"
		}
		if !w.GetVlansUnknown() {
			way += " with its VLANs"
		}
		out = append(out, way)
	}
	for _, v := range r.GetMissingVlans() {
		out = append(out, fmt.Sprintf("no VLAN %d on %s %s", v.GetVlan(), v.GetName(), v.GetPort()))
	}
	add(r.GetAnotherGateway(), "%d another gateway", r.GetAnotherGateway())
	add(r.GetAlsoOnAnotherSwitch(), "%d on another switch", r.GetAlsoOnAnotherSwitch())
	add(r.GetAlsoElsewhere(), "%d elsewhere too", r.GetAlsoElsewhere())
	for _, u := range r.GetUnknown() {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d %s %s", u.GetDevices(), strings.ToLower(strings.TrimPrefix(u.GetReason().String(), "REASON_")), u.GetNetwork())))
	}
	for _, e := range r.GetEyes() {
		s := e.GetName()
		if e.GetUnknown() {
			s += "?"
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s hears %s reads %s", s, strings.Join(e.GetNetworks(), " "), strings.Join(e.GetSwitches(), " "))))
	}
	if l := r.GetLag(); l != nil {
		out = append(out, fmt.Sprintf("LAG %d/%d/%d", l.GetCables(), l.GetUp(), l.GetLeft()))
	}
	add(r.GetStack(), "a stack of %d", r.GetStack())
	if r.GetGatewaySideUnknown() {
		out = append(out, "which side has the gateway?")
	}
	for i, site := range r.GetApart() {
		out = append(out, []string{"apart ", "and "}[min(i, 1)]+site.GetName())
	}
	if r.GetDown() {
		out = append(out, "down")
	}
	return strings.ReplaceAll(strings.Join(out, "; "), "Switch ", "")
}

func node(id string) *apiv1.WhatIfPulledRequest { return &apiv1.WhatIfPulledRequest{NodeId: "d-" + id} }
func port(id, port string) *apiv1.WhatIfPulledRequest {
	return &apiv1.WhatIfPulledRequest{NodeId: "d-" + id, Port: port}
}
func between(a, aPort, b, bPort string) *apiv1.WhatIfPulledRequest {
	return &apiv1.WhatIfPulledRequest{NodeId: "d-" + a, Port: aPort, OtherNodeId: "d-" + b, OtherPort: bPort}
}

// chain is a router, and two switches in a row behind it, with 2, 3 and 4 devices.
func chain(in *pullInput) {
	in.router("a", officeNet)
	in.cable("a", "1", "b", "1")
	in.cable("b", "2", "c", "1")
	in.plugIn(2, "a", "9", officeNet, 1)
	in.plugIn(3, "b", "9", officeNet, 1)
	in.plugIn(4, "c", "9", officeNet, 1)
}

func ring(in *pullInput) {
	chain(in)
	in.cable("c", "2", "a", "2")
}

func TestWhatIfPulled(t *testing.T) {
	t.Parallel()
	const mac = "00:00:5e:00:53:01"
	for _, tt := range []struct {
		what string
		make func(*pullInput)
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"a cable in a chain", chain, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"the port that it's in", chain, port("a", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"the port at its other end", chain, port("b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"a switch in a chain", chain, node("b"), "7 lost; to a; behind it c 4"},
		{"the last one", chain, node("c"), "4 lost; to a"},
		{"a port with devices", chain, port("b", "9"), "3 lost; to a"},
		{"a port that's down already", func(in *pullInput) { chain(in); in.down("a", "1") }, port("a", "1"), "0 lost; down"},

		// Everything in a ring has a way both around, so all of it depends on spanning tree.
		{"a cable in a ring", ring, between("a", "1", "b", "1"), "0 lost; 7 another way; 7 with unknown VLANs; through b 2 to c"},
		{"a switch in a ring", ring, node("b"), "3 lost; to a; 4 another way; 4 with unknown VLANs"},
		{"a ring that's open already", func(in *pullInput) { ring(in); in.down("c", "2") }, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"a ring that's switched off at the other end", func(in *pullInput) { ring(in); in.down("a", "2") }, node("b"), "7 lost; to a; behind it c 4"},
		{"something beside a ring", func(in *pullInput) {
			ring(in)
			in.cable("a", "3", "d", "1")
			in.plugIn(5, "d", "9", officeNet, 1)
		}, between("a", "1", "b", "1"), "0 lost; 7 another way; 7 with unknown VLANs; through b 2 to c"},

		{"a second way that has the VLAN", func(in *pullInput) {
			ring(in)
			for _, p := range []string{"b 2", "c 1", "c 2", "a 2"} {
				in.vlansOn(p[:1], p[2:], 1)
			}
		}, between("a", "1", "b", "1"), "0 lost; 7 another way; through b 2 to c with its VLANs"},
		// The next cable lists it, and the one after that says nothing.
		{"a second way of which only the first cable says its VLANs", func(in *pullInput) {
			ring(in)
			in.vlansOn("b", "2", 1)
			in.vlansOn("c", "1", 1)
		}, between("a", "1", "b", "1"), "0 lost; 7 another way; 7 with unknown VLANs; through b 2 to c with its VLANs"},
		{"in two VLANs, of which the wrong one has a way left", func(in *pullInput) {
			inTwoVLANs(in)
		}, between("a", "1", "b", "1"), "0 lost; through b 2 to c with its VLANs; no VLAN 10 on b 2; 1 which_vlan 192.0.2.0/24"},
		{"in two VLANs, and it's known which is the network's", func(in *pullInput) {
			inTwoVLANs(in)
			in.plugIn(2, "a", "9", officeNet, 10)
		}, between("a", "1", "b", "1"), "1 lost; to a; behind it b 1; no VLAN 10 on b 2"},
		{"a second way without the VLAN", func(in *pullInput) { ring(in); in.vlansOn("c", "2", 20, 30) }, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3; no VLAN 1 on c 2"},
		{"a second way with only some VLANs", func(in *pullInput) {
			ring(in)
			in.vlansOn("c", "2", 1)
			in.plugIn(6, "b", "8", officeNet, 20)
		}, between("a", "1", "b", "1"), "6 lost; to a; behind it b 6; 7 another way; 7 with unknown VLANs; through b 2 to c; no VLAN 20 on c 2"},
		{"a VLAN that a switch doesn't list, and has somebody in", func(in *pullInput) { chain(in); in.vlansOn("b", "9", 7) }, node("b"), "7 lost; to a; behind it c 4"},

		{"one cable of a LAG with two up", func(in *pullInput) { lagged(in) }, port("a", "1"), "0 lost; LAG 2/2/1"},
		{"one cable of a LAG with one up", func(in *pullInput) { lagged(in); in.down("a", "2") }, port("a", "1"), "3 lost; to a; behind it b 3; LAG 2/1/0"},
		{"one cable of a LAG of which the other one is down at the far end", func(in *pullInput) { lagged(in); in.down("b", "x2") }, port("a", "1"), "3 lost; to a; behind it b 3; LAG 2/1/0"},
		{"the one of a LAG that's down", func(in *pullInput) { lagged(in); in.down("a", "2") }, port("a", "2"), "0 lost; LAG 2/1/1; down"},
		{"all of a LAG", func(in *pullInput) { lagged(in) }, port("a", "lag1"), "3 lost; to a; behind it b 3; LAG 2/2/0"},
		{"a cable that's a LAG", func(in *pullInput) { lagged(in) }, between("a", "lag1", "b", "po1"), "3 lost; to a; behind it b 3; LAG 2/2/0"},
		{"one cable of a LAG to a server", func(in *pullInput) {
			in.router("a", officeNet)
			in.lag("a", "lag1", "1", "2")
			in.plugIn(1, "a", "lag1", officeNet, 1)
		}, port("a", "2"), "0 lost; LAG 2/2/1"},

		{"a LAG to two switches that has only one cable left", func(in *pullInput) {
			in.router("a", officeNet)
			in.cable("a", "9", "b", "9")
			in.lag("c", "po1", "x1", "x2")
			in.cable("a", "1", "c", "x1")
			in.cable("b", "1", "c", "x2")
			in.down("c", "x1")
			in.plugIn(3, "c", "9", officeNet, 1)
		}, node("b"), "3 lost; to a; behind it c 3"},

		{"two gateways, and a way to the other one that's only guessed", func(in *pullInput) {
			in.router("a", officeNet)
			in.router("b", officeNet)
			in.cable("c", "1", "a", "1")
			in.carry("c", "2", "b")
			in.carry("b", "1", "c")
			in.plugIn(3, "c", "9", officeNet, 1)
		}, port("c", "1"), "0 lost; 3 another gateway"},
		{"one of two routers", func(in *pullInput) { twoRouters(in) }, node("a"), "0 lost; 3 another gateway"},
		{"the way to both routers", func(in *pullInput) { twoRouters(in) }, node("c"), "3 lost; to a; to b"},
		{"a router that an eye names, and another one", func(in *pullInput) {
			twoRouters(in)
			in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, node: "d-a"}}
		}, node("a"), "0 lost; behind it b 0, c 0; 3 another_router 192.0.2.0/24"},
		{"a virtual gateway", func(in *pullInput) { twoRouters(in); in.named("192.0.2.254", "", "").virtual = true }, node("a"), "0 lost; 3 another gateway"},
		{"the router itself", func(in *pullInput) { chain(in); in.gets("a", labNet); in.plugIn(5, "c", "8", labNet, 2) }, node("a"), "14 lost; to a; behind it c 9, b 3"},

		// It would still have a way to itself, and so would everybody behind it.
		{"a switch with an address in the network", func(in *pullInput) { chain(in); in.gets("b", officeNet); in.gets("c", officeNet) }, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"a switch with one that says that it routes too", func(in *pullInput) {
			chain(in)
			in.gets("c", officeNet)
			in.talkers[2].capabilities = []string{"bridge", "router"}
			in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, node: "d-a"}}
		}, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3; 7 with a router"},

		// Many switches could route, and have one address to manage them by. Then nobody knows the gateway.
		{"a switch that says that it routes, and nobody names a gateway", func(in *pullInput) {
			chain(in)
			in.devices[0].typ, in.addresses = "", map[string][]spaceNet{}
			in.gets("b", officeNet)
			in.talkers[0].capabilities = []string{"bridge", "router"}
		}, between("a", "1", "b", "1"), "2 lost; behind it a 2; which side has the gateway?"},
		{"the same with an IPv6 address too", func(in *pullInput) {
			chain(in)
			in.devices[0].typ, in.addresses = "", map[string][]spaceNet{}
			in.gets("b", officeNet, "2001:db8::/64")
			in.talkers[0].capabilities = []string{"bridge", "router"}
		}, between("a", "1", "b", "1"), "2 lost; behind it a 2; which side has the gateway?"},
		{"a switch that routes between networks, and nobody names a gateway", func(in *pullInput) {
			chain(in)
			in.devices[0].typ, in.addresses = "", map[string][]spaceNet{}
			in.gets("a", officeNet, labNet)
			in.talkers[1].capabilities = []string{"bridge", "router"}
		}, between("a", "1", "b", "1"), "2 lost; behind it a 2; which side has the gateway?"},
		{"a router isn't a way through", func(in *pullInput) {
			chain(in)
			in.router("d")
			in.cable("d", "1", "a", "5")
			in.cable("d", "2", "b", "5")
		}, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"nor is an eye", func(in *pullInput) {
			chain(in)
			in.devices = append(in.devices, mapDevice{id: "x", eye: true, name: "eye-x", site: in.site})
			for _, at := range []string{"a", "b"} {
				in.hears("x", "eth-"+at, "lldp", at, "7", true).by.Eye = &apiv1.Named{Id: "x"}
			}
			in.eyes = []pulledEye{{id: "x", name: "eye-x", hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
		}, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"somebody behind a router that's no gateway of theirs", func(in *pullInput) {
			chain(in)
			in.router("d")
			in.devices[3].learned = false
			in.cable("d", "1", "c", "5")
			in.plugIn(2, "c", "5", officeNet, 1)
		}, node("d"), "at least 2 lost; to a"},
		{"the port of a router that somebody else is behind", func(in *pullInput) { beyondRouter(in) }, port("a", "5"), "7 lost; to d; behind it b 5, a 2"},
		{"the cable in it", func(in *pullInput) { beyondRouter(in) }, between("a", "5", "d", "1"), "7 lost; to d; behind it b 5, a 2"},
		{"the router's own end of it", func(in *pullInput) { beyondRouter(in) }, port("d", "1"), "7 lost; to d; behind it b 5, a 2"},
		{"that router", func(in *pullInput) { beyondRouter(in) }, node("d"), "at least 10 lost; to d; behind it b 5, a 2"},
		{"a gateway of another network behind it", func(in *pullInput) {
			chain(in)
			in.router("d", labNet)
			in.cable("d", "1", "b", "5")
			in.stranger("b", "6", "lldp", mac, "7", "sw-lab", "bridge")
			in.eyes = []pulledEye{{id: "x", name: "eye-x", at: []pulledMAC{{at: place{"d-c", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}, {"lan", netip.MustParsePrefix("203.0.113.0/24")}}}}
		}, between("a", "1", "b", "1"), "at least 7 lost; to a; behind it c 4, b 3, d 0, sw-lab 0; eye-x hears 192.0.2.0/24 203.0.113.0/24 reads"},
		{"a gateway of a network that the eye doesn't hear", func(in *pullInput) {
			chain(in)
			in.router("d", labNet)
			in.cable("d", "1", "b", "5")
			in.eyes = []pulledEye{{id: "x", name: "eye-x", at: []pulledMAC{{at: place{"d-c", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
		}, port("b", "5"), "0 lost; behind it d 0"},

		{"a gateway that isn't polled", func(in *pullInput) {
			in.cable("a", "1", "b", "1")
			in.named("192.0.2.1", "a", "5")
			in.plugIn(3, "b", "9", officeNet, 1)
		}, node("a"), "3 lost; to gw; behind it b 3"},
		{"the port of a gateway that isn't polled", func(in *pullInput) {
			in.cable("a", "1", "b", "1")
			in.named("192.0.2.1", "a", "5")
			in.plugIn(3, "b", "9", officeNet, 1)
			in.plugIn(2, "a", "5", officeNet, 1)
		}, port("a", "5"), "3 lost; to gw; behind it b 3, a 0"},
		{"a gateway whose place nobody knows", func(in *pullInput) {
			in.cable("a", "1", "b", "1")
			in.named("192.0.2.1", "", "")
			in.plugIn(3, "b", "9", officeNet, 1)
		}, node("a"), "0 lost"},
		{"no gateway", func(in *pullInput) { chain(in); in.plugIn(6, "b", "7", labNet, 2) }, node("b"), "13 lost; to a; behind it c 4"},
		{"no address", func(in *pullInput) {
			chain(in)
			in.macs[3].addresses, in.macs[3].vlan = nil, 0
		}, node("b"), "7 lost; to a; behind it c 4"},
		{"no address, in a VLAN where all others are in one network", func(in *pullInput) { chain(in); in.macs[3].addresses = nil }, node("b"), "7 lost; to a; behind it c 4"},
		{"no address, in a VLAN with two networks", func(in *pullInput) {
			chain(in)
			in.macs[3].addresses = nil
			in.plugIn(1, "a", "9", labNet, 1)
		}, node("b"), "7 lost; to a; behind it c 4"},

		// Whoever hangs on it has the others on the same port, so there's no cable on the map at all.
		{"somebody quiet", func(in *pullInput) { chain(in); in.macs[2].quiet = true }, port("b", "9"), "3 lost; to a; 1 quiet"},
		{"somebody quiet that only a router still has", func(in *pullInput) { chain(in); in.macs[2].quiet, in.macs[2].cached = true, true }, port("b", "9"), "at least 2 lost; to a; 1 only a router knows"},
		{"the same, and another of its ports is there", func(in *pullInput) {
			chain(in)
			in.macs[2].quiet, in.macs[2].cached = true, true
			in.also("pc0002", "c", "8", officeNet, 1)
		}, node("b"), "7 lost; to a; behind it c 5"},
		{"the same somewhere else", func(in *pullInput) { chain(in); in.macs[2].quiet, in.macs[2].cached = true, true }, port("c", "9"), "4 lost; to a"},
		{"somebody whose place nobody knows", func(in *pullInput) {
			chain(in)
			in.placeless = []pulledMAC{{device: "phone", addresses: in.macs[0].addresses}, {device: "far", addresses: []spaceAddress{{"lan", netip.MustParseAddr("198.51.100.9")}}}}
		}, port("b", "9"), "3 lost; to a; 2 no_place"},
		{"a switch that only somebody without a place could be on", func(in *pullInput) { onlyPlaceless(in) }, between("a", "1", "b", "1"), "0 lost; behind it b 0; 1 no_place"},
		{"that switch itself", func(in *pullInput) { onlyPlaceless(in) }, node("b"), "0 lost; 1 no_place"},
		{"a port that nobody is known to be on", func(in *pullInput) { onlyPlaceless(in); in.lag("b", "7") }, port("b", "7"), "0 lost; 1 no_place"},
		{"a port that nobody can be on", func(in *pullInput) { onlyPlaceless(in); in.lag("b", "7"); in.down("b", "7") }, port("b", "7"), "0 lost; down"},
		{"somebody without a place in a network without a known gateway", func(in *pullInput) {
			onlyPlaceless(in)
			in.placeless[0].addresses[0].ip = netip.MustParseAddr("198.51.100.77")
		}, node("d"), "0 lost; 1 no_place"},
		{"the same address in another space", func(in *pullInput) {
			onlyPlaceless(in)
			in.networks = append(in.networks, spaceNet{"dmz", netip.MustParsePrefix(officeNet)})
			in.placeless[0].addresses[0].space = "dmz"
			in.gateways = []namedGateway{{spaceAddress: spaceAddress{"dmz", netip.MustParseAddr("192.0.2.1")}, name: "gw", at: &pulledMAC{at: place{"d-d", "1"}}}}
			in.plugIn(1, "b", "9", officeNet, 1)
		}, between("a", "1", "b", "1"), "1 lost; to a; behind it b 1"},
		{"the same with nobody cut off", func(in *pullInput) {
			ring(in)
			in.placeless = []pulledMAC{{device: "phone", addresses: in.macs[0].addresses}}
		}, between("a", "1", "b", "1"), "0 lost; 7 another way; 7 with unknown VLANs; through b 2 to c"},
		{"the same VLAN at another site", func(in *pullInput) {
			chain(in)
			in.devices[2].site = &apiv1.Named{Id: "annex"}
			for i := range in.macs {
				if in.macs[i].at.node == "d-c" {
					in.macs[i].addresses = nil
				}
			}
		}, node("b"), "7 lost; to a; behind it c 4"},

		{"a silent switch in the middle", func(in *pullInput) {
			in.router("a", officeNet)
			for _, id := range []string{"a", "b", "c"} {
				for _, o := range []string{"a", "b", "c"} {
					if o != id {
						in.carry(id, "1", o)
					}
				}
				in.plugIn(3, id, "9", officeNet, 1)
			}
		}, node("a"), "3 lost; to a"},
		{"a switch that nobody reads", func(in *pullInput) {
			chain(in)
			in.stranger("c", "5", "lldp", mac, "7", "sw-lab", "bridge")
			in.plugIn(12, "c", "5", officeNet, 1)
		}, port("c", "5"), "at least 12 lost; to a; behind it sw-lab 12"},
		{"one that has stopped answering", func(in *pullInput) { chain(in); in.devices[2].stale = true }, node("b"), "at least 7 lost; to a; behind it c 4"},
		{"a cable to one in a ring that doesn't say who's on it", func(in *pullInput) { quietRing(in) }, between("a", "2", "c", "2"), "0 lost; 3 another way; 3 with unknown VLANs"},
		{"the same cable from the other end", func(in *pullInput) { quietRing(in) }, between("c", "2", "a", "2"), "0 lost; 3 another way; 3 with unknown VLANs"},
		{"a cable to a gateway", func(in *pullInput) { chain(in); in.devices[0].learned = false }, between("b", "1", "a", "1"), "7 lost; to a; behind it c 4, b 3"},
		{"a gateway that was down already", func(in *pullInput) {
			in.cable("a", "1", "b", "1")
			in.named("192.0.2.1", "a", "5").virtual = true
			in.down("a", "5")
			in.placeless = []pulledMAC{{device: "tablet", addresses: []spaceAddress{{"lan", netip.MustParseAddr("192.0.2.77")}}}}
		}, node("d"), "0 lost; 1 no_place"},
		{"a port of one that has stopped answering", func(in *pullInput) { chain(in); in.devices[2].stale = true }, port("c", "9"), "at least 4 lost; to a; going by c"},
		{"a port of one that doesn't say who's on it", func(in *pullInput) { chain(in); in.devices[2].learned = false; in.macs = in.macs[:5]; in.lag("c", "9") }, port("c", "9"), "at least 0 lost; going by c"},
		{"an access point that nobody is heard behind", func(in *pullInput) {
			chain(in)
			in.stranger("b", "5", "lldp", mac, "1", "ap", "bridge", "wlan_access_point")
		}, port("b", "5"), "0 lost; behind it ap 0"},
		{"a server that says it's a bridge, and the way that's left lacks its VLAN", func(in *pullInput) {
			ring(in)
			in.vlansOn("c", "2", 1)
			host := in.stranger("b", "5", "lldp", mac, "1", "vm-host", "bridge")
			in.inventory = map[mapMAC]*apiv1.Named{{"", host.mac.String()}: {Id: "host"}}
			in.also("host", "b", "5", officeNet, 20)
			in.critical["host"] = true
		}, between("a", "1", "b", "1"), "at least 0 lost; behind it vm-host 0; vm-host is critical; 7 another way; 7 with unknown VLANs; through b 2 to c; no VLAN 20 on c 2"},
		{"an access point", func(in *pullInput) {
			chain(in)
			in.stranger("c", "5", "lldp", mac, "1", "ap", "bridge", "wlan_access_point")
			in.plugIn(6, "c", "5", officeNet, 1)
		}, port("c", "5"), "6 lost; to a; behind it ap 6"},
		{"one of two on a port", func(in *pullInput) {
			chain(in)
			in.stranger("c", "5", "lldp", mac, "1", "ap", "bridge", "wlan_access_point")
			in.stranger("c", "5", "lldp", "00:00:5e:00:53:02", "1", "ap2", "bridge", "wlan_access_point")
			in.plugIn(6, "c", "5", officeNet, 1)
		}, &apiv1.WhatIfPulledRequest{NodeId: "ap"}, "0 lost; 6 behind_which 192.0.2.0/24"},

		{"a stack", func(in *pullInput) { chain(in); in.stacks["d-b"] = 3 }, node("b"), "7 lost; to a; behind it c 4; a stack of 3"},
		{"a port of a stack", func(in *pullInput) { chain(in); in.stacks["d-b"] = 3 }, port("b", "9"), "3 lost; to a"},

		{"a server on two switches", func(in *pullInput) { mlagged(in, true) }, node("b"), "2 lost; to a; 2 another way; 2 with unknown VLANs"},
		{"its port on one of them", func(in *pullInput) { mlagged(in, true) }, port("b", "lag7"), "0 lost; 1 on another switch"},
		{"the way to both of them", func(in *pullInput) { mlagged(in, true) }, node("a"), "4 lost; to a; behind it b 3, c 1"},
		{"a server on two switches, of which one isn't known", func(in *pullInput) { mlagged(in, false) }, node("b"), "2 lost; to a; 1 other_switch 192.0.2.0/24"},

		{"a server on two switches, of which one has no way", func(in *pullInput) {
			mlagged(in, true)
			in.states[place{"d-c", "lag9"}] = portState{mlag: 7, down: true}
		}, node("b"), "3 lost; to a; 1 another way; 1 with unknown VLANs"},
		{"a server on two switches, of which the other one depends on another way", func(in *pullInput) {
			mlagged(in, true)
			in.macs = slices.DeleteFunc(in.macs, func(x pulledMAC) bool { return x.at.node == "d-c" })
			in.router("d", officeNet)
			in.cable("d", "1", "b", "2")
		}, between("a", "1", "b", "1"), "0 lost; 3 another way; 3 with unknown VLANs; through b 2 to d"},
		{"a server on two switches, and the way from one of them", func(in *pullInput) {
			mlagged(in, true)
			in.macs = in.macs[3:]
		}, node("b"), "0 lost; 1 another way; 1 with unknown VLANs"},
		{"a server on two switches, of which one isn't known, and the router", func(in *pullInput) { mlagged(in, false) }, node("a"), "4 lost; to a; behind it b 3, c 1"},

		{"a cable that only one end reports", func(in *pullInput) {
			in.router("a", officeNet)
			in.hears("b", "1", "lldp", "a", "1", true)
			in.plugIn(3, "b", "9", officeNet, 1)
		}, port("a", "1"), "3 lost; to a; behind it b 3"},
		{"a cable that was there before", func(in *pullInput) {
			ring(in)
			in.talkers[4].current, in.talkers[5].current = false, false
		}, between("a", "1", "b", "1"), "7 lost; to a; behind it c 4, b 3"},

		// It's the only way that c ever had, so nothing changes for it.
		{"a link from the tables elsewhere", func(in *pullInput) {
			workedOut(in)
			in.cable("a", "3", "d", "1")
			in.plugIn(1, "d", "9", officeNet, 1)
		}, node("d"), "1 lost; to a"},
		{"a link from the tables that's the only one", func(in *pullInput) { workedOut(in) }, node("a"), "3 lost; to a; behind it c 3"},
		{"a way around that's only in the tables", func(in *pullInput) {
			chain(in)
			in.carry("c", "2", "a")
			in.carry("a", "2", "c")
		}, between("a", "1", "b", "1"), "0 lost; 7 maybe; 7 with unknown VLANs; through b 2 to c"},

		{"a device on two ports", func(in *pullInput) { chain(in); in.also("pc0000", "c", "8", officeNet, 1) }, node("c"), "4 lost; to a; 1 elsewhere too"},
		{"a device that was on another port before", func(in *pullInput) {
			chain(in)
			in.also("pc0000", "c", "8", officeNet, 1)
			in.macs[0].quiet = true
		}, node("c"), "5 lost; to a"},
		{"a device whose other port depends on another way", func(in *pullInput) {
			ring(in)
			in.also("pc0002", "c", "8", officeNet, 1)
		}, port("b", "9"), "2 lost; to a; 1 elsewhere too"},
		{"a device whose other port may not have a way left", func(in *pullInput) {
			in.router("a", officeNet)
			in.cable("a", "1", "b", "1")
			in.cable("a", "2", "c", "1")
			in.cable("b", "2", "c", "2")
			in.plugIn(1, "b", "9", officeNet, 1)
			in.also("pc0000", "c", "9", officeNet, 1)
		}, node("b"), "0 lost; 1 another way; 1 with unknown VLANs"},
		{"a device on two ports, of which one has another gateway left", func(in *pullInput) {
			twoRouters(in)
			in.also("pc0000", "a", "8", officeNet, 1)
			in.cable("a", "7", "d", "1")
			in.also("pc0000", "d", "8", officeNet, 1)
		}, node("a"), "0 lost; behind it d 0; 3 another gateway"},
		{"somebody quiet on a port that's down", func(in *pullInput) { chain(in); in.macs[2].quiet = true; in.macs = in.macs[:3]; in.down("b", "9") }, node("d"), "0 lost; 1 no_place"},
		{"the same, and its network is cut off", func(in *pullInput) { chain(in); in.macs[2].quiet = true; in.macs = in.macs[:3]; in.down("b", "9") }, between("a", "1", "b", "1"), "0 lost; behind it b 0, c 0; 1 no_place"},
		{"a device on two ports that both go", func(in *pullInput) { chain(in); in.also("pc0002", "c", "8", officeNet, 1) }, node("b"), "7 lost; to a; behind it c 4"},
		{"a device in two networks on one port", func(in *pullInput) {
			chain(in)
			in.router("d", labNet)
			in.cable("d", "1", "b", "5")
			in.macs[2].addresses = append(in.macs[2].addresses, spaceAddress{"lan", netip.MustParseAddr("198.51.100.9")})
		}, between("a", "1", "b", "1"), "6 lost; to a; behind it c 4, b 2, d 0; 1 elsewhere too"},
		{"a device in two VLANs", func(in *pullInput) {
			chain(in)
			in.vlansOn("a", "1", 1)
			x := in.macs[2]
			x.vlan = 30
			in.macs = append(in.macs, x)
		}, node("b"), "7 lost; to a; behind it c 4"},

		{"an eye", func(in *pullInput) {
			chain(in)
			in.eyes = []pulledEye{
				{id: "x", name: "eye-x", at: []pulledMAC{{at: place{"d-c", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}, {"lan", netip.MustParsePrefix(labNet)}}, reads: []string{"sw"}},
				{id: "y", name: "eye-y", at: []pulledMAC{{at: place{"d-a", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}},
				{id: "z", name: "eye-z"},
			}
			in.also("eye-pc", "c", "7", officeNet, 1)
			in.eyeDevices["eye-pc"] = true
		}, node("b"), "7 lost; to a; behind it c 4; eye-x hears 198.51.100.0/24 reads sw; eye-z? hears  reads"},
		{"an eye that hears a switch", func(in *pullInput) {
			chain(in)
			in.devices = append(in.devices, mapDevice{id: "x", eye: true, name: "eye-x", site: in.site})
			e := in.hears("x", "eth0", "lldp", "c", "7", true)
			e.by.Eye = &apiv1.Named{Id: "x"}
			in.eyes = []pulledEye{{id: "x", name: "eye-x", hears: []spaceNet{{"lan", netip.MustParsePrefix(officeNet)}}}}
		}, port("c", "7"), "0 lost; eye-x hears 192.0.2.0/24 reads"},
		{"1,500 devices", func(in *pullInput) {
			chain(in)
			for i := range 30 {
				in.plugIn(50, "c", fmt.Sprint("1/", i), officeNet, 1)
			}
		}, between("b", "2", "c", "1"), "1504 lost; to a; behind it c 1504"},
	} {
		in := pullable("a", "b", "c", "d")
		tt.make(in)
		got, err := whatIfPulled(in, tt.pull)
		if tt.pull.GetNodeId() == "ap" { // its ID isn't known before it's on the map
			for id, n := range wireMap(in.mapInput).nodes {
				if n.GetName() == "ap" {
					got, err = whatIfPulled(in, &apiv1.WhatIfPulledRequest{NodeId: id})
				}
			}
		}
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		if s := outcomeOf(got); s != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.what, s, tt.want)
		}
		listed := uint32(0)
		may := uint32(0)
		for _, g := range got.GetGroups() {
			if n := asCount(len(g.GetList())) + g.GetMore(); g.GetMay() {
				may += n
			} else {
				listed += n
			}
		}
		for _, u := range got.GetUnknown() {
			if u.GetReason() != apiv1.WhatIfPulledResponse_Unknown_REASON_NO_PLACE {
				may -= u.GetDevices()
			}
		}
		if may != 0 {
			t.Errorf("%s: %d more may be cut off than are listed", tt.what, -may)
		}
		if listed != got.GetDevices() {
			t.Errorf("%s: %d are listed, and %d counted", tt.what, listed, got.GetDevices())
		}
	}
}

// quietRing is a ring in which nobody is known to be on c, which doesn't say who is.
func quietRing(in *pullInput) {
	ring(in)
	in.devices[2].learned = false
	in.macs = in.macs[:5]
}

// onlyPlaceless is a router and a switch. One device has an address, and nobody knows where it is.
func onlyPlaceless(in *pullInput) {
	in.router("a", officeNet)
	in.cable("a", "1", "b", "1")
	in.placeless = []pulledMAC{{device: "tablet", addresses: []spaceAddress{{"lan", netip.MustParseAddr("192.0.2.77")}}}}
}

// beyondRouter is a router that doesn't say who's on it, with 3 devices beyond it, and two switches with 2 and 5.
func beyondRouter(in *pullInput) {
	in.router("d", officeNet)
	in.devices[3].learned = false
	in.cable("a", "5", "d", "1")
	in.cable("a", "1", "b", "1")
	in.plugIn(3, "a", "5", officeNet, 1)
	in.plugIn(2, "a", "9", officeNet, 1)
	in.plugIn(5, "b", "9", officeNet, 1)
}

// inTwoVLANs is a device on b that's heard in the VLANs 10 and 20. The direct cable to the router has both, and the
// way around only 20.
func inTwoVLANs(in *pullInput) {
	in.router("a", officeNet)
	in.cable("a", "1", "b", "1")
	in.cable("b", "2", "c", "1")
	in.cable("c", "2", "a", "2")
	for _, p := range []string{"b 2", "c 1", "c 2", "a 2"} {
		in.vlansOn(p[:1], p[2:], 20)
	}
	in.plugIn(1, "b", "9", officeNet, 10)
	x := in.macs[0]
	x.vlan = 20
	in.macs = append(in.macs, x)
}

// lagged is a router and a switch with a LAG of two cables between them.
func lagged(in *pullInput) {
	in.router("a", officeNet)
	in.lag("a", "lag1", "1", "2")
	in.lag("b", "po1", "x1", "x2")
	in.cable("a", "1", "b", "x1")
	in.cable("a", "2", "b", "x2")
	in.plugIn(3, "b", "9", officeNet, 1)
}

func twoRouters(in *pullInput) {
	in.router("a", officeNet)
	in.router("b", officeNet)
	in.cable("a", "1", "c", "1")
	in.cable("b", "1", "c", "2")
	in.plugIn(3, "c", "9", officeNet, 1)
}

// mlagged is a server that's plugged into b and c with one LAG, with more devices on b, and one on c.
func mlagged(in *pullInput, linked bool) {
	in.router("a", officeNet)
	in.cable("a", "1", "b", "1")
	in.cable("a", "2", "c", "1")
	in.plugIn(2, "b", "9", officeNet, 1)
	in.plugIn(1, "c", "9", officeNet, 1)
	in.plugIn(1, "b", "lag7", officeNet, 1)
	in.states[place{"d-b", "lag7"}] = portState{mlag: 7}
	if linked {
		in.cable("b", "48", "c", "48")
		in.states[place{"d-c", "lag9"}] = portState{mlag: 7}
	}
}

// workedOut is a switch that's only known to be on a router from where their addresses are.
func workedOut(in *pullInput) {
	in.router("a", officeNet)
	in.carry("c", "1", "a")
	in.carry("a", "2", "c")
	in.plugIn(3, "c", "9", officeNet, 1)
}

// What's listed: the critical ones first, then those that are known, and a query only where it finds nobody else.
func TestWhatIfPulledList(t *testing.T) {
	t.Parallel()
	in := pullable("a", "b", "c", "d")
	chain(in)
	in.owners["pc0008"] = pulledDevice{name: "door", critical: true}
	in.owners["pc0006"] = pulledDevice{name: "printer", known: true}
	in.plugIn(2, "b", "8", labNet, 9)
	in.router("d", labNet)
	in.cable("d", "1", "b", "5")
	got, err := whatIfPulled(in, between("a", "1", "b", "1"))
	if err != nil {
		t.Fatal(err)
	}
	if got.GetCritical() != 1 || got.GetKnown() != 1 || len(got.GetGroups()) != 2 {
		t.Fatalf("got %v", got)
	}
	c, b := got.GetGroups()[0], got.GetGroups()[1]
	var names []string
	for _, d := range c.GetList() {
		names = append(names, d.GetDevice().GetName())
	}
	if want := []string{"door", "printer", "pc0005", "pc0007"}; !slices.Equal(names, want) {
		t.Errorf("the list is %v, want %v", names, want)
	}
	if c.GetQuery() != "switch:c-dev" || !strings.Contains(b.GetQuery(), "switch.port") || parseSaved(b.GetQuery()).Err() != nil {
		t.Errorf("the queries are %q and %q", c.GetQuery(), b.GetQuery())
	}
	in.plugIn(1, "b", "9", labNet, 9) // this one stays
	if got, err = whatIfPulled(in, between("a", "1", "b", "1")); err != nil || got.GetGroups()[1].GetQuery() != "" || got.GetGroups()[1].GetDevices() != 3 {
		t.Errorf("with somebody else on the port: %v, %v", got, err)
	}
	for _, req := range []*apiv1.WhatIfPulledRequest{node("x"), port("a", "none"), between("a", "1", "c", "1"), {}} {
		if _, err := whatIfPulled(in, req); err == nil {
			t.Errorf("%v isn't there, and there's an answer", req)
		}
	}
}

// A large site with a ring of many switches and many VLANs has to be worked out while somebody waits. That goes by the
// points that are looked at, and not by the clock: with more devices on the same switches, there are no more of them, and
// with twice as many switches, about twice as many.
func TestWhatIfPulledLarge(t *testing.T) {
	t.Parallel()
	const vlans = 40
	steps := func(switches, devices int, pull func(ids []string) *apiv1.WhatIfPulledRequest, lost int) int {
		t.Helper()
		var ids []string
		for i := range switches {
			ids = append(ids, fmt.Sprintf("s%03d", i))
		}
		in := pullable(ids...)
		in.router(ids[0], officeNet)
		for i, id := range ids {
			in.cable(id, "1", ids[(i+1)%switches], "2")
			for j := range devices {
				in.plugIn(1, id, fmt.Sprint("9/", j), officeNet, 1+(i+j)%vlans)
			}
		}
		p := newPuller(in)
		got, err := p.answer(pull(ids))
		if err != nil {
			t.Fatal(err)
		}
		// All but those on the router's own ports depend on the ring.
		if want := devices*(switches-1) - lost; int(got.GetDevices()) != lost || int(got.GetAnotherWay()) != want {
			t.Errorf("with %d switches and %d devices on each: %s, want %d lost and %d another way", switches, devices, outcomeOf(got), lost, want)
		}
		return p.steps
	}
	for _, tt := range []struct {
		what string
		pull func(ids []string) *apiv1.WhatIfPulledRequest
		lost int // switches
	}{
		{"a cable", func(ids []string) *apiv1.WhatIfPulledRequest { return between(ids[0], "1", ids[1], "2") }, 0},
		{"a switch", func(ids []string) *apiv1.WhatIfPulledRequest { return node(ids[7]) }, 1},
	} {
		few := steps(60, 40, tt.pull, 40*tt.lost)
		if many := steps(60, 160, tt.pull, 160*tt.lost); many != few {
			t.Errorf("%s: with 40 devices on each of 60 switches, it looks at %d points, and with 160 at %d", tt.what, few, many)
		}
		twice := steps(120, 40, tt.pull, 40*tt.lost)
		if twice > 5*few/2 {
			t.Errorf("%s: with 60 switches, it looks at %d points, and with 120 at %d", tt.what, few, twice)
		}
		t.Logf("%s: %d points, and with twice as many switches %d", tt.what, few, twice)
	}
}

// The eye at the lab also has a connection at the core. Losing the lab link
// doesn't cut the eye off, but can leave the lab without coverage.
func TestWhatIfPulledEyeCoverage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		other *pulledEye
		want  bool
	}{
		{"only one hears the lab", nil, true},
		{"another eye at the core", &pulledEye{id: "y", at: []pulledMAC{{at: place{"d-a", "8"}}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(labNet)}}}, false},
		{"another eye is down", &pulledEye{id: "y", off: true, at: []pulledMAC{{at: place{"d-a", "8"}}}, hears: []spaceNet{{"lan", netip.MustParsePrefix(labNet)}}}, true},
		{"same prefix in another space", &pulledEye{id: "y", at: []pulledMAC{{at: place{"d-a", "8"}}}, hears: []spaceNet{{"elsewhere", netip.MustParsePrefix(labNet)}}}, true},
	} {
		in := pullable("a", "b")
		in.router("a", officeNet, labNet)
		in.cable("a", "1", "b", "1")
		in.eyes = []pulledEye{{id: "x", name: "east", hears: in.networks, reads: []string{"sw-1"}, at: []pulledMAC{
			{at: place{"d-a", "7"}, vlan: 10, addresses: []spaceAddress{{"lan", netip.MustParseAddr("192.0.2.10")}}},
			{at: place{"d-b", "7"}, vlan: 20, addresses: []spaceAddress{{"lan", netip.MustParseAddr("198.51.100.10")}}},
		}}}
		if tt.other != nil {
			in.eyes = append(in.eyes, *tt.other)
		}
		got, err := whatIfPulled(in, between("a", "1", "b", "1"))
		if err != nil {
			t.Fatal(err)
		}
		eyes := got.GetEyes()
		if !tt.want {
			if len(eyes) != 0 {
				t.Errorf("%s: unexpected warning %v", tt.name, eyes)
			}
			continue
		}
		if len(eyes) != 1 || !eyes[0].GetOnlyHears() || eyes[0].GetUnknown() || eyes[0].GetName() != "east" || len(eyes[0].GetSwitches()) != 0 || !slices.Equal(eyes[0].GetNetworks(), []string{labNet}) {
			t.Errorf("%s: want only the lab network on east, got %v", tt.name, eyes)
		}
	}
}

func TestWhatIfPulledEyeCoverageWhenLinksOverlap(t *testing.T) {
	t.Parallel()
	in := pullable("a", "b")
	in.router("a", officeNet, labNet)
	in.cable("a", "1", "b", "1")
	in.plugIn(2, "a", "2", officeNet, 10)
	in.plugIn(2, "b", "2", labNet, 20)
	east := pulledEye{id: "x", name: "east", hears: in.networks, at: []pulledMAC{
		{at: place{"d-a", "7"}, vlan: 10},
		{at: place{"d-b", "7"}, vlan: 20},
	}}
	west := pulledEye{id: "y", name: "west", hears: in.networks, at: []pulledMAC{
		{at: place{"d-a", "8"}, vlan: 10},
		{at: place{"d-b", "8"}, vlan: 20},
	}}
	in.eyes = []pulledEye{east, west}
	pull := func() []*apiv1.WhatIfPulledResponse_Eye {
		t.Helper()
		got, err := whatIfPulled(in, between("a", "1", "b", "1"))
		if err != nil {
			t.Fatal(err)
		}
		return got.GetEyes()
	}
	// The VLAN identifies each network. Both eyes lose coverage of the
	// same one, so neither counts as the other's backup.
	got := pull()
	if len(got) != 2 {
		t.Fatalf("both eyes lose coverage: %v", got)
	}
	for _, e := range got {
		if !e.GetOnlyHears() || !slices.Equal(e.GetNetworks(), []string{labNet}) {
			t.Errorf("want only the lab network, got %v", e)
		}
	}
	// The same network is also on a surviving link of one eye.
	in.eyes[0].at = append(in.eyes[0].at, pulledMAC{at: place{"d-a", "9"}, vlan: 20})
	if got := pull(); len(got) > 0 {
		t.Errorf("a surviving link still hears the lab: %v", got)
	}
}
