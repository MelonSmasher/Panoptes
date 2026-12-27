package api

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// What the answer says about a VLAN that's off: the devices by their switches, and everything else that hangs on it.

const (
	maxVLANServers  = 8
	maxVLANMachines = 200
	maxQuietPorts   = 50
	// linkBits are how long the network of a link is at least: a /29 has room for six.
	linkBits4, linkBits6 = 29, 125
)

// whatIfVLANOff works out who loses it. say adds what the answer needs from elsewhere.
func whatIfVLANOff(in *vlanInput, req *apiv1.WhatIfPulledRequest) (*vlanOff, error) {
	o := newVLANOff(in)
	if whole := req.GetPort() == "" && req.GetOtherNodeId() == ""; whole {
		if err := o.allOff(req.GetNodeId()); err != nil {
			return nil, err
		}
		o.findNets(func(id string) bool { _, ok := o.lost[id]; return ok })
	} else if err := o.cut(req); err != nil {
		return nil, err
	}
	o.devices()
	for _, n := range o.nets {
		o.off.Networks = append(o.off.Networks, n.net.String())
	}
	o.off.Name = o.name()
	o.putRows()
	return o, nil
}

// whole says that it's about all of the VLAN, and not about one port.
func (o *vlanOff) whole() bool { return o.at.node == "" }

// name is what most switches call it where it's lost, or anywhere.
func (o *vlanOff) name() string {
	count := func(here bool) map[string]int {
		n := map[string]int{}
		for id, names := range o.in.vlans {
			if _, there := o.lost["d-"+id]; names[o.in.vlan] != "" && (there || !here) {
				n[names[o.in.vlan]]++
			}
		}
		return n
	}
	n := count(true)
	if len(n) == 0 {
		n = count(false)
	}
	best := ""
	for _, name := range slices.Sorted(maps.Keys(n)) {
		if best == "" || n[name] > n[best] {
			best = name
		}
	}
	return best
}

// The empty ID in a forwarding table means somebody was heard. It can't
// identify a particular machine, even one with no inventory entry.
func (o *vlanOff) affected(node string) bool {
	device := o.m.nodes[node].GetDevice().GetId()
	return o.through == nil || o.dependent[node] || device != "" && o.through[device]
}

// loses says whether a machine itself loses the VLAN for sure.
func (o *vlanOff) loses(node string) bool {
	return o.lost[node] == isOff && o.affected(node)
}

// mayLose says whether that can't be said of a machine.
func (o *vlanOff) mayLose(node string) bool {
	return o.lost[node] == unsure && o.touches(node) && o.affected(node)
}

// touches says whether a machine is in what's lost, or may be.
func (o *vlanOff) touches(node string) bool { _, ok := o.lost[node]; return ok }

// lostTo are the devices with what they lose, for whoNeeds.
func (o *vlanOff) lostTo() map[string]lostAt {
	all := map[string]lostAt{}
	for id, f := range o.fates {
		all[id] = lostAt{all: f.is == apiv1.WhatIfPulledResponse_Device_FATE_CUT_OFF}
	}
	return all
}

func (o *vlanOff) device(id string) *apiv1.WhatIfPulledResponse_Device {
	f, d := o.fates[id], o.in.owners[id]
	return &apiv1.WhatIfPulledResponse_Device{
		Device: &apiv1.Named{Id: id, Name: d.name}, Critical: d.critical, Known: d.known, Port: f.at.port, Vlans: []uint32{asCount(o.in.vlan)}, Type: o.in.types[id],
		Fate: f.is, Keeps: f.keeps, Tagged: f.tagged, Address: f.address,
	}
}

// serverRanks preserves dependency order for servers beyond the summary limit.
func (n *vlanNeeds) serverRanks() map[string]int {
	if n == nil || len(n.first) <= maxVLANServers {
		return nil
	}
	rank := map[string]int{}
	for i, d := range n.first[maxVLANServers:] {
		rank[d.id] = i + 1
	}
	return rank
}

func prioritizeServers(list []*apiv1.WhatIfPulledResponse_Device, rank map[string]int) {
	if len(rank) == 0 {
		return
	}
	slices.SortStableFunc(list, func(a, b *apiv1.WhatIfPulledResponse_Device) int {
		return cmp.Compare(cmp.Or(rank[a.GetDevice().GetId()], len(rank)+1), cmp.Or(rank[b.GetDevice().GetId()], len(rank)+1))
	})
}

// say puts the devices into the answer. needs is what they are to others, or nil.
func (o *vlanOff) say(needs *vlanNeeds) *apiv1.WhatIfPulledResponse {
	named := map[string]bool{}
	offers := map[string][]offered{}
	if needs != nil {
		for _, d := range needs.first {
			offers[d.id] = d.services
		}
		o.off.OthersUnknown, o.off.ServersWithoutPlace = needs.othersUnknown, needs.withoutPlace
		for i := range needs.first[:min(len(needs.first), maxVLANServers)] {
			d := &needs.first[i]
			f := o.fates[d.id]
			on := o.m.nodes[f.at.node]
			server := &apiv1.WhatIfPulledResponse_Server{Device: o.device(d.id), On: on.GetName(), OnDeviceId: on.GetDevice().GetId()}
			d.say(server)
			o.off.Servers, named[d.id] = append(o.off.Servers, server), true
		}
	}
	groups := map[string]*pulledGroup{}
	for _, id := range slices.Sorted(maps.Keys(o.fates)) {
		f, d := o.fates[id], o.in.owners[id]
		may := f.is == apiv1.WhatIfPulledResponse_Device_FATE_MAY_LOSE
		if !o.off.GetTwoParts() {
			switch f.is {
			case apiv1.WhatIfPulledResponse_Device_FATE_CUT_OFF:
				o.resp.Devices++
			case apiv1.WhatIfPulledResponse_Device_FATE_LOSES:
				o.off.Lose++
			case apiv1.WhatIfPulledResponse_Device_FATE_LOSES_REST_UNKNOWN:
				o.off.LoseRestUnknown++
			case apiv1.WhatIfPulledResponse_Device_FATE_MAY_LOSE:
				o.off.MayLose++
			case apiv1.WhatIfPulledResponse_Device_FATE_UNSPECIFIED:
			}
			if d.critical && !may {
				o.resp.Critical++
			}
			if d.known && !may {
				o.resp.Known++
			}
		}
		if named[id] && f.part == 0 {
			continue
		}
		key := fmt.Sprint(f.at.node, " ", f.part, " ", may)
		g := groups[key]
		if g == nil {
			through := ""
			if near := o.near[f.at]; f.at.node != "" && len(near) > 0 {
				through = near[0]
			}
			key = fmt.Sprint(key, " ", through)
			if g = groups[key]; g == nil {
				g = &pulledGroup{&apiv1.WhatIfPulledResponse_Group{NodeId: f.at.node, Name: o.m.nodes[f.at.node].GetName(), Through: o.m.nodes[through].GetName(), May: may, Part: f.part, Vlans: []uint32{asCount(o.in.vlan)}}, map[string]int{}, through}
				groups[key] = g
			}
		}
		g.Devices++
		if f.is != apiv1.WhatIfPulledResponse_Device_FATE_CUT_OFF && f.part == 0 {
			g.Lose++
		}
		if f.at.port != "" {
			g.ports[f.at.port]++
		}
		one := o.device(id)
		for _, service := range offers[id] {
			one.Services = append(one.Services, saidOffers[service])
		}
		if f.part != 0 {
			one.Fate = apiv1.WhatIfPulledResponse_Device_FATE_UNSPECIFIED
		}
		g.List = append(g.List, one)
		o.lostOn[g.WhatIfPulledResponse_Group] = append(o.lostOn[g.WhatIfPulledResponse_Group], id)
	}
	o.putGroups(groups, nil, needs.serverRanks())
	o.countUnseen()
	return o.resp
}

// countUnseen says what isn't known: switches that don't say who's on them, and whether it's certain that nobody loses it.
func (o *vlanOff) countUnseen() {
	for _, id := range slices.Sorted(maps.Keys(o.lost)) {
		d := o.m.devices[id]
		if o.lost[id] == fine || o.through != nil && !o.dependent[id] || d == nil || d.eye || !o.having[id] || d.learned && !d.stale || o.m.nodes[id].GetKind() == apiv1.TopologyNode_KIND_ACCESS_POINT {
			continue
		}
		o.resp.AtLeast = true
		o.resp.GoesBy = append(o.resp.GoesBy, o.machine(id))
	}
	if len(o.fates) > 0 || o.off.GetTwoParts() {
		return
	}
	o.off.Nobody = apiv1.WhatIfPulledResponse_NOBODY_SEEN
	switch {
	case !o.whole() && o.proven && o.off.GetQuietPorts().GetPorts() == 0 && len(o.off.GetManaged().GetList()) == 0 && len(o.off.GetRouters()) == 0 && len(o.off.GetWifi()) == 0 && len(o.resp.GetEyes()) == 0:
		o.off.Nobody = apiv1.WhatIfPulledResponse_NOBODY_PROVEN
	case o.resp.GetAtLeast(), !o.whole() && !o.tellsOf(o.at) && !o.tellsOf(o.farEnd()):
		o.off.Nobody = apiv1.WhatIfPulledResponse_NOBODY_KNOWS
	}
}

// --- What else hangs on it ---

func (o *vlanOff) putRows() {
	o.putOwnGateways()
	o.putRouters()
	o.putManaged()
	o.putWifi()
	o.putOwnEyes()
	if o.whole() {
		for _, s := range o.in.scopes {
			if slices.ContainsFunc(o.nets, func(n spaceNet) bool { return n.space == s.space && n.net.Overlaps(s.net) }) {
				o.off.Scopes = append(o.off.Scopes, &apiv1.WhatIfPulledResponse_Scope{Network: s.net.String(), GivenOut: asCount(s.inUse)})
			}
		}
		slices.SortFunc(o.off.Scopes, func(a, b *apiv1.WhatIfPulledResponse_Scope) int {
			return cmp.Or(cmp.Compare(b.GetGivenOut(), a.GetGivenOut()), strings.Compare(a.GetNetwork(), b.GetNetwork()))
		})
	}
	o.putQuietPorts()
}

// putOwnGateways lists the VLAN's gateways. If all of it is off, they are too.
func (o *vlanOff) putOwnGateways() {
	var list []*pulledGateway
	for _, n := range o.nets {
		for _, g := range o.gateways[n] {
			if !slices.Contains(list, g) && slices.Contains(o.measured(n), g) {
				list = append(list, g)
			}
		}
	}
	for _, g := range list {
		_, touched := o.lost[g.GetNodeId()]
		g.Pulled = o.whole() && (touched || g.GetNodeId() == "") || o.plugged != "" && g.GetNodeId() == o.at.node && g.GetPort() == o.at.port && g.GetPort() != ""
		if g.GetPort() == "" {
			g.DeviceId = o.m.nodes[g.GetNodeId()].GetDevice().GetId()
		}
		// It can be the gateway of other VLANs, too, and those stay.
		g.Networks = nil
		for _, n := range o.nets {
			if !slices.Contains(o.gateways[n], g) {
				continue
			}
			g.Networks = append(g.Networks, n.net.String())
			for _, a := range o.in.addresses[g.GetNodeId()] {
				if len(g.GetNetworks()) == 1 && g.GetPort() == "" && a.space == n.space && n.net.Contains(a.net.Addr()) {
					g.Address = a.net.Addr().String()
				}
			}
		}
		o.resp.Gateways = append(o.resp.Gateways, g.WhatIfPulledResponse_Gateway)
	}
	if !o.whole() {
		return
	}
	for _, gw := range o.in.gateways {
		for _, g := range list {
			if g.GetDeviceId() == "" && gw.device != "" && g.GetAddress() == gw.ip.String() {
				g.DeviceId = gw.device
			}
		}
	}
}

// ownRouters are the machines that route in one of the VLAN's networks. A virtual gateway is one, together with those that share it.
func (o *vlanOff) ownRouters(n spaceNet) (nodes []string, virtual *namedGateway) {
	add := func(id string) {
		if id != "" && !slices.Contains(nodes, id) {
			nodes = append(nodes, id)
		}
	}
	for i := range o.in.gateways {
		if gw := &o.in.gateways[i]; gw.virtual && gw.space == n.space && n.net.Contains(gw.ip) {
			virtual = gw
		}
	}
	hops := map[spaceAddress]bool{}
	for _, list := range o.in.nextHops {
		for _, a := range list {
			hops[a] = true
		}
	}
	link := n.net.Bits() >= linkBits4
	if !n.net.Addr().Is4() {
		link = n.net.Bits() >= linkBits6
	}
	for _, id := range slices.Sorted(maps.Keys(o.in.addresses)) {
		for _, a := range o.in.addresses[id] {
			if a.space == n.space && n.net.Contains(a.net.Addr()) && (link || hops[spaceAddress{a.space, a.net.Addr()}]) {
				add(id)
			}
		}
	}
	if virtual == nil {
		for _, g := range o.gateways[n] {
			if g.GetPort() == "" && (g.named[n] || !o.passes(g.GetNodeId()) || slices.Contains(o.measured(n), g)) {
				add(g.GetNodeId())
			}
		}
	}
	slices.Sort(nodes)
	return nodes, virtual
}

func (o *vlanOff) putRouters() {
	for _, n := range o.nets {
		nodes, virtual := o.ownRouters(n)
		nodes = slices.DeleteFunc(nodes, func(id string) bool {
			_, touched := o.lost[id]
			return o.whole() && !touched
		})
		count := len(nodes)
		if virtual != nil {
			count++
		}
		if count < 2 {
			continue
		}
		if !o.whole() {
			// Only if it comes between them.
			off := 0
			for _, id := range nodes {
				if o.beyond[id] {
					off++
				}
			}
			if off == 0 || off == len(nodes) {
				continue
			}
		}
		if virtual != nil {
			o.off.Routers = append(o.off.Routers, &apiv1.WhatIfPulledResponse_Router{Machine: &apiv1.WhatIfPulledResponse_Machine{Name: virtual.name, Address: virtual.ip.String(), Read: true}})
		}
		for _, id := range nodes {
			if slices.ContainsFunc(o.off.GetRouters(), func(r *apiv1.WhatIfPulledResponse_Router) bool { return r.GetMachine().GetNodeId() == id }) {
				continue
			}
			m := o.machine(id)
			for _, a := range o.in.addresses[id] {
				if a.space == n.space && n.net.Contains(a.net.Addr()) {
					m.Address = a.net.Addr().String()
				}
			}
			o.off.Routers = append(o.off.Routers, &apiv1.WhatIfPulledResponse_Router{Machine: m, DefaultRoute: slices.ContainsFunc(o.in.nextHops[id], o.within)})
		}
	}
}

// addMachine counts one, and lists it. may says that it isn't known whether it loses it.
func (o *vlanOff) addMachine(to *apiv1.WhatIfPulledResponse_Machines, id, address string, may bool) {
	m := o.machine(id)
	m.Address, m.WayUnknown = address, may
	switch ap := m.GetKind() == apiv1.TopologyNode_KIND_ACCESS_POINT; {
	case ap && may:
		to.MayAccessPoints++
	case ap:
		to.AccessPoints++
	case may:
		to.MaySwitches++
	default:
		to.Switches++
	}
	to.List = append(to.List, m)
}

func sortMachines(m *apiv1.WhatIfPulledResponse_Machines) {
	slices.SortStableFunc(m.List, func(a, b *apiv1.WhatIfPulledResponse_Machine) int {
		return cmp.Or(oldLast(!a.GetWayUnknown(), !b.GetWayUnknown()), oldLast(a.GetCritical(), b.GetCritical()), cmp.Compare(a.GetKind(), b.GetKind()), strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetNodeId(), b.GetNodeId()))
	})
	m.List = m.GetList()[:min(len(m.GetList()), maxVLANMachines)]
}

// putManaged lists the machines that are read at an address in it, or that have one there if nobody reads them.
func (o *vlanOff) putManaged() {
	all := &apiv1.WhatIfPulledResponse_Machines{}
	for _, id := range slices.Sorted(maps.Keys(o.m.nodes)) {
		n, d := o.m.nodes[id], o.m.devices[id]
		if d != nil && d.eye || n.GetKind() != apiv1.TopologyNode_KIND_SWITCH && n.GetKind() != apiv1.TopologyNode_KIND_ROUTER && n.GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT {
			continue
		}
		var at []spaceAddress
		if d != nil {
			at = asAddresses(o.in.spaces[id], d.address)
		} else {
			at = append(at, o.in.held[n.GetDevice().GetId()]...)
			for _, near := range slices.Sorted(maps.Keys(o.connected(id))) {
				at = append(at, asAddresses(o.in.spaces[near], n.GetAddresses()...)...)
			}
		}
		address := o.addressIn(at)
		if address == "" {
			continue
		}
		may := o.mayLose(id)
		if o.whole() && !o.touches(id) && !o.having[id] {
			// It's read at an address there, and doesn't say that it has the VLAN. That can't be right, and it isn't known how it is.
			s := o.byAddress(pulledMAC{site: o.siteOf(id), addresses: at})
			may = s == isOff || s == unsure
		}
		if may || o.loses(id) {
			o.addMachine(all, id, address, may)
		}
	}
	if len(all.GetList()) > 0 {
		sortMachines(all)
		o.off.Managed = all
	}
}

// connected are the machines that one is connected with.
func (o *vlanOff) connected(id string) map[string]bool {
	list := map[string]bool{}
	for _, c := range o.cables[id] {
		list[c.to] = true
	}
	return list
}

func (o *vlanOff) putWifi() {
	on := map[string]*apiv1.WhatIfPulledResponse_Machines{}
	sites := map[string]bool{}
	for id := range o.lost {
		sites[o.siteOf(id)] = true
	}
	for _, w := range o.in.wifi {
		if !sites[w.site] {
			continue
		}
		if on[w.name] == nil {
			on[w.name] = &apiv1.WhatIfPulledResponse_Machines{}
		}
		for _, id := range slices.Sorted(maps.Keys(o.m.nodes)) {
			if names := o.in.tellsWifi[id]; o.m.nodes[id].GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT || !o.loses(id) && !o.mayLose(id) || names != nil && !slices.Contains(names, w.name) {
				continue
			}
			if o.siteOf(id) == w.site {
				o.addMachine(on[w.name], id, "", o.lost[id] == unsure)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(on)) {
		if m := on[name]; o.whole() || len(m.GetList()) > 0 {
			sortMachines(m)
			o.off.Wifi = append(o.off.Wifi, &apiv1.WhatIfPulledResponse_Wifi{Name: name, On: m})
		}
	}
}

// siteOf is where a machine is: its own site, or that of the switch it's on.
func (o *vlanOff) siteOf(id string) string {
	if d := o.m.devices[id]; d != nil {
		return d.site.GetId()
	}
	for _, c := range o.cables[id] {
		if d := o.m.devices[c.to]; d != nil && !d.eye {
			return d.site.GetId()
		}
	}
	return ""
}

func (o *vlanOff) putOwnEyes() {
	hears := func(e pulledEye) []string {
		var list []string
		for _, n := range e.hears {
			if slices.ContainsFunc(o.nets, func(own spaceNet) bool { return own.space == n.space && own.net.Overlaps(n.net) }) {
				list = append(list, n.net.Masked().String())
			}
		}
		return list
	}
	is := map[string]side{}
	for _, e := range o.in.eyes {
		nets := hears(e)
		in := slices.DeleteFunc(slices.Clone(e.at), func(x pulledMAC) bool { return x.vlan != o.in.vlan })
		if e.elsewhere || len(nets) == 0 && len(in) == 0 {
			continue
		}
		is[e.id] = fine
		for _, x := range in {
			if s, touched := o.lost[o.nodeOf(x)]; touched && s != fine && (o.through == nil || o.dependent[o.nodeOf(x)] || x.device != "" && o.through[x.device]) {
				is[e.id] = s
			}
		}
		if len(in) == 0 && o.whole() {
			is[e.id] = isOff // it hears it, and no switch says where it is
		}
	}
	for _, e := range o.in.eyes {
		if s, ok := is[e.id]; !ok || s == fine {
			continue
		}
		nets, home := hears(e), o.in.homes[e.id]
		if len(home) == 0 {
			home = e.hears
		}
		// With a gateway in another network, it still reaches everything.
		own := !slices.ContainsFunc(home, func(n spaceNet) bool {
			return !slices.ContainsFunc(o.nets, func(own spaceNet) bool { return own.space == n.space && own.net.Overlaps(n.net) })
		})
		out := &apiv1.WhatIfPulledResponse_Eye{Name: e.name, Unknown: is[e.id] == unsure, Networks: nets, OnlyHears: !own}
		if own {
			out.Switches = e.reads
		}
		out.OnlyOne = !slices.ContainsFunc(o.in.eyes, func(x pulledEye) bool {
			return x.id != e.id && !x.off && len(hears(x)) > 0 && is[x.id] == fine
		})
		o.resp.Eyes = append(o.resp.Eyes, out)
	}
}

// putQuietPorts lists the ports that have it tagged and lose it, with a machine on them that isn't seen in it.
func (o *vlanOff) putQuietPorts() {
	quiet := &apiv1.WhatIfPulledResponse_QuietPorts{}
	type one struct {
		port  *apiv1.WhatIfPulledResponse_QuietPorts_QuietPort
		vlans int
	}
	var list []one
	for _, at := range slices.SortedFunc(maps.Keys(o.in.others), func(a, b place) int {
		return cmp.Or(strings.Compare(a.node, b.node), strings.Compare(a.port, b.port))
	}) {
		node := at.node
		if o.plugged != "" && at == o.at {
			node = o.plugged
		}
		if !o.in.tagged[at] || len(o.in.heard[at]) > 0 || len(o.near[at]) > 0 || o.up(at, o.all(at), false) == 0 || o.lost[node] != isOff || o.through != nil && !o.dependent[node] {
			continue
		}
		most := slices.MaxFunc(o.in.others[at], func(a, b quietDevice) int { return cmp.Or(cmp.Compare(a.vlans, b.vlans), strings.Compare(b.id, a.id)) })
		quiet.Ports++
		on := o.m.nodes[at.node]
		list = append(list, one{&apiv1.WhatIfPulledResponse_QuietPorts_QuietPort{Switch: &apiv1.Named{Id: on.GetDevice().GetId(), Name: on.GetName()}, Port: at.port, Device: &apiv1.WhatIfPulledResponse_Device{
			Device: &apiv1.Named{Id: most.id, Name: most.name}, Type: o.in.types[most.id], Port: at.port,
		}}, most.vlans})
	}
	if len(list) == 0 {
		return
	}
	slices.SortStableFunc(list, func(a, b one) int { return cmp.Compare(b.vlans, a.vlans) })
	for _, x := range list[:min(len(list), maxQuietPorts)] {
		quiet.List = append(quiet.List, x.port)
	}
	o.off.QuietPorts = quiet
}

// asAddresses are those of some texts that are addresses.
func asAddresses(space string, all ...string) (list []spaceAddress) {
	for _, a := range all {
		if ip, err := netip.ParseAddr(a); err == nil {
			list = append(list, spaceAddress{space, ip.Unmap()})
		}
	}
	return list
}
