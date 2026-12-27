package api

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Which side is the rest.
//
// Something is pulled, and what was connected falls into parts. Whoever was connected with the rest and isn't any more is cut off. theRest is the only
// one that says which part that is. decide asks it for a VLAN and a network, and everybody else asks decide: the devices, those whose port nobody
// knows, the switches and the eyes.

// enoughNetworks is for how many networks something has to route before that alone makes it a core. Many access switches say that they route, and have
// an address in two or three networks to be managed by.
const enoughNetworks = 4

// theRest is what somebody is measured against. It's cut off if none of it can be reached any more.
type theRest struct {
	// gateways are those that count. If nobody knows any, it's one that stands for a part.
	gateways []*pulledGateway
	// vlan is the one in which they can be reached now. 0: by the cables alone.
	vlan int
	// own says that they're the network's own, and not only somebody's.
	own bool
	// guessed says that the real gateway could just as well be in another part, going by all that's known. possible are the gateways that it could
	// be then, those that count and others. It's empty if nobody knows any.
	guessed  bool
	possible []*pulledGateway
	// read is the same for what's read alone, if there's something that nobody reads: a small router on their side doesn't make up for the core
	// either if only such a way leads there. nil: it makes no difference.
	read *theRest
}

// restFor returns the rest for some points in a VLAN and a network, in this order:
//
//  1. A gateway of their own: one that's named for the network, or a router by its type. In their VLAN, or else by the cables alone, because not every
//     switch says all of its VLANs. That somebody else's gateway is in their VLAN is no use to them. If it's gone and another router of the network
//     is left, decide says that it can't be said: see alsoServe.
//  2. Any gateway, also a switch that routes for many networks. If several parts have one, compete says which of them count.
//  3. The part for which most speaks, by bySize.
//
// It's empty if they aren't connected with anything now.
func (p *puller) restFor(points []int, vlan int, n spaceNet) theRest {
	views := slices.Compact([]int{vlan, 0})
	for _, v := range views {
		if found := p.reached(points, view{vlan: v}, p.real(n)); len(found) > 0 {
			return theRest{gateways: found, vlan: v, own: true}
		}
	}
	for _, v := range views {
		if found := p.joinedWith(points, view{vlan: v}, p.anchors()); len(found) > 0 {
			is := p.compete(found, view{vlan: v, after: true})
			is.vlan = v
			if len(p.between()) > 0 {
				read := p.compete(found, view{vlan: v, after: true, read: true})
				is.read = &read
			}
			return is
		}
		if g := p.bySize(points, v); g != nil {
			return theRest{gateways: []*pulledGateway{g}, vlan: v, guessed: g.guessed}
		}
	}
	return theRest{}
}

// reached returns those of some gateways that there's a way to from some points.
func (p *puller) reached(points []int, v view, list []*pulledGateway) (found []*pulledGateway) {
	part := p.parts(v)
	for _, g := range list {
		if slices.ContainsFunc(g.points, func(to int) bool {
			return part[to] >= 0 && slices.ContainsFunc(points, func(from int) bool { return part[from] == part[to] })
		}) {
			found = append(found, g)
		}
	}
	return found
}

// joinedWith is the same through other routers, too. Within a network, they pass nothing on, so nobody has a gateway behind one. But whoever is
// connected with the rest can have others in between.
func (p *puller) joinedWith(points []int, v view, list []*pulledGateway) (found []*pulledGateway) {
	part := p.joined(v)
	for _, g := range list {
		if slices.ContainsFunc(g.points, func(to int) bool {
			at := part(to)
			return at >= 0 && slices.ContainsFunc(points, func(from int) bool { return part(from) == at })
		}) {
			found = append(found, g)
		}
	}
	return found
}

// --- Which gateways there are ---

// measured returns the gateways of a network: those that somebody names, or else those that are routers. One that only says that it routes has to do
// that for many networks, compared with the others: whoever is on an access switch isn't fine because that's still there.
func (p *puller) measured(n spaceNet) []*pulledGateway {
	list, ok := p.measuredIn[n]
	if !ok {
		list = slices.DeleteFunc(slices.Clone(p.gateways[n]), func(g *pulledGateway) bool { return !g.named[n] })
		if len(list) == 0 {
			list = slices.DeleteFunc(slices.Clone(p.gateways[n]), func(g *pulledGateway) bool { return p.passes(g.GetNodeId()) && !p.isCore(g, n.net.Addr().Is4()) })
		}
		p.measuredIn[n] = list
	}
	return list
}

// real leaves out those that only say that they route.
func (p *puller) real(n spaceNet) []*pulledGateway {
	return slices.DeleteFunc(slices.Clone(p.measured(n)), func(g *pulledGateway) bool { return p.guessed(g, n) })
}

func (p *puller) isCore(g *pulledGateway, four bool) bool {
	most := 0
	for _, o := range p.known {
		most = max(most, o.families[four])
	}
	return g.families[four] >= enoughNetworks && 2*g.families[four] >= most
}

// anchors are the gateways of all networks whose place is known, and all routers by their type, also if somebody names another one for their networks.
func (p *puller) anchors() []*pulledGateway {
	if p.anchored == nil {
		p.anchored = []*pulledGateway{}
		for _, key := range slices.Sorted(maps.Keys(p.known)) {
			if g := p.known[key]; len(g.points) > 0 && (g.GetMeasured() || g.GetPort() == "" && !p.passes(g.GetNodeId())) {
				p.anchored = append(p.anchored, g)
			}
		}
	}
	return p.anchored
}

// findUsers notes who uses each gateway: the devices in its networks that are connected with it now, in a VLAN that they're in. What a switch says about
// its VLANs isn't always all of them, so if none can be reached in those, it's by the cables. Each device counts once, wherever it's plugged in.
// Switches, routers and the machines that eyes run on don't count, and neither does somebody who hasn't been heard lately.
func (p *puller) findUsers(connections []connection) {
	p.users = map[*pulledGateway]map[string]bool{}
	machines := p.machines()
	type asked struct {
		at    place
		n     spaceNet
		vlans string
	}
	reach := map[asked][]*pulledGateway{}
	for _, c := range connections {
		if c.quiet || machines[c.device] || p.in.eyeDevices[c.device] {
			continue
		}
		s := p.spot(c.pulledMAC)
		for _, n := range p.netsOf(c.pulledMAC) {
			key := asked{s.at, n, fmt.Sprint(c.vlans)}
			list, ok := reach[key]
			if !ok {
				if list = p.real(n); len(list) == 0 {
					list = p.measured(n)
				}
				var found []*pulledGateway
				for _, vlan := range c.vlans {
					for _, g := range p.reached(s.points, view{vlan: vlan}, list) {
						if !slices.Contains(found, g) {
							found = append(found, g)
						}
					}
				}
				if len(found) == 0 {
					found = p.reached(s.points, view{}, list)
				}
				list = found
				reach[key] = list
			}
			for _, g := range list {
				if p.users[g] == nil {
					p.users[g] = map[string]bool{}
				}
				p.users[g][c.device] = true
			}
		}
	}
}

// alsoServe are the routers by their type in a network that somebody names another gateway for. Some can use them all the same.
func (p *puller) alsoServe(n spaceNet) []*pulledGateway {
	own := p.real(n)
	return slices.DeleteFunc(slices.Clone(p.gateways[n]), func(g *pulledGateway) bool {
		return slices.Contains(own, g) || g.GetPort() != "" || p.passes(g.GetNodeId())
	})
}

// machines are the devices that aren't counted: what's on the map itself, and the gateways, which the others are measured against.
func (p *puller) machines() map[string]bool {
	is := map[string]bool{}
	for _, n := range p.m.nodes {
		if n.GetDevice() != nil {
			is[n.GetDevice().GetId()] = true
		}
	}
	for _, gw := range p.in.gateways {
		is[gw.device] = true
	}
	return is
}

// --- Several parts with a gateway ---

// contender is a part with gateways, or what's pulled, if that's one or has one.
type contender struct {
	gateways []*pulledGateway
	sites    map[string]bool
	// users are the devices that are known to use one of them, and networks those that they route for.
	users    map[string]bool
	networks map[spaceNet]bool
	pulled   bool
	at       int
}

// compete returns those of some gateways that count once they're in several parts. Two sites with a gateway each only lose each other, so each has its
// own rest. Within a site, there's only one: a small router behind an access switch doesn't make up for the core. What's pulled competes, too: that
// the small one is all that's left doesn't make it the gateway.
//
// The part whose gateways most devices are known to use wins, and if that's equal, the one that routes for more networks. If both are equal, all of
// them count, and it's guessed. It's also guessed if the losing one routes for more networks and devices are known to use it.
func (p *puller) compete(found []*pulledGateway, v view) (is theRest) {
	key := fmt.Sprint(v)
	for _, g := range found {
		key += fmt.Sprint(" ", slices.Index(p.anchors(), g))
	}
	if known, ok := p.competed[key]; ok {
		return known
	}
	defer func() { p.competed[key] = is }()
	after := p.joined(v)
	in := map[int]*contender{}
	add := func(at int, g *pulledGateway) {
		c := in[at]
		if c == nil {
			c = &contender{sites: map[string]bool{}, users: map[string]bool{}, networks: map[spaceNet]bool{}, pulled: at < 0, at: at}
			in[at] = c
		}
		if slices.Contains(c.gateways, g) {
			return
		}
		c.gateways = append(c.gateways, g)
		maps.Copy(c.users, p.users[g])
		for n, all := range p.gateways {
			// An address in a network that somebody names another gateway for says nothing.
			if slices.Contains(all, g) && slices.Contains(p.measured(n), g) {
				c.networks[n] = true
			}
		}
		if d := p.m.devices[g.GetNodeId()]; d != nil {
			c.sites[d.site.GetId()] = true
		}
	}
	for _, g := range found {
		there := false
		for _, n := range g.points {
			if at := after(n); at >= 0 && !g.GetPulled() {
				there = true
				add(at, g)
			}
		}
		if !there {
			add(-1, g)
		}
	}
	if len(in) < 2 {
		return theRest{gateways: found}
	}
	for id, d := range p.m.devices {
		for _, n := range p.pointsOf(id) {
			if c := in[after(n)]; c != nil && !d.eye && after(n) >= 0 {
				c.sites[d.site.GetId()] = true
			}
		}
	}
	list := slices.SortedFunc(maps.Values(in), func(a, b *contender) int {
		return cmp.Or(cmp.Compare(len(b.users), len(a.users)), cmp.Compare(len(b.networks), len(a.networks)), oldLast(a.pulled, b.pulled), cmp.Compare(a.at, b.at))
	})
	best := map[string]*contender{}
	for _, c := range list {
		// It takes only one site of its own to count: one that a cable cuts in two still has the others on each side.
		keeps, possible, more := len(c.sites) == 0, false, false
		for site := range c.sites {
			first := best[site]
			switch {
			case first == nil:
				keeps = true
			case first.pulled && covers(c, first):
				// It has all of the networks of the one that's pulled, as the second of two cores does.
				keeps = true
			case len(first.users) == len(c.users) && len(first.networks) == len(c.networks):
				is.guessed, possible = true, true
				keeps = keeps || !first.pulled // rather too many than too few
			default:
				more = more || len(c.networks) > len(first.networks) && len(c.users) > 0
			}
		}
		if more && !keeps {
			is.guessed, possible = true, true
		}
		if keeps || possible {
			is.possible = append(is.possible, c.gateways...)
		}
		if !keeps {
			continue
		}
		for site := range c.sites {
			if best[site] == nil {
				best[site] = c
			}
		}
		for _, g := range c.gateways {
			if !slices.Contains(is.gateways, g) {
				is.gateways = append(is.gateways, g)
			}
		}
	}
	return is
}

func covers(c, other *contender) bool {
	for n := range other.networks {
		if !c.networks[n] {
			return false
		}
	}
	return true
}

// --- No gateway at all ---

// partOf is a part in a VLAN, or what one falls into.
type partOf struct{ in, part int }

// apartFrom is what something connected falls into: the parts, and what's pulled if that's a machine of it.
type apartFrom struct {
	parts  map[int]*restPart
	broken bool
	pulled restPart
}

// fallen returns that for everything that's connected now in a VLAN. It goes through all machines once: where hardly a cable has the VLAN, each of
// them is alone, and there are many.
func (p *puller) fallen(vlan int) map[int]*apartFrom {
	if known, ok := p.fell[vlan]; ok {
		return known
	}
	before, after := p.joined(view{vlan: vlan}), p.joined(view{vlan: vlan, after: true})
	fell, routes := map[int]*apartFrom{}, map[partOf]int{} // routes is for how many networks something in a part routes, by what it says itself
	in := func(part int) *apartFrom {
		if fell[part] == nil {
			fell[part] = &apartFrom{parts: map[int]*restPart{}}
		}
		return fell[part]
	}
	for _, g := range p.known {
		n := max(g.families[true], g.families[false])
		i := slices.IndexFunc(g.points, func(at int) bool { return before(at) >= 0 })
		if n < 2 || i < 0 {
			continue
		}
		part, at := before(g.points[i]), -1
		if g.GetNodeId() == p.pulled.node {
			on := in(part)
			on.pulled.routes = max(on.pulled.routes, n)
			continue
		}
		for _, point := range g.points {
			at = max(at, after(point))
		}
		routes[partOf{part, at}] = max(routes[partOf{part, at}], n)
	}
	for _, id := range slices.Sorted(maps.Keys(p.m.nodes)) {
		all, d := p.pointsOf(id), p.m.devices[id]
		i := slices.IndexFunc(all, func(n int) bool { return before(n) >= 0 })
		p.steps++
		if i < 0 || d != nil && d.eye {
			continue
		}
		n, part := all[i], before(all[i])
		for _, one := range all[i:] { // a router stays where one of its cables is left
			if after(one) >= 0 {
				n = one
				break
			}
		}
		is := in(part)
		if id == p.pulled.node {
			is.broken, is.pulled.switches, is.pulled.devices = true, 1, p.weights[id]
			continue
		}
		on := is.parts[after(n)]
		if on == nil {
			on = &restPart{routes: routes[partOf{part, after(n)}], at: n, most: -1, sites: map[string]bool{}}
			is.parts[after(n)] = on
		}
		if !p.passes(id) {
			on.routes = max(on.routes, 1) // it's a router, and nobody knows between which networks
		}
		if p.weights[id] > on.most {
			on.at, on.most = n, p.weights[id]
		}
		if d != nil && d.site != nil {
			on.sites[d.site.GetId()] = true
		}
		on.devices += p.weights[id]
		on.machines++
		if kind := p.m.nodes[id].GetKind(); kind == apiv1.TopologyNode_KIND_SWITCH || kind == apiv1.TopologyNode_KIND_ROUTER {
			on.switches++
		}
	}
	p.fell[vlan] = fell
	return fell
}

// sharesVLAN reports whether a machine is connected with any other one in a VLAN now. An access point's cable doesn't have all of them.
func (p *puller) sharesVLAN(id string, vlan int) bool {
	before := p.joined(view{vlan: vlan})
	return slices.ContainsFunc(p.pointsOf(id), func(n int) bool {
		at := before(n)
		if at < 0 {
			return false
		}
		is, machines := p.fallen(vlan)[at], 0
		if is == nil {
			return false
		}
		for _, x := range is.parts {
			machines += x.machines
		}
		return is.broken || machines > 1
	})
}

// bySize returns the part of what some points are connected with now that counts as the rest once it has fallen apart, as if it were a gateway. Without
// a machine that everything was connected through, there may be no rest any more, and then it's that machine itself. nil: it isn't connected with
// anything, or doesn't fall apart in that VLAN.
func (p *puller) bySize(points []int, vlan int) *pulledGateway {
	before, after := p.joined(view{vlan: vlan}), p.joined(view{vlan: vlan, after: true})
	i := slices.IndexFunc(points, func(n int) bool { return before(n) >= 0 })
	if i < 0 {
		return nil
	}
	key := partOf{vlan, before(points[i])}
	if g, ok := p.largest[key]; ok {
		return g
	}
	p.largest[key] = nil
	fell := p.fallen(vlan)[key.part]
	if fell == nil {
		return nil
	}
	parts, broken, pulled := fell.parts, fell.broken, fell.pulled
	// Nothing happens in that VLAN, as far as the switches say which are on their ports. That isn't always all of them, so then the cables decide. It's
	// different for somebody whose own port is pulled.
	if vlan != 0 && len(parts) < 2 && !broken && (after(points[i]) < 0 || parts[after(points[i])] != nil) {
		if machines := slices.Collect(maps.Values(parts)); len(machines) == 0 || machines[0].machines < 2 || !p.holds(points) {
			return nil
		}
	}
	g := &pulledGateway{WhatIfPulledResponse_Gateway: &apiv1.WhatIfPulledResponse_Gateway{}}
	var is *restPart
	switch is, g.guessed = pickRest(slices.Collect(maps.Values(parts)), broken, pulled); {
	case is != nil:
		g.points = []int{is.at}
	case broken:
		g.points, g.Pulled = p.pointsOf(p.pulled.node), true
	default:
		return nil
	}
	p.largest[key] = g
	return g
}

// restPart is a part of what has fallen apart.
type restPart struct {
	// routes is for how many networks something in it says that it routes.
	routes, switches, devices, machines int
	// at is a point of the machine with the most devices.
	at, most int
	sites    map[string]bool
}

// pickRest returns the part that has the gateway, by what can be known of that, or nil if it was in what's pulled. guessed says that it could just as
// well be another one. Between how many networks something routes says the most, then how many switches there are, since whatever is at the end of a
// cable is mostly one alone, and then how many devices. Two or three networks are no more than many access switches claim. If another part has more
// switches and more devices than that, they're believed.
func pickRest(list []*restPart, broken bool, pulled restPart) (is *restPart, guessed bool) {
	if len(list) == 0 {
		return nil, false
	}
	slices.SortFunc(list, func(a, b *restPart) int {
		return cmp.Or(cmp.Compare(b.routes, a.routes), cmp.Compare(b.switches, a.switches), cmp.Compare(b.devices, a.devices), cmp.Compare(b.machines, a.machines), cmp.Compare(a.at, b.at))
	})
	outweighs := func(a *restPart, b restPart) bool { return a.switches > b.switches && a.devices > b.devices }
	first, with, switches := list[0], 0, 0
	for _, x := range list {
		if switches += x.switches; x.switches > 0 {
			with++
		}
	}
	if first.routes < enoughNetworks {
		for _, x := range list[1:] {
			if outweighs(x, *first) {
				first, guessed = x, true
			}
		}
	}
	guessed = guessed || slices.ContainsFunc(list, func(x *restPart) bool { return x != first && x.switches > 0 && x.routes == first.routes })
	if !broken {
		return first, guessed
	}
	switch {
	case with < 2:
		// Everything else is still together. Then it's only the router if it says so more than the others, and isn't just one at the edge.
		if pulled.routes > first.routes && (pulled.routes >= enoughNetworks || !outweighs(first, pulled)) {
			return nil, false
		}
		return first, pulled.routes > 0 && pulled.routes >= first.routes
	case pulled.routes > first.routes:
		return nil, false
	case pulled.routes > 0 && pulled.routes == first.routes, 2*first.switches <= switches:
		// The others lose each other, and none of them is known to have the gateway.
		return nil, true
	}
	return first, guessed
}
