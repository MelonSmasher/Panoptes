package api

import (
	"cmp"
	"maps"
	"slices"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// holds reports whether everything that some points are connected with stays connected, whatever VLANs are on it.
func (p *puller) holds(points []int) bool {
	before, after := p.joined(view{}), p.joined(view{after: true})
	i := slices.IndexFunc(points, func(n int) bool { return before(n) >= 0 })
	if i < 0 {
		return false
	}
	part := before(points[i])
	if known, ok := p.held[part]; ok {
		return known
	}
	one, all := -1, true
	for id := range p.m.nodes {
		for _, n := range p.pointsOf(id) {
			if before(n) != part {
				continue
			}
			if one < 0 {
				one = after(n)
			}
			all = all && after(n) >= 0 && after(n) == one
		}
	}
	p.held[part] = all
	return all
}

// joined says which points are connected if routers pass on what they hear, too: between networks, they do.
func (p *puller) joined(v view) func(n int) int {
	if known := p.joins[v]; known != nil {
		return known
	}
	part, to := p.parts(v), map[int]int{}
	find := func(n int) int {
		if n = part[n]; n < 0 {
			return n
		}
		for up, ok := to[n]; ok; up, ok = to[n] {
			n = up
		}
		return n
	}
	for id, legs := range p.legs {
		legs = append([]int{p.point(nodeKey(id))}, legs...)
		first := -1
		for _, leg := range legs {
			switch at := find(leg); {
			case at < 0:
			case first < 0:
				first = at
			case at != find(first):
				to[at] = find(first)
			}
		}
	}
	p.joins[v] = find
	return find
}

// apart returns the sites that lose each other, though each keeps a gateway of its own. There's one for each part.
func (p *puller) apart() (sites []*apiv1.Named) {
	if p.pulled.point < 0 {
		return nil
	}
	before, after := p.joined(view{}), p.joined(view{after: true})
	through := before(p.pulled.point)
	in := map[int]map[string]*apiv1.Named{}
	for _, id := range slices.Sorted(maps.Keys(p.m.nodes)) {
		d := p.m.devices[id]
		if d == nil || d.eye || d.site == nil {
			continue
		}
		for _, n := range p.pointsOf(id) {
			at := after(n)
			if before(n) != through || at < 0 {
				continue
			}
			if in[at] == nil {
				in[at] = map[string]*apiv1.Named{}
			}
			in[at][d.site.GetId()] = d.site
		}
	}
	count := map[string]int{}
	for _, there := range in {
		for id := range there {
			count[id]++
		}
	}
	for part, there := range in {
		if !slices.ContainsFunc(p.anchors(), func(g *pulledGateway) bool {
			return !g.GetPulled() && slices.ContainsFunc(g.points, func(n int) bool { return after(n) == part })
		}) {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(there)) {
			if count[id] == 1 {
				sites = append(sites, there[id])
				break
			}
		}
	}
	if len(sites) < 2 {
		return nil
	}
	slices.SortFunc(sites, func(a, b *apiv1.Named) int {
		return cmp.Or(cmp.Compare(a.GetName(), b.GetName()), cmp.Compare(a.GetId(), b.GetId()))
	})
	return sites
}

// side is where something is once it's pulled.
type side int

const (
	unsure side = iota // it can't be said
	fine
	isOff
)

// sideOf says it of a machine, for somebody in a VLAN and a network.
func (p *puller) sideOf(id string, vlan int, n spaceNet) side {
	if id == p.pulled.node {
		return isOff
	}
	switch d := p.decide(p.pointsOf(id), vlan, n); {
	case d.cut:
		return isOff
	case d.outcome == unknown:
		return unsure
	}
	return fine
}

// hearing is a port on which a switch has somebody in its forwarding table.
type hearing struct {
	place
	vlan int
}

type farSide struct {
	hearing
	spaceNet
}

// beyond says what becomes of whoever is on the far side of a port, as the switch sees it, in a VLAN and a network. Something that's connected both
// around is on both sides.
func (p *puller) beyond(h hearing, n spaceNet) side {
	key := farSide{h, n}
	if s, ok := p.farSides[key]; ok {
		return s
	}
	if p.nodeAt == nil {
		p.nodeAt = map[int]string{}
		for id := range p.m.nodes {
			for _, n := range p.pointsOf(id) {
				p.nodeAt[n] = id
			}
		}
	}
	part, socket, start := p.parts(view{vlan: h.vlan}), p.point(socketKey(h.place)), p.plug(h.place)
	if part[socket] < 0 { // the switch hears it there, whatever it says about its VLANs
		part = p.parts(view{})
	}
	seen, found := map[int]bool{socket: true, start: true}, map[side]bool{}
	for queue := []int{start}; len(queue) > 0; queue = queue[1:] {
		if id, ok := p.nodeAt[queue[0]]; ok && (p.m.devices[id] == nil || !p.m.devices[id].eye) {
			found[p.sideOf(id, h.vlan, n)] = true
		}
		// Nothing says what's on that port, and it's what's pulled.
		if at, ok := p.sockets[queue[0]]; ok && len(p.near[at]) == 0 && p.up(at, p.all(at), false) > 0 && p.up(at, p.all(at), true) == 0 {
			found[isOff] = true
		}
		for _, to := range p.next[queue[0]] {
			if p.steps++; !seen[to] && part[to] >= 0 {
				seen[to] = true
				queue = append(queue, to)
			}
		}
	}
	s := unsure
	if len(found) == 1 {
		for one := range found {
			s = one
		}
	}
	p.farSides[key] = s
	return s
}

// placeless goes through the devices that have an address, and of which nobody knows the port. Most of them are still in some switch's forwarding
// table, and that says on which side of the cable they are. It returns the others.
func (p *puller) placeless(others map[string]bool, groups map[string]*pulledGroup) (left []pulledMAC) {
	if p.pulled.point < 0 {
		return nil
	}
	for _, x := range p.in.placeless {
		if others[x.device] || p.in.eyeDevices[x.device] || x.foreign {
			continue
		}
		nets := p.netsOf(x)
		if len(nets) == 0 {
			nets = []spaceNet{{}}
		}
		var on *hearing
		elsewhere := false
		for _, h := range x.heard {
			h.place = p.m.at(h.node, h.port)
			if p.m.nodes[h.node] == nil {
				continue
			}
			sides := map[side]bool{}
			if len(p.near[h.place]) > 0 {
				for _, n := range nets {
					sides[p.beyond(h, n)] = true
				}
			} else {
				// Nothing is known to be on that port, so it's there.
				x.at, x.vlan = h.place, h.vlan
				for _, f := range p.fateOf(connection{x, []int{h.vlan}}) {
					switch {
					case f.outcome == lost:
						sides[isOff] = true
					case f.open() || f.absent:
						sides[unsure] = true
					default:
						sides[fine] = true
					}
				}
			}
			s := unsure
			if len(sides) == 1 {
				for one := range sides {
					s = one
				}
			}
			elsewhere = elsewhere || s == fine
			if s == isOff && (on == nil || len(p.near[on.place]) > 0 && len(p.near[h.place]) == 0) {
				on = &h
			}
		}
		switch {
		case elsewhere && on != nil:
			left = append(left, x) // the tables contradict each other
		case elsewhere:
		case on != nil:
			at, points := on.place, []int(nil)
			if near := p.near[at]; len(near) > 0 {
				at = place{node: near[0]} // on it or behind it
				points = p.pointsOf(near[0])
			} else {
				points = p.spot(pulledMAC{at: at}).points
			}
			f := fate{verdict: verdict{outcome: lost}, spot: spot{at: at, twin: -1}}
			for _, n := range nets {
				if v := p.judge(points, on.vlan, n); v.outcome == lost {
					f.verdict = *v
				}
			}
			if v := asCount(on.vlan); v != 0 {
				p.inVLAN[x.device] = []uint32{v}
			}
			p.lose(x.device, []fate{f}, f, groups)
		default:
			left = append(left, x)
		}
	}
	return left
}

// countPlaceless counts those of whom nobody knows on which side they are, if they could be on what's cut off.
func (p *puller) countPlaceless(left []pulledMAC) {
	cutsOff := len(p.off) > 0 || len(p.maybeOff) > 0
	sites, ends := map[string]bool{}, map[string]bool{}
	add := func(id string) {
		if d := p.m.devices[id]; d != nil {
			sites[d.site.GetId()] = true
		}
	}
	for _, off := range []map[string]bool{p.off, p.maybeOff} {
		for id := range off {
			add(id)
		}
	}
	for at := range p.pulled.ports {
		to := p.m.at(at.node, at.port)
		if len(p.near[to]) == 0 && p.up(to, p.all(to), false) > 0 && p.up(to, p.all(to), true) == 0 {
			cutsOff = true
		}
		add(at.node)
		ends[at.node] = true
		for _, id := range p.near[to] {
			ends[id] = true
		}
	}
	if l := p.pulled.cable; l != nil {
		for _, end := range l.ends() {
			add(end.node)
			ends[end.node] = true
		}
	}
	vlans := map[spaceNet]map[int]bool{}
	note := func(n spaceNet, vlan int) {
		if vlans[n] == nil {
			vlans[n] = map[int]bool{}
		}
		vlans[n][vlan] = true
	}
	for at, n := range p.vlans {
		note(n, at.vlan)
	}
	for _, x := range p.in.placeless {
		for _, h := range x.heard {
			if nets := p.netsOf(x); h.vlan != 0 && len(nets) == 1 {
				note(nets[0], h.vlan)
			}
		}
	}
	// A switch can stay connected, and lose one VLAN.
	hit := map[spaceNet]bool{}
	for n, all := range vlans {
		for id := range ends {
			for vlan := range all {
				hit[n] = hit[n] || p.sideOf(id, vlan, n) != fine
			}
		}
	}
	uncounted := map[string]bool{}
	for _, x := range left {
		nets := p.netsOf(x)
		if !cutsOff && !slices.ContainsFunc(nets, func(n spaceNet) bool { return hit[n] }) || x.site != "" && len(sites) > 0 && !sites[x.site] || !p.couldBeOn(x, vlans) {
			continue
		}
		uncounted[x.device] = true
	}
	if len(uncounted) > 0 {
		p.resp.Unknown = append(p.resp.Unknown, &apiv1.WhatIfPulledResponse_Unknown{Reason: apiv1.WhatIfPulledResponse_Unknown_REASON_NO_PLACE, Devices: asCount(len(uncounted))})
	}
}

// couldBeOn reports whether somebody could be on what's pulled or behind it: in its address space, and in a VLAN that's on it.
func (p *puller) couldBeOn(x pulledMAC, vlans map[spaceNet]map[int]bool) bool {
	var ends []place
	if l := p.pulled.cable; l != nil {
		for _, end := range l.ends() {
			if end.port != "" && p.m.devices[end.node] != nil {
				ends = append(ends, end)
			}
		}
	}
	for at := range p.pulled.ports {
		ends = append(ends, p.m.at(at.node, at.port))
	}
	here := map[string]bool{}
	for _, end := range ends {
		here[p.in.spaces[end.node]] = true
	}
	for id := range p.off {
		if space, ok := p.in.spaces[id]; ok {
			here[space] = true
		}
	}
	if len(here) > 0 && len(x.addresses) > 0 && !slices.ContainsFunc(x.addresses, func(a spaceAddress) bool { return here[a.space] }) {
		return false
	}
	known := false
	for _, n := range p.netsOf(x) {
		for vlan := range vlans[n] {
			known = true
			if !slices.ContainsFunc(ends, func(end place) bool { return !p.carries(end, vlan) }) {
				return true
			}
		}
	}
	return !known || len(ends) == 0
}
