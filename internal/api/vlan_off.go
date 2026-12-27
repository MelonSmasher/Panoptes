package api

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Who would lose a VLAN, if all of it were off, or if one port didn't have it any more.
//
// A VLAN is what's connected in it, and not a number: from a switch that has it along the cables that have it, too. It uses the wiring of the pull,
// and none of its rules: somebody who loses a VLAN can keep another one, and the cables alone lead nowhere in a VLAN that's off.

var errNotInVLAN = connect.NewError(connect.CodeInvalidArgument, errText("that switch or port doesn't have this VLAN"))

type errText string

func (e errText) Error() string { return string(e) }

// vlanInput is all that it takes to tell. Its macs are where the devices are that are in the VLAN or have an address in its networks, with everything
// else that those are connected to now. Its placeless ones only have an address there.
type vlanInput struct {
	*pullInput
	vlan int
	// site is where it's asked for, if no switch is given.
	site string
	// heard are the devices that the switches have in their tables in the VLAN now, by port. Only the picked ends and a paired port have complete tables.
	// Elsewhere, it only matters whether there's anybody, and "" is somebody.
	heard map[place]map[string]bool
	// hear reads all of those on some ports. nil: they're there already.
	hear func(at ...place) error
	// networks are those of the VLANs, by the addresses that switches have on their interfaces, each at a node.
	networks map[int][]vlanNetwork
	// tagged and untagged are the ports that list the VLAN, by how.
	tagged, untagged map[place]bool
	// phones are those that start up in the VLAN of the computers behind them.
	phones map[string]bool
	// held are all addresses that devices have now, and seen are those at which somebody other than a router has seen a device lately.
	held, seen map[string][]spaceAddress
	// types are what kind of devices they are.
	types map[string]string
	// nextHops are where the default routes of machines lead, as of the day on which those were last read.
	nextHops map[string][]spaceAddress
	wifi     []vlanWifi
	// tellsWifi are the names that access points say they have, if that's all of them.
	tellsWifi map[string][]string
	scopes    []vlanScope
	// homes are the networks in which an eye has its own gateway, by its ID.
	homes map[string][]spaceNet
	// others are on ports that list the VLAN, and in another one.
	others map[place][]quietDevice
}

type quietDevice struct {
	id, name string
	vlans    int
}

type vlanNetwork struct {
	node string
	spaceNet
}

type vlanWifi struct{ site, name string }

type vlanScope struct {
	spaceNet
	inUse int
}

// carried is what's known of a VLAN on one end of a cable.
type carried int

const (
	notThere carried = iota // it lists others only, and nobody is heard in it
	maybeThere
	isThere
)

// vlanCable is a cable that the VLAN could be on, as seen from one of its ends.
type vlanCable struct {
	link     *mapLink // nil for what's plugged into the picked port
	from, to string
	sure     bool // both ends have it
	stp      apiv1.TopologyLink_StpState
	picked   bool
}

// vlanOff works it out.
type vlanOff struct {
	*puller
	in     *vlanInput
	off    *apiv1.WhatIfPulledResponse_VlanOff
	cables map[string][]vlanCable
	// having are the machines that have the VLAN: on a port, in their list, with an address in it, or because somebody is in it there. lists are those that list it on a port.
	having, lists map[string]bool
	// nets are the VLAN's networks.
	nets []spaceNet
	// lost says of each machine what becomes of whoever is on it in the VLAN. One that isn't in it isn't touched.
	lost map[string]side
	// through are the only devices that lose it, if somebody else on the same machines doesn't. nil: it goes for all.
	through map[string]bool
	// Behind the selected port, these machines have no independent forwarding path.
	dependent map[string]bool
	// plugged is the point for what's on the picked port, and at is that port.
	paired, twin place
	plugged      string
	at           place
	// beyond are the machines that are on the other side of the picked port, if nothing else connects them with this one.
	beyond map[string]bool
	// parts says which part each machine would be in, if there's no gateway: 1 or 2.
	parts map[string]uint32
	// proven says that all that went through the port has another way.
	proven bool
	// fates are the devices' own.
	fates map[string]vlanFate
}

// vlanFate is what becomes of one device.
type vlanFate struct {
	is     apiv1.WhatIfPulledResponse_Device_Fate
	at     place
	keeps  []uint32
	part   uint32
	tagged bool
	// address is the one that it has in the VLAN.
	address string
}

func newVLANOff(in *vlanInput) *vlanOff {
	o := &vlanOff{puller: newPuller(in.pullInput), in: in, off: &apiv1.WhatIfPulledResponse_VlanOff{Vlan: asCount(in.vlan)}, cables: map[string][]vlanCable{}, having: map[string]bool{}, lists: map[string]bool{}, lost: map[string]side{}, fates: map[string]vlanFate{}}
	o.resp.VlanOff = o.off
	o.findNetworks()
	o.findGateways()
	o.findVLANs(o.connections())
	for at, s := range in.states {
		if s.vlans[in.vlan] {
			o.having[at.node], o.lists[at.node] = true, o.lists[at.node] || s.read
		}
	}
	for at, all := range in.heard {
		o.having[at.node] = o.having[at.node] || len(all) > 0
	}
	for _, x := range in.macs {
		if x.vlan == in.vlan && !x.quiet {
			o.having[x.at.node] = true
		}
	}
	for id, names := range in.vlans {
		if _, ok := names[in.vlan]; ok && o.m.nodes["d-"+id] != nil {
			o.having["d-"+id] = true
		}
	}
	for _, n := range in.networks[in.vlan] { // a router has an address in it, and doesn't always list its VLANs
		if o.m.nodes[n.node] != nil {
			o.having[n.node] = true
		}
	}
	o.wire()
	return o
}

// --- Which machines have it ---

// end says whether the VLAN is on a port. What somebody is heard in there goes before what the switch lists.
func (o *vlanOff) end(at place) carried {
	read := false
	for _, name := range append([]string{at.port}, o.members[at]...) {
		s := o.in.states[place{at.node, name}]
		if s.vlans[o.in.vlan] || len(o.in.heard[place{at.node, name}]) > 0 {
			return isThere
		}
		read = read || s.read
	}
	if read {
		return notThere
	}
	return maybeThere
}

func (o *vlanOff) wire() {
	for _, key := range slices.Sorted(maps.Keys(o.m.links)) {
		l := o.m.links[key]
		if len(l.now) == 0 || !o.stands(l, false) {
			continue
		}
		a, b := o.end(l.a), o.end(l.b)
		if a == notThere || b == notThere {
			continue
		}
		stp, _ := o.m.linkSTP(l)
		c := vlanCable{link: l, from: l.a.node, to: l.b.node, sure: a == isThere && b == isThere, stp: stp}
		// Whoever isn't a switch can't say it. Then it's enough if the switch does.
		if o.m.devices[l.b.node] == nil && o.m.nodes[l.b.node].GetKind() != apiv1.TopologyNode_KIND_SWITCH {
			c.sure = a == isThere
		}
		o.cables[c.from] = append(o.cables[c.from], c)
		c.from, c.to = c.to, c.from
		o.cables[c.from] = append(o.cables[c.from], c)
	}
}

// goesOn says whether a machine passes the VLAN on: a switch does, and so does a router that lists it on its ports.
func (o *vlanOff) goesOn(node string) bool {
	if d := o.m.devices[node]; d != nil && d.eye || o.m.nodes[node] == nil {
		return false
	}
	return o.passes(node) || o.lists[node]
}

// reach returns all machines that can be reached over some cables.
func (o *vlanOff) reach(from []string, use func(c vlanCable) bool) map[string]bool {
	seen := map[string]bool{}
	for _, id := range from {
		seen[id] = true
	}
	for queue := slices.Clone(from); len(queue) > 0; queue = queue[1:] {
		id := queue[0]
		if !o.goesOn(id) && !slices.Contains(from, id) {
			continue
		}
		for _, c := range o.cables[id] {
			if o.steps++; !seen[c.to] && use(c) {
				seen[c.to] = true
				queue = append(queue, c.to)
			}
		}
	}
	return seen
}

// part is what's connected in the VLAN from somewhere: is for sure, and may if a cable's end doesn't say so. goesOnTo are switches that it could go on to,
// and that say nothing about it.
func (o *vlanOff) part(from string) (is, may map[string]bool, goesOnTo []string) {
	is = o.reach([]string{from}, func(c vlanCable) bool { return c.sure })
	may = map[string]bool{}
	names := map[string]bool{}
	for queue := slices.Sorted(maps.Keys(is)); len(queue) > 0; queue = queue[1:] {
		id := queue[0]
		if id != from && !o.goesOn(id) {
			continue
		}
		for _, c := range o.cables[id] {
			if c.sure || is[c.to] || may[c.to] {
				continue
			}
			switch {
			case o.m.devices[c.to] == nil && o.m.nodes[c.to].GetKind() == apiv1.TopologyNode_KIND_SWITCH: // nobody reads it
				names[or(o.m.nodes[c.to].GetName(), "a switch")] = true
				may[c.to] = true
				queue = append(queue, c.to)
			case o.m.nodes[c.to].GetKind() == apiv1.TopologyNode_KIND_ACCESS_POINT:
				may[c.to] = true
			case o.having[c.to] && !o.goesOn(c.to):
				may[c.to] = true
			case o.having[c.to]:
				for more := range o.reach([]string{c.to}, func(c vlanCable) bool { return c.sure }) {
					if !is[more] && !may[more] {
						may[more] = true
						queue = append(queue, more)
					}
				}
			case o.m.devices[c.to] != nil && !o.m.devices[c.to].eye:
				names[o.m.nodes[c.to].GetName()] = true
			}
		}
	}
	return is, may, slices.Sorted(maps.Keys(names))
}

// --- All of it ---

// allOff works out what happens if all of it is off, from a switch, or if that's empty, where most devices are.
func (o *vlanOff) allOff(from string) error {
	if from != "" && (o.m.nodes[from] == nil || !o.having[from]) {
		return errNotInVLAN
	}
	type found struct {
		first    string
		is       map[string]bool
		devices  map[string]bool
		sites    map[string]*apiv1.Named
		switches int
	}
	on := map[string]map[string]bool{}
	for _, x := range o.in.macs {
		if x.vlan == o.in.vlan && !x.quiet {
			if on[x.at.node] == nil {
				on[x.at.node] = map[string]bool{}
			}
			on[x.at.node][x.device] = true
		}
	}
	var parts []*found
	in := map[string]*found{}
	for _, id := range slices.Sorted(maps.Keys(o.m.nodes)) {
		if d := o.m.devices[id]; in[id] != nil || !o.having[id] || d == nil || d.eye {
			continue
		}
		f := &found{first: id, is: o.reach([]string{id}, func(c vlanCable) bool { return c.sure }), devices: map[string]bool{}, sites: map[string]*apiv1.Named{}}
		most := -1
		for _, node := range slices.Sorted(maps.Keys(f.is)) {
			d := o.m.devices[node]
			if d == nil || d.eye {
				continue
			}
			in[node] = f
			maps.Copy(f.devices, on[node])
			if f.switches++; d.site != nil {
				f.sites[d.site.GetId()] = d.site
			}
			if len(on[node]) > most {
				f.first, most = node, len(on[node])
			}
		}
		parts = append(parts, f)
	}
	slices.SortStableFunc(parts, func(a, b *found) int {
		return cmp.Or(cmp.Compare(len(b.devices), len(a.devices)), cmp.Compare(b.switches, a.switches), strings.Compare(a.first, b.first))
	})
	if from == "" {
		i := slices.IndexFunc(parts, func(f *found) bool { return o.in.site == "" || f.sites[o.in.site] != nil })
		if i < 0 {
			return errNotInVLAN
		}
		from = parts[i].first
	}
	is, may, goesOnTo := o.part(from)
	for id := range is {
		o.lost[id] = isOff
	}
	for id := range may {
		o.lost[id] = unsure
	}
	o.off.MayGoOnTo = goesOnTo
	named := func(all map[string]*apiv1.Named) []*apiv1.Named {
		return slices.SortedFunc(maps.Values(all), func(a, b *apiv1.Named) int {
			return cmp.Or(strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetId(), b.GetId()))
		})
	}
	here := map[string]*apiv1.Named{}
	for id := range is {
		if d := o.m.devices[id]; d != nil && !d.eye && d.site != nil {
			here[d.site.GetId()] = d.site
		}
	}
	o.off.Sites = named(here)
	for _, f := range parts {
		if _, touched := o.lost[f.first]; touched {
			continue
		}
		o.off.OtherParts = append(o.off.OtherParts, &apiv1.WhatIfPulledResponse_Part{Switch: o.m.devices[f.first].device, Sites: named(f.sites), Devices: asCount(len(f.devices))})
	}
	return nil
}

// --- One port ---

// cut works out what happens if the VLAN isn't on one port or cable any more.
func (o *vlanOff) cut(req *apiv1.WhatIfPulledRequest) error {
	if err := o.pull(req, o.resp); err != nil {
		return err
	}
	if l := o.pulled.cable; l != nil {
		o.at = l.a
		if l.b.node == req.GetNodeId() {
			o.at = l.b
		}
	} else {
		o.at = o.m.at(req.GetNodeId(), req.GetPort())
	}
	if o.end(o.at) == notThere {
		return errNotInVLAN
	}
	near, far := o.at.node, ""
	for id, list := range o.cables {
		for i, c := range list {
			if o.pulled.cable != nil && c.link == o.pulled.cable || o.pulled.cable == nil && c.link.has(o.at) >= 0 {
				if list[i].picked = true; id == near {
					if far != "" && far != c.to {
						return connect.NewError(connect.CodeFailedPrecondition, errText("this port has several neighbors; choose a cable to check"))
					}
					far = c.to
				}
			}
		}
	}
	ends := []place{o.at, o.farEnd()}
	for _, end := range ends {
		number := o.mlag(end)
		if end.port == "" || number == 0 {
			continue
		}
		o.paired = end
		if twins := o.pairedPorts(end, number); len(twins) == 1 {
			o.twin = twins[0]
			ends = append(ends, o.twin)
		}
		break
	}
	if o.in.hear != nil {
		if err := o.in.hear(ends...); err != nil {
			return err
		}
	}
	o.off.Untagged = o.in.untagged[o.at]
	if far == "" { // whoever is plugged into it is by themselves then
		o.plugged = "plug"
		far = o.plugged
		o.cables[near] = append(o.cables[near], vlanCable{from: near, to: far, sure: true, picked: true, stp: apiv1.TopologyLink_STP_STATE_FORWARDING})
		o.cables[far] = append(o.cables[far], vlanCable{from: far, to: near, sure: true, picked: true, stp: apiv1.TopologyLink_STP_STATE_FORWARDING})
	}
	if o.resp.GetDown() {
		return nil
	}
	// Nothing goes through a port that's blocked. If there are several trees, it can still be the way in this one, and what's heard there goes before all.
	if other := o.farEnd(); o.resp.GetStpBlocked() && !o.severalTrees(near) && !o.severalTrees(far) && len(o.in.heard[o.at]) == 0 && len(o.in.heard[other]) == 0 {
		o.through = map[string]bool{}
		return nil
	}
	before := o.reach([]string{near}, func(vlanCable) bool { return true })
	o.findNets(func(id string) bool { return before[id] })
	left := func(c vlanCable) bool { return !c.picked }
	gateways := slices.DeleteFunc(o.gatewaysAt(), func(id string) bool { return !before[id] })
	fromNear, fromFar := o.reach([]string{near}, left), o.reach([]string{far}, left)
	leads := func(set map[string]bool) bool {
		return slices.ContainsFunc(gateways, func(id string) bool { return set[id] })
	}
	notBlocked := func(c vlanCable) bool { return !c.picked && c.stp != apiv1.TopologyLink_STP_STATE_BLOCKED }
	if !fromNear[far] {
		o.beyond = fromFar
	} else if o.way(far, []string{near}, near, far) == isOff {
		o.beyond = o.reach([]string{far}, notBlocked)
	}
	switch a, b := leads(fromNear), leads(fromFar); {
	case !a && !b:
		o.withoutGateway(near, far, fromNear, fromFar)
	case a && !b:
		o.without(fromFar)
	case b && !a:
		o.without(fromNear)
	case fromNear[far]:
		o.around(gateways, near, far)
	case o.hasEndpoints(before):
		// Both sides keep a gateway but can no longer reach one another on this VLAN.
		o.withoutGateway(near, far, fromNear, fromFar)
	}
	// The other half of a pair of switches still has it, and part of what goes there takes this one.
	if o.paired.port != "" {
		for id, s := range o.lost {
			if s == isOff {
				o.lost[id] = unsure
			}
		}
	}
	return nil
}

// hasEndpoints distinguishes a transit link between routers from a split client network.
func (o *vlanOff) hasEndpoints(before map[string]bool) bool {
	machines := o.machines()
	sites := map[string]bool{}
	for id := range before {
		sites[o.siteOf(id)] = true
		if o.m.nodes[id].GetKind() == apiv1.TopologyNode_KIND_ACCESS_POINT {
			return true
		}
	}
	for _, x := range o.in.macs {
		if !x.quiet && !machines[x.device] && before[o.nodeOf(x)] && (x.vlan == o.in.vlan || x.vlan == 0 && o.addressIn(x.addresses) != "") {
			return true
		}
	}
	for _, x := range o.in.placeless {
		if !x.foreign && !machines[x.device] && o.addressIn(x.addresses) != "" && (x.site == "" || sites[x.site]) {
			return true
		}
	}
	return false
}

// without notes that everything in a set has no way left.
func (o *vlanOff) without(set map[string]bool) {
	for id := range set {
		o.lost[id] = isOff
	}
}

// around is for a port that isn't the only way. away is the end that's farther from the gateway.
func (o *vlanOff) around(gateways []string, near, far string) {
	toward, away := near, far
	other := o.farEnd()
	nearTells, farTells := o.tellsOf(o.at), other.port != "" && o.tellsOf(other)
	hears := func(at place) bool {
		return slices.ContainsFunc(gateways, func(id string) bool {
			device := o.m.nodes[id].GetDevice().GetId()
			return device != "" && o.in.heard[at][device]
		}) ||
			slices.ContainsFunc(o.gatewayDevices(), func(id string) bool { return o.in.heard[at][id] })
	}
	behind := o.at // the port that has them in its table
	switch {
	case nearTells && hears(o.at):
		toward, away, behind = far, near, other
	case farTells && hears(other):
	case o.distance(gateways, far) < o.distance(gateways, near): // by the shortest way, without what's blocked
		toward, away, behind = far, near, other
	}
	tells := behind.port != "" && o.tellsOf(behind)
	if behind == o.paired && o.paired.port != "" {
		tells = tells && o.twin.port != "" && o.tellsOf(o.twin)
	}
	if tells {
		o.through = maps.Clone(o.in.heard[behind])
		if o.through == nil {
			o.through = map[string]bool{}
		}
		if behind == o.paired {
			maps.Copy(o.through, o.in.heard[o.twin])
		}
	}
	// If nobody tells, it's the switch behind it, and whoever is only connected through that one.
	past := o.reach(gateways, func(c vlanCable) bool {
		return !c.picked && c.to != away && c.stp != apiv1.TopologyLink_STP_STATE_BLOCKED
	})
	o.dependent = map[string]bool{}
	for id := range o.reach([]string{away}, func(c vlanCable) bool { return !c.picked }) {
		if tells || !past[id] {
			s := o.way(id, gateways, toward, away)
			if o.paired.port != "" && !past[id] {
				s = unsure
			}
			o.dependent[id] = !past[id] && s != fine
			o.lost[id] = s
		}
	}
}

// farEnd is the other end of the picked cable, or nothing.
func (o *vlanOff) farEnd() place {
	for _, c := range o.cables[o.at.node] {
		if c.picked && c.link != nil {
			return c.link.ends()[1-max(0, c.link.has(o.at))]
		}
	}
	return place{}
}

// tellsOf says whether a switch says who's on its ports.
func (o *vlanOff) tellsOf(at place) bool {
	d := o.m.devices[at.node]
	return d != nil && !d.eye && d.learned && !d.stale
}

// distance is how many cables there are to the nearest gateway, without those that are blocked and the picked one.
func (o *vlanOff) distance(gateways []string, to string) int {
	at := map[string]int{}
	for _, id := range gateways {
		at[id] = 0
	}
	for queue := slices.Clone(gateways); len(queue) > 0; queue = queue[1:] {
		id := queue[0]
		if id == to {
			return at[id]
		}
		if !o.goesOn(id) && at[id] > 0 {
			continue
		}
		for _, c := range o.cables[id] {
			if _, seen := at[c.to]; !seen && !c.picked && c.stp != apiv1.TopologyLink_STP_STATE_BLOCKED {
				at[c.to] = at[id] + 1
				queue = append(queue, c.to)
			}
		}
	}
	return 1 << 30
}

// along returns the shortest way from one machine to any of some others, or nil.
func (o *vlanOff) along(from string, to []string, use func(c vlanCable) bool) (way []vlanCable, ok bool) {
	by := map[string]vlanCable{}
	seen := map[string]bool{from: true}
	for queue := []string{from}; len(queue) > 0; queue = queue[1:] {
		id := queue[0]
		if slices.Contains(to, id) {
			for id != from {
				c := by[id]
				way = append(way, c)
				id = c.from
			}
			return way, true
		}
		if !o.goesOn(id) && id != from {
			continue
		}
		for _, c := range o.cables[id] {
			if o.steps++; !seen[c.to] && use(c) {
				seen[c.to], by[c.to] = true, c
				queue = append(queue, c.to)
			}
		}
	}
	return nil, false
}

// way says what becomes of a machine that went through the picked port, from away to toward, and has another way: it's fine if every cable that it adds is
// forwarding, and has the VLAN for sure. If only blocked ones are left, and no switch along them shows several trees, it's off.
func (o *vlanOff) way(id string, gateways []string, toward, away string) side {
	was := map[*mapLink]bool{}
	notBlocked := func(c vlanCable) bool { return !c.picked && c.stp != apiv1.TopologyLink_STP_STATE_BLOCKED }
	for _, one := range []struct {
		from string
		to   []string
	}{{id, []string{away}}, {toward, gateways}} {
		way, _ := o.along(one.from, one.to, notBlocked)
		for _, c := range way {
			was[c.link] = true
		}
	}
	if _, ok := o.along(id, gateways, func(c vlanCable) bool {
		return !c.picked && c.sure && (was[c.link] || c.stp == apiv1.TopologyLink_STP_STATE_FORWARDING)
	}); ok {
		return fine
	}
	if _, ok := o.along(id, gateways, notBlocked); ok {
		return unsure
	}
	if way, ok := o.along(id, gateways, func(c vlanCable) bool { return !c.picked }); ok && slices.ContainsFunc(way, func(c vlanCable) bool {
		return o.severalTrees(c.from) || o.severalTrees(c.to)
	}) {
		return unsure
	}
	return isOff
}

func (o *vlanOff) severalTrees(node string) bool {
	d := o.m.devices[node]
	return d != nil && d.stpMultipleTrees
}

// onlyPlugged says whether there's no switch or router among some machines.
func (o *vlanOff) onlyPlugged(set map[string]bool) bool {
	for id := range set {
		if kind := o.m.nodes[id].GetKind(); id != o.plugged && (kind == apiv1.TopologyNode_KIND_SWITCH || kind == apiv1.TopologyNode_KIND_ROUTER) {
			return false
		}
	}
	return true
}

// withoutGateway is for a VLAN of which nobody knows a gateway: it falls into two parts, or it doesn't.
func (o *vlanOff) withoutGateway(near, far string, fromNear, fromFar map[string]bool) {
	if fromNear[far] {
		switch s := o.way(far, []string{near}, near, far); s {
		case fine:
			o.lost[near], o.lost[far] = fine, fine
			o.through = maps.Clone(o.in.heard[o.at])
			if o.through == nil {
				o.through = map[string]bool{}
			}
			return
		case unsure:
			past := o.reach([]string{near}, func(c vlanCable) bool { return !c.picked && c.to != far })
			for id := range fromFar {
				if !past[id] {
					o.lost[id] = unsure
				}
			}
			return
		case isOff:
			notBlocked := func(c vlanCable) bool { return !c.picked && c.stp != apiv1.TopologyLink_STP_STATE_BLOCKED }
			fromNear, fromFar = o.reach([]string{near}, notBlocked), o.reach([]string{far}, notBlocked)
		}
	}
	// If one side is only what's plugged in there, such as an access point, that's who loses it.
	for _, side := range []map[string]bool{fromFar, fromNear} {
		if o.onlyPlugged(side) {
			o.without(side)
			return
		}
	}
	size := func(set map[string]bool) int {
		on := map[string]bool{}
		for _, x := range o.in.macs {
			if x.vlan == o.in.vlan && set[o.nodeOf(x)] {
				on[x.device] = true
			}
		}
		return len(on)
	}
	small, large := fromFar, fromNear
	if size(small) > size(large) {
		small, large = large, small
	}
	o.off.TwoParts, o.parts = true, map[string]uint32{}
	for id := range large {
		o.parts[id] = 2
	}
	for id := range small {
		o.parts[id] = 1
	}
	for id := range o.parts {
		o.lost[id] = isOff
	}
}

// --- Gateways and networks ---

// nodeOf is the machine that somebody is on: the one behind the port if nobody reads it, or the picked port.
func (o *vlanOff) nodeOf(x pulledMAC) string {
	at := o.m.at(x.at.node, x.at.port)
	if o.plugged != "" && (at == o.at || o.twin.port != "" && at == o.twin) {
		return o.plugged
	}
	if near := o.near[at]; len(near) > 0 && (o.m.devices[near[0]] == nil || !o.m.devices[near[0]].eye) {
		return near[0]
	}
	return at.node
}

// gatewaysAt are the machines that the VLAN's gateways are at. One that nobody polls is where it's plugged in.
func (o *vlanOff) gatewaysAt() (list []string) {
	add := func(id string) {
		if id != "" && !slices.Contains(list, id) {
			list = append(list, id)
		}
	}
	for _, n := range o.nets {
		for _, g := range o.measured(n) {
			if g.GetPort() == "" {
				add(g.GetNodeId())
			}
		}
	}
	for _, gw := range o.in.gateways {
		if gw.at != nil && o.within(gw.spaceAddress) {
			add(o.nodeOf(*gw.at))
		}
	}
	slices.Sort(list)
	return list
}

// gatewayDevices are those that nobody polls.
func (o *vlanOff) gatewayDevices() (list []string) {
	for _, gw := range o.in.gateways {
		if gw.device != "" && o.within(gw.spaceAddress) {
			list = append(list, gw.device)
		}
	}
	return list
}

func (o *vlanOff) within(a spaceAddress) bool {
	return slices.ContainsFunc(o.nets, func(n spaceNet) bool { return n.space == a.space && n.net.Contains(a.ip) })
}

// findNets finds the VLAN's networks where it's lost: by the addresses that switches have in it there, or else by those of the devices.
func (o *vlanOff) findNets(there func(node string) bool) {
	add := func(n spaceNet) {
		if n.net = n.net.Masked(); !slices.Contains(o.nets, n) {
			o.nets = append(o.nets, n)
		}
	}
	o.nets = nil
	for _, n := range o.in.networks[o.in.vlan] {
		if there(n.node) {
			add(n.spaceNet)
		}
	}
	if len(o.nets) == 0 {
		for at, n := range o.vlans {
			if at.vlan == o.in.vlan && slices.ContainsFunc(o.in.devices, func(d mapDevice) bool { return d.site.GetId() == at.site && there(mapID(&d)) }) {
				add(n)
			}
		}
	}
	slices.SortFunc(o.nets, func(a, b spaceNet) int { return cmp.Or(a.net.Compare(b.net), strings.Compare(a.space, b.space)) })
}

// networksIn are the networks of another VLAN, as far as they're known.
func (o *vlanOff) networksIn(vlan int, x pulledMAC) (list []spaceNet) {
	for _, n := range o.in.networks[vlan] {
		list = append(list, spaceNet{n.space, n.net.Masked()})
	}
	if n, ok := o.vlans[o.vlanAt(x, vlan)]; ok {
		list = append(list, n)
	}
	return list
}

// --- Devices ---

// devices works out what becomes of each device, with all of its connections put together.
func (o *vlanOff) devices() {
	machines := o.machines()
	of := map[string][]pulledMAC{}
	for _, x := range o.in.macs {
		if !machines[x.device] && !o.in.eyeDevices[x.device] {
			of[x.device] = append(of[x.device], x)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(of)) {
		list := of[id]
		// Where it was before only counts if it's nowhere now.
		if now := slices.DeleteFunc(slices.Clone(list), func(x pulledMAC) bool { return x.quiet }); len(now) > 0 {
			list = now
		}
		if f, ok := o.fateOf(id, list); ok {
			o.fates[id] = f
		}
	}
	o.proven = len(o.through) > 0 && len(o.fates) == 0
	for id := range o.through {
		placed := slices.ContainsFunc(of[id], func(x pulledMAC) bool { return x.vlan == o.in.vlan && !x.quiet })
		o.proven = o.proven && id != "" && placed
	}
	for _, x := range o.in.placeless {
		if machines[x.device] || o.in.eyeDevices[x.device] || x.foreign || of[x.device] != nil {
			continue
		}
		if s := o.byAddress(x); s == isOff || s == unsure {
			f := vlanFate{is: o.left(x.device, x.addresses, nil), address: o.addressIn(x.addresses)}
			if s == unsure {
				f.is = apiv1.WhatIfPulledResponse_Device_FATE_MAY_LOSE
			}
			o.fates[x.device] = f
		}
	}
}

// byAddress says it of somebody whose port or VLAN isn't known: only if the network is in one part of the VLAN at the device's site.
func (o *vlanOff) byAddress(x pulledMAC) side {
	if o.addressIn(x.addresses) == "" || o.plugged != "" || o.through != nil {
		return fine
	}
	is, found := fine, false
	for _, id := range slices.Sorted(maps.Keys(o.having)) {
		d := o.m.devices[id]
		if d == nil || d.eye || x.site != "" && d.site.GetId() != x.site {
			continue
		}
		s, touched := o.lost[id]
		if !touched {
			s = fine
		}
		if found && s != is {
			if s != fine && is != fine {
				is = unsure
				continue
			}
			return fine // it's in two of them, or only one side of a port
		}
		is, found = s, true
	}
	return is
}

func (o *vlanOff) addressIn(all []spaceAddress) string {
	for _, a := range all {
		if o.within(a) {
			return a.ip.String()
		}
	}
	return ""
}

func (o *vlanOff) fateOf(id string, list []pulledMAC) (f vlanFate, ok bool) {
	var addresses []spaceAddress
	for _, x := range list {
		for _, a := range x.addresses {
			if !slices.Contains(addresses, a) {
				addresses = append(addresses, a)
			}
		}
	}
	loses, may, stays := false, false, false
	var others []pulledMAC
	for _, x := range list {
		if x.vlan != o.in.vlan && (x.vlan != 0 || o.addressIn(x.addresses) == "") {
			others = append(others, x)
			continue
		}
		node := o.nodeOf(x)
		s, touched := o.lost[node]
		if !touched || o.through != nil && !o.through[id] && !(s == isOff && o.dependent[node]) {
			s = fine
		}
		switch s {
		case isOff:
			if !loses {
				f.at = o.m.at(x.at.node, x.at.port)
			}
			loses = true
		case unsure:
			if !loses && !may {
				f.at = o.m.at(x.at.node, x.at.port)
			}
			may = true
		case fine:
			stays = true
		}
		f.part = o.parts[node]
	}
	if stays || !loses && !may {
		return f, false
	}
	f.address, f.tagged = o.addressIn(addresses), o.in.tagged[f.at]
	if may {
		f.is = apiv1.WhatIfPulledResponse_Device_FATE_MAY_LOSE
		return f, true
	}
	f.is = o.left(id, addresses, others)
	if f.is == apiv1.WhatIfPulledResponse_Device_FATE_LOSES {
		for _, x := range others {
			if v := asCount(x.vlan); v != 0 && !slices.Contains(f.keeps, v) && o.isIn(x, addresses) {
				f.keeps = append(f.keeps, v)
			}
		}
		slices.Sort(f.keeps)
	}
	return f, true
}

// isIn says whether a device is in another VLAN: it's heard there, and has an address in that network, or if nobody knows which one that is, in one that
// isn't lost.
func (o *vlanOff) isIn(x pulledMAC, addresses []spaceAddress) bool {
	nets := o.networksIn(x.vlan, x)
	return slices.ContainsFunc(addresses, func(a spaceAddress) bool {
		if len(nets) == 0 {
			return !o.within(a)
		}
		return slices.ContainsFunc(nets, func(n spaceNet) bool { return n.space == a.space && n.net.Contains(a.ip) }) && !o.within(a)
	})
}

// left says what's left to a device that loses the VLAN, by where else it's heard, and by whom else.
func (o *vlanOff) left(id string, addresses []spaceAddress, others []pulledMAC) apiv1.WhatIfPulledResponse_Device_Fate {
	if slices.ContainsFunc(others, func(x pulledMAC) bool { return o.isIn(x, addresses) }) || slices.ContainsFunc(o.in.seen[id], func(a spaceAddress) bool { return !o.within(a) }) {
		return apiv1.WhatIfPulledResponse_Device_FATE_LOSES
	}
	if len(others) > 0 && !o.in.phones[id] {
		return apiv1.WhatIfPulledResponse_Device_FATE_LOSES_REST_UNKNOWN
	}
	return apiv1.WhatIfPulledResponse_Device_FATE_CUT_OFF
}
