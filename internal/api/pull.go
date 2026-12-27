package api

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Who would lose their connection without a switch, a cable or a port.
//
// It goes by the links of the map. A device is on a port, and has a gateway in its network. If there's a way
// from one to the other now, and none is left without what was pulled, it's lost. What isn't known is said, and
// never counted as if nothing happened: a number that's too low is the worst that this can do.
//
// Each port is a point of its own between its switch and whatever is on the other side. So what's behind one
// port stays together when that's pulled.

const (
	maxPulledDevices = 1000
	maxPulledWays    = 5
	maxPulledLooks   = 500
	// criticalTag is the tag of the devices that are listed first.
	criticalTag = "critical"
)

// portState is what a switch says about one of its ports.
type portState struct {
	down bool // or switched off
	mlag int64
	// physical says that a cable can be in it.
	physical bool
	// vlans are those that are on it. If read isn't set, the switch doesn't say, and any of them could be.
	read  bool
	vlans map[int]bool
}

// pulledMAC is a MAC address of a device on a port.
type pulledMAC struct {
	device    string
	at        place
	vlan      int // 0: not known
	addresses []spaceAddress
	// quiet says that the switch doesn't have it in its table any more.
	quiet bool
	// cached says, of somebody quiet, that only a router still has the address.
	cached bool
	// foreign says that it isn't the organization's, but most likely the internet provider's.
	foreign bool
	// Of those whose port nobody knows: the site they're at, and the ports on which switches hear them.
	site  string
	heard []hearing
}

type pulledDevice struct {
	name            string
	critical, known bool
}

// namedGateway is one that an eye names, or that several routers share.
type namedGateway struct {
	spaceAddress
	name    string
	virtual bool
	device  string // in the inventory, if it's there
	// node is set if it's polled. If not, at is the port that it's on, or nil if nobody knows.
	node string
	at   *pulledMAC
}

type pulledEye struct {
	id, name    string
	at          []pulledMAC // where its own MACs are
	hears       []spaceNet
	byInterface map[string][]spaceNet
	reads       []string
	// elsewhere says that it's at a site that this isn't about, and off that it doesn't answer.
	elsewhere, off bool
}

// pullInput is all that it takes to tell.
type pullInput struct {
	*mapInput
	states   map[place]portState
	macs     []pulledMAC
	owners   map[string]pulledDevice
	networks []spaceNet
	gateways []namedGateway
	// addresses are the polled devices' own, with their networks, by node.
	addresses map[string][]spaceNet
	eyes      []pulledEye
	// eyeDevices are the machines that eyes run on.
	eyeDevices map[string]bool
	stacks     map[string]uint32 // how many switches a node is made of
	// spaces are the address spaces of the polled devices, by node.
	spaces map[string]string
	// placeless are devices that have an address, and nobody knows where they're plugged in.
	placeless []pulledMAC
	// critical are the machines on the map that somebody has tagged so, by their devices.
	critical map[string]bool
	// sites are those that were read, if there are more that a cable leads to. Otherwise it's nil.
	sites []string
}

// pullGraph is the map as points: machines, the sockets of ports, what's plugged into them, and cables.
type pullGraph struct {
	in    *pullInput
	m     *mapMaker
	names []string
	at    map[string]int
	next  [][]int
	// What a point is. Machines and what's plugged in are neither.
	sockets map[int]place
	cables  map[int]*mapLink
	members map[place][]string // the ports of each LAG
	loose   map[place][]string // those that no cable is known to be in
	near    map[place][]string // the machines that a port leads to
	peers   map[place]place    // the port at the other end of a port's cable
	// gatewayAt are the ports with a gateway that isn't polled.
	gatewayAt map[place]bool
	pulled    pulled
	views     map[view][]int
	split     map[string][]int // what branches has worked out
	// legs are the points of machines that pass nothing on, one for each cable, and legAt those by the port at the
	// other end.
	legs  map[string][]int
	legAt map[place]int
	owner map[int]string // whose legs they are
	hubs  map[int][]int  // the legs of each of those machines, and the machine of each leg
	// inBetween is what between has worked out, and unseen are the points of those.
	inBetween []string
	unseen    map[int]bool
	// steps is how many points were looked at so far, each time that one was. It says how much work there was, on a
	// machine of any speed.
	steps int
	spots map[place]spot
}

// pulled is what isn't there any more.
type pulled struct {
	node  string
	cable *mapLink
	ports map[place]bool
	// fewer is how many cables of a port are pulled without its being known which.
	fewer map[place]int
	// point is the one that everything went through that did so before. -1: nothing is cut.
	point int
}

// view is a way to look at the graph. In VLAN 0, all cables count.
type view struct {
	vlan        int
	after, sure bool
	// vouched leaves out the cables of which it isn't known whether the VLAN is on them.
	vouched bool
	// active leaves out cables that spanning tree is currently blocking.
	active bool
	// read leaves out the machines of which nobody knows where they lead. See between.
	read bool
}

func nodeKey(id string) string     { return "node " + id }
func plugKey(p place) string       { return fmt.Sprintf("plug %q %q", p.node, p.port) }
func legKey(p place) string        { return fmt.Sprintf("leg %q %q", p.node, p.port) }
func socketKey(p place) string     { return fmt.Sprintf("socket %q %q", p.node, p.port) }
func (l *mapLink) ends() [2]place  { return [2]place{l.a, l.b} }
func (l *mapLink) worked() bool    { return len(l.sources) == 1 && l.sources[forwarding] }
func (l *mapLink) has(n place) int { return slices.Index([]place{l.a, l.b}, n) }

func (g *pullGraph) point(key string) int {
	n, ok := g.at[key]
	if !ok {
		n = len(g.names)
		g.at[key], g.names, g.next = n, append(g.names, key), append(g.next, nil)
		clear(g.views) // they don't have it
		clear(g.split)
		g.hubs = nil
	}
	return n
}

func (g *pullGraph) join(a, b int) {
	g.next[a], g.next[b] = append(g.next[a], b), append(g.next[b], a)
}

// passes reports whether a machine passes on what others say to each other. An eye doesn't, and a router doesn't
// within a network. One that also works as a switch isn't known as that, so then it can't be said. The map also draws something as a router if it only
// doesn't say who's on it. That's no reason to take it for a gateway.
func (g *pullGraph) passes(node string) bool {
	d := g.m.devices[node]
	return (d == nil || !d.eye) && (g.m.nodes[node].GetKind() != apiv1.TopologyNode_KIND_ROUTER || d != nil && !g.routes(node))
}

func (g *pullGraph) leg(node string, n int) {
	if g.owner[n] == "" {
		g.owner[n], g.legs[node] = node, append(g.legs[node], n)
	}
}

// pointsOf returns all points of a machine.
func (g *pullGraph) pointsOf(node string) []int {
	return append([]int{g.point(nodeKey(node))}, g.legs[node]...)
}

// plug returns the point behind a port. If the port isn't known, that's the machine itself.
func (g *pullGraph) plug(p place) int {
	if p.port == "" {
		return g.point(nodeKey(p.node))
	}
	_, known := g.at[plugKey(p)]
	n := g.point(plugKey(p))
	if !known {
		socket := g.point(socketKey(p))
		g.sockets[socket] = p
		if g.passes(p.node) {
			g.join(g.point(nodeKey(p.node)), socket)
		} else {
			// What's in the machine at this port stays with it when the cable goes.
			in := g.point(legKey(p))
			g.leg(p.node, in)
			g.join(in, socket)
		}
		g.join(socket, n)
	}
	return n
}

func newPullGraph(in *pullInput) *pullGraph {
	g := &pullGraph{
		in: in, m: wireAll(in), at: map[string]int{}, sockets: map[int]place{}, cables: map[int]*mapLink{}, members: map[place][]string{},
		loose: map[place][]string{}, near: map[place][]string{}, peers: map[place]place{}, views: map[view][]int{}, split: map[string][]int{}, gatewayAt: map[place]bool{}, legs: map[string][]int{}, legAt: map[place]int{}, owner: map[int]string{}, spots: map[place]spot{}, pulled: pulled{point: -1},
	}
	for _, id := range slices.Sorted(maps.Keys(g.m.nodes)) {
		g.point(nodeKey(id))
	}
	for _, p := range in.ports {
		if p.lag != "" {
			lag := place{"d-" + p.device, p.lag}
			g.members[lag] = append(g.members[lag], p.name)
		}
	}
	claimed := map[place]bool{}
	for _, key := range slices.Sorted(maps.Keys(g.m.links)) {
		l := g.m.links[key]
		if len(l.now) == 0 {
			continue
		}
		c := g.point("cable " + key)
		g.cables[c] = l
		for i, end := range l.ends() {
			at := 0
			if end.port == "" && !g.passes(end.node) {
				at = g.point("leg " + end.node + " " + key)
				g.leg(end.node, at)
				g.legAt[l.ends()[1-i]] = at
			} else if at = g.plug(end); !g.passes(end.node) {
				g.legAt[l.ends()[1-i]] = g.point(legKey(end))
			}
			g.join(c, at)
			if other := l.ends()[1-i].node; end.port != "" && !slices.Contains(g.near[end], other) {
				g.near[end] = append(g.near[end], other)
			}
			for name, now := range l.of(i) {
				claimed[place{end.node, name}] = claimed[place{end.node, name}] || now
			}
		}
	}
	for lag, names := range g.members {
		for _, name := range names {
			if !claimed[place{lag.node, name}] {
				g.loose[lag] = append(g.loose[lag], name)
			}
		}
	}
	for i := range in.talkers {
		if t := &in.talkers[i]; t.current && t.remote != "" && t.remotePort != "" {
			a, b := place{g.m.from(t), t.port}, place{"d-" + t.remote, t.remotePort}
			g.peers[a], g.peers[b] = b, a
		}
	}
	// A device is in its VLAN on its port, whatever the switch says about the port. That goes for gateways too.
	for _, x := range g.pluggedIn() {
		g.hears(x)
	}
	return g
}

// pluggedIn is everything that's on a port.
func (g *pullGraph) pluggedIn() []pulledMAC {
	all := slices.Clone(g.in.macs)
	for _, gw := range g.in.gateways {
		if gw.at != nil {
			all = append(all, *gw.at)
		}
	}
	for _, e := range g.in.eyes {
		all = append(all, e.at...)
	}
	return all
}

// plain reports whether whoever is on a port may as well be on the switch itself: nothing happens to the port, and
// it leads to nothing else. That's most of them, and without a point for each, large sites are worked out in time.
func (g *pullGraph) plain(at place) bool {
	return !g.gatewayAt[at] && len(g.near[at]) == 0 && g.mlag(at) == 0 && g.up(at, g.all(at), false) > 0 && g.up(at, g.all(at), true) > 0
}

// settle makes the points that are still missing, now that it's known what's pulled.
func (g *pullGraph) settle() {
	for _, gw := range g.in.gateways {
		if gw.at != nil {
			g.gatewayAt[g.m.at(gw.at.at.node, gw.at.at.port)] = true
		}
	}
	for _, x := range g.pluggedIn() {
		if at := g.m.at(x.at.node, x.at.port); !g.plain(at) {
			g.plug(at)
		}
	}
	for at := range g.in.states {
		if g.mlag(at) != 0 {
			g.plug(g.m.at(at.node, at.port))
		}
	}
	for _, x := range g.in.placeless {
		for _, h := range x.heard {
			if at := g.m.at(h.node, h.port); g.m.nodes[at.node] != nil && !g.plain(at) {
				g.plug(at)
			}
		}
	}
}

func (g *pullGraph) hears(x pulledMAC) {
	at := g.m.at(x.at.node, x.at.port)
	if s := g.in.states[at]; g.vlansRead(at) && x.vlan != 0 && !g.carries(at, x.vlan) {
		s.vlans = maps.Clone(s.vlans)
		if s.vlans == nil {
			s.vlans = map[int]bool{}
		}
		s.vlans[x.vlan] = true
		g.in.states[at] = s
	}
}

func (l *mapLink) of(end int) map[string]bool {
	if end == 0 {
		return l.aMembers
	}
	return l.bMembers
}

// all returns the cables that a port is made of: itself, or the members of the LAG.
func (g *pullGraph) all(p place) []string {
	if names := g.members[p]; len(names) > 0 {
		return names
	}
	return []string{p.port}
}

// up counts those of a port's cables that are up, and still there afterwards.
func (g *pullGraph) up(p place, names []string, after bool) int {
	if g.in.states[p].down {
		return 0
	}
	n := 0
	for _, name := range names {
		if at := (place{p.node, name}); !g.in.states[at].down && (!after || !g.pulled.ports[at]) {
			n++
		}
	}
	if after {
		n -= g.pulled.fewer[p]
	}
	return max(n, 0)
}

// carries reports whether a VLAN is on a port, or could be. A LAG's VLANs can be on its members.
func (g *pullGraph) carries(p place, vlan int) bool {
	if vlan == 0 {
		return true
	}
	read := false
	for _, name := range append([]string{p.port}, g.members[p]...) {
		s := g.in.states[place{p.node, name}]
		if s.vlans[vlan] {
			return true
		}
		read = read || s.read
	}
	return !read
}

// vlansRead reports whether a port says which VLANs are on it.
func (g *pullGraph) vlansRead(p place) bool {
	return slices.ContainsFunc(append([]string{p.port}, g.members[p]...), func(name string) bool { return g.in.states[place{p.node, name}].read })
}

// vouched reports whether it's known that a VLAN is on a cable. What a switch doesn't say about its own port isn't
// known. Of whoever isn't one, it's enough if the other end has the VLAN.
func (g *pullGraph) vouched(l *mapLink, vlan int) bool {
	said := false
	for _, end := range l.ends() {
		switch {
		case end.port != "" && vlan != 0 && g.vlansRead(end) && g.carries(end, vlan):
			said = true
		case g.tells(end.node):
			return false
		}
	}
	return said
}

// stands reports whether a cable, or what several work as, is up.
func (g *pullGraph) stands(l *mapLink, after bool) bool {
	if after && g.pulled.cable == l {
		return false
	}
	for i, end := range l.ends() {
		if end.port == "" || g.m.devices[end.node] == nil {
			continue
		}
		var names []string
		for name, now := range l.of(i) {
			if now {
				names = append(names, name)
			}
		}
		if names = append(names, g.loose[end]...); len(names) == 0 {
			names = g.all(end)
		}
		if g.up(end, names, after) == 0 {
			return false
		}
	}
	return true
}

// cableBlocked reports whether spanning tree currently blocks a link.
func (g *pullGraph) cableBlocked(l *mapLink) bool {
	st, _ := g.m.linkSTP(l)
	return st == apiv1.TopologyLink_STP_STATE_BLOCKED
}

// portBlocked reports whether spanning tree currently blocks a port (or all of its active cables).
func (g *pullGraph) portBlocked(at place, names []string) bool {
	if p := g.m.ports[at]; p != nil && p.stpState != "" {
		return p.stpState == "blocking"
	}
	var checked int
	for _, name := range names {
		p := g.m.ports[place{at.node, name}]
		if p == nil || p.stpState != "blocking" {
			return false
		}
		checked++
	}
	return checked > 0
}

// open reports whether a point is there in a view.
func (g *pullGraph) open(n int, v view) bool {
	if v.after && g.pulled.node != "" && g.owner[n] == g.pulled.node {
		return false
	}
	if p, ok := g.sockets[n]; ok {
		return g.up(p, g.all(p), v.after) > 0 && g.carries(p, v.vlan)
	}
	if v.read && len(g.between()) > 0 && g.unseen[n] {
		return false
	}
	if l := g.cables[n]; l != nil {
		return g.stands(l, v.after) && (!v.active || !g.cableBlocked(l)) && (!v.sure || !l.worked()) && (!v.vouched || g.vouched(l, v.vlan))
	}
	return !v.after || g.pulled.node == "" || g.names[n] != nodeKey(g.pulled.node)
}

// parts says which points are connected with each other: those with the same number. Those that aren't there have -1.
func (g *pullGraph) parts(v view) []int {
	if known := g.views[v]; known != nil {
		return known
	}
	part := make([]int, len(g.names))
	for n := range part {
		g.steps++
		part[n] = -1
		if g.open(n, v) {
			part[n] = -2
		}
	}
	for n := range part {
		if part[n] != -2 {
			continue
		}
		part[n] = n
		for queue := []int{n}; len(queue) > 0; queue = queue[1:] {
			for _, to := range g.next[queue[0]] {
				g.steps++
				if part[to] == -2 {
					part[to] = n
					queue = append(queue, to)
				}
			}
		}
	}
	g.views[v] = part
	return part
}

// neighbors are the points next to one. through says that routers pass on what they hear: then all legs of one hang together, as in joined.
func (g *pullGraph) neighbors(n int, through bool) []int {
	if !through {
		return g.next[n]
	}
	if g.hubs == nil {
		g.hubs = map[int][]int{}
		for id, legs := range g.legs {
			hub := g.point(nodeKey(id))
			g.hubs[hub] = legs
			for _, leg := range legs {
				g.hubs[leg] = []int{hub}
			}
		}
	}
	if more := g.hubs[n]; len(more) > 0 {
		return append(slices.Clone(g.next[n]), more...)
	}
	return g.next[n]
}

// path returns the shortest way between two sets of points, or nil.
func (g *pullGraph) path(from, to []int, v view, through bool) []int {
	part := g.parts(v)
	before := map[int]int{}
	var queue []int
	for _, n := range from {
		if _, seen := before[n]; !seen && part[n] >= 0 {
			before[n], queue = -1, append(queue, n)
		}
	}
	for ; len(queue) > 0; queue = queue[1:] {
		n := queue[0]
		if slices.Contains(to, n) {
			var way []int
			for ; n >= 0; n = before[n] {
				way = append(way, n)
			}
			slices.Reverse(way)
			return way
		}
		for _, next := range g.neighbors(n, through) {
			g.steps++
			if _, seen := before[next]; !seen && part[next] >= 0 {
				before[next] = n
				queue = append(queue, next)
			}
		}
	}
	return nil
}

// branches says for every point through which of its neighbors everything goes from what was pulled. If that's the
// same for two of them, no way between the two goes through it, unless it turns back. Those to the targets are one.
func (g *pullGraph) branches(targets []int, v view, through bool) (branch []int, target int) {
	key := fmt.Sprint(targets, v, through)
	if branch = g.split[key]; branch != nil {
		return branch, branch[len(g.names)]
	}
	defer func() { g.split[key] = branch }()
	part, root, end := g.parts(v), g.pulled.point, len(g.names)
	last := map[int]bool{}
	for _, n := range targets {
		last[n] = true
	}
	next := func(n int) []int {
		switch {
		case n == end:
			return targets
		case last[n]:
			return append(slices.Clone(g.neighbors(n, through)), end)
		}
		return g.neighbors(n, through)
	}
	// A search in depth finds the parts that hold together without any single point. Each hangs on one point, which is
	// where everything in it goes through.
	number, low := make([]int, end+1), make([]int, end+1) // from 1, in the order of the search
	over := make([]int, end+1)
	type step struct{ n, i int }
	seen := 1
	number[root], low[root] = seen, seen
	found := []int{root}
	order := []int{root}
	for stack := []step{{root, 0}}; len(stack) > 0; {
		g.steps++
		top := &stack[len(stack)-1]
		if list := next(top.n); top.i < len(list) {
			to := list[top.i]
			top.i++
			switch {
			case to != end && part[to] < 0:
			case number[to] > 0:
				low[top.n] = min(low[top.n], number[to])
			default:
				seen++
				number[to], low[to] = seen, seen
				found, order = append(found, to), append(order, to)
				stack = append(stack, step{to, 0})
			}
			continue
		}
		n := top.n
		if stack = stack[:len(stack)-1]; len(stack) == 0 {
			break
		}
		above := stack[len(stack)-1].n
		low[above] = min(low[above], low[n])
		if low[n] < number[above] {
			continue
		}
		for {
			last := found[len(found)-1]
			found = found[:len(found)-1]
			if over[last] = above; last == n {
				break
			}
		}
	}
	branch = make([]int, end+1)
	for n := range branch {
		branch[n] = -1
	}
	for _, n := range order[1:] {
		if branch[n] = n; over[n] != root {
			branch[n] = branch[over[n]]
		}
	}
	return branch, branch[end]
}

// errNotOnMap means that nobody knows what was picked.
var errNotOnMap = connect.NewError(connect.CodeNotFound, fmt.Errorf("that isn't on the map any more"))

// pull takes away what was picked.
func (g *pullGraph) pull(req *apiv1.WhatIfPulledRequest, resp *apiv1.WhatIfPulledResponse) error {
	node := req.GetNodeId()
	if g.m.nodes[node] == nil {
		return errNotOnMap
	}
	p := &g.pulled
	p.ports, p.fewer = map[place]bool{}, map[place]int{}
	if req.GetPort() == "" && req.GetOtherNodeId() == "" {
		p.node, p.point = node, g.at[nodeKey(node)]
		resp.Stack = g.in.stacks[node]
		return nil
	}
	at := g.m.at(node, req.GetPort())
	if req.GetOtherNodeId() != "" {
		for _, c := range slices.Sorted(maps.Keys(g.cables)) {
			l := g.cables[c]
			for i, end := range l.ends() {
				other := l.ends()[1-i]
				if end.node == node && other.node == req.GetOtherNodeId() && isCalled(end, l.of(i), at.port) && isCalled(other, l.of(1-i), req.GetOtherPort()) {
					p.cable, p.point = l, c
					at = end
				}
			}
		}
		if p.cable == nil {
			return errNotOnMap
		}
		resp.Down = !g.stands(p.cable, false)
		if st, by := g.m.linkSTP(p.cable); !resp.GetDown() && st == apiv1.TopologyLink_STP_STATE_BLOCKED {
			resp.StpBlocked, resp.StpReadAt = true, g.m.stpReadAt(by)
		}
	} else {
		socket, known := g.at[socketKey(at)]
		if g.m.ports[place{node, req.GetPort()}] == nil && !known && !slices.ContainsFunc(g.pluggedIn(), func(x pulledMAC) bool { return g.m.at(x.at.node, x.at.port) == at }) {
			return errNotOnMap
		}
		if !known {
			g.plug(at)
			socket = g.at[socketKey(at)]
		}
		names := []string{req.GetPort()}
		if at.port == req.GetPort() {
			names = g.all(at)
		}
		g.unplug(at, names)
		// If the others of a LAG are left, there can still be a cable that was only on this one.
		if p.point = -1; g.up(at, g.all(at), true) == 0 {
			p.point = socket
		} else {
			for _, c := range slices.Sorted(maps.Keys(g.cables)) {
				if l := g.cables[c]; l.has(at) >= 0 && g.stands(l, false) && !g.stands(l, true) {
					p.point = c
				}
			}
		}
		resp.Down = g.up(at, names, false) == 0
		if !resp.GetDown() && g.portBlocked(at, names) {
			resp.StpBlocked, resp.StpReadAt = true, g.m.stpReadAt(at.node)
		}
	}
	if resp.GetDown() || resp.GetStpBlocked() {
		p.point = -1
	}
	if all := g.members[at]; len(all) > 0 {
		// One that's down at its other end is no use either.
		whole := slices.DeleteFunc(slices.Clone(all), func(name string) bool {
			peer, ok := g.peers[place{at.node, name}]
			return ok && g.in.states[peer].down
		})
		left := g.up(at, whole, true)
		if p.cable != nil {
			left = 0
		}
		resp.Lag = &apiv1.WhatIfPulledResponse_Lag{Cables: asCount(len(all)), Up: asCount(g.up(at, whole, false)), Left: asCount(left)}
	}
	return nil
}

func asCount(n int) uint32 { return uint32(max(0, n)) } //nolint:gosec // there aren't that many

// isCalled reports whether a name is that of a cable's end, as the map has it.
func isCalled(end place, members map[string]bool, name string) bool {
	return end.port == name || end.port == "" && (name == "" || members[name])
}

// unplug takes the cables out of some ports, at both of their ends.
func (g *pullGraph) unplug(at place, names []string) {
	p := &g.pulled
	for _, name := range names {
		one := place{at.node, name}
		p.ports[one] = true
		if peer, ok := g.peers[one]; ok {
			p.ports[peer] = true
			continue
		}
		if g.in.states[one].down {
			continue
		}
		for _, l := range g.cables {
			i := l.has(at)
			if i < 0 || len(l.of(i)) > 0 && !l.of(i)[name] {
				continue
			}
			if other := l.ends()[1-i]; other.port != "" {
				p.fewer[other]++
			}
		}
	}
}

// tells reports whether a machine says who's on its ports.
func (g *pullGraph) tells(node string) bool {
	d := g.m.devices[node]
	return d != nil && !d.eye && d.switching && d.learned
}

// spot is where something is plugged in: the points that it can be reached at.
type spot struct {
	at     place
	points []int
	// through is a machine that it's behind, and that doesn't say so itself. If there are several, nobody knows
	// behind which it is, and it could be any of maybe.
	through string
	maybe   []string
	// twin is the same LAG on another switch, or -1 if there is one that nobody knows.
	shared bool
	twin   int
}

func (g *pullGraph) spot(x pulledMAC) spot {
	at := g.m.at(x.at.node, x.at.port)
	s, ok := g.spots[at]
	if !ok {
		s = g.findSpot(at)
		g.spots[at] = s
	}
	return s
}

func (g *pullGraph) findSpot(at place) spot {
	if g.plain(at) {
		// A router passes nothing on within a network, but whoever is on it has the same ways as the router itself.
		return spot{at: at, points: g.pointsOf(at.node), twin: -1}
	}
	s := spot{at: at, points: []int{g.plug(at)}, twin: -1}
	switch near := g.near[at]; {
	case len(near) == 1 && !g.tells(near[0]):
		s.through, s.points = near[0], []int{g.at[nodeKey(near[0])]}
		if leg, ok := g.legAt[at]; ok && !g.passes(near[0]) {
			s.points = []int{leg} // the switch hears it there, so it isn't on the far side of a router
		}
	case len(near) > 1:
		s.maybe = near
	}
	number := g.mlag(at)
	if s.shared = number != 0; !s.shared {
		return s
	}
	twins := g.pairedPorts(at, number)
	if len(twins) == 1 {
		s.twin = g.plug(twins[0])
	}
	return s
}

func (g *pullGraph) pairedPorts(at place, number int64) []place {
	var twins []place
	for p := range g.in.states {
		if to := g.m.at(p.node, p.port); p.node != at.node && g.in.states[p].mlag == number && g.linked(p.node, at.node) && !slices.Contains(twins, to) {
			twins = append(twins, to)
		}
	}
	return twins
}

func (g *pullGraph) mlag(at place) int64 {
	for _, name := range append([]string{at.port}, g.members[at]...) {
		if n := g.in.states[place{at.node, name}].mlag; n != 0 {
			return n
		}
	}
	return 0
}

func (g *pullGraph) linked(a, b string) bool {
	for _, l := range g.cables {
		if l.a.node == a && l.b.node == b || l.a.node == b && l.b.node == a {
			return true
		}
	}
	return false
}

// pulledGateway is a gateway, with the points that it's at. If there are none, nobody knows where it is.
type pulledGateway struct {
	*apiv1.WhatIfPulledResponse_Gateway
	points []int
	// named are the networks in which somebody names it.
	named map[spaceNet]bool
	// families is in how many IPv4 networks it is, and in how many of IPv6. An address of each is still one place.
	families map[bool]int
	// guessed says that it stands for the part that has most, and that the real one could be in another part.
	guessed bool
}

// routes reports whether a machine says that it routes, by what kind of device it is or by what it says to its
// neighbors. Many switches could, and say so, with one address to manage them by.
func (g *pullGraph) routes(node string) bool {
	d, n := g.m.devices[node], g.m.nodes[node]
	return d != nil && n != nil && !d.eye && (kindOfType[d.typ] == apiv1.TopologyNode_KIND_ROUTER || slices.Contains(n.GetCapabilities(), "router"))
}

// siteVLAN is a VLAN at a site. The same number can be another network elsewhere, also where a cable leads to.
type siteVLAN struct {
	site, space string
	vlan        int
}

func (p *puller) vlanAt(x pulledMAC, vlan int) siteVLAN {
	return siteVLAN{p.m.devices[x.at.node].site.GetId(), p.in.spaces[x.at.node], vlan}
}

type lostIn struct {
	vlan int
	spaceNet
}

type puller struct {
	*pullGraph
	networks []spaceNet
	gateways map[spaceNet][]*pulledGateway
	known    map[string]*pulledGateway
	verdicts map[string]*verdict
	// on is how many of the lost ones are on a machine, or behind one that doesn't say so itself. Each is on one. by are
	// the switches that know it.
	on map[string]uint32
	by map[string]bool
	// judgedIn are the networks and VLANs in which somebody loses the gateway, or may lose it.
	judgedIn map[lostIn]bool
	// vlans has the network of each VLAN, where everybody who has an address in it agrees.
	vlans map[siteVLAN]spaceNet
	// decided are the verdicts, goOn the names that mayGoOn returns, by VLAN and part, and left what portLeft has found out.
	decided map[string]ruling
	goOn    map[int]map[int]string
	left    map[string]bool
	// isGone is what gone has found out.
	isGone map[*pulledGateway]bool
	// anchored is what anchors returns, largest what bySize has found out, and weights are how many devices are on a machine.
	anchored []*pulledGateway
	largest  map[partOf]*pulledGateway
	weights  map[string]int
	// users are the devices that are known to use each gateway, and competed what compete has found out.
	users    map[*pulledGateway]map[string]bool
	competed map[string]theRest
	// off are the machines that are cut off, with what's pulled itself, and maybeOff those of which it can't be said. farSide is what beyond has found
	// out, and nodeAt are the machines by their points.
	off, maybeOff map[string]bool
	farSides      map[farSide]side
	held          map[int]bool
	fell          map[int]map[int]*apartFrom
	joins         map[view]func(n int) int
	nodeAt        map[int]string
	measuredIn    map[spaceNet][]*pulledGateway
	// lostOn are all devices that are cut off, by the group that they're in. The answer only lists some.
	lostOn map[*apiv1.WhatIfPulledResponse_Group][]string
	// inVLAN are the VLANs that each device is in.
	inVLAN map[string][]uint32
	// looks is how many times it was looked for another way, only to name it.
	looks int
	resp  *apiv1.WhatIfPulledResponse
}

// network returns the smallest known network that an address is in.
func (p *puller) network(a spaceAddress) (best spaceNet, ok bool) {
	for _, n := range p.networks {
		if n.space == a.space && n.net.Contains(a.ip) && (!ok || n.net.Bits() > best.net.Bits()) {
			best, ok = n, true
		}
	}
	return best, ok
}

func (p *puller) findNetworks() {
	seen := map[spaceNet]bool{}
	add := func(n spaceNet) {
		if n.net = n.net.Masked(); !seen[n] && n.net.IsValid() && !n.net.IsSingleIP() && !n.net.Addr().IsLinkLocalUnicast() {
			seen[n], p.networks = true, append(p.networks, n)
		}
	}
	for _, n := range p.in.networks {
		add(n)
	}
	for _, id := range slices.Sorted(maps.Keys(p.in.addresses)) {
		for _, n := range p.in.addresses[id] {
			add(n)
		}
	}
}

// gateway returns the gateway with a key, and starts it if it's new.
func (p *puller) gateway(key string, start func() *pulledGateway) *pulledGateway {
	if p.known[key] == nil {
		p.known[key] = start()
		p.known[key].named, p.known[key].families = map[spaceNet]bool{}, map[bool]int{}
		p.known[key].OnlySaysSo = true
	}
	return p.known[key]
}

func (p *puller) polledGateway(node string, ip netip.Addr) *pulledGateway {
	return p.gateway(node, func() *pulledGateway {
		return &pulledGateway{
			WhatIfPulledResponse_Gateway: &apiv1.WhatIfPulledResponse_Gateway{Name: p.m.nodes[node].GetName(), Address: ip.String(), NodeId: node, Pulled: node == p.pulled.node},
			points:                       p.pointsOf(node),
		}
	})
}

// serves adds a gateway to those of a network.
func (p *puller) serves(g *pulledGateway, n spaceNet, named bool) {
	if !slices.Contains(p.gateways[n], g) {
		p.gateways[n] = append(p.gateways[n], g)
		g.Networks = append(g.Networks, n.net.String())
		g.families[n.net.Addr().Is4()]++
	}
	if named {
		g.named[n], g.OnlySaysSo = true, false
	}
}

func (p *puller) findGateways() {
	virtual := map[spaceNet]bool{}
	for _, gw := range p.in.gateways {
		if n, ok := p.network(gw.spaceAddress); ok && gw.virtual {
			virtual[n] = true
		}
	}
	// An address in a network doesn't make a switch its gateway. It has to be a router, or say that it is.
	for _, node := range slices.Sorted(maps.Keys(p.in.addresses)) {
		if !p.routes(node) {
			continue
		}
		for _, a := range p.in.addresses[node] {
			if n, ok := p.network(spaceAddress{a.space, a.net.Addr()}); ok {
				g := p.polledGateway(node, a.net.Addr())
				p.serves(g, n, false)
				g.Virtual = g.GetVirtual() || virtual[n]
			}
		}
	}
	for _, gw := range p.in.gateways {
		n, ok := p.network(gw.spaceAddress)
		if !ok {
			continue
		}
		var g *pulledGateway
		switch {
		case gw.node != "" && p.m.nodes[gw.node] != nil:
			g = p.polledGateway(gw.node, gw.ip)
		case gw.virtual && gw.at == nil && len(p.gateways[n]) > 0:
			continue // it's at one of those
		default:
			g = p.gateway(gw.space+" "+gw.ip.String(), func() *pulledGateway {
				g := &pulledGateway{WhatIfPulledResponse_Gateway: &apiv1.WhatIfPulledResponse_Gateway{Name: gw.name, Address: gw.ip.String()}}
				if gw.at != nil {
					s := p.spot(*gw.at)
					g.points, g.NodeId, g.Port = s.points, s.at.node, s.at.port
					g.Pulled = p.pulled.node != "" && (s.through == p.pulled.node || s.at.node == p.pulled.node) || p.up(s.at, p.all(s.at), false) > 0 && p.up(s.at, p.all(s.at), true) == 0
				}
				return g
			})
		}
		p.serves(g, n, true)
		g.Virtual = g.GetVirtual() || gw.virtual
	}
	for n := range p.gateways {
		for _, g := range p.measured(n) {
			g.Measured = true
			if p.guessed(g, n) {
				g.GuessedFor = append(g.GuessedFor, n.net.String())
			}
		}
	}
}

// guessed reports whether a gateway is only one because it says that it routes, and is in several networks.
func (p *puller) guessed(g *pulledGateway, n spaceNet) bool {
	return !g.named[n] && p.passes(g.GetNodeId())
}

type outcome int

// What can come of it, from the best to the worst.
const (
	stays outcome = iota
	unknown
	anotherWay
	maybeWay
	anotherGateway
	onBoth
	lost
)

// verdict is what becomes of whoever is at some points, in a VLAN and a network.
type verdict struct {
	outcome
	reason   apiv1.WhatIfPulledResponse_Unknown_Reason
	gateways []*pulledGateway // that are lost
	router   bool             // something else that says that it routes is left
	// vlans says that it's another way, and that it isn't known whether the VLAN is on all of it.
	vlans bool
	// through is the switch that nobody reads, if that's why nobody knows.
	through string
	// absent says that it isn't connected with anything even now, such as on a port that's down. Then it stays as it is.
	absent bool
}

// open says that it can't be said.
func (v verdict) open() bool { return v.outcome == unknown }

func (p *puller) judge(points []int, vlan int, n spaceNet) *verdict {
	key := fmt.Sprint(points, vlan, n)
	v := p.verdicts[key]
	if v == nil {
		v = p.work(points, vlan, n)
		p.verdicts[key] = v
	}
	return v
}

// ruling is a verdict, with what there is to write down about it once somebody is counted by it.
type ruling struct {
	verdict
	cut, may, missing, way bool
	targets                []int
	read                   bool
	// routed says that the way can go through routers.
	routed bool
	// guessed says that it goes by the part that has most, and that this isn't certain.
	guessed bool
}

func (p *puller) work(points []int, vlan int, n spaceNet) *verdict {
	d := p.decide(points, vlan, n)
	p.guess(d, true)
	if d.cut || d.may {
		p.judgedIn[lostIn{vlan, n}] = true
	}
	if d.missing {
		p.missing(points, d, vlan)
	}
	if d.way {
		p.way(points, d, vlan)
	}
	return &d.verdict
}

// decide judges by the rules in the order in which they count: what's read comes first, and what nobody reads can only make it less certain.
func (p *puller) decide(points []int, vlan int, n spaceNet) ruling {
	key := fmt.Sprint(points, vlan, n)
	d, ok := p.decided[key]
	if !ok {
		d = p.decideAnew(points, vlan, n)
		p.decided[key] = d
	}
	return d
}

func (p *puller) decideAnew(points []int, vlan int, n spaceNet) (is ruling) {
	cant := func(why apiv1.WhatIfPulledResponse_Unknown_Reason) ruling {
		return ruling{verdict: verdict{outcome: unknown, reason: why}}
	}
	all, own := p.gateways[n], vlan
	against := p.restFor(points, vlan, n)
	reaches := func(v view, list []*pulledGateway) []*pulledGateway {
		if against.own {
			return p.reached(points, v, list)
		}
		return p.joinedWith(points, v, list)
	}
	if len(against.gateways) == 0 {
		return ruling{verdict: verdict{absent: true}}
	}
	before, vlan, rest := against.gateways, against.vlan, !against.own
	defer func() {
		// It's all the same which of the possible gateways it is if they can all be reached, or none of them.
		open := func(by theRest, v view) bool {
			left := len(p.joinedWith(points, v, by.possible))
			return by.guessed && (len(by.possible) == 0 || left > 0 && left < len(by.possible))
		}
		is.routed = rest
		is.guessed = !is.may && (open(against, view{vlan: against.vlan, after: true}) || against.read != nil && open(*against.read, view{vlan: against.vlan, after: true, read: true}))
	}()
	pointsOf := func(list []*pulledGateway) (all []int) {
		for _, g := range list {
			all = append(all, g.points...)
		}
		return all
	}
	// Whoever still reaches a gateway over what's read is judged by such ways alone: one through a machine that nobody reads is never certain, and
	// isn't needed. Only if there's none, it can make it less certain.
	unseen, read, base := len(p.between()) > 0, false, before
	after := reaches(view{vlan: vlan, after: true}, before)
	lostSome := !rest && len(after) < len(before)
	if unseen {
		known := before // those that count by what's read alone
		if against.read != nil {
			known = slices.DeleteFunc(slices.Clone(before), func(g *pulledGateway) bool { return !slices.Contains(against.read.gateways, g) })
		}
		if left := reaches(view{vlan: vlan, after: true, read: true}, known); len(left) > 0 {
			read, base = true, reaches(view{vlan: vlan, read: true}, before)
			lostSome = lostSome || !rest && len(left) < len(base)
			after = left
		} else if len(known) > 0 {
			base = known
		}
	}
	if rest && len(after) > 0 && (read || !unseen) {
		base = after // any of them will do
	}
	targets := pointsOf(base)
	// When spanning tree shows an active path to the same gateways, only branches on that active
	// path depend on what was pulled; untouched switches stay unaffected.
	touchView := view{vlan: vlan, read: read}
	if len(reaches(view{vlan: vlan, active: true, read: read}, base)) == len(base) {
		touchView.active = true
	}
	// Whoever can only reach the named gateway by the cables alone, and another router of the network in their own VLAN, uses one of the two, and
	// nobody can tell which: a switch doesn't always list all of its VLANs. So without either one, it can't be said.
	other, onOther := vlan, p.alsoServe(n)
	if against.own && own != vlan {
		if near := p.reached(points, view{vlan: own}, onOther); len(near) > 0 {
			other, onOther = own, near
			if len(after) > 0 && p.losesAll(points, own, near) {
				d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_ANOTHER_ROUTER)
				d.may = true
				return d
			}
		}
	}
	untouched := func() bool { return p.pulled.point < 0 || !p.touched(points, targets, touchView, rest) }
	// None of the ways has their VLAN, as far as the switches say. It must have been on the one that's pulled, since they're there. That it's on another
	// one as well is nowhere.
	if own != vlan && len(after) > 0 && !untouched() {
		after, targets = nil, pointsOf(before)
	}
	switch {
	case len(after) == 0:
		if len(reaches(view{vlan: vlan, active: true}, before)) == 0 {
			// The only mapped path was blocked by spanning tree, so the real active way isn't on the map.
			return cant(apiv1.WhatIfPulledResponse_Unknown_REASON_NO_WAY)
		}
		if s := p.mayGoOn(points, own); s != "" && slices.ContainsFunc(before, func(g *pulledGateway) bool { return !p.gone(g) }) {
			d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN)
			d.through, d.may, d.targets, d.missing = s, true, targets, true
			return d
		}
		// Somebody names one gateway, and there can be another one. Whoever uses that keeps it.
		if against.own && len(p.reached(points, view{vlan: other, after: true}, onOther)) > 0 {
			d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_ANOTHER_ROUTER)
			d.may = true
			return d
		}
		d := ruling{verdict: verdict{outcome: lost, gateways: before, router: len(reaches(view{vlan: own, after: true}, all)) > 0}, cut: true, missing: true, targets: targets}
		if rest {
			d.gateways, d.router = nil, false
		}
		return d
	case unseen && !read:
		// Nobody can vouch for the way that's left, so it isn't enough that one of several gateways is.
		if len(after) == len(before) && untouched() {
			return ruling{}
		}
		d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN)
		d.through, d.may = p.mayGoOn(points, vlan), true
		return d
	case lostSome:
		gone := slices.DeleteFunc(slices.Clone(before), func(g *pulledGateway) bool { return slices.Contains(after, g) })
		d := ruling{verdict: verdict{outcome: anotherGateway, gateways: gone}, targets: pointsOf(after), read: read}
		if p.pulled.point >= 0 && p.touched(points, d.targets, touchView, rest) {
			d.vlans = len(reaches(view{vlan: vlan, after: true, vouched: true, read: read}, after)) == 0
			d.way = true
		}
		return d
	case untouched():
		return ruling{}
	}
	d := ruling{verdict: verdict{outcome: anotherWay}, targets: targets, way: true, read: read}
	if len(reaches(view{vlan: vlan, after: true, sure: true, read: read}, base)) == 0 && len(reaches(view{vlan: vlan, sure: true, read: read}, base)) > 0 {
		d.outcome = maybeWay
	}
	d.vlans = len(reaches(view{vlan: vlan, after: true, vouched: true, read: read}, base)) == 0
	return d
}

// losesAll reports whether none of some gateways can be reached any more, or only through a machine that nobody reads if that wasn't so before.
func (p *puller) losesAll(points []int, vlan int, list []*pulledGateway) bool {
	return len(p.reached(points, view{vlan: vlan, after: true}, list)) == 0 ||
		len(p.reached(points, view{vlan: vlan, read: true}, list)) > 0 && len(p.reached(points, view{vlan: vlan, after: true, read: true}, list)) == 0
}

// touched reports whether some way from the points to the targets goes through what was pulled. through says that it can go through routers, too.
func (p *puller) touched(points, targets []int, v view, through bool) bool {
	if p.parts(v)[p.pulled.point] < 0 {
		return false
	}
	if slices.ContainsFunc(points, func(n int) bool { return slices.Contains(targets, n) }) {
		return false // it's right where a gateway is
	}
	branch, target := p.branches(targets, v, through)
	return slices.ContainsFunc(points, func(n int) bool { return n == p.pulled.point || branch[n] >= 0 && target >= 0 && branch[n] != target })
}

// way notes over which cable the other way goes: the first one that the shortest way until now doesn't take.
func (p *puller) way(points []int, d ruling, vlan int) {
	if p.looks++; p.looks > maxPulledLooks {
		return
	}
	before := p.path(points, d.targets, view{vlan: vlan, active: true, read: d.read}, d.routed)
	if before == nil {
		before = p.path(points, d.targets, view{vlan: vlan, read: d.read}, d.routed)
	}
	after := p.path(points, d.targets, view{vlan: vlan, after: true, sure: true, read: d.read}, d.routed)
	if after == nil {
		after = p.path(points, d.targets, view{vlan: vlan, after: true, read: d.read}, d.routed)
	}
	for i, n := range after {
		l := p.cables[n]
		if l == nil || slices.Contains(before, n) {
			continue
		}
		w := &apiv1.WhatIfPulledResponse_Way{WorkedOut: l.worked()}
		switch st, _ := p.m.linkSTP(l); st {
		case apiv1.TopologyLink_STP_STATE_BLOCKED:
			w.StpBlocked = true
		case apiv1.TopologyLink_STP_STATE_UNSPECIFIED, apiv1.TopologyLink_STP_STATE_UNKNOWN:
			w.StpUnknown = true
		}
		near, far := l.a, l.b
		if i > 0 && after[i-1] == p.plug(l.b) {
			near, far = far, near
		}
		w.NodeId, w.Name, w.Port, w.To = near.node, p.m.nodes[near.node].GetName(), near.port, p.m.nodes[far.node].GetName()
		for _, end := range l.ends() {
			w.VlansUnknown = w.GetVlansUnknown() || p.m.devices[end.node] != nil && (end.port == "" || !p.vlansRead(end))
		}
		if len(p.resp.GetWays()) < maxPulledWays && !slices.ContainsFunc(p.resp.GetWays(), func(o *apiv1.WhatIfPulledResponse_Way) bool {
			return o.GetNodeId() == w.GetNodeId() && o.GetPort() == w.GetPort() && o.GetTo() == w.GetTo()
		}) {
			p.resp.Ways = append(p.resp.Ways, w)
		}
		return
	}
}

// missing notes where there'd be another way if a VLAN were on it.
func (p *puller) missing(points []int, d ruling, vlan int) {
	if p.looks++; vlan == 0 || p.looks > maxPulledLooks {
		return
	}
	for _, n := range p.path(points, d.targets, view{after: true, read: true}, d.routed) {
		at, ok := p.sockets[n]
		if !ok || p.carries(at, vlan) {
			continue
		}
		m := &apiv1.WhatIfPulledResponse_MissingVlan{Name: p.m.nodes[at.node].GetName(), Port: at.port, Vlan: asCount(vlan)}
		if len(p.resp.GetMissingVlans()) < maxPulledWays && !slices.ContainsFunc(p.resp.GetMissingVlans(), func(o *apiv1.WhatIfPulledResponse_MissingVlan) bool {
			return o.GetName() == m.GetName() && o.GetPort() == m.GetPort() && o.GetVlan() == m.GetVlan()
		}) {
			p.resp.MissingVlans = append(p.resp.MissingVlans, m)
		}
		return
	}
}

// fate is what becomes of a device on one port.
type fate struct {
	verdict
	spot    spot
	network string
	quiet   bool
	cached  bool
}

// netsOf returns the networks that a MAC address is in, by its addresses. Whoever has one in a known IPv4 network is
// judged by that. For IPv6, hardly any gateway is known.
func (p *puller) netsOf(x pulledMAC) (nets []spaceNet) {
	for _, four := range []bool{true, false} {
		for _, a := range x.addresses {
			if n, ok := p.network(a); ok && a.ip.Is4() == four && !slices.Contains(nets, n) {
				nets = append(nets, n)
			}
		}
		if len(nets) > 0 {
			break
		}
	}
	return nets
}

// findVLANs works out which network a VLAN is. Some devices are on a port, and nobody has seen an address of
// theirs lately. One device alone can have a wrong address, so it takes two, and nobody who's in another network. Whoever
// is in several VLANs says nothing about which address goes with which.
func (p *puller) findVLANs(connections []connection) {
	who := map[siteVLAN]map[spaceNet]map[string]bool{}
	for _, c := range connections {
		nets := p.netsOf(c.pulledMAC)
		if len(c.vlans) != 1 || len(nets) != 1 || c.vlans[0] == 0 {
			continue
		}
		at := p.vlanAt(c.pulledMAC, c.vlans[0])
		if who[at] == nil {
			who[at] = map[spaceNet]map[string]bool{}
		}
		if who[at][nets[0]] == nil {
			who[at][nets[0]] = map[string]bool{}
		}
		who[at][nets[0]][c.device] = true
	}
	p.vlans = map[siteVLAN]spaceNet{}
	for at, nets := range who {
		for n, devices := range nets {
			if len(nets) == 1 && len(devices) > 1 && n.space == at.space {
				p.vlans[at] = n
			}
		}
	}
}

// connection is a device on a port, with all of its VLANs there.
type connection struct {
	pulledMAC
	vlans []int
}

func (p *puller) connections() []connection {
	var out []connection
	of := map[string][]int{}
	for _, x := range p.in.macs {
		at := p.m.at(x.at.node, x.at.port)
		i := slices.IndexFunc(of[x.device], func(i int) bool {
			return p.m.at(out[i].at.node, out[i].at.port) == at && slices.Equal(out[i].addresses, x.addresses)
		})
		if i < 0 {
			of[x.device] = append(of[x.device], len(out))
			out = append(out, connection{x, []int{x.vlan}})
			continue
		}
		c := &out[of[x.device][i]]
		c.vlans, c.quiet, c.cached = append(c.vlans, x.vlan), c.quiet && x.quiet, c.cached && x.cached
	}
	return out
}

// fateOf judges a connection, in all of its networks.
func (p *puller) fateOf(c connection) []fate {
	s := p.spot(c.pulledMAC)
	nets := p.netsOf(c.pulledMAC)
	if len(c.addresses) == 0 {
		for _, vlan := range c.vlans {
			if n, ok := p.vlans[p.vlanAt(c.pulledMAC, vlan)]; ok && !slices.Contains(nets, n) {
				nets = append(nets, n)
			}
		}
	}
	cant := func(why apiv1.WhatIfPulledResponse_Unknown_Reason, network string) fate {
		return fate{verdict{outcome: unknown, reason: why}, s, network, c.quiet, c.cached}
	}
	if len(nets) == 0 {
		nets = []spaceNet{{}} // it's still connected with the others, or it isn't
	}
	if s.maybe != nil && p.pulled.node != "" && slices.Contains(s.maybe, p.pulled.node) {
		return []fate{cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BEHIND_WHICH, netName(nets[0]))}
	}
	var out []fate
	for _, n := range nets {
		v := p.inVLANs(c, s.points, n)
		if v.outcome == lost && s.shared {
			// It's only on the other switch too if there's a way from there.
			if s.twin < 0 && slices.ContainsFunc(v.gateways, func(g *pulledGateway) bool { return !g.GetPulled() }) {
				v = verdict{outcome: unknown, reason: apiv1.WhatIfPulledResponse_Unknown_REASON_OTHER_SWITCH}
			} else if s.twin >= 0 {
				switch other := p.inVLANs(c, []int{s.twin}, n); other.outcome {
				case stays:
					if !other.absent {
						v.outcome = onBoth
					}
				case anotherWay, maybeWay, anotherGateway:
					v = other // the other switch isn't certain either
				case unknown:
					if other.through != "" {
						v = other
					}
				}
			}
		}
		out = append(out, fate{v, s, netName(n), c.quiet, c.cached})
	}
	return out
}

// netName is "" for a network that nobody knows.
func netName(n spaceNet) string {
	if !n.net.IsValid() {
		return ""
	}
	return n.net.String()
}

// inVLANs judges a connection in one network. If it's in several VLANs, only the network's own counts. If nobody knows
// which that is, a way in another one is no way to the gateway: it can be the same machine, and not answer there.
func (p *puller) inVLANs(c connection, points []int, n spaceNet) verdict {
	own := slices.DeleteFunc(slices.Clone(c.vlans), func(vlan int) bool { return p.vlans[p.vlanAt(c.pulledMAC, vlan)] != n })
	if len(own) == 0 {
		own = c.vlans
	}
	worst, dies, lives := verdict{outcome: unknown}, false, false
	for i, vlan := range own {
		v := *p.judge(points, vlan, n)
		dies, lives = dies || v.outcome == lost, lives || v.outcome != lost && v.outcome != unknown && !v.absent
		// In a VLAN that isn't this network's, there can be no way to begin with.
		if i == 0 || !v.absent && (worst.absent || worst.outcome == unknown || v.outcome != unknown && v.outcome > worst.outcome) {
			worst = v
		}
	}
	if dies && lives && !n.net.IsValid() {
		return verdict{} // one of them is enough to stay connected
	}
	if dies && lives {
		return verdict{outcome: unknown, reason: apiv1.WhatIfPulledResponse_Unknown_REASON_WHICH_VLAN}
	}
	for _, vlan := range own {
		if v := *p.judge(points, vlan, n); worst.outcome == lost && v.through != "" {
			return v
		}
	}
	return worst
}

// whatIfPulled works out who would lose their connection.
func whatIfPulled(in *pullInput, req *apiv1.WhatIfPulledRequest) (*apiv1.WhatIfPulledResponse, error) {
	return newPuller(in).answer(req)
}

func newPuller(in *pullInput) *puller {
	return &puller{pullGraph: newPullGraph(in), gateways: map[spaceNet][]*pulledGateway{}, known: map[string]*pulledGateway{}, verdicts: map[string]*verdict{}, on: map[string]uint32{}, by: map[string]bool{}, judgedIn: map[lostIn]bool{}, decided: map[string]ruling{}, goOn: map[int]map[int]string{}, left: map[string]bool{}, isGone: map[*pulledGateway]bool{}, largest: map[partOf]*pulledGateway{}, weights: map[string]int{}, competed: map[string]theRest{}, off: map[string]bool{}, maybeOff: map[string]bool{}, farSides: map[farSide]side{}, held: map[int]bool{}, fell: map[int]map[int]*apartFrom{}, joins: map[view]func(n int) int{}, measuredIn: map[spaceNet][]*pulledGateway{}, lostOn: map[*apiv1.WhatIfPulledResponse_Group][]string{}, inVLAN: map[string][]uint32{}, resp: &apiv1.WhatIfPulledResponse{}}
}

func (p *puller) answer(req *apiv1.WhatIfPulledRequest) (*apiv1.WhatIfPulledResponse, error) {
	if err := p.pull(req, p.resp); err != nil {
		return nil, err
	}
	p.settle()
	p.findNetworks()
	p.findGateways()
	connections := p.connections()
	p.findVLANs(connections)
	for _, c := range connections {
		if s := p.spot(c.pulledMAC); !c.quiet {
			p.weights[cmp.Or(s.through, s.at.node)]++
		}
	}
	p.findUsers(connections)
	others, groups, total := p.countDevices(connections)
	left := p.placeless(others, groups)
	p.behind()
	p.countPlaceless(left)
	p.putGroups(groups, total, nil)
	for _, m := range p.resp.GetBehind() {
		m.Devices = p.on[m.GetNodeId()]
	}
	p.countEyes()
	p.putGateways()
	p.goesBy(req)
	r := p.resp
	slices.SortFunc(r.Unknown, func(a, b *apiv1.WhatIfPulledResponse_Unknown) int {
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), cmp.Compare(a.GetReason(), b.GetReason()), strings.Compare(a.GetNetwork(), b.GetNetwork()), strings.Compare(a.GetThrough(), b.GetThrough()))
	})
	r.SitesRead, r.Apart = asCount(len(p.in.sites)), p.apart()
	// There can be more if what's cut off doesn't say who's on it.
	r.AtLeast = r.GetSitesRead() > 0 || r.GetOnlyRouterKnows() > 0 || len(r.GetGoesBy()) > 0 || slices.ContainsFunc(r.GetBehind(), func(m *apiv1.WhatIfPulledResponse_Machine) bool {
		return !m.GetWayUnknown() && (!m.GetRead() && m.GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT || m.GetStale())
	})
	return r, nil
}

// countDevices returns the devices whose place is known, the groups that the lost ones are in, and how many are on each port and machine.
func (p *puller) countDevices(connections []connection) (machines map[string]bool, groups map[string]*pulledGroup, total map[place]map[string]bool) {
	machines, groups, total = p.machines(), map[string]*pulledGroup{}, map[place]map[string]bool{}
	fates := map[string][]fate{}
	for _, x := range connections {
		at := p.m.at(x.at.node, x.at.port)
		for _, vlan := range x.vlans {
			if v := asCount(vlan); v != 0 && !slices.Contains(p.inVLAN[x.device], v) {
				p.inVLAN[x.device] = append(p.inVLAN[x.device], v)
			}
		}
		for _, k := range []place{at, {node: at.node}} {
			if total[k] == nil {
				total[k] = map[string]bool{}
			}
			total[k][x.device] = true
		}
		if p.in.eyeDevices[x.device] {
			continue
		}
		if x.device != "" && machines[x.device] {
			p.fateOf(x) // a server can say that it's a bridge: this notes the VLANs that it's cut off in, for behind
			continue
		}
		fates[x.device] = append(fates[x.device], p.fateOf(x)...)
	}

	r := p.resp
	type why struct {
		reason  apiv1.WhatIfPulledResponse_Unknown_Reason
		network string
		through string
	}
	unknowns := map[why]uint32{}
	gone := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(fates)) {
		list := fates[id]
		worst := slices.MaxFunc(list, func(a, b fate) int { return cmp.Compare(a.outcome, b.outcome) })
		// If it's cut off in several places, it's listed where it is now.
		if i := slices.IndexFunc(list, func(f fate) bool { return f.outcome == lost && !f.quiet }); worst.outcome == lost && i >= 0 {
			worst = list[i]
		}
		// Where it was last heard isn't a connection that it has, and one that depends on something else isn't certain.
		keeps := slices.ContainsFunc(list, func(f fate) bool { return !f.quiet && (f.outcome == stays && !f.absent || f.outcome == onBoth) })
		quiet := !slices.ContainsFunc(list, func(f fate) bool { return !f.quiet })
		if worst.outcome == lost && keeps {
			r.AlsoElsewhere++
			continue
		}
		if worst.outcome == lost {
			for _, f := range list {
				if !f.quiet && (f.outcome == anotherWay || f.outcome == maybeWay || f.outcome == anotherGateway) && (worst.outcome == lost || f.outcome < worst.outcome) {
					worst = f
				}
			}
		}
		// It's one device, so if it may keep a connection somewhere, nobody can say that it's cut off.
		if i := slices.IndexFunc(list, func(f fate) bool { return f.outcome == unknown && f.through != "" && !f.quiet }); worst.outcome == lost && i >= 0 {
			worst = list[i]
		}
		if quiet && !slices.ContainsFunc(list, func(f fate) bool { return !f.absent }) {
			// Its port is down, so it isn't there any more. It could be anywhere.
			gone[id] = true
			continue
		}
		if worst.outcome == lost && !slices.ContainsFunc(list, func(f fate) bool { return !f.cached }) {
			r.OnlyRouterKnows++
			continue
		}
		switch worst.outcome {
		case unknown:
			if !keeps {
				unknowns[why{worst.reason, worst.network, worst.through}]++
				p.list(id, worst.spot, true, groups)
			}
		case anotherWay, maybeWay:
			if worst.outcome == anotherWay {
				r.AnotherWay++
			} else {
				r.MaybeAnotherWay++
			}
			if slices.ContainsFunc(list, func(f fate) bool { return f.vlans }) {
				r.AnotherWayVlansUnknown++
			}
		case anotherGateway:
			r.AnotherGateway++
			if slices.ContainsFunc(list, func(f fate) bool { return f.vlans }) {
				r.AnotherWayVlansUnknown++
			}
		case onBoth:
			r.AlsoOnAnotherSwitch++
		case lost:
			p.lose(id, list, worst, groups)
			if quiet {
				r.Quiet++
			}
		case stays:
		}
	}
	for w, n := range unknowns {
		r.Unknown = append(r.Unknown, &apiv1.WhatIfPulledResponse_Unknown{Reason: w.reason, Network: w.network, Devices: n, Through: w.through})
	}
	for id := range fates {
		machines[id] = !gone[id]
	}
	for _, c := range connections {
		if gone[c.device] {
			p.in.placeless = append(p.in.placeless, c.pulledMAC)
		}
	}
	return machines, groups, total
}

type pulledGroup struct {
	*apiv1.WhatIfPulledResponse_Group
	ports map[string]int
	// through is the node that they're behind.
	through string
}

// lose counts a device that has no way left.
func (p *puller) lose(id string, list []fate, worst fate, groups map[string]*pulledGroup) {
	r, d := p.resp, p.in.owners[id]
	r.Devices++
	if d.critical {
		r.Critical++
	}
	if d.known {
		r.Known++
	}
	told := map[*pulledGateway]bool{}
	router := false
	for _, f := range list {
		router = router || f.router
		for _, g := range f.gateways {
			if f.outcome == lost && !told[g] {
				told[g] = true
				g.LostBy++
			}
		}
	}
	if router {
		r.StillHasRouter++
	}
	p.on[cmp.Or(worst.spot.through, worst.spot.at.node)]++
	p.by[worst.spot.at.node] = true
	p.list(id, worst.spot, false, groups)
}

// list puts a device among those of its switch, or of what it's behind there.
func (p *puller) list(id string, s spot, may bool, groups map[string]*pulledGroup) {
	d, at := p.in.owners[id], s.at
	key := fmt.Sprint(at.node, " ", s.through, " ", may)
	if groups[key] == nil {
		groups[key] = &pulledGroup{&apiv1.WhatIfPulledResponse_Group{NodeId: at.node, Name: p.m.nodes[at.node].GetName(), Through: p.m.nodes[s.through].GetName(), May: may}, map[string]int{}, s.through}
	}
	g := groups[key]
	g.Devices++
	if at.port != "" {
		g.ports[at.port]++
	}
	p.lostOn[g.WhatIfPulledResponse_Group] = append(p.lostOn[g.WhatIfPulledResponse_Group], id)
	g.List = append(g.List, &apiv1.WhatIfPulledResponse_Device{Device: &apiv1.Named{Id: id, Name: d.name}, Critical: d.critical, Known: d.known, Port: at.port, Vlans: slices.Sorted(slices.Values(p.inVLAN[id]))})
	for _, v := range p.inVLAN[id] {
		if !slices.Contains(g.Vlans, v) {
			g.Vlans = append(g.Vlans, v)
		}
	}
}

// sortPulled puts the critical ones first, and then those that somebody knows.
func sortPulled(list []*apiv1.WhatIfPulledResponse_Device) {
	slices.SortFunc(list, func(a, b *apiv1.WhatIfPulledResponse_Device) int {
		return cmp.Or(oldLast(a.GetCritical(), b.GetCritical()), oldLast(a.GetKnown(), b.GetKnown()), strings.Compare(a.GetDevice().GetName(), b.GetDevice().GetName()), strings.Compare(a.GetDevice().GetId(), b.GetDevice().GetId()))
	})
}

func (p *puller) putGroups(groups map[string]*pulledGroup, total map[place]map[string]bool, rank map[string]int) {
	for _, g := range groups {
		sortPulled(g.List)
		prioritizeServers(g.List, rank)
		g.Ports = slices.SortedFunc(maps.Keys(g.ports), func(a, b string) int {
			order := func(port string) int {
				if known := p.m.ports[place{g.GetNodeId(), port}]; known != nil {
					return known.order
				}
				return 1 << 30
			}
			return cmp.Or(order(a)-order(b), strings.Compare(a, b))
		})
		slices.Sort(g.Vlans)
		g.ThroughNodeId, g.PortsDeviceId = g.through, p.m.nodes[g.GetNodeId()].GetDevice().GetId()
		if through := p.m.nodes[g.through]; g.through != "" {
			g.DeviceId = through.GetDevice().GetId()
		} else {
			g.DeviceId = p.m.nodes[g.GetNodeId()].GetDevice().GetId()
		}
		// A query finds whole ports and whole switches. It mustn't find more than what's lost.
		if d := p.m.devices[g.GetNodeId()]; total != nil && d != nil && d.device != nil {
			whole := with("switch", d.device.GetId())
			if int(g.GetDevices()) >= len(total[place{node: g.GetNodeId()}]) {
				g.Query = whole
			} else if len(g.Ports) == 1 && g.ports[g.Ports[0]] >= len(total[place{g.GetNodeId(), g.Ports[0]}]) {
				g.Query = whole + " " + with("switch.port", g.Ports[0])
			}
		}
		p.resp.Groups = append(p.resp.Groups, g.WhatIfPulledResponse_Group)
	}
	slices.SortFunc(p.resp.Groups, func(a, b *apiv1.WhatIfPulledResponse_Group) int {
		return cmp.Or(oldLast(!a.GetMay(), !b.GetMay()), cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetNodeId(), b.GetNodeId()), strings.Compare(a.GetThrough(), b.GetThrough()))
	})
	var wanted []int
	for _, g := range p.resp.GetGroups() {
		wanted = append(wanted, len(g.GetList()))
	}
	most := share(wanted, maxPulledDevices)
	for _, g := range p.resp.GetGroups() {
		if n := len(g.GetList()); n > most {
			g.List, g.More = g.GetList()[:most], asCount(n-most)
		}
	}
}

// between are the machines that pass on what others say, and of which nobody knows what else is connected to them: switches that nobody polls and
// that others are connected through, and those at a site that wasn't read for this.
func (g *pullGraph) between() []string {
	if g.inBetween != nil {
		return g.inBetween
	}
	sides := map[string]map[string]bool{}
	for _, l := range g.m.links {
		for i, end := range l.ends() {
			other := l.ends()[1-i].node
			if d := g.m.devices[other]; len(l.now) == 0 || g.m.devices[end.node] != nil || g.m.nodes[end.node].GetKind() != apiv1.TopologyNode_KIND_SWITCH || d == nil || d.eye {
				continue
			}
			if sides[end.node] == nil {
				sides[end.node] = map[string]bool{}
			}
			sides[end.node][other] = true
		}
	}
	g.inBetween, g.unseen = []string{}, map[int]bool{}
	for id := range g.m.nodes {
		d := g.m.devices[id]
		if len(sides[id]) > 1 || g.in.sites != nil && d != nil && !slices.Contains(g.in.sites, d.site.GetId()) && g.passes(id) {
			g.inBetween = append(g.inBetween, id)
			g.unseen[g.point(nodeKey(id))] = true
		}
	}
	slices.Sort(g.inBetween)
	return g.inBetween
}

// mayGoOn returns the name of one of those that some points are still connected to. It can have another way. "": there's none.
func (p *puller) mayGoOn(points []int, vlan int) string {
	if len(p.between()) == 0 {
		return ""
	}
	after := p.parts(view{vlan: vlan, after: true})
	names := p.goOn[vlan]
	if names == nil {
		names = map[int]string{}
		for _, id := range p.between() {
			if at := after[p.point(nodeKey(id))]; at >= 0 && names[at] == "" {
				names[at] = or(p.m.nodes[id].GetName(), "a switch")
			}
		}
		p.goOn[vlan] = names
	}
	for _, n := range points {
		if name := names[after[n]]; after[n] >= 0 && name != "" {
			return name
		}
	}
	return ""
}

// gone reports whether no way at all can lead to a gateway any more: it's pulled itself, or what's pulled was all that it was connected with. One
// that's read and has other ports up could still be reached over something that nobody reads. If several routers share its address, it isn't gone with one.
func (p *puller) gone(g *pulledGateway) bool {
	is, ok := p.isGone[g]
	if !ok {
		is = p.findGone(g)
		p.isGone[g] = is
	}
	return is
}

func (p *puller) findGone(g *pulledGateway) bool {
	switch d := p.m.devices[g.GetNodeId()]; {
	case g.GetVirtual():
		return false
	case g.GetPulled():
		return true
	case d != nil && g.GetPort() == "":
		return !p.portLeft(g.GetNodeId())
	}
	after := p.parts(view{after: true})
	for id := range p.m.nodes {
		if n := p.point(nodeKey(id)); after[n] >= 0 && !slices.Contains(g.points, n) && slices.ContainsFunc(g.points, func(to int) bool { return after[to] == after[n] }) {
			return false // it's still connected to somebody
		}
	}
	return len(g.points) > 0
}

// portLeft reports whether a machine has a port that's up, besides what's pulled. If nobody knows its ports, it can have one.
func (p *puller) portLeft(node string) bool {
	if left, ok := p.left[node]; ok {
		return left
	}
	// What's in the machine or the cable that's pulled is out, too.
	out := map[string]bool{}
	for _, l := range p.cables {
		for i, end := range l.ends() {
			if end.node != node || p.pulled.cable != l && (p.pulled.node == "" || l.ends()[1-i].node != p.pulled.node) {
				continue
			}
			names := p.members[end]
			if len(l.of(i)) > 0 {
				names = slices.Collect(maps.Keys(l.of(i)))
			}
			for _, name := range append([]string{end.port}, names...) {
				out[name] = true
			}
		}
	}
	known, left := false, false
	for at, s := range p.in.states {
		if at.node != node || !s.physical {
			continue
		}
		known = true
		left = left || !s.down && !p.pulled.ports[at] && !out[at.port]
	}
	p.left[node] = left || !known
	return p.left[node]
}

// behind lists the machines that are cut off, those of which that can't be said, and what was picked.
func (p *puller) behind() {
	judged := slices.SortedFunc(maps.Keys(p.judgedIn), func(a, b lostIn) int {
		return cmp.Or(cmp.Compare(a.vlan, b.vlan), strings.Compare(a.space, b.space), strings.Compare(a.net.String(), b.net.String()))
	})
	for _, id := range slices.Sorted(maps.Keys(p.m.nodes)) {
		if d := p.m.devices[id]; d != nil && d.eye {
			continue
		}
		picked := id == p.pulled.node
		// It's asked as for a device on it whose network nobody knows.
		itself := p.decide(p.pointsOf(id), 0, spaceNet{})
		off, open, through := itself.cut, itself.open(), itself.through
		p.guess(itself, itself.cut || itself.may)
		// A switch can stay connected, and lose one VLAN. That only matters where somebody in it is lost, or where nobody knows who's in it.
		if m := p.machine(id); m.GetDevices() > 0 || !m.GetRead() || m.GetStale() {
			cut, may := false, ""
			for _, c := range judged {
				if m.GetDevices() > 0 || p.sharesVLAN(id, c.vlan) {
					d := p.decide(p.pointsOf(id), c.vlan, c.spaceNet)
					cut, may = cut || d.cut, or(may, d.through)
				}
			}
			if !off && (cut || may != "") {
				off, through = cut, may
			}
		}
		// One that nobody reads, and that others are connected through, is only in it if it has no way at all any more. It's all the same what else is
		// connected to it.
		if !picked && len(p.between()) > 0 && p.unseen[p.point(nodeKey(id))] && !itself.cut && (!itself.may || !itself.missing) {
			continue
		}
		off = off && through == ""
		wayUnknown := !picked && !off && (through != "" || open)
		if !picked && !off && !wayUnknown {
			continue
		}
		p.off[id], p.maybeOff[id] = !wayUnknown, wayUnknown
		m := p.machine(id)
		m.Picked = picked
		m.WayUnknown, m.Through = wayUnknown, through
		p.resp.Behind = append(p.resp.Behind, m)
	}
	slices.SortStableFunc(p.resp.Behind, func(a, b *apiv1.WhatIfPulledResponse_Machine) int {
		return cmp.Or(oldLast(a.GetPicked(), b.GetPicked()), oldLast(!a.GetWayUnknown(), !b.GetWayUnknown()), cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.GetName(), b.GetName()))
	})
}

// guess notes that an answer goes by a side that could be the wrong one.
func (p *puller) guess(d ruling, matters bool) {
	p.resp.GatewaySideUnknown = p.resp.GetGatewaySideUnknown() || d.guessed && matters
}

func (p *puller) machine(id string) *apiv1.WhatIfPulledResponse_Machine {
	n := p.m.nodes[id]
	m := &apiv1.WhatIfPulledResponse_Machine{
		NodeId: id, Name: n.GetName(), Kind: n.GetKind(), Read: p.tells(id), Stale: n.GetPolled() && n.GetStale(), LastSeenAt: n.GetLastSeenAt(), Devices: p.on[id], Critical: p.in.critical[n.GetDevice().GetId()],
		DeviceId: n.GetDevice().GetId(),
	}
	if n.GetPolled() {
		return m
	}
	// All that's known of where it is, is the port of the switch that hears it.
	for at, near := range p.near {
		on := p.m.nodes[at.node]
		if !on.GetPolled() || !slices.Contains(near, id) || m.GetOn() != "" && cmp.Or(strings.Compare(m.GetOn(), on.GetName()), strings.Compare(m.GetPort(), at.port)) <= 0 {
			continue
		}
		m.Port, m.On, m.OnDeviceId, m.Vlans = at.port, on.GetName(), on.GetDevice().GetId(), nil
		for _, name := range append([]string{at.port}, p.members[at]...) {
			for vlan, is := range p.in.states[place{at.node, name}].vlans {
				if v := asCount(vlan); is && v != 0 && !slices.Contains(m.GetVlans(), v) {
					m.Vlans = append(m.Vlans, v)
				}
			}
		}
		slices.Sort(m.Vlans)
		m.Vlans = m.GetVlans()[:min(20, len(m.GetVlans()))]
	}
	return m
}

// goesBy lists the switches that this goes by and that can't be relied on, apart from those that are cut off.
func (p *puller) goesBy(req *apiv1.WhatIfPulledRequest) {
	ids := maps.Clone(p.by)
	for id := range p.on {
		if p.m.nodes[id].GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT {
			ids[id] = true
		}
	}
	// If a machine is at the other end of the cable, it's about that one. Otherwise only the switch can say who's on the port.
	if at := p.m.at(req.GetNodeId(), req.GetPort()); p.pulled.node == "" && p.pulled.cable == nil && len(p.near[at]) == 0 {
		ids[req.GetNodeId()] = true
	}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		if d := p.m.devices[id]; d != nil && d.eye || slices.ContainsFunc(p.resp.GetBehind(), func(m *apiv1.WhatIfPulledResponse_Machine) bool { return m.GetNodeId() == id }) {
			continue
		}
		if m := p.machine(id); !m.GetRead() || m.GetStale() {
			p.resp.GoesBy = append(p.resp.GoesBy, m)
		}
	}
}

// eyeLoss separates an eye losing its connection from one that stays
// connected but would no longer hear some of its attached networks.
type eyeLoss struct {
	cut, unknown bool
	through      string
	lost         map[spaceNet]bool
}

// Without a named interface on the map, heardAt uses a
// current address on this card or a known VLAN to place a network.
func (p *puller) heardAt(e pulledEye, x pulledMAC) []spaceNet {
	var nets []spaceNet
	vlan, known := p.vlans[p.vlanAt(x, x.vlan)]
	for _, n := range e.hears {
		if slices.ContainsFunc(x.addresses, func(a spaceAddress) bool { return a.space == n.space && n.net.Contains(a.ip) }) ||
			len(x.addresses) == 0 && known && n == vlan {
			nets = append(nets, n)
		}
	}
	return nets
}

func (p *puller) lossOfEye(e pulledEye) eyeLoss {
	var own []spaceNet
	for _, n := range e.hears {
		if n.net = n.net.Masked(); len(p.gateways[n]) > 0 {
			own = append(own, n)
		}
	}
	if len(own) == 0 {
		own = []spaceNet{{}}
	}
	loss := eyeLoss{lost: map[spaceNet]bool{}}
	stays, off := false, false
	kept := map[spaceNet]bool{}
	see := func(points []int, vlan int, attached []spaceNet) {
		nets := attached
		if len(nets) == 0 {
			// Without a link to a particular network we can still tell
			// whether the whole eye is cut off, as for any other device.
			nets = own
		}
		for _, n := range nets {
			d := p.decide(points, vlan, n)
			p.guess(d, d.cut || d.may)
			off, stays = off || d.cut, stays || !d.cut && !d.open() && !d.absent
			loss.through = or(loss.through, d.through)
			if len(attached) > 0 {
				if d.cut {
					loss.lost[n] = true
				} else {
					kept[n] = true
				}
			}
		}
	}
	// The switch and the eye can both report the same link.
	byLeg := map[int][]spaceNet{}
	for iface, nets := range e.byInterface {
		if leg, ok := p.at[legKey(place{"e-" + e.id, iface})]; ok {
			byLeg[leg] = nets
		}
	}
	placed := map[int]bool{}
	for _, x := range e.at {
		s := p.spot(x)
		nets := byLeg[s.points[0]]
		if len(nets) == 0 {
			nets = p.heardAt(e, x)
		}
		see(s.points, x.vlan, nets)
		for _, n := range s.points {
			placed[n] = true
		}
	}
	for _, n := range p.legs["e-"+e.id] {
		if !placed[n] {
			see([]int{n}, 0, byLeg[n])
		}
	}
	if stays {
		loss.through = ""
		for n := range kept {
			delete(loss.lost, n)
		}
	} else {
		loss.cut = off && loss.through == ""
		loss.unknown = !loss.cut
	}
	return loss
}

func (p *puller) countEyes() {
	losses := map[string]eyeLoss{}
	for _, e := range p.in.eyes {
		if !e.elsewhere {
			losses[e.id] = p.lossOfEye(e)
		}
	}
	for _, e := range p.in.eyes {
		loss := losses[e.id]
		partial := !loss.cut && !loss.unknown
		if partial && (len(loss.lost) == 0 || e.off) {
			continue
		}
		out := &apiv1.WhatIfPulledResponse_Eye{Name: e.name, Unknown: loss.unknown, Through: loss.through, OnlyHears: partial}
		if !partial {
			out.Switches = e.reads
		}
		for _, n := range e.hears {
			if partial && !loss.lost[n] {
				continue
			}
			if !slices.ContainsFunc(p.in.eyes, func(o pulledEye) bool {
				other := losses[o.id]
				return o.id != e.id && !o.off && !other.cut && !other.unknown && slices.ContainsFunc(o.hears, func(x spaceNet) bool {
					return !other.lost[x] && x.space == n.space && x.net.Bits() <= n.net.Bits() && x.net.Overlaps(n.net)
				})
			}) {
				out.Networks = append(out.Networks, n.net.String())
			}
		}
		if !partial || len(out.Networks) > 0 {
			p.resp.Eyes = append(p.resp.Eyes, out)
		}
	}
}

func (p *puller) putGateways() {
	for _, key := range slices.Sorted(maps.Keys(p.known)) {
		g := p.known[key]
		for n, all := range p.gateways {
			if len(all) == 1 && all[0] == g && g.GetPulled() {
				g.OnlyFor = append(g.OnlyFor, n.net.String())
			}
		}
		slices.Sort(g.OnlyFor)
		slices.Sort(g.GuessedFor)
		p.resp.Gateways = append(p.resp.Gateways, g.WhatIfPulledResponse_Gateway)
	}
	slices.SortStableFunc(p.resp.Gateways, func(a, b *apiv1.WhatIfPulledResponse_Gateway) int { return cmp.Compare(b.GetLostBy(), a.GetLostBy()) })
}
