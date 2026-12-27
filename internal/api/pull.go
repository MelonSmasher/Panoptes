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
	id, name string
	at       []pulledMAC // where its own MACs are
	hears    []spaceNet
	reads    []string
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
	}
	return n
}

func (g *pullGraph) join(a, b int) {
	g.next[a], g.next[b] = append(g.next[a], b), append(g.next[b], a)
}

// passes reports whether a machine passes on what others say to each other. An eye doesn't, and a router doesn't
// within a network. One that also works as a switch isn't known as that, so then it can't be said.
func (g *pullGraph) passes(node string) bool {
	d := g.m.devices[node]
	return (d == nil || !d.eye) && g.m.nodes[node].GetKind() != apiv1.TopologyNode_KIND_ROUTER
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

// path returns the shortest way between two sets of points, or nil.
func (g *pullGraph) path(from, to []int, v view) []int {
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
		for _, next := range g.next[n] {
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
func (g *pullGraph) branches(targets []int, v view) (branch []int, target int) {
	key := fmt.Sprint(targets, v)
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
			return append(slices.Clone(g.next[n]), end)
		}
		return g.next[n]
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
		return spot{at: at, points: []int{g.at[nodeKey(at.node)]}, twin: -1}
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
	var twins []place
	for p := range g.in.states {
		if to := g.m.at(p.node, p.port); p.node != at.node && g.in.states[p].mlag == number && g.linked(p.node, at.node) && !slices.Contains(twins, to) {
			twins = append(twins, to)
		}
	}
	if len(twins) == 1 {
		s.twin = g.plug(twins[0])
	}
	return s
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
	// cuts are the networks and VLANs in which somebody loses the gateway.
	cuts map[lostIn]bool
	// vlans has the network of each VLAN, where everybody who has an address in it agrees.
	vlans map[siteVLAN]spaceNet
	// mays are the same where they may lose it.
	mays map[lostIn]bool
	// decided are the verdicts, goOn the names that mayGoOn returns, by VLAN and part, and left what portLeft has found out.
	decided map[string]ruling
	goOn    map[int]map[int]string
	left    map[string]bool
	// isGone is what gone has found out.
	isGone map[*pulledGateway]bool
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

// measured returns the gateways that a network is measured against: those that somebody names. If nobody does, it's
// those that are routers, or have an address in several networks.
func (p *puller) measured(n spaceNet) []*pulledGateway {
	named := slices.DeleteFunc(slices.Clone(p.gateways[n]), func(g *pulledGateway) bool { return !g.named[n] })
	if len(named) > 0 {
		return named
	}
	return slices.DeleteFunc(slices.Clone(p.gateways[n]), func(g *pulledGateway) bool {
		return p.passes(g.GetNodeId()) && g.families[n.net.Addr().Is4()] < 2
	})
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
}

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
}

func (p *puller) work(points []int, vlan int, n spaceNet) *verdict {
	d := p.decide(points, vlan, n)
	if d.cut {
		p.cuts[lostIn{vlan, n}] = true
	}
	if d.may {
		p.mays[lostIn{vlan, n}] = true
	}
	if d.missing {
		p.missing(points, d.targets, vlan)
	}
	if d.way {
		p.way(points, d.targets, vlan, d.read)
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

func (p *puller) decideAnew(points []int, vlan int, n spaceNet) ruling {
	cant := func(why apiv1.WhatIfPulledResponse_Unknown_Reason) ruling {
		return ruling{verdict: verdict{outcome: unknown, reason: why}}
	}
	all, named := p.gateways[n], p.measured(n)
	if len(named) == 0 {
		return cant(apiv1.WhatIfPulledResponse_Unknown_REASON_NO_GATEWAY)
	}
	reaches := func(v view, list []*pulledGateway) (found []*pulledGateway) {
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
	before := reaches(view{vlan: vlan}, named)
	if len(before) == 0 {
		if !slices.ContainsFunc(named, func(g *pulledGateway) bool { return len(g.points) > 0 }) {
			return cant(apiv1.WhatIfPulledResponse_Unknown_REASON_GATEWAY_NOT_PLACED)
		}
		return cant(apiv1.WhatIfPulledResponse_Unknown_REASON_NO_WAY)
	}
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
	lostSome := len(after) < len(before)
	if unseen {
		if left := reaches(view{vlan: vlan, after: true, read: true}, before); len(left) > 0 {
			read, base = true, reaches(view{vlan: vlan, read: true}, before)
			lostSome = lostSome || len(left) < len(base)
			after = left
		}
	}
	targets := pointsOf(base)
	// When spanning tree shows an active path to the same gateways, only branches on that active
	// path depend on what was pulled; untouched switches stay unaffected.
	touchView := view{vlan: vlan, read: read}
	if len(reaches(view{vlan: vlan, active: true, read: read}, base)) == len(base) {
		touchView.active = true
	}
	untouched := func() bool { return p.pulled.point < 0 || !p.touched(points, targets, touchView) }
	switch {
	case len(after) == 0:
		if len(reaches(view{vlan: vlan, active: true}, before)) == 0 {
			// The only mapped path was blocked by spanning tree, so the real active way isn't on the map.
			return cant(apiv1.WhatIfPulledResponse_Unknown_REASON_NO_WAY)
		}
		if s := p.mayGoOn(points, vlan); s != "" && slices.ContainsFunc(before, func(g *pulledGateway) bool { return !p.gone(g) }) {
			d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN)
			d.through, d.may, d.targets, d.missing = s, true, targets, true
			return d
		}
		return ruling{verdict: verdict{outcome: lost, gateways: before, router: len(reaches(view{vlan: vlan, after: true}, all)) > 0}, cut: true, missing: true, targets: targets}
	case unseen && !read:
		if !lostSome && untouched() {
			return ruling{}
		}
		d := cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BETWEEN)
		d.through, d.may = p.mayGoOn(points, vlan), true
		return d
	case lostSome:
		gone := slices.DeleteFunc(slices.Clone(before), func(g *pulledGateway) bool { return slices.Contains(after, g) })
		d := ruling{verdict: verdict{outcome: anotherGateway, gateways: gone}, targets: pointsOf(after), read: read}
		if p.pulled.point >= 0 && p.touched(points, d.targets, touchView) {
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

// readWay reports whether some points still have a way in a VLAN over what's read to any gateway of some networks. It only says no if there's something that
// nobody reads: without that, there's nothing to doubt.
func (p *puller) readWay(points []int, vlan int, networks []spaceNet) bool {
	if len(p.between()) == 0 {
		return true
	}
	after := p.parts(view{vlan: vlan, after: true, read: true})
	for _, n := range networks {
		for _, g := range p.measured(n) {
			if slices.ContainsFunc(g.points, func(to int) bool {
				return after[to] >= 0 && slices.ContainsFunc(points, func(from int) bool { return after[from] == after[to] })
			}) {
				return true
			}
		}
	}
	return false
}

// mayBeCut returns the name of what nobody reads, if that's why nobody knows whether some points lose a gateway of some networks.
func (p *puller) mayBeCut(points []int, vlan int, networks []spaceNet) string {
	if len(p.between()) == 0 {
		return ""
	}
	for _, n := range networks {
		if d := p.decide(points, vlan, n); d.may {
			return d.through
		}
	}
	return ""
}

// touched reports whether some way from the points to the targets goes through what was pulled.
func (p *puller) touched(points, targets []int, v view) bool {
	if p.parts(v)[p.pulled.point] < 0 {
		return false
	}
	if slices.ContainsFunc(points, func(n int) bool { return slices.Contains(targets, n) }) {
		return false // it's right where a gateway is
	}
	branch, target := p.branches(targets, v)
	return slices.ContainsFunc(points, func(n int) bool { return n == p.pulled.point || branch[n] >= 0 && target >= 0 && branch[n] != target })
}

// way notes over which cable the other way goes: the first one that the shortest way until now doesn't take.
func (p *puller) way(points, targets []int, vlan int, read bool) {
	if p.looks++; p.looks > maxPulledLooks {
		return
	}
	before := p.path(points, targets, view{vlan: vlan, active: true, read: read})
	if before == nil {
		before = p.path(points, targets, view{vlan: vlan, read: read})
	}
	after := p.path(points, targets, view{vlan: vlan, after: true, sure: true, read: read})
	if after == nil {
		after = p.path(points, targets, view{vlan: vlan, after: true, read: read})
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
func (p *puller) missing(points, targets []int, vlan int) {
	if p.looks++; vlan == 0 || p.looks > maxPulledLooks {
		return
	}
	for _, n := range p.path(points, targets, view{after: true, read: true}) {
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
		return []fate{cant(apiv1.WhatIfPulledResponse_Unknown_REASON_NO_NETWORK, "")}
	}
	if s.maybe != nil && p.pulled.node != "" && slices.Contains(s.maybe, p.pulled.node) {
		return []fate{cant(apiv1.WhatIfPulledResponse_Unknown_REASON_BEHIND_WHICH, nets[0].net.String())}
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
					v.outcome = onBoth
				case anotherWay, maybeWay, anotherGateway:
					v = other // the other switch isn't certain either
				case unknown:
					if other.through != "" {
						v = other
					}
				}
			}
		}
		out = append(out, fate{v, s, n.net.String(), c.quiet, c.cached})
	}
	return out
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
		dies, lives = dies || v.outcome == lost, lives || v.outcome != lost && v.outcome != unknown
		// In a VLAN that isn't this network's, there can be no way to begin with.
		if i == 0 || worst.outcome == unknown || v.outcome != unknown && v.outcome > worst.outcome {
			worst = v
		}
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
	return &puller{pullGraph: newPullGraph(in), gateways: map[spaceNet][]*pulledGateway{}, known: map[string]*pulledGateway{}, verdicts: map[string]*verdict{}, on: map[string]uint32{}, by: map[string]bool{}, cuts: map[lostIn]bool{}, mays: map[lostIn]bool{}, decided: map[string]ruling{}, goOn: map[int]map[int]string{}, left: map[string]bool{}, isGone: map[*pulledGateway]bool{}, resp: &apiv1.WhatIfPulledResponse{}}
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
	p.countDevices(connections)
	p.behind()
	p.countEyes()
	p.putGateways()
	p.goesBy(req)
	r := p.resp
	r.SitesRead = asCount(len(p.in.sites))
	r.AtLeast = r.GetSitesRead() > 0 || r.GetOnlyRouterKnows() > 0 || len(r.GetUnknown())+len(r.GetGoesBy()) > 0 || slices.ContainsFunc(r.GetGateways(), func(g *apiv1.WhatIfPulledResponse_Gateway) bool { return len(g.GetGuessedFor()) > 0 }) || r.GetAnotherWay()+r.GetMaybeAnotherWay()+r.GetAnotherGateway() > 0 || slices.ContainsFunc(r.GetBehind(), func(m *apiv1.WhatIfPulledResponse_Machine) bool {
		return !m.GetRead() && (m.GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT || m.GetDevices() == 0) || m.GetStale()
	})
	return r, nil
}

func (p *puller) countDevices(connections []connection) {
	machines := map[string]bool{}
	for _, n := range p.m.nodes {
		if n.GetDevice() != nil {
			machines[n.GetDevice().GetId()] = true
		}
	}
	for _, gw := range p.in.gateways {
		machines[gw.device] = true // it's what the others are measured against
	}
	fates := map[string][]fate{}
	total := map[place]map[string]bool{}
	for _, x := range connections {
		at := p.m.at(x.at.node, x.at.port)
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
	groups := map[string]*pulledGroup{}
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
		keeps := slices.ContainsFunc(list, func(f fate) bool { return !f.quiet && (f.outcome == stays || f.outcome == onBoth) })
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
		if worst.outcome == unknown && worst.reason == apiv1.WhatIfPulledResponse_Unknown_REASON_NO_WAY && quiet {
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
	p.putGroups(groups, total)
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
	p.countPlaceless(machines)
	slices.SortFunc(r.Unknown, func(a, b *apiv1.WhatIfPulledResponse_Unknown) int {
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), cmp.Compare(a.GetReason(), b.GetReason()), strings.Compare(a.GetNetwork(), b.GetNetwork()), strings.Compare(a.GetThrough(), b.GetThrough()))
	})
}

// countPlaceless counts the devices that have an address and no known place. They could be behind what's pulled if their
// network loses its gateway for anybody there, or for a switch or a port: that nobody is known to be on it says nothing
// about them. The others are those whose place is known.
func (p *puller) countPlaceless(others map[string]bool) {
	hit := map[spaceNet]bool{}
	for c := range p.cuts {
		hit[c.spaceNet] = true
	}
	for c := range p.mays {
		hit[c.spaceNet] = true
	}
	var spots [][]int
	for id := range p.m.nodes {
		if d := p.m.devices[id]; d == nil || !d.eye {
			spots = append(spots, p.pointsOf(id))
		}
	}
	for at := range p.pulled.ports {
		if n, ok := p.at[plugKey(p.m.at(at.node, at.port))]; ok {
			spots = append(spots, []int{n})
		}
	}
	for n, all := range p.gateways {
		vlans := []int{0}
		for at, own := range p.vlans {
			if own == n {
				vlans = append(vlans, at.vlan)
			}
		}
		for _, points := range spots {
			for _, vlan := range vlans {
				if hit[n] {
					break
				}
				_, hit[n] = p.cutOff(points, vlan, []spaceNet{n})
			}
		}
		hit[n] = hit[n] || slices.ContainsFunc(all, func(g *pulledGateway) bool { return g.GetPulled() })
	}
	// Without a gateway to measure against, it can never be said.
	for _, n := range p.networks {
		hit[n] = hit[n] || !slices.ContainsFunc(p.measured(n), func(g *pulledGateway) bool { return len(g.points) > 0 })
	}
	type why struct {
		foreign bool
		network string
	}
	found := map[why]map[string]bool{}
	for _, x := range p.in.placeless {
		if others[x.device] || p.in.eyeDevices[x.device] {
			continue
		}
		nets := p.netsOf(x)
		w := why{foreign: x.foreign}
		// The provider's are on the far side of the router, so it takes the router to cut them off.
		if i := slices.IndexFunc(nets, func(n spaceNet) bool {
			return hit[n] && (!x.foreign || slices.ContainsFunc(p.gateways[n], func(g *pulledGateway) bool { return g.GetPulled() }))
		}); i >= 0 {
			w.network = nets[i].net.String()
		} else if len(nets) > 0 || x.foreign || others[x.device] {
			continue
		}
		if found[w] == nil {
			found[w] = map[string]bool{}
		}
		found[w][x.device] = true
	}
	for w, devices := range found {
		reason := apiv1.WhatIfPulledResponse_Unknown_REASON_NO_PLACE
		if w.foreign {
			reason = apiv1.WhatIfPulledResponse_Unknown_REASON_NOT_OURS
		}
		p.resp.Unknown = append(p.resp.Unknown, &apiv1.WhatIfPulledResponse_Unknown{Reason: reason, Network: w.network, Devices: asCount(len(devices))})
	}
}

type pulledGroup struct {
	*apiv1.WhatIfPulledResponse_Group
	ports map[string]int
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
	at := worst.spot.at
	key := at.node + " " + worst.spot.through
	if groups[key] == nil {
		groups[key] = &pulledGroup{&apiv1.WhatIfPulledResponse_Group{NodeId: at.node, Name: p.m.nodes[at.node].GetName(), Through: p.m.nodes[worst.spot.through].GetName()}, map[string]int{}}
	}
	p.on[cmp.Or(worst.spot.through, at.node)]++
	p.by[at.node] = true
	g := groups[key]
	g.Devices++
	g.ports[at.port]++
	g.List = append(g.List, &apiv1.WhatIfPulledResponse_Device{Device: &apiv1.Named{Id: id, Name: d.name}, Critical: d.critical, Known: d.known, Port: at.port})
}

// sortPulled puts the critical ones first, and then those that somebody knows.
func sortPulled(list []*apiv1.WhatIfPulledResponse_Device) {
	slices.SortFunc(list, func(a, b *apiv1.WhatIfPulledResponse_Device) int {
		return cmp.Or(oldLast(a.GetCritical(), b.GetCritical()), oldLast(a.GetKnown(), b.GetKnown()), strings.Compare(a.GetDevice().GetName(), b.GetDevice().GetName()), strings.Compare(a.GetDevice().GetId(), b.GetDevice().GetId()))
	})
}

func (p *puller) putGroups(groups map[string]*pulledGroup, total map[place]map[string]bool) {
	for _, g := range groups {
		sortPulled(g.List)
		g.Ports = slices.SortedFunc(maps.Keys(g.ports), func(a, b string) int {
			order := func(port string) int {
				if known := p.m.ports[place{g.GetNodeId(), port}]; known != nil {
					return known.order
				}
				return 1 << 30
			}
			return cmp.Or(order(a)-order(b), strings.Compare(a, b))
		})
		// A query finds whole ports and whole switches. It mustn't find more than what's lost.
		if d := p.m.devices[g.GetNodeId()]; d != nil && d.device != nil {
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
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetNodeId(), b.GetNodeId()), strings.Compare(a.GetThrough(), b.GetThrough()))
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

// cutOff reports whether there was a way from some points to a gateway of some network, and whether there's a network
// without one now. A gateway of another network is no way out.
func (p *puller) cutOff(points []int, vlan int, networks []spaceNet) (had, lost bool) {
	before, after := p.parts(view{vlan: vlan, active: true}), p.parts(view{vlan: vlan, after: true})
	for _, n := range networks {
		was, is := false, false
		for _, g := range p.measured(n) {
			for _, to := range g.points {
				for _, n := range points {
					was = was || before[n] >= 0 && before[n] == before[to]
					is = is || after[n] >= 0 && after[n] == after[to]
				}
			}
		}
		had, lost = had || was, lost || was && !is
	}
	return had, lost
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

// alone reports whether some points had a way to any gateway, and have none now.
func (p *puller) alone(points []int) bool {
	had, has := false, false
	for n := range p.gateways {
		was, lost := p.cutOff(points, 0, []spaceNet{n})
		had, has = had || was, has || was && !lost
	}
	return had && !has
}

// maybeCutOff reports whether the full view had a way from some points to a gateway of networks,
// the active (non-blocked) view did not, and no way is left after what was pulled. In that case the
// active way runs off-map, or the blocked link has taken over since it was read. So Panoptes can't say whether the machine
// would be cut off, also if the blocked link itself is what was picked.
func (p *puller) maybeCutOff(points []int, vlan int, networks []spaceNet) bool {
	full, active, after := p.parts(view{vlan: vlan}), p.parts(view{vlan: vlan, active: true}), p.parts(view{vlan: vlan, after: true})
	for _, n := range networks {
		var wasFull, wasActive, isAfter bool
		for _, g := range p.measured(n) {
			for _, to := range g.points {
				for _, pt := range points {
					wasFull = wasFull || full[pt] >= 0 && full[pt] == full[to]
					wasActive = wasActive || active[pt] >= 0 && active[pt] == active[to]
					isAfter = isAfter || after[pt] >= 0 && after[pt] == after[to]
				}
			}
		}
		if wasFull && !wasActive && !isAfter {
			return true
		}
	}
	return false
}

// behind lists the machines that are cut off, those whose way isn't known, and what was picked.
func (p *puller) behind() {
	all := slices.Collect(maps.Keys(p.gateways))
	// Between two gateways, both sides lose one of them. The side that's cut off is where somebody loses their own.
	networks := all
	if len(p.cuts) > 0 {
		networks = nil
		for c := range p.cuts {
			networks = append(networks, c.spaceNet)
		}
	}
	doubt, mays := len(p.between()) > 0, p.sortedMays()
	judged := slices.Clone(networks)
	if len(p.cuts) == 0 && len(mays) > 0 {
		judged = nil
	}
	for _, c := range mays {
		if !slices.Contains(judged, c.spaceNet) {
			judged = append(judged, c.spaceNet)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(p.m.nodes)) {
		if d := p.m.devices[id]; d != nil && d.eye {
			continue
		}
		picked := id == p.pulled.node
		_, off := p.cutOff(p.pointsOf(id), 0, networks)
		if len(p.cuts) == 0 {
			off = p.alone(p.pointsOf(id))
		}
		// What's cut off in one VLAN only matters where nobody knows who's on it, or somebody on it is lost.
		if m := p.machine(id); !off && (m.GetDevices() > 0 || !m.GetRead() || m.GetStale()) {
			_, off = p.cutOff(p.pointsOf(id), 0, all)
			for c := range p.cuts {
				_, lost := p.cutOff(p.pointsOf(id), c.vlan, []spaceNet{c.spaceNet})
				off = off || lost
			}
		}
		// It goes by the same rules as the devices, in the VLANs in which some of them are judged. If nobody is, it's only about whether it still has a way
		// to any gateway: that it can't reach the one of another site is nothing to it.
		through := ""
		switch {
		case picked || !doubt:
		case len(p.cuts)+len(p.mays) == 0:
			if !p.readWay(p.pointsOf(id), 0, all) {
				through = p.mayBeCut(p.pointsOf(id), 0, all)
			}
		default:
			cut := false
			for c := range p.cuts {
				cut = cut || p.decide(p.pointsOf(id), c.vlan, c.spaceNet).cut
			}
			for _, c := range mays {
				through = or(through, p.mayBeCut(p.pointsOf(id), c.vlan, []spaceNet{c.spaceNet}))
			}
			if through == "" && !cut && !p.readWay(p.pointsOf(id), 0, judged) {
				through = p.mayBeCut(p.pointsOf(id), 0, judged)
			}
		}
		// One of those itself is only in it if it has no way at all any more. It's all the same what else is connected to it.
		if doubt && !picked && p.unseen[p.point(nodeKey(id))] {
			if len(p.cuts)+len(p.mays) == 0 {
				off = p.alone(p.pointsOf(id))
			}
			if !off {
				through = ""
			}
		}
		off = off && through == ""
		wayUnknown := !picked && !off && (through != "" || p.maybeCutOff(p.pointsOf(id), 0, all))
		if !picked && !off && !wayUnknown {
			continue
		}
		m := p.machine(id)
		m.Picked = picked
		m.WayUnknown, m.Through = wayUnknown, through
		p.resp.Behind = append(p.resp.Behind, m)
	}
	slices.SortStableFunc(p.resp.Behind, func(a, b *apiv1.WhatIfPulledResponse_Machine) int {
		return cmp.Or(oldLast(a.GetPicked(), b.GetPicked()), oldLast(!a.GetWayUnknown(), !b.GetWayUnknown()), cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.GetName(), b.GetName()))
	})
}

// sortedMays returns where somebody may lose a gateway, always in the same order.
func (p *puller) sortedMays() []lostIn {
	return slices.SortedFunc(maps.Keys(p.mays), func(a, b lostIn) int {
		return cmp.Or(cmp.Compare(a.vlan, b.vlan), strings.Compare(a.space, b.space), strings.Compare(a.net.String(), b.net.String()))
	})
}

func (p *puller) machine(id string) *apiv1.WhatIfPulledResponse_Machine {
	n := p.m.nodes[id]
	return &apiv1.WhatIfPulledResponse_Machine{
		NodeId: id, Name: n.GetName(), Kind: n.GetKind(), Read: p.tells(id), Stale: n.GetPolled() && n.GetStale(), LastSeenAt: n.GetLastSeenAt(), Devices: p.on[id], Critical: p.in.critical[n.GetDevice().GetId()],
	}
}

// goesBy lists the switches that this goes by and that can't be relied on, apart from those that are cut off.
func (p *puller) goesBy(req *apiv1.WhatIfPulledRequest) {
	ids := maps.Clone(p.by)
	for id := range p.on {
		if p.m.nodes[id].GetKind() != apiv1.TopologyNode_KIND_ACCESS_POINT {
			ids[id] = true
		}
	}
	if p.pulled.node == "" {
		ids[req.GetNodeId()] = true
		// It's the same cable from either end. Whoever is on a gateway stays with it.
		if other := req.GetOtherNodeId(); other != "" && (p.known[other] == nil || !p.known[other].GetMeasured()) {
			ids[other] = true
		}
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

func (p *puller) countEyes() {
	cut, unknown, through := map[string]bool{}, map[string]bool{}, map[string]string{}
	for _, e := range p.in.eyes {
		if e.elsewhere {
			continue
		}
		// It's cut off if it is wherever it's plugged in. It counts by the networks that it hears, if a gateway is known there.
		var own []spaceNet
		for _, n := range e.hears {
			if n.net = n.net.Masked(); len(p.gateways[n]) > 0 {
				own = append(own, n)
			}
		}
		if len(own) == 0 {
			own = slices.Collect(maps.Keys(p.gateways))
		}
		had, stays := false, false
		see := func(points []int, vlan int) {
			h, lost := p.cutOff(points, vlan, own)
			may := ""
			if doubt := len(p.between()) > 0; doubt && p.readWay(points, vlan, own) {
				lost = false // it still has one, and the others are at another site
			} else if doubt {
				may = p.mayBeCut(points, vlan, own)
			}
			had, stays, through[e.id] = had || h, stays || h && !lost && may == "", or(through[e.id], may)
		}
		placed := map[int]bool{} // where it's known in which VLAN it is
		for _, x := range e.at {
			s := p.spot(x)
			see(s.points, x.vlan)
			for _, n := range s.points {
				placed[n] = true
			}
		}
		for _, n := range p.legs["e-"+e.id] {
			if !placed[n] {
				see([]int{n}, 0)
			}
		}
		cut[e.id], unknown[e.id] = had && !stays && through[e.id] == "", !had || !stays && through[e.id] != ""
	}
	for _, e := range p.in.eyes {
		if !cut[e.id] && !unknown[e.id] {
			continue
		}
		out := &apiv1.WhatIfPulledResponse_Eye{Name: e.name, Unknown: unknown[e.id], Through: through[e.id], Switches: e.reads}
		for _, n := range e.hears {
			if !slices.ContainsFunc(p.in.eyes, func(o pulledEye) bool {
				return o.id != e.id && !o.off && !cut[o.id] && !unknown[o.id] && slices.ContainsFunc(o.hears, func(x spaceNet) bool {
					return x.space == n.space && x.net.Bits() <= n.net.Bits() && x.net.Overlaps(n.net)
				})
			}) {
				out.Networks = append(out.Networks, n.net.String())
			}
		}
		p.resp.Eyes = append(p.resp.Eyes, out)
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
