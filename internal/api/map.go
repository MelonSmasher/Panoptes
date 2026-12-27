package api

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"iter"
	"maps"
	"math/bits"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/query"
)

// What a map has at most, so that a browser can draw it.
const (
	maxMapNodes      = 500
	maxMapLinks      = 2000
	maxMapPorts      = 5000
	maxMapVLANs      = 500
	maxMapNodeVLANs  = 20_000 // on all switches together
	maxPortVLANs     = 20
	maxMapPortVLANs  = 20_000 // on all ports together
	maxPortTalkers   = 5
	maxNodeAddresses = 10
)

// mapDevice is something that has ports of its own that are known: a polled device, or an eye.
type mapDevice struct {
	id       string // unique among both
	eye      bool
	name     string
	site     *apiv1.Named
	device   *apiv1.Named
	lastSeen *time.Time
	stale    bool
	says     string
	address  string
	// switching says that it has a forwarding table, and learned that there has been somebody in it. Many answer that
	// they have one, and never tell what's in it.
	switching, learned bool
	// typ is what kind of device it is, by what the rules or a user say.
	typ string
	// stpMultipleTrees is true when the switch runs several spanning trees (MSTP/PVST+/multiple EXOS domains).
	stpMultipleTrees bool
	// stpReadAt is when it said what its ports' states are, if that was before they were last read, or longer ago than stpNow.
	stpReadAt *time.Time
}

// mapPort is an interface of a polled device.
type mapPort struct {
	device, name string
	order        int
	alias, lag   string
	speed        uint64
	stpState     string
	stpRootPort  bool
}

// mapCarry says that a device's forwarding table has an address of another polled device on a port.
type mapCarry struct{ device, port, other string }

// mapTalker is somebody that a device hears over LLDP or CDP.
type mapTalker struct {
	device, port string // who hears it, and where
	protocol     string
	// remote is the polled device that it is, and remotePort that one's interface, as far as known.
	remote, remotePort string
	// known is the device that it is by an address that it announces, if nobody polls it and its MAC address isn't in the inventory.
	known *apiv1.Named
	// medClass is what it says over LLDP-MED that it is, or 0.
	medClass uint32
	neighbor
	first   time.Time
	current bool
}

// mapCount is how many devices there are in a VLAN on a port. On port "" it's the whole switch, on
// device "" the whole site, and in VLAN -1, any. VLAN 0 is one that isn't known.
type mapCount struct {
	device, port string
	vlan         int
	devices      uint32
}

// mapInput is all that a map is made of.
type mapInput struct {
	site *apiv1.Named
	// facts are what the inventory knows of the polled devices, by their devices.
	facts   map[string]map[string]string
	devices []mapDevice
	ports   []mapPort
	carries []mapCarry
	talkers []mapTalker
	counts  []mapCount
	vlans   map[string]map[int]string // names, by device
	// inventory has the devices of MAC addresses, each in an address space.
	inventory map[mapMAC]*apiv1.Named
	// placed are strangers that are a device of this site, though only others hear them. See foundAt.
	placed map[string]*apiv1.Named
	// everywhere says that this isn't about one site, but about all that are in here.
	everywhere bool
}

type mapMAC struct{ space, mac string }

// place is a port, or the LAG that it's in.
type place struct{ node, port string }

// mapLink is a link that's being put together.
type mapLink struct {
	a, b               place
	aMembers, bMembers map[string]bool // whether they're a part of it now
	sources            map[string]bool
	first, last        time.Time
	// The ends that say so now, and those that did before.
	now, before map[string]bool
}

type mapMaker struct {
	in      *mapInput
	devices map[string]*mapDevice
	ports   map[place]*mapPort
	nodes   map[string]*apiv1.TopologyNode
	links   map[string]*mapLink
	here    map[string]bool // the devices of this site
	quiet   map[place][]string
}

func (d *mapDevice) siteID() string {
	if d == nil {
		return ""
	}
	return d.site.GetId()
}

func mapID(d *mapDevice) string {
	if d.eye {
		return "e-" + d.id
	}
	return "d-" + d.id
}

// drawMap puts a map together. The order of what's in the input doesn't matter.
func drawMap(in *mapInput) *apiv1.GetTopologyResponse { return wireMap(in).finish() }

// wireMap makes all nodes and links, before anything is left out.
func wireMap(in *mapInput) *mapMaker {
	m := &mapMaker{
		in: in, devices: map[string]*mapDevice{}, ports: map[place]*mapPort{}, nodes: map[string]*apiv1.TopologyNode{}, links: map[string]*mapLink{},
		here: map[string]bool{}, quiet: map[place][]string{},
	}
	for i := range in.devices {
		d := &in.devices[i]
		m.devices[mapID(d)] = d
		m.here[mapID(d)] = in.everywhere || d.site.GetId() == in.site.GetId()
	}
	for i := range in.ports {
		p := &in.ports[i]
		m.ports[place{"d-" + p.device, p.name}] = p
	}
	m.hear()
	m.forward()
	for id, d := range m.devices {
		if m.here[id] && !d.eye {
			m.known(id)
		}
	}
	for _, l := range m.links {
		for _, end := range []place{l.a, l.b} {
			if m.devices[end.node] != nil {
				m.known(end.node)
			}
		}
	}
	return m
}

// at returns the place of a port: itself, or the LAG that it's in.
func (m *mapMaker) at(node, port string) place {
	p := place{node, port}
	if known := m.ports[p]; known != nil && known.lag != "" {
		p.port = known.lag
	}
	return p
}

// link adds what one end says to a link, and starts it if it's new.
func (m *mapMaker) link(key string, a, b place) *mapLink {
	l := m.links[key]
	if l == nil {
		l = &mapLink{a: a, b: b, aMembers: map[string]bool{}, bMembers: map[string]bool{}, sources: map[string]bool{}, now: map[string]bool{}, before: map[string]bool{}}
		m.links[key] = l
	}
	return l
}

func (l *mapLink) says(node, source string, current bool, first, last time.Time) {
	l.sources[source] = true
	if current {
		l.now[node] = true
	} else {
		l.before[node] = true
	}
	if l.first.IsZero() || !first.IsZero() && first.Before(l.first) {
		l.first = first
	}
	if last.After(l.last) {
		l.last = last
	}
}

func (m *mapMaker) from(t *mapTalker) string {
	if m.devices["e-"+t.device] != nil && t.by != nil && t.by.GetEye() != nil {
		return "e-" + t.device
	}
	return "d-" + t.device
}

// answers reports whether a device is polled, and was heard from lately. Then what it doesn't say, isn't.
func (m *mapMaker) answers(id string) bool {
	d := m.devices[id]
	return d != nil && !d.eye && d.lastSeen != nil && !d.stale
}

// outdated reports whether something that a device says about another one can't be true any more. What
// it says stays the way it is while it doesn't answer. So if the other one does, and doesn't agree, the
// link is gone. If neither answers, nobody knows better.
func (m *mapMaker) outdated(by, about string, agrees bool) bool {
	d := m.devices[by]
	return d != nil && !d.eye && d.stale && m.answers(about) && !agrees
}

// believed returns what's heard, without the word of devices that are off, and in the order in which
// it counts: what's there now before what was there earlier, and the newest first.
func (m *mapMaker) believed() []mapTalker {
	talkers := slices.Clone(m.in.talkers)
	type pair struct{ from, to string }
	heard := map[pair][]*mapTalker{}
	for i := range talkers {
		if t := &talkers[i]; t.remote != "" && t.current {
			p := pair{m.from(t), "d-" + t.remote}
			heard[p] = append(heard[p], t)
		}
	}
	var old []int
	for i := range talkers {
		t := &talkers[i]
		if t.remote == "" || !t.current {
			continue
		}
		from, to := m.from(t), "d-"+t.remote
		if m.outdated(from, to, slices.ContainsFunc(heard[pair{to, from}], func(o *mapTalker) bool {
			return (o.remotePort == "" || o.remotePort == t.port) && (t.remotePort == "" || t.remotePort == o.port)
		})) {
			old = append(old, i)
		}
	}
	for _, i := range old {
		talkers[i].current = false
	}
	slices.SortFunc(talkers, func(a, b mapTalker) int {
		return cmp.Or(oldLast(a.current, b.current), b.lastSeen.Compare(a.lastSeen), strings.Compare(a.device, b.device), strings.Compare(a.port, b.port),
			strings.Compare(b.protocol, a.protocol), strings.Compare(a.id, b.id), strings.Compare(a.remotePort, b.remotePort))
	})
	return talkers
}

// oldLast puts what's there now before what isn't.
func oldLast(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

func linkKey(a, b place) string {
	if b.node < a.node || b.node == a.node && b.port < a.port {
		a, b = b, a
	}
	return fmt.Sprintf("%q %q %q %q", a.node, a.port, b.node, b.port)
}

// hear makes links of what devices hear from each other, and nodes of those that nobody polls.
func (m *mapMaker) hear() {
	var strangers, unsure []mapTalker
	for _, t := range m.believed() {
		from := m.from(&t)
		to := "d-" + t.remote
		if t.remote == "" || m.devices[to] == nil {
			strangers = append(strangers, t)
			continue
		}
		if !m.here[from] && !m.here[to] || from == to {
			continue
		}
		if t.remotePort == "" {
			unsure = append(unsure, t)
			continue
		}
		m.between(&t, from, m.at(to, t.remotePort))
	}
	// Whoever doesn't say which port it is could be on a link that the other end knows more of.
	type pair struct{ from, to string }
	lost := map[pair][]mapTalker{}
	for _, t := range unsure {
		from, to := m.from(&t), place{node: "d-" + t.remote}
		end := m.at(from, t.port)
		type fit struct {
			end  place
			live bool
		}
		var fits []fit
		for _, l := range m.links {
			for _, o := range [][2]place{{l.a, l.b}, {l.b, l.a}} {
				if o[0] == end && o[1].node == to.node && o[1].port != "" {
					fits = append(fits, fit{o[1], len(l.now) > 0})
				}
			}
		}
		if len(fits) > 0 {
			m.between(&t, from, slices.MinFunc(fits, func(a, b fit) int { return cmp.Or(oldLast(a.live, b.live), strings.Compare(a.end.port, b.end.port)) }).end)
			continue
		}
		p := pair{from, to.node}
		lost[p] = append(lost[p], t)
	}
	// If neither end knows the other's port, but each has just one that leads there, it's one cable.
	only := func(list []mapTalker) (place, bool) {
		var ends []place
		for _, t := range list {
			if end := m.at(m.from(&t), t.port); (t.current || !list[0].current) && !slices.Contains(ends, end) { // those that are there now come first
				ends = append(ends, end)
			}
		}
		return append(ends, place{})[0], len(ends) == 1
	}
	for p, list := range lost {
		here, ok := only(list)
		there, ok2 := only(lost[pair{p.to, p.from}])
		for _, t := range list {
			to := place{node: p.to}
			if ok && ok2 && m.at(p.from, t.port) == here {
				to = there
			}
			m.between(&t, p.from, to)
		}
	}
	m.strangers(strangers)
}

// between adds what a device hears from another one that's polled.
func (m *mapMaker) between(t *mapTalker, from string, to place) {
	end := m.at(from, t.port)
	l := m.link(linkKey(end, to), end, to)
	l.says(from, t.protocol, t.current, t.first, t.lastSeen)
	mine, theirs := l.aMembers, l.bMembers
	if l.a != end {
		mine, theirs = theirs, mine
	}
	mine[t.port] = mine[t.port] || t.current
	if t.remotePort != "" {
		theirs[t.remotePort] = theirs[t.remotePort] || t.current
	}
}

// strangers makes nodes of the switches, routers and access points that nobody polls, and links to
// them. Whoever else is heard is only named on the port.
func (m *mapMaker) strangers(heard []mapTalker) {
	for _, g := range m.groups(heard) {
		best, last := g[0], g[0].lastSeen
		n := &apiv1.TopologyNode{Stale: true, Device: m.deviceOf(g)}
		var keys []string
		for _, t := range g {
			if m.ours(&t) {
				keys = append(keys, t.keys()...) // whoever else hears it, it stays the same node
			}
			if t.lastSeen.After(last) {
				last = t.lastSeen
			}
			n.Name, n.Description = or(n.GetName(), t.name), or(n.GetDescription(), t.says)
			if n.GetMac() == "" && t.mac != nil {
				n.Mac = t.mac.String()
			}
			n.Capabilities = append(n.Capabilities, t.capabilities...)
			for _, ip := range t.addresses {
				if !slices.Contains(n.GetAddresses(), ip.String()) && len(n.GetAddresses()) < maxNodeAddresses {
					n.Addresses = append(n.Addresses, ip.String())
				}
			}
			n.Stale = n.GetStale() && !t.current
		}
		slices.Sort(n.Capabilities)
		n.Capabilities = slices.Compact(n.GetCapabilities())
		n.Name, n.LastSeenAt = or(n.GetName(), or(n.GetMac(), best.id)), timestamp(&last)
		if n.Kind = kindOf(n.GetCapabilities()); n.GetKind() == apiv1.TopologyNode_KIND_UNSPECIFIED {
			for _, t := range g {
				if at := m.at(m.from(&t), t.port); t.current && !slices.Contains(m.quiet[at], n.GetName()) {
					m.quiet[at] = append(m.quiet[at], n.GetName())
				}
			}
			continue
		}
		sum := sha256.Sum256([]byte(slices.Min(keys)))
		n.NodeId = "u-" + base64.RawURLEncoding.EncodeToString(sum[:9])
		if m.nodes[n.GetNodeId()] != nil { // something at another site announces the same, and nobody knows that it's the same one
			sum = sha256.Sum256([]byte(m.devices[m.from(&best)].siteID() + " " + slices.Min(keys)))
			n.NodeId = "u-" + base64.RawURLEncoding.EncodeToString(sum[:9])
		}
		m.nodes[n.GetNodeId()] = n
		named := map[place]bool{}
		for _, t := range g {
			from := m.from(&t)
			end := m.at(from, t.port)
			// However many of its ports it names, the cables between the two are those on the port or
			// the LAG that's known.
			l := m.link(linkKey(end, place{node: n.GetNodeId()}), end, place{node: n.GetNodeId()})
			l.says(from, t.protocol, t.current, t.first, t.lastSeen)
			l.aMembers[t.port] = l.aMembers[t.port] || t.current
			// What the best one says, if LLDP and CDP call its port different things.
			if here := (place{from, t.port}); t.remotePort != "" && !named[here] {
				named[here] = true
				l.bMembers[t.remotePort] = l.bMembers[t.remotePort] || t.current
			}
		}
	}
}

// kindOfType is for the devices that somebody has worked out or chosen a type for. That goes before what they say to
// their neighbors: a gateway with ports for a few computers says that it bridges too.
var kindOfType = map[string]apiv1.TopologyNode_Kind{
	"WAP": apiv1.TopologyNode_KIND_ACCESS_POINT, "switch": apiv1.TopologyNode_KIND_SWITCH,
	"router": apiv1.TopologyNode_KIND_ROUTER, "broadband router": apiv1.TopologyNode_KIND_ROUTER, "firewall": apiv1.TopologyNode_KIND_ROUTER,
}

// kindOf tells from what a device says it does whether it belongs on the map.
func kindOf(capabilities []string) apiv1.TopologyNode_Kind {
	is := func(c string) bool { return slices.Contains(capabilities, c) }
	switch {
	case is("wlan_access_point"):
		return apiv1.TopologyNode_KIND_ACCESS_POINT
	case is("telephone") && !is("router"):
		return apiv1.TopologyNode_KIND_UNSPECIFIED // it has a port for a computer, which makes it a bridge
	case is("bridge"):
		return apiv1.TopologyNode_KIND_SWITCH
	case is("router"):
		return apiv1.TopologyNode_KIND_ROUTER
	}
	return apiv1.TopologyNode_KIND_UNSPECIFIED
}

// tables are the forwarding tables of all polled devices.
type tables struct {
	number map[string]int                // of each device, for the sets
	names  []string                      // the devices by their numbers
	ports  map[string]map[string][]place // where one device has another
	behind map[place]set                 // whom a device has on a port
	having map[string]set                // who has a device
}

// set is a set of devices by their numbers, a bit for each.
type set []uint64

func (s set) with(n int) set {
	for len(s) <= n/64 {
		s = append(s, 0)
	}
	s[n/64] |= 1 << (n % 64)
	return s
}

// alone reports whether there's just one device in the set.
func (s set) alone() bool {
	n := 0
	for _, word := range s {
		n += bits.OnesCount64(word)
	}
	return n == 1
}

// both goes through the devices that are in both sets.
func (t *tables) both(a, b set) iter.Seq[string] {
	return func(yield func(string) bool) {
		for i := range min(len(a), len(b)) {
			for rest := a[i] & b[i]; rest != 0; rest &= rest - 1 {
				if !yield(t.names[i*64+bits.TrailingZeros64(rest)]) {
					return
				}
			}
		}
	}
}

func (m *mapMaker) tables() *tables {
	t := &tables{number: map[string]int{}, ports: map[string]map[string][]place{}, behind: map[place]set{}, having: map[string]set{}}
	number := func(id string) int {
		n, ok := t.number[id]
		if !ok {
			n = len(t.names)
			t.number[id], t.names = n, append(t.names, id)
		}
		return n
	}
	for _, c := range m.in.carries {
		at, other := m.at("d-"+c.device, c.port), "d-"+c.other
		if at.node == other {
			continue
		}
		if t.ports[at.node] == nil {
			t.ports[at.node] = map[string][]place{}
		}
		if !slices.Contains(t.ports[at.node][other], at) {
			t.ports[at.node][other] = append(t.ports[at.node][other], at)
			t.behind[at] = t.behind[at].with(number(other))
			t.having[other] = t.having[other].with(number(at.node))
		}
	}
	return t
}

// sure leaves the ports of which it's sure that the cable is on them. If there are several, those are the
// ones with nobody else behind them: in a ring that's cut elsewhere in every VLAN, a switch has the others
// on both sides.
func (t *tables) sure(ports []place) []place {
	if len(ports) < 2 {
		return ports
	}
	return slices.DeleteFunc(ports, func(at place) bool { return !t.behind[at].alone() })
}

// somebodyBetween reports whether the tables show that some other polled device is on the way between two ports,
// or hangs off it. The second one can be a port that nobody knows.
func (m *mapMaker) somebodyBetween(t *tables, a, b place) bool {
	for id := range t.both(t.behind[a], t.behind[b]) {
		// What has a leg on each side, such as a router, is on two ports of both, and between neither.
		// A switch could be.
		if d := m.devices[id]; d == nil || d.switching || len(t.ports[a.node][id]) == 1 && len(t.ports[b.node][id]) == 1 {
			return true
		}
	}
	// A table can lack somebody who hasn't said anything for a while. But whoever has the two on different
	// ports is between them, unless they have it elsewhere.
	elsewhere := func(at place, id string) bool {
		has := t.ports[at.node][id]
		return at.port != "" && len(has) > 0 && !slices.Contains(has, at)
	}
	for id := range t.both(t.having[a.node], t.having[b.node]) {
		if m.answers(id) && !elsewhere(a, id) && !elsewhere(b, id) &&
			!slices.ContainsFunc(t.ports[id][a.node], func(at place) bool { return slices.Contains(t.ports[id][b.node], at) }) {
			return true
		}
	}
	return false
}

// forward adds links that only show in the forwarding tables, where nobody announces themselves.
//
// A table says who's somewhere behind a port, not who's next to it. But if two switches have each other,
// and no third one is behind both of these ports, then nobody that's polled is between them, or hangs off
// the way from one to the other. If only one of them has the other, it has to be alone on its port.
func (m *mapMaker) forward() {
	type pair struct{ from, to string }
	taken := map[place]bool{} // by somebody who says that they're next to it
	vague := map[pair]bool{}  // they're next to each other, but on which port of one of them, nobody knows
	for _, l := range m.links {
		if len(l.now) == 0 {
			continue
		}
		taken[l.a], taken[l.b] = true, true
		if l.a.port == "" || l.b.port == "" {
			vague[pair{l.a.node, l.b.node}], vague[pair{l.b.node, l.a.node}] = true, true
		}
	}
	t := m.tables()
	for from, others := range t.ports {
		for to, ports := range others {
			back := t.ports[to][from]
			if len(back) > 0 && to < from {
				continue // it's the other one's turn
			}
			if !m.here[from] && !m.here[to] || m.devices[from] == nil || m.devices[to] == nil || !m.devices[to].switching || vague[pair{from, to}] {
				continue
			}
			var here, there []place // the ports that a cable between the two can be on
			for _, a := range ports {
				if taken[a] {
					continue
				}
				if len(back) == 0 && t.behind[a].alone() && !m.somebodyBetween(t, a, place{node: to}) {
					here = append(here, a)
				}
				for _, b := range back {
					if taken[b] || m.somebodyBetween(t, a, b) {
						continue
					}
					if !slices.Contains(here, a) {
						here = append(here, a)
					}
					if !slices.Contains(there, b) {
						there = append(there, b)
					}
				}
			}
			here, there = t.sure(here), t.sure(there)
			far := place{node: to}
			if len(there) > len(here) {
				here, there, far.node = there, here, from
			}
			if len(there) == 1 {
				far = there[0] // and if there are several on both sides, nobody can tell which goes where
			}
			for _, near := range here {
				l := m.link("forwarding "+linkKey(near, far), near, far)
				for _, says := range []pair{{from, to}, {to, from}} {
					if len(t.ports[says.from][says.to]) == 0 {
						continue
					}
					var last time.Time
					if at := m.devices[says.from].lastSeen; at != nil {
						last = *at
					}
					l.says(says.from, forwarding, !m.outdated(says.from, says.to, len(t.ports[says.to][says.from]) > 0), time.Time{}, last)
				}
			}
		}
	}
}

// forwarding is the source of what's only known from forwarding tables.
const forwarding = "forwarding"

// known adds a polled device or an eye to the nodes.
func (m *mapMaker) known(id string) {
	if m.nodes[id] != nil {
		return
	}
	d := m.devices[id]
	n := &apiv1.TopologyNode{NodeId: id, Name: d.name, Kind: apiv1.TopologyNode_KIND_EYE, Polled: !d.eye, Device: d.device, LastSeenAt: timestamp(d.lastSeen), Stale: d.stale, Description: d.says}
	if facts := m.in.facts[d.device.GetId()]; facts != nil {
		n.Model, n.Os, n.Version = facts["model"], facts["os"], facts["firmware"]
	}
	if d.address != "" {
		n.Addresses = []string{d.address}
	}
	if !m.here[id] {
		n.OtherSite = d.site
	}
	m.nodes[id] = n
	if d.eye {
		return
	}
	for _, t := range m.in.talkers {
		if t.remote == d.id {
			n.Capabilities = append(n.Capabilities, t.capabilities...)
		}
	}
	slices.Sort(n.Capabilities)
	n.Capabilities = slices.Compact(n.GetCapabilities())
	switch n.Kind = cmp.Or(kindOfType[d.typ], kindOf(n.GetCapabilities())); {
	case n.GetKind() != apiv1.TopologyNode_KIND_UNSPECIFIED:
	case d.learned || d.lastSeen == nil:
		n.Kind = apiv1.TopologyNode_KIND_SWITCH
	default:
		n.Kind = apiv1.TopologyNode_KIND_ROUTER // it was read, and knows of nobody on its ports
	}
	if d.device != nil && m.here[id] {
		n.Query = with("switch", d.device.GetId())
	}
}

func with(filter, value string) string { return query.Default().Lookup(filter).With(value) }

// finish counts, sorts, and leaves out what's too much.
func (m *mapMaker) finish() *apiv1.GetTopologyResponse {
	resp := &apiv1.GetTopologyResponse{Site: m.in.site}
	degree := map[string]int{}
	for _, l := range m.links {
		degree[l.a.node]++
		degree[l.b.node]++
	}
	rank := func(n *apiv1.TopologyNode) int {
		switch {
		case n.GetPolled() && n.GetOtherSite() == nil:
			return 0
		case n.GetPolled():
			return 1
		}
		return 2
	}
	resp.Nodes = slices.SortedFunc(maps.Values(m.nodes), func(a, b *apiv1.TopologyNode) int {
		return cmp.Or(rank(a)-rank(b), degree[b.GetNodeId()]-degree[a.GetNodeId()], strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetNodeId(), b.GetNodeId()))
	})
	if n := len(resp.GetNodes()); n > maxMapNodes {
		resp.Nodes, resp.MoreNodes = resp.GetNodes()[:maxMapNodes], uint32(n-maxMapNodes) //nolint:gosec // positive
	}
	order := map[string]int{}
	for i, n := range resp.GetNodes() {
		order[n.GetNodeId()] = i
	}
	m.putPorts(resp)
	m.putVLANs(resp)

	var links []*apiv1.TopologyLink
	for _, l := range m.links {
		a, okA := order[l.a.node]
		b, okB := order[l.b.node]
		if !okA || !okB {
			resp.MoreLinks++
			continue
		}
		if m.nodes[l.b.node].GetPolled() && !m.nodes[l.a.node].GetPolled() || m.nodes[l.a.node].GetPolled() == m.nodes[l.b.node].GetPolled() && b < a {
			l.a, l.b, l.aMembers, l.bMembers = l.b, l.a, l.bMembers, l.aMembers
		}
		links = append(links, m.finishLink(l))
	}
	slices.SortFunc(links, func(a, b *apiv1.TopologyLink) int {
		stale := func(l *apiv1.TopologyLink) int {
			if l.GetCurrent() {
				return 0
			}
			return 1
		}
		return cmp.Or(stale(a)-stale(b), order[a.GetA().GetNodeId()]-order[b.GetA().GetNodeId()], order[a.GetB().GetNodeId()]-order[b.GetB().GetNodeId()],
			strings.Compare(a.GetA().GetPort(), b.GetA().GetPort()), strings.Compare(a.GetB().GetPort(), b.GetB().GetPort()), strings.Compare(a.GetSources()[0], b.GetSources()[0]))
	})
	if n := len(links); n > maxMapLinks {
		links = links[:maxMapLinks]
		resp.MoreLinks += uint32(n - maxMapLinks) //nolint:gosec // positive
	}
	resp.Links = links
	return resp
}

func (m *mapMaker) finishLink(l *mapLink) *apiv1.TopologyLink {
	if len(l.now) > 0 {
		gone := func(_ string, now bool) bool { return !now }
		maps.DeleteFunc(l.aMembers, gone)
		maps.DeleteFunc(l.bMembers, gone)
	}
	out := &apiv1.TopologyLink{
		A: m.end(l.a, l.aMembers), B: m.end(l.b, l.bMembers), Sources: slices.Sorted(maps.Keys(l.sources)), Seen: apiv1.TopologyLink_SEEN_ONE_END,
		FirstSeenAt: timestamp(&l.first), LastSeenAt: timestamp(&l.last), Current: len(l.now) > 0, Cables: uint32(max(1, len(l.aMembers), len(l.bMembers))), //nolint:gosec // a few
	}
	said := l.before
	if out.GetCurrent() {
		said = l.now
	}
	// Two forwarding tables don't make a cable: there can be something in between that nobody knows of.
	if len(said) > 1 && (len(l.sources) > 1 || !l.sources[forwarding]) {
		out.Seen = apiv1.TopologyLink_SEEN_BOTH_ENDS
	}
	if out.GetCurrent() {
		if out.StpState, out.BlockedBy = m.linkSTP(l); out.GetBlockedBy() != "" {
			out.StpReadAt = m.stpReadAt(out.GetBlockedBy())
		}
	}
	return out
}

// stpReadAt returns when a switch said what its ports' states are, if that isn't as good as now.
func (m *mapMaker) stpReadAt(node string) *timestamppb.Timestamp {
	if d := m.devices[node]; d != nil {
		return timestamp(d.stpReadAt)
	}
	return nil
}

// linkSTP works out the spanning tree state of a link from the states reported on either end.
// For a LAG, the LAG port's own state takes precedence over its members; otherwise all active
// members must agree. Across the link, blocking on either end blocks the link; forwarding is
// only reported when both ends forward or when the sole read end is its switch's root port.
func (m *mapMaker) linkSTP(l *mapLink) (apiv1.TopologyLink_StpState, string) {
	endSTP := func(at place, members map[string]bool) (string, bool) {
		if p := m.ports[at]; p != nil && p.stpState != "" {
			return p.stpState, p.stpRootPort
		}
		var total, seen, blocking, forwarding int
		var rootPort bool
		for name, now := range members {
			if !now || name == at.port {
				continue
			}
			total++
			p := m.ports[place{at.node, name}]
			if p == nil || p.stpState == "" {
				continue
			}
			seen++
			switch p.stpState {
			case "blocking":
				blocking++
			case "forwarding":
				forwarding++
				rootPort = rootPort || p.stpRootPort
			}
		}
		if seen == 0 {
			return "", false
		}
		if blocking == total {
			return "blocking", false
		}
		if forwarding == total {
			return "forwarding", rootPort
		}
		return "unknown", false
	}

	aState, aRoot := endSTP(l.a, l.aMembers)
	bState, bRoot := endSTP(l.b, l.bMembers)
	aSingle := m.devices[l.a.node] == nil || !m.devices[l.a.node].stpMultipleTrees
	bSingle := m.devices[l.b.node] == nil || !m.devices[l.b.node].stpMultipleTrees
	switch {
	case aState == "blocking":
		return apiv1.TopologyLink_STP_STATE_BLOCKED, l.a.node
	case bState == "blocking":
		return apiv1.TopologyLink_STP_STATE_BLOCKED, l.b.node
	case aState == "" && bState == "":
		return apiv1.TopologyLink_STP_STATE_UNSPECIFIED, ""
	case aState == "forwarding" && bState == "forwarding":
		return apiv1.TopologyLink_STP_STATE_FORWARDING, ""
	case aState == "forwarding" && aRoot && aSingle && bState == "":
		return apiv1.TopologyLink_STP_STATE_FORWARDING, ""
	case bState == "forwarding" && bRoot && bSingle && aState == "":
		return apiv1.TopologyLink_STP_STATE_FORWARDING, ""
	default:
		return apiv1.TopologyLink_STP_STATE_UNKNOWN, ""
	}
}

func (m *mapMaker) end(at place, members map[string]bool) *apiv1.TopologyLink_End {
	e := &apiv1.TopologyLink_End{NodeId: at.node, Port: at.port}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if name != at.port {
			e.Members = append(e.Members, name)
		}
		if p := m.ports[place{at.node, name}]; p != nil {
			e.SpeedBps = max(e.GetSpeedBps(), p.speed)
		}
	}
	if at.port == "" && len(e.GetMembers()) == 1 {
		e.Port, e.Members = e.GetMembers()[0], nil // it isn't polled, so nobody knows whether it's a LAG
	}
	if p := m.ports[at]; p != nil && e.GetSpeedBps() == 0 {
		e.SpeedBps = p.speed
	}
	return e
}

// putPorts adds the ports with devices or with somebody to name on them.
func (m *mapMaker) putPorts(resp *apiv1.GetTopologyResponse) {
	nodes := map[string]*apiv1.TopologyNode{}
	for _, n := range resp.GetNodes() {
		if n.GetPolled() && n.GetOtherSite() == nil {
			nodes[n.GetNodeId()] = n
		}
	}
	type one struct {
		node  *apiv1.TopologyNode
		order int
		*apiv1.TopologyPort
	}
	all := map[place]*one{}
	port := func(at place) *one {
		n := nodes[at.node]
		if n == nil {
			return nil
		}
		if all[at] == nil {
			p := &one{n, 1 << 30, &apiv1.TopologyPort{Port: at.port}}
			if known := m.ports[at]; known != nil {
				p.order, p.Alias = known.order, known.alias
			}
			if n.GetQuery() != "" {
				p.Query = n.GetQuery() + " " + with("switch.port", at.port)
			}
			all[at] = p
		}
		return all[at]
	}
	for _, c := range m.in.counts {
		id := "d-" + c.device
		switch {
		case c.device == "" || nodes[id] == nil:
		case c.port == "" && c.vlan < 0:
			nodes[id].Devices = c.devices
		case c.port == "":
			nodes[id].Vlans = append(nodes[id].Vlans, vlanOf(c, nodes[id].GetQuery(), m.in.vlans[c.device][c.vlan]))
		case c.vlan < 0:
			port(place{id, c.port}).Devices = c.devices
		default:
			p := port(place{id, c.port})
			p.Vlans = append(p.Vlans, vlanOf(c, p.GetQuery(), m.in.vlans[c.device][c.vlan]))
		}
	}
	for at, names := range m.quiet {
		if p := port(at); p != nil {
			slices.Sort(names)
			p.Neighbors = names[:min(len(names), maxPortTalkers)]
		}
	}
	list := slices.Collect(maps.Values(all))
	slices.SortFunc(list, func(a, b *one) int {
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.node.GetNodeId(), b.node.GetNodeId()), a.order-b.order, strings.Compare(a.GetPort(), b.GetPort()))
	})
	wanted := map[*apiv1.TopologyNode]int{}
	for _, p := range list {
		wanted[p.node]++
	}
	most := share(slices.Collect(maps.Values(wanted)), maxMapPorts)
	list = slices.DeleteFunc(list, func(p *one) bool {
		if len(p.node.GetPorts()) == most {
			p.node.MorePorts++
			return true
		}
		p.node.Ports = append(p.node.Ports, p.TopologyPort)
		return false
	})
	order := map[*apiv1.TopologyPort]int{}
	var onPorts, onNodes []int
	for _, p := range list {
		order[p.TopologyPort] = p.order
		onPorts = append(onPorts, len(p.GetVlans()))
	}
	for _, n := range nodes {
		onNodes = append(onNodes, len(n.GetVlans()))
	}
	mostOnPort, mostOnNode := min(maxPortVLANs, share(onPorts, maxMapPortVLANs)), share(onNodes, maxMapNodeVLANs)
	for _, n := range nodes {
		slices.SortFunc(n.Ports, func(a, b *apiv1.TopologyPort) int {
			return cmp.Or(order[a]-order[b], strings.Compare(a.GetPort(), b.GetPort()))
		})
		for _, p := range n.GetPorts() {
			p.Vlans, p.MoreVlans = fewer(p.GetVlans(), mostOnPort)
		}
		n.Vlans, n.MoreVlans = fewer(n.GetVlans(), mostOnNode)
	}
}

// share returns how many each may have at most, so that they don't have more than there's room for
// together. Those that want less leave the rest to the others.
func share(wanted []int, room int) int {
	slices.Sort(wanted)
	most := 0
	for i, n := range wanted {
		if each := room / (len(wanted) - i); n > each {
			return each
		}
		most, room = n, room-n
	}
	return most
}

// vlanOf describes a VLAN. where is the query for the port or the site that it's on.
func vlanOf(c mapCount, where, name string) *apiv1.TopologyVlan {
	v := &apiv1.TopologyVlan{Name: name, Devices: c.devices}
	if c.vlan > 0 {
		id := uint32(c.vlan) //nolint:gosec // a VLAN
		v.Vlan = &id
		if where != "" {
			v.Query = fmt.Sprintf("%s vlan:%d", where, id)
		}
	}
	return v
}

// fewer leaves the VLANs with the most devices, by number, and says how many it left out.
func fewer(list []*apiv1.TopologyVlan, most int) (left []*apiv1.TopologyVlan, more uint32) {
	byNumber := func(a, b *apiv1.TopologyVlan) int { return cmp.Compare(a.GetVlan(), b.GetVlan()) }
	slices.SortFunc(list, func(a, b *apiv1.TopologyVlan) int {
		return cmp.Or(cmp.Compare(b.GetDevices(), a.GetDevices()), byNumber(a, b))
	})
	if len(list) > most {
		list, more = list[:most], uint32(len(list)-most) //nolint:gosec // positive
	}
	slices.SortFunc(list, byNumber)
	return list, more
}

func (m *mapMaker) putVLANs(resp *apiv1.GetTopologyResponse) {
	names := map[int]map[string]int{}
	for id, vlans := range m.in.vlans {
		if !m.here["d-"+id] {
			continue
		}
		for vlan, name := range vlans {
			if name == "" {
				continue
			}
			if names[vlan] == nil {
				names[vlan] = map[string]int{}
			}
			names[vlan][name]++
		}
	}
	for _, c := range m.in.counts {
		if c.device != "" || c.vlan < 0 {
			continue
		}
		name := ""
		for n, times := range names[c.vlan] {
			if best := names[c.vlan][name]; times > best || times == best && n < name {
				name = n
			}
		}
		resp.Vlans = append(resp.Vlans, vlanOf(c, with("site", m.in.site.GetId()), name))
	}
	resp.Vlans, resp.MoreVlans = fewer(resp.GetVlans(), maxMapVLANs)
}
