package topology

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Port is one of a device's interfaces.
type Port struct {
	// Name is what the port goes by: ifName, or ifDescr if that's missing or not unique. The
	// device's number for it is only good for reading its other tables from the same time.
	Name    string
	IfIndex uint32
	// Description is ifDescr, and Alias what the administrator wrote on the port.
	Description, Alias string
	Type               uint32 // an IANAifType number
	MAC                identity.MAC
	Admin              envelopev1.InterfaceAdminStatus
	Oper               envelopev1.InterfaceOperStatus
	SpeedBPS           uint64
	MTU                uint32
	Duplex             envelopev1.InterfaceDuplex // 0 if it doesn't say

	// Made says that it's none of the device's sockets, although it says that it's Ethernet: a radio, a bridge, a
	// tunnel, or a VLAN on another interface.
	Made bool
	// LAG is the port that this one is a member of, if it's part of a LAG.
	LAG string
	// MLAG is the number of the MLAG that the port belongs to, or 0. The other switch of the
	// pair has the same number.
	MLAG uint32
	// PVID is the VLAN that untagged frames join, or 0 if that's not known.
	PVID uint32
	// Tagged and Untagged are the VLANs that the port carries, in order. A LAG has them, and its
	// members needn't.
	Tagged, Untagged []uint32
}

// The types of interfaces that matter here.
const (
	typeEthernet = 6
	typeLAG      = 161
	// Older switches still say how fast a port is with these. RFC 3635 has them use typeEthernet.
	typeFast, typeFastFiber, typeGigabit = 62, 69, 117
	// typeVirtual is what Cisco's older switches call a LAG, and much else.
	typeVirtual = 53
)

// Physical reports whether a cable goes in there: it's Ethernet, and no VLAN interface.
func (p Port) Physical() bool {
	switch p.Type {
	case typeEthernet, typeFast, typeFastFiber, typeGigabit:
		return !p.Made
	}
	return false
}

// madeByLinux fits what Linux calls the interfaces that are made of others or of nothing, and the radios. Access points and
// gateways have dozens of them, and say that they're all Ethernet.
var madeByLinux = regexp.MustCompile(`^(br|bond|team|switch|dummy|ifb|veth|tun|tap|vnet|virbr|docker|gretap|ip6gretap|erspan|ip6erspan|vxlan|geneve|macvlan|macvtap|wg|` +
	`ra|rai|rax|rae|apcli|apclii|ath|wifi|wlan|wl|vwire|wds|apclix|bridge|phy[0-9]+-(ap|sta))[0-9]+([a-z]+[0-9]+)?$|^(br-.+|bridge|vwire|wds)$`)

// sortOut marks the ones that aren't sockets. A VLAN is called like the interface that it's on, with a dot and a
// number. By itself, a dot says nothing: some switches have a port1.0.1.
func (p *Ports) sortOut() {
	names := map[string]bool{}
	for _, x := range p.List {
		names[x.Name] = true
	}
	for i := range p.List {
		x := &p.List[i]
		on, vlan, dotted := cutLast(x.Name, ".")
		_, err := strconv.Atoi(vlan)
		x.Made = madeByLinux.MatchString(x.Name) || dotted && err == nil && names[on]
	}
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// VLAN is one that a device knows.
type VLAN struct {
	ID   uint32
	Name string
}

// Ports are a device's interfaces from one snapshot.
type Ports struct {
	// List is in the order of the interfaces' numbers.
	List  []Port
	VLANs []VLAN
	// MLAGPeers are what the device calls the switches that it shares MLAGs with, and their
	// addresses.
	MLAGPeers []MLAGPeer

	// Base is the address of the device's bridge, or zero.
	Base identity.MAC

	// NotOwn are the MACs in List that are other devices', whatever this one says.
	NotOwn map[identity.MAC]bool
	// VLANsComplete is whether the switch's VLAN list was read completely.
	VLANsComplete bool

	byIndex map[uint32]int
	bridge  map[uint32]uint32
}

// MLAGPeer is a switch that shares MLAGs with the device.
type MLAGPeer struct {
	Name string
	IP   []byte
}

// ByIndex returns the port with a number, or nil.
func (p *Ports) ByIndex(ifIndex uint32) *Port {
	if i, ok := p.byIndex[ifIndex]; ok {
		return &p.List[i]
	}
	return nil
}

// ByBridgePort returns the port mapped to a BRIDGE-MIB dot1dBasePort, or nil.
func (p *Ports) ByBridgePort(port uint32) *Port {
	if ifIndex, ok := p.bridge[port]; ok {
		return p.ByIndex(ifIndex)
	}
	return nil
}

// MACs returns the addresses of the device's own interfaces, in order, without repeats.
func (p *Ports) MACs() []identity.MAC {
	set := map[identity.MAC]bool{}
	for _, x := range p.List {
		if usable(x.MAC) {
			set[x.MAC] = true
		}
	}
	return slices.SortedFunc(maps.Keys(set), identity.MAC.Compare)
}

// WithBase returns the same with the address of the device's bridge, which isn't always an interface's.
func (p *Ports) WithBase() []identity.MAC {
	all := p.MACs()
	if usable(p.Base) && !slices.Contains(all, p.Base) {
		all = append(all, p.Base)
	}
	return all
}

// own returns the MACs that no host behind the device has.
func (p *Ports) own() map[identity.MAC]bool {
	own := map[identity.MAC]bool{}
	for _, m := range p.MACs() {
		own[m] = !p.NotOwn[m]
	}
	return own
}

// usable reports whether an address can tell one device from another.
func usable(m identity.MAC) bool {
	if m.IsZero() || m[0]&1 != 0 {
		return false
	}
	_, virtual := identity.ParseVirtualGateway(m)
	return !virtual
}

func macOf(b []byte) (m identity.MAC) {
	copy(m[:], b)
	return m
}

// ReadPorts names a device's interfaces, and works out how they belong together.
func ReadPorts(rows *envelopev1.SnmpInterfacesRows) *Ports {
	out := &Ports{Base: macOf(rows.GetBaseMac()), VLANsComplete: true, byIndex: map[uint32]int{}, bridge: map[uint32]uint32{}}
	list := slices.Clone(rows.GetInterfaces())
	slices.SortStableFunc(list, func(a, b *envelopev1.InterfaceRow) int { return int(int64(a.IfIndex) - int64(b.IfIndex)) })
	list = slices.CompactFunc(list, func(a, b *envelopev1.InterfaceRow) bool { return a.IfIndex == b.IfIndex })
	names := portNames(list)
	for i, r := range list {
		out.byIndex[r.IfIndex] = i
		out.List = append(out.List, Port{
			Name: names[i], IfIndex: r.IfIndex, Description: Line(r.GetIfDescr()), Alias: Line(r.GetIfAlias()), Type: r.GetIfType(), MAC: macOf(r.Mac),
			Admin: r.GetAdminStatus(), Oper: r.GetOperStatus(), SpeedBPS: r.GetSpeedBps(), MTU: r.GetMtu(), Duplex: r.GetDuplex(),
		})
	}
	out.sortOut()
	for _, b := range rows.GetBridgePorts() {
		out.bridge[b.BridgePort] = b.IfIndex
		if p := out.ByIndex(b.IfIndex); p != nil {
			p.PVID = b.GetPvid()
		}
	}
	out.joinLAGs(rows)
	out.joinVLANs(rows)
	for _, m := range rows.GetMlagPorts() {
		if p := out.ByIndex(m.IfIndex); p != nil {
			p.MLAG = m.MlagId
		}
	}
	for _, p := range rows.GetMlagPeers() {
		out.MLAGPeers = append(out.MLAGPeers, MLAGPeer{Name: Line(p.Name), IP: p.Ip})
	}
	return out
}

// portNames picks a name for each interface: the first that's its alone.
func portNames(list []*envelopev1.InterfaceRow) []string {
	count := map[string]int{}
	for _, r := range list {
		count["n"+Line(r.GetIfName())]++
		count["d"+Line(r.GetIfDescr())]++
	}
	names := make([]string, len(list))
	taken := map[string]bool{}
	for i, r := range list {
		switch name, descr := Line(r.GetIfName()), Line(r.GetIfDescr()); {
		case name != "" && count["n"+name] == 1:
			names[i] = name
		case descr != "" && count["d"+descr] == 1 && count["n"+descr] == 0:
			names[i] = descr
		default:
			names[i] = fmt.Sprintf("#%d", r.IfIndex)
		}
		for taken[names[i]] { // a device can call a port anything, "#5" too
			names[i] += "'"
		}
		taken[names[i]] = true
	}
	return names
}

// joinLAGs says which ports are members of which LAG. If a device can't say, how its
// interfaces are stacked has to do: a LAG is on top of its members.
func (p *Ports) joinLAGs(rows *envelopev1.SnmpInterfacesRows) {
	known := map[uint32]bool{}
	join := func(member, lag uint32) {
		m, l := p.ByIndex(member), p.ByIndex(lag)
		if m != nil && l != nil && m != l && m.LAG == "" {
			m.LAG = l.Name
		}
	}
	members := slices.Clone(rows.GetLagMembers())
	slices.SortFunc(members, func(a, b *envelopev1.LagMemberRow) int {
		return slices.Compare([]uint32{a.PortIfIndex, a.LagIfIndex}, []uint32{b.PortIfIndex, b.LagIfIndex})
	})
	for _, m := range members {
		known[m.LagIfIndex] = true
		join(m.PortIfIndex, m.LagIfIndex)
	}
	stack := slices.Clone(rows.GetStack())
	slices.SortFunc(stack, func(a, b *envelopev1.InterfaceStackRow) int {
		return slices.Compare([]uint32{a.LowerIfIndex, a.HigherIfIndex}, []uint32{b.LowerIfIndex, b.HigherIfIndex})
	})
	for _, s := range stack {
		l, m := p.ByIndex(s.HigherIfIndex), p.ByIndex(s.LowerIfIndex)
		if l != nil && m != nil && m.Physical() && !known[s.HigherIfIndex] &&
			(l.Type == typeLAG || l.Type == typeVirtual && strings.HasPrefix(strings.ToLower(l.Name), "po")) {
			join(s.LowerIfIndex, s.HigherIfIndex)
		}
	}
	// A LAG in a LAG would send a reader around in circles.
	for i := range p.List {
		if l := p.List[i].LAG; l != "" && slices.ContainsFunc(p.List, func(x Port) bool { return x.Name == l && x.LAG != "" }) {
			p.List[i].LAG = ""
		}
	}
}

// joinVLANs reads which ports carry which VLANs. A device lists a port by its bridge port or
// by its interface's number.
func (p *Ports) joinVLANs(rows *envelopev1.SnmpInterfacesRows) {
	named := map[uint32]string{}
	for _, v := range rows.GetVlans() {
		if v.VlanId == 0 || v.VlanId > maxVLAN {
			continue
		}
		if named[v.VlanId] == "" {
			named[v.VlanId] = Line(v.GetName())
		}
		untagged := map[*Port]bool{}
		each := func(bridgePorts, ifIndexes []uint32, f func(*Port)) {
			for _, b := range bridgePorts {
				if x := p.ByIndex(p.bridge[b]); x != nil {
					f(x)
				}
			}
			for _, i := range ifIndexes {
				if x := p.ByIndex(i); x != nil {
					f(x)
				}
			}
		}
		each(v.GetPorts().GetUntaggedBridgePorts(), v.GetPorts().GetUntaggedIfIndexes(), func(x *Port) {
			untagged[x] = true
			x.Untagged = append(x.Untagged, v.VlanId)
		})
		each(v.GetPorts().GetEgressBridgePorts(), v.GetPorts().GetEgressIfIndexes(), func(x *Port) {
			if !untagged[x] {
				x.Tagged = append(x.Tagged, v.VlanId)
			}
		})
	}
	for _, id := range slices.Sorted(maps.Keys(named)) {
		p.VLANs = append(p.VLANs, VLAN{ID: id, Name: named[id]})
	}
	for i := range p.List {
		x := &p.List[i]
		slices.Sort(x.Tagged)
		slices.Sort(x.Untagged)
		x.Tagged, x.Untagged = slices.Compact(x.Tagged), slices.Compact(x.Untagged)
	}
}

// maxVLAN is the largest VLAN number.
const maxVLAN = 4094
