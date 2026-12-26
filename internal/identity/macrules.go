package identity

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/melonsmasher/panoptes/internal/oui"
)

// MACClass says how far a MAC address can be trusted to name one device.
type MACClass uint8

const (
	// MACUniversal is an address its manufacturer assigned: one device per organization.
	MACUniversal MACClass = iota
	// MACKnownLocal is locally administered, but follows a known convention (virtual
	// machines, containers, clusters, stacks of switches), so it isn't randomized.
	MACKnownLocal
	// MACRandomized is any other locally administered address, such as a phone's.
	MACRandomized
)

func (c MACClass) String() string {
	switch c {
	case MACUniversal:
		return "universal"
	case MACKnownLocal:
		return "known_local"
	default:
		return "randomized"
	}
}

// DropReason says why a row was ignored.
type DropReason string

const (
	DropZeroMAC           DropReason = "zero_mac"
	DropBroadcastMAC      DropReason = "broadcast_mac"
	DropMulticastMAC      DropReason = "multicast_mac"
	DropInfrastructureMAC DropReason = "infrastructure_mac"
	// DropDisputed means that somebody else has just seen something different, and stands by it. The
	// row still counts for the device, but not for the address or the name.
	DropDisputed DropReason = "disputed"
	// DropGatewayMAC is a virtual gateway MAC without a routable address to record it for.
	DropGatewayMAC DropReason = "gateway_mac"
	// DropNoAddress is a row with no MAC, and no IP that can belong to one host.
	DropNoAddress DropReason = "no_address"
	DropNoTime    DropReason = "no_time"
	// DropRouterCache is a row from a router's ARP or ND cache that was passed as an
	// observation. It has no time of its own, so it belongs in a CachePoll.
	DropRouterCache DropReason = "router_cache"
	// DropTooOld is a poll from before Config.Horizon. What came before and after it may have been
	// deleted.
	DropTooOld DropReason = "too_old"

	// DropReflected, DropBadName and DropNoDevice are for names: one relayed by a reflector,
	// one that's empty or from an unknown source, and one whose device isn't known.
	DropReflected DropReason = "reflected"
	DropBadName   DropReason = "bad_name"
	DropNoDevice  DropReason = "no_device"
)

// GatewayProtocol is the redundancy protocol behind a virtual gateway MAC.
type GatewayProtocol string

const (
	VRRPv4 GatewayProtocol = "vrrp4"
	VRRPv6 GatewayProtocol = "vrrp6"
	HSRPv1 GatewayProtocol = "hsrp1"
	HSRPv2 GatewayProtocol = "hsrp2"
	GLBP   GatewayProtocol = "glbp"
)

// VirtualGateway identifies the redundancy group a virtual MAC belongs to.
type VirtualGateway struct {
	Protocol GatewayProtocol
	Group    int
}

// side is what the group counts as at an address (see State.side). It's no device's ID.
func (g VirtualGateway) side() DeviceID {
	return DeviceID(fmt.Sprintf("%s %d", g.Protocol, g.Group))
}

var gatewayPrefixes = []struct {
	prefix   MACPrefix
	protocol GatewayProtocol
}{
	{mustPrefix("00:00:5e:00:01"), VRRPv4},
	{mustPrefix("00:00:5e:00:02"), VRRPv6},
	{mustPrefix("00:00:0c:07:ac"), HSRPv1},
	{mustPrefix("00:00:0c:9f:f0:00/36"), HSRPv2},
	{mustPrefix("00:05:73:a0:00:00/36"), HSRPv2}, // HSRP version 2 for IPv6
	{mustPrefix("00:07:b4:00:00:00/30"), GLBP},   // ten bits of group, then the forwarder
}

// ParseVirtualGateway reports whether m is a VRRP, HSRP or GLBP virtual MAC. Such an address
// belongs to whichever router is active, so it names a gateway and never a device.
func ParseVirtualGateway(m MAC) (VirtualGateway, bool) {
	for _, g := range gatewayPrefixes {
		if g.prefix.Contains(m) {
			group := int(m[5])
			switch g.protocol {
			case HSRPv2:
				group |= int(m[4]&0x0f) << 8
			case GLBP:
				group = int(m[3]&0x03)<<8 | int(m[4])
			}
			return VirtualGateway{Protocol: g.protocol, Group: group}, true
		}
	}
	return VirtualGateway{}, false
}

var (
	nlbUnicast   = mustPrefix("02:bf")
	nlbMulticast = mustPrefix("03:bf")
	nlbIGMP      = mustPrefix("01:00:5e:7f")
)

// BuiltIn is a convention for locally administered addresses that everybody has.
type BuiltIn struct {
	Prefix MACPrefix
	// Whose they are, for people.
	Whose string
}

var builtIn = []BuiltIn{
	{mustPrefix("02:42"), "Docker's containers"},
	{nlbUnicast, "Microsoft's Network Load Balancing"},
	{nlbMulticast, "Microsoft's Network Load Balancing, with multicast"},
	{mustPrefix("52:54:00"), "Virtual machines of QEMU and KVM"},
}

// BuiltInConventions lists them.
func BuiltInConventions() []BuiltIn { return slices.Clone(builtIn) }

// MACRules classifies and filters MAC addresses.
type MACRules struct {
	known []MACPrefix
}

// NewMACRules returns the built-in rules, plus extra prefixes that an administrator has
// declared as local conventions rather than randomized addresses.
func NewMACRules(extra ...MACPrefix) *MACRules {
	r := &MACRules{known: slices.Clone(extra)}
	for _, b := range builtIn {
		r.known = append(r.known, b.Prefix)
	}
	return r
}

// Classify says whether m is universal, a known local convention, or randomized.
func (r *MACRules) Classify(m MAC) MACClass {
	if !m.locallyAdministered() {
		return MACUniversal
	}
	for _, p := range r.known {
		if p.Contains(m) {
			return MACKnownLocal
		}
	}
	if oui.Embedded().Lookup(m).Name != "" { // a stack of switches made it from one of its members'
		return MACKnownLocal
	}
	return MACRandomized
}

// Filter reports whether m can't name a device, and why. ip is the address the row pairs
// it with, or the zero Addr. Virtual gateway MACs aren't covered here: they're turned
// into gateway records first, with ParseVirtualGateway.
func (r *MACRules) Filter(m MAC, ip netip.Addr) (DropReason, bool) {
	switch {
	case m.IsZero():
		return DropZeroMAC, true
	case m == MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}:
		return DropBroadcastMAC, true
	case m.multicast() && !isNLB(m, ip):
		return DropMulticastMAC, true
	}
	return "", false
}

// isNLB recognises Microsoft Network Load Balancing, the one case where a multicast MAC
// really answers for a unicast IP. In IGMP mode the prefix is shared with ordinary
// multicast groups (SSDP's is one), so the last two octets must also match the cluster's
// address, which is how NLB builds them.
func isNLB(m MAC, ip netip.Addr) bool {
	if nlbMulticast.Contains(m) {
		return true
	}
	ip = ip.Unmap()
	if !nlbIGMP.Contains(m) || !ip.Is4() || ip.IsMulticast() {
		return false
	}
	a := ip.As4()
	return m[4] == a[2] && m[5] == a[3]
}

// neighborhood is how far apart the MACs of one device's interfaces can be, and still be next to each other.
const neighborhood = 64

// guests are the blocks from which hypervisors give their guests addresses, often one after the other. So
// two of those that are next to each other are two machines as likely as not. The names are keys of classify's hypervisors.
var guests = []struct {
	prefix     MACPrefix
	hypervisor string
}{
	{mustPrefix("00:05:69"), "vmware"}, {mustPrefix("00:0c:29"), "vmware"}, {mustPrefix("00:1c:14"), "vmware"}, {mustPrefix("00:50:56"), "vmware"},
	{mustPrefix("00:15:5d"), "hyper-v"},
	// Xen's, but LXD and Incus give it to containers and machines of their own, which run on KVM. So nobody knows on what.
	{mustPrefix("00:16:3e"), "other"},
	{mustPrefix("10:66:6a"), "other"}, // Incus since 6.11, also for containers
	{mustPrefix("00:1a:4a"), "kvm"},   // oVirt and Red Hat Virtualization
	{mustPrefix("00:1c:42"), "parallels"},
	{mustPrefix("08:00:27"), "virtualbox"},
	{mustPrefix("50:6b:8d"), "nutanix"},
	{mustPrefix("52:54:00"), "kvm"},
	{mustPrefix("58:9c:fc"), "bhyve"},
	{mustPrefix("bc:24:11"), "proxmox"},
}

var vmwareVCenter, freeBSD = mustPrefix("00:50:56"), mustPrefix("58:9c:fc")

// GuestOf returns the hypervisor that gives its guests addresses like this one, or "".
//
// Of 00:50:56, VMware gives guests those from 00 to 3f, which people choose, and from 80 to bf, which vCenter does. From 40
// to 7f are the hosts' own interfaces, and above bf are those that VMware Workstation adds to the computer that it runs on.
// Of 58:9c:fc, only the first sixteenth is bhyve's. FreeBSD gives the next one to its own interfaces, such as the bridge of a
// firewall that runs on real hardware (sys/net/ieee_oui.h).
func GuestOf(m MAC) string {
	for _, g := range guests {
		if g.prefix.Contains(m) {
			if g.prefix == vmwareVCenter && m[3]&0x40 != 0 {
				return ""
			}
			if g.prefix == freeBSD && m[3]&0xf0 != 0 {
				return ""
			}
			return g.hypervisor
		}
	}
	return ""
}

// IsGuest reports whether an address is from a block that a hypervisor gives to its guests. Many of those on a port can all
// be on one machine.
func IsGuest(m MAC) bool {
	for _, g := range guests {
		if g.prefix.Contains(m) {
			return true
		}
	}
	return false
}

// near reports whether two MACs are next to each other in one maker's block, as those of a device's
// interfaces are. Nobody can have that about others' MACs for the asking, unlike what a device lists. It
// says nothing about locally administered ones, which anybody can make up.
func near(a, b MAC) bool {
	if a.IsZero() || b.IsZero() || a.locallyAdministered() || b.locallyAdministered() || [3]byte(a[:3]) != [3]byte(b[:3]) {
		return false
	}
	if IsGuest(a) {
		return false
	}
	low := func(m MAC) int { return int(m[3])<<16 | int(m[4])<<8 | int(m[5]) }
	return max(low(a), low(b))-min(low(a), low(b)) <= neighborhood
}

// kin reports whether two MACs are one device's by how they look: they're the same, or near each other, or
// one is made from the other, as those of a gateway's VLAN interfaces are: only the first octet differs, and
// one of them is locally administered. Nobody's MAC gets like that by chance.
func kin(a, b MAC) bool {
	if a.IsZero() || b.IsZero() {
		return false
	}
	return a == b || near(a, b) || [5]byte(a[1:]) == [5]byte(b[1:]) && a.locallyAdministered() != b.locallyAdministered()
}
