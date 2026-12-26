package identity

import (
	"net/netip"
	"slices"
	"time"
)

// Method is how a piece of evidence was collected.
type Method string

const (
	MethodARPSweep      Method = "arp_sweep"
	MethodARPRefresh    Method = "arp_refresh"
	MethodIPSweep       Method = "ip_sweep"
	MethodIPv6Probe     Method = "ipv6_probe"
	MethodNeighborTable Method = "neighbor_table"
	MethodSNMPNeighbors Method = "snmp_neighbors"
	MethodSNMPFDB       Method = "snmp_fdb"
	// MethodSNMPAddresses is a polled device listing its own addresses. The address records name
	// it as their router by then, or it counts for the MAC like any other device's.
	MethodSNMPAddresses Method = "snmp_addresses"

	// MethodSignIn is a server that has let the MAC into the network, by an account that it knows. That's enough for a
	// device to exist, but nobody has seen it: it has no address by that, nobody is told, not in a digest either, and whoever sees it first
	// makes it news (see Device.onlySignedIn). That no other sign-in follows says nothing.
	MethodSignIn Method = "sign_in"

	// Passive events.
	MethodARP     Method = "arp"
	MethodND      Method = "nd"
	MethodDHCP    Method = "dhcp"
	MethodDHCPv6  Method = "dhcpv6"
	MethodMDNS    Method = "mdns"
	MethodSSDP    Method = "ssdp"
	MethodNetBIOS Method = "netbios"
	MethodLLDP    Method = "lldp"
	MethodCDP     Method = "cdp"
)

// ConfirmsAlive reports whether the method's rows are direct responses from the device
// itself. Everything else, caches and overheard traffic included, only observes it.
func (m Method) ConfirmsAlive() bool {
	switch m {
	case MethodARPSweep, MethodARPRefresh, MethodIPSweep, MethodIPv6Probe, MethodSNMPAddresses:
		return true
	}
	return false
}

// fromDevice reports whether the method hears the MAC itself on a segment. A router's or
// kernel's cache, and a switch's forwarding table, can hold on to a MAC that has left.
func (m Method) fromDevice() bool {
	switch m {
	case MethodIPSweep, MethodNeighborTable, MethodSNMPNeighbors, MethodSNMPFDB, MethodSignIn:
		return false
	}
	return true
}

// showsUse reports whether a row that pairs a MAC with an IP address is a MAC sighting: the
// host was using the address then. Other methods only say something about the MAC.
func (m Method) showsUse() bool {
	return m == MethodSNMPAddresses || slices.Contains(sightingMethods, m)
}

// sightingMethods are the ones by which an eye itself sees that a MAC uses an address.
var sightingMethods = []Method{
	MethodARPSweep, MethodARPRefresh, MethodIPv6Probe, MethodNeighborTable, MethodARP, MethodND, MethodDHCP, MethodDHCPv6,
}

// SightingMethods returns the methods by which an eye itself sees that a MAC uses an address (see Seen).
func SightingMethods() []Method { return slices.Clone(sightingMethods) }

// Sighting returns the address that an eye has seen the row's MAC use, if that's what it shows. What a switch
// says isn't that, nor are addresses that no host can have for itself, or MACs that aren't one device's.
func (o Observation) Sighting() (AddrKey, bool) {
	k, err := ScopeAddr(o.Space, o.Link, o.IP)
	_, gateway := ParseVirtualGateway(o.MAC)
	return k, err == nil && k.Bindable() && slices.Contains(sightingMethods, o.Method) && !gateway && !o.MAC.IsZero() && !o.MAC.multicast()
}

// Observation is one row of a snapshot, or one passive event. It names a MAC address, or
// an IP address and a MAC. Only an IP sweep's rows name an IP address alone.
//
// What the caller does:
//   - It leaves out rows that prove nothing: probes that got no reply, addresses a proxy-ARP
//     or blanket responder answered for, and records relayed by a reflector.
//   - It pairs each MAC with the address the packet shows in use, not one it asks about. For
//     ARP that's the sender's MAC and IP. For a neighbor solicitation it's the source
//     link-layer option and the packet's source IP, and for an advertisement the target
//     link-layer option and the target. For DHCP, DHCPv4Uses and DHCPv6Uses say which.
//
// What the engine checks:
//   - An ARP probe's sender IP is 0.0.0.0 and a duplicate-address check comes from ::, so
//     those say nothing about the address they ask for. They still show that the MAC is
//     there, like any row whose address can't be bound.
//   - An address in a row from a method that doesn't show use (an mDNS packet's, say) is
//     ignored, and the row counts for the MAC alone.
//   - Rows from router caches are dropped, with DropRouterCache. They're no observations: what
//     they prove depends on the polls around them, so they come as CachePolls.
type Observation struct {
	// Space and Site come from the range, segment or switch the row is about, not from
	// the eye that reported it.
	Space SpaceID
	Site  SiteID
	// Link is the segment the row was seen on. Only link-local addresses need it.
	Link LinkID

	IP  netip.Addr
	MAC MAC

	Method Method
	// Reporter is the eye or switch the row came from.
	Reporter string
	// ObservedAt is the row's own time: a reply's arrival, or for a neighbor-table row the
	// kernel's last confirmation, never the time of the poll.
	ObservedAt time.Time
	// ReceivedAt is when the message bus received the row. It has to be the same each time the
	// row is delivered, so it can't be the time the consumer got to it.
	ReceivedAt time.Time
	// Interval is how often the source runs. It's the freshness window of what it reports.
	// Zero, for passive events, means the configured default.
	Interval time.Duration
	// Baseline marks evidence from the first complete cycle of new coverage.
	Baseline bool
	// Place is what the interface or the VLAN tells about where that was. It's only asked if the address doesn't
	// tell (see Config.Places).
	Place Place
	// NoBindingSource says that nothing covering this address ever reports MACs: no eye is
	// attached to its segment. An answer there doesn't wait for one.
	NoBindingSource bool
}

// NameObservation is a name that something gave a device.
type NameObservation struct {
	Space SpaceID
	// MAC is the sender, for names that came with one (DHCP, NetBIOS). Otherwise the name
	// is about IP: the address inside the mDNS record, not the packet's sender. Reverse DNS
	// has its own type, LookupObservation.
	MAC MAC
	IP  netip.Addr

	Source     NameSource
	Name       string
	Reporter   string
	ObservedAt time.Time
	ReceivedAt time.Time
	// Reflected says that the name arrived through a reflector. Those never count.
	Reflected bool
}

// DHCPv4Type is a DHCP message type, by its number in option 53.
type DHCPv4Type uint8

const (
	DHCPv4ACK     DHCPv4Type = 5
	DHCPv4Release DHCPv4Type = 7
)

// DHCPv4Uses returns the addresses that a DHCPv4 message shows its client using: the one it
// already has (ciaddr), unless it's giving it up, and the one an ACK gives it (yiaddr). An
// address that it asks for, or is offered, isn't in use. The MAC to pair them with is the
// client's hardware address inside the message.
func DHCPv4Uses(typ DHCPv4Type, clientIP, yourIP netip.Addr) []netip.Addr {
	var out []netip.Addr
	if typ != DHCPv4Release && clientIP.IsValid() && !clientIP.IsUnspecified() {
		out = append(out, clientIP)
	}
	if typ == DHCPv4ACK && yourIP.IsValid() && !yourIP.IsUnspecified() && yourIP != clientIP {
		out = append(out, yourIP)
	}
	return out
}

// DHCPv6Type is a DHCPv6 message type, by its number.
type DHCPv6Type uint8

const (
	DHCPv6Renew  DHCPv6Type = 5
	DHCPv6Rebind DHCPv6Type = 6
)

// DHCPv6Uses returns the addresses that a DHCPv6 message shows its client using: the ones it
// renews. The MAC to pair them with is the frame's source, because the message has none that
// can be trusted, so a message that came through a relay shows nothing.
func DHCPv6Uses(typ DHCPv6Type, relayed bool, addrs []netip.Addr) []netip.Addr {
	if relayed || (typ != DHCPv6Renew && typ != DHCPv6Rebind) {
		return nil
	}
	return slices.Clone(addrs)
}

// Sweep is a complete arp_sweep run. A run that was cut short isn't one. Its replies must be
// in the same batch, or an earlier one.
//
// It does two things: it's the chance of a MAC that pending claims wait for, and it's what
// ends a contest. The runs are remembered for that (see Loader.Sweeps), because evidence can
// arrive after a run that it bears on.
type Sweep struct {
	// ID is the snapshot's, and Range the range's.
	ID    string
	Range string
	Space SpaceID
	// Prefix is what the run covered, apart from Skipped: what it left out on purpose. The
	// network and broadcast addresses are never probed, and needn't be listed.
	Prefix                netip.Prefix
	Skipped               []netip.Prefix
	StartedAt, FinishedAt time.Time
	// ReceivedFrom and ReceivedUntil are when the message bus received the first and the last
	// of its messages. If the eye's clock is fast, its times are clamped like its replies' are,
	// or the run would seem to have begun after they came in. They aren't needed after that,
	// so Changes.Sweeps leaves them out.
	ReceivedFrom, ReceivedUntil time.Time
}

// probed reports whether the run asked for an address.
func (s Sweep) probed(k AddrKey) bool { return sweeps(s.Space, s.Prefix, s.Skipped, k) }

// Coverage says that an arp_sweep is scheduled for a range, over a stretch of time. When the
// range, its schedule, its eye or its exclusions change, one ends and another starts, at the
// very same time if there's no gap. An eye that's down doesn't end it: the sweep is still
// scheduled.
type Coverage struct {
	Space  SpaceID
	Prefix netip.Prefix
	// Skipped is what the sweep leaves out: the configured exclusions, and what the eye was
	// last known to skip by itself, such as its own addresses.
	Skipped  []netip.Prefix
	Interval time.Duration
	// Reporter is the eye that sweeps it now. Empty if that isn't known.
	Reporter string
	// Until is zero while it lasts. From must not be earlier than when it was stored.
	From, Until time.Time
}

// includes reports whether an address was covered at a time.
func (c Coverage) includes(k AddrKey, at time.Time) bool {
	return !at.Before(c.From) && (c.Until.IsZero() || at.Before(c.Until)) && sweeps(c.Space, c.Prefix, c.Skipped, k)
}

func sweeps(space SpaceID, prefix netip.Prefix, skipped []netip.Prefix, k AddrKey) bool {
	if space != k.Space || !k.IP.Is4() || !prefix.Contains(k.IP) ||
		slices.ContainsFunc(skipped, func(p netip.Prefix) bool { return p.Contains(k.IP) }) {
		return false
	}
	return prefix.Bits() > 30 || (prefix.Contains(k.IP.Prev()) && prefix.Contains(k.IP.Next()))
}

// Outcome is how a reverse DNS lookup went.
type Outcome string

const (
	// LookupNames means the address has names.
	LookupNames Outcome = "names"
	// LookupNoName means the server said that it has none.
	LookupNoName Outcome = "no_name"
	// LookupFailed means there was no usable answer. It changes nothing.
	LookupFailed Outcome = "failed"
)

// LookupObservation is one reverse DNS lookup. It says nothing about whether anyone has the
// address, or is alive.
//
// The caller passes only the lookups of eyes that are assigned to the address's range, or for
// an address in no range, of eyes on the interface where it was found.
type LookupObservation struct {
	Space    SpaceID
	IP       netip.Addr
	Reporter string
	// LookedUpAt is when the answer arrived.
	LookedUpAt time.Time
	ReceivedAt time.Time
	Outcome    Outcome
	// Names is the complete set the server gave.
	Names []string
}

// Batch is a set of evidence to apply together, in one transaction.
type Batch struct {
	Org OrgID
	// Now is when the batch is being processed.
	Now          time.Time
	Observations []Observation
	// Lookups and then Names are applied after the observations.
	Lookups []LookupObservation
	Names   []NameObservation
	// Sweeps are the arp_sweep runs that completed.
	Sweeps []Sweep
	// CachePolls are the complete polls of routers' tables. Chances follow from them.
	CachePolls []CachePoll
	Chances    []Chance
}

// timer reports whether the batch has no evidence at all. Applying one is how the passing of
// time, and changes to coverage, take effect.
func (b Batch) timer() bool {
	return len(b.Observations) == 0 && len(b.Lookups) == 0 && len(b.Names) == 0 && len(b.Sweeps) == 0 && len(b.CachePolls) == 0
}
