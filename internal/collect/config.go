package collect

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// DefaultRoutedRate is how many packets a second the IP sweeps of all routed ranges send
// together, unless the config says otherwise. At this rate, a /16 where nothing answers takes
// under 20 minutes.
const DefaultRoutedRate = 1000

// DefaultTCPPorts returns the TCP ports to try on a routed range that has none configured.
func DefaultTCPPorts() []uint16 { return []uint16{22, 80, 443, 445, 3389, 8080} }

// DefaultInterfaceRate is how many packets a second the collectors send on an attached
// interface, unless the config says otherwise. At this rate a /24 takes under 3 seconds.
const DefaultInterfaceRate = 100

// Config is what to collect from, and within which limits. The eye's runtime makes one from
// the desired config it gets from the server. When to collect isn't in it: the runtime keeps
// the schedules, and calls Engine.Run.
type Config struct {
	// Version is the version of the desired config, for the envelopes of what's collected.
	Version uint64

	Interfaces []Interface
	Ranges     []Range

	// Exclude is never probed, in any address space.
	Exclude []netip.Prefix
	// CentralServices are the addresses of Panoptes's own services. They're never probed
	// either. The host's own addresses, container networks, and the loopback, link-local and
	// multicast ranges are left out too, without being configured.
	CentralServices []netip.Prefix

	// OwnedSpace is public address space that belongs to the organization. A routed range has
	// to be inside it, or inside private or shared address space.
	OwnedSpace []netip.Prefix
	// RoutedRate is the most packets a second that all IP sweeps together send. Zero means
	// DefaultRoutedRate. It counts echo requests and SYNs, with their retries, but not what
	// it takes to close a connection that a host has accepted.
	RoutedRate int
	// LookupRate is the most DNS queries a second that all reverse lookups together send. Zero
	// means DefaultLookupRate.
	LookupRate int
	// ConntrackShare is how much of the free part of the host's connection tracking table the
	// IP sweeps may fill, above 0 and up to 1. Zero means DefaultConntrackShare.
	ConntrackShare float64
}

// Interface is a network interface of the host that something is collected on.
type Interface struct {
	// Name is the interface's name on the host.
	Name string
	// AddressSpaceID is the address space that the interface is in. It's empty for a port
	// that has none.
	AddressSpaceID string
	// Rate is the most packets a second that all collectors together send on the interface: sweeps,
	// checks of hosts that are known, questions, and lookups of the names that were found there. Zero
	// means DefaultInterfaceRate.
	Rate int
	// Listen are the protocols to listen for. An interface without an address space can only
	// listen for LLDP and CDP, which are captured on the physical port.
	Listen []envelopev1.PassiveProtocol
	// Quiet means that the eye only listens. It never asks for services and names, and that goes for
	// Engine.Ask as well as for services whose announcement runs out. To hear anything, it still
	// has to tell the switches which multicast groups it wants.
	Quiet bool
	// NamesGoodFor is how long the reverse DNS name of an address that was found here, and that
	// is in no range, is good for. Zero means DefaultNamesGoodFor.
	NamesGoodFor time.Duration
}

// Range is a range of addresses that the eye is assigned to scan.
type Range struct {
	ID             string
	AddressSpaceID string
	Prefix         netip.Prefix
	// Interface is the name of the interface that an attached range is on. It has to be one
	// of Config.Interfaces, in the same address space. It's empty for a routed range.
	Interface string
	// Rate is the most packets a second that go to the addresses in this range, whatever they're for,
	// if that has to be less than Interface.Rate, or Config.RoutedRate for a routed range.
	Rate int
	// Exclude is never probed. It holds for the whole address space, so a range that
	// overlaps this one can't reach what's excluded here.
	Exclude []netip.Prefix

	// Resolvers are the DNS servers that know the names of the range's addresses. If there are
	// none, the host's own are asked.
	Resolvers []netip.AddrPort
	// NamesGoodFor is how long the reverse DNS name of an address is good for. After that, it's
	// looked up again. Zero means DefaultNamesGoodFor.
	NamesGoodFor time.Duration

	// Anchor is an address that shows whether the path to a routed range works: its gateway,
	// or another host that always answers. Every routed range needs one.
	Anchor netip.Addr
	// TCPPorts are the ports to try on a routed range, in order, when an address doesn't
	// answer an echo request. If it's empty, that's all it gets. See DefaultTCPPorts.
	TCPPorts []uint16
}

func (r Range) routed() bool { return r.Interface == "" }

// Validate finds what's wrong with a config by itself. Apply does the same, and doesn't take a
// config with a mistake in it. Whether it fits the host is checked
// when a run starts, because that can change at any time.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	interfaces := map[string]Interface{}
	for _, i := range c.Interfaces {
		if i.Name == "" {
			bad("an interface has no name")
		}
		if _, dup := interfaces[i.Name]; dup {
			bad("interface %q is there twice", i.Name)
		}
		if i.Rate < 0 {
			bad("interface %q: the rate is negative", i.Name)
		}
		if i.NamesGoodFor < 0 {
			bad("interface %q: names can't be good for less than no time", i.Name)
		}
		for _, p := range i.Listen {
			if _, ok := parsers[p]; !ok {
				bad("interface %q: there's no parser for %v", i.Name, p)
			}
			onPort := p == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP || p == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
			if i.AddressSpaceID == "" && !onPort {
				bad("interface %q has no address space, which %v needs", i.Name, p)
			}
		}
		interfaces[i.Name] = i
	}

	if c.RoutedRate < 0 {
		bad("the rate for routed ranges is negative")
	}
	if c.LookupRate < 0 {
		bad("the rate for lookups is negative")
	}
	if !(c.ConntrackShare >= 0 && c.ConntrackShare <= 1) {
		bad("the share of the connection tracking table is %v, and not between 0 and 1", c.ConntrackShare)
	}
	ranges := map[string]bool{}
	routedSpace := ""
	for _, r := range c.Ranges {
		if r.ID == "" {
			bad("range %v has no ID", r.Prefix)
		}
		if ranges[r.ID] {
			bad("range %q is there twice", r.ID)
		}
		ranges[r.ID] = true
		if r.AddressSpaceID == "" {
			bad("range %q has no address space", r.ID)
		}
		if r.Rate < 0 {
			bad("range %q: the rate is negative", r.ID)
		}
		if r.NamesGoodFor < 0 {
			bad("range %q: names can't be good for less than no time", r.ID)
		}
		if !r.Prefix.IsValid() || r.Prefix != plainPrefix(r.Prefix) {
			bad("range %q: %v isn't a network address and a length", r.ID, r.Prefix)
		}
		errs = append(errs, validPrefixes(fmt.Sprintf("range %q: exclusion", r.ID), r.Exclude)...)
		for _, server := range r.Resolvers {
			if !server.IsValid() || server.Port() == 0 {
				bad("range %q: %v isn't the address and port of a DNS server", r.ID, server)
			}
		}
		if r.routed() {
			errs = append(errs, c.validateRouted(r)...)
			// The host has one routing table, so the same address can't mean two things.
			if routedSpace != "" && routedSpace != r.AddressSpaceID {
				bad("range %q is routed in address space %q, and another range in %q", r.ID, r.AddressSpaceID, routedSpace)
			}
			routedSpace = r.AddressSpaceID
			continue
		}
		on, ok := interfaces[r.Interface]
		switch {
		case !ok:
			bad("range %q is on interface %q, which isn't in the config", r.ID, r.Interface)
		case on.AddressSpaceID != r.AddressSpaceID:
			bad("range %q is in address space %q, and its interface %q in %q",
				r.ID, r.AddressSpaceID, r.Interface, on.AddressSpaceID)
		}
	}

	errs = append(errs, validPrefixes("exclusion", c.Exclude)...)
	errs = append(errs, validPrefixes("central service", c.CentralServices)...)
	errs = append(errs, validPrefixes("owned address space", c.OwnedSpace)...)
	return errors.Join(errs...)
}

// notInternet are the ranges of private and shared address space (RFC 1918 and RFC 6598).
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// Ours is whether all of a network is private or shared address space, or in what's declared as owned.
func Ours(p netip.Prefix, owned []netip.Prefix) bool {
	return slices.ContainsFunc(append(slices.Clone(notInternet), owned...), func(q netip.Prefix) bool {
		return q.IsValid() && q.Bits() <= p.Bits() && q.Overlaps(p)
	})
}

// validateRouted keeps a mistyped range from being swept on the Internet. The host's routes
// can't: a default route covers everything.
func (c *Config) validateRouted(r Range) []error {
	var errs []error
	ours := func(p netip.Prefix) bool { return Ours(p, c.OwnedSpace) }
	if !r.Prefix.Addr().Is4() {
		errs = append(errs, fmt.Errorf("range %q is routed, and only IPv4 ranges can be", r.ID))
	} else if !ours(r.Prefix) {
		errs = append(errs, fmt.Errorf("range %q: %v isn't private, and isn't declared as owned", r.ID, r.Prefix))
	}
	if !r.Anchor.Is4() {
		errs = append(errs, fmt.Errorf("range %q is routed, and has no IPv4 anchor address", r.ID))
	} else if !ours(addrPrefix(r.Anchor)) {
		errs = append(errs, fmt.Errorf("range %q: its anchor %v isn't private, and isn't declared as owned", r.ID, r.Anchor))
	}
	if slices.Contains(r.TCPPorts, 0) {
		errs = append(errs, fmt.Errorf("range %q: 0 isn't a TCP port", r.ID))
	}
	return errs
}

// An exclusion that can't be read must not be skipped: the address it was meant for would
// then be probed.
func validPrefixes(what string, prefixes []netip.Prefix) []error {
	var errs []error
	for _, p := range prefixes {
		if !p.IsValid() {
			errs = append(errs, fmt.Errorf("%s: %v isn't a prefix", what, p))
		}
	}
	return errs
}

func (c *Config) rangeByID(id string) (Range, bool) {
	for _, r := range c.Ranges {
		if r.ID == id {
			return r, true
		}
	}
	return Range{}, false
}

func (c *Config) interfaceByName(name string) (Interface, bool) {
	for _, i := range c.Interfaces {
		if i.Name == name {
			return i, true
		}
	}
	return Interface{}, false
}

func (i Interface) rate() int     { return cmp.Or(i.Rate, DefaultInterfaceRate) }
func (c *Config) routedRate() int { return cmp.Or(c.RoutedRate, DefaultRoutedRate) }
func (c *Config) lookupRate() int { return cmp.Or(c.LookupRate, DefaultLookupRate) }

// basis is everything in a config that a run depends on. A new kind of dependency has to go in
// here. Otherwise a run goes on under a config that doesn't allow it any more.
type basis struct {
	rng      Range
	iface    Interface
	excluded addrSet
	// anchor is whether the anchor of a routed range is excluded.
	anchor bool
	// rate is the one that a run shares with the rest of its kind.
	rate int
	// link is the rate of the interface that a lookup is about.
	link int
	// ranges are the prefixes whose addresses are left to others.
	ranges []netip.Prefix
}

// basis returns what a job depends on, or false if the config doesn't have the job.
func (c *Config) basis(j Job) (basis, bool) {
	names := j.Method == envelopev1.Method_METHOD_REVERSE_DNS
	var b basis
	if j.Range != "" {
		r, ok := c.rangeByID(j.Range)
		if !ok {
			return basis{}, false
		}
		b.rng = Range{ID: r.ID, AddressSpaceID: r.AddressSpaceID, Prefix: r.Prefix, Interface: r.Interface}
		b.excluded = c.excluded(r.AddressSpaceID, hostState{}).within(r.Prefix)
		switch {
		case names:
			b.rng.Resolvers, b.rng.NamesGoodFor, b.rate = r.Resolvers, r.NamesGoodFor, c.lookupRate()
			if i, ok := c.interfaceByName(r.Interface); ok {
				b.link = i.rate()
			}
		case r.routed():
			b.rng.Rate, b.rng.Anchor, b.rng.TCPPorts, b.rate = r.Rate, r.Anchor, r.TCPPorts, c.routedRate()
			b.anchor = c.excluded(r.AddressSpaceID, hostState{}).contains(r.Anchor)
		default:
			i, _ := c.interfaceByName(r.Interface)
			b.rng.Rate, b.rate = r.Rate, i.rate()
		}
		return b, true
	}
	i, ok := c.interfaceByName(j.Interface)
	if !ok {
		return basis{}, false
	}
	b.iface = Interface{Name: i.Name, AddressSpaceID: i.AddressSpaceID}
	b.excluded = c.excluded(i.AddressSpaceID, hostState{})
	if !names {
		b.rate = i.rate()
		return b, true
	}
	b.iface.NamesGoodFor, b.rate, b.link = i.NamesGoodFor, c.lookupRate(), i.rate()
	for _, r := range c.Ranges {
		if r.AddressSpaceID == i.AddressSpaceID {
			b.ranges = append(b.ranges, r.Prefix)
		}
	}
	slices.SortFunc(b.ranges, netip.Prefix.Compare)
	return b, true
}

// sameFor is whether a run of a job can go on under another config. The host's own addresses
// don't matter: a run goes by those it had when it started.
func (c *Config) sameFor(other *Config, j Job) bool {
	a, okA := c.basis(j)
	b, okB := other.basis(j)
	return okA && okB && reflect.DeepEqual(a, b)
}

// sameToHear is whether a listener on an interface can go on under another config.
func (c *Config) sameToHear(other *Config, name string) bool {
	a, okA := c.interfaceByName(name)
	b, okB := other.interfaceByName(name)
	// A DHCP follow-up may already have checked its target and be waiting
	// for a rate limit. Join it before removing the range it relied on.
	if okA && !a.Quiet && slices.Contains(a.Listen, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP) &&
		slices.Contains(a.Listen, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP) {
		allowed := make(map[netip.Prefix]bool)
		for _, r := range other.Ranges {
			if r.Interface == name {
				allowed[r.Prefix] = true
			}
		}
		for _, r := range c.Ranges {
			if r.Interface == name && !allowed[r.Prefix] {
				return false
			}
		}
	}
	return okA && okB && a.AddressSpaceID == b.AddressSpaceID && a.rate() == b.rate() && a.Quiet == b.Quiet && slices.Equal(a.Listen, b.Listen) &&
		slices.Equal(c.excluded(a.AddressSpaceID, hostState{}), other.excluded(b.AddressSpaceID, hostState{}))
}

// neverProbed are the addresses that nothing is ever sent to, whatever the config says.
var neverProbed = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"), // multicast, reserved, and the broadcast address
	netip.MustParsePrefix("::/127"),      // the unspecified address and loopback
	netip.MustParsePrefix("ff00::/8"),
}

// excluded returns every address in an address space that must not be probed.
func (c *Config) excluded(addressSpaceID string, host hostState) addrSet {
	all := append([]netip.Prefix(nil), neverProbed...)
	all = append(all, c.Exclude...)
	all = append(all, c.CentralServices...)
	for _, r := range c.Ranges {
		if r.AddressSpaceID == addressSpaceID {
			all = append(all, r.Exclude...)
		}
	}
	for _, l := range host.links {
		for _, a := range l.addrs {
			all = append(all, addrPrefix(a.Addr()))
			if l.containerBridge() {
				all = append(all, a)
			}
		}
	}
	return newAddrSet(all...)
}
