package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
)

// Host is what the host configuration says about one eye host.
type Host struct {
	// Management interfaces are how people and central services reach the host. The guard
	// never filters what comes in or passes through on them, so an interface can't be
	// both one of these and a VLAN interface.
	Management []string
	// VLANs are the interfaces with an address on a collected VLAN. A host that only
	// collects its management subnet has none.
	VLANs []string
	// Worker is nil on a host without a worker container.
	Worker *Worker
}

// Worker is what the worker container on this host may reach. Everything that isn't
// listed here is denied.
type Worker struct {
	// Bridge is the Docker bridge that only the worker is connected to.
	Bridge string
	// NATS and Agent are the addresses of NATS and of the api's agent endpoint, as the
	// worker dials them. Behind a published port that's the host's address and the
	// published port, not the container's.
	NATS  []netip.AddrPort
	Agent []netip.AddrPort
	// Resolvers are the DNS servers the worker's container uses.
	Resolvers []netip.Addr
	// Central lists the addresses of central services. The worker reaches nothing on
	// them but NATS and Agent, even when they're inside a VLAN or a routed range. The
	// addresses of NATS and Agent don't have to be repeated.
	Central []netip.Addr
	// VLANs are the VLAN interfaces the worker may open connections to.
	VLANs []string
	// Routed are the ranges the worker may reach through other interfaces. The
	// management subnet is one of these when it's collected too.
	Routed []Route
}

// Route is a range of destinations, and the interface they have to be reached through.
type Route struct {
	To        netip.Prefix
	Interface string
}

// never are ranges that no entry in the configuration opens up to the worker: "this
// network", loopback, link-local (with the usual metadata address, 169.254.169.254),
// multicast and reserved addresses, and the metadata addresses that some clouds put in
// ordinary ranges.
var never = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("::/127"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

// minRouteBits is the widest routed range there can be. Private space has nothing wider,
// and it keeps a mistyped default route from opening the internet to the worker.
const minRouteBits = 8

// interfaceName is deliberately narrower than what Linux allows, so that a name can't
// carry anything into the rule set that nft would read as syntax or as a wildcard.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func checkInterface(what, name string) error {
	if !interfaceName.MatchString(name) {
		return fmt.Errorf("%s: %q isn't an interface name the guard accepts (1 to 15 letters, digits, dots, dashes and underscores)", what, name)
	}
	switch name {
	case "lo", "all", "default":
		return fmt.Errorf("%s: %q can't be used here", what, name)
	}
	return nil
}

func checkAddr(what string, a netip.Addr) error {
	switch {
	case !a.IsValid():
		return fmt.Errorf("%s: an address is missing", what)
	case a.Zone() != "" || a.Is4In6():
		return fmt.Errorf("%s: write %s as a plain IPv4 or IPv6 address", what, a)
	}
	for _, n := range never {
		if n.Contains(a) {
			return fmt.Errorf("%s: %s is in %s, which the worker never reaches", what, a, n)
		}
	}
	return nil
}

// Validate reports everything that's wrong with the configuration, together.
func (h Host) Validate() error {
	var errs []error
	bad := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	names := func(what string, list []string) {
		for i, name := range list {
			bad(checkInterface(what, name))
			if slices.Contains(list[:i], name) {
				bad(fmt.Errorf("%s: %s is listed twice", what, name))
			}
		}
	}

	names("management interfaces", h.Management)
	names("VLAN interfaces", h.VLANs)
	if len(h.Management) == 0 {
		bad(errors.New("management interfaces: list at least one, so that it can't be guarded as a VLAN by mistake"))
	}
	for _, name := range h.VLANs {
		if slices.Contains(h.Management, name) {
			bad(fmt.Errorf("VLAN interfaces: %s is a management interface; guarding it would lock you out", name))
		}
	}
	if h.Worker != nil {
		h.Worker.validate(h, names, bad)
	}
	return errors.Join(errs...)
}

func (w *Worker) validate(h Host, names func(string, []string), bad func(error)) {
	bad(checkInterface("worker bridge", w.Bridge))
	if slices.Contains(h.Management, w.Bridge) || slices.Contains(h.VLANs, w.Bridge) {
		bad(fmt.Errorf("worker bridge: %s is also a management or VLAN interface", w.Bridge))
	}

	endpoints := func(what string, list []netip.AddrPort) {
		if len(list) == 0 {
			bad(fmt.Errorf("%s: list at least one address; the worker can't work without it", what))
		}
		for i, e := range list {
			bad(checkAddr(what, e.Addr()))
			if e.Port() == 0 {
				bad(fmt.Errorf("%s: %s has no port", what, e))
			}
			if slices.Contains(list[:i], e) {
				bad(fmt.Errorf("%s: %s is listed twice", what, e))
			}
		}
	}
	addresses := func(what string, list []netip.Addr) {
		for i, a := range list {
			bad(checkAddr(what, a))
			if slices.Contains(list[:i], a) {
				bad(fmt.Errorf("%s: %s is listed twice", what, a))
			}
		}
	}
	endpoints("worker NATS", w.NATS)
	endpoints("worker agent endpoint", w.Agent)
	addresses("worker resolvers", w.Resolvers)
	addresses("central services", w.Central)

	names("worker VLAN interfaces", w.VLANs)
	for _, name := range w.VLANs {
		if !slices.Contains(h.VLANs, name) {
			bad(fmt.Errorf("worker VLAN interfaces: %s isn't one of the VLAN interfaces", name))
		}
	}
	for i, r := range w.Routed {
		bad(r.check(h, w))
		if slices.Contains(w.Routed[:i], r) {
			bad(fmt.Errorf("worker routed ranges: %s through %s is listed twice", r.To, r.Interface))
		}
	}
}

func (r Route) check(h Host, w *Worker) error {
	const what = "worker routed ranges"
	if err := checkInterface(what, r.Interface); err != nil {
		return err
	}
	switch {
	case !r.To.IsValid():
		return fmt.Errorf("%s: the range through %s is missing", what, r.Interface)
	case r.To.Addr().Is4In6():
		return fmt.Errorf("%s: write %s as an IPv4 range", what, r.To)
	case r.To != r.To.Masked():
		return fmt.Errorf("%s: %s has host bits set; did you mean %s?", what, r.To, r.To.Masked())
	case r.To.Bits() < minRouteBits:
		return fmt.Errorf("%s: %s is too wide; the widest is a /%d", what, r.To, minRouteBits)
	case slices.Contains(h.VLANs, r.Interface):
		return fmt.Errorf("%s: %s goes through the VLAN interface %s; list the interface under the worker's VLAN interfaces instead", what, r.To, r.Interface)
	case r.Interface == w.Bridge:
		return fmt.Errorf("%s: %s goes through the worker's own bridge", what, r.To)
	}
	for _, n := range never {
		if n.Bits() <= r.To.Bits() && n.Contains(r.To.Addr()) {
			return fmt.Errorf("%s: %s is in %s, which the worker never reaches", what, r.To, n)
		}
	}
	return nil
}
