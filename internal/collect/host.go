package collect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// hostState is the host's interfaces and their addresses, as the kernel had them at one
// moment. Reading it needs no privileges.
type hostState struct {
	links []hostLink
}

type hostLink struct {
	index int
	name  string
	kind  string // the kernel's name for the kind of interface, such as "vlan"
	// bridge is the number of the bridge or the like that it's a part of, or 0.
	bridge int
	// alone means that it has no neighbors to ask for: it's the loopback, or goes to one other end.
	alone bool
	mac   net.HardwareAddr
	// ready means it's switched on and has a carrier.
	ready bool
	// flaps counts how often the carrier has come and gone. What's sent while there's none is
	// lost without an error.
	flaps uint32
	addrs []netip.Prefix // each with its own host bits
}

func (h hostState) link(name string) (hostLink, bool) {
	for _, l := range h.links {
		if l.name == name {
			return l, true
		}
	}
	return hostLink{}, false
}

var dockerBridge = regexp.MustCompile(`^(docker0|docker_gwbridge|br-[0-9a-f]{12})$`)

// LeadsToContainers is whether an interface leads to containers on this host and not to a network. kind is the
// kernel's name for the kind of interface, such as "vlan".
func LeadsToContainers(name, kind string) bool { return hostLink{name: name, kind: kind}.container() }

// containerBridge is whether it's the host's side of a Docker network.
func (l hostLink) containerBridge() bool {
	return l.kind == "bridge" && dockerBridge.MatchString(l.name)
}

// container is whether the interface leads to containers on this host and not to a network.
func (l hostLink) container() bool { return l.kind == "veth" || l.containerBridge() }

// outside is whether an interface leads out of the host, to a network with neighbors. Those of VPNs, containers and virtual machines don't. A
// bridge only does if one of its ports does.
func (h hostState) outside(l hostLink) bool {
	switch l.kind {
	case "device", "vlan", "bond", "team", "dsa", "macvlan", "ipvlan":
		return !l.alone
	case "bridge":
		return slices.ContainsFunc(h.links, func(port hostLink) bool { return port.bridge == l.index && port.kind != "bridge" && h.outside(port) })
	}
	return false
}

func readHost() (hostState, error) { return dump.Whole(dumpHost) }

func dumpHost() (hostState, error) {
	// netlink.LinkList does the same, but it leaves out the carrier's changes.
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_DUMP)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	links, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err != nil {
		return hostState{}, fmt.Errorf("listing the host's interfaces: %w", err)
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return hostState{}, fmt.Errorf("listing the host's addresses: %w", err)
	}
	byIndex := map[int][]netip.Prefix{}
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := a.Mask.Size()
		byIndex[a.LinkIndex] = append(byIndex[a.LinkIndex], netip.PrefixFrom(ip, ones))
	}
	var h hostState
	for _, m := range links {
		l, err := netlink.LinkDeserialize(nil, m)
		if err != nil {
			return hostState{}, fmt.Errorf("reading an interface: %w", err)
		}
		attrs, err := nl.ParseRouteAttr(m[unix.SizeofIfInfomsg:])
		if err != nil {
			return hostState{}, fmt.Errorf("reading an interface: %w", err)
		}
		var flaps uint32
		for _, at := range attrs {
			if at.Attr.Type == unix.IFLA_CARRIER_CHANGES && len(at.Value) == 4 {
				flaps = binary.NativeEndian.Uint32(at.Value)
			}
		}
		a := l.Attrs()
		h.links = append(h.links, hostLink{
			index:  a.Index,
			name:   a.Name,
			kind:   l.Type(),
			bridge: a.MasterIndex,
			alone:  a.RawFlags&(unix.IFF_LOOPBACK|unix.IFF_POINTOPOINT|unix.IFF_NOARP) != 0,
			mac:    a.HardwareAddr,
			ready:  a.RawFlags&unix.IFF_UP != 0 && a.RawFlags&unix.IFF_RUNNING != 0,
			flaps:  flaps,
			addrs:  byIndex[a.Index],
		})
	}
	return h, nil
}

// amongContainers returns the network of containers on this host that a range is in, or that's in the range, and the
// name of its bridge. Whatever is in such a network, the host keeps to itself: a device that has the same address
// elsewhere can't be reached from here.
func (h hostState) amongContainers(p netip.Prefix) (n netip.Prefix, bridge string, ok bool) {
	for _, l := range h.links {
		if !l.containerBridge() {
			continue
		}
		for _, a := range l.addrs {
			// The widest one says the most.
			if a = a.Masked(); a.Overlaps(p) && (!ok || a.Bits() < n.Bits()) {
				n, bridge, ok = a, l.name, true
			}
		}
	}
	return n, bridge, ok
}

// freeIt is what to do about that.
const freeIt = "Give Docker other networks there (default-address-pools in its daemon.json), and make that one anew"

// attached returns the interface called name, if it can be collected on right now.
func (e *Engine) attached(host hostState, name string) (hostLink, error) {
	l, ok := host.link(name)
	switch {
	case !ok:
		return hostLink{}, interfaceError("interface %s is missing", name)
	case l.container() && !e.opts.AllowContainerInterfaces:
		return hostLink{}, interfaceError("interface %s leads to containers on this host", name)
	case !l.ready:
		return hostLink{}, interfaceError("interface %s is down", name)
	case len(l.mac) != 6:
		return hostLink{}, interfaceError("interface %s isn't an Ethernet interface", name)
	}
	return l, nil
}

// addressIn returns the interface's own address in the subnet that p is in.
func (l hostLink) addressIn(p netip.Prefix) (netip.Addr, error) {
	for _, a := range l.addrs {
		if a.Contains(p.Addr()) && a.Bits() <= p.Bits() {
			return a.Addr(), nil
		}
	}
	return netip.Addr{}, interfaceError("range %v isn't in a subnet of interface %s", p, l.name)
}

// checkRoute makes sure that a routed range is one, and returns the name of the interface
// that the host reaches it through.
func (e *Engine) checkRoute(host hostState, r Range) (egress string, err error) {
	noRoute := func(format string, args ...any) error {
		return &runError{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, msg: fmt.Sprintf(format, args...)}
	}
	if n, bridge, ok := host.amongContainers(addrPrefix(r.Anchor)); ok {
		return "", noRoute("the anchor %v is in %v, a network of containers on the eye's own host (%s), so nothing gets to the real one. %s", r.Anchor, n, bridge, freeIt)
	}
	if n, bridge, ok := host.amongContainers(r.Prefix); ok && n.Bits() <= r.Prefix.Bits() {
		return "", noRoute("all of %v is in %v, a network of containers on the eye's own host (%s), so nothing gets to the real one. %s", r.Prefix, n, bridge, freeIt)
	}
	for _, l := range host.links {
		for _, a := range l.addrs {
			// Smaller container networks are excluded instead, and a single address is only the host's own.
			if !l.containerBridge() && !a.IsSingleIP() && a.Masked().Overlaps(r.Prefix) {
				return "", noRoute("range %v isn't routed: interface %s is in %v", r.Prefix, l.name, a.Masked())
			}
		}
	}
	first := r.Prefix.Addr()
	for a := range hosts(r.Prefix) {
		first = a
		break
	}
	for _, to := range []netip.Addr{r.Anchor, first} {
		index, err := e.route(to)
		if err != nil {
			return "", noRoute("the host has no route to %v: %v", to, err)
		}
		i := slices.IndexFunc(host.links, func(l hostLink) bool { return l.index == index })
		if i < 0 {
			return "", noRoute("the route to %v goes through an unknown interface", to)
		}
		if l := host.links[i]; l.container() && !e.opts.AllowContainerInterfaces {
			return "", noRoute("the route to %v goes through %s, to containers on this host", to, l.name)
		}
		egress = host.links[i].name
	}
	return egress, nil
}

// Way is how the host sends to an address.
type Way struct {
	// Interface is the name of the interface, and Index its number.
	Interface string
	Index     int
	// Direct means that there's no router on the way: the address is on a network that the host is in, as far as it knows.
	Direct bool
	// Router is the one that it goes to first, or the zero address.
	Router netip.Addr
	// Containers means that the interface leads to containers on this host.
	Containers bool
	// Host is whether it's the address of one other host, and no broadcast address or one of its own.
	Host bool
}

// WayTo returns how the host sends to an address now.
func WayTo(ip netip.Addr) (Way, error) {
	routes, err := netlink.RouteGet(ip.AsSlice())
	switch {
	case err != nil:
		return Way{}, err
	case len(routes) == 0:
		return Way{}, unix.ENETUNREACH
	}
	r := routes[0]
	link, err := netlink.LinkByIndex(r.LinkIndex)
	if err != nil {
		return Way{}, fmt.Errorf("looking up the interface of a route: %w", err)
	}
	name := link.Attrs().Name
	router, _ := netip.AddrFromSlice(r.Gw)
	return Way{
		Interface: name, Index: r.LinkIndex, Direct: (len(r.Gw) == 0 || r.Gw.IsUnspecified()) && r.Via == nil, Router: router.Unmap(),
		Containers: LeadsToContainers(name, link.Type()), Host: r.Type == unix.RTN_UNICAST,
	}, nil
}

// readRoute returns the index of the interface that the host sends to an address through.
func readRoute(to netip.Addr) (int, error) {
	routes, err := netlink.RouteGet(to.AsSlice())
	if err != nil {
		return 0, err
	}
	if len(routes) == 0 {
		return 0, unix.ENETUNREACH
	}
	if routes[0].Type != unix.RTN_UNICAST {
		return 0, errors.New("it's not the address of another host")
	}
	return routes[0].LinkIndex, nil
}
