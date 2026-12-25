package hostguard

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// maxNetworks is how many networks the status has room for. A host with more has a routing table that's about
// something else.
const maxNetworks = 1000

// route is one way out of the host.
type route struct {
	to        netip.Prefix
	iface     string
	connected bool // the network is right there, and not behind a router
}

// reach works out which networks the rules let a worker into, or nil if they don't limit that. The rules go by
// the interface that a packet leaves through, so it takes the host's routes. Whoever reads this leaves devices
// alone because of it. So what's closed for certain is left out of open, and nothing else: with a route in any
// table, or a default route through a VLAN that's allowed, the worker may just as well try.
func reach(vlans []string, w *rules.Worker, routes []route) *status.Reach {
	if len(vlans) == 0 && w == nil {
		return nil
	}
	r := &status.Reach{Only: w != nil}
	allowed := []string{}
	if w != nil {
		allowed = w.VLANs
		for _, to := range w.Routed {
			r.Open = append(r.Open, status.Network{Network: to.To, Interface: to.Interface})
		}
	}
	for _, to := range routes {
		n := status.Network{Network: to.to, Interface: to.iface}
		switch {
		case slices.Contains(allowed, to.iface):
			r.Open = append(r.Open, n)
		case slices.Contains(vlans, to.iface) && to.connected:
			r.Closed = append(r.Closed, n)
		}
	}
	for _, list := range []*[]status.Network{&r.Open, &r.Closed} {
		slices.SortFunc(*list, func(a, b status.Network) int {
			return cmp.Or(a.Network.Compare(b.Network), cmp.Compare(a.Interface, b.Interface))
		})
		*list = slices.Compact(*list)
	}
	if len(r.Open)+len(r.Closed) > maxNetworks {
		return nil
	}
	return r
}

// readRoutes lists the host's routes, from every table.
func readRoutes() ([]route, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("listing the interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	var out []route
	for family, everything := range map[int]netip.Prefix{unix.AF_INET: netip.PrefixFrom(netip.IPv4Unspecified(), 0), unix.AF_INET6: netip.PrefixFrom(netip.IPv6Unspecified(), 0)} {
		list, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("listing the routes: %w", err)
		}
		for _, r := range list {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			to := everything
			if r.Dst != nil {
				ip, ok := netip.AddrFromSlice(r.Dst.IP)
				ones, bits := r.Dst.Mask.Size()
				if !ok || bits == 0 {
					return nil, errors.New("listing the routes: one leads to no network")
				}
				to = netip.PrefixFrom(ip.Unmap(), ones).Masked()
			}
			if to.Addr().IsLinkLocalUnicast() || to.Addr().IsMulticast() {
				continue // no worker goes there
			}
			hops := []*netlink.NexthopInfo{{LinkIndex: r.LinkIndex, Gw: r.Gw, Via: r.Via}}
			if len(r.MultiPath) > 0 {
				hops = r.MultiPath
			}
			for _, h := range hops {
				out = append(out, route{to, names[h.LinkIndex], h.Gw == nil && h.Via == nil})
			}
		}
	}
	return out, nil
}
