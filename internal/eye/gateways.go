package eye

import (
	"bytes"
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// maxGateways is how many default gateways are reported. A host has one or two.
const maxGateways = 8

// defaultGateways returns where the host sends what isn't for its own networks, by the main routing table, and the MAC
// addresses that the kernel has for that. It only reads: nothing is sent, and it needs no privileges.
func defaultGateways() ([]*eyev1.DefaultGateway, error) {
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("listing the host's interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	routes, err := dump.Whole(func() ([]netlink.Route, error) { return netlink.RouteList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, fmt.Errorf("listing the host's routes: %w", err)
	}
	var out []*eyev1.DefaultGateway
	add := func(index int, gw net.IP) error {
		ip, ok := netip.AddrFromSlice(gw)
		if !ok || ip.IsUnspecified() || names[index] == "" || len(out) == maxGateways {
			return nil // a tunnel, for example, has no gateway
		}
		g := &eyev1.DefaultGateway{Interface: names[index], Ip: ip.Unmap().AsSlice()}
		if slices.ContainsFunc(out, func(o *eyev1.DefaultGateway) bool {
			return o.GetInterface() == g.GetInterface() && bytes.Equal(o.GetIp(), g.GetIp())
		}) {
			return nil
		}
		neighbors, err := dump.Whole(func() ([]netlink.Neigh, error) { return netlink.NeighList(index, netlink.FAMILY_ALL) })
		if err != nil {
			return fmt.Errorf("listing the neighbors on %s: %w", g.GetInterface(), err)
		}
		for _, n := range neighbors {
			if n.IP.Equal(gw) && n.Flags&unix.NTF_PROXY == 0 && settled(n) {
				g.Mac = n.HardwareAddr
			}
		}
		out = append(out, g)
		return nil
	}
	for _, r := range routes {
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if err := add(r.LinkIndex, r.Gw); err != nil {
			return nil, err
		}
		for _, hop := range r.MultiPath {
			if err := add(hop.LinkIndex, hop.Gw); err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(out, func(a, b *eyev1.DefaultGateway) int {
		return cmp.Or(cmp.Compare(a.GetInterface(), b.GetInterface()), cmp.Compare(len(a.GetIp()), len(b.GetIp())), bytes.Compare(a.GetIp(), b.GetIp()))
	})
	return out, nil
}

// settled says whether the kernel has a MAC address for a neighbor that it isn't just checking. A stale one counts:
// nothing had to be sent there for a while.
func settled(n netlink.Neigh) bool {
	return len(n.HardwareAddr) == 6 && n.HardwareAddr[0]&1 == 0 && !bytes.Equal(n.HardwareAddr, make([]byte, 6)) &&
		n.State&(unix.NUD_REACHABLE|unix.NUD_STALE|unix.NUD_PERMANENT) != 0
}
