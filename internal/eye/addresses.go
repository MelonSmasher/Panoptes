package eye

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// maxAddresses is how many addresses of its host an eye reports. One with a VLAN interface in each of a hundred networks
// has a few hundred.
const maxAddresses = 1024

// hostAddresses returns the addresses that the machine has itself. It only reads what the kernel has.
func hostAddresses() ([]*eyev1.HostAddress, error) {
	type found struct {
		links []netlink.Link
		addrs []netlink.Addr
	}
	all, err := dump.Whole(func() (f found, err error) {
		if f.links, err = netlink.LinkList(); err != nil {
			return f, fmt.Errorf("listing the host's interfaces: %w", err)
		}
		if f.addrs, err = netlink.AddrList(nil, netlink.FAMILY_ALL); err != nil {
			return f, fmt.Errorf("listing the host's addresses: %w", err)
		}
		return f, nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // it says what it was about
	}
	return ownAddresses(all.links, all.addrs), nil
}

// ownAddresses leaves out those that are only good on the host or on one link: the server can't tell from them
// where a network is, and nothing else answers there.
func ownAddresses(links []netlink.Link, addrs []netlink.Addr) []*eyev1.HostAddress {
	on, vlans := map[int]netlink.Link{}, map[int]bool{}
	for _, l := range links {
		on[l.Attrs().Index] = l
		if l.Type() == "vlan" {
			vlans[l.Attrs().Index] = true
			vlans[l.Attrs().MasterIndex] = true // the bridge has the address then
		}
	}
	var out []*eyev1.HostAddress
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		l := on[a.LinkIndex]
		if ip = ip.Unmap(); !ok || l == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		length, _ := a.Mask.Size()
		flags := l.Attrs().RawFlags
		out = append(out, &eyev1.HostAddress{
			Interface: l.Attrs().Name, Ip: ip.AsSlice(), PrefixLength: uint32(length), //nolint:gosec // 0 to 128
			Up: flags&unix.IFF_UP != 0 && flags&unix.IFF_RUNNING != 0, Containers: collect.LeadsToContainers(l.Attrs().Name, l.Type()),
			Vlan: new(vlans[a.LinkIndex]),
		})
	}
	// The ones in networks come first, so that a host with a thousand containers doesn't crowd them out.
	slices.SortFunc(out, func(a, b *eyev1.HostAddress) int {
		if a.GetContainers() != b.GetContainers() {
			if b.GetContainers() {
				return -1
			}
			return 1
		}
		x, _ := netip.AddrFromSlice(a.GetIp())
		y, _ := netip.AddrFromSlice(b.GetIp())
		return x.Compare(y)
	})
	return out[:min(len(out), maxAddresses)]
}
