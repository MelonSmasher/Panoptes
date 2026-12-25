package dial

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// OwnNets returns the networks of this host's own interfaces that are proven directly attached with no
// router in between. It is used when the worker runs on the host itself (NearHops == 1) without hostguard.
// Anything in doubt is left out: down or carrier-less interfaces, tunnels, container bridges, static
// proxy-ARP interface routes, subnets with a more-specific route in main, and policy-routed networks.
func OwnNets() []netip.Prefix {
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return nil
	}
	// A bridge is a container or virtual bridge unless it has at least one non-virtual port.
	bridgeHasRealPort := map[int]bool{}
	for _, l := range links {
		a := l.Attrs()
		if a.MasterIndex != 0 && isPhysicalPortKind(l.Type()) {
			bridgeHasRealPort[a.MasterIndex] = true
		}
	}
	eligible := map[int]bool{}
	for _, l := range links {
		a := l.Attrs()
		if a.RawFlags&unix.IFF_UP == 0 || a.RawFlags&unix.IFF_RUNNING == 0 {
			continue
		}
		if a.RawFlags&(unix.IFF_POINTOPOINT|unix.IFF_LOOPBACK) != 0 {
			continue
		}
		if a.MasterIndex != 0 || isTunnelOrContainer(a.Name, l.Type(), bridgeHasRealPort[a.Index]) {
			continue
		}
		eligible[a.Index] = true
	}
	if len(eligible) == 0 {
		return nil
	}

	addrs, err := dump.Whole(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return nil
	}
	addrPrefixes := map[int]map[netip.Prefix]bool{}
	for _, a := range addrs {
		if !eligible[a.LinkIndex] || a.IPNet == nil {
			continue
		}
		if a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_NOPREFIXROUTE) != 0 {
			continue
		}
		if a.Peer != nil && !a.Peer.IP.Equal(a.IP) {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		ones, bits := a.Mask.Size()
		if !ok || bits == 0 {
			continue
		}
		p := netip.PrefixFrom(ip.Unmap(), ones).Masked()
		if !usableNetPrefix(p) {
			continue
		}
		if addrPrefixes[a.LinkIndex] == nil {
			addrPrefixes[a.LinkIndex] = map[netip.Prefix]bool{}
		}
		addrPrefixes[a.LinkIndex][p] = true
	}

	var out []netip.Prefix
	for family, everything := range map[int]netip.Prefix{
		unix.AF_INET:  netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		unix.AF_INET6: netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	} {
		routes, err := dump.Whole(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			continue
		}
		rules, err := dump.Whole(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
		if err != nil {
			continue
		}
		type routeInfo struct {
			table     int
			to        netip.Prefix
			routeType int
			protocol  int
			scope     int
			flags     int
			linkIndex int
			hasGW     bool
			multipath bool
		}
		byTable := map[int][]routeInfo{}
		for _, r := range routes {
			to := everything
			if r.Dst != nil {
				ip, ok := netip.AddrFromSlice(r.Dst.IP)
				ones, bits := r.Dst.Mask.Size()
				if !ok || bits == 0 {
					continue
				}
				to = netip.PrefixFrom(ip.Unmap(), ones).Masked()
			}
			ri := routeInfo{
				table: r.Table, to: to, routeType: r.Type, protocol: int(r.Protocol), scope: int(r.Scope),
				flags: r.Flags, linkIndex: r.LinkIndex, hasGW: r.Gw != nil || r.Via != nil, multipath: len(r.MultiPath) > 0,
			}
			byTable[r.Table] = append(byTable[r.Table], ri)
		}
		mainRoutes := byTable[unix.RT_TABLE_MAIN]
		for _, r := range mainRoutes {
			if r.routeType != unix.RTN_UNICAST || r.protocol != unix.RTPROT_KERNEL || r.hasGW || r.multipath {
				continue
			}
			if r.flags&(unix.RTNH_F_LINKDOWN|unix.RTNH_F_DEAD|unix.RTNH_F_ONLINK) != 0 {
				continue
			}
			if family == unix.AF_INET && r.scope != unix.RT_SCOPE_LINK {
				continue
			}
			if family == unix.AF_INET6 && r.scope != unix.RT_SCOPE_UNIVERSE && r.scope != unix.RT_SCOPE_LINK {
				continue
			}
			if !usableNetPrefix(r.to) || !addrPrefixes[r.linkIndex][r.to] {
				continue
			}
			overridden := false
			for _, other := range mainRoutes {
				if other.routeType == unix.RTN_UNICAST && other.protocol == unix.RTPROT_KERNEL &&
					!other.hasGW && !other.multipath && other.linkIndex == r.linkIndex && other.to == r.to {
					continue
				}
				if other.to.Bits() >= r.to.Bits() && r.to.Overlaps(other.to) {
					overridden = true
					break
				}
			}
			if overridden {
				continue
			}
			if !ownPolicySafe(r.to, rules, func(table int, suppressPrefixlen int) bool {
				for _, tr := range byTable[table] {
					if tr.routeType == unix.RTN_THROW {
						continue
					}
					if suppressPrefixlen >= 0 && tr.to.Bits() <= suppressPrefixlen {
						continue
					}
					if tr.to.Overlaps(r.to) {
						return true
					}
				}
				return false
			}) {
				continue
			}
			out = append(out, r.to)
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out)
}

func usableNetPrefix(p netip.Prefix) bool {
	if !p.IsValid() || p.Bits() <= 0 || p.IsSingleIP() {
		return false
	}
	a := p.Addr()
	return !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsMulticast() && !a.IsUnspecified()
}

func isPhysicalPortKind(kind string) bool {
	switch kind {
	case "veth", "dummy", "tun", "wireguard", "vti", "vti6", "gre", "gretap",
		"ip6gre", "ip6gretap", "ipip", "sit", "ip6tnl", "xfrm", "vxlan", "geneve", "vrf":
		return false
	}
	return true
}

func isTunnelOrContainer(name, kind string, bridgeHasRealPort bool) bool {
	switch kind {
	case "wireguard", "tun", "vti", "vti6", "gre", "gretap", "ip6gre", "ip6gretap",
		"ipip", "sit", "ip6tnl", "xfrm", "vxlan", "geneve", "vrf":
		return true
	case "bridge":
		if !bridgeHasRealPort {
			return true
		}
	}
	for _, prefix := range []string{
		"docker", "br-", "cni", "podman", "flannel", "cali", "cilium",
		"weave", "virbr", "lxcbr", "lxdbr", "incusbr", "panoptes-", "kube-",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func ownPolicySafe(prefix netip.Prefix, rules []netlink.Rule, tableMatches func(table int, suppressPrefixlen int) bool) bool {
	if len(rules) == 0 {
		return false
	}
	ordered := slices.Clone(rules)
	slices.SortStableFunc(ordered, func(a, b netlink.Rule) int { return cmp.Compare(a.Priority, b.Priority) })
	for _, r := range ordered {
		action := int(r.Type)
		if action == 0 {
			switch {
			case r.Goto >= 0:
				action = unix.FR_ACT_GOTO
			case r.Table > 0:
				action = unix.FR_ACT_TO_TBL
			}
		}
		var src, dst netip.Prefix
		if r.Src != nil {
			if ip, ok := netip.AddrFromSlice(r.Src.IP); ok {
				if ones, _ := r.Src.Mask.Size(); ones > 0 {
					src = netip.PrefixFrom(ip.Unmap(), ones).Masked()
				}
			}
		}
		if r.Dst != nil {
			if ip, ok := netip.AddrFromSlice(r.Dst.IP); ok {
				if ones, _ := r.Dst.Mask.Size(); ones > 0 {
					dst = netip.PrefixFrom(ip.Unmap(), ones).Masked()
				}
			}
		}
		mask := uint32(0)
		if r.Mask != nil {
			mask = *r.Mask
		}
		otherSelector := r.UIDRange != nil || r.Dport != nil || r.Sport != nil ||
			r.IPProto != 0 || r.Tos != 0 || r.Flow > 0 || r.TunID != 0
		unconditional := !r.Invert && !src.IsValid() && !dst.IsValid() &&
			r.IifName == "" && r.OifName == "" && r.Mark == 0 && mask == 0 &&
			!otherSelector && r.SuppressIfgroup < 0
		if unconditional && action == unix.FR_ACT_TO_TBL && r.Table == unix.RT_TABLE_MAIN &&
			(r.SuppressPrefixlen < 0 || r.SuppressPrefixlen < prefix.Bits()) {
			return true
		}
		if unconditional && action == unix.FR_ACT_TO_TBL && r.Table == unix.RT_TABLE_LOCAL {
			continue
		}
		switch action {
		case unix.FR_ACT_UNREACHABLE, unix.FR_ACT_BLACKHOLE, unix.FR_ACT_PROHIBIT, unix.FR_ACT_NOP:
			continue
		case unix.FR_ACT_TO_TBL:
			if r.Table <= 0 || r.SuppressIfgroup >= 0 {
				return false
			}
			if r.Table == unix.RT_TABLE_LOCAL || r.Table == unix.RT_TABLE_MAIN {
				continue
			}
			if !r.Invert && dst.IsValid() && !dst.Overlaps(prefix) {
				continue
			}
			if tableMatches(r.Table, r.SuppressPrefixlen) {
				return false
			}
		default:
			return false
		}
	}
	return false
}
