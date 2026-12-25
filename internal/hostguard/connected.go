package hostguard

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// hostNetwork is the snapshot of the host's interfaces, addresses, routing tables, policy rules and
// neighbor table needed to prove which networks are directly attached with no router in between.
type hostNetwork struct {
	links     map[int]hostLink
	addrs     map[int][]hostAddr
	routes    []hostRoute
	rules     map[int][]hostRule
	neighbors []hostNeighbor
}

type hostLink struct {
	name        string
	kind        string
	flags       net.Flags
	masterIndex int
}

type hostAddr struct {
	prefix netip.Prefix
	flags  int
	peer   bool
}

type hostRoute struct {
	family    int
	table     int
	to        netip.Prefix
	routeType int
	protocol  int
	scope     int
	flags     int
	linkIndex int
	gateway   netip.Addr
	hasVia    bool
	multipath bool
}

type hostRule struct {
	priority          int
	table             int
	action            int
	invert            bool
	src               netip.Prefix
	dst               netip.Prefix
	iifName           string
	oifName           string
	mark              uint32
	mask              uint32
	suppressPrefixlen int
	suppressIfgroup   int
	otherSelector     bool
}

type hostNeighbor struct {
	linkIndex int
	ip        netip.Addr
	mac       string
	state     int
}

// isTunnelKind reports whether a Linux link type carries packets to another network over a tunnel
// or VRF rather than a directly attached link.
func isTunnelKind(kind string) bool {
	switch kind {
	case "wireguard", "tun", "vti", "vti6", "gre", "gretap", "ip6gre", "ip6gretap",
		"ipip", "sit", "ip6tnl", "xfrm", "vxlan", "geneve", "vrf":
		return true
	}
	return false
}

// connected returns the networks that this host is directly attached to, with no router in between.
// A false "near" can flood a small router's connection table, whereas a false "far" only slows a scan,
// so anything in doubt is left out:
//   - only configured VLAN and management interfaces that are up with carrier, not enslaved, not the
//     worker bridge, and not tunnels or container bridges;
//   - only kernel-created routes in the main table matching a real, non-tentative prefix address on
//     the same interface (ruling out proxy-ARP static "dev" routes and forced on-link routes);
//   - no equal or more-specific competing route in the main table;
//   - no policy routing rule before an unconditional "lookup main" that can steer the prefix away;
//   - no proxy ARP or proxy NDP observed in the neighbor table on that interface.
func connected(vlans, management []string, workerBridge string, snap hostNetwork) []status.Network {
	if len(vlans) == 0 && len(management) == 0 {
		return nil
	}
	eligibleLink := map[int]string{}
	for idx, l := range snap.links {
		if l.name == "" || l.name == workerBridge {
			continue
		}
		if !slices.Contains(vlans, l.name) && !slices.Contains(management, l.name) {
			continue
		}
		if l.flags&net.FlagUp == 0 || l.flags&net.FlagRunning == 0 {
			continue
		}
		if l.flags&(net.FlagPointToPoint|net.FlagLoopback) != 0 {
			continue
		}
		if l.masterIndex != 0 || isTunnelKind(l.kind) {
			continue
		}
		eligibleLink[idx] = l.name
	}

	addrPrefixes := map[int]map[netip.Prefix]bool{}
	for idx, list := range snap.addrs {
		if _, ok := eligibleLink[idx]; !ok {
			continue
		}
		for _, a := range list {
			if a.peer || a.flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_NOPREFIXROUTE) != 0 {
				continue
			}
			if !usablePrefix(a.prefix) {
				continue
			}
			if addrPrefixes[idx] == nil {
				addrPrefixes[idx] = map[netip.Prefix]bool{}
			}
			addrPrefixes[idx][a.prefix.Masked()] = true
		}
	}

	routesByTable := map[int]map[int][]hostRoute{
		unix.AF_INET:  {},
		unix.AF_INET6: {},
	}
	gwIPs := map[int]map[netip.Addr]bool{}
	for _, r := range snap.routes {
		if routesByTable[r.family] != nil {
			routesByTable[r.family][r.table] = append(routesByTable[r.family][r.table], r)
		}
		if r.gateway.IsValid() {
			if gwIPs[r.linkIndex] == nil {
				gwIPs[r.linkIndex] = map[netip.Addr]bool{}
			}
			gwIPs[r.linkIndex][r.gateway.Unmap()] = true
		}
	}

	gwMACs := gatewayMACs(snap.neighbors, gwIPs)

	var out []status.Network
	for _, r := range snap.routes {
		if !isKernelConnected(r) {
			continue
		}
		iface, ok := eligibleLink[r.linkIndex]
		if !ok || !addrPrefixes[r.linkIndex][r.to.Masked()] {
			continue
		}
		if overriddenInMain(r, routesByTable[r.family][unix.RT_TABLE_MAIN]) {
			continue
		}
		if !policySafe(r.to, snap.rules[r.family], routesByTable[r.family]) {
			continue
		}
		if hasProxyNeighbor(r.family, r.linkIndex, r.to, snap.neighbors, gwIPs[r.linkIndex], gwMACs[r.linkIndex]) {
			continue
		}
		out = append(out, status.Network{Network: r.to.Masked(), Interface: iface})
	}
	slices.SortFunc(out, func(a, b status.Network) int {
		return cmp.Or(a.Network.Compare(b.Network), cmp.Compare(a.Interface, b.Interface))
	})
	out = slices.Compact(out)
	if len(out) > maxNetworks {
		return nil
	}
	return out
}

func usablePrefix(p netip.Prefix) bool {
	if !p.IsValid() || p.Bits() <= 0 || p.IsSingleIP() {
		return false
	}
	a := p.Addr()
	return !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsMulticast() && !a.IsUnspecified()
}

func isKernelConnected(r hostRoute) bool {
	if r.table != unix.RT_TABLE_MAIN || r.routeType != unix.RTN_UNICAST || r.protocol != unix.RTPROT_KERNEL {
		return false
	}
	if r.gateway.IsValid() || r.hasVia || r.multipath {
		return false
	}
	if r.flags&(unix.RTNH_F_LINKDOWN|unix.RTNH_F_DEAD|unix.RTNH_F_ONLINK) != 0 {
		return false
	}
	if !usablePrefix(r.to) {
		return false
	}
	if r.family == unix.AF_INET {
		return r.scope == unix.RT_SCOPE_LINK
	}
	return r.scope == unix.RT_SCOPE_UNIVERSE || r.scope == unix.RT_SCOPE_LINK
}

// overriddenInMain reports whether any other route in the main table can beat or tie cand in
// longest-prefix matching (such as a more-specific gateway route carved out of a subnet).
func overriddenInMain(cand hostRoute, mainRoutes []hostRoute) bool {
	for _, other := range mainRoutes {
		if other.routeType == unix.RTN_UNICAST && other.protocol == unix.RTPROT_KERNEL &&
			!other.gateway.IsValid() && !other.hasVia && !other.multipath &&
			other.linkIndex == cand.linkIndex && other.to == cand.to {
			continue
		}
		if other.to.Bits() >= cand.to.Bits() && cand.to.Overlaps(other.to) {
			return true
		}
	}
	return false
}

// policySafe reports whether policy routing guarantees that lookups for prefix reach the main
// table without first matching a route in another table or an opaque action (such as goto or VRF).
func policySafe(prefix netip.Prefix, rules []hostRule, routesByTable map[int][]hostRoute) bool {
	if len(rules) == 0 {
		return false
	}
	ordered := slices.Clone(rules)
	slices.SortStableFunc(ordered, func(a, b hostRule) int { return cmp.Compare(a.priority, b.priority) })
	for _, rule := range ordered {
		unconditional := !rule.invert && !rule.src.IsValid() && !rule.dst.IsValid() &&
			rule.iifName == "" && rule.oifName == "" && rule.mark == 0 && rule.mask == 0 &&
			!rule.otherSelector && rule.suppressIfgroup < 0
		if unconditional && rule.action == unix.FR_ACT_TO_TBL && rule.table == unix.RT_TABLE_MAIN &&
			(rule.suppressPrefixlen < 0 || rule.suppressPrefixlen < prefix.Bits()) {
			return true
		}
		if unconditional && rule.action == unix.FR_ACT_TO_TBL && rule.table == unix.RT_TABLE_LOCAL {
			continue
		}
		switch rule.action {
		case unix.FR_ACT_UNREACHABLE, unix.FR_ACT_BLACKHOLE, unix.FR_ACT_PROHIBIT, unix.FR_ACT_NOP:
			// Dropping packets locally never sends them through a router.
			continue
		case unix.FR_ACT_TO_TBL:
			if rule.table <= 0 || rule.suppressIfgroup >= 0 {
				return false // VRF (l3mdev) or interface-group suppression
			}
			if rule.table == unix.RT_TABLE_LOCAL || rule.table == unix.RT_TABLE_MAIN {
				continue
			}
			if !rule.invert && rule.dst.IsValid() && !rule.dst.Overlaps(prefix) {
				continue
			}
			for _, tr := range routesByTable[rule.table] {
				if tr.routeType == unix.RTN_THROW {
					continue
				}
				if rule.suppressPrefixlen >= 0 && tr.to.Bits() <= rule.suppressPrefixlen {
					continue
				}
				if tr.to.Overlaps(prefix) {
					return false
				}
			}
		default:
			return false // goto or unknown action
		}
	}
	return false
}

const validNeighborState = netlink.NUD_REACHABLE | netlink.NUD_STALE | netlink.NUD_DELAY | netlink.NUD_PROBE | netlink.NUD_PERMANENT

func gatewayMACs(neighbors []hostNeighbor, gwIPs map[int]map[netip.Addr]bool) map[int]map[string]bool {
	out := map[int]map[string]bool{}
	for _, n := range neighbors {
		if n.mac == "" || n.state&validNeighborState == 0 {
			continue
		}
		if gwIPs[n.linkIndex][n.ip] {
			if out[n.linkIndex] == nil {
				out[n.linkIndex] = map[string]bool{}
			}
			out[n.linkIndex][n.mac] = true
		}
	}
	return out
}

// hasProxyNeighbor reports whether a gateway's MAC address on linkIndex also answers for other
// addresses inside prefix, indicating proxy ARP (IPv4) or proxy NDP (IPv6). For IPv6, a router
// normally holds one global address alongside its link-local gateway address, so two distinct
// non-gateway addresses sharing the gateway's MAC are required.
func hasProxyNeighbor(family, linkIndex int, prefix netip.Prefix, neighbors []hostNeighbor, gwIPs map[netip.Addr]bool, gwMACs map[string]bool) bool {
	if len(gwMACs) == 0 {
		return false
	}
	limit := 1
	if family == unix.AF_INET6 {
		limit = 2
	}
	seen := map[netip.Addr]bool{}
	for _, n := range neighbors {
		if n.linkIndex != linkIndex || n.mac == "" || n.state&validNeighborState == 0 {
			continue
		}
		if !prefix.Contains(n.ip) || gwIPs[n.ip] || !gwMACs[n.mac] {
			continue
		}
		seen[n.ip] = true
		if len(seen) >= limit {
			return true
		}
	}
	return false
}

func readHostNetwork() (hostNetwork, error) {
	snap := hostNetwork{
		links: map[int]hostLink{},
		addrs: map[int][]hostAddr{},
		rules: map[int][]hostRule{},
	}
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return snap, fmt.Errorf("listing interfaces: %w", err)
	}
	for _, l := range links {
		a := l.Attrs()
		flags := a.Flags
		if a.RawFlags&unix.IFF_RUNNING != 0 {
			flags |= net.FlagRunning
		}
		snap.links[a.Index] = hostLink{
			name: a.Name, kind: l.Type(), flags: flags, masterIndex: a.MasterIndex,
		}
	}
	addrs, err := dump.Whole(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return snap, fmt.Errorf("listing addresses: %w", err)
	}
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		ones, bits := a.Mask.Size()
		if !ok || bits == 0 {
			continue
		}
		peer := a.Peer != nil && !a.Peer.IP.Equal(a.IP)
		snap.addrs[a.LinkIndex] = append(snap.addrs[a.LinkIndex], hostAddr{
			prefix: netip.PrefixFrom(ip.Unmap(), ones).Masked(),
			flags:  a.Flags,
			peer:   peer,
		})
	}
	for family, everything := range map[int]netip.Prefix{
		unix.AF_INET:  netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		unix.AF_INET6: netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	} {
		routes, err := dump.Whole(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			return snap, fmt.Errorf("listing routes: %w", err)
		}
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
			if len(r.MultiPath) > 0 {
				for _, h := range r.MultiPath {
					gw, _ := netip.AddrFromSlice(h.Gw)
					snap.routes = append(snap.routes, hostRoute{
						family: family, table: r.Table, to: to, routeType: r.Type,
						protocol: int(r.Protocol), scope: int(r.Scope), flags: r.Flags | h.Flags,
						linkIndex: h.LinkIndex, gateway: gw.Unmap(), hasVia: h.Via != nil, multipath: true,
					})
				}
				continue
			}
			gw, _ := netip.AddrFromSlice(r.Gw)
			snap.routes = append(snap.routes, hostRoute{
				family: family, table: r.Table, to: to, routeType: r.Type,
				protocol: int(r.Protocol), scope: int(r.Scope), flags: r.Flags,
				linkIndex: r.LinkIndex, gateway: gw.Unmap(), hasVia: r.Via != nil,
			})
		}
		rules, err := dump.Whole(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
		if err != nil {
			return snap, fmt.Errorf("listing policy routing rules: %w", err)
		}
		for _, rule := range rules {
			action := int(rule.Type)
			if action == 0 {
				// vishvananda/netlink does not populate Rule.Type from rtm_type; infer table/goto
				// and leave non-table rules (such as l3mdev) as 0 so policySafe fails closed.
				switch {
				case rule.Goto >= 0:
					action = unix.FR_ACT_GOTO
				case rule.Table > 0:
					action = unix.FR_ACT_TO_TBL
				}
			}
			hr := hostRule{
				priority: rule.Priority, table: rule.Table, action: action,
				invert: rule.Invert, iifName: rule.IifName, oifName: rule.OifName,
				mark: rule.Mark, suppressPrefixlen: rule.SuppressPrefixlen, suppressIfgroup: rule.SuppressIfgroup,
				otherSelector: rule.UIDRange != nil || rule.Dport != nil || rule.Sport != nil ||
					rule.IPProto != 0 || rule.Tos != 0 || rule.Flow > 0 || rule.TunID != 0,
			}
			if rule.Mask != nil {
				hr.mask = *rule.Mask
			}
			if rule.Src != nil {
				if ip, ok := netip.AddrFromSlice(rule.Src.IP); ok {
					if ones, _ := rule.Src.Mask.Size(); ones > 0 {
						hr.src = netip.PrefixFrom(ip.Unmap(), ones).Masked()
					}
				}
			}
			if rule.Dst != nil {
				if ip, ok := netip.AddrFromSlice(rule.Dst.IP); ok {
					if ones, _ := rule.Dst.Mask.Size(); ones > 0 {
						hr.dst = netip.PrefixFrom(ip.Unmap(), ones).Masked()
					}
				}
			}
			snap.rules[family] = append(snap.rules[family], hr)
		}
		neighs, err := dump.Whole(func() ([]netlink.Neigh, error) { return netlink.NeighList(0, family) })
		if err != nil {
			return snap, fmt.Errorf("listing neighbors: %w", err)
		}
		for _, n := range neighs {
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			mac := ""
			if len(n.HardwareAddr) > 0 {
				mac = n.HardwareAddr.String()
			}
			snap.neighbors = append(snap.neighbors, hostNeighbor{
				linkIndex: n.LinkIndex, ip: ip.Unmap(), mac: mac, state: n.State,
			})
		}
	}
	return snap, nil
}
