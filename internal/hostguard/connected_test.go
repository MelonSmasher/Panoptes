package hostguard

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func standardRules() map[int][]hostRule {
	return map[int][]hostRule{
		unix.AF_INET: {
			{priority: 0, table: unix.RT_TABLE_LOCAL, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 32766, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 32767, table: unix.RT_TABLE_DEFAULT, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
		},
		unix.AF_INET6: {
			{priority: 0, table: unix.RT_TABLE_LOCAL, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 32766, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
		},
	}
}

func formatNetworks(list []status.Network) string {
	var out []string
	for _, n := range list {
		out = append(out, fmt.Sprintf("%s %s", n.Network, n.Interface))
	}
	return strings.Join(out, ", ")
}

func TestConnectedNetworks(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix
	ip := netip.MustParseAddr
	upRunning := net.FlagUp | net.FlagRunning | net.FlagBroadcast | net.FlagMulticast

	base := func() hostNetwork {
		return hostNetwork{
			links: map[int]hostLink{
				1: {name: "lo", kind: "device", flags: net.FlagUp | net.FlagRunning | net.FlagLoopback},
				2: {name: "eno1", kind: "device", flags: upRunning},
				3: {name: "vlan10", kind: "vlan", flags: upRunning},
				4: {name: "vlan20", kind: "vlan", flags: net.FlagBroadcast | net.FlagMulticast}, // admin down
				5: {name: "vlan30", kind: "vlan", flags: net.FlagUp | net.FlagBroadcast},        // NO-CARRIER (!FlagRunning)
				6: {name: "docker0", kind: "bridge", flags: upRunning},
				7: {name: "panoptes-worker", kind: "bridge", flags: upRunning},
				8: {name: "wg0", kind: "wireguard", flags: net.FlagUp | net.FlagRunning | net.FlagPointToPoint},
			},
			addrs: map[int][]hostAddr{
				2: {{prefix: p("192.0.2.0/24")}},
				3: {{prefix: p("198.51.100.0/24")}, {prefix: p("2001:db8:10::/64")}},
				4: {{prefix: p("203.0.113.0/24")}},
				5: {{prefix: p("198.18.1.0/24")}},
				6: {{prefix: p("172.17.0.0/16")}},
				7: {{prefix: p("198.19.212.0/24")}},
				8: {{prefix: p("100.64.0.0/24")}},
			},
			routes: []hostRoute{
				// Normal directly attached kernel routes.
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("192.0.2.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 2},
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("0.0.0.0/0"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_STATIC, scope: unix.RT_SCOPE_UNIVERSE, linkIndex: 2, gateway: ip("192.0.2.1")},
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.51.100.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 3},
				{family: unix.AF_INET6, table: unix.RT_TABLE_MAIN, to: p("2001:db8:10::/64"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_UNIVERSE, linkIndex: 3},
				// VLAN interfaces that are down / no carrier.
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("203.0.113.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 4},
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.18.1.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, flags: unix.RTNH_F_LINKDOWN, linkIndex: 5},
				// Container bridges and tunnel.
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("172.17.0.0/16"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 6},
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.19.212.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 7},
				{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("100.64.0.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, linkIndex: 8},
			},
			rules: standardRules(),
		}
	}

	vlans := []string{"vlan10", "vlan20", "vlan30"}
	mgmt := []string{"eno1"}

	t.Run("configured up interfaces only, excluding down VLANs, containers and tunnels", func(t *testing.T) {
		got := connected(vlans, mgmt, "panoptes-worker", base())
		want := "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("single management interface with no VLANs or worker section", func(t *testing.T) {
		got := connected(nil, mgmt, "", base())
		want := "192.0.2.0/24 eno1"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("proxy ARP static dev route and default dev route are never near", func(t *testing.T) {
		snap := base()
		snap.routes = append(snap.routes,
			hostRoute{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.18.50.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_STATIC, scope: unix.RT_SCOPE_LINK, linkIndex: 2},
			hostRoute{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("0.0.0.0/0"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_BOOT, scope: unix.RT_SCOPE_LINK, linkIndex: 2},
			hostRoute{family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.18.51.0/24"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_KERNEL, scope: unix.RT_SCOPE_LINK, flags: unix.RTNH_F_ONLINK, linkIndex: 2},
		)
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("proxy ARP detected in neighbor table disqualifies subnet", func(t *testing.T) {
		snap := base()
		// Gateway 192.0.2.1 has MAC aa:bb:cc:dd:ee:01, and another IP in 192.0.2.0/24 resolves to the same MAC.
		snap.neighbors = []hostNeighbor{
			{linkIndex: 2, ip: ip("192.0.2.1"), mac: "aa:bb:cc:dd:ee:01", state: netlink.NUD_REACHABLE},
			{linkIndex: 2, ip: ip("192.0.2.150"), mac: "aa:bb:cc:dd:ee:01", state: netlink.NUD_STALE},
			// Normal device on vlan10 has its own MAC.
			{linkIndex: 3, ip: ip("198.51.100.20"), mac: "aa:bb:cc:dd:ee:20", state: netlink.NUD_REACHABLE},
		}
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("normal IPv6 router link-local + single global address is not proxy NDP, two others is", func(t *testing.T) {
		snap := base()
		snap.routes = append(snap.routes, hostRoute{
			family: unix.AF_INET6, table: unix.RT_TABLE_MAIN, to: p("::/0"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_RA, scope: unix.RT_SCOPE_UNIVERSE, linkIndex: 3, gateway: ip("fe80::1"),
		})
		// Router has fe80::1 and its own global 2001:db8:10::1 -> normal, still near.
		snap.neighbors = []hostNeighbor{
			{linkIndex: 3, ip: ip("fe80::1"), mac: "aa:bb:cc:dd:ee:01", state: netlink.NUD_REACHABLE},
			{linkIndex: 3, ip: ip("2001:db8:10::1"), mac: "aa:bb:cc:dd:ee:01", state: netlink.NUD_REACHABLE},
		}
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("normal IPv6 router: got %q, want %q", formatNetworks(got), want)
		}
		// Now router also answers NDP for 2001:db8:10::50 -> proxy NDP -> IPv6 subnet disqualified.
		snap.neighbors = append(snap.neighbors, hostNeighbor{linkIndex: 3, ip: ip("2001:db8:10::50"), mac: "aa:bb:cc:dd:ee:01", state: netlink.NUD_STALE})
		got = connected(vlans, mgmt, "panoptes-worker", snap)
		want = "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("proxy NDP router: got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("more-specific gateway route inside connected prefix disqualifies prefix", func(t *testing.T) {
		snap := base()
		snap.routes = append(snap.routes, hostRoute{
			family: unix.AF_INET, table: unix.RT_TABLE_MAIN, to: p("198.51.100.128/25"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_STATIC, scope: unix.RT_SCOPE_UNIVERSE, linkIndex: 3, gateway: ip("198.51.100.1"),
		})
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "192.0.2.0/24 eno1, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("policy routing default route before main disqualifies all IPv4", func(t *testing.T) {
		snap := base()
		snap.rules[unix.AF_INET] = append([]hostRule{
			{priority: 100, table: 100, action: unix.FR_ACT_TO_TBL, src: p("198.19.212.0/24"), suppressPrefixlen: -1, suppressIfgroup: -1},
		}, snap.rules[unix.AF_INET]...)
		snap.routes = append(snap.routes, hostRoute{
			family: unix.AF_INET, table: 100, to: p("0.0.0.0/0"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_STATIC, linkIndex: 2, gateway: ip("192.0.2.1"),
		})
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("policy routing for one subnet disqualifies only that subnet", func(t *testing.T) {
		snap := base()
		snap.rules[unix.AF_INET] = append([]hostRule{
			{priority: 100, table: 100, action: unix.FR_ACT_TO_TBL, dst: p("198.51.100.0/24"), suppressPrefixlen: -1, suppressIfgroup: -1},
		}, snap.rules[unix.AF_INET]...)
		snap.routes = append(snap.routes, hostRoute{
			family: unix.AF_INET, table: 100, to: p("0.0.0.0/0"), routeType: unix.RTN_UNICAST, protocol: unix.RTPROT_STATIC, linkIndex: 2, gateway: ip("192.0.2.1"),
		})
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "192.0.2.0/24 eno1, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("policy routing goto or VRF (table 0) before main disqualifies family", func(t *testing.T) {
		for name, rule := range map[string]hostRule{
			"goto":   {priority: 100, action: unix.FR_ACT_GOTO, suppressPrefixlen: -1, suppressIfgroup: -1},
			"l3mdev": {priority: 1000, table: 0, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
		} {
			snap := base()
			snap.rules[unix.AF_INET] = append([]hostRule{rule}, snap.rules[unix.AF_INET]...)
			got := connected(vlans, mgmt, "panoptes-worker", snap)
			want := "2001:db8:10::/64 vlan10"
			if formatNetworks(got) != want {
				t.Errorf("%s: got %q, want %q", name, formatNetworks(got), want)
			}
		}
	})

	t.Run("wg-quick suppress_prefixlength 0 and non-overlapping Tailscale table keep LAN near", func(t *testing.T) {
		snap := base()
		snap.rules[unix.AF_INET] = []hostRule{
			{priority: 0, table: unix.RT_TABLE_LOCAL, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 5250, action: unix.FR_ACT_UNREACHABLE, mark: 0x80000, mask: 0xff0000, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 5270, table: 52, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 32764, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: 0, suppressIfgroup: -1},
			{priority: 32765, table: 51820, action: unix.FR_ACT_TO_TBL, invert: true, mark: 0xca6c, suppressPrefixlen: -1, suppressIfgroup: -1},
			{priority: 32766, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL, suppressPrefixlen: -1, suppressIfgroup: -1},
		}
		snap.routes = append(snap.routes,
			hostRoute{family: unix.AF_INET, table: 52, to: p("100.64.0.0/10"), routeType: unix.RTN_UNICAST, linkIndex: 8},
			hostRoute{family: unix.AF_INET, table: 51820, to: p("0.0.0.0/0"), routeType: unix.RTN_UNICAST, linkIndex: 8},
		)
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		want := "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
		if formatNetworks(got) != want {
			t.Errorf("got %q, want %q", formatNetworks(got), want)
		}
	})

	t.Run("noprefixroute or enslaved interface is excluded", func(t *testing.T) {
		snap := base()
		snap.addrs[2][0].flags = unix.IFA_F_NOPREFIXROUTE
		l := snap.links[3]
		l.masterIndex = 6
		snap.links[3] = l
		got := connected(vlans, mgmt, "panoptes-worker", snap)
		if len(got) != 0 {
			t.Errorf("got %q, want empty", formatNetworks(got))
		}
	})
}
