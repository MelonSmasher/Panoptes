//go:build netns

package eye

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func TestNetnsDefaultGateways(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host, router := netnstest.New(t), netnstest.New(t)
	netnstest.Join(t, host, "eth0", router, "r0")
	netnstest.Join(t, host, "eth1", router, "r1")
	host.AddAddr(t, "eth0", "192.0.2.5/24")
	host.AddAddr(t, "eth0", "2001:db8::5/64")
	host.AddAddr(t, "eth1", "198.51.100.5/24")
	is := func(want string) {
		t.Helper()
		var said []string
		host.Do(t, func() {
			gateways, err := defaultGateways()
			if err != nil {
				t.Error(err)
			}
			for _, g := range gateways {
				ip, _ := netip.AddrFromSlice(g.GetIp())
				said = append(said, fmt.Sprintf("%s %s %v", g.GetInterface(), ip, net.HardwareAddr(g.GetMac())))
			}
		})
		if got := strings.Join(said, ", "); got != want {
			t.Errorf("the gateways are %q, want %q", got, want)
		}
	}
	ip := func(args string) { t.Helper(); host.Run(t, "ip", strings.Fields(args)...) }

	is("") // it only has networks of its own
	ip("route add 203.0.113.0/24 via 192.0.2.9")
	is("")
	ip("route add default via 192.0.2.1")
	is("eth0 192.0.2.1 ") // nobody has asked for its MAC yet, and this doesn't either
	if out := host.Run(t, "ip", "neigh", "show", "192.0.2.1"); out != "" {
		t.Errorf("looking has asked for it: %s", out)
	}
	ip("neigh add 192.0.2.1 lladdr 00:00:5e:00:53:01 nud reachable dev eth0")
	ip("neigh add 192.0.2.9 lladdr 00:00:5e:00:53:09 nud reachable dev eth0")
	is("eth0 192.0.2.1 00:00:5e:00:53:01")
	ip("neigh change 192.0.2.1 lladdr 00:00:5e:00:53:02 nud stale dev eth0")
	is("eth0 192.0.2.1 00:00:5e:00:53:02")
	for _, state := range []string{"probe", "failed"} {
		ip("neigh change 192.0.2.1 lladdr 00:00:5e:00:53:02 nud " + state + " dev eth0")
		is("eth0 192.0.2.1 ")
	}
	// Several ways, and one over IPv6.
	ip("neigh replace 192.0.2.1 lladdr 00:00:5e:00:53:01 nud permanent dev eth0")
	ip("route replace default nexthop via 192.0.2.1 nexthop via 198.51.100.1")
	ip("neigh add 2001:db8::1 lladdr 00:00:5e:00:53:01 nud permanent dev eth0")
	ip("-6 route add default via 2001:db8::1")
	is("eth0 192.0.2.1 00:00:5e:00:53:01, eth0 2001:db8::1 00:00:5e:00:53:01, eth1 198.51.100.1 ")
	// One without a gateway, as a tunnel has it, and the table of a VPN.
	ip("-6 route del default")
	ip("route replace default dev eth1")
	ip("route add default via 192.0.2.7 table 52")
	is("")
}
