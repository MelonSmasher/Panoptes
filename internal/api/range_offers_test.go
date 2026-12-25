package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// office is a router with a provider on eth0 and networks behind it, and an eye in the first of these, which reads it.
func office() *offering {
	in := &offering{
		routes: map[deviceSpace][]defaultRoute{{"gw", "lan"}: {{index: 1, hop: netip.MustParseAddr("192.168.1.254")}}},
		polled: map[spaceAddress]string{}, public: map[string]bool{},
		plan: &plan{eyes: map[string]planEye{"east": {ID: "east", Name: "East", Routed: "lan", Rate: 1000}, "west": {ID: "west", Name: "West", Routed: "lan", Rate: 1000}}},
	}
	in.eyes = []offerEye{{planEye: in.plan.eyes["east"], home: "lan"}, {planEye: in.plan.eyes["west"], home: "lan"}}
	in.host(0, "10.0.1.5/24", "eno1")
	in.eyes[0].gateways = []*eyev1.DefaultGateway{{Interface: "eno1", Ip: []byte{10, 0, 1, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 2}}}
	in.router("gw", 1, "192.168.1.1/24", "eth0")
	in.router("gw", 2, "10.0.1.1/24", "eth1")
	in.router("gw", 30, "10.0.30.1/24", "eth1.30")
	return in
}

func (in *offering) router(name string, index int64, address, iface string) *routerNet {
	p := netip.MustParsePrefix(address)
	in.nets = append(in.nets, routerNet{device: name, name: name, site: "hq", space: "lan", poller: "east", ip: p.Addr(), net: p.Masked(), index: index, iface: iface, kind: 6, mac: fmt.Sprintf("00:00:5e:00:53:%02x", index)})
	in.polled[spaceAddress{"lan", p.Addr()}] = name
	return &in.nets[len(in.nets)-1]
}

func (in *offering) host(eye int, address, iface string) *eyev1.HostAddress {
	p := netip.MustParsePrefix(address)
	h := &eyev1.HostAddress{Interface: iface, Ip: p.Addr().AsSlice(), PrefixLength: uint32(p.Bits()), Up: true} //nolint:gosec // a prefix
	in.eyes[eye].legs = append(in.eyes[eye].legs, h)
	return h
}

func (in *offering) taken(cidr string) {
	in.plan.ranges = append(in.plan.ranges, planRange{id: cidr, eye: "west", space: "lan", attached: true, iface: "x", cidr: netip.MustParsePrefix(cidr)})
}

func TestOffers(t *testing.T) {
	t.Parallel()
	const (
		first  = "10.0.1.0/24 attached East eno1"
		second = "10.0.30.0/24 routed East 10.0.30.1"
	)
	for name, tt := range map[string]struct {
		change    func(in *offering)
		want      []string
		providers string
	}{
		"an office":              {func(*offering) {}, []string{first, second}, "192.168.1.0/24"},
		"everything has a range": {func(in *offering) { in.taken("10.0.1.0/24"); in.taken("10.0.30.0/24") }, nil, "192.168.1.0/24"},
		"one is inside a range":  {func(in *offering) { in.taken("10.0.0.0/20") }, []string{second}, "192.168.1.0/24"},
		"a range is inside one, so it couldn't be added":       {func(in *offering) { in.taken("10.0.30.64/26") }, []string{first}, "192.168.1.0/24"},
		"the same network in a range of another address space": {func(in *offering) { in.taken("10.0.30.0/24"); in.plan.ranges[0].space = "lab" }, []string{first, second}, "192.168.1.0/24"},

		// The provider's side.
		"the router says nothing about its provider": {
			func(in *offering) { in.routes = nil },
			[]string{first + ", PROVIDER", second + ", PROVIDER", "192.168.1.0/24 routed East 192.168.1.1, PROVIDER"}, "",
		},
		"it only says the interface": {func(in *offering) {
			in.routes[deviceSpace{"gw", "lan"}] = []defaultRoute{{index: 1, hop: netip.IPv4Unspecified()}}
		}, []string{first, second}, "192.168.1.0/24"},
		"it only says the next router":      {func(in *offering) { in.routes[deviceSpace{"gw", "lan"}][0].index = 0 }, []string{first, second}, "192.168.1.0/24"},
		"another network on that interface": {func(in *offering) { in.router("gw", 1, "10.0.99.1/24", "eth0") }, []string{first, second}, "10.0.99.0/24 192.168.1.0/24"},
		"the numbers of its interfaces have changed since": {
			func(in *offering) {
				in.routes[deviceSpace{"gw", "lan"}] = append(in.routes[deviceSpace{"gw", "lan"}], defaultRoute{index: 30, hop: netip.MustParseAddr("192.168.1.254"), old: true})
			}, []string{first, second}, "192.168.1.0/24",
		},
		"a second line, which was in use last month": {
			func(in *offering) {
				in.router("gw", 9, "172.16.9.2/24", "eth9")
				in.routes[deviceSpace{"gw", "lan"}] = append(in.routes[deviceSpace{"gw", "lan"}], defaultRoute{index: 9, hop: netip.MustParseAddr("172.16.9.1"), old: true})
			}, []string{first, second}, "172.16.9.0/24 192.168.1.0/24",
		},
		"a public address on the interface": {
			func(in *offering) { in.router("gw", 8, "192.168.8.2/24", "eth8"); in.public["gw 8"] = true }, []string{first, second}, "192.168.1.0/24 192.168.8.0/24",
		},
		"public address space": {func(in *offering) { in.router("gw", 8, "203.0.113.1/24", "eth8") }, []string{first, second}, "192.168.1.0/24"},
		"public address space of its own": {func(in *offering) {
			in.router("gw", 8, "203.0.113.1/24", "eth8")
			in.plan.owned = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
		}, []string{first, second, "203.0.113.0/24 routed East 203.0.113.1"}, "192.168.1.0/24"},
		"what providers share": {func(in *offering) { in.router("gw", 8, "100.64.3.1/24", "eth8") }, []string{first, second}, "192.168.1.0/24"},
		"an interface that's called like it": {
			func(in *offering) { in.router("gw", 8, "10.0.8.1/24", "eth8").alias = "Backup-WAN" }, []string{first, "10.0.8.0/24 routed East 10.0.8.1, PROVIDER", second}, "192.168.1.0/24",
		},
		"one that only sounds like it": {func(in *offering) { in.router("gw", 8, "10.0.8.1/24", "eth8").alias = "Swan and Taiwan" }, []string{first, "10.0.8.0/24 routed East 10.0.8.1", second}, "192.168.1.0/24"},
		"a switch whose way out is the router": {
			func(in *offering) {
				in.router("core", 1, "10.0.30.2/24", "Vlan30")
				in.router("core", 2, "10.0.40.1/24", "Vlan40")
				in.routes[deviceSpace{"core", "lan"}] = []defaultRoute{{index: 1, hop: netip.MustParseAddr("10.0.30.1")}}
			}, []string{first, second, "10.0.40.0/24 routed East 10.0.40.1"}, "192.168.1.0/24",
		},
		"the provider's side of one router is known to another": {
			func(in *offering) {
				in.router("a", 5, "192.168.1.9/24", "eth5")
				in.routes[deviceSpace{"a", "lan"}] = []defaultRoute{{index: 7, hop: netip.MustParseAddr("10.0.1.1")}}
			}, []string{first, second}, "192.168.1.0/24",
		},

		"an access point, which doesn't say where its way out is": {
			func(in *offering) { in.router("ap", 1, "10.0.30.7/24", "br0") }, []string{first, second}, "192.168.1.0/24",
		},
		"the eye has only met the switch": {
			func(in *offering) {
				in.router("switch", 1, "10.0.1.7/24", "br0")
				in.eyes[0].gateways = nil
				in.eyes[0].met = map[spaceAddress]bool{{"lan", netip.MustParseAddr("10.0.1.7")}: true}
				in.routes[deviceSpace{"switch", "lan"}] = []defaultRoute{{index: 1, hop: netip.MustParseAddr("10.0.1.1")}}
			}, []string{first, second}, "192.168.1.0/24",
		},

		// Attached or not.
		"another router has that address at the eye": {func(in *offering) { in.eyes[0].gateways[0].Mac[5] = 99 }, []string{first + ", SAME_NETWORK", second}, "192.168.1.0/24"},
		"an eye that has never met it":               {func(in *offering) { in.eyes[0].gateways = nil }, []string{first + ", SAME_NETWORK", second}, "192.168.1.0/24"},
		"met on its own network": {func(in *offering) {
			in.eyes[0].gateways = nil
			in.eyes[0].met = map[spaceAddress]bool{{"lan", netip.MustParseAddr("10.0.1.1")}: true}
		}, []string{first, second}, "192.168.1.0/24"},
		"another eye has met it": {
			func(in *offering) {
				in.host(1, "10.0.30.9/24", "vlan30")
				in.eyes[1].met = map[spaceAddress]bool{{"lan", netip.MustParseAddr("10.0.30.1")}: true}
			}, []string{first, "10.0.30.0/24 attached West vlan30"}, "192.168.1.0/24",
		},
		"another prefix isn't the same network": {func(in *offering) { in.eyes[0].legs[0].PrefixLength = 16 }, []string{"10.0.1.0/24 routed East 10.0.1.1, HOST", second + ", HOST"}, "192.168.1.0/24"},
		"an older eye, which doesn't say":       {func(in *offering) { in.eyes[0].legs = nil }, []string{"10.0.1.0/24 routed East 10.0.1.1", second}, "192.168.1.0/24"},
		"its interface is down":                 {func(in *offering) { in.eyes[0].legs[0].Up = false }, []string{"10.0.1.0/24 routed East 10.0.1.1, HOST", second}, "192.168.1.0/24"},
		"containers have the same network":      {func(in *offering) { in.host(0, "10.0.30.1/20", "br-0123456789ab").Containers = true }, []string{first, second + ", HOST"}, "192.168.1.0/24"},
		"containers have exactly the same one":  {func(in *offering) { in.host(0, "10.0.30.200/24", "br-0123456789ab").Containers = true }, []string{first, second + ", HOST"}, "192.168.1.0/24"},
		"an eye in another address space":       {func(in *offering) { in.eyes[0].home = "lab" }, []string{"10.0.1.0/24 routed East 10.0.1.1, HOST", second}, "192.168.1.0/24"},
		"nobody reads the router any more":      {func(in *offering) { in.nets[2].poller = "" }, []string{first}, "192.168.1.0/24"},
		"its eye routes in another space":       {func(in *offering) { in.eyes[0].Routed = "lab" }, []string{first}, "192.168.1.0/24"},

		// Sizes, and what isn't a network.
		"too large, large, small and too small": {
			func(in *offering) {
				for i, a := range []string{"10.4.0.1/15", "10.8.0.1/16", "10.9.0.1/21", "10.10.0.1/22", "10.11.0.1/27", "10.12.0.1/28", "10.13.0.1/29", "10.14.0.1/30", "10.15.0.1/32"} {
					in.router("gw", int64(40+i), a, "eth2")
				}
			},
			[]string{
				first, second, "10.8.0.0/16 routed East 10.8.0.1, SIZE", "10.9.0.0/21 routed East 10.9.0.1, SIZE", "10.10.0.0/22 routed East 10.10.0.1", "10.11.0.0/27 routed East 10.11.0.1",
				"10.12.0.0/28 routed East 10.12.0.1, SIZE", "10.13.0.0/29 routed East 10.13.0.1, SIZE",
			}, "192.168.1.0/24",
		},
		"down, and a tunnel": {func(in *offering) {
			in.router("gw", 40, "10.4.0.1/24", "eth4").down = true
			in.router("gw", 41, "10.5.0.1/24", "tun0").kind = 131
		}, []string{first, second}, "192.168.1.0/24"},

		// Exclusions.
		"excluded":         {func(in *offering) { in.exclude("10.0.30.0/23") }, []string{first}, "192.168.1.0/24"},
		"a part of it":     {func(in *offering) { in.exclude("10.0.30.96/28") }, []string{first, second + ", EXCLUSION"}, "192.168.1.0/24"},
		"the router's own": {func(in *offering) { in.exclude("10.0.30.1/32") }, []string{first}, "192.168.1.0/24"},
		"more than an eye can sweep": {
			func(in *offering) {
				for i := range 6 {
					in.router("gw", int64(40+i), fmt.Sprintf("10.%d.0.1/22", 20+i), "eth2")
				}
				in.plan.eyes["east"] = planEye{ID: "east", Name: "East", Routed: "lan", Rate: 30}
				in.eyes[0].planEye = in.plan.eyes["east"]
			},
			[]string{
				first, second, "10.20.0.0/22 routed East 10.20.0.1", "10.21.0.0/22 routed East 10.21.0.1", "10.22.0.0/22 routed East 10.22.0.1", "10.23.0.0/22 routed East 10.23.0.1, TOO_MUCH",
				"10.24.0.0/22 routed East 10.24.0.1, TOO_MUCH", "10.25.0.0/22 routed East 10.25.0.1, TOO_MUCH",
			}, "192.168.1.0/24",
		},
		"what nobody wants takes no room": {
			func(in *offering) {
				in.unwanted = map[spaceNet]time.Time{}
				for i := range 6 {
					in.router("gw", int64(40+i), fmt.Sprintf("10.%d.0.1/22", 20+i), "eth2")
					if i < 3 {
						in.unwanted[spaceNet{"lan", netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/22", 20+i))}] = time.Unix(1, 0)
					}
				}
				in.plan.eyes["east"] = planEye{ID: "east", Name: "East", Routed: "lan", Rate: 30}
				in.eyes[0].planEye = in.plan.eyes["east"]
			},
			[]string{
				first, second, "10.20.0.0/22 routed East 10.20.0.1", "10.21.0.0/22 routed East 10.21.0.1", "10.22.0.0/22 routed East 10.22.0.1", "10.23.0.0/22 routed East 10.23.0.1",
				"10.24.0.0/22 routed East 10.24.0.1", "10.25.0.0/22 routed East 10.25.0.1",
			}, "192.168.1.0/24",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := office()
			tt.change(in)
			list, sides := in.offers()
			var got, providers []string
			for _, o := range list {
				s := o.settings()
				line := s.GetCidr() + " routed " + o.eye.Name + " " + s.GetRouted().GetAnchor()
				if s.GetAttached() != nil {
					line = s.GetCidr() + " attached " + o.eye.Name + " " + s.GetAttached().GetInterface()
				}
				for _, d := range o.doubts {
					line += ", " + strings.TrimPrefix(d.String(), "DOUBT_")
				}
				got = append(got, line)
				if in.with(in.plan, o) == nil {
					t.Errorf("%s couldn't be added", line)
				}
			}
			for _, n := range sides {
				providers = append(providers, n.net.String())
			}
			order := func(a, b string) int {
				return netip.MustParsePrefix(strings.Fields(a)[0]).Compare(netip.MustParsePrefix(strings.Fields(b)[0]))
			}
			slices.SortFunc(tt.want, order)
			slices.SortFunc(got, order)
			if !slices.Equal(got, tt.want) {
				t.Errorf("offered:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
			if p := strings.Join(providers, " "); p != tt.providers {
				t.Errorf("the provider's side is %q, want %q", p, tt.providers)
			}
		})
	}
	// It isn't more than anybody goes through.
	in := office()
	for i := range 300 {
		in.router("gw", int64(1000+i), fmt.Sprintf("10.%d.%d.1/24", 100+i/200, i%200), "eth2")
	}
	if list, _ := in.offers(); len(list) != maxOffers {
		t.Errorf("there are %d offers", len(list))
	}
}

func (in *offering) exclude(cidr string) {
	in.exclusions = append(in.exclusions, leftAlone{cidr: netip.MustParsePrefix(cidr)})
}
