package hostguard

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

func TestReach(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix
	host := []route{
		{p("0.0.0.0/0"), "eno1", false}, {p("192.0.2.0/24"), "eno1", true},
		{p("10.0.10.0/24"), "vlan10", true}, {p("2001:db8:10::/64"), "vlan10", true}, {p("10.10.0.0/16"), "vlan10", false},
		{p("10.0.20.0/24"), "vlan20", true}, {p("10.20.0.0/16"), "vlan20", false}, {p("10.0.20.0/24"), "vlan20", true}, // a second table has it too
	}
	vlans := []string{"vlan10", "vlan20"}
	worker := func(vlans []string, routed ...string) *rules.Worker {
		w := &rules.Worker{VLANs: vlans}
		for _, r := range routed {
			w.Routed = append(w.Routed, rules.Route{To: p(r), Interface: "eno1"})
		}
		return w
	}
	for name, tt := range map[string]struct {
		vlans  []string
		worker *rules.Worker
		routes []route
		want   string
		// may and not are addresses that the worker gets to, and that it doesn't.
		may, not string
	}{
		"no VLANs and no worker": {nil, nil, host, "nothing is limited", "192.0.2.7 10.0.10.7 203.0.113.7", ""},
		"nothing about a worker": {
			vlans, nil, host, "closed 10.0.10.0/24 vlan10, closed 10.0.20.0/24 vlan20, closed 2001:db8:10::/64 vlan10",
			"192.0.2.7 203.0.113.7", "10.0.10.7 10.0.20.7 2001:db8:10::7",
		},
		"one of two VLANs": {
			vlans, worker([]string{"vlan10"}), host, "only, open 10.0.10.0/24 vlan10, open 10.10.0.0/16 vlan10, open 2001:db8:10::/64 vlan10, closed 10.0.20.0/24 vlan20",
			"10.0.10.7 10.10.3.7 2001:db8:10::7", "10.0.20.7 10.20.0.7 192.0.2.7 203.0.113.7 2001:db8:20::7",
		},
		"only a routed range": {
			vlans, worker(nil, "192.0.2.0/24"), host, "only, open 192.0.2.0/24 eno1, closed 10.0.10.0/24 vlan10, closed 10.0.20.0/24 vlan20, closed 2001:db8:10::/64 vlan10",
			"192.0.2.7", "10.0.10.7 203.0.113.7",
		},
		"nothing at all":                    {vlans[:1], worker(nil), host[:3], "only, closed 10.0.10.0/24 vlan10", "", "192.0.2.7 10.0.10.7"},
		"the way out is a VLAN":             {vlans, worker([]string{"vlan10"}), []route{{p("0.0.0.0/0"), "vlan10", false}}, "only, open 0.0.0.0/0 vlan10", "203.0.113.7 10.0.20.7", "2001:db8::7"},
		"an interface that isn't there yet": {vlans, worker([]string{"vlan10"}), nil, "only", "", "10.0.10.7"},
	} {
		r := reach(tt.vlans, tt.worker, tt.routes)
		got := "nothing is limited"
		if r != nil {
			var out []string
			if r.Only {
				out = append(out, "only")
			}
			for _, n := range r.Open {
				out = append(out, fmt.Sprint("open ", n.Network, " ", n.Interface))
			}
			for _, n := range r.Closed {
				out = append(out, fmt.Sprint("closed ", n.Network, " ", n.Interface))
			}
			got = strings.Join(out, ", ")
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
		for list, want := range map[string]bool{tt.may: true, tt.not: false} {
			for ip := range strings.FieldsSeq(list) {
				if r.Lets(netip.MustParseAddr(ip)) != want {
					t.Errorf("%s: whether it gets to %s: %v, want %v", name, ip, !want, want)
				}
			}
		}
	}
	var many []route
	for i := range maxNetworks + 1 {
		many = append(many, route{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24), "vlan10", true})
	}
	if r := reach(vlans, worker(vlans), many); r != nil {
		t.Errorf("with %d networks, it still says where it gets to", len(many))
	}
}
