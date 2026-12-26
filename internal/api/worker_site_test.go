package api

import (
	"net/netip"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// At which site a worker is follows from where its host's firewall guard lets it, but only if there's no doubt.
func TestTheOnlySiteThatAWorkerReaches(t *testing.T) {
	t.Parallel()
	net := func(list ...string) (out []guardNetwork) {
		for _, n := range list {
			out = append(out, guardNetwork{Network: netip.MustParsePrefix(n), Interface: "vlan10"})
		}
		return out
	}
	p := &places{
		sites: map[string]*apiv1.Named{"harbor": {Id: "harbor"}, "mill": {Id: "mill"}, "depot": {Id: "depot"}},
		at:    map[string][]string{"lan": {"harbor", "mill"}, "dmz": {"depot"}},
		ranges: []siteRange{
			{"lan", "harbor", netip.MustParsePrefix("192.0.2.0/24")}, {"lan", "mill", netip.MustParsePrefix("198.51.100.0/24")}, {"lan", "mill", netip.MustParsePrefix("203.0.113.0/25")},
			{"lan", "harbor", netip.MustParsePrefix("203.0.113.128/25")}, {"lan", "mill", netip.MustParsePrefix("2001:db8:1::/64")}, {"dmz", "depot", netip.MustParsePrefix("192.0.2.0/24")},
		},
	}
	for what, c := range map[string]struct {
		g      *guardReach
		spaces []string
		want   string
	}{
		"both of the mill's networks":                {&guardReach{Only: true, Open: net("198.51.100.0/24", "203.0.113.0/25")}, []string{"lan"}, "mill"},
		"a part of one":                              {&guardReach{Only: true, Open: net("198.51.100.64/26")}, []string{"lan"}, "mill"},
		"with IPv6 networks that nobody has entered": {&guardReach{Only: true, Open: net("198.51.100.0/24", "fe80::/64", "2001:db8:9::/64")}, []string{"lan"}, "mill"},
		"one at each site":                           {&guardReach{Only: true, Open: net("198.51.100.0/24", "192.0.2.0/24")}, []string{"lan"}, ""},
		"IPv6 at the other site":                     {&guardReach{Only: true, Open: net("192.0.2.0/24", "2001:db8:1::/64")}, []string{"lan"}, ""},
		"one that nobody has entered":                {&guardReach{Only: true, Open: net("198.51.100.0/24", "10.0.0.0/24")}, []string{"lan"}, ""},
		"one that's wider than the range":            {&guardReach{Only: true, Open: net("198.51.0.0/16")}, []string{"lan"}, ""},
		"everything":                                 {&guardReach{Only: true, Open: net("0.0.0.0/0")}, []string{"lan"}, ""},
		"half of it is at the other site":            {&guardReach{Only: true, Open: net("203.0.113.0/24")}, []string{"lan"}, ""},
		"nothing at all":                             {&guardReach{Only: true}, []string{"lan"}, ""},
		"without a section for workers":              {&guardReach{Open: net("198.51.100.0/24"), Closed: net("192.0.2.0/24")}, []string{"lan"}, ""},
		"without a guard":                            {nil, []string{"lan"}, ""},
		"where there's only one site":                {&guardReach{Only: true, Open: net("192.0.2.0/24")}, []string{"dmz"}, ""},
		"the same network in two address spaces":     {&guardReach{Only: true, Open: net("192.0.2.0/24")}, []string{"lan", "dmz"}, ""},
		"in an address space that isn't its own":     {&guardReach{Only: true, Open: net("198.51.100.0/24")}, []string{"dmz"}, ""},
	} {
		if got := p.only(c.g, c.spaces).GetId(); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}
