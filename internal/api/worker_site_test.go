package api

import (
	"net/netip"
	"strings"
	"testing"
)

// Which sites a worker is for follows from where its host's firewall guard lets it, but only if there's no doubt.
func TestTheSitesThatAWorkerReaches(t *testing.T) {
	t.Parallel()
	net := func(list ...string) (out []guardNetwork) {
		for _, n := range list {
			out = append(out, guardNetwork{Network: netip.MustParsePrefix(n), Interface: "vlan10"})
		}
		return out
	}
	p := newPlaces()
	p.at = map[string][]string{"lan": {"harbor", "mill"}, "dmz": {"depot"}}
	for _, r := range []struct{ space, site, cidr string }{
		{"lan", "harbor", "192.0.2.0/24"}, {"lan", "mill", "198.51.100.0/24"}, {"lan", "mill", "203.0.113.0/25"}, {"lan", "harbor", "203.0.113.128/25"},
		{"lan", "mill", "2001:db8:1::/64"}, {"dmz", "depot", "192.0.2.0/24"}, {"dmz", "depot", "10.5.7.0/24"},
		{"lan", "mill", "10.5.0.0/16"}, {"lan", "harbor", "10.0.0.0/8"}, // one within the other
		{"lan", "harbor", "172.16.0.0/16"}, {"lan", "harbor", "172.16.9.0/24"}, {"lan", "mill", "172.16.9.0/24"}, // the same at both
	} {
		p.add(r.space, r.site, netip.MustParsePrefix(r.cidr))
	}
	p.sort()
	for what, c := range map[string]struct {
		g      *guardReach
		spaces []string
		want   string // with a question mark if there may be more
	}{
		"both of the mill's networks":                {&guardReach{Only: true, Open: net("198.51.100.0/24", "203.0.113.0/25")}, []string{"lan"}, "mill"},
		"a part of one":                              {&guardReach{Only: true, Open: net("198.51.100.64/26")}, []string{"lan"}, "mill"},
		"with IPv6 networks that nobody has entered": {&guardReach{Only: true, Open: net("198.51.100.0/24", "fe80::/64", "2001:db8:9::/64")}, []string{"lan"}, "mill"},
		"one at each site":                           {&guardReach{Only: true, Open: net("198.51.100.0/24", "192.0.2.0/24")}, []string{"lan"}, "harbor mill"},
		"IPv6 at the other site":                     {&guardReach{Only: true, Open: net("192.0.2.0/24", "2001:db8:1::/64")}, []string{"lan"}, "harbor mill"},
		"one that nobody has entered":                {&guardReach{Only: true, Open: net("198.51.100.0/24", "192.168.0.0/24")}, []string{"lan"}, "mill ?"},
		"one that's wider than the range":            {&guardReach{Only: true, Open: net("198.51.0.0/16")}, []string{"lan"}, "?"},
		"everything":                                 {&guardReach{Only: true, Open: net("0.0.0.0/0")}, []string{"lan"}, "?"},
		"half of it is at the other site":            {&guardReach{Only: true, Open: net("203.0.113.0/24")}, []string{"lan"}, "?"},
		"a small range within a large one":           {&guardReach{Only: true, Open: net("10.5.0.0/16")}, []string{"lan"}, "mill"},
		"a part of the small one":                    {&guardReach{Only: true, Open: net("10.5.7.0/24")}, []string{"lan"}, "mill"},
		"beside the small one":                       {&guardReach{Only: true, Open: net("10.6.0.0/16")}, []string{"lan"}, "harbor"},
		"the large one":                              {&guardReach{Only: true, Open: net("10.0.0.0/8")}, []string{"lan"}, "harbor mill"},
		"a range that two sites have":                {&guardReach{Only: true, Open: net("172.16.9.0/24")}, []string{"lan"}, "?"},
		"that one within a larger one":               {&guardReach{Only: true, Open: net("172.16.0.0/16")}, []string{"lan"}, "?"},
		"nothing at all":                             {&guardReach{Only: true}, []string{"lan"}, ""},
		"without a section for workers":              {&guardReach{Open: net("198.51.100.0/24"), Closed: net("192.0.2.0/24")}, []string{"lan"}, "?"},
		"without a guard":                            {nil, []string{"lan"}, "?"},
		"where there's only one site":                {&guardReach{Only: true, Open: net("192.0.2.0/24")}, []string{"dmz"}, "depot"},
		"a default route for IPv6":                   {&guardReach{Only: true, Open: net("192.0.2.0/24", "::/0")}, []string{"lan"}, "harbor ?"},
		"one where nobody has entered IPv6 networks": {&guardReach{Only: true, Open: net("192.0.2.0/24", "::/0")}, []string{"dmz"}, "depot"},
		"the same network in two address spaces":     {&guardReach{Only: true, Open: net("192.0.2.0/24")}, []string{"lan", "dmz"}, "?"},
		"a smaller one in the other address space":   {&guardReach{Only: true, Open: net("10.5.7.0/24")}, []string{"lan", "dmz"}, "?"},
		"that one within what the first one has":     {&guardReach{Only: true, Open: net("10.0.0.0/8")}, []string{"lan", "dmz"}, "?"},
		"in one of three address spaces":             {&guardReach{Only: true, Open: net("198.51.100.0/24")}, []string{"dmz", "lab", "lan"}, "mill"},
		"in an address space that isn't its own":     {&guardReach{Only: true, Open: net("198.51.100.0/24")}, []string{"dmz"}, "?"},
	} {
		sites, sure := p.reached(c.g, c.spaces)
		got := strings.Join(sites, " ")
		if !sure {
			got = strings.TrimSpace(got + " ?")
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

// There have to be two sites to choose from before a worker without any gets one. One that has sites follows, also if there's only one left.
func TestAWorkerWithoutAChoice(t *testing.T) {
	t.Parallel()
	p := newPlaces()
	p.at = map[string][]string{"lan": {"harbor", "mill"}, "dmz": {"depot"}, "lab": {"depot"}}
	p.add("dmz", "depot", netip.MustParsePrefix("192.0.2.0/24"))
	p.sort()
	d := &guards{places: p}
	for _, tt := range []struct {
		what          string
		spaces, sites []string
		want          string
	}{
		{"one site in all", []string{"dmz", "lab"}, nil, ""},
		{"there are others", []string{"dmz", "lan"}, nil, "depot"},
		{"it had one elsewhere, and that address space has been taken away", []string{"dmz"}, []string{"mill"}, "depot"},
	} {
		w := &guarded{reach: &guardReach{Only: true, Open: []guardNetwork{{Network: netip.MustParsePrefix("192.0.2.0/24")}}}, spaces: tt.spaces, sites: tt.sites, settled: true}
		if got := d.wanted(w); strings.Join(got, " ") != tt.want {
			t.Errorf("%s: it's to be for %q, want %q", tt.what, got, tt.want)
		}
	}
}
