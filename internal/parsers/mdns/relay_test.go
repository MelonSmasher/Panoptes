package mdns_test

import (
	"net/netip"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

func TestRelayed(t *testing.T) {
	t.Parallel()
	const nas = "nas-1.local."
	known := says(addr(nas, "198.51.100.7", 120))
	known.Response = false
	for name, tc := range map[string]struct {
		source string
		own    []string
		m      *envelopev1.MdnsMessage
		want   string
	}{
		"a host's own address": {source: "192.0.2.30", m: says(addr(printer1, "192.0.2.30", 120))},
		"a host from another network": {
			source: "192.0.2.1", m: says(addr(nas, "198.51.100.7", 120)), want: "nas-1.local. [198.51.100.7]",
		},
		"a reflector's own host next to another": {
			source: "192.0.2.1",
			m:      says(addr("gw.local.", "192.0.2.1", 120), addr(nas, "198.51.100.7", 120), addr(nas, "2001:db8::7", 120)),
			want:   "nas-1.local. [198.51.100.7 2001:db8::7]",
		},
		"a host with several addresses": {
			source: "192.0.2.30", m: says(addr(printer1, "198.51.100.30", 120), addr(printer1, "192.0.2.30", 120), addr(printer1, "2001:db8::30", 120)),
		},
		"only its other address, which is known": {
			source: "192.0.2.30", own: []string{"192.0.2.31"}, m: says(addr(printer1, "192.0.2.31", 120)),
		},
		"only its other address, which isn't known": {
			source: "192.0.2.30", m: says(addr(printer1, "192.0.2.31", 120)), want: "printer-1.local. [192.0.2.31]",
		},
		"sent over IPv6, about IPv4": {source: "fe80::30", m: says(addr(printer1, "192.0.2.30", 120))},
		"sent over IPv6 link-local, about a global address": {
			source: "fe80::30", m: says(addr(printer1, "2001:db8::30", 120)),
		},
		"another link-local address": {
			source: "fe80::1", m: says(addr(nas, "fe80::7", 120)), want: "nas-1.local. [fe80::7]",
		},
		"a source with a zone": {source: "fe80::30%eth0", m: says(addr(printer1, "fe80::30", 120))},
		"a mapped source":      {source: "::ffff:192.0.2.30", m: says(addr(printer1, "192.0.2.30", 120))},
		"a global source, which may be temporary": {
			source: "2001:db8::aaaa", m: says(addr(printer1, "2001:db8::30", 120)),
		},
		"no address yet":             {source: "0.0.0.0", m: says(addr(printer1, "192.0.2.30", 120))},
		"a loopback address":         {source: "192.0.2.30", m: says(addr(printer1, "127.0.0.1", 120))},
		"a goodbye for its old one":  {source: "192.0.2.30", m: says(addr(printer1, "192.0.2.99", 0))},
		"what a querier knows":       {source: "192.0.2.1", m: known},
		"a service with no address":  {source: "192.0.2.1", m: says(srv(frontDesk, printer1, 631, 120))},
		"a name in a different case": {source: "192.0.2.30", m: says(addr("NAS.local.", "192.0.2.30", 120), addr("nas.local.", "192.0.2.31", 120))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var own func(netip.Addr) bool
			if tc.own != nil {
				own = func(a netip.Addr) bool { return a.String() == tc.own[0] }
			}
			if got := hostsText(mdns.Relayed(netip.MustParseAddr(tc.source), own, tc.m)); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	if got := mdns.Relayed(netip.Addr{}, nil, says(addr(nas, "198.51.100.7", 120))); len(got) != 0 {
		t.Errorf("no source: %v", got)
	}
}
