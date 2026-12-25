package api

import (
	"net/netip"
	"testing"
)

func TestEnds(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]string{
		"192.0.2.0/24": "192.0.2.1 192.0.2.254", "10.50.0.0/16": "10.50.0.1 10.50.255.254", "192.0.2.128/26": "192.0.2.129 192.0.2.190",
		"192.0.2.4/31": "192.0.2.4 192.0.2.5", "192.0.2.4/32": "192.0.2.4 192.0.2.4", "192.0.2.4/30": "192.0.2.5 192.0.2.6",
		"2001:db8::/64": "2001:db8::1 2001:db8::ffff:ffff:ffff:ffff",
	} {
		if first, last := ends(netip.MustParsePrefix(p)); first.String()+" "+last.String() != want {
			t.Errorf("%s: %s and %s, want %s", p, first, last, want)
		}
	}
}
