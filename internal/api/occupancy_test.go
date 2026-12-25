package api

import (
	"net/netip"
	"testing"
)

func TestPartsOfARange(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]struct {
		length, count int
		last          string
	}{
		"192.0.2.7/32":    {32, 1, "192.0.2.7"},
		"192.0.2.16/28":   {32, 16, "192.0.2.31"},
		"192.0.2.0/24":    {32, 256, "192.0.2.255"},
		"198.51.100.0/23": {24, 2, "198.51.101.255"},
		"10.1.0.0/16":     {24, 256, "10.1.255.255"},
		"10.0.0.0/15":     {23, 256, "10.1.255.255"},
		"10.0.0.0/8":      {16, 256, "10.255.255.255"},
		"0.0.0.0/0":       {8, 256, "255.255.255.255"},
		"2001:db8::/64":   {0, 0, "2001:db8::ffff:ffff:ffff:ffff"},
	} {
		p := netip.MustParsePrefix(text)
		if length, count := partsOf(p); length != want.length || count != want.count {
			t.Errorf("%s has %d parts of /%d", text, count, length)
		}
		if got := lastOf(p); got != netip.MustParseAddr(want.last) {
			t.Errorf("%s ends at %s", text, got)
		}
	}
}
