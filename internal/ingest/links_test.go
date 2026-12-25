package ingest

import (
	"net/netip"
	"testing"
	"time"
)

func TestHomeKeeps(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	h := home{"eye-1/vlan40", now}
	for _, tc := range []struct {
		h    home
		link string
		at   time.Time
		want bool
	}{
		{h, "eye-1/vlan40", now, false},
		{h, "eye-1/vlan30", now, true},
		{h, "eye-1/vlan30", now.Add(-time.Hour), true}, // late evidence isn't any better
		{h, "eye-1/vlan30", now.Add(linkKept - 1), true},
		{h, "eye-1/vlan30", now.Add(linkKept), false}, // nobody has answered for so long
		{home{}, "eye-1/vlan30", now, false},
	} {
		if got := tc.h.keeps(tc.link, tc.at); got != tc.want {
			t.Errorf("%v keeps an address from %s at %v: %t, want %t", tc.h, tc.link, tc.at.Sub(now), got, tc.want)
		}
	}
}

// Two eyes in one network are on one link, if both have a range for it.
func TestLinkOf(t *testing.T) {
	t.Parallel()
	n := theNetwork()
	n.ranges = append(n.ranges, rangeRow{ID: "too", Space: "as-example", Eye: "eye-2", Attached: true, Interface: "eth1", Prefix: netip.MustParsePrefix("192.0.2.0/24")})
	if a, b := n.linkOf("eye-1", "vlan30", "as-example"), n.linkOf("eye-2", "eth1", "as-example"); a != b {
		t.Errorf("links %q and %q, want the same", a, b)
	}
	if a, b := n.linkOf("eye-1", "vlan30", "as-example"), n.linkOf("eye-1", "vlan40", "as-example"); a == b {
		t.Errorf("two interfaces of one eye are both on %q", a)
	}
	if a, b := n.linkOf("eye-1", "vlan40", "as-example"), n.linkOf("eye-2", "vlan40", "as-example"); a == b {
		t.Errorf("without a range, two eyes are both on %q", a)
	}
}
