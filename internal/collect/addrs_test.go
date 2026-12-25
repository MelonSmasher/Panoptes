package collect

import (
	"net/netip"
	"slices"
	"testing"
)

func TestAddrSetKeepsNoOverlaps(t *testing.T) {
	got := newAddrSet(cidrs("192.0.2.64/26", "2001:db8::/64", "192.0.2.0/24", "198.51.100.7/32", "192.0.2.0/25",
		"198.51.100.7/32", "::ffff:203.0.113.0/120", "10.1.2.3/8")...)
	want := addrSet(cidrs("10.0.0.0/8", "192.0.2.0/24", "198.51.100.7/32", "203.0.113.0/24", "2001:db8::/64"))
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestAddrSetWithin(t *testing.T) {
	set := newAddrSet(cidrs("192.0.2.0/30", "192.0.2.128/25", "198.51.100.0/24", "0.0.0.0/8")...)
	for _, c := range []struct {
		p    string
		want []netip.Prefix
	}{
		{"192.0.2.0/24", cidrs("192.0.2.0/30", "192.0.2.128/25")},
		{"198.51.100.128/25", cidrs("198.51.100.128/25")},
		{"203.0.113.0/24", nil},
		{"0.0.0.0/0", cidrs("0.0.0.0/8", "192.0.2.0/30", "192.0.2.128/25", "198.51.100.0/24")},
		{"2001:db8::/32", nil},
	} {
		if got := set.within(cidr(c.p)); !slices.Equal(got, c.want) {
			t.Errorf("within %s: got %v, want %v", c.p, got, c.want)
		}
	}
}

func TestAddrSetContainsEveryFormOfAnAddress(t *testing.T) {
	set := newAddrSet(cidrs("192.0.2.7/32", "fe80::7/128")...)
	for _, a := range []string{"192.0.2.7", "::ffff:192.0.2.7", "fe80::7", "fe80::7%eth0"} {
		if !set.contains(ip(a)) {
			t.Errorf("%s isn't in the set", a)
		}
	}
	if (addrSet)(nil).contains(ip("192.0.2.7")) {
		t.Error("an empty set has an address in it")
	}
}

func TestPropertyAddrSetIsTheUnionOfItsPrefixes(t *testing.T) {
	for seed := range seeds(t, 2000) {
		rnd := randomFor(seed)
		var in []netip.Prefix
		for range rnd.IntN(12) {
			// Within 192.0.2.0/24, so that they often touch.
			a := netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))})
			in = append(in, netip.PrefixFrom(a, 24+rnd.IntN(9)))
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))}), 23+rnd.IntN(10)).Masked()
		set := newAddrSet(in...)
		part := set.within(p)
		for i := range 512 {
			a := netip.AddrFrom4([4]byte{192, 0, byte(2 + i/256), byte(i)})
			want := slices.ContainsFunc(in, func(q netip.Prefix) bool { return q.Masked().Contains(a) })
			if got := set.contains(a); got != want {
				t.Fatalf("seed %d: %v: contains(%v) is %v", seed, in, a, got)
			}
			if got := part.contains(a); got != (want && p.Contains(a)) {
				t.Fatalf("seed %d: %v within %v: contains(%v) is %v", seed, in, p, a, got)
			}
		}
	}
}

func TestHosts(t *testing.T) {
	for _, c := range []struct {
		p           string
		n           int
		first, last string
	}{
		{"192.0.2.0/24", 254, "192.0.2.1", "192.0.2.254"},
		{"192.0.2.128/25", 126, "192.0.2.129", "192.0.2.254"},
		{"192.0.2.4/30", 2, "192.0.2.5", "192.0.2.6"},
		{"192.0.2.4/31", 2, "192.0.2.4", "192.0.2.5"},
		{"192.0.2.4/32", 1, "192.0.2.4", "192.0.2.4"},
		{"255.255.255.0/24", 254, "255.255.255.1", "255.255.255.254"},
		{"255.255.255.254/31", 2, "255.255.255.254", "255.255.255.255"},
		{"198.18.0.0/16", 65534, "198.18.0.1", "198.18.255.254"},
	} {
		all := slices.Collect(hosts(cidr(c.p)))
		if len(all) != c.n || all[0] != ip(c.first) || all[len(all)-1] != ip(c.last) {
			t.Errorf("%s: %d addresses from %v to %v", c.p, len(all), all[0], all[len(all)-1])
		}
	}
	for range hosts(cidr("192.0.2.0/24")) {
		break // stopping early must not panic
	}
}
