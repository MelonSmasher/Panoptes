package identity

import (
	"errors"
	"net/netip"
	"testing"
)

func TestScopeAddr(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ip string
		link     LinkID
		want     AddrKey
		err      error
		bindable bool
	}{
		{"IPv4", "192.0.2.1", "vlan10", AddrKey{Space: "s1", IP: netip.MustParseAddr("192.0.2.1")}, nil, true},
		{"IPv4 mapped into IPv6", "::ffff:192.0.2.1", "", AddrKey{Space: "s1", IP: netip.MustParseAddr("192.0.2.1")}, nil, true},
		{"global IPv6", "2001:db8::1", "vlan10", AddrKey{Space: "s1", IP: netip.MustParseAddr("2001:db8::1")}, nil, true},
		{"unique local IPv6", "fd00::1", "", AddrKey{Space: "s1", IP: netip.MustParseAddr("fd00::1")}, nil, true},
		{"link-local with a zone", "fe80::1%eth0", "vlan10", AddrKey{Space: "s1", Link: "vlan10", IP: netip.MustParseAddr("fe80::1")}, nil, false},
		{"end of fe80::/10", "febf::1", "vlan10", AddrKey{Space: "s1", Link: "vlan10", IP: netip.MustParseAddr("febf::1")}, nil, false},
		{"IPv4 link-local", "169.254.7.7", "vlan10", AddrKey{Space: "s1", Link: "vlan10", IP: netip.MustParseAddr("169.254.7.7")}, nil, false},
		{"link-local without a link", "fe80::1", "", AddrKey{}, ErrNoLink, false},
		{"unspecified (an ARP probe's sender)", "0.0.0.0", "vlan10", AddrKey{}, ErrNotAnAddress, false},
		{"unspecified IPv6", "::", "vlan10", AddrKey{}, ErrNotAnAddress, false},
		{"loopback", "127.0.0.1", "", AddrKey{}, ErrNotAnAddress, false},
		{"multicast", "239.255.255.250", "", AddrKey{}, ErrNotAnAddress, false},
		{"IPv6 multicast", "ff02::1", "vlan10", AddrKey{}, ErrNotAnAddress, false},
		{"limited broadcast", "255.255.255.255", "", AddrKey{}, ErrNotAnAddress, false},
	} {
		got, err := ScopeAddr("s1", tc.link, netip.MustParseAddr(tc.ip))
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: ScopeAddr = %v, %v; want %v, %v", tc.name, got, err, tc.want, tc.err)
		}
		if got.Bindable() != tc.bindable {
			t.Errorf("%s: Bindable = %v, want %v", tc.name, got.Bindable(), tc.bindable)
		}
	}
	if _, err := ScopeAddr("s1", "vlan10", netip.Addr{}); !errors.Is(err, ErrNotAnAddress) {
		t.Errorf("a missing address: %v, want ErrNotAnAddress", err)
	}
}

// Rule: IPv6 link-local addresses are scoped to their link (address space + segment).
func TestLinkLocalIsScopedToItsLink(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("fe80::1")
	key := func(space SpaceID, link LinkID) AddrKey {
		k, err := ScopeAddr(space, link, ip)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if key("s1", "vlan10") == key("s1", "vlan20") {
		t.Error("the same link-local address on two links has one key")
	}
	if key("s1", "vlan10") == key("s2", "vlan10") {
		t.Error("the same link-local address in two address spaces has one key")
	}
	global := netip.MustParseAddr("2001:db8::1")
	a, _ := ScopeAddr("s1", "vlan10", global)
	b, _ := ScopeAddr("s1", "vlan20", global)
	if a != b {
		t.Error("a global address seen on two links has two keys")
	}
}
