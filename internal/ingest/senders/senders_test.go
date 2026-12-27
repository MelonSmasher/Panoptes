package senders

import (
	"net/netip"
	"testing"
)

func TestSameName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		typed, name string
		want        bool
	}{
		{"dhcp-02", "DHCP-02", true}, {" dhcp-02 ", "dhcp-02.example.com", true}, {"dhcp-02.example.com", "dhcp-02", true}, {"dhcp-02.example.com.", "dhcp-02.Example.com", true},
		{"dhcp-02.example.com", "dhcp-02.example.net", false}, {"dhcp-02", "dhcp-021", false}, {"dhcp", "dhcp-02", false}, {"", "", false}, {"DHCP East", "east", false}, {"DHCP East", "dhcp east", true},
	} {
		if got := sameName(c.typed, c.name); got != c.want {
			t.Errorf("%q and %q: %v", c.typed, c.name, got)
		}
	}
}

// A server that an eye hears is one that sends lists only if they come from its address, and not from somebody who passes them on.
func TestWhoSendsFromAnAddress(t *testing.T) {
	t.Parallel()
	ip, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for why, want := range map[Why]bool{"": true, Nobody: true, Later: false, Several: false, Proxy: false, PassesOn: false, Shared: false} {
		s := Server{Why: why, From: ip}
		if s.SendsFrom(ip) != want || s.SendsFrom(other) {
			t.Errorf("%q: %t", why, !want)
		}
	}
	if s := (Server{Why: NotYet}); s.SendsFrom(netip.Addr{}) {
		t.Error("nobody has sent anything yet")
	}
	for space, want := range map[string]bool{"": true, "lan": true, "lab": false} {
		if s := (Server{Space: space}); s.InSpace("lan") != want {
			t.Errorf("a server in %q", space)
		}
	}
}
