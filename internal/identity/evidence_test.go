package identity_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: DHCPv4 counts for an address the client already uses, except in a RELEASE, or one an
// ACK gives it. DHCPv6 counts for the addresses in a client's own unrelayed Renew or Rebind.
// The cases match TestEventsTellUseFromIntent in the envelope contracts.
func TestDHCPUses(t *testing.T) {
	t.Parallel()
	addrs := func(list ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range list {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	var none netip.Addr
	const discover, offer, request, decline, inform = 1, 2, 3, 4, 8
	for _, tc := range []struct {
		name         string
		typ          identity.DHCPv4Type
		client, your netip.Addr
		want         []netip.Addr
	}{
		{"DISCOVER", discover, none, none, nil},
		{"OFFER", offer, none, addrs(ip1)[0], nil},
		{"REQUEST for an address it doesn't have", request, none, none, nil},
		{"REQUEST to renew or rebind", request, addrs(ip1)[0], none, addrs(ip1)},
		{"ACK", identity.DHCPv4ACK, none, addrs(ip1)[0], addrs(ip1)},
		{"ACK of a renewal", identity.DHCPv4ACK, addrs(ip1)[0], addrs(ip1)[0], addrs(ip1)},
		{"ACK with another address", identity.DHCPv4ACK, addrs(ip1)[0], addrs(ip2)[0], addrs(ip1, ip2)},
		{"RELEASE", identity.DHCPv4Release, addrs(ip1)[0], none, nil},
		{"DECLINE", decline, none, none, nil},
		{"INFORM", inform, addrs(ip1)[0], none, addrs(ip1)},
		{"zeros", identity.DHCPv4ACK, addrs("0.0.0.0")[0], addrs("0.0.0.0")[0], nil},
	} {
		if got := identity.DHCPv4Uses(tc.typ, tc.client, tc.your); !slices.Equal(got, tc.want) {
			t.Errorf("%s shows %v in use, want %v", tc.name, got, tc.want)
		}
	}

	const solicit, request6, reply = 1, 3, 7
	for _, tc := range []struct {
		name    string
		typ     identity.DHCPv6Type
		relayed bool
		want    []netip.Addr
	}{
		{"SOLICIT", solicit, false, nil},
		{"REQUEST", request6, false, nil},
		{"RENEW", identity.DHCPv6Renew, false, addrs(v6a, v6b)},
		{"REBIND", identity.DHCPv6Rebind, false, addrs(v6a, v6b)},
		{"RENEW through a relay", identity.DHCPv6Renew, true, nil},
		{"REPLY", reply, false, nil},
	} {
		if got := identity.DHCPv6Uses(tc.typ, tc.relayed, addrs(v6a, v6b)); !slices.Equal(got, tc.want) {
			t.Errorf("DHCPv6 %s shows %v in use, want %v", tc.name, got, tc.want)
		}
	}
}

// Rule: an ARP probe and a duplicate-address check aren't sightings, and neither is a packet
// that merely has a sender address. They only show that the MAC is there.
func TestWhatIsNotASighting(t *testing.T) {
	t.Parallel()
	for name, o := range map[string]identity.Observation{
		"an ARP probe":              saw(identity.MethodARP, 5, "0.0.0.0", macA),
		"a duplicate-address check": saw(identity.MethodND, 5, "::", macA),
		"an mDNS packet":            saw(identity.MethodMDNS, 5, ip1, macA),
		"a NetBIOS packet":          saw(identity.MethodNetBIOS, 5, ip1, macA),
		"a forwarding table":        saw(identity.MethodSNMPFDB, 5, ip1, macA),
	} {
		l := newLab(t)
		ch := l.apply(o)
		l.want(name+": dropped", ch.Dropped, []identity.Drop(nil))
		l.want(name+": bindings", l.store.AllBindings(), []identity.Binding(nil))
		l.want(name+": the MAC was there", l.device(macA).LastSeen, at(5))
	}
	for _, m := range []identity.Method{
		identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodARP, identity.MethodNeighborTable, identity.MethodDHCP,
	} {
		l := newLab(t)
		l.apply(saw(m, 5, ip1, macA))
		l.want(string(m), l.holder(ip1).MAC, mac(macA))
	}
}
