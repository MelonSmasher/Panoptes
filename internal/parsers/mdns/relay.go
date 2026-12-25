package mdns

import (
	"net/netip"
	"slices"
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Host is a host's name, and addresses that a message gives it.
type Host struct {
	// Name is as it was sent: `printer-1.local.`
	Name string
	// Addrs are in order, without repeats, and never empty. A link-local address has no zone.
	Addrs []netip.Addr
}

// Hosts returns the hosts that a message gives addresses to, in the order of their names. A
// name belongs to whoever holds the addresses, and never to whoever sent the message. An
// address with a goodbye isn't included.
func Hosts(m *envelopev1.MdnsMessage) []Host {
	hosts := map[string]*Host{}
	for _, r := range Claims(m) {
		a, ok := netip.AddrFromSlice(r.GetIp())
		if !ok || r.GetTtlSeconds() == 0 {
			continue
		}
		key := Key(r.GetName())
		if hosts[key] == nil {
			hosts[key] = &Host{Name: r.GetName()}
		}
		hosts[key].Addrs = append(hosts[key].Addrs, a)
	}
	all := make([]Host, 0, len(hosts))
	for _, h := range hosts {
		h.Addrs = sortAddrs(h.Addrs)
		all = append(all, *h)
	}
	slices.SortFunc(all, func(a, b Host) int { return strings.Compare(Key(a.Name), Key(b.Name)) })
	return all
}

// Relayed returns the hosts in a message that aren't its sender: the evidence that the sender
// is a reflector, which repeats what it hears in other networks. An empty result isn't
// evidence of the opposite, because a reflector has records of its own too.
//
// The sender is known by the packet's source address. own says which other addresses are
// known to be the sender's, such as those bound to the same MAC address or device. It can be
// nil.
//
// A host can have many addresses, and doesn't always send all of them. So a host counts as
// another one only if none of its addresses is the sender's, and it has one that can be
// compared with the source. That's an address of the same kind, where the kind is one that a
// host normally has a single address of on a link: IPv4, or link-local IPv6. A source with a
// global IPv6 address says nothing on its own, because hosts change theirs all the time.
func Relayed(source netip.Addr, own func(netip.Addr) bool, m *envelopev1.MdnsMessage) []Host {
	source = source.Unmap().WithZone("")
	kind := kindOf(source)
	if kind == incomparable {
		return nil
	}
	return slices.DeleteFunc(Hosts(m), func(h Host) bool {
		sameKind := false
		for _, a := range h.Addrs {
			if a == source || own != nil && own(a) {
				return true
			}
			sameKind = sameKind || kindOf(a) == kind
		}
		return !sameKind
	})
}

type addrKind int

const (
	incomparable addrKind = iota
	ipv4
	linkLocal6
)

func kindOf(a netip.Addr) addrKind {
	switch {
	case !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast():
		return incomparable
	case a.Is4() && !a.IsLinkLocalUnicast():
		return ipv4
	case a.Is6() && a.IsLinkLocalUnicast():
		return linkLocal6
	}
	return incomparable
}
