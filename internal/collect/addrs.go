package collect

import (
	"iter"
	"net/netip"
	"slices"
)

// An addrSet is a set of addresses, kept as prefixes that don't overlap, in order.
type addrSet []netip.Prefix

// newAddrSet returns the set of every address in any of the prefixes.
func newAddrSet(prefixes ...netip.Prefix) addrSet {
	set := make(addrSet, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			set = append(set, plainPrefix(p))
		}
	}
	// A prefix sorts before the ones inside it, so one look back is enough to drop those.
	slices.SortFunc(set, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	kept := set[:0]
	for _, p := range set {
		if n := len(kept); n > 0 && kept[n-1].Overlaps(p) {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

// plainPrefix returns p with its host bits zero, and an IPv4 prefix in its IPv4 form.
func plainPrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// plainAddr returns a without a zone, and an IPv4 address in its IPv4 form.
func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func (s addrSet) contains(a netip.Addr) bool {
	a = plainAddr(a)
	// The only prefix that can hold a is the last one that starts at or before it.
	i, found := slices.BinarySearchFunc(s, a, func(p netip.Prefix, a netip.Addr) int { return p.Addr().Compare(a) })
	return found || i > 0 && s[i-1].Contains(a)
}

// within returns the part of the set that's inside p.
func (s addrSet) within(p netip.Prefix) addrSet {
	var in addrSet
	for _, q := range s {
		switch {
		case !q.Overlaps(p):
		case q.Bits() < p.Bits():
			return addrSet{p}
		default:
			in = append(in, q)
		}
	}
	return in
}

// hosts goes through the addresses of an IPv4 range that a sweep asks about: all of them
// but the network and broadcast addresses, which /31 and /32 ranges don't have.
func hosts(p netip.Prefix) iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		first, last := p.Masked().Addr(), lastAddr(p)
		if p.Bits() < 31 {
			first, last = first.Next(), last.Prev()
		}
		for a := first; a.Compare(last) <= 0; a = a.Next() {
			if !yield(a) || a == last {
				return
			}
		}
	}
}

// lastAddr returns the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func addrPrefix(a netip.Addr) netip.Prefix {
	a = plainAddr(a)
	return netip.PrefixFrom(a, a.BitLen())
}
