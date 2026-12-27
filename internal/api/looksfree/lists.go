package looksfree

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// What DHCP servers give out, by the lists that they send themselves. There's one rule:
//
// An address looks free by these lists only if every DHCP server that's known for its network has said everything about that network,
// completely and within the hour. Whatever is missing, half, old or contradictory means that it doesn't look free.

const (
	// ListFresh is how long it counts what a server has said. After that, the page also says how old it is: see DhcpFill.tsx.
	ListFresh = time.Hour
	// ahead is how far in the future it can be. More than that is from a clock that has been set back since.
	ahead = 5 * time.Minute
)

// Span is some addresses in a row.
type Span struct{ First, Last netip.Addr }

// Scope is what a server has said about a network.
type Scope struct {
	// Server is its ID, and Name what people call it.
	Server, Name string
	Net          netip.Prefix
	// Said is when it last said all of the rest together. Zero: it never has, or only a part of it, or something has changed since.
	Said time.Time
	// Off says that it gives out nothing there, and Shared that another server shares the network with it.
	Off, Shared bool
	// All is from its first address to its last. It gives out these without Excluded. Kept is what it sets aside for somebody, wherever that is.
	// If it doesn't say what it leaves out, that's nothing.
	All      Span
	Excluded []Span
	Kept     []netip.Addr
}

// Heard is a sign that a DHCP server gives out addresses in a network, from elsewhere than its own word about that network: an eye has heard it,
// or it has leases there.
type Heard struct {
	Net netip.Prefix
	// Server is its ID, if it's one that sends lists, and Name what to call it.
	Server, Name string
	At           time.Time
}

// Server is one whose list counts.
type Server struct{ ID, Name string }

// List is what all servers of a network say together.
type List struct {
	Net netip.Prefix
	// Spans are what one of Servers can give out, in order.
	Spans   []Span
	Servers []Server
	// Others are known to give out addresses there too, and haven't said everything about it within the hour. "" is one that nobody can name.
	Others []string
}

// Lists works out what the servers say, by network. now is the time to go by.
func Lists(scopes []Scope, heard []Heard, now time.Time) []List {
	fresh := func(s Scope) bool { return s.Said.After(now.Add(-ListFresh)) && !s.Said.After(now.Add(ahead)) }
	// Whoever is heard is only excused for the networks about which it has said everything itself. If it said that it gives out nothing there, it
	// can't have been heard since.
	excused := func(h Heard, net netip.Prefix) bool {
		return slices.ContainsFunc(scopes, func(s Scope) bool {
			return s.Server == h.Server && fresh(s) && s.Net.Bits() <= net.Bits() && s.Net.Contains(net.Addr()) && (!s.Off || h.At.Before(s.Said))
		})
	}
	by := map[netip.Prefix][]Scope{}
	for _, s := range scopes {
		by[s.Net] = append(by[s.Net], s)
	}
	var out []List
	for net, all := range by {
		l := List{Net: net}
		slices.SortFunc(all, func(a, b Scope) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Server, b.Server)) })
		shared := false
		for _, s := range all {
			switch {
			case !fresh(s):
				l.Others = append(l.Others, s.Name) // also if the last that it said is that it gives out nothing
			case !s.Off:
				shared = shared || s.Shared
				l.Servers, l.Spans = append(l.Servers, Server{s.Server, s.Name}), append(l.Spans, s.given()...)
			}
		}
		if len(l.Servers)+len(l.Others) == 0 {
			continue // it's switched off everywhere, and that says nothing
		}
		for _, h := range heard {
			if h.Net.Overlaps(net) && !slices.Contains(l.Others, h.Name) && !excused(h, net) {
				l.Others = append(l.Others, h.Name)
			}
		}
		if shared && len(l.Servers)+len(l.Others) < 2 {
			l.Others = append(l.Others, "")
		}
		l.Spans = Joined(l.Spans)
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b List) int { return a.Net.Compare(b.Net) })
	return out
}

// Gives is whether one of the servers can give out an address.
func (l *List) Gives(ip netip.Addr) bool {
	_, in := slices.BinarySearchFunc(l.Spans, ip, func(s Span, ip netip.Addr) int {
		switch {
		case s.Last.Less(ip):
			return -1
		case ip.Less(s.First):
			return 1
		}
		return 0
	})
	return in
}

// Within returns the addresses that can be given out in a part of the network.
func (l *List) Within(p netip.Prefix) (out []Span) {
	first, last := p.Masked().Addr(), lastOf(p)
	for _, s := range l.Spans {
		if s.First.Less(first) {
			s.First = first
		}
		if last.Less(s.Last) {
			s.Last = last
		}
		if s.First.Compare(s.Last) <= 0 {
			out = append(out, s)
		}
	}
	return out
}

// listed is what an address still lacks once the servers' own lists count, because nobody's word does for the reason why. What a server has
// said lately never makes up for what another one hasn't, whichever of them has the smaller network.
func (r *Range) listed(ip netip.Addr, why Lack) Lack {
	fresh, others := false, false
	for i := range r.Lists {
		if l := &r.Lists[i]; l.Net.Contains(ip) {
			fresh, others = fresh || len(l.Servers) > 0, others || len(l.Others) > 0
		}
	}
	switch {
	case fresh && others:
		return DHCPOther
	case others:
		return DHCPOutdated
	case fresh:
		return ""
	}
	return why
}

// given returns what the server gives out.
func (s Scope) given() []Span {
	out := []Span{s.All}
	for _, x := range s.Excluded {
		var rest []Span
		for _, o := range out {
			if x.Last.Less(o.First) || o.Last.Less(x.First) {
				rest = append(rest, o)
				continue
			}
			if o.First.Less(x.First) {
				rest = append(rest, Span{o.First, x.First.Prev()})
			}
			if x.Last.Less(o.Last) {
				rest = append(rest, Span{x.Last.Next(), o.Last})
			}
		}
		out = rest
	}
	for _, ip := range s.Kept {
		out = append(out, Span{ip, ip})
	}
	return out
}

// Joined puts spans in order, and makes one of those that overlap or follow each other.
func Joined(list []Span) []Span {
	list = slices.Clone(list)
	slices.SortFunc(list, func(a, b Span) int { return cmp.Or(a.First.Compare(b.First), a.Last.Compare(b.Last)) })
	out := list[:0]
	for _, s := range list {
		if n := len(out); n > 0 && number(s.First) <= number(out[n-1].Last)+1 {
			if out[n-1].Last.Less(s.Last) {
				out[n-1].Last = s.Last
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// number is an IPv4 address as a number, with room for the one after the last.
func number(ip netip.Addr) uint64 {
	raw := ip.As4()
	return uint64(binary.BigEndian.Uint32(raw[:]))
}

func lastOf(p netip.Prefix) netip.Addr {
	raw := p.Masked().Addr().As4()
	n := binary.BigEndian.Uint32(raw[:]) | uint32(1<<(32-p.Bits())-1) //nolint:gosec // it's IPv4
	binary.BigEndian.PutUint32(raw[:], n)
	return netip.AddrFrom4(raw)
}
