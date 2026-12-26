package home

import (
	"net/netip"
	"slices"

	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// few is how many members are asked, unless that isn't enough.
const few = enough

// questions are whom to ask on an interface: the routers first, whoever that is now, the named gateways, and these members, or all of them if
// who is nil. If they're asked alone, nobody else hears it. Whoever was found at another address is asked there too.
func questions(networks []Known, routers []netip.Addr, who []identity.MAC, moved map[identity.MAC]netip.Addr, alone bool) (out []collect.Neighbor) {
	add := func(n collect.Neighbor) {
		at := []netip.Addr{n.IP}
		if ip, ok := moved[n.MAC]; ok {
			if at = append(at, ip); alone {
				at = at[1:]
			}
		}
		if !alone {
			n.MAC = identity.MAC{}
		}
		for _, n.IP = range at {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	for _, r := range routers {
		out = append(out, collect.Neighbor{IP: r})
	}
	for _, n := range networks {
		for _, g := range n.Gateways {
			add(g)
		}
		for _, m := range n.Members {
			if who == nil || slices.Contains(who, m.MAC) {
				add(m)
			}
		}
	}
	return out
}

// some are the first members of each network.
func some(networks []Known) (out []identity.MAC) {
	for _, n := range networks {
		for _, m := range n.Members[:min(len(n.Members), few)] {
			out = append(out, m.MAC)
		}
	}
	return out
}

// shared is whether a MAC address says nothing about which network it is, whatever the server says: everybody has the same for a virtual router,
// and for containers and the like.
func shared(m identity.MAC) bool {
	_, virtual := identity.ParseVirtualGateway(m)
	return virtual || m.IsZero() || m[0]&1 != 0 || slices.ContainsFunc(identity.BuiltInConventions(), func(b identity.BuiltIn) bool { return b.Prefix.Contains(m) })
}

// answers are everybody who has answered.
type answers struct{ all []collect.Neighbor }

func (r *answers) add(more []collect.Neighbor) {
	for _, n := range more {
		if !slices.Contains(r.all, n) {
			r.all = append(r.all, n)
		}
	}
}

func (r *answers) has(m identity.MAC) bool {
	return slices.ContainsFunc(r.all, func(n collect.Neighbor) bool { return n.MAC == m })
}

// here are the members of a network that have answered, each once, however many addresses it has.
func (r *answers) here(n Known) (out []identity.MAC) {
	for _, m := range n.Members {
		if r.has(m.MAC) && !slices.Contains(out, m.MAC) {
			out = append(out, m.MAC)
		}
	}
	return out
}

// own is whether it's one of these networks. They're all on one interface, so one is enough.
func (r *answers) own(networks []Known) bool {
	return slices.ContainsFunc(networks, func(n Known) bool {
		return !n.UnknownYet && (slices.ContainsFunc(n.Gateways, func(g collect.Neighbor) bool { return r.has(g.MAC) }) || len(r.here(n)) >= enough)
	})
}

// others is whether somebody is there who isn't known. A virtual router can be the eye's own, which its config doesn't name.
func (r *answers) others(networks []Known) bool {
	return slices.ContainsFunc(r.all, func(a collect.Neighbor) bool {
		return !shared(a.MAC) && !slices.ContainsFunc(networks, func(n Known) bool {
			is := func(o collect.Neighbor) bool { return o.MAC == a.MAC }
			return slices.ContainsFunc(n.Gateways, is) || slices.ContainsFunc(n.Members, is)
		})
	})
}

func (r *answers) members(networks []Known) (most int) {
	for _, n := range networks {
		most = max(most, len(r.here(n)))
	}
	return most
}

// gateways are the named ones that have answered.
func (r *answers) gateways(networks []Known) (out []identity.MAC) {
	for _, n := range networks {
		for _, g := range n.Gateways {
			if r.has(g.MAC) && !slices.Contains(out, g.MAC) {
				out = append(out, g.MAC)
			}
		}
	}
	return out
}

// answering are the networks with only those of their gateways. An old one that's kept can be gone for good, and each question to it takes over
// a second, while all who read wait.
func answering(networks []Known, gates []identity.MAC) (out []Known) {
	for _, n := range networks {
		n.Gateways = slices.DeleteFunc(slices.Clone(n.Gateways), func(g collect.Neighbor) bool { return !slices.Contains(gates, g.MAC) })
		out = append(out, n)
	}
	return out
}

// who are some members to ask the next time.
func (r *answers) who(networks []Known) (out []identity.MAC) {
	for _, n := range networks {
		here := r.here(n)
		out = append(out, here[:min(len(here), few)]...)
	}
	return out
}
