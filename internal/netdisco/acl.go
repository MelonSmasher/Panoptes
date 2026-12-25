package netdisco

import (
	"net/netip"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// acl is one of NetDisco's access control lists. A device matches it if it matches one of the rules,
// or all of them after op:and.
type acl struct {
	rules []rule
	all   bool
}

// rule is one entry. It's a network, a range of addresses or a group. NetDisco has others, such as
// patterns for names and models. Those can't be told here, and have none of these.
type rule struct {
	not         bool
	network     netip.Prefix
	first, last netip.Addr
	group       string
}

func (r *reader) acl(n *yaml.Node) acl {
	var out acl
	for _, item := range r.list(n) {
		text, ok := r.text(item)
		switch {
		case ok && text == "" && item.ShortTag() == "!!null":
		case !ok || text == "":
			out.rules = append(out.rules, rule{})
		case text == "op:and":
			out.all = true
		default:
			out.rules = append(out.rules, parseRule(text))
		}
	}
	return out
}

func parseRule(text string) rule {
	var out rule
	text, out.not = strings.CutPrefix(text, "!")
	if group, ok := strings.CutPrefix(text, "group:"); ok {
		out.group = group
		return out
	}
	if a, err := netip.ParseAddr(text); err == nil && a.Zone() == "" {
		a = a.Unmap()
		out.network = netip.PrefixFrom(a, a.BitLen())
		return out
	}
	if p, err := netip.ParsePrefix(text); err == nil && !p.Addr().Is4In6() {
		out.network = p.Masked()
		return out
	}
	// A range in the last part of an address: 192.0.2.1-10, or 2001:db8::1-ff.
	first, last, ok := strings.Cut(text, "-")
	a, err := netip.ParseAddr(first)
	if !ok || err != nil || a.Zone() != "" || a.Is4In6() {
		return out
	}
	raw := a.AsSlice()
	if a.Is4() {
		to, err := strconv.ParseUint(last, 10, 8)
		if err != nil {
			return out
		}
		raw[3] = byte(to)
	} else {
		to, err := strconv.ParseUint(last, 16, 16)
		if err != nil {
			return out
		}
		raw[14], raw[15] = byte(to>>8), byte(to) //nolint:gosec // it's 16 bits
	}
	out.first = a
	out.last, _ = netip.AddrFromSlice(raw)
	return out
}

// verdict is whether a device matches a list.
type verdict int

const (
	no verdict = iota
	maybe
	yes
)

const (
	// maxSteps is how many rules are looked at for all devices together. After that, nothing is certain.
	maxSteps = 50_000_000
	// maxOwnSteps is how many are looked at for a device whose credential the list says. It doesn't share the
	// others: whoever makes the list could use them up with other devices, so that no rule counts any more.
	maxOwnSteps = 100_000
)

// matcher finds out whether an address matches lists, for one device.
type matcher struct {
	address netip.Addr
	groups  map[string]acl
	known   map[string]verdict // groups that have been looked at
	steps   *int               // left
}

// matches is no for an empty list. Like the other verdicts, yes and no are only for what's certain
// to be so in NetDisco.
func (m *matcher) matches(list acl) verdict {
	out := no
	if list.all {
		out = yes
	}
	for _, r := range list.rules {
		if *m.steps--; *m.steps <= 0 {
			return maybe
		}
		switch v := m.rule(r, list.all); {
		case list.all:
			out = min(out, v)
		default:
			out = max(out, v)
		}
		if list.all && out == no || !list.all && out == yes {
			break
		}
	}
	return out
}

// allowed is whether a pair of lists lets a device through. An empty one for only lets in all.
func (m *matcher) allowed(only, not acl) verdict {
	in := yes
	if len(only.rules) > 0 || only.all {
		in = m.matches(only)
	}
	return min(in, yes-m.matches(not))
}

func (m *matcher) rule(r rule, all bool) verdict {
	v := maybe
	switch isRange := r.first.IsValid(); {
	case r.group != "":
		v = m.group(r.group)
	case r.network.IsValid() || isRange:
		if (r.network.Addr().Is4() || r.first.Is4()) != m.address.Is4() {
			if all {
				return maybe // NetDisco compares them then, and what comes of it depends on the rule
			}
			return no // it's skipped, whether or not it's the other way around
		}
		v = no
		if r.network.Contains(m.address) || isRange && r.first.Compare(m.address) <= 0 && m.address.Compare(r.last) <= 0 {
			v = yes
		}
		if v == yes && isRange && r.not && r.first != r.last {
			return maybe // NetDisco's code lets it match, and its documentation says that it doesn't
		}
	}
	if r.not {
		return yes - v
	}
	return v
}

func (m *matcher) group(name string) verdict {
	if v, ok := m.known[name]; ok {
		return v
	}
	m.known[name] = maybe // a group that refers to itself
	list, ok := m.groups[name]
	v := no
	switch {
	case ok:
		v = m.matches(list)
	case name == "__ANY__":
		v = yes
	case name == "__LOOPBACK_ADDRESSES__":
		if m.address.IsLoopback() {
			v = yes
		}
	case name == "__LOCAL_ADDRESSES__":
		if m.address.IsLinkLocalUnicast() {
			v = yes
		}
	case strings.HasPrefix(name, "__"):
		v = maybe // another one of NetDisco's own
	}
	m.known[name] = v
	return v
}
