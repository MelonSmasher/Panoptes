package query

import "slices"

// alternatives counts the alternatives the tree expands to. It stops counting once there
// are too many, so it can't overflow.
func (n *node) alternatives() int {
	total := 1
	switch n.op {
	case or:
		total = 0
		for _, k := range n.kids {
			total = min(total+k.alternatives(), MaxAlternatives+1)
		}
	case and:
		for _, k := range n.kids {
			total = min(total*k.alternatives(), MaxAlternatives+1)
		}
	}
	return total
}

// instances counts the terms in all of the alternatives together. The tree must not have too
// many alternatives.
func (n *node) instances() int {
	if n.op == leaf {
		return 1 + len(n.term.With)
	}
	total, all := 0, n.alternatives()
	for _, k := range n.kids {
		if n.op == or {
			total += k.instances()
		} else { // each of k's alternatives is combined with all of its siblings'
			total += k.instances() * all / k.alternatives()
		}
	}
	return total
}

// expand lists the tree's alternatives. Each is a list of terms that must all hold, in the
// order they were written.
func (n *node) expand() [][]Term {
	switch n.op {
	case leaf:
		return [][]Term{{n.term}}
	case or:
		var out [][]Term
		for _, k := range n.kids {
			out = append(out, k.expand()...)
		}
		return out
	default:
		out := [][]Term{nil}
		for _, k := range n.kids {
			var next [][]Term
			for _, before := range out {
				for _, after := range k.expand() {
					next = append(next, append(before[:len(before):len(before)], after...))
				}
			}
			out = next
		}
		return out
	}
}

// split divides a tree's alternatives into those with a term that matches and those
// without, keeping the order of the terms in each. Either tree is nil if it has none.
func (n *node) split(matches func(Term) bool) (with, without *node) {
	switch n.op {
	case leaf:
		if matches(n.term) {
			return n, nil
		}
		return nil, n
	case or:
		var w, wo []*node
		for _, k := range n.kids {
			kw, kwo := k.split(matches)
			w, wo = append(w, kw), append(wo, kwo)
		}
		return anyOf(w...), anyOf(wo...)
	default:
		// An alternative has a match if some part of it does. Sorting them by which part
		// is the first to match counts each one once.
		var w, before []*node
		for i, k := range n.kids {
			kw, kwo := k.split(matches)
			if kw != nil {
				parts := append(before[:i:i], kw)
				w = append(w, join(and, append(parts, n.kids[i+1:]...)...))
			}
			if kwo == nil {
				return anyOf(w...), nil
			}
			before = append(before, kwo)
		}
		return anyOf(w...), join(and, before...)
	}
}

// anyOf joins the trees that aren't nil with "or", or returns nil if they all are.
func anyOf(trees ...*node) *node {
	n := join(or, trees...)
	if n.op == or && len(n.kids) == 0 {
		return nil
	}
	return n
}

// addAlways gives a field that applies to a whole group its default value, in every
// alternative that has something on the group and doesn't set the field.
func addAlways(tree *node, f *Field) *node {
	set, unset := tree.split(func(t Term) bool { return t.Field == f })
	if unset == nil {
		return tree
	}
	needs, rest := unset.split(func(t Term) bool { return t.any(func(o *Field) bool { return o.Group.isIn(f.Group) }) })
	if needs == nil {
		return tree
	}
	v, err := parseValue(f, f.Always)
	if err != nil {
		panic("query: " + err.Error()) // a mistake in the registry
	}
	d := &node{term: Term{Field: f, Values: []Value{v}, Default: true}}
	return anyOf(set, join(and, needs, d), rest)
}

// pinpoints reports whether the term picks out particular devices.
func (t Term) pinpoints() bool {
	return t.Field.Pinpoints && !t.Negated && len(t.Values) > 0 && (t.Field.Type != MAC || !slices.ContainsFunc(t.Values, isMACPart))
}

// addWindow limits every alternative to recently seen devices, unless it says how recent they
// should be or asks for a particular one. A list, as in "ip:192.0.2.1,192.0.2.2", asks for
// particular ones too.
func (q *Query) addWindow(tree *node, days int) *node {
	f := q.Registry.Lookup("last_seen")
	if days <= 0 || f == nil {
		return tree
	}
	free, limited := tree.split(func(t Term) bool {
		return t.Field.AnyAge || t.pinpoints()
	})
	if limited == nil {
		return tree
	}
	age := Moment{Age: int64(min(days, maxAgeDays)), Unit: 'd'}
	d := &node{term: Term{Field: f, Bounds: []Bound{{Less, Value{Time: age}}}, Default: true}}
	return anyOf(free, join(and, limited, d))
}
