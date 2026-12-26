package query

import (
	"slices"
	"strings"
)

// Narrow limits a query without errors to devices with one of the values that it has already asked
// for, or any other. term is a single one, such as "port:80", written as a query has it.
//
// Adding it at the end isn't always enough. A service only has one port, so in "port:80,443
// product:nginx port:80" the second port starts another service, and nginx can be on 443. If the
// query lists the value for such a field, the term takes the place of the list. In a query with
// alternatives, that happens in each one that has it.
func (q *Query) Narrow(term string) string {
	added := term
	if text := strings.TrimSpace(q.Text); text != "" {
		added = text + " " + term
	}
	read := func(text string) *node {
		p := &parser{text: text, reg: q.Registry, phase: q.Phase}
		if tree := p.parse(); len(p.errors) == 0 {
			return tree
		}
		return nil
	}
	one, tree := read(term), read(q.Text)
	if one == nil || tree == nil || one.op != leaf {
		return added
	}
	t := one.term
	if t.Field.Group != nil {
		// What's left out has to stay left out, on the whole device.
		if text := q.ToNarrow(); text != q.Text {
			added, tree = strings.TrimSpace(text)+" "+term, read(text)
		}
	}
	if t.Field.Group == nil || !t.Field.Single || t.Negated || len(t.Values) != 1 {
		return added // it's about the device, or about the service that's being described
	}
	// has is whether a term says as much as the new one, or more: every service that it finds has the value.
	has := func(o Term) bool {
		return len(o.Values) == 1 && implies(o.Field, o.Values[0], t.Field, t.Values[0])
	}
	asks := func(o Term) bool {
		return o.Field == t.Field && !o.Negated && len(o.Values) > 0 && o.allows(t.Field, t.Values[0])
	}
	var ways []*node
	found, changed := false, false
	for _, terms := range tree.expand() {
		if slices.ContainsFunc(terms, func(o Term) bool { return asks(o) && has(o) }) {
			ways, found = append(ways, allOf(terms)), true // it has to have the value already
			continue
		}
		changed = true
		if !slices.ContainsFunc(terms, asks) {
			ways = append(ways, allOf(append(slices.Clone(terms), t)))
			continue
		}
		found = true
		for i, o := range terms {
			if asks(o) {
				way := slices.Clone(terms)
				way[i] = t
				ways = append(ways, allOf(way))
			}
		}
	}
	switch {
	case !found:
		return added
	case !changed:
		return q.Text
	}
	text := join(or, ways...).String()
	if Parse(text, Options{Registry: q.Registry, Phase: q.Phase}).Err() != nil {
		return added // written like that, it's too long
	}
	return text
}

func allOf(terms []Term) *node {
	kids := make([]*node, len(terms))
	for i, t := range terms {
		kids[i] = &node{term: t}
	}
	return join(and, kids...)
}
