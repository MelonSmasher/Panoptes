package query

import (
	"slices"
	"strings"
	"unicode"
)

// A minus before a filter can be about the service that the rest of the query describes: "port:80 -product:nginx" finds devices
// with something else than nginx on port 80, wherever else they have it. A minus before parentheses never is:
// "-(product:nginx) port:80" finds devices with something on port 80 that have no nginx at all.

// apart excludes what's in parentheses. Of several alternatives, none may be there.
func (p *parser) apart(start int, n *node) *node {
	if n == nil || len(p.errors) > 0 {
		return nil
	}
	if n.alternatives() > MaxAlternatives {
		p.fail(CodeTooComplex, start, p.pos, "", "The ORs in these parentheses multiply out to more than %d alternatives", MaxAlternatives)
		return nil
	}
	var none []*node
	for _, terms := range n.expand() {
		t, ok := p.without(terms)
		if !ok {
			return nil
		}
		t.Span = Span{start, p.pos}
		none = append(none, &node{term: t})
	}
	return join(and, none...)
}

// without makes one term of those that nothing may be all of.
func (p *parser) without(terms []Term) (Term, bool) {
	always := p.reg.AlwaysFields(p.phase)
	if len(terms) == 1 {
		t := terms[0]
		if t.Negated {
			p.fail(CodeNegatedGroup, t.Span.Start, t.Span.End, "leave out both of them", "A minus before the parentheses and another one inside cancel each other out")
			return Term{}, false
		}
		t.Negated = true
		// Something about the device itself, or about every service, is the same with and without parentheses.
		t.Apart = t.Field == p.reg.freeText || t.Field.Group != nil && !slices.Contains(always, t.Field)
		return t, true
	}
	start, end := terms[0].Span.Start, terms[0].Span.End
	one := true
	terms = slices.Clone(terms)
	for i, t := range terms {
		start, end = min(start, t.Span.Start), max(end, t.Span.End)
		if t.Field == p.reg.freeText {
			t.Field = p.reg.says // next to a filter on services, it's what that one says
			terms[i] = t
		}
		one = one && t.Field.Group != nil && !t.Apart && !slices.Contains(always, t.Field)
	}
	words := !slices.ContainsFunc(terms, func(t Term) bool { return t.Field != p.reg.says })
	if one && !words {
		present, absent := describeOne(terms, nil)
		one = len(present) == 1 && len(absent) == 0
	}
	if !one || words {
		p.fail(CodeNegatedGroup, start, end, "give each of them a minus and parentheses of its own",
			"A minus before parentheses excludes one thing, such as a service, and these filters aren't about the same one")
		return Term{}, false
	}
	first := slices.IndexFunc(terms, func(t Term) bool { return !t.Negated && t.Field != p.reg.says })
	if first < 0 {
		first = slices.IndexFunc(terms, func(t Term) bool { return !t.Negated })
	}
	t := terms[first]
	t.Negated, t.Apart, t.With = true, true, slices.Delete(terms, first, first+1)
	return t, true
}

// describeOne works out what terms on a group describe by themselves.
func describeOne(terms []Term, groupwide map[*Group]Term) (present, absent []*Object) {
	d := &draft{}
	for _, t := range terms {
		d.place(t)
	}
	return d.settle(groupwide)
}

// excluded is what the device must not have, for a term that's apart.
func (t Term) excluded(groupwide map[*Group]Term) []*Object {
	one := t.affirmed()
	one.Apart, one.With = false, nil
	present, _ := describeOne(append([]Term{one}, t.With...), groupwide)
	return present
}

// any reports whether the term, or one that's excluded with it, has a field like that.
func (t Term) any(is func(*Field) bool) bool {
	return is(t.Field) || slices.ContainsFunc(t.With, func(w Term) bool { return is(w.Field) })
}

// ToNarrow returns a query that finds the same as this one, and that goes on leaving out the same whatever is added to it.
//
// By itself, "-product:nginx" is about the whole device. With "port:80" added, it would only be about what's on port 80, and
// find devices that weren't there before. So it's written as "-(product:nginx)".
func (q *Query) ToNarrow() string {
	p := &parser{text: q.Text, reg: q.Registry, phase: q.Phase}
	tree := p.parse()
	if len(p.errors) > 0 || tree.alternatives() > MaxAlternatives {
		return q.Text
	}
	texts := []string{q.toNarrow(tree, nil), q.Text}
	if host := q.Registry.Lookup("http.host"); q.Sites && host != nil && host.Phase <= q.Phase {
		texts = append([]string{q.toNarrow(tree, host)}, texts...)
	}
	for _, text := range texts {
		if Parse(text, Options{Registry: q.Registry, Phase: q.Phase}).Err() == nil { // or else it's too long, written like that
			return text
		}
	}
	return q.Text
}

// toNarrow is ToNarrow for a tree. If a word that's left out is only about services by now, it doesn't look among the names of sites any
// more, as it does for whoever types it. So they're left out by themselves if host is their field.
func (q *Query) toNarrow(tree *node, host *Field) string {
	sites := func(was, now Term) (Term, bool) {
		if host == nil || was.Field != q.Registry.freeText || now.Field == was.Field || strings.ContainsFunc(was.Values[0].Str, unicode.IsSpace) {
			return Term{}, false
		}
		now.Field = host
		return now, true
	}
	same := true // whether each term is the same thing in all alternatives
	became := map[Span]Term{}
	var ways []*node
	for _, terms := range tree.expand() {
		now := q.Registry.apart(terms, q.Registry.AlwaysFields(q.Phase))
		var all []Term
		for i, t := range now {
			all = append(all, t)
			if terms[i].Apart {
				continue
			}
			if before, ok := became[t.Span]; ok && !before.is(t) {
				same = false
			}
			became[t.Span] = t
			if one, ok := sites(terms[i], t); ok {
				all = append(all, one)
			}
		}
		ways = append(ways, allOf(all))
	}
	if !same {
		return join(or, ways...).String()
	}
	// Whatever else is in it stays as it was typed.
	var edits []edit
	for _, t := range tree.leaves() {
		now, ok := became[t.Span]
		if !ok || t.Apart || t.is(now) {
			continue
		}
		text := now.String()
		if one, ok := sites(t, now); ok {
			text += " " + one.String()
		}
		edits = append(edits, edit{t.Span, text})
	}
	return rewrite(q.Text, edits)
}

// apart sets the terms of an alternative apart that are about the whole device now, but wouldn't be with others added.
func (r *Registry) apart(terms []Term, always []*Field) []Term {
	root := func(t Term) *Group {
		if t.Field == r.freeText {
			return r.says.Group
		}
		g := t.Field.Group
		for g != nil && g.Parent != nil {
			g = g.Parent
		}
		return g
	}
	about := func(is func(Term) bool) bool {
		return slices.ContainsFunc(terms, func(t Term) bool { return !t.Apart && !slices.Contains(always, t.Field) && is(t) })
	}
	services := about(func(t Term) bool { return t.Field.Group.isIn(r.says.Group) })
	// With a service filter, a bare word can describe a service too. For example,
	// "openssh -port:22" can match OpenSSH on 2222 even if another service is on 22.
	positive := func(g *Group) bool {
		return about(func(o Term) bool { return !o.Negated && (services || o.Field != r.freeText) && root(o) == g })
	}
	out := slices.Clone(terms)
	for i, t := range out {
		g := root(t)
		if !t.Negated || t.Apart || g == nil || slices.Contains(always, t.Field) || positive(g) {
			continue
		}
		if t.Field == r.freeText && services {
			f := r.Lookup("service.text") // next to "-port:22", it's only about services already
			if f == nil {
				continue
			}
			t.Field = f
		}
		t.Apart = true
		out[i] = t
	}
	return out
}
