package query

import (
	"fmt"
	"slices"
)

// An Alternative is one way for a device to match. Everything in it has to hold.
type Alternative struct {
	// Device holds the conditions on the device itself.
	Device []Term
	// Present are objects the device must have. Two of them may turn out to be the same
	// object, if it fits both descriptions.
	Present []*Object
	// Absent are objects the device must not have.
	Absent []*Object
}

// FindsVisitors reports whether it can find visitors, which searches leave out otherwise: it says something about
// them itself, or it asks for a particular device, who may well be one.
func (a *Alternative) FindsVisitors() bool {
	return slices.ContainsFunc(a.Device, func(t Term) bool { return t.Field.Name == "visitor" || t.pinpoints() }) ||
		slices.ContainsFunc(a.Present, func(o *Object) bool { return slices.ContainsFunc(o.Terms, Term.pinpoints) })
}

// An Object describes one thing in a group, such as one service.
type Object struct {
	Group *Group
	// Terms must all hold for the same object.
	Terms []Term
	// Present and Absent are about things inside this object, such as a service's
	// vulnerabilities.
	Present []*Object
	Absent  []*Object
}

// A draft is an object that terms are still being added to. The one without a group stands
// for the device.
type draft struct {
	group   *Group
	terms   []Term
	inside  []*draft
	current map[*Group]*draft
}

func (d *draft) open(g *Group) *draft {
	n := &draft{group: g}
	if d.current == nil {
		d.current = map[*Group]*draft{}
	}
	d.current[g] = n
	d.inside = append(d.inside, n)
	return n
}

// holder returns the current object that objects of group g go into.
func (d *draft) holder(g *Group) *draft {
	if g.Parent == nil {
		return d
	}
	return d.at(g.Parent)
}

// at returns the current object of a group, opening one if there is none.
func (d *draft) at(g *Group) *draft {
	h := d.holder(g)
	if o := h.current[g]; o != nil {
		return o
	}
	return h.open(g)
}

// add puts a term on the object. Comparisons on the same field become one range.
func (d *draft) add(t Term) {
	t.Bounds = tighten(t.Field, t.Bounds)
	if !t.Negated && len(t.Bounds) > 0 {
		for i, o := range d.terms {
			if o.Field == t.Field && !o.Negated && len(o.Bounds) > 0 {
				d.terms[i].Bounds = tighten(t.Field, slices.Concat(o.Bounds, t.Bounds))
				d.terms[i].Default = o.Default && t.Default
				return
			}
		}
	}
	d.terms = append(d.terms, t)
}

// place puts a term on the object that it's about, reading them from left to right.
func (d *draft) place(t Term) {
	f := t.Field
	o := d.at(f.Group)
	// One object can't have two values for this field, so this is about another one.
	if f.Single && !t.Negated && len(t.Values) > 0 && o.hasValue(f) {
		o = d.holder(f.Group).open(f.Group)
	}
	o.add(t)
}

// hasValue reports whether the object is already asked to have some value for a field.
func (d *draft) hasValue(f *Field) bool {
	return slices.ContainsFunc(d.terms, func(t Term) bool {
		return t.Field == f && !t.Negated && len(t.Values) > 0
	})
}

// affirms reports whether anything about the object, or something inside it, isn't negated.
func (d *draft) affirms() bool {
	return slices.ContainsFunc(d.terms, func(t Term) bool { return !t.Negated }) ||
		slices.ContainsFunc(d.inside, (*draft).affirms)
}

// assign works out which object each of an alternative's terms is about, reading them from
// left to right. always lists the fields that apply to every object in their group.
func assign(terms []Term, always []*Field) (Alternative, []Issue) {
	device := &draft{}
	groupwide := map[*Group]Term{}
	var issues []Issue
	var apart []Term
	for _, t := range terms {
		f := t.Field
		switch {
		case t.Apart && f.Group != nil:
			apart = append(apart, t)
		case slices.Contains(always, f):
			if o, ok := groupwide[f.Group]; ok && !o.is(t) {
				issues = append(issues, Issue{CodeNoEffect,
					fmt.Sprintf("%s contradicts %s", t, o),
					fmt.Sprintf("one setting covers every %s the query looks for", f.Group.Name), t.Span})
			}
			groupwide[f.Group] = t
		case f.Group == nil:
			device.add(t)
		default:
			device.place(t)
		}
	}
	a := Alternative{Device: device.terms}
	a.Present, a.Absent = device.settle(groupwide)
	for _, t := range apart {
		a.Absent = append(a.Absent, t.excluded(groupwide)...)
	}
	issues = append(issues, a.contradictions()...)
	for _, f := range always {
		t, ok := groupwide[f.Group]
		if ok && !slices.ContainsFunc(terms, func(o Term) bool { return o.any(func(of *Field) bool { return of != f && of.Group.isIn(f.Group) }) }) {
			issues = append(issues, Issue{CodeNoEffect,
				fmt.Sprintf("%s: only changes what other filters on a %s look at, and there are none", f.Name, f.Group.Name),
				"", t.Span})
		}
	}
	return a, issues
}

// settle turns the drafts inside d into objects that must and must not exist, now that every
// term has found its place.
//
// A negated term says something about its object only if the object is there for another
// reason, and could have had the value. Otherwise it says that no such object exists.
func (d *draft) settle(groupwide map[*Group]Term) (present, absent []*Object) {
	object := func(g *Group, terms ...Term) *Object {
		return &Object{Group: g, Terms: terms}
	}
	finish := func(o *Object) *Object {
		if t, ok := groupwide[o.Group]; ok {
			o.Terms = append(o.Terms, t)
		}
		return o
	}
	for _, in := range d.inside {
		p, ab := in.settle(groupwide)
		if !in.affirms() {
			for _, t := range in.terms {
				absent = append(absent, finish(object(in.group, t.affirmed())))
			}
			for _, x := range ab {
				o := finish(object(in.group))
				o.Present = []*Object{x}
				absent = append(absent, o)
			}
			continue
		}
		o := object(in.group)
		o.Present, o.Absent = p, ab
		for _, t := range in.terms {
			stays, impossible := in.divide(t)
			if stays != nil {
				o.Terms = append(o.Terms, *stays)
			}
			if impossible != nil {
				absent = append(absent, finish(object(in.group, impossible.affirmed())))
			}
		}
		present = append(present, finish(o))
	}
	return present, absent
}

func (t Term) affirmed() Term {
	t.Negated = false
	return t
}

// divide sorts what a negated term excludes into what the object could otherwise have, and
// what its other terms already rule out. Excluding the latter from this object would do
// nothing, so it's about the device's other objects.
func (d *draft) divide(t Term) (stays, impossible *Term) {
	if !t.Negated || !t.Field.Single {
		return &t, nil
	}
	fixed := slices.DeleteFunc(slices.Clone(d.terms), func(o Term) bool {
		return o.Negated || !o.Field.Single || !o.Field.sharesValue(t.Field)
	})
	if len(t.Bounds) > 0 {
		if slices.ContainsFunc(fixed, func(o Term) bool { return !o.allowsRange(t.Bounds) }) {
			return nil, &t
		}
		return &t, nil
	}
	var can, cannot []Value
	for _, v := range t.Values {
		if slices.ContainsFunc(fixed, func(o Term) bool { return !o.allows(t.Field, v) }) {
			cannot = append(cannot, v)
		} else {
			can = append(can, v)
		}
	}
	part := func(vs []Value) *Term {
		if len(vs) == 0 {
			return nil
		}
		p := t
		p.Values = vs
		return &p
	}
	return part(can), part(cannot)
}

// sizes are how many places a bare word looks in: of what services say, and of what the device is called.
type sizes struct{ says, called int }

// clauses estimates how many conditions the index has to check for the alternative.
func (a Alternative) clauses(size sizes) int {
	n := 1
	for _, t := range a.Device {
		n += t.clauses(size)
	}
	for _, o := range slices.Concat(a.Present, a.Absent) {
		n += o.clauses(size)
	}
	return n
}

func (o *Object) clauses(size sizes) int {
	n := 1
	for _, t := range o.Terms {
		n += t.clauses(size)
	}
	for _, in := range slices.Concat(o.Present, o.Absent) {
		n += in.clauses(size)
	}
	return n
}

func (t Term) clauses(size sizes) int {
	n := len(t.Bounds)
	switch t.Field.Type {
	case Words, Text, Everything:
		for _, v := range t.Values {
			n += len(words(v.Str))
		}
		if t.Field.IsFreeText() || t.Field.AnyText {
			n *= size.says
		}
		if t.Field.Type == Everything {
			n *= everythingFields
		}
	case Plain:
		for _, v := range t.Values {
			n += size.called*(2+len(words(v.Str))) + size.says*len(words(v.Str))
		}
	case Part:
		for _, v := range t.Values {
			n += 2 + len(words(v.Str))
		}
	case MAC:
		n++ // for the whole ones together
		for _, v := range t.Values {
			if isMACPart(v) {
				n++
			}
		}
	case Name, Ref, Net:
		n += 2 * len(t.Values)
	case Time:
		n += len(t.Values)
	default:
		n += min(len(t.Values), 1) // a list is one condition
		if t.Field.Named || t.Field.Versions != "" {
			n += len(t.Values) // each can be a pattern of its own
		}
		if t.Field.Dotted {
			for _, v := range t.Values {
				if !v.Quoted {
					n++ // but each of these is a pattern of its own
				}
			}
		}
	}
	return n
}

// everythingFields is about how many places all: looks in.
const everythingFields = 6

// readWords settles what the bare words in an alternative are about.
//
// By itself, a word is about the device: it's called so, or one of its services says it. If the alternative
// describes a service, a word can be a part of that description, so the two have to be looked at apart: "nas port:22" is
// a device called nas that has something on port 22, or something on port 22 that says nas. A word that's excluded
// next to a filter on services is only about the service, unless that's in parentheses.
func (r *Registry) readWords(terms []Term) [][]Term {
	if !slices.ContainsFunc(terms, func(t Term) bool { return !t.Default && !t.Apart && t.Field.Group.isIn(r.says.Group) }) {
		return [][]Term{terms}
	}
	ways := [][]Term{nil}
	add := func(t Term) {
		for i := range ways {
			ways[i] = append(ways[i][:len(ways[i]):len(ways[i])], t)
		}
	}
	for _, t := range terms {
		if t.Field != r.freeText || t.Apart {
			add(t)
			continue
		}
		says := t
		says.Field = r.says
		if t.Negated {
			add(says)
			continue
		}
		called := t
		called.Field = r.called
		before := ways
		ways = nil
		for _, one := range []Term{called, says} {
			for _, w := range before {
				if ways = append(ways, append(w[:len(w):len(w)], one)); len(ways) > MaxAlternatives {
					return ways // too many already
				}
			}
		}
	}
	return ways
}
