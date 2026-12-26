package query

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// This file reasons about what values fit a term, to tell when terms rule each other out.

// num is a Value of an Int or Float field as a number. Both kinds fit exactly.
func num(f *Field, v Value) float64 {
	if f.Type == Int {
		return float64(v.Int)
	}
	return v.Float
}

// tighten reduces comparisons on numbers to at most one lower and one upper bound. Times are
// left alone, because how an age compares with a date depends on when the query runs.
func tighten(f *Field, bounds []Bound) []Bound {
	if f.Type != Int && f.Type != Float {
		var out []Bound
		for _, b := range bounds {
			out = addUnique(out, b)
		}
		return out
	}
	var lower, upper *Bound
	for i := range bounds {
		b := &bounds[i]
		x := num(f, b.Value)
		switch b.Op {
		case Greater, GreaterEqual:
			if lower == nil || x > num(f, lower.Value) || x == num(f, lower.Value) && b.Op == Greater {
				lower = b
			}
		default:
			if upper == nil || x < num(f, upper.Value) || x == num(f, upper.Value) && b.Op == Less {
				upper = b
			}
		}
	}
	var out []Bound
	for _, b := range []*Bound{lower, upper} {
		if b != nil {
			out = append(out, *b)
		}
	}
	return out
}

// emptyRange reports whether no number satisfies all of the bounds.
func emptyRange(f *Field, bounds []Bound) bool {
	low, high := math.Inf(-1), math.Inf(1)
	open := false // whether either end is left out
	for _, b := range tighten(f, bounds) {
		x := num(f, b.Value)
		if f.Type == Int { // turn "above 5" into "at least 6"
			switch b.Op {
			case Greater:
				x++
			case Less:
				x--
			}
		} else if b.Op == Greater || b.Op == Less {
			open = true
		}
		if b.Op == Greater || b.Op == GreaterEqual {
			low = x
		} else {
			high = x
		}
	}
	return low > high || low == high && open
}

func inRange(f *Field, bounds []Bound, v Value) bool {
	x := num(f, v)
	return !slices.ContainsFunc(bounds, func(b Bound) bool {
		y := num(f, b.Value)
		switch b.Op {
		case Less:
			return x >= y
		case LessEqual:
			return x > y
		case Greater:
			return x <= y
		default:
			return x < y
		}
	})
}

// allows reports whether an object that satisfies t could also have value v for a field that
// is stored in the same place.
func (t Term) allows(f *Field, v Value) bool {
	if len(t.Bounds) > 0 {
		return f.Type == Time || inRange(t.Field, t.Bounds, v)
	}
	return slices.ContainsFunc(t.Values, func(w Value) bool { return overlap(t.Field, w, f, v) })
}

// allowsRange is allows for a range of numbers.
func (t Term) allowsRange(bounds []Bound) bool {
	if t.Field.Type == Time {
		return true
	}
	if len(t.Bounds) > 0 {
		return !emptyRange(t.Field, slices.Concat(t.Bounds, bounds))
	}
	return slices.ContainsFunc(t.Values, func(v Value) bool { return inRange(t.Field, bounds, v) })
}

// overlap reports whether one stored value could match both v, asked of field f, and w,
// asked of field g.
func overlap(f *Field, v Value, g *Field, w Value) bool {
	return implies(f, v, g, w) || implies(g, w, f, v)
}

// implies reports whether every stored value that matches v also matches w. For text, that's
// when w's words are in v.
func implies(f *Field, v Value, g *Field, w Value) bool {
	switch f.Type {
	case IP, Net:
		p, q := prefix(f, v), prefix(g, w)
		return p.Bits() >= q.Bits() && p.Overlaps(q)
	case Words, Text, Everything:
		return containsRun(words(v.Str), words(w.Str))
	case Name:
		a, b := strings.ToLower(v.Str), strings.ToLower(w.Str)
		return a == b || strings.HasSuffix(a, "."+b)
	case Exact:
		return v.Str == w.Str
	case MAC:
		return macImplies(v, w)
	case Keyword, Ref:
		if f.Dotted && g.Dotted && !w.Quoted {
			return isVersion(v.Str, w.Str)
		}
		if f.Dotted && !v.Quoted {
			return false // it finds longer ones too, and w doesn't
		}
		return strings.EqualFold(v.Str, w.Str) && (v.WithTLS || !w.WithTLS)
	default:
		return v == w
	}
}

// isVersion reports whether a version is another one, or begins with it: 1.18.0 and 1.18-r2 are 1.18, and 1.180 isn't.
func isVersion(version, of string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(version), strings.ToLower(of))
	return ok && (rest == "" || rest[0] < '0' || rest[0] > '9')
}

func prefix(f *Field, v Value) netip.Prefix {
	if f.Type == IP {
		return netip.PrefixFrom(v.Addr, v.Addr.BitLen())
	}
	return v.Prefix
}

// words splits text roughly the way the index does: into runs of letters and digits, with
// each Chinese character or hiragana on its own.
func words(s string) []string {
	var out []string
	start := -1
	s = strings.ToLower(s)
	for i, r := range s {
		alone := unicode.In(r, unicode.Han, unicode.Hiragana)
		inWord := wordRune(r) || unicode.IsMark(r)
		if start >= 0 && (alone || !inWord) {
			out = append(out, s[start:i])
			start = -1
		}
		switch {
		case alone:
			out = append(out, string(r))
		case inWord && start < 0:
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// containsRun reports whether part appears in all as consecutive words.
func containsRun(all, part []string) bool {
	for i := 0; i+len(part) <= len(all); i++ {
		if slices.Equal(all[i:i+len(part)], part) {
			return true
		}
	}
	return false
}

// contradictions warns about terms that can't hold together, which would otherwise look like
// a search that found nothing.
func (a Alternative) contradictions() []Issue {
	issues := contradictory(a.Device, "device")
	var walk func(present, absent []*Object)
	walk = func(present, absent []*Object) {
		for _, o := range present {
			issues = append(issues, contradictory(o.Terms, o.Group.Name)...)
			for _, no := range absent {
				issues = append(issues, forbidden(o, no)...)
			}
			walk(o.Present, o.Absent)
		}
	}
	walk(a.Present, a.Absent)
	return issues
}

// forbidden warns when an object that has to be there is one that mustn't be.
func forbidden(o, no *Object) []Issue {
	if o.Group != no.Group || len(no.Terms) != 1 || len(no.Present) > 0 {
		return nil
	}
	negated := no.Terms[0]
	negated.Negated = true
	for _, t := range o.Terms {
		if !t.Negated && clash(t, negated) {
			return []Issue{{CodeNeverMatches,
				fmt.Sprintf("Nothing can match both %s and %s, because this %s means that no %s has it",
					t, negated, negated, no.Group.Name), "", negated.Span}}
		}
	}
	return nil
}

func contradictory(terms []Term, what string) []Issue {
	var issues []Issue
	for i, t := range terms {
		if t.Negated {
			continue
		}
		if t.Field.Type != Time && len(t.Bounds) > 0 && emptyRange(t.Field, t.Bounds) {
			issues = append(issues, Issue{CodeNeverMatches,
				fmt.Sprintf("Nothing can match %s, because no number is in that range", t), "", t.Span})
			continue
		}
		for j, o := range terms {
			if i == j || !clash(t, o) || !o.Negated && j < i { // report a pair once
				continue
			}
			issues = append(issues, Issue{CodeNeverMatches,
				fmt.Sprintf("Nothing can match both %s and %s, because they're about the same %s", t, o, what), "", o.Span})
		}
	}
	return issues
}

// clash reports whether no object can satisfy both t, which isn't negated, and o.
func clash(t, o Term) bool {
	if !t.Field.sharesValue(o.Field) || t.Field.Type == Time {
		return false
	}
	if o.Negated {
		return len(t.Values) > 0 && !slices.ContainsFunc(t.Values, func(v Value) bool {
			if len(o.Bounds) > 0 {
				return !inRange(o.Field, o.Bounds, v)
			}
			return !slices.ContainsFunc(o.Values, func(w Value) bool { return implies(t.Field, v, o.Field, w) })
		})
	}
	// A Ref may have been given by name in one term and by ID in the other. Text that
	// differs may still be found in one value.
	if !t.Field.Single || t.Field.Type == Ref || t.Field.Type == Words {
		return false
	}
	if len(o.Bounds) > 0 {
		return !t.allowsRange(o.Bounds)
	}
	return !slices.ContainsFunc(o.Values, func(w Value) bool { return t.allows(o.Field, w) })
}
