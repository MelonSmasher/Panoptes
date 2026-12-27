package query

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Meaning is the number of what queries mean now. It goes up when something that could be typed before comes to mean
// something else. Whoever stores a query stores this with it, so that Update can say the same in today's words.
const Meaning = 4

// maxStored is the longest query that's stored, in bytes. It's more than what can be typed, because updating one makes
// it longer.
const maxStored = 4 * MaxLength

// change is what a new meaning has changed.
type change struct {
	meaning int
	// plain is the filter that means what a bare word meant until then, if that has changed.
	plain string
	// renamed are filters that mean something else now, and what means the same as they did.
	renamed map[string]string
	// quoted is set if some values find more than themselves now, unless they're in quotes.
	quoted bool
	// retyped is set if some words are something else now when they're typed. The pages show what's stored, and run it from there.
	retyped bool
}

var changes = []change{
	// Bare words were only about what services say.
	{meaning: 2, plain: "service.text"},
	// This was only about what services say, and now it's what the device runs.
	{meaning: 3, renamed: map[string]string{"os": "service.os"}},
	// A version was only itself, and now 1.18 finds 1.18.0 too. "*.example.com" was a name, and now it's a domain.
	{meaning: 4, quoted: true},
	// NOT, a range of addresses and single quotes were words. What's typed since then has the same number and means the new thing, so
	// this can't get a number of its own.
	{meaning: 4, retyped: true},
}

// Update writes a query that was stored with an older meaning so that it means the same today. Whatever else is in it
// stays as it was typed. One with mistakes stays as it is: it didn't mean anything.
func Update(text string, meaning int) string { return upToDate(text, meaning, changes) }

func upToDate(text string, meaning int, changes []change) string {
	for _, c := range changes {
		if meaning < c.meaning {
			text = c.apply(text)
		}
	}
	return text
}

type edit struct {
	Span
	text string
}

func (c change) apply(text string) string {
	p := &parser{text: text, reg: Default(), phase: lastPhase, limit: maxStored, stored: true, renamed: c.renamed, quoting: c.quoted}
	tree := p.parse()
	if len(p.errors) > 0 {
		return text
	}
	if c.retyped {
		return retype(text, tree)
	}
	edits := p.edits
	if c.plain != "" {
		for _, t := range tree.leaves() {
			if !t.Field.IsFreeText() {
				continue
			}
			minus := ""
			if t.Negated {
				minus = "-"
			}
			// A comma or the like could be in a bare word, and means something in a filter.
			edits = append(edits, edit{t.Span, minus + c.plain + ":" + quoteValue(t.Values[0].Str)})
		}
	}
	return rewrite(text, edits)
}

// startsWithQuote finds a single quote where a term or a value begins. Whether it's one depends on what comes after the term.
var startsWithQuote = regexp.MustCompile(`(^|[-:,(\s])[` + singleQuotes + `]`)

// retype writes the terms that would be read in another way if they were typed today so that they're read as they were. One that
// can't be written like that stays as it is, and so does the whole text if it isn't what was intended in the end.
func retype(text string, tree *node) string {
	bySpan := map[Span][]Term{} // -(a OR b) is two terms in one place
	for _, t := range tree.leaves() {
		bySpan[t.Span] = append(bySpan[t.Span], t)
	}
	var edits []edit
	changed := map[Span]bool{}
	for span, terms := range bySpan {
		was := text[span.Start:span.End]
		if means(was, terms) && !startsWithQuote.MatchString(was) {
			continue
		}
		var parts []string
		var all []Term
		for _, t := range terms {
			t = t.retyped()
			parts, all = append(parts, t.String()), append(all, t)
		}
		now := strings.Join(parts, " ")
		if len(parts) > 1 {
			now = "(" + now + ")"
		}
		if means(now, all) {
			edits, changed[span] = append(edits, edit{span, now}), true
		}
	}
	now := rewrite(text, edits)
	want := tree.each(func(t Term) Term {
		if changed[t.Span] {
			return t.retyped()
		}
		return t
	})
	if got := reread(now, true); got == nil || got.String() != want.String() || ParseStored(now, lastPhase).Err() != nil {
		return text // one that's nested as deep as it may be has no room for more parentheses, for example
	}
	return now
}

// reread reads a text as it's stored, or as if somebody had typed it. It returns nil if there's a mistake in it.
func reread(text string, stored bool) *node {
	p := &parser{text: text, reg: Default(), phase: lastPhase, limit: maxStored, stored: stored}
	if tree := p.parse(); len(p.errors) == 0 {
		return tree
	}
	return nil
}

// means reports whether a text is these terms, for an alert and for whoever types it.
func means(text string, terms []Term) bool {
	return slices.EqualFunc(terms, reread(text, true).leaves(), Term.is) && slices.EqualFunc(terms, reread(text, false).leaves(), Term.is)
}

// retyped changes the bare words of a term so that they find the same, and can be typed. The index knows no upper case, and no quotes.
// In quotes, a word is only itself, and not also what begins with it, so only those get them that would be something else otherwise.
func (t Term) retyped() Term {
	if t.Field.IsFreeText() || t.Field.Type == Part {
		var values []Value
		for _, v := range t.Values {
			if !v.Quoted {
				if s := strings.TrimRight(strings.TrimLeft(v.Str, singleQuotes+curlyQuotes), curlyQuotes); hasWord(s) {
					v.Str = s
				}
				if v.Str == "NOT" {
					v.Str = "not"
				}
				v.Quoted = !t.Field.isPlainly(v)
			}
			values = addUnique(values, v)
		}
		t.Values = values
	}
	t.With = slices.Clone(t.With)
	for i, w := range t.With {
		t.With[i] = w.retyped()
	}
	return t
}

// isPlainly reports whether a value without quotes is read as just that.
func (f *Field) isPlainly(v Value) bool {
	text := v.Str
	if !f.IsFreeText() {
		text = f.Name + ":" + text
	}
	for _, stored := range []bool{true, false} {
		// Next to a filter, a bare word has another field, so this only compares the name.
		if all := reread(text, stored).leaves(); len(all) != 1 || all[0].Field.Name != f.Name || all[0].Negated || !slices.Equal(all[0].Values, []Value{v}) {
			return false
		}
	}
	return true
}

// each returns a tree with every term changed.
func (n *node) each(change func(Term) Term) *node {
	if n.op == leaf {
		return &node{term: change(n.term)}
	}
	out := &node{op: n.op}
	for _, k := range n.kids {
		out.kids = append(out.kids, k.each(change))
	}
	return out
}

// rewrite makes some edits to a text.
func rewrite(text string, edits []edit) string {
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(a.Start, b.Start) })
	var out strings.Builder
	at := 0
	for _, e := range edits {
		out.WriteString(text[at:e.Start] + e.text)
		at = e.End
	}
	return out.String() + text[at:]
}

// leaves lists the terms of a tree, from left to right.
func (n *node) leaves() []Term {
	if n == nil {
		return nil
	}
	if n.op == leaf {
		return []Term{n.term}
	}
	var out []Term
	for _, k := range n.kids {
		out = append(out, k.leaves()...)
	}
	return out
}

// ParseStored reads a query that was stored, in the form that it was written out in, once it's been updated. Whatever was the
// default then is in there, so nothing is added now.
func ParseStored(normalized string, phase int) *Query {
	return parse(normalized, Options{Phase: phase}, maxStored)
}
