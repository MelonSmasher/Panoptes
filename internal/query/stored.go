package query

import (
	"cmp"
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
}

var changes = []change{
	// Bare words were only about what services say.
	{meaning: 2, plain: "service.text"},
	// This was only about what services say, and now it's what the device runs.
	{meaning: 3, renamed: map[string]string{"os": "service.os"}},
	// A version was only itself, and now 1.18 finds 1.18.0 too. "*.example.com" was a name, and now it's a domain.
	{meaning: 4, quoted: true},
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
