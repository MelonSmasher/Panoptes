package query

import (
	"fmt"
	"net/netip"
	"slices"
)

// FirstPhase is the first phase that has a search, and so the first with filters.
const FirstPhase = 3

// lastPhase is the one from which on every filter is there.
const lastPhase = 7

// Options say how to read a query.
type Options struct {
	// Registry holds the filters. Nil means Default().
	Registry *Registry
	// Phase is the latest phase whose filters may be used. Later ones are known, but get
	// an error saying they aren't available yet. Zero means FirstPhase.
	Phase int
	// WindowDays limits a search to devices seen in the last so many days. It applies to each
	// alternative on its own, unless that says something about the devices' status or when
	// they were last seen, or asks for an IP or hardware address. Zero means no limit.
	WindowDays int
	// Sites has bare words look among the names of web servers' sites as well. It's for what somebody searches for at the moment, and for
	// nothing that's stored: an alert on a bare word is about devices.
	Sites bool
}

// A Query is what a query text turned out to mean, or what's wrong with it.
type Query struct {
	// Text is what the user typed.
	Text string
	// Normalized is the query written out in full, with explicit parentheses and with the
	// defaults it was given. Parsing it again gives a query that means exactly the same.
	// It's empty if there are errors.
	Normalized string
	// Alternatives are the ways a device can match. Matching any one of them is enough.
	Alternatives []Alternative
	// Errors stop the query from running. Warnings don't.
	Errors   []Issue
	Warnings []Issue
	// Address is set when the user typed nothing but an IP address. If exactly one device
	// holds it, that device's page is a better answer than a list.
	Address netip.Addr
	// Registry and Phase are the ones the query was read with.
	Registry *Registry
	Phase    int
	// Sites is as in Options. The written out form doesn't say it.
	Sites bool
}

// Parse reads a query. It always returns a Query; check Err before using its meaning.
func Parse(text string, opts Options) *Query { return parse(text, opts, MaxLength) }

func parse(text string, opts Options, limit int) *Query {
	q := &Query{Text: text, Registry: opts.Registry, Phase: max(opts.Phase, FirstPhase), Sites: opts.Sites}
	if q.Registry == nil {
		q.Registry = Default()
	}
	p := &parser{text: text, reg: q.Registry, phase: q.Phase, limit: limit, stored: limit == maxStored}
	tree := p.parse()
	q.Errors, q.Warnings = p.errors, p.warnings
	if len(q.Errors) > 0 {
		return q
	}
	if t := tree.term; tree.op == leaf && t.bare && !t.Negated && t.Field.Type == IP && len(t.Values) == 1 {
		q.Address = t.Values[0].Addr
	}
	q.interpret(tree, opts.WindowDays, limit)
	if len(q.Errors) > 0 {
		q.Normalized, q.Alternatives, q.Address = "", nil, netip.Addr{}
	}
	return q
}

// interpret works out what a query without mistakes in it means.
func (q *Query) interpret(tree *node, windowDays, limit int) {
	// These come first, because they bound the work that everything below does.
	if tree.alternatives() > MaxAlternatives {
		q.tooComplex("The ORs in this query multiply out to more than %d alternatives", MaxAlternatives)
		return
	}
	if tree.instances() > MaxClauses {
		q.tooComplex("This query comes to more than %d conditions", MaxClauses)
		return
	}
	always := q.Registry.AlwaysFields(q.Phase)
	for _, f := range always {
		tree = addAlways(tree, f)
	}
	tree = q.addWindow(tree, windowDays)

	// Writing a query out in full adds quotes, defaults and parentheses, so it can be
	// bigger than what was typed. It still has to fit, or it couldn't be run again.
	q.Normalized = tree.String()
	if tree.instances() > MaxClauses {
		q.tooComplex("Written out in full, this query comes to more than %d conditions", MaxClauses)
		return
	}
	if len(q.Normalized) > limit {
		q.tooComplex("Written out in full, the query is longer than %d characters", limit)
		return
	}
	if tree.depth() > MaxDepth {
		q.tooComplex("Written out in full, the query nests parentheses more than %d deep", MaxDepth)
		return
	}
	size := sizes{len(q.Registry.FreeTextFields(q.Phase)), len(q.Registry.CalledFields(q.Phase))}
	if q.Sites {
		size.says++
	}
	clauses, words := 0, false
	manyWords := func() {
		q.tooComplex("Next to a filter on services, each word can be a name, or what that service says. That's too much for this many words; write name: or service.text: in front of them")
	}
	for _, terms := range tree.expand() {
		ways := q.Registry.readWords(terms)
		words = words || len(ways) > 1
		if len(q.Alternatives)+len(ways) > MaxAlternatives {
			manyWords()
			return
		}
		for _, terms := range ways {
			a, issues := assign(terms, always)
			q.Alternatives = append(q.Alternatives, a)
			q.addIssues(issues)
			clauses += a.clauses(size)
		}
	}
	switch {
	case clauses <= MaxClauses:
	case words:
		manyWords()
	default:
		q.tooComplex("This query comes to more than %d conditions", MaxClauses)
	}
}

func (q *Query) tooComplex(format string, args ...any) {
	q.Errors = append(q.Errors, Issue{
		Code: CodeTooComplex, Message: fmt.Sprintf(format, args...), Span: Span{0, len(q.Text)},
	})
}

// addIssues reports problems found in one alternative. The same terms can be part of many.
func (q *Query) addIssues(issues []Issue) {
	for _, is := range issues {
		list := &q.Warnings
		if is.Code == CodeNoEffect {
			list = &q.Errors
		}
		if !slices.Contains(*list, is) {
			*list = append(*list, is)
		}
	}
}

// Err returns the query's errors as one, or nil if it can run.
func (q *Query) Err() error { return issuesError(q.Errors) }

// ForAdmins returns the first filter of a query that only administrators may use, or nil. Whoever keeps a query for later, or runs it
// for others than the one who wrote it, has to ask: it could be another one by then, and so could its owner's role.
func (q *Query) ForAdmins() *Field {
	if all := q.AllForAdmins(); len(all) > 0 {
		return all[0]
	}
	return nil
}

// AllForAdmins returns every such filter once.
func (q *Query) AllForAdmins() []*Field {
	var all []*Field
	for _, a := range q.Alternatives {
		for _, t := range a.Device {
			if t.Field.Admins && !slices.Contains(all, t.Field) {
				all = append(all, t.Field)
			}
		}
	}
	return all
}
