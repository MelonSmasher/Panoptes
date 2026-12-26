package query

import (
	"cmp"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on what a query may ask for. The normalized form of an accepted query is always
// within them too.
const (
	// MaxLength is the longest query, in bytes.
	MaxLength = 4096
	// MaxDepth is how deeply parentheses may nest.
	MaxDepth = 16
	// MaxAlternatives is how many alternatives a query's ORs may multiply out to.
	MaxAlternatives = 64
	// MaxClauses is how many conditions all the alternatives may come to, which keeps a
	// query under the index's own limit of 1024.
	MaxClauses = 800
)

// A node is a term, or an "and" or an "or" of other nodes. Trees are kept flat: an "and"
// never directly holds another "and", nor an "or" another "or", and neither holds fewer
// than two nodes. An "and" with no nodes is an empty query.
type node struct {
	op   nodeOp
	term Term
	kids []*node
}

type nodeOp int

const (
	leaf nodeOp = iota
	and
	or
)

// join makes a flat node of the given kind.
func join(op nodeOp, kids ...*node) *node {
	var flat []*node
	for _, k := range kids {
		switch {
		case k == nil:
		case k.op == op:
			flat = append(flat, k.kids...)
		case k.op != leaf && len(k.kids) == 0:
		default:
			flat = append(flat, k)
		}
	}
	if len(flat) == 1 {
		return flat[0]
	}
	return &node{op: op, kids: flat}
}

// String writes the tree as a query, with parentheses wherever "and" and "or" meet.
func (n *node) String() string {
	switch n.op {
	case leaf:
		return n.term.String()
	case or:
		return n.joinKids(" OR ")
	default:
		return n.joinKids(" ")
	}
}

func (n *node) joinKids(sep string) string {
	parts := make([]string, len(n.kids))
	for i, k := range n.kids {
		parts[i] = k.String()
		if k.op != leaf {
			parts[i] = "(" + parts[i] + ")"
		}
	}
	return strings.Join(parts, sep)
}

// depth is how deeply the parentheses in String's output nest.
func (n *node) depth() int {
	if n.op == leaf && n.term.Apart {
		return 1
	}
	d := 0
	for _, k := range n.kids {
		if k.op == leaf {
			d = max(d, k.depth())
		} else {
			d = max(d, 1+k.depth())
		}
	}
	return d
}

// parser reads a query from left to right. It carries on after a mistake where it can, so
// that one pass reports every problem.
type parser struct {
	text  string
	pos   int
	reg   *Registry
	phase int
	// limit is how long the query can be. 0 is MaxLength.
	limit int
	// stored says that the query was typed earlier, and has been running since.
	stored bool
	// renamed are filters to take for others, for a query from when they meant something else. edits are where they were.
	renamed map[string]string
	edits   []edit

	errors   []Issue
	warnings []Issue
}

func (p *parser) fail(code Code, start, end int, hint, format string, args ...any) {
	p.errors = append(p.errors, Issue{code, fmt.Sprintf(format, args...), hint, Span{start, end}})
}

func (p *parser) warn(code Code, start, end int, hint, format string, args ...any) {
	p.warnings = append(p.warnings, Issue{code, fmt.Sprintf(format, args...), hint, Span{start, end}})
}

// parse reads the whole query. The tree means nothing if there were errors.
func (p *parser) parse() *node {
	if limit := cmp.Or(p.limit, MaxLength); len(p.text) > limit {
		p.fail(CodeTooComplex, limit, len(p.text), "", "The query is longer than %d characters", limit)
		return nil
	}
	if !utf8.ValidString(p.text) {
		p.fail(CodeSyntax, 0, len(p.text), "", "The query isn't valid text")
		return nil
	}
	n, _ := p.all(0)
	return n
}

// peek returns the next byte, or 0 at the end.
func (p *parser) peek() byte {
	if p.pos < len(p.text) {
		return p.text[p.pos]
	}
	return 0
}

func (p *parser) atEnd() bool { return p.pos >= len(p.text) }

func (p *parser) skipSpace() {
	p.pos += len(p.text[p.pos:]) - len(strings.TrimLeftFunc(p.text[p.pos:], unicode.IsSpace))
}

// ahead returns the text up to the next space, parenthesis or quote, or to one of the
// extra characters.
func (p *parser) ahead(extra string) string {
	rest := p.text[p.pos:]
	i := strings.IndexFunc(rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`()"`, r) || strings.ContainsRune(extra, r)
	})
	if i < 0 {
		return rest
	}
	return rest[:i]
}

// operator returns AND or OR if that's what comes next.
func (p *parser) operator() string {
	if w := p.ahead(""); w == "AND" || w == "OR" {
		return w
	}
	return ""
}

// all reads terms that must all hold, up to a closing parenthesis or the end. It also
// reports how many terms and groups it saw, including ones with mistakes in them.
func (p *parser) all(depth int) (*node, int) {
	var kids []*node
	seen := 0
	dangling := -1 // where an AND is that nothing has followed yet
	for {
		p.skipSpace()
		start := p.pos
		if p.atEnd() || p.peek() == ')' && depth > 0 {
			break
		}
		if p.peek() == ')' {
			p.pos++
			p.fail(CodeSyntax, start, p.pos, "", "This parenthesis closes nothing")
			continue
		}
		if op := p.operator(); op != "" {
			p.pos += len(op)
			if op == "AND" && seen > 0 && dangling < 0 {
				dangling = start
				continue
			}
			p.fail(CodeSyntax, start, p.pos, `to search for the word itself, write "`+op+`" in quotes`,
				"%s needs a term on both sides", op)
			continue
		}
		seen++
		dangling = -1
		kids = append(kids, p.any(depth))
	}
	if dangling >= 0 {
		p.fail(CodeSyntax, dangling, dangling+3, "", "AND needs a term on both sides")
	}
	return join(and, kids...), seen
}

// any reads one term, or several with OR between them. OR binds tighter than a space.
func (p *parser) any(depth int) *node {
	kids := []*node{p.one(depth)}
	for {
		p.skipSpace()
		if p.operator() != "OR" {
			return join(or, kids...)
		}
		start := p.pos
		p.pos += len("OR")
		p.skipSpace()
		if p.atEnd() || p.peek() == ')' || p.operator() != "" {
			p.fail(CodeSyntax, start, start+2, "", "OR needs a term on both sides")
			return join(or, kids...)
		}
		kids = append(kids, p.one(depth))
	}
}

// one reads a term or a group in parentheses, with an optional minus in front.
func (p *parser) one(depth int) *node {
	start := p.pos
	negated := p.peek() == '-'
	if negated {
		p.pos++
		switch r, _ := utf8.DecodeRuneInString(p.text[p.pos:]); {
		case p.atEnd() || unicode.IsSpace(r) || r == ')':
			p.fail(CodeSyntax, start, p.pos, "write it right before the term, like -port:22",
				"This minus has nothing to exclude")
			return nil
		case r == '-':
			p.pos += len(p.text[p.pos:]) - len(strings.TrimLeft(p.text[p.pos:], "-"))
			p.fail(CodeSyntax, start, p.pos, "to search for text that starts with a minus, put it in quotes",
				"A term can only be excluded once")
			return nil
		case r == '(':
			return p.apart(start, p.group(start, depth+1))
		}
	}
	if p.peek() == '(' {
		return p.group(start, depth+1)
	}
	return p.termAt(start, negated)
}

func (p *parser) group(start, depth int) *node {
	open := p.pos
	p.pos++
	if depth > MaxDepth {
		p.fail(CodeTooComplex, open, p.pos, "", "Parentheses are nested more than %d deep", MaxDepth)
		p.pos = len(p.text)
		return nil
	}
	n, seen := p.all(depth)
	if p.atEnd() {
		// If nesting too deeply ended the query early, that's the only problem to report.
		if len(p.errors) == 0 || p.errors[len(p.errors)-1].Code != CodeTooComplex {
			p.fail(CodeSyntax, start, open+1, "", "This parenthesis is never closed")
		}
		return nil
	}
	p.pos++
	if seen == 0 {
		p.fail(CodeSyntax, start, p.pos, "", "There's nothing inside these parentheses")
	}
	return n
}

// termAt reads one term: a filter, a bare address, or free text. The span begins at start,
// which is before any minus.
func (p *parser) termAt(start int, negated bool) *node {
	if p.peek() == '"' {
		s, ok := p.quoted()
		if !ok || !p.endOfTerm() {
			return nil
		}
		return p.freeText(start, s, negated, true)
	}
	at := p.pos
	w := p.ahead("")
	if f, values := p.address(w); f != nil && p.after(w) != '"' {
		p.pos += len(w)
		n := p.build(f, start, negated, values)
		if n != nil {
			n.term.bare = true
		}
		return n
	}
	name, _, isFilter := strings.Cut(w, ":")
	if !isFilter {
		p.pos += len(w)
		if !p.endOfTerm() {
			return nil
		}
		if hint := operatorLike(w); hint != "" && !negated {
			p.warn(CodeLooksLikeOperator, at, p.pos, hint, "%q is searched for as a word", w)
		}
		if strings.Contains(w, "*") {
			p.wildcard(at)
		}
		return p.freeText(start, w, negated, false)
	}
	p.pos += len(name) + 1
	values, ok := p.values(name)
	if !ok {
		return nil
	}
	return p.filter(name, at, start, negated, values)
}

// after returns the byte that follows w, which starts at the current position.
func (p *parser) after(w string) byte {
	if i := p.pos + len(w); i < len(p.text) {
		return p.text[i]
	}
	return 0
}

// endOfTerm checks that a term ends here, and skips to where it does if not.
func (p *parser) endOfTerm() bool {
	r, _ := utf8.DecodeRuneInString(p.text[p.pos:])
	if p.atEnd() || unicode.IsSpace(r) || r == '(' || r == ')' {
		return true
	}
	start := p.pos
	p.skipTerm()
	p.fail(CodeSyntax, start, p.pos, "put quotes around all of the text, and a space between terms",
		"Quoted text has to stand on its own")
	return false
}

// skipTerm moves past the rest of a term that has a mistake in it.
func (p *parser) skipTerm() {
	for !p.atEnd() {
		p.pos += len(p.ahead(""))
		if p.peek() != '"' {
			return
		}
		p.pos++
		for !p.atEnd() && p.peek() != '"' {
			if p.peek() == '\\' && p.pos+1 < len(p.text) {
				p.pos++
			}
			p.pos++
		}
		if !p.atEnd() {
			p.pos++
		}
	}
}

// quoted reads a string in double quotes. A backslash only means something before a quote or another
// backslash, and before a u with four hexadecimal digits, which stand for a character. That's how the
// UI shows characters that can't be seen, and the only way to have a line break in a query.
func (p *parser) quoted() (string, bool) {
	start := p.pos
	p.pos++
	var b strings.Builder
	for !p.atEnd() {
		c := p.text[p.pos]
		p.pos++
		switch {
		case c == '"':
			return b.String(), true
		case c == '\\' && (p.peek() == '"' || p.peek() == '\\'):
			b.WriteByte(p.peek())
			p.pos++
		case c == '\\' && p.peek() == 'u':
			r, ok := escaped(p.text[p.pos:])
			if !ok {
				b.WriteByte(c)
				continue
			}
			b.WriteRune(r)
			p.pos += len("u0000")
		default:
			b.WriteByte(c)
		}
	}
	p.fail(CodeSyntax, start, len(p.text), `to search for a quote itself, write \"`, "This quote is never closed")
	return "", false
}

// escaped reads what comes after the backslash of a character's number, such as u000a.
func escaped(s string) (rune, bool) {
	const length = len("u0000")
	if len(s) < length {
		return 0, false
	}
	n, err := strconv.ParseUint(s[1:length], 16, 16)
	r := rune(n) //nolint:gosec // it's 16 bits
	return r, err == nil && r != 0 && utf8.ValidRune(r)
}

// operatorLike returns a hint for a word that other search engines treat as an operator.
func operatorLike(w string) string {
	switch strings.ToUpper(w) {
	case "OR":
		return "write OR in capitals to look for either of two terms"
	case "AND":
		return "a space already means both terms"
	case "NOT":
		return "write a minus right before a term to exclude it"
	}
	return ""
}

func (p *parser) wildcard(start int) {
	p.warn(CodeWildcard, start, p.pos, "words and domains already match without one",
		"* isn't a wildcard, so it's taken as it is")
}

func (p *parser) freeText(start int, s string, negated, quoted bool) *node {
	if !hasWord(s) {
		p.fail(CodeNothingToFind, start, p.pos, "", "%q has no letters or digits to search for", brief(s))
		return nil
	}
	return &node{term: Term{
		Field: p.reg.FreeText(), Negated: negated, Values: []Value{{Str: s, Quoted: quoted}}, Span: Span{start, p.pos},
	}}
}

// address recognizes a word that is an address, a range or a hardware address, or a part of
// one, or a list of one of them, and returns the filter it stands for.
func (p *parser) address(w string) (*Field, []rawValue) {
	name := addressFilter(w)
	f := p.reg.Lookup(name)
	if f == nil {
		return nil, nil
	}
	var values []rawValue
	at := p.pos
	for _, s := range strings.Split(w, ",") {
		values = append(values, rawValue{text: s, span: Span{at, at + len(s)}})
		at += len(s) + 1
	}
	return f, values
}

// addressFilter names the filter that a bare address or a list of them stands for, or
// returns "" if w isn't one. A list with both addresses and ranges is a list of ranges.
func addressFilter(w string) string {
	name := ""
	for i, s := range strings.Split(w, ",") {
		var n string
		if _, err := netip.ParseAddr(s); err == nil {
			n = "ip"
		} else if _, err := netip.ParsePrefix(s); err == nil {
			n = "net"
		} else if _, ok := parseMAC(s); ok && len(s) > 12 || macPartWithColons(s) { // twelve digits may be anything
			n = "mac"
		}
		switch {
		case n == "":
			return ""
		case i == 0 || n == name:
			name = n
		case n == "mac" || name == "mac":
			return ""
		default:
			name = "net"
		}
	}
	return name
}

// A rawValue is one value of a filter, before the filter's type is applied.
type rawValue struct {
	op     Op
	text   string
	quoted bool
	span   Span
}

// values reads the comma-separated list after a filter's colon.
func (p *parser) values(name string) ([]rawValue, bool) {
	at := p.pos - len(name) - 1
	var out []rawValue
	for {
		v := rawValue{span: Span{Start: p.pos}}
		for _, o := range []Op{LessEqual, GreaterEqual, Less, Greater} { // longest first
			if strings.HasPrefix(p.text[p.pos:], o.String()) {
				v.op = o
				p.pos += len(o.String())
				break
			}
		}
		if p.peek() == '"' {
			var ok bool
			if v.text, ok = p.quoted(); !ok {
				return nil, false
			}
			v.quoted = true
		} else {
			v.text = p.ahead(",")
			p.pos += len(v.text)
			if v.text == "" {
				p.missingValue(name, at)
				return nil, false
			}
		}
		v.span.End = p.pos
		out = append(out, v)
		if p.peek() != ',' {
			return out, p.endOfTerm()
		}
		p.pos++
	}
}

func (p *parser) missingValue(name string, start int) {
	hint := ""
	switch {
	case p.peek() == '(':
		hint = "list the values with commas, like " + brief(name) + ":a,b"
	case !p.atEnd() && p.peek() != ')' && p.peek() != ',':
		hint = "leave out the space, or put the value in quotes"
	}
	p.skipTerm()
	p.fail(CodeBadValue, start, p.pos, hint, "%s: is missing a value", brief(name))
}

// filter turns a name and its values into a term.
func (p *parser) filter(name string, at, start int, negated bool, values []rawValue) *node {
	lower := strings.ToLower(name)
	end := at + len(name)
	if now := p.renamed[lower]; now != "" {
		p.edits = append(p.edits, edit{Span{at, end}, now})
		lower = now
	}
	if op, ok := dateFilters[lower]; ok {
		return p.dateFilter(lower, op, start, negated, values)
	}
	f := p.reg.Lookup(lower)
	if f == nil {
		p.unknownFilter(name, at, end)
		return nil
	}
	if !f.in(p.phase) {
		p.fail(CodeNotAvailable, at, end, "", "%s: isn't available yet; it comes with %s", f.Name, phaseNames[f.Phase])
		return nil
	}
	return p.build(f, start, negated, values)
}

// phaseNames say what later filters are waiting for.
var phaseNames = map[int]string{
	4: "switch and router polling (phase 4)",
	5: "service probing (phase 5)",
	6: "vulnerability matching (phase 6)",
	7: "screenshots (phase 7)",
}

func (p *parser) unknownFilter(name string, at, end int) {
	if d := p.reg.Dropped(name); d != nil {
		p.fail(CodeDropped, at, end, d.Hint, "There's no %s: filter here, unlike in Shodan", strings.ToLower(name))
		return
	}
	if name == "" {
		p.fail(CodeSyntax, at, at+1, "to search for text with a colon in it, put it in quotes",
			"There's no filter name before this colon")
		return
	}
	w := p.text[at:p.pos]
	hint := "to search for text with a colon in it, put it in quotes"
	if a, err := netip.ParseAddrPort(w); err == nil {
		hint = fmt.Sprintf("for an address and a port, write ip:%s port:%d", a.Addr(), a.Port())
	} else if s := p.reg.suggest(strings.ToLower(name), p.phase); s != "" {
		hint = "did you mean " + s + ":?"
	}
	p.fail(CodeUnknownFilter, at, end, hint, "There's no filter called %q", brief(name))
}

// dateFilters are Shodan's older way to ask for a time range.
var dateFilters = map[string]Op{"before": Less, "after": Greater}

func (p *parser) dateFilter(name string, op Op, start int, negated bool, values []rawValue) *node {
	f := p.reg.Lookup("last_seen")
	v := values[0]
	m, ok := parseMoment(legacyDate(v.text))
	if f == nil || len(values) > 1 || v.op != Equal || !ok || m.IsAge() {
		p.fail(CodeBadValue, start, p.pos, "for an age, use last_seen:<7d",
			"%s: takes one date, such as %s:2026-12-01", name, name)
		return nil
	}
	return &node{term: Term{
		Field: f, Negated: negated, Bounds: []Bound{{op, Value{Time: m}}}, Span: Span{start, p.pos},
	}}
}

// build applies the field's type to the values.
func (p *parser) build(f *Field, start int, negated bool, values []rawValue) *node {
	t := Term{Field: f, Negated: negated, Span: Span{start, p.pos}}
	compared := 0
	for _, v := range values {
		if v.op != Equal {
			compared++
		}
	}
	switch {
	case compared > 0 && !f.Type.Comparable():
		p.fail(CodeNoComparison, start, p.pos, `if the value really starts with < or >, put it in quotes`,
			"%s: can't be compared with < or >", f.Name)
		return nil
	case compared > 0 && compared < len(values):
		p.fail(CodeMixedList, start, p.pos, "commas between values mean any of them, and between comparisons all of them",
			"%s: can't mix values and comparisons in one list", f.Name)
		return nil
	}
	if f.CommasInValue {
		values = rejoin(values)
	}
	if !p.stored {
		values = f.spellOut(values)
	}
	failed := false
	for _, v := range values {
		val, err := parseValue(f, v.text)
		if err == nil && f.Type == Time && v.op == Equal && val.Time.IsAge() {
			if err = fmt.Errorf("%s: needs < or > before an age, such as <%s", f.Name, val.Time); f.Days {
				err = fmt.Errorf("%s: needs < or > before the days, such as >%s", f.Name, val.Time)
			}
		}
		if s := strings.TrimSpace(v.text); p.stored && len(f.Values) > 0 && s != "" {
			// What's stored has the values themselves. Anything else is from when the filter took everything. It has found nothing, and
			// goes on like that: an alert mustn't end because of it, nor go off for what "https" finds now.
			s, _ = f.valueItself(s)
			val, err = f.fixed(s), nil
		}
		if err != nil {
			hint := ""
			if w := f.closest(v.text); w != "" {
				hint = "did you mean " + quoteValue(w) + "?"
			}
			p.fail(CodeBadValue, v.span.Start, v.span.End, hint, "%s", err)
			failed = true
			continue
		}
		if (f.Type.IsString() || f.Type == Everything) && !v.quoted && strings.Contains(v.text, "*") {
			p.wildcard(v.span.Start)
		}
		val.Quoted = v.quoted && f.Type == Part
		if v.op != Equal {
			t.Bounds = addUnique(t.Bounds, Bound{v.op, val})
		} else {
			t.Values = addUnique(t.Values, val)
		}
	}
	if failed {
		return nil
	}
	return &node{term: t}
}

func addUnique[T comparable](list []T, v T) []T {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// rejoin undoes the splitting of an unquoted list whose commas are part of the value.
func rejoin(values []rawValue) []rawValue {
	parts := make([]string, len(values))
	for i, v := range values {
		if v.quoted {
			return values
		}
		parts[i] = v.text
	}
	return []rawValue{{
		text: strings.Join(parts, ","),
		span: Span{values[0].span.Start, values[len(values)-1].span.End},
	}}
}
