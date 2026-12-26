package query

import (
	"strconv"
	"strings"
)

const (
	// MaxFacetSize is the most values one facet may list.
	MaxFacetSize = 1000
	// MaxFacets is the most facets one request may ask for.
	MaxFacets = 20
)

// A Facet asks for the most common values of a field among the devices a query finds.
type Facet struct {
	Field *Field
	// Size is how many values to list.
	Size int
}

// ParseFacets reads a list such as "port:10,vendor". Without a number, a facet gets the
// given size. The issues are errors, with spans in text.
func ParseFacets(text string, size int, opts Options) ([]Facet, []Issue) {
	reg := opts.Registry
	if reg == nil {
		reg = Default()
	}
	p := &parser{text: text, reg: reg, phase: max(opts.Phase, FirstPhase)}
	if n := strings.Count(text, ",") + 1; n > MaxFacets {
		p.fail(CodeTooComplex, 0, len(text), "", "%d facets are too many; the most is %d", n, MaxFacets)
		return nil, p.errors
	}
	var out []Facet
	for start := 0; start <= len(text); {
		item, _, _ := strings.Cut(text[start:], ",")
		p.pos = start + len(item)
		if f, ok := p.facet(item, start, size); ok {
			out = append(out, f)
		}
		start = p.pos + 1
	}
	return out, p.errors
}

func (p *parser) facet(item string, start, size int) (Facet, bool) {
	trimmed := strings.TrimSpace(item)
	start += strings.Index(item, trimmed)
	end := start + len(trimmed)
	name, count, hasCount := strings.Cut(trimmed, ":")
	nameEnd := start + len(name)
	f := p.reg.Lookup(name)
	switch {
	case name == "":
		p.fail(CodeSyntax, start, end, facetsHint, "A facet needs the name of a filter")
		return Facet{}, false
	case f == nil:
		p.unknownFilter(name, start, nameEnd)
		if last := &p.errors[len(p.errors)-1]; last.Hint == quoteColonHint {
			last.Hint = facetsHint
		}
		return Facet{}, false
	case !f.in(p.phase):
		p.fail(CodeNotAvailable, start, nameEnd, "", "%s: isn't available yet; it comes with %s", f.Name, phaseNames[f.Phase])
		return Facet{}, false
	case !f.CanFacet():
		p.fail(CodeNotAFacet, start, nameEnd, facetHints[f.Type], "%s: is only a filter, so there are no values of it to count", f.Name)
		return Facet{}, false
	}
	if hasCount {
		n, err := strconv.Atoi(count)
		if err != nil || n < 1 || n > MaxFacetSize {
			p.fail(CodeBadValue, nameEnd+1, end, "", "%s: can list from 1 to %d values, not %q", f.Name, MaxFacetSize, brief(count))
			return Facet{}, false
		}
		size = n
	}
	return Facet{Field: f, Size: size}, true
}

const facetsHint = "write facets as port:10,vendor:5"

// facetHints say what to count instead of a field that can't be.
var facetHints = map[Type]string{
	Net:        "ip counts addresses, and aspace counts address spaces",
	Everything: "count one field, such as vendor or tag",
	Part:       "hostname counts names",
}

// With writes a filter for one value of the field, quoted if it has to be, or if it would find longer ones too. Adding the
// result to any query limits it to that value.
func (f *Field) With(value string) string {
	if f.Dotted {
		return f.Name + ":" + quote(value)
	}
	return f.Name + ":" + quoteValue(value)
}
