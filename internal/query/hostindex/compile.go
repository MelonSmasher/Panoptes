package hostindex

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/query"
)

// Options say how to turn a query into a search.
type Options struct {
	// Now is what ages such as "<7d" are counted back from. Use the same time for every
	// page of a search.
	Now time.Time
	// Highlight, if set, marks the words that matched in the reported objects.
	Highlight *Highlight
	// Every, if set, has the search report every object of this group that matches, and none of the
	// others. Without it, there are only the first few of each group, which is enough to show them.
	// It can't be a group inside another one.
	Every *query.Group
	// Places, if set, has the search report where it found bare words: see Search.FoundIn.
	Places bool
	// Visitors has the search report visitors as well. Otherwise it only does if the query asks for them (see
	// query.Alternative.FindsVisitors), so whoever forgets this leaves them out.
	Visitors bool
	// Silent, if set, has the search report no objects at all, for whoever only wants the devices.
	Silent bool
}

// Highlight holds the text to put around words that matched. Marked text comes from the
// network, so the marks have to be something nobody could have guessed.
type Highlight struct{ Before, After string }

// A Search is a compiled query.
type Search struct {
	// Query goes in the search body's "query". It only filters: every hit scores the same,
	// so the caller chooses the order.
	Query Object

	groups map[string]*query.Group // by the name of the part of the query that found them
	places map[string]Place
}

// A Place is a field of a device that a bare word was found in.
type Place struct {
	Field *query.Field
	Word  query.Value
}

// FoundIn lists where a device has the query's bare words, apart from what its services say.
func (s *Search) FoundIn(h Hit) []Place {
	var names []string
	for _, name := range h.MatchedQueries {
		way, _, _ := strings.Cut(name, ".")
		if _, ok := s.places[name]; ok && slices.Contains(h.MatchedQueries, way) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var out []Place
	for _, name := range names {
		if p := s.places[name]; !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Rank returns conditions for the "should" of a search, whose scores put devices in order: those that are called just
// what a bare word says, apart from a domain, come before those that are called something that begins with it, and these before the others. It's
// nil if there are no bare words.
func Rank(q *query.Query) []Object {
	var out []Object
	seen := map[query.Value]bool{}
	for _, a := range q.Alternatives {
		for _, t := range a.Device {
			if t.Field.Type != query.Plain || t.Negated || seen[t.Values[0]] {
				continue
			}
			v := t.Values[0]
			seen[v] = true
			for _, f := range q.Registry.CalledFields(q.Phase) {
				if f.Type != query.Part || f.Inside == 0 || f.Group != nil {
					continue // only names decide
				}
				path := f.IndexPath()
				for _, one := range append(lastBegins(path+"."+startsPath, f.Begins, v), Object{"match": Object{path + ".label": v.Str}}) {
					out = append(out, Object{"constant_score": Object{"filter": one, "boost": 1}})
				}
			}
		}
	}
	return out
}

// Compile turns a query that has no errors into a search.
//
// Nothing the user typed becomes part of the search's structure. Field names come from the
// registry, and the user's text only ever becomes a JSON string that is compared as it is,
// with no wildcards, expressions or query syntax in it.
func Compile(q *query.Query, o Options) (*Search, error) {
	if err := q.Err(); err != nil {
		return nil, err
	}
	c := &compiler{q: q, opts: o}
	if !o.Silent {
		c.groups = map[string]*query.Group{}
	}
	var ways []Object
	for i, a := range q.Alternatives {
		name := alternative(i)
		filter, not := c.terms(a.Device, name)
		present, absent := c.objects(a.Present, a.Absent, name)
		if !o.Visitors && !a.FindsVisitors() {
			// An index from before there were visitors has nothing there, and that's right too.
			not = append(not, Object{"term": Object{"visitor": true}})
		}
		way := both(append(filter, present...), append(not, absent...))
		// The name tells which alternatives a hit matched. Only a bool query is certain to
		// take one.
		if way["bool"] == nil {
			way = Object{"bool": Object{"filter": []Object{way}}}
		}
		way["bool"].(Object)["_name"] = name
		ways = append(ways, way)
	}
	return &Search{Query: either(ways), groups: c.groups, places: c.places}, nil
}

type compiler struct {
	q    *query.Query
	opts Options
	// groups collects the names given to parts of the query. It's nil when the query is only
	// used to choose what to count, and matches needn't be reported.
	groups map[string]*query.Group
	places map[string]Place
	// topVulns compiles Vulnerability fields against top-level "vulns" instead of "services.vulns".
	topVulns bool
}

const topVulnsPath = "vulns"

func topVulnFieldPath(f *query.Field) string {
	return topVulnsPath + strings.TrimPrefix(f.IndexPath(), query.Vulnerability.Path)
}

func (c *compiler) indexPath(f *query.Field) string {
	if c.topVulns && f.Group == query.Vulnerability {
		return topVulnFieldPath(f)
	}
	return f.IndexPath()
}

// isTopLevelVulns reports whether a Service object only asks about vulnerabilities (with at most
// negated bare-word says terms attached by meaning.go), so it should query top-level "vulns"
// instead of "services.vulns".
func (c *compiler) isTopLevelVulns(o *query.Object) bool {
	if o.Group != query.Service || len(o.Present)+len(o.Absent) == 0 {
		return false
	}
	says := c.q.Registry.Says()
	for _, t := range o.Terms {
		if !t.Negated || t.Field != says {
			return false
		}
	}
	for _, ch := range o.Present {
		if ch.Group != query.Vulnerability {
			return false
		}
	}
	for _, ch := range o.Absent {
		if ch.Group != query.Vulnerability {
			return false
		}
	}
	return true
}

// both is a query for everything that matches all of filter and none of not.
func both(filter, not []Object) Object {
	switch {
	case len(filter) == 0 && len(not) == 0:
		return Object{"match_all": Object{}}
	case len(filter) == 1 && len(not) == 0:
		return filter[0]
	}
	b := Object{}
	if len(filter) > 0 {
		b["filter"] = filter
	}
	if len(not) > 0 {
		b["must_not"] = not
	}
	return Object{"bool": b}
}

// either is a query for everything that matches at least one of the given ones.
func either(ways []Object) Object {
	if len(ways) == 1 {
		return ways[0]
	}
	return Object{"bool": Object{"should": ways, "minimum_should_match": 1}}
}

// terms compiles terms on one object, apart from the negated ones, which are returned in
// their positive form. within is the name of the part of the query that they're in.
func (c *compiler) terms(terms []query.Term, within string) (filter, not []Object) {
	for i, t := range terms {
		if t.Field.Type == query.Plain {
			if t.Negated {
				not = append(not, c.plain(t, ""))
			} else {
				filter = append(filter, c.plain(t, within+".word"+strconv.Itoa(i)))
			}
			continue
		}
		q := c.term(t)
		if t.Negated {
			not = append(not, q)
		} else {
			filter = append(filter, q)
		}
	}
	return filter, not
}

// objects compiles what must and must not exist inside one object. within is the name of
// the part of the query it's in.
func (c *compiler) objects(present, absent []*query.Object, within string) (filter, not []Object) {
	for i, o := range present {
		if c.isTopLevelVulns(o) {
			// Negated bare-word says terms (e.g. "-cisco vuln.kev:true") still exclude matching services.
			if len(o.Terms) > 0 {
				silent := *c
				silent.groups = nil
				_, negSays := silent.terms(o.Terms, "")
				for _, q := range negSays {
					not = append(not, nested(o.Group.Path, q))
				}
			}
			top := *c
			top.topVulns = true
			top.groups = nil
			vf, vn := top.objects(o.Present, o.Absent, within)
			not = append(not, vn...)
			if c.groups != nil && len(vf) > 0 && (c.opts.Every == nil || c.opts.Every == o.Group || c.opts.Every == query.Vulnerability) {
				// Keep service-level inner_hits when live services match (highlighting ports on cards),
				// while top-level vulns still matches devices whose vulnerabilities live outside services.
				name := within + "." + o.Group.Name + "." + strconv.Itoa(i)
				svcObj := &query.Object{Group: o.Group, Present: o.Present, Absent: o.Absent}
				n := Object{"path": o.Group.Path, "query": c.object(svcObj, name), "score_mode": "none"}
				if c.opts.Every == nil || c.opts.Every == o.Group {
					c.groups[name] = o.Group
					n["inner_hits"] = c.innerHits(svcObj, name)
				}
				filter = append(filter, either([]Object{{"nested": n}, both(vf, nil)}))
			} else {
				filter = append(filter, vf...)
			}
			continue
		}
		path := o.Group.Path
		if c.topVulns && o.Group == query.Vulnerability {
			path = topVulnsPath
		}
		name := within + "." + o.Group.Name + "." + strconv.Itoa(i)
		n := Object{"path": path, "query": c.object(o, name), "score_mode": "none"}
		if c.groups != nil && (c.opts.Every == nil || c.opts.Every == o.Group) {
			c.groups[name] = o.Group
			n["inner_hits"] = c.innerHits(o, name)
		}
		filter = append(filter, Object{"nested": n})
	}
	silent := *c
	silent.groups = nil // there can't be any matches to report
	for _, o := range absent {
		if silent.isTopLevelVulns(o) {
			top := silent
			top.topVulns = true
			for _, v := range o.Present {
				not = append(not, nested(topVulnsPath, top.object(v, "")))
			}
			continue
		}
		path := o.Group.Path
		if silent.topVulns && o.Group == query.Vulnerability {
			path = topVulnsPath
		}
		not = append(not, nested(path, silent.object(o, "")))
	}
	return filter, not
}

func (c *compiler) object(o *query.Object, name string) Object {
	filter, not := c.terms(o.Terms, name)
	present, absent := c.objects(o.Present, o.Absent, name)
	return both(append(filter, present...), append(not, absent...))
}

func nested(path string, q Object) Object {
	return Object{"nested": Object{"path": path, "query": q, "score_mode": "none"}}
}

// innerHits asks which objects matched. Their content is already in the hit's own document,
// so only their positions are needed.
func (c *compiler) innerHits(o *query.Object, name string) Object {
	ih := Object{"name": name, "size": maxMatches, "_source": false}
	if c.opts.Every != nil {
		ih["size"] = MaxEvery
	}
	if c.opts.Highlight == nil {
		return ih
	}
	fields := Object{}
	for _, t := range o.Terms {
		if t.Negated || t.Field.Type != query.Text && t.Field.Type != query.Words {
			continue
		}
		for _, f := range c.textFields(t.Field) {
			fields[f.IndexPath()] = Object{}
		}
	}
	if len(fields) > 0 {
		ih["highlight"] = Object{
			"pre_tags":            []string{c.opts.Highlight.Before},
			"post_tags":           []string{c.opts.Highlight.After},
			"number_of_fragments": 0, // the whole text
			"fields":              fields,
		}
	}
	return ih
}

// textFields lists the fields to look for a term's words in.
func (c *compiler) textFields(f *query.Field) []*query.Field {
	if f.AnyText {
		fields := c.q.Registry.FreeTextFields(c.q.Phase)
		if host := c.q.Registry.Lookup("http.host"); c.q.Sites && f == c.q.Registry.Says() && host != nil && host.Phase <= c.q.Phase {
			fields = append(fields, host) // that's for a bare word, and not for service.text
		}
		return fields
	}
	return []*query.Field{f}
}

// term compiles a term, ignoring whether it's negated.
func (c *compiler) term(t query.Term) Object {
	if t.Field.Name == "support" {
		today, until := query.SupportWindow(c.opts.Now)
		today += "T00:00:00.000Z"
		until += "T00:00:00.000Z"
		span := func(field string, bounds Object) Object { return Object{"range": Object{field: bounds}} }
		var ways []Object
		for _, v := range t.Values {
			switch v.Str {
			case "ended":
				ways = append(ways, span(t.Field.IndexPath(), Object{"lt": today}))
			case "ending":
				ways = append(ways, span("support_regular", Object{"gte": today, "lte": until}))
			case "paid":
				ways = append(ways, both([]Object{span("support_regular", Object{"lt": today}), span(t.Field.IndexPath(), Object{"gte": today})}, nil))
			}
		}
		return either(ways)
	}
	path := c.indexPath(t.Field)
	switch t.Field.Type {
	case query.Everything:
		return c.everything(t)
	case query.Text, query.Words:
		var ways []Object
		for _, f := range c.textFields(t.Field) {
			if f.Type == query.Name {
				ways = append(ways, names(f.IndexPath(), t.Values)...)
				continue
			}
			ways = append(ways, phrases(f.IndexPath(), t.Values)...)
			if f.IndexPath() == personPath {
				ways = append(ways, phrases(personNamePath, t.Values)...)
			}
		}
		return either(ways)
	case query.Name:
		return either(names(path, t.Values))
	case query.Ref:
		return either([]Object{oneOf(path+".name", t.Values, str), oneOf(path+".id", t.Values, str)})
	case query.MAC:
		return hardware(path, t.Values)
	case query.Part:
		return parts(t.Field, t.Values)
	case query.Net:
		return networks(path, t.Values)
	case query.IP:
		return oneOf(path, t.Values, func(v query.Value) any { return v.Addr.String() })
	case query.Bool:
		if t.Field.Within > 0 {
			return c.within(path, t)
		}
		return oneOf(path, t.Values, func(v query.Value) any { return v.Bool })
	case query.Time:
		return c.times(path, t)
	case query.Int:
		return numbers(path, t, func(v query.Value) any { return v.Int })
	case query.Float:
		return numbers(path, t, func(v query.Value) any { return v.Float })
	default:
		return c.keywords(path, t)
	}
}

// keywords matches any of the values. One that's only about what uses TLS takes both together, so that it's one condition: excluded, it
// leaves alone what's the same without TLS.
func (c *compiler) keywords(path string, t query.Term) Object {
	var plain []query.Value
	var ways []Object
	for _, v := range t.Values {
		if t.Field.Named {
			ways = append(ways, named(path, v.Str))
			continue
		}
		if t.Field.Versions != "" && withVersion.MatchString(v.Str) {
			ways = append(ways, named(c.q.Registry.Lookup(t.Field.Versions).IndexPath(), v.Str))
		}
		if t.Field.Dotted && !v.Quoted && len(v.Str) <= maxVersion {
			ways = append(ways, Object{"regexp": Object{path: Object{"value": versions(v.Str), "flags": "NONE"}}})
			continue
		}
		if !v.WithTLS {
			plain = append(plain, v)
			continue
		}
		tls := c.q.Registry.Lookup(t.Field.WithTLS).IndexPath()
		ways = append(ways, both([]Object{{"term": Object{path: v.Str}}, {"term": Object{tls: true}}}, nil))
	}
	if len(plain) > 0 {
		ways = append([]Object{oneOf(path, plain, str)}, ways...)
	}
	return either(ways)
}

// maxVersion is the longest version that longer ones are found for. The index takes no pattern over 1000 characters.
const maxVersion = 100

// withVersion is a name with a version behind it.
var withVersion = regexp.MustCompile(`^.+ \d\S*$`)

// named finds a name with a version, such as "jquery 3.6.0", by what it begins with. The name alone finds it with any version.
func named(path, v string) Object {
	switch {
	case len(v) > maxVersion:
		return Object{"term": Object{path: v}}
	case withVersion.MatchString(v):
		return Object{"regexp": Object{path: Object{"value": versions(v), "flags": "NONE"}}}
	}
	return Object{"regexp": Object{path: Object{"value": literally(v) + " [0-9][^ ]*", "flags": "NONE"}}}
}

// versions is a pattern for a version and all that begin with it: 1.18.0 and 1.18-r2 for 1.18, but not 1.180.
func versions(v string) string { return literally(v) + "([^0-9].*)?" }

// literally is a pattern for a text itself.
func literally(v string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func str(v query.Value) any { return v.Str }

// names matches whole names, domains that they're in, and their first label.
func names(path string, values []query.Value) []Object {
	var ways []Object
	for _, v := range values {
		ways = append(ways, Object{"match": Object{path: v.Str}})
		if !strings.Contains(v.Str, ".") {
			ways = append(ways, Object{"match": Object{path + ".label": v.Str}})
		}
	}
	return ways
}

// oneOf matches any of the values exactly.
func oneOf(path string, values []query.Value, get func(query.Value) any) Object {
	if len(values) == 1 {
		return Object{"term": Object{path: get(values[0])}}
	}
	var list []any
	for _, v := range values {
		list = append(list, get(v))
	}
	return Object{"terms": Object{path: list}}
}

// phrases matches any of the values as consecutive words.
func phrases(path string, values []query.Value) []Object {
	var out []Object
	for _, v := range values {
		out = append(out, Object{"match_phrase": Object{path: v.Str}})
	}
	return out
}

var bounds = map[query.Op]string{
	query.Less: "lt", query.LessEqual: "lte", query.Greater: "gt", query.GreaterEqual: "gte",
}

func numbers(path string, t query.Term, get func(query.Value) any) Object {
	if len(t.Bounds) == 0 {
		return oneOf(path, t.Values, get)
	}
	r := Object{} // the parser leaves at most one bound on each side
	for _, b := range t.Bounds {
		r[bounds[b.Op]] = get(b.Value)
	}
	return Object{"range": Object{path: r}}
}

// within is for a field that's true for some time after the one in the index.
func (c *compiler) within(path string, t query.Term) Object {
	since := Object{"range": Object{path: Object{"gt": c.opts.Now.Add(-t.Field.Within).UTC().Format(timeLayout)}}}
	var ways []Object
	for _, v := range t.Values {
		if v.Bool {
			ways = append(ways, since)
		} else {
			ways = append(ways, both(nil, []Object{since}))
		}
	}
	return either(ways)
}

// timeLayout is how the index writes times.
const timeLayout = "2006-01-02T15:04:05.000Z"

func (c *compiler) times(path string, t query.Term) Object {
	var ranges []Object
	for _, in := range t.Intervals(c.opts.Now.UTC()) {
		r := Object{}
		if !in.From.IsZero() {
			op := "gte"
			if in.AfterFrom {
				op = "gt"
			}
			r[op] = in.From.Format(timeLayout)
		}
		if !in.To.IsZero() {
			op := "lt"
			if in.ToIncluded {
				op = "lte"
			}
			r[op] = in.To.Format(timeLayout)
		}
		ranges = append(ranges, Object{"range": Object{path: r}})
	}
	if len(t.Bounds) > 0 {
		return both(ranges, nil)
	}
	return either(ranges)
}

// mapped is where the index keeps IPv4 addresses among the IPv6 ones.
var mapped = netip.MustParseAddr("::ffff:0:0")

// networks matches addresses in any of the ranges. A wide IPv6 range would also take in the
// IPv4 addresses, which nobody means by it.
func networks(path string, values []query.Value) Object {
	var ways []Object
	plain := slices.DeleteFunc(slices.Clone(values), func(v query.Value) bool {
		if !v.Prefix.Contains(mapped) {
			return false
		}
		ways = append(ways, both(
			[]Object{{"term": Object{path: v.Prefix.String()}}},
			[]Object{{"term": Object{path: "0.0.0.0/0"}}},
		))
		return true
	})
	if len(plain) > 0 {
		ways = append(ways, oneOf(path, plain, func(v query.Value) any { return v.Prefix.String() }))
	}
	return either(ways)
}

// plain matches a bare word: devices that are called so, or that have a service that says it. The services are reported
// under a name within the given one, unless that's empty.
func (c *compiler) plain(t query.Term, within string) Object {
	v := t.Values[0]
	var ways []Object
	for _, f := range c.q.Registry.CalledFields(c.q.Phase) {
		var way Object
		word := v
		switch f.Type {
		case query.Part:
			way = parts(f, t.Values)
		case query.MAC:
			part, ok := query.MACInWord(v)
			if !ok {
				continue
			}
			way, word = hardware(f.IndexPath(), []query.Value{part}), part
		case query.Words:
			way = either(beginnings(f.IndexPath(), minTagPart, v))
		default: // a Keyword: so far, that's the users' tags
			way = either(beginnings(tagWordsPath, minTagPart, v))
		}
		if f.Group != nil {
			way = nested(f.Group.Path, way)
		}
		if c.opts.Places && within != "" {
			if c.places == nil {
				c.places = map[string]Place{}
			}
			name := within + "." + f.Name
			c.places[name] = Place{f, word}
			way = Object{"bool": Object{"filter": []Object{way}, "_name": name}}
		}
		ways = append(ways, way)
	}
	if !c.q.Registry.IsCalled(t.Field) {
		says := &query.Object{Group: c.q.Registry.Says().Group, Terms: []query.Term{{Field: c.q.Registry.Says(), Values: t.Values}}}
		if within == "" {
			_, not := c.objects(nil, []*query.Object{says}, "")
			ways = append(ways, not...)
		} else {
			present, _ := c.objects([]*query.Object{says}, nil, within)
			ways = append(ways, present...)
		}
	}
	return either(ways)
}

// minTagPart is how many characters of a word in a tag it takes to find what begins with them, as in notes.
const minTagPart = 3

// maxEndings is how many words in the index the last word of several can be the beginning of. A name can
// end in any number.
const maxEndings = 10_000

// parts matches what's in the words that people know a device by.
func parts(f *query.Field, values []query.Value) Object {
	path := f.IndexPath()
	var ways []Object
	if f.Inside == 0 {
		for _, v := range values {
			ways = append(ways, beginnings(path, f.Begins, v)...)
		}
		return either(ways)
	}
	// Names have places for each.
	ways = phrases(path+"."+wordsPath, values)
	for _, v := range values {
		if v.Quoted {
			continue
		}
		ways = append(ways, lastBegins(path+"."+startsPath, f.Begins, v)...)
		if words := v.Words(); len(words) == 1 && utf8.RuneCountInString(words[0]) >= f.Inside {
			ways = append(ways, Object{"prefix": Object{path + "." + insidePath: words[0]}})
		}
	}
	return either(ways)
}

// beginnings matches consecutive words, of which the last one can go on unless they're quoted.
func beginnings(path string, least int, v query.Value) []Object {
	ways := phrases(path, []query.Value{v})
	if !v.Quoted {
		ways = append(ways, lastBegins(path, least, v)...)
	}
	return ways
}

// lastBegins matches words whose last one only has to begin like the last one of the value.
func lastBegins(path string, least int, v query.Value) []Object {
	words := v.Words()
	switch {
	case len(words) > 1:
		return []Object{{"match_phrase_prefix": Object{path: Object{"query": v.Str, "max_expansions": maxEndings}}}}
	case len(words) == 1 && utf8.RuneCountInString(words[0]) >= least:
		return []Object{{"prefix": Object{path: words[0]}}}
	}
	return nil
}

// hardware matches hardware addresses, and those with any of the parts.
func hardware(path string, values []query.Value) Object {
	var ways []Object
	var whole []query.Value
	var ends []any
	for _, v := range values {
		switch text, end, all := v.MACPart(); {
		case all:
			whole = append(whole, v)
		case !end:
			ways = append(ways, Object{"prefix": Object{path + "." + partPath: text}})
		case text[1] == ':': // the index has whole pairs, so this is any of sixteen
			for _, first := range "0123456789abcdef" {
				ends = append(ends, string(first)+text)
			}
		default:
			ends = append(ends, text)
		}
	}
	if len(ends) > 0 {
		ways = append(ways, Object{"terms": Object{path + "." + partPath: ends}})
	}
	if len(whole) > 0 {
		ways = append(ways, oneOf(path, whole, str))
	}
	return either(ways)
}

// everything matches words in any string in the document.
func (c *compiler) everything(t query.Term) Object {
	ways := phrases(allPath, t.Values)
	inside := map[*query.Group][]Object{}
	for _, f := range c.q.Registry.Fields(c.q.Phase) {
		if f.Type == query.Text && f.IsStored() {
			inside[f.Group] = append(inside[f.Group], phrases(f.IndexPath(), t.Values)...)
		}
	}
	ways = append(ways, inside[nil]...)
	for _, g := range c.q.Registry.Groups(c.q.Phase) {
		if qs := inside[g]; len(qs) > 0 {
			ways = append(ways, nested(g.Path, either(qs)))
		}
	}
	return either(ways)
}

// Exploited is a query for the devices with a service that has a vulnerability for sure which is known to
// be exploited, and which nobody has suppressed. As inner hits under a name, it lists these services,
// so it's also good for finding out about devices that another query finds: put it into that one's
// "should".
func Exploited(name string) Object {
	service, vuln := query.Service.Path, query.Vulnerability.Path
	q := nested(service, nested(vuln, both([]Object{
		{"term": Object{vuln + ".kev": true}},
		{"term": Object{vuln + ".confidence": "likely"}},
		{"term": Object{vuln + ".suppressed": false}},
	}, nil)))
	q["nested"].(Object)["inner_hits"] = Object{"name": name, "size": MaxEvery, "_source": false}
	return q
}

// Holders is a query for the devices that hold an address, or that last held it, depending
// on the state. When the user types nothing but an address, look for open holders, and then
// for last-known ones if there are none. If that finds exactly one device, show it.
// Otherwise run the query as it is.
func Holders(addr netip.Addr, state string) Object {
	p := query.Binding.Path
	return nested(p, both([]Object{
		{"term": Object{p + ".ip": addr.Unmap().String()}},
		{"term": Object{p + ".state": state}},
	}, nil))
}
