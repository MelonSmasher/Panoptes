package hostindex

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/query"
)

// The names of the levels inside a facet's aggregation.
const (
	aggMatched = "matched"
	aggValues  = "values"
	aggDevices = "devices"
	// aggOthers has the same as aggMatched for all objects of a group, for when none is matched.
	aggOthers = "others"
	// aggSpelled has the most common spelling of a value whose case makes no difference.
	aggSpelled = "spelled"
)

// Facets returns the search body's "aggs" for a query, one for each facet under its field's
// name. They count devices, not services.
//
// A facet on a group counts the objects the query is about: for "product:nginx", the ports
// facet lists the ports nginx is on, not every port of those devices. If it's about several services, it counts what
// adding the value to the query would find. That's about the last one: see counted. When a query has
// alternatives, an object counts if it fits any of them. The same goes for the services that say a bare
// word. If none says it, the devices are only called so, and all of their services count.
func Facets(q *query.Query, facets []query.Facet, o Options) (Object, error) {
	if err := q.Err(); err != nil {
		return nil, err
	}
	c := &compiler{q: q, opts: o}
	aggs := Object{}
	for _, f := range facets {
		if !f.Field.CanFacet() {
			return nil, fmt.Errorf("%s is only a filter, not a facet", f.Field.Name)
		}
		aggs[f.Field.Name] = c.facet(f)
	}
	return aggs, nil
}

func (c *compiler) facet(f query.Facet) Object {
	useTopVulns := f.Field.Group == query.Vulnerability && !c.scopesService()
	fc := c
	if useTopVulns {
		copy := *c
		copy.topVulns = true
		fc = &copy
	}
	path, most := fc.facetPath(f.Field), "_count"
	if f.Field.Group != nil {
		most = aggDevices
	}
	if f.Field.Type == query.Time {
		return fc.inGroup(f.Field, Object{"auto_date_histogram": Object{"field": path, "buckets": f.Size}})
	}
	agg := Object{}
	if spelled := fc.spelledPath(f.Field); spelled != "" {
		agg["aggs"] = Object{aggSpelled: Object{"terms": Object{"field": spelled, "size": spellings(f)}}}
	}
	agg["terms"] = Object{"field": path, "size": f.Size, "order": []Object{{most: "desc"}, {"_key": "asc"}}}
	return fc.inGroup(f.Field, agg)
}

// scopesService reports whether the query filters positively on a Service attribute, in which case
// vulnerability facets stay on services.vulns so narrowing a bucket finds the same devices. Bare words
// and negated service filters (e.g. "-port:22") still facet over top-level vulns so moved devices count.
func (c *compiler) scopesService() bool {
	for _, a := range c.q.Alternatives {
		for _, o := range a.Present {
			if o.Group == query.Service && !c.isTopLevelVulns(o) {
				return true
			}
		}
	}
	return false
}

func (c *compiler) facetPath(f *query.Field) string {
	p := facetPath(f)
	if c.topVulns && f.Group == query.Vulnerability {
		return topVulnsPath + strings.TrimPrefix(p, query.Vulnerability.Path)
	}
	return p
}

func (c *compiler) spelledPath(f *query.Field) string {
	p := spelledPath(f)
	if p != "" && c.topVulns && f.Group == query.Vulnerability {
		return topVulnsPath + strings.TrimPrefix(p, query.Vulnerability.Path)
	}
	return p
}

const (
	// mostSpellings is how many spellings are read for each value of a field that a device can have several of. Those of its other
	// values are among them, so the right ones have to be picked: see Buckets.
	mostSpellings = 100
	// mostBuckets is less than what the index allows for a search, which is 65,535.
	mostBuckets = 50_000
)

// spellings is how many spellings to ask for with each value of a facet.
func spellings(f query.Facet) int {
	if f.Field.Single {
		return 1 // there are no others
	}
	return max(1, min(mostSpellings, mostBuckets/f.Size))
}

// inGroup puts an aggregation on the values of a field where they are: on the devices, or on those objects
// of a group that the query is about. There, each of its buckets counts devices, too.
func (c *compiler) inGroup(f *query.Field, agg Object) Object {
	if f.Group == nil {
		return agg
	}
	devices := Object{"reverse_nested": Object{}}
	switch _, times := agg["filter"]; {
	case times: // it's about their first and last one, and not about how many there are
	case agg["aggs"] == nil:
		agg["aggs"] = Object{aggDevices: devices}
	default:
		agg["aggs"].(Object)[aggDevices] = devices
	}
	agg = Object{aggValues: agg}

	// Go down to the field's group one level at a time, keeping only the objects the query is
	// about on each. chain is the groups from the innermost out.
	if c.topVulns && f.Group == query.Vulnerability {
		about, _ := c.about([]*query.Group{query.Vulnerability, query.Service}, f)
		levels := Object{aggMatched: Object{"filter": about, "aggs": agg}}
		return Object{"nested": Object{"path": topVulnsPath}, "aggs": levels}
	}
	var chain []*query.Group
	for g := f.Group; g != nil; g = g.Parent {
		chain = append(chain, g)
	}
	for i, g := range chain {
		about, byName := c.about(chain[i:], f)
		levels := Object{aggMatched: Object{"filter": about, "aggs": agg}}
		if byName {
			levels[aggOthers] = Object{"filter": c.usual(g, nil), "aggs": agg}
		}
		agg = Object{"nested": Object{"path": g.Path}, "aggs": levels}
		if i+1 < len(chain) {
			agg = Object{"inner": agg}
		}
	}
	return agg
}

// about matches the objects of a group that the query is about. chain is the group and the
// ones it's in, from the innermost out. byName says that some of the query's devices may have none of these
// objects, because they're only called what somebody searches for. f is the field whose values are counted.
func (c *compiler) about(chain []*query.Group, f *query.Field) (about Object, byName bool) {
	var objects []*query.Object
	var ways []Object // for the parts of the query that allow any object of the group
	for _, a := range c.q.Alternatives {
		if in := counted(a.Present, chain, f); len(in) > 0 {
			objects = append(objects, in...)
			continue
		}
		if says := c.said(a, chain[0]); len(says) > 0 {
			objects, byName = append(objects, says...), true
			continue
		}
		if w := c.usual(chain[0], slices.Concat(a.Present, a.Absent)); !contains(ways, w) {
			ways = append(ways, w)
		}
	}
	for _, o := range objects {
		// Those that are allowed anyway needn't be described.
		if len(ways) == 0 || !contains(ways, c.usual(chain[0], []*query.Object{o})) {
			ways = append(ways, c.object(o, ""))
		}
	}
	return either(ways), byName
}

// said describes the services that say one of an alternative's bare words.
func (c *compiler) said(a query.Alternative, g *query.Group) []*query.Object {
	says := c.q.Registry.Says()
	if says.Group != g {
		return nil
	}
	var out []*query.Object
	for _, t := range a.Device {
		if t.Field == c.q.Registry.FreeText() && !t.Negated {
			out = append(out, &query.Object{Group: g, Terms: []query.Term{{Field: says, Values: t.Values}}})
		}
	}
	return out
}

func contains(list []Object, o Object) bool {
	return slices.ContainsFunc(list, func(x Object) bool { return reflect.DeepEqual(x, o) })
}

// counted lists the objects of a group whose values count, out of those that a query describes. chain is as for about.
//
// Whoever adds a value to a query says something about the last object of its group: in "port:443 port:22 product:nginx",
// nginx is on 22. So only that one's values count, or a number would lead to a list without them. But a value that the
// query has already asked another object for stays with that one, as in "port:80,443 port:22". Query.Narrow does the same.
func counted(present []*query.Object, chain []*query.Group, f *query.Field) []*query.Object {
	if len(chain) > 1 {
		var inside []*query.Object
		for _, o := range counted(present, chain[1:], f) {
			inside = append(inside, o.Present...)
		}
		present = inside
	}
	var all []*query.Object
	for _, o := range present {
		if o.Group == chain[0] {
			all = append(all, o)
		}
	}
	if len(all) < 2 {
		return all
	}
	last := all[len(all)-1]
	var out []*query.Object
	var elsewhere []query.Value
	for _, o := range all[:len(all)-1] {
		if asked, values := asks(o, f); asked {
			out, elsewhere = append(out, o), append(elsewhere, values...)
		}
	}
	if asked, _ := asks(last, f); !asked && len(elsewhere) > 0 {
		one := *last
		one.Terms = append(slices.Clip(slices.Clone(last.Terms)), query.Term{Field: f, Negated: true, Values: elsewhere})
		last = &one
	}
	return append(out, last)
}

// asks reports whether an object, or something inside it, is to have certain values for a field. They're only returned if it's the
// object itself.
func asks(o *query.Object, f *query.Field) (asked bool, values []query.Value) {
	for _, t := range o.Terms {
		if t.Field == f && !t.Negated && len(t.Values) > 0 {
			asked, values = true, append(values, t.Values...)
		}
	}
	for _, in := range o.Present {
		inside, _ := asks(in, f)
		asked = asked || inside
	}
	return asked, values
}

// usual matches every object of a group, except the ones that are left out by default. If some part of a
// query says otherwise, such as "-vuln:CVE-2014-0160 vuln.suppressed:true", that counts.
func (c *compiler) usual(g *query.Group, of []*query.Object) Object {
	var filter, not []Object
	for _, f := range c.q.Registry.AlwaysFields(c.q.Phase) {
		if f.Group != g {
			continue
		}
		if t, ok := setting(f, of); ok {
			is, isNot := c.terms([]query.Term{t}, "")
			filter, not = append(filter, is...), append(not, isNot...)
		} else {
			filter = append(filter, Object{"term": Object{c.indexPath(f): f.Always == "true"}})
		}
	}
	return both(filter, not)
}

// setting returns what objects, or those inside of them, say about a field that applies to its whole
// group. All of them say the same.
func setting(f *query.Field, objects []*query.Object) (query.Term, bool) {
	for _, o := range objects {
		if i := slices.IndexFunc(o.Terms, func(t query.Term) bool { return t.Field == f }); i >= 0 {
			return o.Terms[i], true
		}
		if t, ok := setting(f, slices.Concat(o.Present, o.Absent)); ok {
			return t, true
		}
	}
	return query.Term{}, false
}

// A Bucket is one value in a facet.
type Bucket struct {
	// Value is spelled the way a query spells it. For a Time field, it's the start of a
	// stretch of time as long as the one to the next bucket.
	Value string
	// Devices is how many of the query's devices have it.
	Devices int
}

// aggregation reads any level of a facet's result.
type aggregation struct {
	Buckets []struct {
		Key         json.RawMessage `json:"key"`
		KeyAsString string          `json:"key_as_string"`
		From        string          `json:"from_as_string"`
		DocCount    int             `json:"doc_count"`
		Devices     *struct {
			DocCount int `json:"doc_count"`
		} `json:"devices"`
		Spelled *aggregation `json:"spelled"`
	} `json:"buckets"`
	Matched *matched `json:"matched"`
	Others  *matched `json:"others"`

	First   *extreme     `json:"first"`
	Last    *extreme     `json:"last"`
	Sayable *aggregation `json:"sayable"`
	Usual   *aggregation `json:"usual"`
}

// matched is a level with the objects that count.
type matched struct {
	DocCount int          `json:"doc_count"`
	Values   *aggregation `json:"values"`
	Inner    *aggregation `json:"inner"`
}

// extreme is in milliseconds, or null if there are no times.
type extreme struct {
	Value *float64 `json:"value"`
}

// values goes down to the level with the values of the field.
func (a *aggregation) values() (*aggregation, error) {
	for a.Matched != nil {
		level := a.Matched
		if level.DocCount == 0 && a.Others != nil {
			level = a.Others
		}
		next := level.Values
		if next == nil {
			next = level.Inner
		}
		if next == nil {
			return nil, errors.New("reading a facet: it has no values")
		}
		a = next
	}
	return a, nil
}

// Buckets reads one facet's result, which is under the field's name in the response's
// "aggregations".
func Buckets(result json.RawMessage) ([]Bucket, error) {
	var a aggregation
	if err := json.Unmarshal(result, &a); err != nil {
		return nil, fmt.Errorf("reading a facet: %w", err)
	}
	at, err := a.values()
	if err != nil {
		return nil, err
	}
	var out []Bucket
	for _, b := range at.Buckets {
		v := cmp.Or(b.From, b.KeyAsString)
		if v == "" && json.Unmarshal(b.Key, &v) != nil {
			v = string(b.Key) // a number
		}
		if b.Spelled != nil {
			// The most common one comes first. Devices that have this value can have others, which aren't it.
			for _, s := range b.Spelled.Buckets {
				var as string
				if json.Unmarshal(s.Key, &as) == nil && strings.ToLower(as) == strings.ToLower(v) { //nolint:staticcheck // the index folds like this, and EqualFold doesn't
					v = as
					break
				}
			}
		}
		n := b.DocCount
		if b.Devices != nil {
			n = b.Devices.DocCount
		}
		out = append(out, Bucket{Value: v, Devices: n})
	}
	return out, nil
}
