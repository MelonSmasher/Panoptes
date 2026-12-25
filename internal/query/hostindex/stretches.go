package hostindex

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
)

// A facet of a time field picks stretches that suit what its query finds. To compare several queries by
// time, they need the same ones: Extent finds how far each goes, Reach.Stretches picks what suits all of
// them, and During counts by those.
//
// One certificate that never expires, which is written as the end of the year 9999, would make all
// stretches so long that everything else is in one of them. So only the usual times are divided, and
// what's far off is before the first stretch, or after the last one.

// The names inside of an Extent.
const (
	aggFirst   = "first"
	aggLast    = "last"
	aggSayable = "sayable"
	aggUsual   = "usual"
)

// A query can only say times from earliest on, and up to latest: see query.Moment.
var (
	earliest = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	latest   = time.Date(9998, 12, 31, 0, 0, 0, 0, time.UTC)
)

// usual returns the times of a field that people look at. Those before and after are rarely right, or stand
// for something else.
func usual(f *query.Field, now time.Time) (from, until time.Time) {
	if f.Ahead {
		return now.AddDate(-10, 0, 0), now.AddDate(30, 0, 0)
	}
	return now.AddDate(-10, 0, 0), now.AddDate(0, 0, 1) // it's when something happened, and a clock can be a little wrong
}

// Extent returns the search body's "aggs" that finds the first and the last time of a field, for what a
// query is about: the same as its facet would count.
func Extent(q *query.Query, f *query.Field, o Options) (Object, error) {
	path := facetPath(f)
	ends := Object{aggFirst: Object{"min": Object{"field": path}}, aggLast: Object{"max": Object{"field": path}}}
	during := func(from, until time.Time) Object {
		return Object{"filter": Object{"range": Object{path: Object{"gte": from.UTC().Format(timeLayout), "lt": until.UTC().Format(timeLayout)}}}, "aggs": ends}
	}
	return aboutTimes(q, f, o, Object{"aggs": Object{
		aggFirst: ends[aggFirst], aggLast: ends[aggLast], aggSayable: during(earliest, latest), aggUsual: during(usual(f, o.Now)),
	}})
}

// Stretch is a stretch of time, up to but not including its end. Without a start, it's everything before
// the end, and without an end, everything from the start on.
type Stretch struct{ From, Until time.Time }

// Ends returns both as the index and a query have them, or empty.
func (s Stretch) Ends() (from, until string) {
	if !s.From.IsZero() {
		from = s.From.UTC().Format(timeLayout)
	}
	if !s.Until.IsZero() {
		until = s.Until.UTC().Format(timeLayout)
	}
	return from, until
}

// Clause returns the condition that a time of a field is in the stretch.
func (s Stretch) Clause(f *query.Field) string {
	switch from, until := s.Ends(); {
	case from == "":
		return f.Name + ":<" + until
	case until == "":
		return f.Name + ":>=" + from
	default:
		return f.Name + ":>=" + from + ",<" + until
	}
}

// During returns the "aggs" for the facet of a time field, by these stretches, in their order.
func During(q *query.Query, f *query.Field, stretches []Stretch, o Options) (Object, error) {
	if len(stretches) == 0 {
		return nil, fmt.Errorf("there are no stretches of time to count by")
	}
	var ranges []Object
	for _, s := range stretches {
		from, until := s.Ends()
		r := Object{}
		if from != "" {
			r["from"] = from
		}
		if until != "" {
			r["to"] = until
		}
		if len(r) == 0 {
			return nil, fmt.Errorf("a stretch of time needs a start or an end")
		}
		ranges = append(ranges, r)
	}
	return aboutTimes(q, f, o, Object{"date_range": Object{"field": facetPath(f), "ranges": ranges}})
}

// span goes from the first time to the last one. Both are zero if there are none.
type span struct{ first, last time.Time }

func (s span) with(other span) span {
	switch {
	case s.first.IsZero():
		return other
	case other.first.IsZero():
		return s
	}
	if other.first.Before(s.first) {
		s.first = other.first
	}
	if other.last.After(s.last) {
		s.last = other.last
	}
	return s
}

// Reach is how far times go: all of them, those that a query can say, and the usual ones.
type Reach struct{ all, sayable, usual span }

// With is how far the times of two go together.
func (r Reach) With(other Reach) Reach {
	return Reach{r.all.with(other.all), r.sayable.with(other.sayable), r.usual.with(other.usual)}
}

// ReadReach reads the result of Extent.
func ReadReach(result json.RawMessage) (r Reach, err error) {
	at := &aggregation{}
	if err := json.Unmarshal(result, at); err != nil {
		return r, fmt.Errorf("reading how far times go: %w", err)
	}
	if at, err = at.values(); err != nil {
		return r, err
	}
	if at.Sayable == nil || at.Usual == nil {
		return r, fmt.Errorf("reading how far times go: a part is missing")
	}
	for _, one := range []struct {
		from *aggregation
		to   *span
	}{{at, &r.all}, {at.Sayable, &r.sayable}, {at.Usual, &r.usual}} {
		if one.from.First == nil || one.from.Last == nil {
			return r, fmt.Errorf("reading how far times go: the ends are missing")
		}
		if one.from.First.Value != nil && one.from.Last.Value != nil {
			*one.to = span{time.UnixMilli(int64(*one.from.First.Value)).UTC(), time.UnixMilli(int64(*one.from.Last.Value)).UTC()}
		}
	}
	return r, nil
}

// Stretches divides the usual times into at most so many stretches, as the function Stretches does. If
// there are others, there's an open stretch more at either end for them. If there are only others, it
// divides those. It returns nothing if there are no times at all.
func (r Reach) Stretches(most int) []Stretch {
	if r.all.first.IsZero() {
		return nil
	}
	inner := r.usual
	if inner.first.IsZero() {
		inner = r.sayable
	}
	var out []Stretch
	if inner.first.IsZero() {
		if r.all.first.Before(earliest) {
			out = append(out, Stretch{Until: earliest})
		}
		if !r.all.last.Before(latest) {
			out = append(out, Stretch{From: latest})
		}
		return out
	}
	limits := Stretches(inner.first, inner.last, most)
	for i, until := range limits[1:] {
		out = append(out, Stretch{limits[i], until})
	}
	// A limit that no query can say isn't one: nothing that it could keep out can be said either.
	if out[len(out)-1].Until.After(latest) {
		out[len(out)-1].Until = time.Time{}
	}
	if out[0].From.Before(earliest) {
		if out[0].From = (time.Time{}); out[0].Until.IsZero() {
			out[0].From = earliest
		}
	}
	if from := out[0].From; !from.IsZero() && r.all.first.Before(from) {
		out = slices.Insert(out, 0, Stretch{Until: from})
	}
	if until := out[len(out)-1].Until; !until.IsZero() && !r.all.last.Before(until) {
		out = append(out, Stretch{From: until})
	}
	return out
}

// Within returns the "aggs" for the facet of a time field, by these stretches. Each limit is where one
// ends and the next one starts, so there have to be two at least.
func Within(q *query.Query, f *query.Field, limits []time.Time, o Options) (Object, error) {
	if len(limits) < 2 {
		return nil, fmt.Errorf("a stretch of time needs a start and an end")
	}
	var ranges []Object
	for i, to := range limits[1:] {
		ranges = append(ranges, Object{"from": limits[i].UTC().Format(timeLayout), "to": to.UTC().Format(timeLayout)})
	}
	return aboutTimes(q, f, o, Object{"date_range": Object{"field": facetPath(f), "ranges": ranges}})
}

func aboutTimes(q *query.Query, f *query.Field, o Options, values Object) (Object, error) {
	if err := q.Err(); err != nil {
		return nil, err
	}
	if f.Type != query.Time || !f.CanFacet() {
		return nil, fmt.Errorf("%s isn't a time to break anything down by", f.Name)
	}
	c := &compiler{q: q, opts: o}
	if _, extent := values["aggs"]; extent {
		// Something has to hold the two when the field is the device's own.
		values["filter"] = Object{"match_all": Object{}}
	}
	return Object{f.Name: c.inGroup(f, values)}, nil
}

// Times reads the result of Extent. ok is false if there are no times at all.
func Times(result json.RawMessage) (first, last time.Time, ok bool, err error) {
	at := &aggregation{}
	if err := json.Unmarshal(result, at); err != nil {
		return first, last, false, fmt.Errorf("reading how far times go: %w", err)
	}
	if at, err = at.values(); err != nil {
		return first, last, false, err
	}
	if at.First == nil || at.Last == nil {
		return first, last, false, fmt.Errorf("reading how far times go: the ends are missing")
	}
	if at.First.Value == nil || at.Last.Value == nil {
		return first, last, false, nil
	}
	return time.UnixMilli(int64(*at.First.Value)).UTC(), time.UnixMilli(int64(*at.Last.Value)).UTC(), true, nil
}

// unit is a length that stretches of time can have.
type unit struct {
	// floor returns the last moment up to t at which a stretch can start, and next where the one after a
	// start begins.
	floor, next func(t time.Time) time.Time
}

func every(d time.Duration) unit {
	return unit{
		// Midnight is always a start.
		func(t time.Time) time.Time {
			day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
			return day.Add(t.Sub(day).Truncate(d))
		},
		func(t time.Time) time.Time { return t.Add(d) },
	}
}

func months(n int) unit {
	return unit{
		func(t time.Time) time.Time {
			return time.Date(t.Year(), 1+(t.Month()-1)/time.Month(n)*time.Month(n), 1, 0, 0, 0, 0, time.UTC) //nolint:durationcheck // they're months
		},
		func(t time.Time) time.Time { return t.AddDate(0, n, 0) },
	}
}

func years(n int) unit {
	return unit{
		func(t time.Time) time.Time { return time.Date(t.Year()-t.Year()%n, 1, 1, 0, 0, 0, 0, time.UTC) },
		func(t time.Time) time.Time { return t.AddDate(n, 0, 0) },
	}
}

// units are the lengths to choose from, the shortest first.
var units = []unit{
	every(time.Minute), every(5 * time.Minute), every(10 * time.Minute), every(30 * time.Minute), every(time.Hour), every(3 * time.Hour), every(12 * time.Hour), every(24 * time.Hour),
	{ // weeks, from Monday on
		func(t time.Time) time.Time {
			return time.Date(t.Year(), t.Month(), t.Day()-(int(t.Weekday())+6)%7, 0, 0, 0, 0, time.UTC)
		},
		func(t time.Time) time.Time { return t.AddDate(0, 0, 7) },
	},
	months(1), months(3), years(1), years(5), years(10), years(20), years(50), years(100), years(1000),
}

// Stretches divides the time from one moment to another, both included, into at most so many stretches of
// the same length: the shortest that will do, out of those that people know, such as days or months. It
// returns where each starts, and where the last one ends.
func Stretches(first, last time.Time, most int) []time.Time {
	first, last, most = first.UTC(), last.UTC(), max(most, 1)
	var limits []time.Time
	for _, u := range units {
		limits = []time.Time{u.floor(first)}
		for !limits[len(limits)-1].After(last) && len(limits) <= most {
			limits = append(limits, u.next(limits[len(limits)-1]))
		}
		if limits[len(limits)-1].After(last) {
			return limits
		}
	}
	// Even a thousand years are too short, if they end in between. Then the last stretch has the rest.
	end := limits[len(limits)-1]
	for u := units[len(units)-1]; !end.After(last); {
		end = u.next(end)
	}
	return append(slices.Clip(limits[:len(limits)-1]), end)
}
