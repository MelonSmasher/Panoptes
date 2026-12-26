package query

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/melonsmasher/panoptes/internal/classify"
)

// An Op relates a field to a value.
type Op int

// The operators. Equal has no symbol of its own in a query.
const (
	Equal Op = iota
	Less
	LessEqual
	Greater
	GreaterEqual
)

func (o Op) String() string { return [...]string{"", "<", "<=", ">", ">="}[o] }

// A Value is one value in a query. The field's type says which part of it is set.
type Value struct {
	// Str holds a Keyword, Exact, Words, Text, Name, Ref, MAC, Part or Everything value.
	Str string
	// Quoted is set on a Part or a bare word that was in quotes, which make it whole words, and on a version that's only itself.
	Quoted bool
	// WithTLS is set on the value of a field that has a WithTLS, if it's only about what uses TLS.
	WithTLS bool
	Int     int64
	Float   float64
	Bool    bool
	Addr    netip.Addr
	Prefix  netip.Prefix
	Time    Moment
}

// Words splits a text value into words, roughly as the index does.
func (v Value) Words() []string { return words(v.Str) }

// A Bound is one comparison.
type Bound struct {
	Op    Op
	Value Value
}

// A Term is one condition on one field. It has either Values, any of which will do, or
// Bounds, which must all hold.
type Term struct {
	Field   *Field
	Negated bool
	Values  []Value
	Bounds  []Bound
	// Apart is set on a term that was excluded in parentheses, as in "-(port:22)". It's about the whole device then, and not
	// about a service that the query describes. With are the other terms in there: the device has nothing that's all of them.
	Apart bool
	With  []Term
	// Default is set on a term the user didn't write, but gets unless they ask otherwise.
	Default bool
	// Span is where the term was written. Comparisons that were merged keep the first's.
	Span Span
	// bare is set when the user typed only the value, and the filter was worked out.
	bare bool
}

// is reports whether two terms ask for the same thing, wherever they were written.
func (t Term) is(o Term) bool {
	return t.Field == o.Field && t.Negated == o.Negated && t.Apart == o.Apart && slices.EqualFunc(t.With, o.With, Term.is) &&
		slices.Equal(t.Values, o.Values) && slices.Equal(t.Bounds, o.Bounds)
}

// String writes the term the way a query would, so that parsing it gives it back.
func (t Term) String() string {
	if t.Negated && t.Apart {
		parts := []string{t.affirmed().String()}
		for _, w := range t.With {
			parts = append(parts, w.String())
		}
		return "-(" + strings.Join(parts, " ") + ")"
	}
	var b strings.Builder
	if t.Negated {
		b.WriteByte('-')
	}
	if t.Field.IsFreeText() {
		if v := t.Values[0]; v.Quoted {
			b.WriteString(quote(v.Str))
		} else {
			b.WriteString(v.Str) // it could be typed like that, and quotes would change what it means
		}
		return b.String()
	}
	b.WriteString(t.Field.Name)
	b.WriteByte(':')
	for i, v := range t.Values {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(formatValue(t.Field, v))
	}
	for i, c := range t.Bounds {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c.Op.String())
		b.WriteString(formatValue(t.Field, c.Value))
	}
	return b.String()
}

func formatValue(f *Field, v Value) string {
	switch f.Type {
	case Int:
		return strconv.FormatInt(v.Int, 10)
	case Float:
		return strconv.FormatFloat(v.Float, 'f', -1, 64)
	case Bool:
		return strconv.FormatBool(v.Bool)
	case IP:
		return v.Addr.String()
	case Net:
		return v.Prefix.String()
	case Time:
		return v.Time.String()
	case MAC:
		return writeMAC(v)
	case Part:
		if !v.Quoted {
			return v.Str // it could be typed like that, and quotes would change what it means
		}
		return quote(v.Str)
	default:
		if f.CommasInValue {
			return quote(v.Str) // or two short values would read as one
		}
		if f.Dotted && v.Quoted {
			return quote(v.Str)
		}
		if f.Dotted {
			return v.Str // it could be typed like that, and quotes would change what it means
		}
		if v.WithTLS {
			return quoteValue(v.Str + classify.OverTLS)
		}
		return quoteValue(v.Str)
	}
}

// quoteValue writes a filter's value, in quotes unless it's plainly one value.
func quoteValue(s string) string {
	if !plain(s, "-./+:@") {
		return quote(s)
	}
	return s
}

// plain reports whether s is only letters, digits and underscores, with any of the extra
// characters after the first.
func plain(s, extra string) bool {
	for i, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' &&
			(i == 0 || !strings.ContainsRune(extra, r)) {
			return false
		}
	}
	return s != ""
}

// quoting keeps a query in one line, whatever is in a value.
var quoting = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\u000a`, "\r", `\u000d`)

func quote(s string) string {
	return `"` + quoting.Replace(s) + `"`
}

// A Moment is a time in a query: a stretch of the calendar as long as the precision it was
// written with, or an age. Calendar times are UTC unless the query gives an offset.
type Moment struct {
	// UnixMilli and Precision are the start and length of a calendar time.
	UnixMilli int64
	Precision time.Duration
	// Age and Unit are an age, such as 7 and 'd'.
	Age  int64
	Unit byte
}

const day = 24 * time.Hour

// units are the units an age can have.
var units = map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': day, 'w': 7 * day}

// IsAge reports whether the moment is an age.
func (m Moment) IsAge() bool { return m.Unit != 0 }

func (m Moment) String() string {
	if m.IsAge() {
		return strconv.FormatInt(m.Age, 10) + string(m.Unit)
	}
	layout := "2006-01-02T15:04:05.000Z"
	switch m.Precision {
	case day:
		layout = "2006-01-02"
	case time.Minute:
		layout = "2006-01-02T15:04Z"
	case time.Second:
		layout = "2006-01-02T15:04:05Z"
	}
	return time.UnixMilli(m.UnixMilli).UTC().Format(layout)
}

// start and end are the calendar stretch the moment covers.
func (m Moment) start() time.Time { return time.UnixMilli(m.UnixMilli).UTC() }
func (m Moment) end() time.Time   { return m.start().Add(m.Precision) }

// age is how long ago something of this age happened.
func (m Moment) age() time.Duration { return time.Duration(m.Age) * units[m.Unit] }

// An Interval is a stretch of time. A zero From or To leaves that side open.
type Interval struct {
	From, To time.Time
	// AfterFrom leaves out From itself, and ToIncluded takes in To itself.
	AfterFrom, ToIncluded bool
}

// Intervals gives the stretches of time a term on a Time field covers, as of now. A term
// with Values covers any of them, and one with Bounds covers all of them at once.
//
// "<7d" is an age below seven days, so a time later than a week ago. If the field is Ahead,
// it's a time before a week from now. ">2026-12-01" is a time after that day is over, and
// "2026-12-01" is any time during it.
func (t Term) Intervals(now time.Time) []Interval {
	var out []Interval
	for _, v := range t.Values {
		out = append(out, Interval{From: v.Time.start(), To: v.Time.end()})
	}
	for _, b := range t.Bounds {
		out = append(out, b.interval(now, t.Field.Ahead))
	}
	return out
}

func (b Bound) interval(now time.Time, ahead bool) Interval {
	m := b.Value.Time
	if m.IsAge() && ahead {
		at := now.Add(m.age())
		switch b.Op {
		case Less:
			return Interval{To: at}
		case LessEqual:
			return Interval{To: at, ToIncluded: true}
		case Greater:
			return Interval{From: at, AfterFrom: true}
		default:
			return Interval{From: at}
		}
	}
	if m.IsAge() {
		at := now.Add(-m.age())
		switch b.Op {
		case Less:
			return Interval{From: at, AfterFrom: true}
		case LessEqual:
			return Interval{From: at}
		case Greater:
			return Interval{To: at}
		default:
			return Interval{To: at, ToIncluded: true}
		}
	}
	switch b.Op {
	case Less:
		return Interval{To: m.start()}
	case LessEqual:
		return Interval{To: m.end()}
	case Greater:
		return Interval{From: m.end()}
	default:
		return Interval{From: m.start()}
	}
}
