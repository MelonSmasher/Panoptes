package query

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestParseSpans(t *testing.T) {
	t.Parallel()
	// Every term's span covers exactly the text it came from, minus sign included.
	const text = `  é -port:22,"80"  OR(vendor:"Example, Inc" "two words")192.0.2.1`
	p := &parser{text: text, reg: Default(), phase: 3}
	tree := p.parse()
	if len(p.errors) > 0 {
		t.Fatal(p.errors)
	}
	var got []string
	var walk func(*node)
	walk = func(n *node) {
		if n.op == leaf {
			got = append(got, text[n.term.Span.Start:n.term.Span.End])
		}
		for _, k := range n.kids {
			walk(k)
		}
	}
	walk(tree)
	want := []string{"é", `-port:22,"80"`, `vendor:"Example, Inc"`, `"two words"`, "192.0.2.1"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Error(diff)
	}
}

func TestSpanUTF16(t *testing.T) {
	t.Parallel()
	const text = `é😀 port:x`
	q := Parse(text, Options{})
	if len(q.Errors) != 1 {
		t.Fatalf("errors: %v", q.Errors)
	}
	s := q.Errors[0].Span
	if text[s.Start:s.End] != "x" {
		t.Errorf("the error covers %q", text[s.Start:s.End])
	}
	if got, want := s.UTF16(text), (Span{9, 10}); got != want {
		t.Errorf("UTF16 = %v, want %v", got, want)
	}
}

func TestParseWhitespace(t *testing.T) {
	t.Parallel()
	// Any white space separates terms, including what a pasted query might bring along.
	q := Parse("\tport:22\n\u00a0ssh\r\n OR\ttelnet ", Options{})
	if got, want := q.Normalized, "port:22 (ssh OR telnet)"; got != want || q.Err() != nil {
		t.Errorf("Normalized = %q, %v, want %q", got, q.Err(), want)
	}
	// Inside quotes it's kept, and written in a way that leaves the query in one line.
	q = Parse("\"a\nb\"", Options{})
	if got, want := q.Normalized, `"a\u000ab"`; got != want {
		t.Errorf("Normalized = %q, want %q", got, want)
	}
}

func TestParseLimits(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		text string
		code Code
	}{
		"longest":             {strings.Repeat(" ", MaxLength-1) + "a", ""},
		"too long":            {strings.Repeat(" ", MaxLength) + "a", CodeTooComplex},
		"longer when quoted":  {`"` + strings.Repeat(`\ `, MaxLength/2-2) + `a"`, CodeTooComplex},
		"deep":                {strings.Repeat("(", MaxDepth) + "a" + strings.Repeat(")", MaxDepth), ""},
		"too deep":            {strings.Repeat("(", MaxLength), CodeTooComplex},
		"deeper when grouped": {strings.Repeat("(a a OR ", MaxDepth) + "a" + strings.Repeat(")", MaxDepth), CodeTooComplex},
		"not text":            {"a\xff", CodeSyntax},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q := Parse(tt.text, Options{})
			switch {
			case tt.code == "" && q.Err() != nil:
				t.Errorf("rejected: %v", q.Err())
			case tt.code != "" && (len(q.Errors) != 1 || q.Errors[0].Code != tt.code):
				t.Errorf("errors: %v, want one %s", q.Errors, tt.code)
			case tt.code != "" && q.Normalized != "":
				t.Errorf("a rejected query has a normalized form")
			}
		})
	}
}

func TestIntervals(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	at := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for value, want := range map[string][]Interval{
		"<24h":                      {{From: at("2026-12-09T12:00:00Z"), AfterFrom: true}},
		"<=7d":                      {{From: at("2026-12-03T12:00:00Z")}},
		">2w":                       {{To: at("2026-11-26T12:00:00Z")}},
		">=30m":                     {{To: at("2026-12-10T11:30:00Z"), ToIncluded: true}},
		">2026-12-01":               {{From: at("2026-12-02T00:00:00Z")}},
		">=2026-12-01":              {{From: at("2026-12-01T00:00:00Z")}},
		"<2026-12-01":               {{To: at("2026-12-01T00:00:00Z")}},
		"<=2026-12-01":              {{To: at("2026-12-02T00:00:00Z")}},
		"2026-12-01":                {{From: at("2026-12-01T00:00:00Z"), To: at("2026-12-02T00:00:00Z")}},
		"2026-12-01T10:15":          {{From: at("2026-12-01T10:15:00Z"), To: at("2026-12-01T10:16:00Z")}},
		"2026-12-01T10:15:20-05:00": {{From: at("2026-12-01T15:15:20Z"), To: at("2026-12-01T15:15:21Z")}},
		"2026-12-01T10:15:20.5Z":    {{From: at("2026-12-01T10:15:20.5Z"), To: at("2026-12-01T10:15:20.501Z")}},
		"2026-12-01,2026-12-05": {
			{From: at("2026-12-01T00:00:00Z"), To: at("2026-12-02T00:00:00Z")},
			{From: at("2026-12-05T00:00:00Z"), To: at("2026-12-06T00:00:00Z")},
		},
		">1d,<7d": {
			{To: at("2026-12-09T12:00:00Z")},
			{From: at("2026-12-03T12:00:00Z"), AfterFrom: true},
		},
	} {
		q := Parse("first_seen:"+value, Options{})
		if err := q.Err(); err != nil {
			t.Errorf("%s: %v", value, err)
			continue
		}
		if diff := cmp.Diff(want, q.Alternatives[0].Device[0].Intervals(now)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", value, diff)
		}
	}
}

// FuzzParse checks that nothing makes the parser fail, and that a query's normalized form
// always reads back as a query that means the same.
func FuzzParse(f *testing.F) {
	for _, file := range queryFiles(f) {
		for _, cq := range file.Queries {
			f.Add(cq.Text, cq.Phase, cq.Window)
		}
	}
	f.Add("(a OR b) "+strings.Repeat("port:>1 ", 399), 3, 30) // the defaults are one too many
	for _, text := range []string{"version:4.96~rc", "'-ssh", "'192.0.2.10", "a 'OR b", "-'-ssh", "'NOT ssh", "name:'a b", "host:.192.0.2.1", "title:‘a b’ ’c"} {
		f.Add(text, lastPhase, 0)
	}
	f.Fuzz(func(t *testing.T, text string, phase, window int) { readsBack(t, text, phase, window) })
}

// readsBack checks that a query's normalized form means the same as the query, and returns whether there is one.
func readsBack(t *testing.T, text string, phase, window int) bool {
	t.Helper()
	opts := Options{Phase: phase, WindowDays: window}
	q := Parse(text, opts)
	for _, is := range slices.Concat(q.Errors, q.Warnings) {
		if is.Span.Start < 0 || is.Span.Start > is.Span.End || is.Span.End > len(text) {
			t.Errorf("%v is outside the query", is)
		}
	}
	if q.Err() != nil {
		return false
	}
	// The defaults are written out, so they hold even if the settings change.
	for _, o := range []Options{opts, {Phase: phase}, {Phase: phase, WindowDays: 7}} {
		if window <= 0 && o.WindowDays > 0 {
			continue // there was no default to write out
		}
		again := Parse(q.Normalized, o)
		if err := again.Err(); err != nil {
			t.Fatalf("%q was normalized to %q, which doesn't parse: %v", text, q.Normalized, err)
		}
		if again.Normalized != q.Normalized {
			t.Errorf("%q was normalized to %q, and that to %q", text, q.Normalized, again.Normalized)
		}
		if diff := cmp.Diff(q.Alternatives, again.Alternatives, cmp.Comparer(Term.is)); diff != "" {
			t.Errorf("%q and its normalized form %q differ:\n%s", text, q.Normalized, diff)
		}
	}
	return true
}

func TestQuoted(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		`"a\"b"`: `a"b`, `"a\\b"`: `a\b`, `"C:\new\path"`: `C:\new\path`,
		`"a\u000ab"`: "a\nb", `"\u202Eab"`: "\u202eab", `"\\u000a"`: `\u000a`,
		`"\u00"`: `\u00`, `"\users"`: `\users`, `"\u0000"`: `\u0000`, `"\ud800"`: `\ud800`, `"\u+00a"`: `\u+00a`, `"\u"`: `\u`,
	} {
		q := Parse("tag:"+text, Options{})
		if err := q.Err(); err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if got := q.Alternatives[0].Device[0].Values[0].Str; got != want {
			t.Errorf("%s is read as %q, want %q", text, got, want)
		}
		if again := Parse(q.Normalized, Options{}); again.Normalized != q.Normalized {
			t.Errorf("%s: %s becomes %s", text, q.Normalized, again.Normalized)
		}
	}
}
