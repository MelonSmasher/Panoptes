package identity

import (
	"slices"
	"time"
)

// Span is a stretch of time in which something was observed again and again, never with a
// gap longer than the freshness window between two observations.
type Span struct {
	// First and Last are the first and last observations.
	First, Last time.Time
	// From and Until widen that by each observation's freshness window. An answer that
	// carries no MAC counts as recently observed anywhere between them.
	From, Until time.Time
}

// addSpan adds one observation. The result is the union of every observation's window, so
// it doesn't depend on the order they arrive in.
func addSpan(spans []Span, at time.Time, window time.Duration) []Span {
	n := Span{First: at, Last: at, From: at.Add(-window), Until: at.Add(window)}
	out := make([]Span, 0, len(spans)+1)
	for _, s := range spans {
		if s.Until.Before(n.From) || n.Until.Before(s.From) {
			out = append(out, s)
			continue
		}
		n = Span{
			First: earliest(n.First, s.First), Last: latest(n.Last, s.Last),
			From: earliest(n.From, s.From), Until: latest(n.Until, s.Until),
		}
	}
	out = append(out, n)
	slices.SortFunc(out, func(a, b Span) int { return a.From.Compare(b.From) })
	return out
}

// pruneSpans forgets spans that ended more than horizon before the newest one did.
func pruneSpans(spans []Span, horizon time.Duration) []Span {
	if len(spans) < 2 {
		return spans
	}
	oldest := spans[len(spans)-1].Until.Add(-horizon)
	return slices.DeleteFunc(spans, func(s Span) bool { return s.Until.Before(oldest) })
}

// earliest returns the earlier time, ignoring zero times.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// stamp normalizes a time to what Postgres stores: UTC, in microseconds. Comparing a
// stored time with a fresh one would otherwise find differences that mean nothing.
func stamp(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC().Truncate(time.Microsecond)
}

func covers(spans []Span, at time.Time) bool {
	return slices.ContainsFunc(spans, func(s Span) bool { return within(at, s.From, s.Until) })
}
