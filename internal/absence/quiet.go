package absence

import (
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Watch is a stretch of time in which a collector was running as configured, and could report
// what it found.
type Watch struct {
	// Reporter is the eye, or the switch if its tables are what's collected: the same name that
	// its evidence carries.
	Reporter string
	// Method and Space narrow it down to one collector. Empty means all of the reporter's.
	Method identity.Method
	Space  identity.SpaceID
	// Prefix narrows it down to the addresses in there: the collector didn't work everywhere, but there
	// it did. The zero Prefix means everywhere.
	Prefix netip.Prefix
	// Until is zero while it lasts.
	From, Until time.Time
}

// Gap is a stretch of time from which an eye's evidence was thrown away. It's about all that the
// eye watches, whatever kind of evidence was lost, unless Overheard is set. Then only something of
// what the eye overheard is missing, and all that it looked up by itself is there.
type Gap struct {
	Reporter    string
	From, Until time.Time
	Overheard   bool
}

// about reports whether what a method would have found can be missing. No method means any of them.
func (g Gap) about(m identity.Method) bool {
	switch m {
	case "", identity.MethodARP, identity.MethodND, identity.MethodDHCP, identity.MethodDHCPv6,
		identity.MethodMDNS, identity.MethodSSDP, identity.MethodNetBIOS, identity.MethodLLDP, identity.MethodCDP:
		return true
	}
	return !g.Overheard
}

// span is a stretch of time, both ends included.
type span struct{ from, until time.Time }

// collector is one source of evidence whose silence counts.
type collector struct {
	reporter string
	method   identity.Method
	space    identity.SpaceID
	// method is empty if any of its collectors will do.
	// at are the addresses that it could have been heard at. If there are none, it isn't known where that
	// would have been.
	at []netip.Addr
	// runs is set for a method that works in runs, at a known address. It's the time from one
	// complete run to the next.
	runs    []span
	hasRuns bool
	// last is when it last saw what it's asked about.
	last time.Time
}

// listening is what's known about when eyes could hear.
type listening struct {
	watches []Watch
	gaps    []Gap
	posts   []Post
	now     time.Time
}

// lost reports whether answers to an eye's runs can be missing between two times.
func (l listening) lost(reporter string, from, until time.Time) bool {
	return slices.ContainsFunc(l.gaps, func(g Gap) bool {
		return g.Reporter == reporter && !g.Overheard && !g.From.After(until) && !g.Until.Before(from)
	})
}

// quietFor returns when all the collectors together had been listening for long enough since a
// time. It returns false if that hasn't happened yet, or if there's nobody to listen.
//
// An outage only stops the clock: nothing was heard, and nothing was missed. A gap starts it
// over, because what was lost may have been what we're waiting to hear.
func (l listening) quietFor(enough time.Duration, since time.Time, collectors []collector) (time.Time, bool) {
	if len(collectors) == 0 {
		return time.Time{}, false
	}
	heard := []span{{since, l.now}}
	var gaps []span
	for _, c := range collectors {
		if heard = l.while(heard, c); c.hasRuns {
			heard = intersect(heard, union(c.runs))
		}
		for _, g := range l.gaps {
			if g.Reporter == c.reporter && g.about(c.method) {
				gaps = append(gaps, span{g.From, g.Until})
			}
		}
	}
	from := since
	for _, g := range append(union(gaps), span{l.now, l.now}) {
		left := enough
		for _, s := range intersect(heard, []span{{from, g.from}}) {
			if lasted := s.until.Sub(s.from); lasted < left {
				left -= lasted
				continue
			}
			return s.from.Add(left), true
		}
		from = latest(from, g.until)
	}
	return time.Time{}, false
}

// while returns the part of some time in which a collector was listening, everywhere that matters.
func (l listening) while(heard []span, c collector) []span {
	in := func(where func(netip.Prefix) bool) []span {
		var mine []span
		for _, w := range l.watches {
			if w.Reporter != c.reporter || w.Method != "" && c.method != "" && w.Method != c.method || w.Space != "" && w.Space != c.space || !where(w.Prefix) {
				continue
			}
			until := w.Until
			if until.IsZero() {
				until = l.now
			}
			mine = append(mine, span{w.From, until})
		}
		return union(mine)
	}
	if len(c.at) == 0 {
		heard = intersect(heard, in(func(p netip.Prefix) bool { return !p.IsValid() }))
		if on, known := l.onPost(c.reporter, place{space: c.space}); known {
			heard = intersect(heard, on)
		}
		return heard
	}
	for _, w := range l.matters(c.reporter, c.places()) {
		heard = intersect(heard, in(func(p netip.Prefix) bool { return !p.IsValid() || p.Contains(w.ip) }))
		if on, known := l.onPost(c.reporter, w); known {
			heard = intersect(heard, on)
		}
	}
	return heard
}

// onPost returns the time in which a reporter was to look at a place. It returns false if nobody
// knows.
func (l listening) onPost(reporter string, w place) ([]span, bool) {
	var out []span
	for _, p := range l.posts {
		if p.Reporter != reporter || !p.at(w) {
			continue
		}
		until := p.Until
		if p.lasts(l.now) {
			until = l.now
		}
		out = append(out, span{p.From, until})
	}
	return union(out), len(out) > 0
}

// union puts spans in order, and joins those that touch.
func union(spans []span) []span {
	spans = slices.DeleteFunc(slices.Clone(spans), func(s span) bool { return s.until.Before(s.from) })
	slices.SortFunc(spans, func(a, b span) int { return a.from.Compare(b.from) })
	var out []span
	for _, s := range spans {
		if n := len(out); n > 0 && !s.from.After(out[n-1].until) {
			out[n-1].until = latest(out[n-1].until, s.until)
			continue
		}
		out = append(out, s)
	}
	return out
}

// intersect returns the time that's in both lists. Each is a union.
func intersect(a, b []span) []span {
	var out []span
	for i, j := 0, 0; i < len(a) && j < len(b); {
		s := span{latest(a[i].from, b[j].from), a[i].until}
		if b[j].until.Before(s.until) {
			s.until = b[j].until
			j++
		} else {
			i++
		}
		if s.from.Before(s.until) {
			out = append(out, s)
		}
	}
	return out
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// earliest returns the earlier time, ignoring zero times.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// stamp normalizes a time to what the identity engine compares and Postgres stores.
func stamp(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC().Truncate(time.Microsecond)
}
