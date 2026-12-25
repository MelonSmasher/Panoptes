package rules

import "time"

// forgetAfter is how long a match has to be gone before it's new when it comes back. A device
// that's switched off at night would cause an alert every morning otherwise.
const forgetAfter = 24 * time.Hour

// Mode says when to tell about a match.
type Mode string

const (
	// New is once, when it's new.
	New Mode = "new"
	// EveryTime is again and again, as long as it's still being seen.
	EveryTime Mode = "every_time"
)

// key is what a match is known by.
type key struct{ device, place string }

func (m Match) key() key { return key{m.DeviceID, m.Place} }

// known is what a rule remembers of a match.
type known struct {
	// Told is when people were last told about it, or would have been if it had been news.
	Told time.Time
	// Gone is when the search first didn't find it any more. It's zero as long as it does.
	Gone time.Time
}

// look is one time that a rule's search ran.
type look struct {
	mode   Mode
	repeat time.Duration
	// before is when it ran the last time. It's zero if this is where the rule starts: nothing's
	// news then.
	before, now time.Time
	ignored     []Ignored
}

// decide compares what a search found with what's known from before. It returns the matches to tell
// about, and what's to be known from now on. Whatever isn't in there can be forgotten.
func (l look) decide(have map[key]known, found []Match) (tell []Match, next map[key]known) {
	next = map[key]known{}
	starts := l.before.IsZero()
	// What's later than now was written while the clock was ahead, and counts as now.
	past := func(t time.Time) time.Time {
		if t.After(l.now) {
			return l.now
		}
		return t
	}
	l.before = past(l.before)
	seen := map[key]bool{}
	for _, m := range found {
		k := m.key()
		if seen[k] {
			continue // different parts of the search can find the same
		}
		seen[k] = true
		was, old := have[k]
		if !old && m.formerPlace != "" {
			was, old = have[key{m.DeviceID, m.formerPlace}]
		}
		was.Told, was.Gone = past(was.Told), past(was.Gone)
		// Only time in which somebody looked counts. After an outage, everything is as it was.
		old = old && !starts && (was.Gone.IsZero() || l.before.Sub(was.Gone) < forgetAfter)
		news := !old
		if l.mode == EveryTime && old {
			news = l.now.Sub(was.Told) >= l.repeat && m.LastSeen.After(was.Told)
		}
		if news {
			was.Told = l.now
			if !starts && !ignores(l.ignored, m) {
				tell = append(tell, m)
			}
		}
		was.Gone = time.Time{}
		next[k] = was
	}
	for k, was := range have {
		if seen[k] || starts {
			continue
		}
		was.Told, was.Gone = past(was.Told), past(was.Gone)
		if was.Gone.IsZero() {
			was.Gone = l.now
		}
		if l.now.Sub(was.Gone) < forgetAfter {
			next[k] = was
		}
	}
	return tell, next
}
