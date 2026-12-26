package absence

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Post is a place that somebody is to keep an eye on: an eye's range, say. While it lasts, its
// silence is an outage, however long it takes. Once it has ended, nothing will come from there any
// more, so nobody waits for it.
//
// Somebody who has left for good has a post without a Space too, which ended when they did, and
// all of their others have ended by then. That's an eye that was revoked, and one that hasn't been
// heard for longer than its outbox keeps anything: nothing can still arrive from it that would
// show otherwise. It's also a switch that nobody reads any more.
//
// A reporter without any post at a place may well be there: that's how it is for one that nobody
// told these rules about.
type Post struct {
	Reporter string
	// Space and Prefix are the place. Without a Prefix it's the whole address space, and without a
	// Space it's everywhere.
	Space  identity.SpaceID
	Prefix netip.Prefix
	// Swept says that it's searched in runs. Then only those can show that nobody is there.
	// Otherwise it's enough to listen, and so it is for an address that the runs leave out.
	Swept bool
	// Attached says that the eye is in that network itself, so that it overhears who's there. Elsewhere, it can only ask.
	Attached bool
	// Every is how often it's searched, or asked who's there. Zero means all the time.
	Every time.Duration
	// From is zero if that isn't known, and Until while it lasts.
	From, Until time.Time
}

// SpeakerLoader is what a Loader implements too, if it knows who answers ARP for others. What such a host answers
// for isn't written down as its own, so that an ARP sweep doesn't find it somewhere says nothing.
type SpeakerLoader interface {
	// SpeakForOthers returns which of the MACs do that, by address space.
	SpeakForOthers(ctx context.Context, org identity.OrgID, macs []identity.MAC) (map[Speaker]bool, error)
}

// Speaker is a MAC in an address space.
type Speaker struct {
	Space identity.SpaceID
	MAC   identity.MAC
}

// PostLoader is what a Loader implements too, if it knows who is to look where. Without it, an eye
// that never comes back holds everything open that it saw last.
type PostLoader interface {
	// Posts returns all of them, those that have ended too, however long ago: something can still be
	// open that was seen from there last.
	Posts(ctx context.Context, org identity.OrgID) ([]Post, error)
}

// place is where a host had an address. If it's only known by its MAC, there's no IP.
type place struct {
	space identity.SpaceID
	ip    netip.Addr
}

// at reports whether a post is at a place. If it isn't known which part of the address space the
// place is in, any post there counts.
func (p Post) at(w place) bool {
	return p.Space == "" || p.Space == w.space && (!p.Prefix.IsValid() || !w.ip.IsValid() || p.Prefix.Contains(w.ip))
}

func (p Post) lasts(now time.Time) bool { return p.Until.IsZero() || p.Until.After(now) }

// standing is what's known of a reporter at a place.
type standing int

const (
	unknown standing = iota // nobody said that it's to look there, or that it ever was
	posted                  // it's to look there
	left                    // it was, and isn't any more
)

// standing returns how a reporter stands at a place, and if it has left, when that was.
func (l listening) standing(reporter string, w place) (standing, time.Time) {
	at, how := time.Time{}, unknown
	for _, p := range l.posts {
		if p.Reporter != reporter || !p.at(w) {
			continue
		}
		if p.lasts(l.now) {
			return posted, time.Time{}
		}
		at, how = latest(at, p.Until), left
	}
	return how, at
}

// gone returns when somebody stopped looking for something for good. They have to have left one of
// the places where it could be, and not to be posted at any other.
func (l listening) gone(reporter string, places []place) (time.Time, bool) {
	var at time.Time
	was := false
	for _, w := range places {
		switch how, t := l.standing(reporter, w); how {
		case posted:
			return time.Time{}, false
		case left:
			at, was = latest(at, t), true
		}
	}
	return at, was
}

// matters returns the places that somebody has to listen at for their silence to mean something:
// not those that they have left, unless that's all there is.
func (l listening) matters(reporter string, places []place) []place {
	if _, gone := l.gone(reporter, places); gone {
		return slices.DeleteFunc(slices.Clone(places), func(w place) bool { how, _ := l.standing(reporter, w); return how != left })
	}
	return slices.DeleteFunc(slices.Clone(places), func(w place) bool { how, _ := l.standing(reporter, w); return how == left })
}

// witness is somebody who has seen something, with the collectors that they saw it with.
type witness struct {
	reporter   string
	last       time.Time
	collectors []collector
	// cache says that it's a switch or a router, whose tables forget hosts on their own schedule.
	cache bool
}

// places returns where they saw it.
func (w witness) places() []place {
	var out []place
	for _, c := range w.collectors {
		out = append(out, c.places()...)
	}
	return out
}

// places returns where a collector could have heard something.
func (c collector) places() []place {
	if len(c.at) == 0 {
		return []place{{space: c.space}}
	}
	var out []place
	for _, ip := range c.at {
		out = append(out, place{c.space, ip})
	}
	return out
}

func isCache(m identity.Method) bool {
	return m == identity.MethodSNMPNeighbors || m == identity.MethodSNMPFDB
}

// testify adds what a source saw to the witnesses.
func testify(list []witness, s identity.Source, c collector) []witness {
	i := slices.IndexFunc(list, func(w witness) bool { return w.reporter == s.Reporter })
	if i < 0 {
		i = len(list)
		list = append(list, witness{reporter: s.Reporter, cache: true})
	}
	w := &list[i]
	c.last = s.Last
	w.last, w.cache = latest(w.last, s.Last), w.cache && isCache(s.Method)
	w.collectors = append(w.collectors, c)
	return list
}

// ending is how something ended that nobody observes any more.
type ending struct {
	at time.Time
	// silent has those who didn't find it, or unwatched lists those who saw it last, if it ended because
	// nobody is left to look.
	silent    []identity.Silence
	unwatched []string
	// unreached says that only routers still listed it, and none of them had reached it any more. old says that there had been
	// no sign of it for as long as that has been written down, so nobody knows when it really was over.
	unreached, old bool
	// seen is when there was a sign of it last, if that's not when it was last observed.
	seen time.Time
	// signedIn says that the last sign of it was a sign-in to the network, and that there was none for a while. Nobody had seen it
	// there, so nobody misses it.
	signedIn bool
}

// sooner takes in that somebody's silence would end it at a time, and that it had lasted until another.
func (e *ending) sooner(at, until time.Time, by string) {
	e.at = earliest(e.at, at)
	if i := slices.IndexFunc(e.silent, func(s identity.Silence) bool { return s.By == by }); i >= 0 {
		e.silent[i].At, e.silent[i].Until = earliest(e.silent[i].At, at), latest(e.silent[i].Until, until)
		return
	}
	e.silent = append(e.silent, identity.Silence{By: by, At: at, Until: until})
}

// still takes in that somebody who had ended it hasn't found it later either.
func (e *ending) still(until time.Time, by string) {
	for i := range e.silent {
		if e.silent[i].By == by {
			e.silent[i].Until = latest(e.silent[i].Until, until)
		}
	}
}

// join adds those whose silence would also have ended it, without changing when it did.
func (e *ending) join(o ending) {
	at := e.at
	for _, s := range o.silent {
		e.sooner(s.At, s.Until, s.By)
	}
	e.at = at
}

// inOrder returns the silent by when they would have ended it, and by name.
func (e *ending) inOrder() []identity.Silence {
	return slices.SortedFunc(slices.Values(e.silent), func(a, b identity.Silence) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.By, b.By)) })
}

// quiet works out whether something is over that was last observed at a time, by the silence of
// those who had seen it. sweeps returns the time in which somebody has searched for it in runs, in
// vain, since a given time. It returns false if their runs leave it out.
//
//   - Those who saw it around that time are asked first, each by themselves: it's over as soon as
//     one of them has listened for the freshness interval and heard nothing. The outages and gaps of
//     the others don't matter. What a switch has forgotten only counts if no eye had seen it.
//   - Once all of those have left for good, whoever else is to look there takes over, and so does
//     whoever else has ever seen it there. They get the whole interval too, from then on.
//   - If there's nobody, it's over at the end of that interval.
func (r *Rules) quiet(l listening, last time.Time, freshness time.Duration, all []witness,
	sweeps func(reporter string, since time.Time) ([]span, bool)) (ending, bool) {
	recent := func(t time.Time) bool { return !t.Before(last.Add(-freshness)) }
	var saw []witness
	for _, cache := range []bool{false, true} {
		for _, w := range all {
			if w.cache == cache && recent(w.last) {
				w.collectors = slices.DeleteFunc(slices.Clone(w.collectors), func(c collector) bool { return !recent(c.last) })
				saw = append(saw, w)
			}
		}
		if len(saw) > 0 {
			break
		}
	}
	if len(saw) == 0 {
		return ending{}, false
	}
	var end ending
	for _, w := range saw {
		if t, ok := l.quietFor(freshness, last, w.collectors); ok {
			end.sooner(t, l.now, w.reporter)
		}
	}
	if !end.at.IsZero() {
		return end, true
	}
	from := last
	var gone []string
	var places []place
	for _, w := range saw {
		t, left := l.gone(w.reporter, w.places())
		if !left {
			return ending{}, false
		}
		from, gone, places = latest(from, t), append(gone, w.reporter), append(places, w.places()...)
	}

	others := map[string]bool{}
	for _, p := range l.posts {
		if slices.Contains(gone, p.Reporter) || !p.lasts(l.now) {
			continue
		}
		for _, w := range places {
			if !w.ip.IsValid() || !p.at(w) {
				continue // where a MAC was isn't known, so neither is who else would hear it
			}
			c := collector{reporter: p.Reporter, space: w.space, at: []netip.Addr{w.ip}}
			if p.Swept && sweeps != nil {
				c.runs, c.hasRuns = sweeps(p.Reporter, from)
			}
			others[p.Reporter] = true
			if t, ok := l.quietFor(max(freshness, 2*p.Every), from, []collector{c}); ok {
				end.sooner(t, l.now, p.Reporter)
			}
		}
	}
	for _, w := range all {
		if _, left := l.gone(w.reporter, w.places()); left || others[w.reporter] || slices.Contains(gone, w.reporter) {
			continue
		}
		others[w.reporter] = true
		if t, ok := l.quietFor(freshness, from, w.collectors); ok {
			end.sooner(t, l.now, w.reporter)
		}
	}
	if len(others) > 0 {
		return end, !end.at.IsZero()
	}
	slices.SortFunc(gone, func(a, b string) int { return cmp.Compare(a, b) })
	at := from.Add(r.cfg.Freshness)
	return ending{at: at, unwatched: gone}, !at.After(l.now)
}
