// Package connected works out how long devices were connected: from when to when, by the MAC address.
//
// That comes from the switches' forwarding tables. A switch is read every few minutes, and most of them forget a device after 5
// minutes of silence, so a time is only right to within some minutes, and silence alone doesn't mean that somebody has left.
//
//   - A time begins with the sign-in, if there was one within 15 minutes before the first reading that had the device, and after the
//     reading before that. Otherwise with that reading. The device was heard until the last reading that had it.
//   - Whoever is back at the same site within 45 minutes hasn't been away, wherever they're back. So a walk from one access point to
//     the next is one time. The gaps that were measured in a large network have their valley between 45 and 60 minutes.
//   - A device that's alone on its port stays plugged in for as long as the port has its link, for up to a day. That's written down
//     beside when it was heard, and says nothing about a person: a dock keeps the link when the laptop is gone, and so does a small
//     switch on the desk. Whatever is about people, and every sum of hours, goes by when it was heard.
//   - Time in which the switch wasn't read isn't silence, for up to 4 hours. After more than that, nobody can say that the device was
//     there all along. Then one time ends, or a bit later, and another one begins, or a bit earlier.
//   - An address has one time at a time. If switches at two sites have it at once, that's one time with two places.
//
// Ingest keeps the tables for two days, and those of a switch that's deleted go with it. So once an hour, Run writes the times down, with
// when the device was last heard until then. That's one more thing that's known about an address the next time, beside the tables: it goes on in
// whatever overlaps it, and nothing takes any of it back. So readings that come late can make a time longer, and never shorter.
//
// List does the same for a page, without writing.
package connected

import (
	"cmp"
	"slices"
	"time"
)

const (
	// away is how long nobody may have seen a device for it to have been there all along.
	away = 45 * time.Minute
	// quiet is how long after the last reading that had it a device still counts as being there: the switch forgets it before it's gone.
	quiet = 15 * time.Minute
	// asleep is how long the link of its port speaks for a device that says nothing.
	asleep = 24 * time.Hour
	// unread is how long a switch may not have been read without anybody's time ending.
	unread = 4 * time.Hour
	// late is how old the newest reading of a table can be at the most to say who's there now, for one that's read every 5 minutes. The
	// same goes for a gap between two readings. For one that's read less often, it's three times that.
	late = 30 * time.Minute
	// signedIn is how long before the first reading somebody can have signed in.
	signedIn = 15 * time.Minute
	// linksRead is how old the newest reading of a port's link can be. They're read every 15 minutes.
	linksRead = 50 * time.Minute
)

// Time is a time in which a MAC address was connected.
type Time struct {
	MAC string
	// Heard is when the device was heard for the last time, and Until until when it was plugged in, which can be later. Until is zero as long as
	// it still is.
	From, Heard, Until time.Time
	// Here says that the device is there now, and not only plugged in. That's only known for the moment, so nobody writes it down.
	Here bool
	// Earlier says that it can have been there before, and Later that it can have stayed: nobody read the switch then.
	Earlier, Later bool
}

func (t Time) open() bool { return t.Until.IsZero() }

// equal says that there's nothing new to write down.
func (t Time) equal(o Time) bool {
	return t.From.Equal(o.From) && t.Heard.Equal(o.Heard) && t.Until.Equal(o.Until) && t.Earlier == o.Earlier && t.Later == o.Later
}

// sound says that times are in order, don't overlap, and don't end before they begin.
func sound(list []Time) bool {
	for i, t := range list {
		if t.Heard.Before(t.From) || !t.open() && t.Until.Before(t.Heard) || i > 0 && (list[i-1].open() || list[i-1].Until.After(t.From)) {
			return false
		}
	}
	return true
}

// place is a port of a switch, and table one of its forwarding tables.
type (
	place struct{ Switch, Port string }
	table struct{ Switch, Context string }
)

// run is a stretch in which each reading of a table had the address on a port.
type run struct {
	Table table
	Place place
	Site  string
	// Exact says that the device was plugged in there, and not only somewhere behind.
	Exact bool
	// Last is the last reading that had it. There says that this is the newest one.
	First, Last time.Time
	There       bool
	// Before and After are the readings before the first and after the last one, or zero. Oldest and Newest are those of the table
	// that are still known.
	Before, After, Oldest, Newest time.Time
	Every                         time.Duration
	// ended is until when ingest had the address located there, or zero if it still has.
	ended time.Time
}

// late is after how long without a reading the table counts as unread.
func (r run) late() time.Duration { return lateFor(r.Every) }

func lateFor(every time.Duration) time.Duration { return max(late, 3*every) }

// unreadIn finds when a table wasn't read, by its readings in order and how often it should be.
func unreadIn(polls []time.Time, every time.Duration) (out []span) {
	for i := 1; i < len(polls); i++ {
		if polls[i].Sub(polls[i-1]) > lateFor(every) {
			out = append(out, span{polls[i-1], polls[i]})
		}
	}
	return out
}

// span is a stretch of time in which nobody knows something: between two readings.
type span struct{ After, By time.Time }

func (s span) length() time.Duration { return s.By.Sub(s.After) }

// link is what's known about the link of a port.
type link struct {
	Up   bool
	Read time.Time
	// On are the runs of all addresses on the port.
	On []onPort
	// Lost is when it was gone, in order. It can have come back at once.
	Lost []span
}

// onPort is a run of an address on a port. Last is zero if it's there now.
type onPort struct {
	MAC         string
	First, Last time.Time
}

// known is all that the times of an address go by.
type known struct {
	MAC     string
	Runs    []run
	SignIns []time.Time
	// Written are the times that are written down, as far as the runs can have something to do with them.
	Written []Time
	// Unread is when a table wasn't read although it should have been.
	Unread map[table][]span
	Links  map[place]link
}

// piece is a stretch in which the device was there: a run, a part of one between two long gaps, or a time that's written down.
type piece struct {
	run
	earlier, later bool
	// began is the beginning of the whole run, also of the part that nobody knows the readings of any more.
	began time.Time
	// written says that it's a time that's written down, and until is its Until. Nobody knows any more where that was.
	written bool
	until   time.Time
}

// pieces cuts a run where nobody can say that the device was there all along.
func (k known) pieces(r run, now time.Time) []piece {
	// Rows of runs and of readings are deleted one after the other, and the readings that this one is from can be gone already.
	if r.Last.Before(r.Oldest) {
		return nil
	}
	p := piece{run: r, began: r.First}
	// A run that's still going on is kept from its beginning, but nobody can tell any more whether the switch was read all that time. What was
	// written down back then has the beginning.
	if p.First.Before(r.Oldest) {
		p.First, p.Before = r.Oldest, time.Time{}
	}
	p.earlier = p.Before.IsZero() || p.First.Sub(p.Before) > r.late()
	var out []piece
	for _, s := range k.Unread[r.Table] {
		if s.After.Before(p.First) || s.By.After(r.Last) || s.length() <= unread {
			continue
		}
		part := p
		part.Last, part.There, part.After, part.later = s.After, false, s.By, true
		out = append(out, part)
		p.First, p.Before, p.earlier = s.By, s.After, true
	}
	if p.There {
		p.later = now.Sub(r.Newest) > r.late()
		p.There = !p.later
	} else {
		p.later = !r.After.IsZero() && r.After.Sub(r.Last) > r.late()
	}
	return append(out, p)
}

// silence is how long nobody has seen the device between two moments, although the table was read.
func (k known) silence(t table, from, to time.Time) time.Duration {
	d := to.Sub(from)
	for _, s := range k.Unread[t] {
		if !s.After.Before(from) && !s.By.After(to) && s.length() <= unread {
			d -= s.length()
		}
	}
	return d
}

// linkUntil returns until when the link of its port says that a silent device is still plugged in, up to some moment. That's the
// last reading that had the device, if the link says nothing.
func (k known) linkUntil(p piece, to time.Time) time.Time {
	l, ok := k.Links[p.Place]
	if !ok || !p.Exact || p.later {
		return p.Last
	}
	for _, o := range l.On {
		switch {
		case o.MAC == k.MAC:
		case o.First.After(p.Last): // whoever came later has the link from then on, and says nothing about the time before
			if o.First.Before(to) {
				to = o.First
			}
		case o.Last.IsZero() || !o.Last.Before(p.began):
			return p.Last // it's the link of whatever both of them are behind
		}
	}
	for _, s := range l.Lost {
		if s.By.After(p.Last) && s.After.Before(to) {
			if to = s.After; !to.After(p.Last) {
				return p.Last
			}
			break
		}
	}
	if to.Sub(p.Last) > asleep {
		return p.Last
	}
	return to
}

// going is a time while it's put together.
type going struct {
	Time
	// last is the piece that says how it ends. start is the first one that's from a table, if any is, and written the last one that's written down.
	last, start, written piece
}

func (g *going) hasRun() bool { return !g.start.First.IsZero() }

// times works out when the address was connected, the first time first.
func (k known) times(now time.Time) []Time {
	var list []piece
	for _, r := range k.Runs {
		list = append(list, k.pieces(r, now)...)
	}
	for _, t := range k.Written {
		list = append(list, piece{run: run{First: t.From, Last: t.Heard}, earlier: t.Earlier, later: t.Later, written: true, until: t.Until})
	}
	slices.SortStableFunc(list, func(a, b piece) int {
		return cmp.Or(a.First.Compare(b.First), yes(a.written)-yes(b.written), a.Last.Compare(b.Last))
	})
	var all []*going
	// seen has the last run of each table, and in which of the times that is.
	type at struct {
		piece
		in int
	}
	seen := map[table]at{}
	for _, p := range list {
		g := &going{Time: Time{MAC: k.MAC, From: p.First, Earlier: p.earlier}, last: p}
		to := len(all) // which one it goes on in
		if to > 0 && !p.First.After(all[to-1].last.Last) {
			to--
		}
		if p.written {
			g.written = p
		} else {
			for _, x := range seen {
				if x.Site == p.Site && k.silence(x.Table, x.Last, p.First) <= away {
					to = min(to, x.in)
				}
			}
			var done time.Time
			if to > 0 {
				done = all[to-1].last.Last
			}
			g.start, g.From = p, k.beginning(p, done)
			if x, is := seen[p.Table]; !is || p.Last.After(x.Last) {
				seen[p.Table] = at{p, to}
			}
		}
		// If it was seen somewhere else meanwhile, that's all one time.
		for i := len(all) - 1; i >= to; i-- {
			all[i].add(g)
			g = all[i]
		}
		all = append(all[:to], g)
		for t, x := range seen {
			x.in = min(x.in, to)
			seen[t] = x
		}
	}
	out := make([]Time, len(all))
	for i, g := range all {
		if i+1 < len(all) {
			out[i] = k.endBefore(g, all[i+1])
		} else {
			out[i] = k.end(g, now)
		}
	}
	return out
}

func yes(b bool) int {
	if b {
		return 1
	}
	return 0
}

// add makes one time of two. The other one doesn't begin before this one, but for a sign-in.
func (g *going) add(o *going) {
	if o.From.Before(g.From) {
		g.From = o.From
	}
	if o.written.written {
		// The readings from before are deleted, and back then somebody knew how it began.
		if g.hasRun() && o.written.First.Equal(g.start.First) && g.start.Before.IsZero() {
			g.Earlier = o.written.earlier
		}
		if !g.written.written || o.written.Last.After(g.written.Last) {
			g.written = o.written
		}
	}
	if !g.hasRun() {
		g.start = o.start
	}
	if o.last.tells(g.last) {
		g.last = o.last
	}
}

// tells says that a piece knows more than another one about how a time ends. If both of them go equally far, that's the one that's from a table,
// then the one that's still there, then the one that knows that it isn't, and then the one that knows the port.
func (p piece) tells(o piece) bool {
	return cmp.Or(p.Last.Compare(o.Last), yes(!p.written)-yes(!o.written), yes(p.There)-yes(o.There), yes(!p.later)-yes(!o.later), yes(p.Exact)-yes(o.Exact)) > 0
}

// beginning is the sign-in with which a piece began, or its first reading. A sign-in only counts if there's a reading shortly before that which
// didn't have the device yet. done is until when the device was heard before it.
func (k known) beginning(p piece, done time.Time) time.Time {
	from := p.First
	for _, at := range k.SignIns {
		if at.Before(from) && p.First.Sub(at) <= signedIn && !p.earlier && at.After(p.Before) && at.After(done) {
			from = at
		}
	}
	return from
}

// over says how a time ends if only what's written down can tell. That's so as well if some of the readings that it went by are deleted: those of
// whoever had the port with it, or those of where the device was next.
func (k known) over(g, next *going) (t Time, is bool) {
	p, w := g.last, g.written
	t = g.Time
	t.Heard, t.Until, t.Later = p.Last, p.Last, p.later
	switch {
	case w.written && w.Last.Equal(p.Last) && !w.until.IsZero() && (p.written || !w.later && (p.began.Before(p.Oldest) || next != nil && next.From.Before(k.oldest()))):
		t.Until, t.Later = w.until, w.later
		return t, true
	case p.written: // it wasn't over, and nothing is left that says what has become of it
		t.Later = true
		return t, true
	}
	return t, false
}

// endBefore says how a time ends that has another one after it.
func (k known) endBefore(g, next *going) Time {
	t, is := k.over(g, next)
	if !is {
		seen := next.From
		if next.hasRun() {
			seen = next.start.First // the sign-in was before that, and plugging it in as well
		}
		// If it turns up somewhere else and the link was never lost, that wasn't the device's.
		if until := k.linkUntil(g.last, seen); until.Before(seen) || next.start.Place == g.last.Place && next.start.Exact {
			t.Until = until
		}
	}
	if t.Until.After(next.From) {
		t.Until = next.From // it was plugged in anew
	}
	return t
}

// end says how the last time ends, unless the device is still there.
func (k known) end(g *going, now time.Time) Time {
	t, is := k.over(g, nil)
	if is {
		return t
	}
	p := g.last
	until, l := k.linkUntil(p, now), k.Links[p.Place]
	switch {
	case p.There, !p.later && now.Sub(p.Newest) <= p.late() && now.Sub(p.Last) <= quiet:
		t.Here, t.Until, t.Later = true, time.Time{}, false
	case !until.After(p.Last):
	case until.Before(now): // the link was lost, or somebody else has the port
		t.Until = until
	case l.Up && now.Sub(l.Read) <= linksRead:
		t.Until = time.Time{}
	case l.Up && l.Read.After(p.Last): // nobody has read the port for a while
		t.Until, t.Later = l.Read, true
	}
	return t
}

// oldest is the moment from which on no readings of any table are deleted yet.
func (k known) oldest() (at time.Time) {
	for _, r := range k.Runs {
		if r.Oldest.After(at) {
			at = r.Oldest
		}
	}
	return at
}

// since is the moment from which on the runs can have something to do with what's written down, which is beside the last time before it.
func (k known) since(now time.Time) time.Time {
	for _, r := range k.Runs {
		for _, p := range k.pieces(r, now) {
			if p.First.Before(now) {
				now = p.First
			}
		}
	}
	return now.Add(-signedIn) // it can begin with a sign-in, and that can cut the time before it short
}

func byFrom(t Time, at time.Time) int { return t.From.Compare(at) }
