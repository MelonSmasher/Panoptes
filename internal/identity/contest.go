package identity

import (
	"cmp"
	"iter"
	"maps"
	"slices"
	"sort"
	"time"
)

// Sighting is one use of an IPv4 address by a MAC. They're kept for Config.Horizon, because
// whether two hosts share an address depends on who was seen between whom, and evidence can
// arrive in any order.
type Sighting struct {
	Addr AddrKey
	MAC  MAC
	At   time.Time
}

// Contest is a stretch of time in which several hosts used one IPv4 address.
type Contest struct {
	// First, From and Last are the three sightings that started it: one MAC on both sides of
	// another. The contest's interval runs from the one in the middle to Until, both included.
	// Until is zero while the contest runs.
	First, From, Last time.Time
	Until             time.Time
	// MACs are the one seen on both sides, and the one in the middle.
	MACs [2]MAC
	// Announced says that device.ip_conflict was sent for it. It isn't sent for a contest that
	// was already over when it was found.
	Announced bool
	// Vacant says that by the end nobody had been seen for as long as absence takes, so the
	// address was free.
	Vacant bool
}

// includes reports whether a time is inside the contest's interval.
func (c Contest) includes(at time.Time) bool {
	return !at.Before(c.From) && (c.Until.IsZero() || !at.After(c.Until))
}

// Contested reports whether hosts are fighting over the address now. Its holder's binding
// says so too, in Binding.Contested.
func (a Address) Contested() bool { return a.running() != nil }

func (a *Address) contests() []Contest {
	if a == nil {
		return nil
	}
	return a.Contests
}

func (a *Address) contestedNow() bool { return a != nil && a.Contested() }

func (a *Address) running() *Contest {
	for i := range a.Contests {
		if a.Contests[i].Until.IsZero() {
			return &a.Contests[i]
		}
	}
	return nil
}

// contestAt returns the contest whose interval includes a time, or nil.
func (a *Address) contestAt(at time.Time) *Contest {
	if a == nil {
		return nil
	}
	for i := range a.Contests {
		if a.Contests[i].includes(at) {
			return &a.Contests[i]
		}
	}
	return nil
}

func inside(list []Contest, at time.Time) bool {
	return slices.ContainsFunc(list, func(c Contest) bool { return c.includes(at) })
}

// minContestWindow is the least that counts as the window of an address.
const minContestWindow = 30 * time.Minute

// contestWindow returns the longest interval at which the address is swept at a time. It
// returns false if no sweep covers it then.
func (st *State) contestWindow(k AddrKey, at time.Time) (time.Duration, bool) {
	window, covered := minContestWindow, false
	for _, c := range st.coverage {
		if c.includes(k, at) {
			window, covered = max(window, c.Interval), true
		}
	}
	return window, covered
}

// uncoveredFrom returns when the address stopped being covered after a time at which it
// was, or zero if it still is.
func (st *State) uncoveredFrom(k AddrKey, at time.Time) time.Time {
	for {
		var until time.Time
		for _, c := range st.coverage {
			if c.includes(k, at) {
				if c.Until.IsZero() {
					return time.Time{}
				}
				until = latest(until, c.Until)
			}
		}
		if until.IsZero() {
			return at
		}
		at = until
	}
}

// who returns which side a MAC is on at an address: its device's, because the MACs of one device
// count as one, or its gateway's.
func (st *State) who(m MAC, space SpaceID) DeviceID {
	if g, ok := ParseVirtualGateway(m); ok {
		return g.side()
	}
	if d := st.owner(m, space); d != nil {
		return d.ID
	}
	return DeviceID(m.String())
}

// addSighting keeps a sighting. It returns false if it's known already.
func (st *State) addSighting(s Sighting) bool {
	order := func(a, b Sighting) int { return cmp.Or(a.At.Compare(b.At), a.MAC.Compare(b.MAC)) }
	i, found := slices.BinarySearchFunc(st.sightings[s.Addr], s, order)
	if !found {
		st.sightings[s.Addr] = slices.Insert(st.sightings[s.Addr], i, s)
	}
	return !found
}

// newest returns the sighting that decides who holds an address: the newest, and of several
// at the same instant the one with the lowest MAC.
func (st *State) newest(k AddrKey) (Sighting, bool) {
	list := st.sightings[k]
	if len(list) == 0 {
		// After an outage of more than Config.Horizon, only the bindings still know.
		var s Sighting
		for _, b := range st.at[k] {
			if !b.MAC.IsZero() && (b.LastBound.After(s.At) || (b.LastBound.Equal(s.At) && b.MAC.Compare(s.MAC) < 0)) {
				s = Sighting{Addr: k, MAC: b.MAC, At: b.LastBound}
			}
		}
		return s, !s.At.IsZero()
	}
	i := len(list) - 1
	for i > 0 && list[i-1].At.Equal(list[i].At) {
		i--
	}
	return list[i], true
}

// learn takes in what a batch says about who used which address when, and judges each
// address that it bears on. That comes before anything else, so that what the rest does
// follows from the whole batch.
func (r *run) learn(list []sighting, sweeps []Sweep, timer bool) {
	affects := map[AddrKey]time.Time{}
	for _, s := range list {
		addr := r.st.addrs[s.key]
		if addr == nil || !s.key.IP.Is4() || s.mac.IsZero() {
			continue
		}
		// Routers aren't against anybody, not even a gateway that they're behind. But a polled one has
		// addresses of its own, and there it's a side like any other. Where one is read, any other polled one is, too.
		// What they say themselves about those doesn't show that they use them.
		own := s.method == MethodSNMPAddresses && (addr.Router != "" || r.st.infra[s.mac])
		if own || r.st.infra[s.mac] && !r.st.lists(addr, s.mac) && !r.st.otherGear(addr, s.mac) {
			continue
		}
		seen := Sighting{Addr: s.key, MAC: s.mac, At: s.at}
		if r.st.addSighting(seen) {
			r.out.Sightings = append(r.out.Sightings, seen)
			affects[s.key] = earliest(affects[s.key], s.at)
			r.baseline[s.key] = r.baseline[s.key] || s.baseline
		}
	}
	for _, w := range sweeps {
		w = r.clampSweep(w, r.now)
		if !r.st.addSweep(w) {
			continue
		}
		r.out.Sweeps = append(r.out.Sweeps, w)
		for k, addr := range r.st.addrs {
			if w.probed(k) && addr.contestedSince(w.StartedAt) {
				affects[k] = earliest(affects[k], w.StartedAt)
			}
		}
	}
	for k, addr := range r.st.addrs {
		if timer && addr.Contested() {
			affects[k] = r.now
		}
	}
	for k, from := range affects {
		addr := r.st.addrs[k]
		addr.Contests = r.judge(addr, from)
		if since, changed := difference(r.st.baseAddrs[k].Contests, addr.Contests); changed {
			// What still waits there may be placed now, or may no longer be.
			r.news[k] = append(r.news[k], Span{From: since, Until: r.now.Add(r.cfg.Horizon)})
		}
	}
	r.judged = affects
}

// contestedSince reports whether the address has a contest that hadn't ended by then.
func (a *Address) contestedSince(at time.Time) bool {
	return slices.ContainsFunc(a.Contests, func(c Contest) bool { return c.Until.IsZero() || !c.Until.Before(at) })
}

// frozen reports whether a sighting is from a time when the address's holder stayed the
// same, whoever was seen. That's after a contest started, or anywhere inside one that was
// known already. The sightings that start one are still applied as usual, and whoever has the
// address then keeps it.
func (r *run) frozen(addr *Address, s sighting) bool {
	c := addr.contestAt(s.at)
	return c != nil && (s.at.After(c.Last) || r.stays(addr) || inside(r.st.baseAddrs[addr.Key].Contests, s.at))
}

// stays reports whether the contest that was running before the batch still is, so that
// nothing in the batch changes the holder.
func (r *run) stays(addr *Address) bool {
	return r.st.baseAddrs[addr.Key].running() != nil && addr.Contested() && !r.succeeded(addr)
}

// difference returns the start of the first contest that isn't in both lists.
func difference(a, b []Contest) (from time.Time, changed bool) {
	missing := func(list, other []Contest) {
		for _, c := range list {
			if !slices.Contains(other, c) {
				from, changed = earliest(from, c.From), true
			}
		}
	}
	missing(a, b)
	missing(b, a)
	return from, changed
}

// trio is two sightings of one device with others between them. For each of those, the two
// are the device's latest before it and its earliest after it.
type trio struct {
	first, last Sighting
	between     []Sighting
}

// judge works out an address's contests, as if everything known had been learned in the
// order it happened. The result doesn't depend on the order it did arrive in. affects is
// the earliest time about which something new is known: contests that were over by then
// stand.
//
// Two of the ways a contest can be over do depend on what was known when: a binding that
// closed for absence, and one that a third host opened. Neither happens while a contest is
// known to run.
//
// A contest that's on record isn't looked for again if everything new is from after it started. Then only its end
// is judged, by the sweeps that could end it now, because it can go on for weeks and most of what was seen
// meanwhile isn't loaded (see State.recentLog). So if two others who were there turn out to be one device, that
// doesn't end it in hindsight, but after the next three sweeps.
func (r *run) judge(addr *Address, affects time.Time) []Contest {
	k, log, side := addr.Key, r.st.sightings[addr.Key], r.st.sides(addr.Key)
	horizon := r.now.Add(-r.cfg.Horizon)
	var out, known []Contest // known ones stay as they are, except for when they end
	from := affects          // trios that ended before this have been judged already
	for _, c := range addr.Contests {
		switch {
		case side(c.MACs[0], c.First) == side(c.MACs[1], c.From):
			// They turned out to be one device.
		case !c.Until.IsZero() && c.Until.Before(horizon):
			// Evidence from inside it isn't expected any more.
		case !c.Until.IsZero() && c.Until.Before(affects):
			out = append(out, c)
		case c.First.Before(horizon) || affects.After(c.Last) && addr.Router == "":
			// The sightings that started it may be gone, so it can't be found again. Or they're just as they
			// were, and it doesn't have to be. Then they may not even be loaded (see recentLog).
			known = append(known, c)
			if t := r.st.uncoveredFrom(k, c.Last); !t.IsZero() {
				from = earliest(from, t) // it's over since then, and another one may have begun
			}
		default:
			from = earliest(from, c.Last)
		}
	}
	whose := make([]DeviceID, len(log))
	for i, s := range log {
		whose[i] = side(s.MAC, s.At)
	}
	next, stop := iter.Pull(r.st.trios(k, log, whose, from))
	defer stop()
	t, found := next()
	for found || len(known) > 0 {
		var c Contest
		if !found || (len(known) > 0 && !known[0].Last.After(t.last.At)) {
			c, known = known[0], known[1:]
			if inside(out, c.Last) {
				continue
			}
		} else {
			x := t
			t, found = next()
			i := slices.IndexFunc(x.between, func(s Sighting) bool { return !inside(out, s.At) })
			if i < 0 || inside(out, x.last.At) || r.st.vacated(k, out, x.first.At, x.last.At) {
				continue
			}
			c = Contest{
				First: x.first.At, From: x.between[i].At, Last: x.last.At,
				MACs: [2]MAC{x.first.MAC, x.between[i].MAC},
			}
		}
		r.conclude(k, &c, log, whose)
		out = append(out, c)
		if c.Until.IsZero() {
			break // it's contested from here on
		}
	}
	// Each announced contest is still announced, whatever its bounds have become.
	for _, old := range addr.Contests {
		if !old.Announced || slices.Contains(out, old) {
			continue
		}
		for i := range out {
			overlap := out[i].Until.IsZero() || !out[i].Until.Before(old.From)
			if overlap && (old.Until.IsZero() || !out[i].From.After(old.Until)) {
				out[i].Announced = true
				break
			}
		}
	}
	return out
}

// trios finds the sightings that could start a contest, from those whose last one is no
// earlier than from, in the order in which the last ones happened.
func (st *State) trios(k AddrKey, log []Sighting, whose []DeviceID, from time.Time) iter.Seq[trio] {
	return func(yield func(trio) bool) {
		start := sort.Search(len(log), func(i int) bool { return !log[i].At.Before(from) })
		for i := start; i < len(log); i++ {
			last := log[i]
			window, covered := st.contestWindow(k, last.At)
			if !covered {
				continue
			}
			// before returns the position of the device's latest sighting before a time, or -1.
			before := func(t time.Time) int {
				for j := i - 1; j >= 0 && last.At.Sub(log[j].At) <= 3*window; j-- {
					if whose[j] == whose[i] && log[j].At.Before(t) {
						return j
					}
				}
				return -1
			}
			prev := before(last.At)
			if prev < 0 {
				continue
			}
			// Others seen at the very moment of prev are between last and the one before prev.
			var same, after []Sighting
			for j := i - 1; j >= 0 && !log[j].At.Before(log[prev].At); j-- {
				switch {
				case whose[j] == whose[i] || log[j].At.Equal(last.At):
				case log[j].At.Equal(log[prev].At):
					same = append(same, log[j])
				default:
					after = append(after, log[j])
				}
			}
			slices.Reverse(same)
			slices.Reverse(after)
			if first := before(log[prev].At); first >= 0 && len(same) > 0 {
				if !yield(trio{first: log[first], last: last, between: same}) {
					return
				}
			}
			if len(after) > 0 && !yield(trio{first: log[prev], last: last, between: after}) {
				return
			}
		}
	}
}

// vacated reports whether the address was found free, strictly between two times.
func (st *State) vacated(k AddrKey, contests []Contest, after, before time.Time) bool {
	between := func(t time.Time) bool { return t.After(after) && t.Before(before) }
	return slices.ContainsFunc(st.at[k], func(b *Binding) bool { return b.CloseReason.absent() && between(b.ClosedAt) }) ||
		slices.ContainsFunc(contests, func(c Contest) bool { return c.Vacant && between(c.Until) })
}

// conclude works out when a contest ended, if it did.
func (r *run) conclude(k AddrKey, c *Contest, log []Sighting, whose []DeviceID) {
	c.Until, c.Vacant = time.Time{}, false
	ends := func(t time.Time) bool { return c.Until.IsZero() || t.Before(c.Until) }

	// The first three sweeps in a row, after it started, that found at most one of them. The ones that began before
	// what's loaded haven't ended it, and nothing about them has changed.
	after := c.Last
	if since, ok := r.st.logSince[k]; ok {
		after = latest(after, since.Add(-1))
	}
	sweeps := r.sweepsAfter(k, after)
	for i := 0; i+2 < len(sweeps); i++ {
		start, finish := sweeps[i].StartedAt, sweeps[i].FinishedAt
		for _, s := range sweeps[i+1 : i+3] {
			finish = latest(finish, s.FinishedAt)
		}
		if atMostOne(log, whose, start, finish) {
			c.Until = finish
			break
		}
	}
	// The address isn't swept any more, so nothing could tell when it ends.
	if t := r.st.uncoveredFrom(k, c.Last); !t.IsZero() && !t.After(r.now) && ends(t) {
		c.Until = t
	}
	if !c.Until.IsZero() {
		c.Vacant = r.missedBy(k, c.Until)
	}
	// It was over before it was found: the binding had closed, or someone else had taken the
	// address.
	for _, b := range r.st.at[k] {
		if b.CloseReason.absent() && !b.ClosedAt.Before(c.Last) && (ends(b.ClosedAt) || b.ClosedAt.Equal(c.Until)) {
			c.Until, c.Vacant = b.ClosedAt, true
		}
	}
	// While it's known to run, nobody can take the address. Someone else can still be its holder.
	var known time.Time
	for _, old := range r.st.baseAddrs[k].Contests {
		if c.Last.Before(old.From) || (!old.Until.IsZero() && c.From.After(old.Until)) {
			continue
		}
		if old.Until.IsZero() {
			return
		}
		known = latest(known, old.Until)
	}
	side := r.st.sides(k)
	parties := []DeviceID{side(c.MACs[0], c.First), side(c.MACs[1], c.From)}
	for _, b := range r.st.at[k] {
		// An answer without a MAC never decides who has an address, so a provisional device
		// doesn't either.
		if b.Generation == 0 || b.MAC.IsZero() || slices.Contains(parties, r.st.side(b)) {
			continue
		}
		if t := takenAt(b, c.Last, known, log); !t.IsZero() && ends(t) {
			c.Until, c.Vacant = t, false
		}
	}
}

// takenAt returns when a binding of somebody else took the address: the first time its MAC was
// seen after one time, and not before another. It returns zero if it wasn't.
func takenAt(b *Binding, after, from time.Time, log []Sighting) time.Time {
	for _, s := range log {
		if s.At.After(after) && !s.At.Before(from) && within(s.At, b.OpenedAt, b.LastBound) && b.has(s.MAC) {
			return s.At
		}
	}
	return time.Time{}
}

// atMostOne reports whether at most one device was sighted between two times, both
// included.
func atMostOne(log []Sighting, whose []DeviceID, from, to time.Time) bool {
	var one DeviceID
	start := sort.Search(len(log), func(i int) bool { return !log[i].At.Before(from) })
	for i := start; i < len(log) && !log[i].At.After(to); i++ {
		if one != "" && whose[i] != one {
			return false
		}
		one = whose[i]
	}
	return true
}

// missedBy reports whether the absence rules would have closed a binding by a time, had
// there been no contest: two sweeps that began after anyone was last sighted had finished.
func (r *run) missedBy(k AddrKey, at time.Time) bool {
	var last time.Time
	for _, s := range r.st.sightings[k] {
		if !s.At.After(at) {
			last = s.At
		}
	}
	misses := 0
	for _, s := range r.sweepsAfter(k, last) {
		if !s.FinishedAt.After(at) {
			misses++
		}
	}
	return misses >= 2
}

// sweepsAfter returns the sweeps that probed an address and began after a time. Ones from
// before Config.Horizon are left out: what they found may have been deleted, and then it
// would look as if they had found nobody.
func (r *run) sweepsAfter(k AddrKey, after time.Time) []Sweep {
	horizon := r.now.Add(-r.cfg.Horizon)
	var out []Sweep
	for _, s := range r.st.sweeps {
		if s.probed(k) && s.StartedAt.After(after) && !s.StartedAt.Before(horizon) {
			out = append(out, s)
		}
	}
	return out
}

// succeed settles who holds an address once its contests are judged. While one runs, the
// holder stays. After it, the newest sighting holds the address from its end on, unless
// nobody had been seen for too long by then.
func (r *run) succeed(addr *Address) {
	k := addr.Key
	newest, ok := r.st.newest(k)
	open := r.st.openAt(k)
	contest, start := addr.running(), newest.At
	switch {
	case !ok:
		return
	case contest != nil:
		// A provisional device is nobody in particular, so it doesn't keep the address. And when one
		// contest turns out to have been two, the holder that the first one kept has no claim on the
		// second.
		if open != nil && !open.MAC.IsZero() && !r.succeeded(addr) {
			return
		}
		if last := addr.lastEnded(); last != nil && r.succeeded(addr) {
			start = r.st.holdsSince(k, *last)
		}
	case open != nil && open.MAC.IsZero():
		return
	default:
		last := addr.lastEnded()
		if last == nil || last.Until.Before(r.judged[k]) {
			return // the ordinary rules say who came after it
		}
		start, contest = r.st.holdsSince(k, *last), last
		r.startNoLaterThan(k, last.Until, start)
		if last.Vacant && !newest.At.After(last.Until) {
			if open != nil {
				r.close(open, last.Until, CloseContestOver)
			}
			return
		}
	}
	_, gateway := ParseVirtualGateway(newest.MAC)
	dev := r.st.owner(newest.MAC, k.Space)
	if !gateway && (dev == nil || dev.Status != StatusActive) || !newest.At.After(r.st.vacatedUntil(k)) {
		return
	}
	if addr.Router != "" && !gateway && (idOf(dev) != idOf(r.st.device(addr.Router)) || r.st.sides(k)(newest.MAC, newest.At) != dev.ID) {
		return // it's somebody else, who doesn't get it, or the gateway has it
	}
	b, side := open, sideOf(dev, newest.MAC)
	if !r.st.heldBy(open, side) {
		s := sighting{key: k, mac: newest.MAC, space: k.Space, at: newest.At, window: r.cfg.Window}
		if addr.Provisional != "" {
			r.replaceProvisional(addr, open, dev, s)
		}
		if dev != nil {
			r.announceAddress(dev, k, s)
		}
		if open != nil && open.Open() {
			r.close(open, start, CloseTaken)
		}
		b = r.newBinding(addr, dev, newest.MAC, start)
	}
	for _, o := range r.st.at[k] {
		if o != b && o.CloseReason == CloseContested && r.st.heldBy(o, side) && contest.includes(o.OpenedAt) {
			b.absorb(o)
		}
	}
	b.LastBound, b.LastObserved = latest(b.LastBound, newest.At), latest(b.LastObserved, newest.At)
}

// startNoLaterThan moves the bindings that the end of a contest opened, after it turned out
// to have ended earlier. None of them was seen since that end, except perhaps the current
// one, which was first seen after it at start.
func (r *run) startNoLaterThan(k AddrKey, end, start time.Time) {
	for _, b := range r.st.at[k] {
		if b.MAC.IsZero() || b.CloseReason == CloseContested {
			continue
		}
		switch {
		case b.Open() && b.OpenedAt.After(start):
			b.OpenedAt = start
			r.startsAt(b)
		case !b.Open() && b.OpenedAt.After(end) && !b.LastHeld().After(end):
			b.OpenedAt, b.ClosedAt = end, end
			r.startsAt(b)
		case b.CloseReason == CloseContestOver && b.ClosedAt.After(end) && !b.LastHeld().After(end):
			b.ClosedAt = end
		}
	}
}

// succeeded reports whether the contest that was running before the batch is over, and
// another one runs.
func (r *run) succeeded(addr *Address) bool {
	was, now := r.st.baseAddrs[addr.Key].running(), addr.running()
	return was != nil && now != nil && now.From.After(was.From)
}

// lastEnded returns the address's contest that ended last, or nil.
func (a *Address) lastEnded() *Contest {
	var last *Contest
	for i := range a.Contests {
		if c := &a.Contests[i]; !c.Until.IsZero() && (last == nil || c.Until.After(last.Until)) {
			last = c
		}
	}
	return last
}

// holdsSince returns when the device that was sighted last got the address after a contest:
// at the contest's end, or when it was first sighted after that if others were seen since, or
// if the address was free by then.
func (st *State) holdsSince(k AddrKey, c Contest) time.Time {
	newest, _ := st.newest(k)
	if !newest.At.After(c.Until) {
		return c.Until // nobody was seen since. Who was there last before doesn't matter, also if there were two
	}
	side := st.sides(k)
	who, start := side(newest.MAC, newest.At), newest.At
	for _, s := range slices.Backward(st.sightings[k]) {
		if side(s.MAC, s.At) != who && s.At.Before(newest.At) {
			return start
		}
		if !s.At.After(c.Until) {
			if c.Vacant && start.After(c.Until) {
				return start
			}
			return c.Until
		}
		start = s.At
	}
	// The sightings from before that have been deleted, but the bindings still know who was the last.
	if last := st.lastBefore(k, c.Until); c.Vacant || last != nil && st.side(last) != who {
		return start
	}
	return c.Until
}

// lastBefore returns the binding of whoever was seen last at an address, up to a time, as the bindings were before the
// batch. Of several at the same moment it's the one with the highest MAC, as in the order of the sightings.
func (st *State) lastBefore(k AddrKey, until time.Time) *Binding {
	var last *Binding
	for _, b := range st.at[k] {
		b = st.baseBindings[b.ID]
		if b == nil || b.MAC.IsZero() || b.LastBound.After(until) {
			continue
		}
		if last == nil || cmp.Or(b.LastBound.Compare(last.LastBound), b.MAC.Compare(last.MAC)) > 0 {
			last = b
		}
	}
	return last
}

// bindContested files a sighting from inside a contest, or from what may become one (see intrude). The
// holder's goes with its binding. Anyone else's is kept in a binding that was never current, one for each
// device.
func (r *run) bindContested(addr *Address, dev *Device, s sighting) {
	c := addr.contestAt(s.at)
	alone := c == nil // whoever is at a polled device's old address can stay for weeks, and that's one stay
	if alone {
		window, _ := r.st.contestWindow(addr.Key, s.at)
		c = &Contest{From: s.at.Add(-3 * window), Until: s.at.Add(3 * window)}
	}
	var mine *Binding
	for _, b := range r.st.at[addr.Key] {
		if !r.st.heldBy(b, sideOf(dev, s.mac)) {
			continue
		}
		if b.CloseReason != CloseContested && within(s.at, b.OpenedAt, latest(b.ClosedAt, b.LastHeld())) || (b.Open() && !s.at.Before(b.OpenedAt)) {
			mine = b
			break
		}
		if b.CloseReason == CloseContested && (c.includes(b.OpenedAt) || alone && !b.ClosedAt.Before(c.From) && !b.OpenedAt.After(c.Until)) {
			mine = b
		}
	}
	if mine == nil {
		mine = &Binding{
			ID: BindingID(r.cfg.NewID()), Addr: addr.Key, MAC: s.mac, Device: idOf(dev),
			OpenedAt: s.at, ClosedAt: s.at, CloseReason: CloseContested,
		}
		r.st.addBinding(mine)
		if r.cause != nil {
			r.charge(*r.cause, 1)
		}
	}
	r.see(mine, s)
	if mine.CloseReason == CloseContested {
		mine.OpenedAt = earliest(mine.OpenedAt, s.at)
		mine.ClosedAt = mine.LastBound
	}
}

// finishContests brings generations, events and requests in line with how each address's
// contest stands at the end of the batch. States in between were never visible.
func (r *run) finishContests() {
	for _, addr := range r.st.sortedAddresses() {
		k, base := addr.Key, r.st.baseAddrs[addr.Key]
		was, now := base.running(), addr.running()
		open := r.st.openAt(k)
		// If everyone in the contest was given up long ago, a provisional device may have the address.
		// That isn't in dispute.
		var host *Binding
		if open != nil && !open.MAC.IsZero() {
			host = open
		}
		for _, b := range r.st.at[k] {
			if contested := b == host && now != nil; b.Contested != contested {
				b.Contested = contested
				r.reindex[b.Device] = true
			}
		}
		switch {
		case now != nil && (was == nil || r.succeeded(addr)):
			// Bumped once in all, even if the holder changed on the way.
			addr.Generation = base.Generation + 1
			for _, b := range r.st.at[k] {
				if b == open {
					b.Generation, b.GenerationAt = addr.Generation, now.Last
				} else if r.st.baseBindings[b.ID] == nil {
					b.Generation, b.GenerationAt = 0, time.Time{}
				}
			}
			if host != nil {
				r.keepOnEntry(host, now.First)
				r.out.Events = slices.DeleteFunc(r.out.Events, func(ev Event) bool {
					return ev.Type == EventIPChanged && ev.Space == k.Space && ev.IP == k.IP && ev.Device != host.Device
				})
			}
		case was != nil && now == nil && host != nil:
			if host.Generation <= base.Generation {
				at := r.now // it was one device after all
				if last := addr.lastEnded(); last != nil {
					at = last.Until
				}
				addr.renew(host, at)
			}
			if dev := r.st.device(host.Device); dev != nil && dev.Kind == KindMAC {
				r.wantEnrichment(dev.ID, k, EnrichIPv4Changed)
			}
		}
		if now != nil && !now.Announced && host != nil {
			now.Announced = true
			r.announceContest(addr, *now, host)
		} else if _, judged := r.judged[k]; judged && now != nil && host != nil && !host.Blame.Refused && r.now.Sub(now.First) >= minContestWindow {
			r.findCamps(*now, host)
		}
	}
}

// findCamps looks for reporters in a contest that goes on who only ever see others than those who see its
// holder do. Then they contradict each other, whatever hosts each of them has seen by turns. That can turn
// out later than the contest itself.
func (r *run) findCamps(c Contest, holder *Binding) {
	type seen struct {
		b  *Binding
		by []string
	}
	var list []seen
	for _, b := range r.st.at[holder.Addr] {
		if by := r.st.reporters(b.Addr, b.MAC, c.First); !b.MAC.IsZero() && len(by) > 0 {
			list = append(list, seen{b, by})
		}
	}
	mine := map[string]bool{}
	for _, by := range r.st.reporters(holder.Addr, holder.MAC, c.First) {
		mine[by] = true
	}
	for grown := len(mine) > 0; grown; {
		grown = false
		for _, x := range list {
			if slices.ContainsFunc(x.by, func(s string) bool { return mine[s] }) && slices.ContainsFunc(x.by, func(s string) bool { return !mine[s] }) {
				for _, s := range x.by {
					mine[s] = true
				}
				grown = true
			}
		}
	}
	for _, x := range list {
		if len(mine) > 0 && !mine[x.by[0]] {
			r.dispute(holder, r.st.holder(x.b), slices.Min(slices.Collect(maps.Keys(mine))), x.by[0], c.Last)
			return
		}
	}
}

func (r *run) announceContest(addr *Address, c Contest, holder *Binding) {
	k := addr.Key
	hosts, side, router := []Host{{Device: holder.Device, MAC: holder.MAC}}, r.st.sides(k), idOf(r.st.device(addr.Router))
	for _, s := range r.st.sightings[k] {
		h := r.st.host(s.MAC, k.Space)
		switch who := side(s.MAC, s.At); {
		case who != h.Device && r.st.otherGear(addr, s.MAC):
			continue // a polled device, behind the gateway that has the address
		case router == "" || h.Device == "":
		case who == router:
			h.Device = router
		case h.Device == router || r.st.device(h.Device) == nil:
			continue // the polled device, behind the gateway that has the address
		}
		if !s.At.Before(c.First) && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	// If nobody has seen two of them, it may be the reporters that are wrong about each other's network.
	// Then it's a matter of those two, however many addresses it's about.
	mine, disputed := r.st.reporters(k, holder.MAC, c.First), len(hosts) > 1
	for _, h := range hosts[1:] {
		theirs := r.st.reporters(k, h.MAC, c.First)
		if len(mine) == 0 || len(theirs) == 0 || slices.ContainsFunc(theirs, func(x string) bool { return slices.Contains(mine, x) }) {
			disputed = false
		}
	}
	if disputed {
		other := hosts[1]
		r.dispute(holder, other.Device, mine[0], r.st.reporters(k, other.MAC, c.First)[0], c.Last)
	}
	about := r.st.device(holder.Device)
	slices.SortFunc(hosts, func(a, b Host) int { return a.MAC.Compare(b.MAC) })
	for _, h := range hosts {
		if about == nil {
			about = r.st.device(h.Device) // it's a gateway's
		}
	}
	r.emit(Event{
		Type: EventIPConflict, At: c.Last, Baseline: r.baseline[k], Space: k.Space, IP: k.IP, Hosts: hosts, Disputed: disputed, Router: addr.Router,
	}, about)
}

// host returns a MAC with its device. A virtual gateway has none.
func (st *State) host(m MAC, space SpaceID) Host {
	if _, gateway := ParseVirtualGateway(m); gateway {
		return Host{MAC: m}
	}
	return Host{Device: st.who(m, space), MAC: m}
}

// reporters returns who has seen a MAC use an address since a time, in order.
func (st *State) reporters(k AddrKey, m MAC, since time.Time) []string {
	var out []string
	for _, b := range st.at[k] {
		for _, s := range b.Sources {
			if b.has(m) && s.Method.showsUse() && !s.Last.Before(since) {
				out = append(out, s.Reporter)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
