package identity

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Lasting is how long a router has to go on listing a host at an address that was found free for
// that to show that the host is there. It only does if the router forgets the hosts that are
// gone, and none of those that do take that long. See AgingLoader.
const Lasting = 24 * time.Hour

// holding is a host's claim to an address.
type holding struct {
	mac   MAC
	who   DeviceID // empty for a gateway
	since time.Time
	// row is the listing it rests on, or nil if the host itself was seen.
	row *Listing
	// reached says that it was given the address because a router had reached it after nobody was found there.
	reached bool
}

// handover is a change of an address's holder.
type handover struct {
	at       time.Time
	from, to DeviceID
	// free says that the address was found free instead.
	free bool
}

// moment is one thing that bears on who has an address.
type moment struct {
	at   time.Time
	kind int
	row  *Listing
	// last is the binding whose end left the address free.
	last *Binding
}

// What happened at a moment. Of several at once, they count in this order.
const (
	learned  = iota // a listing starts
	dropped         // a listing ended
	free            // nobody known was there
	gone            // nobody was
	answered        // somebody was
	lasted          // nobody had asked for the host itself for Lasting
	reached         // a router had just reached somebody
)

// rightful works out who has an address, from everything known about it in the order it
// happened. So the result doesn't depend on the order in which any of it arrived. It returns nil
// if none of that says who has it, and also how the address changed hands.
//
// A host that was seen itself has the address from then on, whatever routers remember of
// others. After that, a router's listing starts at the first poll that has it. Then:
//   - Nobody has the address: the listing opens it.
//   - Somebody else has it: the listing takes it if it's the newer one (see beats).
//   - No router lists the holder any more: the one host that they do list takes over, unless
//     the holder was surely the newer one. If nobody was found there meanwhile, a router has to have been read
//     since then for its entry to count.
//   - The address was found free, and somebody has answered there since: if the routers that
//     listed it before and after the answer agree on a host, it's that one's again. One that
//     had another host just before the answer has to be polled again first.
//   - Nobody was there, and the routers that forget hosts have gone on listing one for a day: it
//     may just have stopped answering. But where ARP sweeps ask for the host, it would have to
//     answer those, so there it's gone.
//   - Nobody was there, and a router has reached a host there since: it's back, or it was there all along. The
//     router has to have had an answer for that, so an old entry doesn't do. If routers reach several, it's the first
//     that was reached. Where ARP sweeps ask for a host that an eye has seen itself, their word counts instead.
//   - A router that's polled for the first time can have learned what it lists long before the
//     host was found gone. So that says nothing by itself. But if nobody was left to look there,
//     nobody was found gone, and there's no reason to doubt it.
func (st *State) rightful(k AddrKey) (*holding, []handover) {
	seen := st.seenLast(k)
	h := seen
	var changes []handover
	take := func(l *Listing, at time.Time) {
		next := &holding{mac: l.MAC, who: st.who(l.MAC, k.Space), since: at, row: l}
		if l.Last.Before(at) {
			next.since = l.Last // nothing shows that it was there any later
		}
		if h != nil {
			changes = append(changes, handover{at: at, from: h.who, to: next.who})
		}
		h = next
	}
	found := false
	var left time.Time // when nobody was found there, until somebody is again
	var last *Binding  // whose it was then
	var over time.Time // when nobody was found there last
	for _, m := range st.moments(k, seen) {
		switch m.kind {
		case learned:
			if h == nil && !left.IsZero() && m.row.Floor.IsZero() && last.CloseReason != CloseUnwatched {
				continue
			}
			if h == nil || (h.who != st.who(m.row.MAC, k.Space) && m.row.beats(*h)) {
				take(m.row, m.at)
			}
		case dropped:
			if h == nil || slices.ContainsFunc(st.listings[k], func(l *Listing) bool { return l.runs(m.at) && st.who(l.MAC, k.Space) == h.who }) {
				continue
			}
			l := st.agreed(k, seen, func(l *Listing) bool { return l.runs(m.at) && l.Last.After(over) })
			if l != nil && h.reached && !st.freshSince(k, l.MAC, m.at, over) {
				continue // that's from before nobody was found there, and h has been reached since
			}
			if l != nil && (h.row == nil || !h.row.beats(holding{row: l})) {
				take(l, m.at)
			}
		case free, gone:
			if h, found, left = nil, true, (time.Time{}); m.kind == gone {
				left, last, over = m.at, m.last, m.at
			}
			changes = append(changes, handover{at: m.at, free: true})
		case answered, lasted:
			if m.kind == answered {
				left = time.Time{}
			}
			if h != nil || !found || m.kind == lasted && (left.IsZero() || m.at.Before(left.Add(Lasting))) {
				continue
			}
			counts := func(l *Listing) bool { return m.kind == answered || st.aging[l.Table] }
			l := st.agreed(k, seen, func(l *Listing) bool { return counts(l) && l.lists(m.at) })
			if l != nil && st.agreed(k, seen, func(l *Listing) bool { return counts(l) && (l.lists(m.at) || l.awaits(m.at)) }) != nil {
				take(l, m.at)
			}
		case reached:
			if h != nil || !m.at.After(over) {
				continue
			}
			take(m.row, m.at)
			h.reached = true
		}
	}
	return h, changes
}

// emptied returns when nobody was found at an address last, or zero.
func (st *State) emptied(k AddrKey) time.Time {
	var at time.Time
	for _, b := range st.at[k] {
		if emptiedBy(b) {
			at = latest(at, b.ClosedAt)
		}
	}
	return at
}

// emptiedBy reports whether a binding ended because nobody was found at its address.
func emptiedBy(b *Binding) bool {
	return b.CloseReason.absent() || !b.MAC.IsZero() && (b.CloseReason == CloseContestOver || b.CloseReason == CloseRetired)
}

// freshSince reports whether a router that lists a host at a time had learned it by then, or reached it, after another time.
func (st *State) freshSince(k AddrKey, m MAC, at, since time.Time) bool {
	between := func(t time.Time) bool { return t.After(since) && !t.After(at) }
	return slices.ContainsFunc(st.listings[k], func(l *Listing) bool {
		return l.runs(at) && st.who(l.MAC, k.Space) == st.who(m, k.Space) && (between(l.First) || between(l.Back))
	})
}

// seenItself is for how long it counts that an eye has seen a host itself. It's as long as the absence rules count it.
const seenItself = 30 * 24 * time.Hour

// Glimpse is an address at which an eye has seen a MAC itself, from when to when.
type Glimpse struct {
	Space       SpaceID
	IP          netip.Addr
	MAC         MAC
	Reporter    string
	First, Last time.Time
}

// GlimpseLoader is what a RouterLoader implements too, if it knows where eyes have seen hosts. Without it, a host that a router
// has reached is back, even if an eye that sweeps there would have found it.
type GlimpseLoader interface {
	// SeenItself returns where eyes have seen these MACs themselves since a time, at IPv4 addresses: by ARP, and not by what a
	// host asked of a DHCP server.
	SeenItself(ctx context.Context, org OrgID, macs []MAC, since time.Time) ([]Glimpse, error)
}

// loadGlimpses looks up where eyes have seen the hosts that a router has reached at an address where nobody was found.
func (st *State) loadGlimpses(ctx context.Context, reached map[AddrKey][]CacheEntry, since time.Time) error {
	from, ok := st.routers.(GlimpseLoader)
	if !ok {
		return nil
	}
	want := map[MAC]bool{}
	for k := range st.addrs {
		over := st.emptied(k)
		if over.IsZero() || !slices.ContainsFunc(st.coverage, func(c Coverage) bool { return sweeps(c.Space, c.Prefix, c.Skipped, k) }) {
			continue
		}
		for _, x := range reached[k] {
			want[x.MAC] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	rows, err := from.SeenItself(ctx, st.org, slices.SortedFunc(maps.Keys(want), MAC.Compare), since.Add(-seenItself))
	if err != nil {
		return fmt.Errorf("identity: load where eyes have seen hosts: %w", err)
	}
	for _, g := range rows {
		g.First, g.Last = stamp(g.First), stamp(g.Last)
		st.glimpses[g.MAC] = append(st.glimpses[g.MAC], g)
	}
	return nil
}

// sought reports whether an eye's ARP sweeps asked for a host when a router reached it, and the same eye had seen it itself
// in the network that it sweeps. Then the absence rules go by the sweeps, and whatever a router opened would be closed again. That's
// decided once, when it's reached: later, the sweeps can have stopped.
func (st *State) sought(k AddrKey, m MAC, at time.Time) bool {
	return slices.ContainsFunc(st.coverage, func(c Coverage) bool {
		return c.includes(k, at) && slices.ContainsFunc(st.glimpses[m], func(g Glimpse) bool {
			return g.Reporter == c.Reporter && !g.First.After(at) && g.Last.After(at.Add(-seenItself)) &&
				sweeps(c.Space, c.Prefix, c.Skipped, AddrKey{Space: g.Space, IP: g.IP})
		})
	})
}

// runs reports whether the table's newest poll by a time had the pair.
func (l *Listing) runs(at time.Time) bool {
	return !l.First.After(at) && (l.End.IsZero() || l.End.After(at))
}

// awaits reports whether the table had the pair at its last poll before a time, and is about to
// be polled again. Until then, it can't be told whether it still had it.
func (l *Listing) awaits(at time.Time) bool {
	return l.End.IsZero() && l.Last.Before(at) && !l.Last.Before(at.Add(-2*l.Interval))
}

// beats reports whether a listing takes the address from its holder. The router learned the pair
// after the listing's floor. So it's surely the newer one if the floor isn't before the holder
// was last seen itself, or if it only has a listing too, before that one began.
func (l *Listing) beats(h holding) bool {
	bar := h.since
	if h.row != nil {
		bar = h.row.First
	}
	return !l.Floor.IsZero() && !l.Floor.Before(bar)
}

// agreed returns the listing of the only host that routers have for an address, among the
// listings that count. It returns nil if there are none, or if they disagree. One from before
// another host was seen itself is out of date, and doesn't count.
func (st *State) agreed(k AddrKey, seen *holding, counts func(*Listing) bool) *Listing {
	var one *Listing
	for _, l := range st.listings[k] {
		who := st.who(l.MAC, k.Space)
		if !counts(l) || (seen != nil && seen.who != who && !seen.since.Before(l.First)) {
			continue
		}
		switch {
		case one == nil:
			one = l
		case st.who(one.MAC, k.Space) != who:
			return nil
		case l.First.Before(one.First):
			one = l
		}
	}
	return one
}

// seenLast returns the host that was itself seen using an address last, or nil.
func (st *State) seenLast(k AddrKey) *holding {
	var h *holding
	for _, b := range st.at[k] {
		for _, s := range b.Sources {
			if b.MAC.IsZero() || !s.Method.showsUse() {
				continue
			}
			if h == nil || s.Last.After(h.since) || (s.Last.Equal(h.since) && b.MAC.Compare(h.mac) < 0) {
				h = &holding{mac: b.MAC, who: st.side(b), since: s.Last}
			}
		}
	}
	return h
}

// moments returns what happened at an address since a host itself was last seen there, in
// order.
func (st *State) moments(k AddrKey, seen *holding) []moment {
	var out []moment
	add := func(m moment) {
		if seen == nil || m.at.After(seen.since) {
			out = append(out, m)
		}
	}
	for _, l := range st.listings[k] {
		add(moment{at: l.First, kind: learned, row: l})
		if !l.End.IsZero() {
			add(moment{at: l.End, kind: dropped})
		}
		if !l.Back.IsZero() {
			add(moment{at: l.Back, kind: reached, row: l})
		}
	}
	for _, b := range st.at[k] {
		switch {
		case b.MAC.IsZero():
			// It answered, and nobody known could be told to have it.
			add(moment{at: b.OpenedAt, kind: free})
			add(moment{at: b.OpenedAt, kind: answered})
			if b.CloseReason.absent() {
				add(moment{at: b.ClosedAt, kind: gone, last: b})
			}
		case b.CloseReason == CloseClaimed: // which is how that ended it for the last holder
			add(moment{at: b.ClosedAt, kind: free})
			add(moment{at: b.ClosedAt, kind: answered})
		case b.CloseReason.absent(), b.CloseReason == CloseContestOver, b.CloseReason == CloseRetired:
			add(moment{at: b.ClosedAt, kind: gone, last: b})
		}
		for _, s := range b.Sources {
			if s.Method == MethodIPSweep {
				add(moment{at: s.First, kind: answered})
				add(moment{at: s.Last, kind: answered})
			}
		}
	}
	for _, a := range st.answers[k] {
		add(moment{at: a.At, kind: answered})
	}
	for _, at := range st.lasted(k) {
		add(moment{at: at, kind: lasted})
	}
	slices.SortStableFunc(out, func(a, b moment) int {
		c := cmp.Or(a.at.Compare(b.at), cmp.Compare(a.kind, b.kind))
		if c == 0 && a.row != nil && b.row != nil {
			c = cmp.Or(a.row.Floor.Compare(b.row.Floor), a.row.MAC.Compare(b.row.MAC), a.row.Table.Compare(b.row.Table))
		}
		return c
	})
	return out
}

// lasted returns when a router has gone on listing a host for long enough at an address that was
// found free, if no ARP sweep has asked for the host meanwhile.
func (st *State) lasted(k AddrKey) []time.Time {
	var out []time.Time
	add := func(at time.Time) {
		at = latest(at, st.coveredSince)
		for {
			from := st.uncoveredFrom(k, at)
			if from.IsZero() {
				return
			}
			i := slices.IndexFunc(st.coverage, func(c Coverage) bool {
				return c.From.After(from) && !c.From.After(from.Add(Lasting)) && c.includes(k, c.From)
			})
			if i < 0 {
				out = append(out, from.Add(Lasting))
				return
			}
			at = st.coverage[i].From
		}
	}
	left := false
	for _, b := range st.at[k] {
		if b.CloseReason.absent() || !b.MAC.IsZero() && (b.CloseReason == CloseContestOver || b.CloseReason == CloseRetired) {
			left = true
			add(b.ClosedAt)
		}
	}
	for _, l := range st.listings[k] {
		if left && l.Floor.IsZero() {
			add(l.First)
		}
	}
	return out
}

// instate gives an address to the host that has it by the evidence, if it doesn't have it
// already.
func (r *run) instate(addr *Address, h holding) error {
	k, open := addr.Key, r.st.openAt(addr.Key)
	if open != nil && !open.MAC.IsZero() && r.st.side(open) == h.who {
		if h.row != nil {
			r.dateBack(open, h)
		}
		return nil
	}
	if h.row == nil && open == nil {
		return nil // that's as it was left by whoever closed it
	}
	// It's put down to the router that has changed its mind, and not to the one whose host it is then:
	// that one may have had the same host in its table all along.
	if t, ok := r.turned[k]; ok {
		r.causedBy(&cause{index: -1, reporter: t.Router, method: MethodSNMPNeighbors, at: h.since, pays: true})
		defer r.causedBy(nil)
	}
	s := sighting{key: k, mac: h.mac, space: k.Space, at: h.since, window: r.cfg.Window, baseline: r.baseline[k]}
	if h.row != nil {
		s.site, s.method, s.reporter, s.window = h.row.Site, MethodSNMPNeighbors, h.row.Table.Router, h.row.Interval
	}
	var dev *Device
	if _, gateway := ParseVirtualGateway(h.mac); !gateway {
		if dev = r.st.owner(h.mac, k.Space); dev == nil {
			if dev = r.promoteListed(addr, open, h, s); dev != nil {
				r.dateBack(open, h)
				r.news[k] = append(r.news[k], r.reach(h))
				return nil
			}
			// If its answers were found in new coverage's first cycle, so was the host. The router only
			// says who it is.
			s.baseline = s.baseline || addr.Claim != nil && addr.Claim.Baseline
			dev = r.newDevice(s)
		}
		shown := s // when there was last anything to show that it's there
		if h.row != nil {
			shown.at = latest(shown.at, h.row.Last)
		}
		if dev.Status != StatusActive {
			if !shown.at.After(dev.StatusAt) {
				return nil // nothing since it was given up
			}
			r.touch(dev, shown)
		}
	}
	if addr.Provisional != "" {
		end := s
		if open != nil && within(open.LastObserved, r.reach(h).From, r.reach(h).Until) {
			end.at = open.LastObserved
		}
		r.replaceProvisional(addr, open, dev, end)
	}
	if dev != nil {
		r.announceAddress(dev, k, s)
	}
	if open != nil && open.Open() {
		r.close(open, h.since, CloseTaken)
	}
	b := r.newBinding(addr, dev, h.mac, h.since)
	b.LastBound, b.LastObserved = h.since, h.since
	// If it had the address all along, and only seemed to have lost it, what was seen of it
	// since still counts.
	for _, o := range r.st.at[k] {
		if o != b && r.st.heldBy(o, h.who) && !o.LastObserved.Before(h.since) {
			b.absorb(o)
		}
	}
	if h.row != nil {
		r.dateBack(b, h)
	}
	r.news[k] = append(r.news[k], r.reach(h))
	return nil
}

// dateBack dates a binding by the listing that it rests on, as far as polls that arrived late
// have changed that.
func (r *run) dateBack(b *Binding, h holding) {
	b.LastBound = h.row.First
	if h.since.Before(b.OpenedAt) {
		b.OpenedAt = h.since
		r.startsAt(b)
	}
}

// reach returns the time from which evidence without a MAC can belong to a holder.
func (r *run) reach(h holding) Span {
	if h.row == nil {
		return Span{From: h.since.Add(-r.cfg.Window), Until: h.since.Add(r.cfg.Window)}
	}
	return Span{From: h.row.First.Add(-h.row.Interval), Until: h.row.Last.Add(h.row.Interval)}
}

// promoteListed turns an address's provisional device into the device of a MAC that a router
// lists there, if the router listed it while the provisional device answered.
func (r *run) promoteListed(addr *Address, open *Binding, h holding, s sighting) *Device {
	if h.row == nil || open == nil || addr.Provisional == "" {
		return nil
	}
	if reach := r.reach(h); within(open.LastObserved, reach.From, reach.Until) {
		s.at = latest(s.at, open.LastObserved)
	}
	return r.promote(addr, s)
}

// ---------------------------------------------------------------- flapping

// Unsettled marks an address that keeps changing hands, by what routers list. Two hosts may
// both be using it. A contest needs the hosts' own answers, and there are none to be had on a
// range that's only reached through a router.
//
// Its holder is still whoever has it by the evidence, and absence closes it as usual. But until
// it settles, no job targets it, and device.ip_changed isn't sent for it.
type Unsettled struct {
	Addr AddrKey
	// Since is when it changed back to a host that had just lost it.
	Since time.Time
	// Announced is the device whose hold on the address was announced last.
	Announced DeviceID
}

const (
	// changedBack is how soon an address has to return to a host for it to be unsettled.
	changedBack = 3 * minContestWindow
	// settledAfter is how long it takes one holder to settle it. Two hosts can take hours to
	// change places, so it's much longer.
	settledAfter = 24 * time.Hour
)

// flapping reports since when an address has been unsettled, or zero if it isn't.
func flapping(changes []handover, now time.Time) time.Time {
	var since, last time.Time
	lost := map[DeviceID]time.Time{}
	for _, c := range changes {
		if !since.IsZero() && c.at.Sub(last) >= settledAfter {
			since = time.Time{}
		}
		if c.free {
			since = time.Time{}
			clear(lost)
			continue
		}
		if at, ok := lost[c.to]; ok && since.IsZero() && c.at.Sub(at) <= changedBack {
			since = c.at
		}
		lost[c.from], last = c.at, c.at
	}
	if !since.IsZero() && now.Sub(last) >= settledAfter {
		return time.Time{}
	}
	return since
}

// hold marks an address as unsettled, or settles it and catches up on what was held back.
// Addresses that are swept with ARP have contests instead.
func (r *run) hold(addr *Address, changes []handover) {
	k, was := addr.Key, r.st.unsettled[addr.Key]
	since := flapping(changes, r.now)
	if _, swept := r.st.contestWindow(k, r.now); swept || addr.Contested() {
		since = time.Time{}
	}
	open := r.st.openAt(k)
	switch {
	case !since.IsZero() && was == nil:
		u := Unsettled{Addr: k, Since: since}
		for _, c := range changes {
			if c.at.Equal(since) && !c.free {
				u.Announced = idOf(r.st.device(c.from)) // or nobody's, if it was a gateway's
			}
		}
		r.st.unsettled[k] = &u
		if open != nil && open.namesHost() {
			r.announceFlapping(open, u)
		}
	case since.IsZero() && was != nil:
		delete(r.st.unsettled, k)
		if open == nil || !open.namesHost() {
			return // whoever comes next is announced as usual
		}
		// Each handover gave it a new generation, and no job has been sent for this one yet.
		dev := r.st.device(open.Device)
		if old := r.st.elsewhere(dev.ID, k); old != nil && k.IP.Is4() && dev.ID != r.st.resolve(was.Announced) {
			r.emit(Event{Type: EventIPChanged, At: open.OpenedAt, Space: k.Space, IP: k.IP, OldIP: old.Addr.IP}, dev)
		}
		r.wantEnrichment(dev.ID, k, EnrichIPv4Changed)
	}
}

// resolve follows merges.
func (st *State) resolve(id DeviceID) DeviceID {
	if d := st.device(id); d != nil {
		return d.ID
	}
	return id
}

// elsewhere returns the IPv4 address that a device has, or had last, besides one.
func (st *State) elsewhere(id DeviceID, k AddrKey) *Binding {
	var best *Binding
	for _, b := range st.holds[id] {
		if b.Addr == k || b.Addr.Space != k.Space || !b.Addr.IP.Is4() || b.CloseReason == CloseContested {
			continue
		}
		if best == nil || (b.Open() && !best.Open()) || (b.Open() == best.Open() && b.LastHeld().After(best.LastHeld())) {
			best = b
		}
	}
	return best
}

func (r *run) announceFlapping(holder *Binding, u Unsettled) {
	k := u.Addr
	hosts := []Host{{Device: holder.Device, MAC: holder.MAC}}
	for _, l := range r.st.listings[k] {
		h := r.st.host(l.MAC, k.Space)
		if l.Last.Before(u.Since.Add(-changedBack)) || slices.Contains(hosts, h) || h.Device == DeviceID(l.MAC.String()) {
			continue
		}
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(a, b Host) int { return a.MAC.Compare(b.MAC) })
	r.emit(Event{
		Type: EventIPConflict, At: u.Since, Baseline: r.baseline[k], Space: k.Space, IP: k.IP, Hosts: hosts,
	}, r.st.device(holder.Device))
}

// withhold drops what isn't to be announced about addresses that are unsettled.
func (r *run) withhold() {
	r.out.Events = slices.DeleteFunc(r.out.Events, func(e Event) bool {
		return e.Type == EventIPChanged && r.st.unsettled[AddrKey{Space: e.Space, IP: e.IP}] != nil
	})
}
