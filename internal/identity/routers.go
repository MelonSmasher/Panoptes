package identity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Table is one ARP or neighbor cache: a router's own, or the one of a VRF or other context on
// it.
type Table struct{ Router, Context string }

// Compare orders tables by router and context.
func (t Table) Compare(o Table) int {
	return cmp.Or(cmp.Compare(t.Router, o.Router), cmp.Compare(t.Context, o.Context))
}

// CachePoll is a complete walk of a table. One that failed, or that was cut short, isn't a poll: it
// says nothing about what it didn't list.
//
// The caller leaves out the entries that aren't evidence: those that the router marks as
// invalid, those that somebody configured, and the router's own addresses.
type CachePoll struct {
	Table Table
	// StartedAt is when the walk began, and ReceivedAt when the message bus received the first
	// of its messages. What it lists was in the table at some point since StartedAt.
	StartedAt, ReceivedAt time.Time
	// Interval is how often the table is polled.
	Interval time.Duration
	// Baseline marks the first poll of new coverage.
	Baseline bool
	Entries  []CacheEntry
}

// CacheEntry is one entry of a table. Its space, site and link follow from the interface.
type CacheEntry struct {
	Space SpaceID
	Site  SiteID
	Link  LinkID
	IP    netip.Addr
	MAC   MAC
	// Reached says that the host had answered the router just before the poll ("reachable"). False says nothing: the
	// router has had nothing for the host, or it can't tell.
	Reached bool
}

// PollTime says that a table was polled. They're kept to work out what a poll that arrives
// late means.
type PollTime struct {
	Table Table
	At    time.Time
}

// ListingID identifies a listing.
type ListingID string

// Listing is an unbroken run of polls in which a table had the same MAC for an address.
type Listing struct {
	ID    ListingID
	Table Table
	Addr  AddrKey
	MAC   MAC
	// Site is where the address was by the newest poll of the run: its range can have moved since the first.
	Site SiteID
	// Floor is the newest poll before the run, which didn't have the pair, and First the first
	// one that did. The router learned the pair at some point between the two. Floor is zero if
	// the table hadn't been polled before.
	Floor, First time.Time
	// Last is the newest poll of the run, and End the first one after it. End is zero while the
	// newest poll of the table still has the pair. Last is that poll then, so it doesn't have to
	// be stored: the loader fills it in.
	Last, End time.Time
	// Back is the first poll of the run at which the router had just reached the host after nobody was found at the address,
	// apart from those at which it was up to an eye's sweeps to find it.
	// Zero if that hasn't happened. If nobody is found there again, it starts over with the next one.
	Back time.Time
	// Interval is how often the table was polled.
	Interval time.Duration
}

// onlyWithin drops when the host was reached if that was in another part of a run that was split.
func (l *Listing) onlyWithin() {
	if l.Back.Before(l.First) || l.Back.After(l.Last) {
		l.Back = time.Time{}
	}
}

// back takes in that the router had reached the host at some polls. over is when nobody was found at the address last.
func (l *Listing) back(over time.Time, at ...time.Time) {
	for _, t := range append(at, l.Back) {
		if !over.IsZero() && t.After(over) && (!l.Back.After(over) || t.Before(l.Back)) {
			l.Back = t
		}
	}
}

// lists reports whether the table had the pair before and after a time, or at that time.
func (l *Listing) lists(at time.Time) bool { return within(at, l.First, l.Last) }

// Chance says that every router that could know the MACs in a range has been polled, and that
// all of those polls began after Since. It's what the claims from before that wait for. The
// polls have to be in the same batch or an earlier one.
type Chance struct {
	Space  SpaceID
	Prefix netip.Prefix
	Since  time.Time
}

func (c Chance) settles(k AddrKey, claim Claim) bool {
	return c.Space == k.Space && c.Prefix.Contains(k.IP) && !c.Since.Before(claim.Since)
}

// TableSince is a table, and how far back to look there.
type TableSince struct {
	Table Table
	Since time.Time
}

// RouterLoader reads what's kept of the routers' tables. A Loader that has any of it
// implements this too. Like a Loader's, each method is one set-based query, in the same
// transaction.
type RouterLoader interface {
	// PollTimes returns the polls of each table from its since on, plus the newest one before
	// that.
	PollTimes(ctx context.Context, org OrgID, tables []TableSince) ([]PollTime, error)
	// Listings returns every listing at these addresses, and every one of these tables that's
	// still running, or that ended after the table's since.
	Listings(ctx context.Context, org OrgID, addrs []AddrKey, tables []TableSince) ([]Listing, error)
	// Unsettled returns which of these addresses are unsettled, and with timer set, also every
	// other one that is.
	Unsettled(ctx context.Context, org OrgID, addrs []AddrKey, timer bool) ([]Unsettled, error)
}

// AgingLoader is what a RouterLoader implements too, if it can tell which tables forget the hosts
// that are gone. Most routers drop an entry within hours, but Linux keeps one for good if nobody
// has anything for that host, as long as there aren't many. Without this, no table is known to
// forget anybody.
type AgingLoader interface {
	// Aging returns those of the tables whose entries are known to age. It goes by the hosts that were
	// found gone (CloseAbsent) at least Lasting before now, as far back as listings are kept. If a
	// table still listed one after its binding was last confirmed alive, or opened, it either dropped
	// it by Lasting after the end, or it didn't. What it had listed at some earlier time says nothing:
	// nobody knows why that ended. An address where a binding was opened within Lasting doesn't count
	// either.
	//
	// It ages if the polls in which it dropped somebody are more than the hosts that it kept. They're
	// polls, because a router that restarts drops everybody at once.
	Aging(ctx context.Context, org OrgID, tables []Table, now time.Time) ([]Table, error)
}

// ErrNoRouterLoader means a batch has polls, but the loader can't read the listings.
var ErrNoRouterLoader = errors.New("identity: the loader doesn't keep router caches")

// pollTime returns the time of a poll, clamped like any other evidence.
func (e *Engine) pollTime(p CachePoll, now time.Time) time.Time {
	at, received := stamp(p.StartedAt), stamp(p.ReceivedAt)
	if received.IsZero() {
		received = now
	}
	if limit := received.Add(e.cfg.ClockTolerance); at.After(limit) {
		return limit
	}
	return at
}

// polls normalizes a batch's polls, in the order they happened. It leaves out those that are
// too old to say what came before and after them.
func (e *Engine) polls(b Batch) (list []CachePoll, dropped []Drop) {
	now := stamp(b.Now)
	for i, p := range b.CachePolls {
		p.StartedAt = e.pollTime(p, now)
		if p.Interval <= 0 {
			p.Interval = e.cfg.Window
		}
		switch {
		case p.StartedAt.IsZero():
			dropped = append(dropped, Drop{Index: i, Reason: DropNoTime})
		case p.StartedAt.Before(now.Add(-e.cfg.Horizon)):
			dropped = append(dropped, Drop{Index: i, Reason: DropTooOld})
		default:
			list = append(list, p)
		}
	}
	slices.SortStableFunc(list, func(a, b CachePoll) int {
		return cmp.Or(a.StartedAt.Compare(b.StartedAt), a.Table.Compare(b.Table))
	})
	return list, dropped
}

// entries returns what a poll says about each address that can be bound. If a table has two
// MACs for one, on two interfaces, it's the lower.
func (e *Engine) entries(p CachePoll) map[AddrKey]CacheEntry {
	out := map[AddrKey]CacheEntry{}
	for _, x := range p.Entries {
		k, err := ScopeAddr(x.Space, x.Link, x.IP)
		if err != nil || !k.Bindable() {
			continue
		}
		if _, drop := e.cfg.Rules.Filter(x.MAC, x.IP); drop {
			continue
		}
		if old, ok := out[k]; !ok || x.MAC.Compare(old.MAC) < 0 {
			out[k] = x
		}
	}
	return out
}

// tables returns the tables that a batch's polls are of, each since its earliest poll.
func tables(polls []CachePoll) []TableSince {
	since := map[Table]time.Time{}
	for _, p := range polls {
		since[p.Table] = earliest(since[p.Table], p.StartedAt)
	}
	var out []TableSince
	for _, t := range slices.SortedFunc(maps.Keys(since), Table.Compare) {
		out = append(out, TableSince{Table: t, Since: since[t]})
	}
	return out
}

// loadTables reads the tables that are being polled, and adds the addresses that they list to
// the ones that the batch is about.
func (st *State) loadTables(ctx context.Context, l Loader, keys *Keys) error {
	st.routers, _ = l.(RouterLoader)
	if keys.Timer && st.routers != nil {
		rows, err := st.routers.Unsettled(ctx, st.org, nil, true)
		if err != nil {
			return fmt.Errorf("identity: load unsettled addresses: %w", err)
		}
		for _, u := range rows {
			keys.Addrs = append(keys.Addrs, u.Addr)
		}
	}
	if len(keys.Tables) == 0 {
		return nil
	}
	if st.routers == nil {
		return ErrNoRouterLoader
	}
	times, err := st.routers.PollTimes(ctx, st.org, keys.Tables)
	if err != nil {
		return fmt.Errorf("identity: load poll times: %w", err)
	}
	for _, p := range times {
		st.polled[p.Table] = append(st.polled[p.Table], stamp(p.At))
	}
	margin := keys.Earliest.Sub(keys.Since)
	for _, t := range keys.Tables {
		times := st.polled[t.Table]
		slices.SortFunc(times, time.Time.Compare)
		if len(times) == 0 || !times[0].Before(t.Since) {
			// What it lists now has no floor (see sinceListed).
			st.lookBack = true
			continue
		}
		// What came just before that poll can be placed now too.
		keys.Since = earliest(keys.Since, times[0].Add(-margin))
	}
	rows, err := st.routers.Listings(ctx, st.org, nil, keys.Tables)
	if err != nil {
		return fmt.Errorf("identity: load listings: %w", err)
	}
	for _, x := range rows {
		keys.Addrs = append(keys.Addrs, x.Addr)
	}
	slices.SortFunc(keys.Addrs, AddrKey.Compare)
	keys.Addrs = slices.Compact(keys.Addrs)
	return nil
}

// loadListings reads everything that routers said about the loaded addresses.
func (st *State) loadListings(ctx context.Context) error {
	if st.routers == nil || len(st.addrs) == 0 {
		return nil
	}
	rows, err := st.routers.Listings(ctx, st.org, slices.SortedFunc(maps.Keys(st.addrs), AddrKey.Compare), nil)
	if err != nil {
		return fmt.Errorf("identity: load listings: %w", err)
	}
	for i := range rows {
		x := rows[i]
		for _, t := range []*time.Time{&x.Floor, &x.First, &x.Last, &x.End, &x.Back} {
			*t = stamp(*t)
		}
		base := x
		st.listings[x.Addr], st.baseListings[x.ID] = append(st.listings[x.Addr], &x), &base
	}
	return nil
}

// loadAging finds out which tables forget hosts, if that can decide who has one of the addresses.
func (st *State) loadAging(ctx context.Context, now time.Time) error {
	l, ok := st.routers.(AgingLoader)
	if !ok || now.IsZero() {
		return nil
	}
	want := map[Table]bool{}
	for k, list := range st.listings {
		for _, at := range st.lasted(k) {
			for _, x := range list {
				if !at.After(now) && x.runs(at) {
					want[x.Table] = true
				}
			}
		}
	}
	if len(want) == 0 {
		return nil
	}
	tables, err := l.Aging(ctx, st.org, slices.SortedFunc(maps.Keys(want), Table.Compare), now)
	if err != nil {
		return fmt.Errorf("identity: load which routers forget hosts: %w", err)
	}
	for _, t := range tables {
		st.aging[t] = true
	}
	return nil
}

// loadUnsettled reads which of the loaded addresses are unsettled, and which of the other ones
// that the loaded devices have.
func (st *State) loadUnsettled(ctx context.Context) error {
	if st.routers == nil {
		return nil
	}
	want := map[AddrKey]bool{}
	for k := range st.addrs {
		want[k] = true
	}
	for _, b := range st.bindings {
		want[b.Addr] = true
	}
	if len(want) == 0 {
		return nil
	}
	rows, err := st.routers.Unsettled(ctx, st.org, slices.SortedFunc(maps.Keys(want), AddrKey.Compare), false)
	if err != nil {
		return fmt.Errorf("identity: load unsettled addresses: %w", err)
	}
	for _, u := range rows {
		u.Since = stamp(u.Since)
		base := u
		st.unsettled[u.Addr], st.baseUnsettled[u.Addr] = &u, &base
	}
	return nil
}

// sinceListed goes back to when a router first listed what it lists at each address: who had
// it then can matter. If it's not known when the router learned that, it can't take the address
// from a host that was seen there itself at any time before.
func (st *State) sinceListed(addrs []AddrSince, horizon time.Duration) []AddrSince {
	addrs = slices.Clone(addrs)
	for i := range addrs {
		if st.lookBack {
			addrs[i].Since = addrs[i].Since.Add(-horizon)
		}
		for _, l := range st.listings[addrs[i].Addr] {
			from := l.Floor
			if from.IsZero() {
				from = l.First.Add(-horizon)
			}
			addrs[i].Since = earliest(addrs[i].Since, from)
		}
	}
	return addrs
}

// sinceFree goes back to when each address that routers list was last found free. An answer
// from after that can say whose it is again. It also goes back to where each listing reaches,
// because an answer from there is its host's as soon as that has the address. The host that was
// last seen there itself can get the address back too, so it goes back to margin before that.
func (st *State) sinceFree(addrs []AddrSince, margin time.Duration) []AddrSince {
	addrs = slices.Clone(addrs)
	for i := range addrs {
		k := addrs[i].Addr
		if len(st.listings[k]) == 0 && len(st.polled) == 0 && !st.lookBack {
			continue // and none of the batch's polls lists it for the first time
		}
		var at time.Time
		for _, b := range st.at[k] {
			switch {
			case b.MAC.IsZero() && !b.CloseReason.absent():
				at = latest(at, b.OpenedAt)
			case b.CloseReason.absent(), b.CloseReason == CloseClaimed, b.CloseReason == CloseContestOver, b.CloseReason == CloseRetired:
				at = latest(at, b.ClosedAt)
			}
		}
		addrs[i].Since = earliest(addrs[i].Since, at)
		for _, l := range st.listings[k] {
			addrs[i].Since = earliest(addrs[i].Since, l.First.Add(-l.Interval))
		}
		if h := st.seenLast(k); h != nil {
			addrs[i].Since = earliest(addrs[i].Since, h.since.Add(-margin))
		}
	}
	return addrs
}

// record brings the listings up to date with a poll, wherever in time it belongs, so that they
// don't depend on the order in which polls arrive. It returns the poll before and the one
// after it, and false if it's known already.
func (r *run) record(p CachePoll, entries map[AddrKey]CacheEntry) (before, after time.Time, news bool) {
	st, at := r.st, p.StartedAt
	times := st.polled[p.Table]
	i, found := slices.BinarySearchFunc(times, at, time.Time.Compare)
	if found {
		return before, after, false
	}
	if i > 0 {
		before = times[i-1]
	}
	if i < len(times) {
		after = times[i]
	}
	st.polled[p.Table] = slices.Insert(times, i, at)
	r.out.PollTimes = append(r.out.PollTimes, PollTime{Table: p.Table, At: at})

	for _, addr := range st.sortedAddresses() {
		k := addr.Key
		x, has := entries[k]
		turned := func() {
			if t, ok := r.turned[k]; !ok || p.Table.Compare(t) < 0 {
				r.turned[k] = p.Table
			}
		}
		// The listings that the polls before and after are part of.
		var prev, next *Listing
		for _, l := range st.listings[k] {
			if l.Table != p.Table {
				continue
			}
			if !before.IsZero() && l.lists(before) {
				prev = l
			}
			if !after.IsZero() && l.lists(after) {
				next = l
			}
		}
		for _, l := range slices.Compact([]*Listing{prev, next}) {
			if l == nil || (has && l.MAC == x.MAC) {
				continue
			}
			turned()
			// This poll didn't have the pair, so it ends the one before, and it's the floor of the
			// one after. If they're the same, it wasn't unbroken.
			if l == prev && l == next {
				second := *l
				second.ID, second.Floor, second.First = ListingID(r.cfg.NewID()), at, after
				st.listings[k] = append(st.listings[k], &second)
			}
			if l == prev {
				if l == next {
					second := st.listings[k][len(st.listings[k])-1]
					second.onlyWithin()
				}
				l.Last, l.End = before, at
				l.onlyWithin()
			} else {
				l.Floor = at
			}
		}
		if !has {
			continue
		}
		same := func(l *Listing) bool { return l != nil && l.MAC == x.MAC }
		over := st.emptied(k)
		var reached time.Time
		if x.Reached && !st.sought(k, x.MAC, at) {
			reached = at
		}
		switch {
		case same(prev) && prev == next:
			prev.back(over, reached)
		case same(prev) && same(next): // the missing link
			turned()
			prev.Last, prev.End, prev.Site = next.Last, next.End, next.Site
			prev.back(over, next.Back, reached)
			st.listings[k] = slices.DeleteFunc(st.listings[k], func(l *Listing) bool { return l == next })
		case same(prev):
			prev.Last, prev.Site = at, x.Site // its range can have moved to another one
			prev.back(over, reached)
		case same(next):
			turned()
			next.First = at
			next.back(over, reached)
		default:
			turned()
			l := &Listing{
				ID: ListingID(r.cfg.NewID()), Table: p.Table, Addr: k, MAC: x.MAC, Site: x.Site,
				Floor: before, First: at, Last: at, End: after, Interval: p.Interval,
			}
			l.back(over, reached)
			st.listings[k] = append(st.listings[k], l)
		}
	}
	return before, after, true
}

// followRouters takes in the batch's polls, and settles who has each address that routers list,
// given everything that's known about it by now.
func (r *run) followRouters(polls []CachePoll, timer bool) error {
	for _, p := range polls {
		entries := r.entries(p)
		maps.DeleteFunc(entries, func(_ AddrKey, x CacheEntry) bool { return r.st.infra[x.MAC] })
		for k := range entries {
			if r.st.addrs[k] == nil {
				return notLoaded("address", k)
			}
		}
		before, after, news := r.record(p, entries)
		if !news {
			continue
		}
		for k := range entries {
			r.baseline[k] = r.baseline[k] || p.Baseline
		}
		// What waits at an address since the poll before can be placed now.
		from, until := cmp.Or(before, p.StartedAt), cmp.Or(after, p.StartedAt)
		for k := range r.st.addrs {
			if slices.ContainsFunc(r.st.listings[k], func(l *Listing) bool {
				return l.Table == p.Table && (l.End.IsZero() || !l.End.Before(p.StartedAt))
			}) {
				r.news[k] = append(r.news[k], Span{From: from.Add(-p.Interval), Until: until.Add(p.Interval)})
			}
		}
	}
	for _, addr := range r.st.sortedAddresses() {
		// Only where there's something new, or evidence that comes again could change something.
		// Time itself settles an address, which is up to the timer.
		if len(r.news[addr.Key]) == 0 && (!timer || r.st.unsettled[addr.Key] == nil) {
			continue
		}
		if err := r.goByListings(addr); err != nil {
			return err
		}
	}
	return nil
}

// goByListings brings an address in line with what's known about it, if routers have ever
// listed it.
func (r *run) goByListings(addr *Address) error {
	k := addr.Key
	if len(r.st.listings[k]) == 0 && r.st.unsettled[k] == nil {
		return nil
	}
	if addr.Router != "" {
		r.hold(addr, nil) // a router's own address is never in doubt
		return nil
	}
	h, changes := r.st.rightful(k)
	if h != nil && !addr.Contested() {
		provisional := addr.Provisional
		if err := r.instate(addr, *h); err != nil {
			return err
		}
		if d := r.st.devices[provisional]; d != nil && d.Kind == KindMAC {
			// The answers that seemed to be nobody's were this host's all along.
			if h, changes = r.st.rightful(k); h != nil {
				if err := r.instate(addr, *h); err != nil {
					return err
				}
			}
		}
	}
	r.vouch(k)
	r.hold(addr, changes)
	return nil
}

// vouch takes the listings of an address's holder as evidence for its binding. They say that
// routers still remember the host, so the binding counts as observed. They're no answers, and
// they don't make the address any harder to take.
func (r *run) vouch(k AddrKey) {
	open := r.st.openAt(k)
	if open == nil || open.MAC.IsZero() {
		return
	}
	for _, l := range r.st.listings[k] {
		if r.st.who(l.MAC, k.Space) != r.st.side(open) || l.Last.Before(open.OpenedAt) {
			continue
		}
		s := sighting{key: k, mac: l.MAC, space: k.Space, site: l.Site, method: MethodSNMPNeighbors, reporter: l.Table.Router, window: l.Interval}
		for _, s.at = range []time.Time{latest(l.First, open.OpenedAt), l.Last} {
			if dev := r.st.device(open.Device); dev != nil {
				r.touch(dev, s)
			}
			r.note(open, s)
		}
	}
}

// listing returns one that had a binding's host at its address around a time, or nil: the poll
// before and the one after both listed it, or one that's no further away than the interval.
func (st *State) listing(b *Binding, at time.Time) *Listing {
	if b.MAC.IsZero() {
		return nil
	}
	var found *Listing
	for _, l := range st.listings[b.Addr] {
		if st.who(l.MAC, b.Addr.Space) == st.side(b) && within(at, l.First.Add(-l.Interval), l.Last.Add(l.Interval)) &&
			(found == nil || l.Table.Compare(found.Table) < 0) {
			found = l
		}
	}
	return found
}

// observed reports whether a binding was observed around a time.
func (st *State) observed(b *Binding, at time.Time) bool {
	return covers(b.Seen, at) || st.listing(b, at) != nil
}

// collectListings reports what changed in the listings, and in which addresses are unsettled.
func (r *run) collectListings() {
	left := maps.Clone(r.st.baseListings)
	for _, k := range slices.SortedFunc(maps.Keys(r.st.listings), AddrKey.Compare) {
		for _, l := range r.st.listings[k] {
			base := left[l.ID]
			delete(left, l.ID)
			if base != nil && base.End.IsZero() && l.End.IsZero() {
				base.Last = l.Last // that's known from the poll times
			}
			if base == nil || *base != *l {
				r.out.Listings = append(r.out.Listings, *l)
			}
		}
	}
	r.out.RemoveListings = slices.Sorted(maps.Keys(left))

	// An address can be looked at more than once in a batch. What it ends up as is what counts.
	for _, k := range slices.SortedFunc(maps.Keys(r.st.unsettled), AddrKey.Compare) {
		if u, base := r.st.unsettled[k], r.st.baseUnsettled[k]; base == nil || *base != *u {
			r.out.Unsettled = append(r.out.Unsettled, *u)
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(r.st.baseUnsettled), AddrKey.Compare) {
		if r.st.unsettled[k] == nil {
			r.out.Settled = append(r.out.Settled, k)
		}
	}
}
