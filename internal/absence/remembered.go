package absence

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// A router's cache says who had an address last, and not that they're still there. On a small network, Linux keeps
// an entry for good. So it's no sign of a host where an eye can ask for the host itself, and has seen it itself: then
// the eye's silence counts, as if there were no router.
//
// It has to have seen it in that very network, and not long ago. Some networks keep their hosts from answering each other, and who was
// seen by an eye in one network can be in such a one now. There, a router's cache is all there is.

// Glimpse is an address at which an eye has seen a MAC itself.
type Glimpse struct {
	Space    identity.SpaceID
	IP       netip.Addr
	MAC      identity.MAC
	Reporter string
	Last     time.Time
}

// GlimpseLoader is what a Loader implements too, if it knows where devices were before. Without it, a host that a router
// noticed first when it came back stays for as long as the router remembers it.
type GlimpseLoader interface {
	// Glimpses returns where eyes have seen each device by one of these methods since a time, at IPv4 addresses.
	Glimpses(ctx context.Context, org identity.OrgID, ids []identity.DeviceID, methods []identity.Method, since time.Time) (map[identity.DeviceID][]Glimpse, error)
}

// itself are the methods of seesItself.
var itself = []identity.Method{identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodARP, identity.MethodNeighborTable}

// seesItself reports whether a method shows an eye that a host is in the network that the eye is in, and uses an
// address there. What a host asks of a DHCP server doesn't: that gets through where hosts are kept apart, too.
func seesItself(m identity.Method) bool { return slices.Contains(itself, m) }

// exceptRouters returns when a binding was last observed by anybody but a router, or zero.
func exceptRouters(b identity.Binding) time.Time {
	var last time.Time
	for _, s := range b.Sources {
		if s.Method != identity.MethodSNMPNeighbors {
			last = latest(last, s.Last)
		}
	}
	return last
}

// byRouters returns when a router last had a binding in its cache, or zero.
func byRouters(b identity.Binding) time.Time {
	var last time.Time
	for _, s := range b.Sources {
		if s.Method == identity.MethodSNMPNeighbors {
			last = latest(last, s.Last)
		}
	}
	return last
}

// leftToRouters reports whether nobody but a router has observed an IPv6 binding since a time.
func leftToRouters(b identity.Binding, since time.Time) bool {
	return b.Open() && b.Addr.IP.Is6() && byRouters(b).After(since) && !exceptRouters(b).After(since)
}

// before reports whether a device had been gone for long enough at a time, but a router went on remembering it. heard is when
// one of its MACs was last reported.
func before(at time.Time, holds []identity.Binding, heard time.Time, freshness time.Duration) bool {
	last, kept := heard, false
	for _, b := range holds {
		last, kept = latest(last, seenLast(b)), kept || byRouters(b).After(seenLast(b))
	}
	return kept && last.Add(freshness).Before(at)
}

// closeBehind closes what's left behind of some devices (see leftBehind), and returns whose that was.
func (r *Rules) closeBehind(ctx context.Context, l Loader, b Batch, ids []identity.DeviceID, ended map[identity.BindingID]ending) ([]identity.Closure, []identity.DeviceID, error) {
	devices, err := l.Devices(ctx, b.Org, ids, time.Time{})
	if err != nil {
		return nil, nil, fmt.Errorf("absence: load devices that a router remembers: %w", err)
	}
	rows, err := l.CurrentBindings(ctx, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("absence: load the bindings of devices that a router remembers: %w", err)
	}
	holds := map[identity.DeviceID][]identity.Binding{}
	for _, x := range rows {
		holds[x.Device] = append(holds[x.Device], x)
	}
	ev := evidence{}
	ev.now = stamp(b.Now)
	near := map[area]time.Time{}
	var since time.Time
	var behind []identity.DeviceID
	for id, list := range holds {
		var from time.Time // what was before doesn't matter for any of its IPv6 addresses
		for _, x := range list {
			if x.Open() && x.Addr.IP.Is6() {
				from = earliest(from, ev.notBefore(seenLast(x)))
			}
		}
		if from.IsZero() {
			continue
		}
		for _, x := range list {
			if x.Addr.IP.Is4() {
				a := areaOf(x.Addr)
				near[a], since = earliest(near[a], from), earliest(since, from)
				behind = append(behind, id)
			}
		}
	}
	if len(near) == 0 {
		return nil, nil, nil
	}
	if err := ev.loadRuns(ctx, l, b, near); err != nil {
		return nil, nil, err
	}
	if err := r.listen(ctx, l, b, since, &ev.listening); err != nil {
		return nil, nil, err
	}
	if from, ok := l.(GlimpseLoader); ok {
		slices.Sort(behind)
		if ev.glimpses, err = from.Glimpses(ctx, b.Org, slices.Compact(behind), itself, ev.now.Add(-longAgo)); err != nil {
			return nil, nil, fmt.Errorf("absence: load where eyes have seen devices: %w", err)
		}
	}
	var out []identity.Closure
	var whose []identity.DeviceID
	for _, d := range devices {
		if d.Kind == identity.KindInfrastructure {
			continue
		}
		over := r.leftBehind(d, holds[d.ID], ended, ev)
		if len(over) > 0 {
			whose = append(whose, d.ID)
		}
		for _, x := range holds[d.ID] {
			if end, ok := over[x.ID]; ok {
				ended[x.ID] = end
				out = append(out, identity.Closure{Binding: x.ID, Addr: x.Addr, At: end.at, Unwatched: len(end.unwatched) > 0, Silent: end.inOrder()})
			}
		}
	}
	return out, whose, nil
}

// loadGlimpses looks up where eyes have seen the hosts before that only a router has seen lately.
func (ev *evidence) loadGlimpses(ctx context.Context, l Loader, org identity.OrgID, bindings []identity.Binding) error {
	from, ok := l.(GlimpseLoader)
	if !ok {
		return nil
	}
	var ids []identity.DeviceID
	for _, b := range bindings {
		if b.Device != "" && b.Addr.IP.Is4() && byRouters(b).After(seenLast(b)) {
			ids = append(ids, b.Device)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	var err error
	ids = slices.Compact(ids)
	if ev.glimpses, err = from.Glimpses(ctx, org, ids, itself, ev.now.Add(-longAgo)); err != nil {
		return fmt.Errorf("absence: load where eyes have seen devices: %w", err)
	}
	return ev.loadHeard(ctx, l, org, ids)
}

// loadHeard looks up when eyes heard the MACs of some devices last, by whatever they sent. That tells that a device is there,
// but not at which address. So it only counts for the IPv4 address in an address space at which it was seen last.
func (ev *evidence) loadHeard(ctx context.Context, l Loader, org identity.OrgID, ids []identity.DeviceID) error {
	devices, err := l.Devices(ctx, org, ids, time.Time{})
	if err != nil {
		return fmt.Errorf("absence: load devices that a router remembers: %w", err)
	}
	rows, err := l.CurrentBindings(ctx, ids)
	if err != nil {
		return fmt.Errorf("absence: load the bindings of devices that a router remembers: %w", err)
	}
	newest := map[Speaker]*identity.Binding{}
	for i := range rows {
		b := &rows[i]
		if o := newest[Speaker{b.Addr.Space, b.MAC}]; b.Open() && b.Addr.IP.Is4() && (o == nil || cmp.Or(seenLast(*b).Compare(seenLast(*o)), cmp.Compare(b.ID, o.ID)) > 0) {
			newest[Speaker{b.Addr.Space, b.MAC}] = b
		}
	}
	ev.heard = map[identity.BindingID]time.Time{}
	for _, d := range devices {
		for _, m := range d.MACs {
			for _, p := range m.Presence {
				for _, s := range p.Sources {
					if b := newest[Speaker{p.Space, m.MAC}]; b != nil && !isCache(s.Method) {
						ev.heard[b.ID] = latest(ev.heard[b.ID], s.Last)
					}
				}
			}
		}
	}
	return nil
}

// longAgo is how long it counts that an eye has seen a host in a network. The network can have changed since, and keep its
// hosts from the eye now.
const longAgo = 30 * 24 * time.Hour

// seenLast returns when a binding was last observed by anybody but a router. That it began counts too: if a router was the
// first to notice it, it was there then.
func seenLast(b identity.Binding) time.Time { return latest(exceptRouters(b), b.GenerationAt) }

// remembered returns when a binding's host was last seen, apart from what a router remembers, which eyes would find it there,
// and when those had asked for it in vain often enough since. It returns false if a router's word still counts, or if there
// isn't any that's newer.
func (ev evidence) remembered(b *identity.Binding) (last, asked time.Time, eyes []string, ok bool) {
	last = seenLast(*b)
	if !b.Addr.IP.Is4() || ev.others[Speaker{b.Addr.Space, b.MAC}] || !byRouters(*b).After(last) {
		return last, asked, nil, false
	}
	seen := ev.seen(b)
	// A speaker or a TV may never answer a sweep, and still say every minute that it's there.
	last = latest(last, ev.heard[b.ID])
	if !byRouters(*b).After(last) {
		return last, asked, nil, false
	}
	last = ev.notBefore(last)
	asked, eyes = ev.askedInVain(b.Addr, last, seen)
	return last, asked, eyes, len(eyes) > 0
}

// seen returns where eyes have seen the host of an IPv4 binding themselves, there and elsewhere in the address space.
func (ev evidence) seen(b *identity.Binding) []Glimpse {
	out := slices.DeleteFunc(slices.Clone(ev.glimpses[b.Device]), func(g Glimpse) bool { return g.Space != b.Addr.Space || g.MAC != b.MAC })
	for _, s := range b.Sources {
		if seesItself(s.Method) {
			out = append(out, Glimpse{Space: b.Addr.Space, IP: b.Addr.IP, MAC: b.MAC, Reporter: s.Reporter, Last: s.Last})
		}
	}
	return out
}

// lookBack is how far back it's looked for silence, for what's left behind. That's checked every few minutes, so what would
// have been silent for long enough before that has ended by now, or somebody has been off since.
const lookBack = 7 * 24 * time.Hour

// notBefore returns a time, or the start of what's looked back at.
func (l listening) notBefore(t time.Time) time.Time { return latest(t, l.now.Add(-lookBack)) }

// wouldFind reports whether a run asks for an address, and its eye has seen the host in the network that it covers.
func (ev evidence) wouldFind(run *Run, k identity.AddrKey, seen []Glimpse) bool {
	return run.Method == identity.MethodARPSweep && run.Complete && run.probed(k) && slices.ContainsFunc(seen, func(g Glimpse) bool {
		return g.Reporter == run.Reporter && g.Last.After(ev.now.Add(-longAgo)) && run.probed(identity.AddrKey{Space: g.Space, IP: g.IP})
	})
}

// askedInVain returns when an address had been swept often enough after a time to have found somebody who was seen in that
// network, and by whom.
func (ev evidence) askedInVain(k identity.AddrKey, since time.Time, seen []Glimpse) (at time.Time, eyes []string) {
	row := map[runKey][]*Run{}
	for _, run := range ev.runs.around(k, since) {
		if !ev.wouldFind(run, k, seen) {
			continue
		}
		q := run.key()
		if n := len(row[q]); n > 0 && ev.lost(run.Reporter, row[q][n-1].StartedAt, run.FinishedAt) {
			row[q] = nil // what was lost in a gap may have been an answer
		}
		if row[q] = append(row[q], run); len(row[q]) == misses {
			at = earliest(at, run.FinishedAt)
			eyes = append(eyes, run.Reporter)
		}
	}
	slices.Sort(eyes)
	return at, slices.Compact(eyes)
}

// silent are eyes as witnesses that would have heard somebody at an address since a time.
func silent(eyes []string, k identity.AddrKey, since time.Time) []witness {
	var out []witness
	for _, eye := range eyes {
		out = testify(out, identity.Source{Method: identity.MethodARP, Reporter: eye, Last: since},
			collector{reporter: eye, method: identity.MethodARP, space: k.Space, at: []netip.Addr{k.IP}})
	}
	return out
}

// quietEverywhere returns when all eyes that are in some network of an address space had been listening for long enough since a
// time. It returns false if one of them hasn't yet: a host could be there and nobody would know. Networks that eyes only ask
// from afar don't count, because nobody overhears anything there.
func (l listening) quietEverywhere(space identity.SpaceID, since time.Time, enough time.Duration) (time.Time, bool) {
	var at time.Time
	for _, p := range l.posts {
		if p.Space != space || !p.Attached || !p.lasts(l.now) {
			continue
		}
		t, ok := l.quietFor(enough, since, []collector{{reporter: p.Reporter, method: identity.MethodARP, space: space, at: []netip.Addr{p.Prefix.Addr()}}})
		if !ok {
			return time.Time{}, false
		}
		at = latest(at, t)
	}
	return at, true
}

// leftBehind returns the IPv6 bindings of a device that only a router still remembers, and when each was over. No sweep
// asks for those. But where an eye would have heard the device, and its IPv4 address there has ended because nobody was
// found at it, they've ended too: otherwise a laptop's old addresses would keep it there for good. One that's newer than that
// may have come back, so it gets the whole time from its own beginning.
func (r *Rules) leftBehind(d identity.Device, holds []identity.Binding, ended map[identity.BindingID]ending, ev evidence) map[identity.BindingID]ending {
	out := map[identity.BindingID]ending{}
	for i := range holds {
		x := &holds[i]
		if !x.Open() || x.Contested || !x.Addr.IP.Is6() || x.MAC.IsZero() {
			continue
		}
		var v4 *identity.Binding // where it was last, by IPv4
		still := false
		for j := range holds {
			o := &holds[j]
			if o.Addr.Space != x.Addr.Space || !o.Addr.IP.Is4() || o.MAC != x.MAC {
				continue
			}
			if _, over := ended[o.ID]; o.Open() && !over {
				still = true
			}
			if v4 == nil || o.LastHeld().After(v4.LastHeld()) {
				v4 = o
			}
		}
		if still || v4 == nil {
			continue
		}
		last := seenLast(*x)
		for _, m := range d.MACs {
			for _, p := range m.Presence {
				if m.MAC != x.MAC || p.Space != x.Addr.Space {
					continue
				}
				for _, s := range p.Sources {
					if s.Method != identity.MethodSNMPNeighbors {
						last = latest(last, s.Last)
					}
				}
			}
		}
		if !byRouters(*x).After(last) {
			continue
		}
		newest := last
		last = ev.notBefore(last)
		enough := r.freshness(max(v4.Interval, x.Interval))
		asked, eyes := ev.askedInVain(v4.Addr, last, ev.seen(v4))
		end, over := r.quiet(ev.listening, last, enough, silent(eyes, v4.Addr, last), nil)
		if !over {
			continue
		}
		// Unless one of those who have been silent for long enough was the last to meet this very address, it can be in another
		// network by now. Whoever hears it there may be off.
		if !slices.ContainsFunc(x.Sources, func(s identity.Source) bool {
			return s.Method != identity.MethodSNMPNeighbors && !s.Method.IsName() && !s.Last.Before(newest) &&
				slices.ContainsFunc(end.silent, func(e identity.Silence) bool { return e.By == s.Reporter })
		}) {
			everywhere, ok := ev.quietEverywhere(x.Addr.Space, last, enough)
			if !ok {
				continue
			}
			end.at = latest(end.at, everywhere)
		}
		end.at = latest(latest(end.at, asked), x.LastObserved)
		out[x.ID] = end
	}
	return out
}
