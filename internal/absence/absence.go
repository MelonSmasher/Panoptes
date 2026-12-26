package absence

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// misses is how many runs in a row have to miss a binding to close it.
const misses = 2

// Config holds the settings. Zero values mean the defaults.
type Config struct {
	// Freshness is how long something can go unobserved before it's given up, while its
	// collectors are listening. If a binding's sources run less often than twice in that time,
	// two of their intervals count instead. Default 1 h.
	Freshness time.Duration
	// ClockTolerance has to be the same as identity.Config's. Default 60 s.
	ClockTolerance time.Duration
	// SignedIn is how long a sign-in to the network counts for a device that nobody has seen. Default 24 h.
	SignedIn time.Duration
}

// Rules are the absence rules. They have no state of their own, and are safe for concurrent
// use.
type Rules struct{ cfg Config }

// New returns the rules.
func New(cfg Config) (*Rules, error) {
	for _, d := range []struct {
		name  string
		value *time.Duration
		def   time.Duration
	}{
		{"Freshness", &cfg.Freshness, time.Hour},
		{"ClockTolerance", &cfg.ClockTolerance, time.Minute},
		{"SignedIn", &cfg.SignedIn, 24 * time.Hour},
	} {
		if *d.value < 0 {
			return nil, fmt.Errorf("absence: Config.%s is negative", d.name)
		}
		if *d.value == 0 {
			*d.value = d.def
		}
	}
	return &Rules{cfg: cfg}, nil
}

// Batch is a reason to look for what's gone.
type Batch struct {
	Org identity.OrgID
	Now time.Time
	// Runs are the ones that finished since the last batch, as Record returned them. Without
	// any, it's a timer's batch, which looks at whatever has been quiet for a while.
	Runs []Run
	// RuleSince is when a router's cache stopped counting as a sign that somebody is there, or zero. Hosts seemed to be
	// there until then that had left long before. That's no news.
	RuleSince time.Time
	// StatesSince is the same for hosts that only routers know, and since when it's written down whom routers reach. While
	// it's zero, they stay for as long as a router lists them.
	StatesSince time.Time
}

// Query says which bindings a batch is about.
type Query struct {
	Org identity.OrgID
	// Runs are complete runs, any of which may have missed a binding.
	Runs []Run
	// QuietSince is set for a timer's batch.
	QuietSince time.Time
	// ListedSince is set for one if hosts can be over that a router still lists.
	ListedSince time.Time
	// Most is how many bindings are looked at because of ListedSince alone. If there are more, the loader takes them in turn, so that each
	// one comes up again after as many rounds as it takes to go through all of them, whatever the rules say of the others.
	Most int
}

// Selects reports whether a binding belongs in the result of Loader.Bindings: it's open and
// not contested, and either it hasn't been observed since QuietSince, or it hasn't been confirmed
// alive since a run that probed its address began. If it never has been, it takes an ARP sweep. For a timer's batch,
// it's also an IPv6 one that nobody but a router has observed since QuietSince. That can be left out if the device still has
// an IPv4 address in the same address space, because nothing comes of it then. And if ListedSince is set, it's an IPv4 one that
// nobody but a router has observed since then. That can be left out if a router has reached the host since, or doesn't tell, and for now if
// there are more than Most.
func (q Query) Selects(b identity.Binding) bool {
	if !b.Open() || b.Contested {
		return false
	}
	if !q.QuietSince.IsZero() && !b.LastObserved.After(q.QuietSince) {
		return true
	}
	if !q.QuietSince.IsZero() && leftToRouters(b, q.QuietSince) {
		return true
	}
	if !q.ListedSince.IsZero() && listedOnly(b, q.ListedSince) {
		return true
	}
	never := b.LastConfirmedAlive.IsZero()
	return slices.ContainsFunc(q.Runs, func(r Run) bool {
		return r.probed(b.Addr) && r.StartedAt.After(latest(b.LastConfirmedAlive, b.GenerationAt)) && (!never || r.Method == identity.MethodARPSweep)
	})
}

// Loader reads what a decision needs. Every method is one set-based query, and all of them
// must run in the transaction in which the decision is carried out, after the evidence that
// came with the batch has been written.
type Loader interface {
	// Bindings returns every binding that q.Selects, apart from what can be left out.
	Bindings(ctx context.Context, q Query) ([]identity.Binding, error)
	// Devices returns the devices with one of the IDs, plus, if quietSince isn't zero, every
	// active one that was last seen then or earlier and has no open binding.
	Devices(ctx context.Context, org identity.OrgID, ids []identity.DeviceID, quietSince time.Time) ([]identity.Device, error)
	// CurrentBindings is identity.Loader's.
	CurrentBindings(ctx context.Context, ids []identity.DeviceID) ([]identity.Binding, error)
	// Runs returns the runs on ranges that overlap one of these networks and finished at its Since or later.
	Runs(ctx context.Context, org identity.OrgID, near []Near) ([]Run, error)
	// Answers returns the newest answer to an IP sweep of each address that has one.
	Answers(ctx context.Context, org identity.OrgID, addrs []identity.AddrKey) ([]Answer, error)
	// Watches and Gaps return the ones that lasted until since or later.
	Watches(ctx context.Context, org identity.OrgID, since time.Time) ([]Watch, error)
	Gaps(ctx context.Context, org identity.OrgID, since time.Time) ([]Gap, error)
}

// Near is a network, and how far back something has to be known about it.
type Near struct {
	Space  identity.SpaceID
	Prefix netip.Prefix
	Since  time.Time
}

// Decide works out which bindings are over, and which devices are stale once those are
// closed. It only reads: identity.Engine.ApplyAbsence carries the decision out.
//
// What it decides about a binding doesn't depend on what else is in the batch, on how often
// it's asked, or on the order in which runs arrived. A decision isn't taken back, though:
// evidence from before a binding's end that arrives after it doesn't open it again.
func (r *Rules) Decide(ctx context.Context, l Loader, b Batch) (identity.Absence, error) {
	out := identity.Absence{Org: b.Org}
	now := stamp(b.Now)
	q := Query{Org: b.Org}
	for _, run := range b.Runs {
		if run.Complete {
			q.Runs = append(q.Runs, run)
		}
	}
	if len(b.Runs) == 0 {
		q.QuietSince = now.Add(-r.cfg.Freshness)
		if !b.StatesSince.IsZero() && !b.StatesSince.After(now.Add(-StillThere)) {
			q.ListedSince, q.Most = now.Add(-StillThere), atOnce
		}
	}
	ended := map[identity.BindingID]ending{}
	want, behind := map[identity.DeviceID]bool{}, map[identity.DeviceID]bool{}
	if len(q.Runs) > 0 || !q.QuietSince.IsZero() {
		bindings, err := l.Bindings(ctx, q)
		if err != nil {
			return out, fmt.Errorf("absence: load bindings: %w", err)
		}
		ev, err := r.load(ctx, l, b, bindings)
		if err != nil {
			return out, err
		}
		unreached := 0
		for i := range bindings {
			x := &bindings[i]
			if !x.Open() || x.Contested {
				continue
			}
			if x.Device != "" && !q.QuietSince.IsZero() && leftToRouters(*x, q.QuietSince) {
				behind[x.Device] = true
			}
			if len(ev.reached) > 0 && unreached >= atOnce {
				delete(ev.reached, x.ID)
			}
			if end, over := r.over(x, ev); over {
				if end.unreached {
					unreached++
				}
				ended[x.ID] = end
				out.Closed = append(out.Closed, identity.Closure{Binding: x.ID, Addr: x.Addr, At: end.at, Unwatched: len(end.unwatched) > 0, Silent: end.inOrder()})
				if x.Device != "" {
					want[x.Device], behind[x.Device] = true, true
				}
			}
		}
	}
	if len(behind) > 0 {
		closed, devices, err := r.closeBehind(ctx, l, b, slices.Sorted(maps.Keys(behind)), ended)
		if err != nil {
			return out, err
		}
		out.Closed = append(out.Closed, closed...)
		for _, id := range devices {
			want[id] = true
		}
	}
	slices.SortFunc(out.Closed, func(a, b identity.Closure) int {
		return cmp.Or(a.Addr.Compare(b.Addr), cmp.Compare(a.Binding, b.Binding))
	})
	if len(want) == 0 && q.QuietSince.IsZero() {
		return out, nil
	}
	var err error
	out.Stale, err = r.stale(ctx, l, b, q.QuietSince, slices.Sorted(maps.Keys(want)), ended)
	return out, err
}

// evidence is what the rules look at besides the bindings.
type evidence struct {
	listening
	runs    *runs
	answers map[identity.AddrKey]Answer
	// finds has the eyes whose ARP sweeps have ever found the hosts whose bindings were never
	// confirmed alive.
	finds map[identity.BindingID][]string
	// others has those of their MACs that answer for others too.
	others map[Speaker]bool
	// glimpses are where eyes have seen the devices before that only a router has seen lately.
	glimpses map[identity.DeviceID][]Glimpse
	// heard is when eyes heard those devices last, for the binding at which each was seen last.
	heard map[identity.BindingID]time.Time
	// reached is what routers say of the hosts that only they know, and noticed when anybody else noticed those last.
	reached     map[identity.BindingID]Reach
	noticed     map[deviceMAC]time.Time
	statesSince time.Time
}

func (r *Rules) load(ctx context.Context, l Loader, b Batch, bindings []identity.Binding) (evidence, error) {
	ev := evidence{answers: map[identity.AddrKey]Answer{}}
	ev.now = stamp(b.Now)
	if len(bindings) == 0 {
		return ev, nil
	}
	if err := ev.loadFinds(ctx, l, b.Org, bindings); err != nil {
		return ev, err
	}
	if err := ev.loadGlimpses(ctx, l, b.Org, bindings); err != nil {
		return ev, err
	}
	if err := ev.loadReached(ctx, l, b, bindings); err != nil {
		return ev, err
	}
	swept := map[identity.AddrKey]bool{}
	near := map[area]time.Time{} // one that has been open for weeks doesn't take the runs of weeks everywhere
	var since time.Time
	for _, x := range bindings {
		own := earliest(x.LastConfirmedAlive, x.LastObserved)
		if len(ev.finds[x.ID]) > 0 {
			own = earliest(own, x.GenerationAt)
		}
		own = earliest(own, ev.notBefore(seenLast(x)))
		since = earliest(since, own)
		if x.Addr.IP.Is4() {
			a := areaOf(x.Addr)
			swept[x.Addr], near[a] = true, earliest(near[a], own)
		}
	}
	if err := ev.loadRuns(ctx, l, b, near); err != nil {
		return ev, err
	}
	if len(swept) > 0 {
		answers, err := l.Answers(ctx, b.Org, slices.SortedFunc(maps.Keys(swept), identity.AddrKey.Compare))
		if err != nil {
			return ev, fmt.Errorf("absence: load answers: %w", err)
		}
		for _, a := range answers {
			ev.answers[a.Addr] = a
		}
	}
	return ev, r.listen(ctx, l, b, since, &ev.listening)
}

// areaOf returns the area that an IPv4 address is in.
func areaOf(k identity.AddrKey) area {
	return area{k.Space, netip.PrefixFrom(k.IP, 24).Masked()}
}

// loadRuns loads the runs near some areas, each from a time on.
func (ev *evidence) loadRuns(ctx context.Context, l Loader, b Batch, near map[area]time.Time) error {
	if len(near) == 0 {
		return nil
	}
	var list []Near
	for _, a := range slices.SortedFunc(maps.Keys(near), area.compare) {
		list = append(list, Near{a.space, a.prefix, near[a]})
	}
	runs, err := l.Runs(ctx, b.Org, list)
	if err != nil {
		return fmt.Errorf("absence: load runs: %w", err)
	}
	ev.runs = inOrder(append(runs, b.Runs...))
	return nil
}

// loadFinds looks up which eyes' ARP sweeps find the hosts that were never confirmed alive where they are now.
func (ev *evidence) loadFinds(ctx context.Context, l Loader, org identity.OrgID, bindings []identity.Binding) error {
	want := map[identity.DeviceID]bool{}
	for _, b := range bindings {
		if b.LastConfirmedAlive.IsZero() && b.Device != "" && b.Addr.IP.Is4() {
			want[b.Device] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	var others map[Speaker]bool
	if s, ok := l.(SpeakerLoader); ok {
		var macs []identity.MAC
		for _, b := range bindings {
			if want[b.Device] && !b.MAC.IsZero() {
				macs = append(macs, b.MAC)
			}
		}
		var err error
		if others, err = s.SpeakForOthers(ctx, org, macs); err != nil {
			return fmt.Errorf("absence: load who answers for others: %w", err)
		}
	}
	ev.others = others
	devices, err := l.Devices(ctx, org, slices.Sorted(maps.Keys(want)), time.Time{})
	if err != nil {
		return fmt.Errorf("absence: load the devices that were never confirmed: %w", err)
	}
	ev.finds = map[identity.BindingID][]string{}
	for _, d := range devices {
		for _, b := range bindings {
			if b.Device != d.ID || !b.LastConfirmedAlive.IsZero() || others[Speaker{b.Addr.Space, b.MAC}] {
				continue
			}
			for _, m := range d.MACs {
				for _, p := range m.Presence {
					for _, s := range p.Sources {
						if m.MAC == b.MAC && p.Space == b.Addr.Space && s.Method == identity.MethodARPSweep {
							ev.finds[b.ID] = append(ev.finds[b.ID], s.Reporter)
						}
					}
				}
			}
		}
	}
	return nil
}

func (r *Rules) listen(ctx context.Context, l Loader, b Batch, since time.Time, into *listening) error {
	var err error
	if into.watches, err = l.Watches(ctx, b.Org, since); err != nil {
		return fmt.Errorf("absence: load watches: %w", err)
	}
	if into.gaps, err = l.Gaps(ctx, b.Org, since); err != nil {
		return fmt.Errorf("absence: load gaps: %w", err)
	}
	if p, ok := l.(PostLoader); ok {
		if into.posts, err = p.Posts(ctx, b.Org); err != nil {
			return fmt.Errorf("absence: load who is to look where: %w", err)
		}
	}
	return nil
}

// over reports whether a binding is over, and how.
func (r *Rules) over(b *identity.Binding, ev evidence) (ending, bool) {
	var answer *Answer
	if a, ok := ev.answers[b.Addr]; ok {
		answer = &a
	}
	missed, first := ev.missed(b, answer)
	last, asked, eyes, remembered := ev.remembered(b)
	if !remembered {
		last = b.LastObserved
	}
	all := ev.witnesses(b, answer, last)
	if remembered {
		// Somebody else who has overheard it there may do so by chance, now and then. That's no reason to stop believing the router.
		all = silent(eyes, b.Addr, last)
	}
	end, second := r.quiet(ev.listening, last, r.freshness(b.Interval), all,
		func(reporter string, since time.Time) ([]span, bool) {
			return ev.between(b, answer, reporter, "", since), !ev.leavesOut(reporter, b.Addr, since)
		})
	if second && remembered {
		end.at = latest(end.at, asked)
	}
	if !first && !second {
		if end, second = r.unreached(b, ev); !second {
			return ending{}, false
		}
	}
	switch {
	case first && (!second || !end.at.Before(missed.at)):
		missed.join(end) // somebody looked
		end = missed
	case first:
		end.join(missed)
	}
	// It can't have ended before it was last observed, if only in somebody's cache.
	end.at = latest(end.at, b.LastObserved)
	return end, true
}

// freshness returns how long something reported at an interval can go unobserved.
func (r *Rules) freshness(interval time.Duration) time.Duration {
	return max(r.cfg.Freshness, 2*interval)
}

// missed returns when the second of two comparable runs in a row that missed a binding
// finished, and whose they were.
func (ev evidence) missed(b *identity.Binding, answer *Answer) (ending, bool) {
	// The count starts over with each direct answer, and with each generation of the binding.
	since := latest(b.LastConfirmedAlive, b.GenerationAt)
	var end ending
	row := map[runKey][]*Run{}
	for _, run := range ev.runs.around(b.Addr, since) {
		if !run.canMiss(b, answer, ev.finds[b.ID]) {
			continue
		}
		k := run.key()
		// What was lost in a gap may have been an answer.
		if n := len(row[k]); n > 0 && ev.lost(run.Reporter, row[k][n-1].StartedAt, run.FinishedAt) {
			row[k] = nil
		}
		if row[k] = append(row[k], run); len(row[k]) == misses {
			end.sooner(run.FinishedAt, run.FinishedAt, run.Reporter)
		} else if len(row[k]) > misses {
			end.still(run.FinishedAt, run.Reporter)
		}
	}
	return end, !end.at.IsZero()
}

// witnesses returns those who have seen a binding, whenever that was. last is when it was observed last, by whoever counts.
func (ev evidence) witnesses(b *identity.Binding, answer *Answer, last time.Time) []witness {
	var out []witness
	for _, s := range b.Sources {
		if s.Method.IsName() {
			continue
		}
		c := collector{reporter: s.Reporter, method: s.Method, space: b.Addr.Space, at: []netip.Addr{b.Addr.IP}}
		if inRuns(s.Method) {
			c.hasRuns, c.runs = true, ev.between(b, answer, s.Reporter, s.Method, last)
		}
		out = testify(out, s, c)
	}
	return out
}

// leavesOut reports whether somebody's newest complete run around an address since a time didn't
// ask for it, because it's excluded, say.
func (ev evidence) leavesOut(reporter string, k identity.AddrKey, since time.Time) bool {
	for _, run := range slices.Backward(ev.runs.around(k, since)) {
		if run.Reporter == reporter && run.Complete {
			return !run.probed(k)
		}
	}
	return false
}

// between returns the time in which somebody has looked for a binding in vain since a time, with
// one of the methods that work in runs, or with any of them: from each complete run that would have
// found it to the next, unless one failed in between. So it always takes two of them, however far
// apart they are.
func (ev evidence) between(b *identity.Binding, answer *Answer, reporter string, method identity.Method, since time.Time) []span {
	var out []span
	before := map[runKey]*Run{}
	for _, run := range ev.runs.around(b.Addr, since) {
		if run.Reporter != reporter || (method != "" && run.Method != method) || !run.probed(b.Addr) {
			continue
		}
		k := run.key()
		switch prev := before[k]; {
		case !run.Complete:
			before[k] = nil
			continue
		case !run.covered(b, answer) || run.answered(answer):
			continue
		case prev != nil:
			out = append(out, span{prev.StartedAt, run.FinishedAt})
		}
		before[k] = run
	}
	return out
}

// stale returns the devices that nothing shows to be there any more: they have no open
// binding, apart from the ones that just ended, and nobody has heard their MACs for the
// freshness interval.
func (r *Rules) stale(ctx context.Context, l Loader, b Batch, quietSince time.Time, ids []identity.DeviceID,
	ended map[identity.BindingID]ending) ([]identity.Staleness, error) {
	devices, err := l.Devices(ctx, b.Org, ids, quietSince)
	if err != nil {
		return nil, fmt.Errorf("absence: load devices: %w", err)
	}
	var since time.Time
	devices = slices.DeleteFunc(slices.Clone(devices), func(d identity.Device) bool {
		// A polled device has a poller to say whether it's there.
		if d.Status != identity.StatusActive || d.Kind == identity.KindInfrastructure {
			return true
		}
		heard := lastHeard(d)
		since = earliest(since, heard)
		return heard.IsZero() && d.Kind != identity.KindProvisional
	})
	if len(devices) == 0 {
		return nil, nil
	}
	slices.SortFunc(devices, func(a, b identity.Device) int { return cmp.Compare(a.ID, b.ID) })
	ids = nil
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	rows, err := l.CurrentBindings(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("absence: load the devices' bindings: %w", err)
	}
	holds := map[identity.DeviceID][]identity.Binding{}
	for _, x := range rows {
		holds[x.Device] = append(holds[x.Device], x)
	}
	for _, d := range devices {
		if slices.ContainsFunc(holds[d.ID], func(x identity.Binding) bool { return ended[x.ID].unreached }) {
			since = earliest(since, exceptCaches(d)) // what routers said doesn't count for this one, so it's judged from further back
		}
	}
	ls := listening{now: stamp(b.Now)}
	if !since.IsZero() {
		if err := r.listen(ctx, l, b, since, &ls); err != nil {
			return nil, err
		}
	}
	var out []identity.Staleness
	for _, d := range devices {
		if end, gone := r.gone(d, holds[d.ID], ended, ls); gone {
			out = append(out, identity.Staleness{Device: d.ID, At: end.at, Unwatched: end.unwatched,
				SignedIn: end.signedIn, Baseline: end.old || before(b.RuleSince, holds[d.ID], lastHeard(d), r.cfg.Freshness), Unannounced: end.old, LastSeen: end.seen})
		}
	}
	return out, nil
}

// gone reports whether a device is stale, and how that came.
func (r *Rules) gone(d identity.Device, holds []identity.Binding, ended map[identity.BindingID]ending, ls listening) (ending, bool) {
	var left ending // its last address
	var interval time.Duration
	at := map[identity.SpaceID][]netip.Addr{}
	for _, b := range holds {
		at[b.Addr.Space] = append(at[b.Addr.Space], b.Addr.IP)
		over := ending{at: b.ClosedAt}
		if b.CloseReason == identity.CloseUnwatched {
			for _, s := range b.Sources {
				over.unwatched = append(over.unwatched, s.Reporter)
			}
			slices.Sort(over.unwatched)
			over.unwatched = slices.Compact(over.unwatched)
		}
		if b.Open() {
			var ok bool
			if over, ok = ended[b.ID]; !ok {
				return ending{}, false
			}
		}
		if over.at.After(left.at) {
			left = over
		}
		interval = max(interval, b.Interval)
	}
	heard, unreached, old := lastHeard(d), false, false
	var seen time.Time
	for _, b := range holds {
		e := ended[b.ID]
		unreached, old, seen = unreached || e.unreached, old || e.old, latest(seen, e.seen)
	}
	if unreached {
		// The routers still list it, but that's what has just been found to be no sign.
		heard = exceptCaches(d)
		seen = latest(seen, heard)
	}
	left.old, left.seen = old, seen
	if heard.IsZero() {
		return left, !left.at.IsZero() // no MAC to hear, so all there was is its address
	}
	if signed := lastSignIn(d); !signed.IsZero() && !signed.Before(heard) {
		// Whoever has seen it before that has long given it up, if anybody ever has.
		at := latest(signed.Add(r.cfg.SignedIn), left.at)
		return ending{at: at, signedIn: true}, !at.After(ls.now)
	}
	var all []witness
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			for _, s := range p.Sources {
				if unreached && s.Method == identity.MethodSNMPNeighbors || s.Method == identity.MethodSignIn {
					continue // a server that lets devices in doesn't watch them, so it can't miss any
				}
				all = testify(all, s, collector{reporter: s.Reporter, method: s.Method, space: p.Space, at: at[p.Space]})
			}
		}
	}
	end, over := r.quiet(ls, heard, r.freshness(interval), all, nil)
	end.at, end.old, end.seen = latest(end.at, left.at), old, seen
	return end, over
}

// lastSignIn returns when somebody last signed in to the network on a device, as far as that counts for it.
func lastSignIn(d identity.Device) time.Time {
	var t time.Time
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			for _, s := range p.Sources {
				if s.Method == identity.MethodSignIn {
					t = latest(t, s.Last)
				}
			}
		}
	}
	return t
}

// exceptCaches returns when one of a device's MACs was last reported by anybody but a router.
func exceptCaches(d identity.Device) time.Time {
	var t time.Time
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			for _, s := range p.Sources {
				if s.Method != identity.MethodSNMPNeighbors && s.Method != identity.MethodIPSweep {
					t = latest(t, s.Last)
				}
			}
		}
	}
	return t
}

// lastHeard returns when one of a device's MACs was last reported. An answer to an IP sweep
// doesn't count, because it names only the address. Nor does a router's cache, if an eye has seen the device itself. What
// that's worth is up to the addresses that it's about: this is only asked once there are none left.
func lastHeard(d identity.Device) time.Time {
	var t time.Time
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			seen := slices.ContainsFunc(p.Sources, func(s identity.Source) bool { return seesItself(s.Method) })
			for _, s := range p.Sources {
				if !seen || s.Method != identity.MethodSNMPNeighbors {
					t = latest(t, s.Last)
				}
			}
		}
	}
	return t
}
