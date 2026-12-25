package identity_test

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// said is what one poll of a router had for the test address: a MAC, or nothing.
type said struct {
	minute int
	hw     string
	// reached is whether the router had just reached that host.
	reached bool
}

// overheard is everything about the test address, by when it happened.
type overheard struct {
	polls map[string][]said // by router, in order
	seen  []said            // hosts that were seen themselves, in order
}

func overhear(items []item) overheard {
	o := overheard{polls: map[string][]said{}}
	minute := func(t time.Time) int { return int(t.Sub(t0).Minutes()) }
	for _, it := range items {
		switch {
		case it.poll != nil:
			x := said{minute: minute(it.poll.StartedAt)}
			for _, e := range it.poll.Entries {
				x.hw, x.reached = e.MAC.String(), e.Reached
			}
			o.polls[it.poll.Table.Router] = append(o.polls[it.poll.Table.Router], x)
		case it.obs != nil && !it.obs.MAC.IsZero():
			o.seen = append(o.seen, said{minute: minute(it.obs.ObservedAt), hw: it.obs.MAC.String()})
		}
	}
	order := func(a, b said) int { return cmp.Or(cmp.Compare(a.minute, b.minute), cmp.Compare(b.hw, a.hw)) }
	for _, list := range o.polls {
		slices.SortFunc(list, order)
	}
	slices.SortFunc(o.seen, order)
	return o
}

// before returns the last poll of a router up to a time, and the first and the one before the
// first of the polls in a row that said the same.
func (o overheard) before(router string, until int) (now said, first, floor int, ok bool) {
	first, floor = -1, -1
	for _, x := range o.polls[router] {
		if x.minute > until {
			break
		}
		if !ok || x.hw != now.hw {
			first = x.minute
			if ok {
				floor = now.minute
			}
		}
		now, ok = x, true
	}
	return now, first, floor, ok
}

// keeper is who has the address at some point.
type keeper struct {
	hw string
	// sure is the time from which someone else has to have been learned to be surely newer, and
	// floor when the router can have learned this one at the earliest, or -1.
	sure, floor int
	// reached is whether it got the address because a router had reached it.
	reached bool
	// since is the minute from which it has the address.
	since int
}

// change is one change of hands.
type change struct {
	minute   int
	from, to string
}

// keeper goes through the evidence minute by minute, by the words of the design. It's written
// apart from the engine on purpose: it works from the polls, and knows no listings. closed is the minute in which
// nobody was found at the address, or -1.
func (o overheard) keeper(length, closed int) (k *keeper, changes []change) {
	routers := []string{"r1", "r2"}
	gone := false
	heard := said{minute: -1}
	give := func(to keeper, minute int) {
		if k != nil {
			changes = append(changes, change{minute, k.hw, to.hw})
		}
		to.since = minute
		k = &to
	}
	for m := range length {
		// What routers list from this minute on.
		var news []keeper
		for _, r := range routers {
			if now, first, floor, ok := o.before(r, m); ok && first == m && now.hw != "" {
				news = append(news, keeper{hw: now.hw, sure: m, floor: floor})
			}
		}
		slices.SortFunc(news, func(a, b keeper) int { return cmp.Or(cmp.Compare(a.floor, b.floor), cmp.Compare(a.hw, b.hw)) })
		for _, n := range news {
			// After nobody was found there, a router that's read for the first time can have learned it long before.
			if k == nil && (!gone || n.floor >= 0) || k != nil && n.hw != k.hw && n.floor >= 0 && n.floor >= k.sure {
				give(n, m)
			}
		}
		// Whether a router stopped listing something just now, and what's still listed.
		stopped, still, listed := false, false, map[string]keeper{}
		for _, r := range routers {
			was, _, _, before := o.before(r, m-1)
			now, first, floor, ok := o.before(r, m)
			stopped = stopped || (before && now.minute == m && was.hw != "" && now.hw != was.hw)
			still = still || ok && k != nil && now.hw == k.hw
			if !ok || now.hw == "" || (first <= heard.minute && now.hw != heard.hw) {
				continue // nothing, or somebody else was heard there since
			}
			if gone && !o.goesOn(r, m, closed) {
				continue // it's as old as when nobody was found there
			}
			if old, twice := listed[now.hw]; !twice || first < old.sure {
				listed[now.hw] = keeper{hw: now.hw, sure: first, floor: floor}
			}
		}
		if k != nil && stopped {
			if !still {
				for _, l := range listed {
					// Not one from before the holder.
					if len(listed) == 1 && (!k.reached || o.fresh(l.hw, m, closed)) && (k.floor < 0 || k.floor < l.sure) {
						give(l, m)
					}
				}
			}
		}
		if m == closed {
			k, changes, gone = nil, nil, true
		}
		if n, ok := o.reached(m); ok && gone && k == nil && m > closed {
			give(n, m)
		}
		for _, x := range o.seen {
			if x.minute == m { // the lowest MAC comes last
				heard = x
				// What happened before that doesn't matter any more.
				k, changes, gone = &keeper{hw: x.hw, sure: m, floor: -1}, nil, false
			}
		}
	}
	return k, changes
}

// reached returns whom a router reaches in a minute, by what it says then and nothing later.
func (o overheard) reached(m int) (k keeper, ok bool) {
	for _, r := range []string{"r1", "r2"} {
		now, first, floor, read := o.before(r, m)
		if !read || now.minute != m || now.hw == "" || !now.reached {
			continue
		}
		n := keeper{hw: now.hw, sure: first, floor: floor, reached: true}
		if !ok || cmp.Or(cmp.Compare(n.floor, k.floor), cmp.Compare(n.hw, k.hw)) < 0 {
			k, ok = n, true
		}
	}
	return k, ok
}

// fresh is whether a router that lists a host in a minute has learned or reached it since another one, and by then.
func (o overheard) fresh(hw string, m, since int) bool {
	for _, r := range []string{"r1", "r2"} {
		now, first, _, ok := o.before(r, m)
		if !ok || now.hw != hw {
			continue
		}
		if first > since {
			return true
		}
		for _, x := range o.polls[r] {
			if x.minute > since && x.minute <= m && x.reached {
				return true // it's been the same host since before then
			}
		}
	}
	return false
}

// goesOn is whether a router that lists a host in a minute still did so in a reading after another one.
func (o overheard) goesOn(r string, m, since int) bool {
	now, _, _, _ := o.before(r, m)
	for _, x := range o.polls[r] {
		if x.minute > m && x.hw != now.hw {
			break
		}
		if x.minute > since && (x.minute > m || x.minute == now.minute) {
			return true
		}
	}
	return false
}

// unsettled says whether the address is, given how it changed hands.
func unsettled(changes []change, now int) bool {
	running, last := false, 0
	lost := map[string]int{}
	for _, c := range changes {
		if running && c.minute-last >= 24*60 {
			running = false
		}
		if at, ok := lost[c.to]; ok && c.minute-at <= 90 {
			running = true
		}
		lost[c.from], last = c.minute, c.minute
	}
	return running && now-last < 24*60
}

// Property: who has an address that routers list, and whether it's settled, follows from the
// polls and sightings, whatever order they come in and however often. And an answer from an
// address that somebody has is never made into a device of its own. Whom a router has just reached doesn't matter for that.
func TestPropertyRouters(t *testing.T) {
	t.Parallel()
	const length = 150
	happened := map[string]int{}
	for seed := range seeds(t, 250) {
		r := rand.New(rand.NewPCG(seed, 10))
		var items []item
		for _, router := range []string{"r1", "r2"} {
			hw, down := "", false
			for m := r.IntN(5) + pick(r, 0, 0, 40); m < length; m += 5 {
				if r.IntN(6) == 0 {
					hw = pick(r, "", macA, macA, macB, phone)
				}
				if down = down != (r.IntN(8) == 0); down {
					continue
				}
				p := identity.CachePoll{Table: identity.Table{Router: router}, StartedAt: at(m), ReceivedAt: at(990), Interval: pollEvery}
				if hw != "" {
					p.Entries = []identity.CacheEntry{{Space: "s1", Site: "north", IP: netip.MustParseAddr(ip1), MAC: mac(hw), Reached: r.IntN(3) == 0}}
				}
				items = append(items, item{poll: &p})
			}
		}
		for range pick(r, 0, 0, 1, 3) {
			o := saw(identity.MethodARP, r.IntN(length), ip1, pick(r, macA, macB), receivedAt(990))
			items = append(items, item{obs: &o})
		}
		for range r.IntN(5) {
			o := answer(r.IntN(length), ip1, receivedAt(990))
			items = append(items, item{obs: &o})
		}
		s := planned(r, items, nil)
		s.check = func() func(*world, []item) error {
			return func(w *world, applied []item) error {
				o := overhear(applied)
				k, changes := o.keeper(length, -1)
				b, held := w.store.Holder(key(ip1))
				switch {
				case k == nil && held:
					return fmt.Errorf("%s has the address, want nobody", b.MAC)
				case k != nil && !held:
					return fmt.Errorf("nobody has the address, want %s", k.hw)
				case k != nil && b.MAC.String() != k.hw:
					return fmt.Errorf("%s has the address, want %s", b.MAC, k.hw)
				}
				want := unsettled(changes, int(w.now.Sub(t0).Minutes()))
				list, err := w.store.Unsettled(t.Context(), "org1", nil, true)
				if err != nil {
					return err
				}
				if (len(list) > 0) != want {
					return fmt.Errorf("unsettled %v, want %v", list, want)
				}
				for _, d := range w.store.AllDevices() {
					if d.Kind == identity.KindProvisional {
						return fmt.Errorf("an answer became %s", d.ID)
					}
				}
				if len(applied) == len(items) {
					happened[fmt.Sprintf("held=%v unsettled=%v", held, want)]++
				}
				return nil
			}
		}
		s.explore(t, seed)
	}
	if os.Getenv(seedRounds) == "" {
		for _, kind := range []string{"held=true unsettled=false", "held=true unsettled=true"} {
			if happened[kind] == 0 {
				t.Errorf("no seed ended with %s", kind)
			}
		}
	}
}

// Property: once nobody was found at an address, an entry that a router has had since before that doesn't give it back to
// anybody. A new one does, and so does a router that has reached the host since. That follows from the polls and
// sightings as well, whatever order they come in after that.
func TestPropertyRoutersReach(t *testing.T) {
	t.Parallel()
	const length = 200
	happened := map[string]int{}
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 11))
		closed := 60 + r.IntN(60)
		// In a calm world, routers only go on listing whom they had, and reach nobody.
		calm := r.IntN(3) == 0
		var before, after []item
		add := func(m int, it item) {
			switch {
			case m == closed: // whichever of the two comes first decides, because a closing isn't taken back
			case m < closed:
				before = append(before, it)
			default:
				after = append(after, it)
			}
		}
		for _, router := range []string{"r1", "r2"} {
			hw, down := pick(r, "", macA, macA), false
			alive := r.IntN(2) == 0
			for m := r.IntN(5) + pick(r, 0, 0, 40); m < length; m += 5 {
				if !calm && r.IntN(12) == 0 {
					hw = pick(r, "", macA, macA, macB, phone)
				}
				if r.IntN(6) == 0 {
					alive = !alive
				}
				if down = down != (r.IntN(8) == 0); down {
					continue
				}
				p := identity.CachePoll{Table: identity.Table{Router: router}, StartedAt: at(m), ReceivedAt: at(990), Interval: pollEvery}
				if hw != "" {
					p.Entries = []identity.CacheEntry{{Space: "s1", Site: "north", IP: netip.MustParseAddr(ip1), MAC: mac(hw), Reached: !calm && alive && r.IntN(3) > 0}}
				}
				add(m, item{poll: &p})
			}
		}
		for range pick(r, 0, 0, 1, 2) {
			m := r.IntN(length)
			if calm {
				m = r.IntN(closed)
			}
			o := saw(identity.MethodARP, m, ip1, pick(r, macA, macB), receivedAt(990))
			add(m, item{obs: &o})
		}
		s, later := planned(r, before, nil), planned(r, after, nil)
		s.items = append(s.items, later.items...)
		s.steps = append(s.steps, step{absent: ip1, closed: closed})
		for _, x := range later.steps {
			for _, list := range [][]int{x.deliver, x.again} {
				for i := range list {
					list[i] += len(before)
				}
			}
			s.steps = append(s.steps, x)
		}
		s.check = func() func(*world, []item) error {
			return func(w *world, applied []item) error {
				end := -1
				for _, b := range w.store.AllBindings() {
					if b.Addr == key(ip1) && b.CloseReason == identity.CloseAbsent {
						end = closed
					}
				}
				o := overhear(applied)
				k, _ := o.keeper(length, end)
				b, held := w.store.Holder(key(ip1))
				switch {
				case k == nil && held:
					return fmt.Errorf("%s has the address, want nobody", b.MAC)
				case k != nil && !held:
					return fmt.Errorf("nobody has the address, want %s", k.hw)
				case k != nil && b.MAC.String() != k.hw:
					return fmt.Errorf("%s has the address, want %s", b.MAC, k.hw)
				}
				if k != nil && k.reached && !b.OpenedAt.Equal(at(k.since)) {
					return fmt.Errorf("%s has had the address since %v, want minute %d", b.MAC, b.OpenedAt.Sub(t0), k.since)
				}
				if len(applied) == len(s.items) {
					happened[fmt.Sprintf("closed=%v held=%v", end >= 0, held)]++
				}
				return nil
			}
		}
		s.explore(t, seed)
	}
	if os.Getenv(seedRounds) == "" {
		for _, kind := range []string{"closed=true held=false", "closed=true held=true"} {
			if happened[kind] == 0 {
				t.Errorf("no seed ended with %s: %v", kind, happened)
			}
		}
	}
}

// Whoever is reached first after nobody was found has the address, from then on, however often routers reach others later and in
// whatever order that comes in. These times were written down by hand.
func TestWhoIsBackFirst(t *testing.T) {
	t.Parallel()
	type word struct {
		router string
		minute int
		hw     string
		reach  bool
	}
	for name, tt := range map[string]struct {
		words []word // after minute 100
		who   string
		since int
	}{
		"the second router's, though it's been listed for less long": {[]word{{"r2", 110, macB, true}, {"r1", 120, macA, true}, {"r2", 130, macB, true}}, macB, 110},
		"the first router's":              {[]word{{"r2", 110, macB, false}, {"r1", 120, macA, true}, {"r2", 130, macB, true}, {"r1", 140, macA, false}}, macA, 120},
		"nobody's":                        {[]word{{"r2", 110, macB, false}, {"r1", 120, macA, false}, {"r2", 130, macB, false}}, "", 0},
		"it stays with whoever was first": {[]word{{"r1", 110, macA, true}, {"r1", 115, macA, false}, {"r2", 120, macB, true}, {"r1", 125, macA, false}}, macA, 110},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var orders func(done, left []word)
			orders = func(done, left []word) {
				if len(left) > 0 {
					for i := range left {
						orders(append(slices.Clone(done), left[i]), slices.Delete(slices.Clone(left), i, i+1))
					}
					return
				}
				l := newLab(t)
				l.tell(polls("r1", 0, 50, macA), polls("r2", 60, 70, macB))
				if _, held := l.store.Holder(key(ip1)); held {
					l.closeAbsent(ip1, 100)
				}
				for i, w := range done {
					p := listing(w.router, w.minute, w.hw)
					for n := range p.Entries {
						p.Entries[n].Reached = w.reach && p.Entries[n].MAC == mac(w.hw)
					}
					l.pieces(200+i, piece{poll: &p})
				}
				b, held := l.store.Holder(key(ip1))
				if held != (tt.who != "") || held && (b.MAC.String() != tt.who || !b.OpenedAt.Equal(at(tt.since))) {
					t.Errorf("in the order %v: held=%v by %s since %v, want %q since minute %d", done, held, b.MAC, b.OpenedAt.Sub(t0), tt.who, tt.since)
				}
			}
			orders(nil, tt.words)
		})
	}
}

// Only what an eye has seen in the network that it sweeps keeps a host from being back by a router's word.
func TestWhoseSightingKeepsAHostAway(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		eye, ip string
		want    string
	}{
		"the eye that sweeps there, in that network": {"eye1", ip2, "nobody"},
		"the same eye, in another network":           {"eye1", "198.51.100.7", macA},
		"another eye, in that network":               {"eye2", ip2, macA},
		"nobody ever":                                {"", "", macA},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.store.PutCoverage(identity.Coverage{Space: "s1", Prefix: prefix("192.0.2.0/24"), Interval: 30 * time.Minute, From: at(-60), Reporter: "eye1"})
			if tt.ip != "" {
				o := arp(0, tt.ip, macA)
				o.Reporter = tt.eye
				l.tell(seen(o))
			}
			l.tell(polls("r1", 5, 50, macA))
			l.closeAbsent(ip1, 100)
			p := listing("r1", 105, macA)
			p.Entries[1].Reached = true
			l.pieces(105, piece{poll: &p})
			l.want("who has it", l.has(), tt.want)
		})
	}
}

// While an eye's sweeps decided, a router reached a host in vain. That one was kept as its return, and when the
// sweeps had stopped, whatever the router reached later didn't bring it back any more.
func TestAReturnThatDidntCount(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		reached []int
		want    string
		since   int
	}{
		"only while it was swept": {[]int{105, 110}, "nobody", 0},
		"also afterwards":         {[]int{105, 110, 140, 150}, macA, 140},
		"only afterwards":         {[]int{150}, macA, 150},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.store.PutCoverage(identity.Coverage{Space: "s1", Prefix: prefix("192.0.2.0/24"), Interval: 30 * time.Minute, From: at(-60), Until: at(130), Reporter: "eye1"})
			l.tell(seen(arp(0, ip2, macA)), polls("r1", 5, 50, macA))
			l.closeAbsent(ip1, 100)
			for m := 105; m <= 160; m += 5 {
				p := listing("r1", m, macA)
				p.Entries[1].Reached = slices.Contains(tt.reached, m)
				l.pieces(m, piece{poll: &p})
			}
			l.want("who has it", l.has(), tt.want)
			if tt.since > 0 {
				l.want("since when", l.holder(ip1).OpenedAt, at(tt.since))
			}
		})
	}
}
