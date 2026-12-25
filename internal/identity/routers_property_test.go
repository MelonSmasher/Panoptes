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
				x.hw = e.MAC.String()
			}
			o.polls[it.poll.Table.Router] = append(o.polls[it.poll.Table.Router], x)
		case it.obs != nil && !it.obs.MAC.IsZero():
			o.seen = append(o.seen, said{minute(it.obs.ObservedAt), it.obs.MAC.String()})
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
}

// change is one change of hands.
type change struct {
	minute   int
	from, to string
}

// keeper goes through the evidence minute by minute, by the words of the design. It's written
// apart from the engine on purpose: it works from the polls, and knows no listings.
func (o overheard) keeper(length int) (k *keeper, changes []change) {
	routers := []string{"r1", "r2"}
	heard := said{minute: -1}
	give := func(to keeper, minute int) {
		if k != nil {
			changes = append(changes, change{minute, k.hw, to.hw})
		}
		k = &to
	}
	for m := range length {
		// What routers list from this minute on.
		var news []keeper
		for _, r := range routers {
			if now, first, floor, ok := o.before(r, m); ok && first == m && now.hw != "" {
				news = append(news, keeper{now.hw, m, floor})
			}
		}
		slices.SortFunc(news, func(a, b keeper) int { return cmp.Or(cmp.Compare(a.floor, b.floor), cmp.Compare(a.hw, b.hw)) })
		for _, n := range news {
			if k == nil || (n.hw != k.hw && n.floor >= 0 && n.floor >= k.sure) {
				give(n, m)
			}
		}
		// Whether a router stopped listing something just now, and what's still listed.
		stopped, listed := false, map[string]keeper{}
		for _, r := range routers {
			was, _, _, before := o.before(r, m-1)
			now, first, floor, ok := o.before(r, m)
			stopped = stopped || (before && now.minute == m && was.hw != "" && now.hw != was.hw)
			if !ok || now.hw == "" || (first <= heard.minute && now.hw != heard.hw) {
				continue // nothing, or somebody else was heard there since
			}
			if old, twice := listed[now.hw]; !twice || first < old.sure {
				listed[now.hw] = keeper{now.hw, first, floor}
			}
		}
		if k != nil && stopped {
			if _, still := listed[k.hw]; !still {
				for _, l := range listed {
					// Not one from before the holder.
					if len(listed) == 1 && (k.floor < 0 || k.floor < l.sure) {
						give(l, m)
					}
				}
			}
		}
		for _, x := range o.seen {
			if x.minute == m { // the lowest MAC comes last
				heard = x
				// What happened before that doesn't matter any more.
				k, changes = &keeper{x.hw, m, -1}, nil
			}
		}
	}
	return k, changes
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
// address that somebody has is never made into a device of its own.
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
					p.Entries = []identity.CacheEntry{{Space: "s1", Site: "north", IP: netip.MustParseAddr(ip1), MAC: mac(hw)}}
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
				k, changes := o.keeper(length)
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
