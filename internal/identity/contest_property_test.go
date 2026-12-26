package identity_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// interval is a contest as the design defines it: from the sighting in the middle to its
// end, or zero while it runs. last is the sighting that started it.
type interval struct {
	From, Last, Until time.Time
	vacant            bool
}

func (i interval) has(t time.Time) bool {
	return !t.Before(i.From) && (i.Until.IsZero() || !t.After(i.Until))
}

// facts about one address, for working out its contests from scratch.
type addressFacts struct {
	seen     map[string][]time.Time // by MAC, in order
	sweeps   []identity.Sweep       // in order
	coverage []identity.Coverage
}

func addressOf(items []item, coverage []identity.Coverage) addressFacts {
	f := addressFacts{seen: map[string][]time.Time{}, coverage: coverage}
	for _, it := range items {
		if it.sweep != nil {
			f.sweeps = append(f.sweeps, *it.sweep)
		}
		if it.obs != nil && !it.obs.MAC.IsZero() {
			hw := it.obs.MAC.String()
			f.seen[hw] = append(f.seen[hw], it.obs.ObservedAt)
		}
	}
	for _, list := range f.seen {
		slices.SortFunc(list, time.Time.Compare)
	}
	slices.SortFunc(f.sweeps, func(a, b identity.Sweep) int { return a.StartedAt.Compare(b.StartedAt) })
	return f
}

// between returns the MACs sighted from one time to another, both included.
func (f addressFacts) between(from, to time.Time) (macs []string) {
	for hw, list := range f.seen {
		if slices.ContainsFunc(list, func(t time.Time) bool { return !t.Before(from) && !t.After(to) }) {
			macs = append(macs, hw)
		}
	}
	return macs
}

// newest returns the last sighting up to a time: of several at once, the lowest MAC's.
func (f addressFacts) newest(until time.Time) (hw string, t time.Time) {
	for m, list := range f.seen {
		for _, x := range list {
			if !x.After(until) && (x.After(t) || (x.Equal(t) && m < hw)) {
				hw, t = m, x
			}
		}
	}
	return hw, t
}

// contests goes through the sightings in the order they happened, by the words of the
// design. It's written apart from the engine on purpose, and looks at everything each time.
func (f addressFacts) contests(now time.Time) []interval {
	type sight struct {
		hw string
		at time.Time
	}
	var all []sight
	for hw, list := range f.seen {
		for _, t := range list {
			all = append(all, sight{hw, t})
		}
	}
	slices.SortFunc(all, func(a, b sight) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return cmp3(a.hw, b.hw)
	})
	var out []interval
	contested := func(t time.Time) bool {
		return slices.ContainsFunc(out, func(i interval) bool { return i.has(t) })
	}
	covered := func(t time.Time) (time.Duration, bool) {
		for _, c := range f.coverage {
			if !t.Before(c.From) && (c.Until.IsZero() || t.Before(c.Until)) {
				return max(c.Interval, 30*time.Minute), true
			}
		}
		return 0, false
	}
	for _, third := range all {
		w, ok := covered(third.at)
		if !ok || contested(third.at) {
			continue
		}
		// Each sighting of someone else before this one could be the middle, if this is the first
		// time the third's host is seen after it, and it was seen before it too. The earliest
		// counts.
		var first, middle time.Time
		for _, s := range all {
			if s.hw == third.hw || !s.at.Before(third.at) || contested(s.at) {
				continue
			}
			var before, after time.Time
			for _, x := range f.seen[third.hw] {
				if x.Before(s.at) {
					before = x
				}
				if x.After(s.at) && after.IsZero() {
					after = x
				}
			}
			free := slices.ContainsFunc(out, func(i interval) bool {
				return i.vacant && i.Until.After(before) && i.Until.Before(third.at)
			})
			if !before.IsZero() && after.Equal(third.at) && third.at.Sub(before) <= 3*w && !free {
				first, middle = before, s.at
				break
			}
		}
		if first.IsZero() {
			continue
		}
		c := interval{From: middle, Last: third.at}
		var later []identity.Sweep
		for _, s := range f.sweeps {
			if s.StartedAt.After(third.at) {
				later = append(later, s)
			}
		}
		for i := 0; i+2 < len(later) && c.Until.IsZero(); i++ {
			if len(f.between(later[i].StartedAt, later[i+2].FinishedAt)) <= 1 {
				c.Until = later[i+2].FinishedAt
			}
		}
		for _, x := range f.coverage {
			if !x.Until.IsZero() && !x.Until.After(now) && (c.Until.IsZero() || x.Until.Before(c.Until)) {
				c.Until = x.Until
			}
		}
		if !c.Until.IsZero() {
			_, last := f.newest(c.Until)
			misses := 0
			for _, s := range f.sweeps {
				if s.StartedAt.After(last) && !s.FinishedAt.After(c.Until) {
					misses++
				}
			}
			c.vacant = misses >= 2
		}
		out = append(out, c)
	}
	return out
}

func cmp3(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func contestsIn(a identity.Address) []interval {
	var out []interval
	for _, c := range a.Contests {
		out = append(out, interval{c.From, c.Last, c.Until, c.Vacant})
	}
	return out
}

func showIntervals(list []interval) string {
	minute := func(t time.Time) any {
		if t.IsZero() {
			return ""
		}
		return int(t.Sub(t0).Minutes())
	}
	var out []string
	for _, i := range list {
		out = append(out, fmt.Sprintf("[%v-%v, started at %v, vacant=%v]", minute(i.From), minute(i.Until), minute(i.Last), i.vacant))
	}
	return fmt.Sprint(out)
}

// dispute makes evidence about hosts that come and go at one address, while an eye sweeps
// it every half hour or so, except when it's down.
func dispute(r *rand.Rand, hosts []string) schedule {
	const length = 500
	type stay struct{ from, to int }
	stays := map[string][]stay{}
	for _, hw := range hosts {
		for minute := r.IntN(120); minute < length; {
			end := minute + 10 + r.IntN(250)
			stays[hw] = append(stays[hw], stay{minute, end})
			minute = end + 30 + r.IntN(200)
		}
	}
	present := func(hw string, minute int) bool {
		return slices.ContainsFunc(stays[hw], func(s stay) bool { return s.from <= minute && minute <= s.to })
	}
	var items []item
	see := func(o identity.Observation) { items = append(items, item{obs: &o}) }
	outage := r.IntN(length)
	for start := r.IntN(30); start < length; start += 25 + r.IntN(12) {
		if start >= outage && start < outage+100 && r.IntN(4) > 0 {
			continue
		}
		w := sweepOf(start)
		w.FinishedAt = w.StartedAt.Add(time.Duration(1+r.IntN(3)) * time.Minute)
		complete := r.IntN(8) > 0
		for _, hw := range hosts {
			if present(hw, start) && r.IntN(8) > 0 {
				see(arp(start+r.IntN(2), ip1, hw, receivedAt(990)))
			}
		}
		if complete {
			items = append(items, item{sweep: &w})
		}
	}
	for _, hw := range hosts {
		for range r.IntN(5) {
			if minute := r.IntN(length); present(hw, minute) {
				see(saw(identity.MethodARP, minute, ip1, hw, receivedAt(990), by("eye2")))
			}
		}
	}
	for range r.IntN(4) {
		o := answer(r.IntN(length), ip1, receivedAt(990), by("eye3"))
		o.NoBindingSource = r.IntN(2) == 0
		see(o)
	}
	for range r.IntN(3) {
		l := looked(r.IntN(length), ip1, "host.example")
		l.ReceivedAt = at(990)
		items = append(items, item{look: &l})
	}
	// Most of it in the order it happened, as it does arrive, or in any order at all.
	s := planned(r, items, nil)
	if r.IntN(2) == 0 {
		slices.SortStableFunc(items, func(a, b item) int { return a.at().Compare(b.at()) })
		s = arriving(r, items)
	}
	s.coverage = []identity.Coverage{covered(0, 0)}
	if r.IntN(5) == 0 {
		s.coverage = []identity.Coverage{covered(0, 100+r.IntN(400))}
	}
	return s
}

func (it item) at() time.Time {
	switch {
	case it.obs != nil:
		return it.obs.ObservedAt
	case it.look != nil:
		return it.look.LookedUpAt
	case it.name != nil:
		return it.name.ObservedAt
	case it.poll != nil:
		return it.poll.StartedAt
	}
	return it.sweep.FinishedAt
}

// arriving delivers evidence in order, except that some of it is held up.
func arriving(r *rand.Rand, items []item) schedule {
	s := schedule{items: items, hold: 24 * time.Hour}
	var late []int
	for i := 0; i < len(items); {
		n := min(1+r.IntN(4), len(items)-i)
		var st step
		for j := i; j < i+n; j++ {
			if r.IntN(10) == 0 {
				late = append(late, j)
			} else {
				st.deliver = append(st.deliver, j)
			}
		}
		i += n
		if len(late) > 0 && r.IntN(5) == 0 {
			st.deliver, late = append(st.deliver, late...), nil
		}
		if i > n && r.IntN(4) == 0 {
			st.again = []int{r.IntN(i - n), r.IntN(i - n)}
		}
		if len(st.deliver) > 0 {
			s.steps = append(s.steps, st)
		}
	}
	if len(late) > 0 {
		s.steps = append(s.steps, step{deliver: late})
	}
	return s
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// watch follows an address from batch to batch.
type watch struct {
	contested  bool
	from       time.Time
	device     identity.DeviceID
	generation int64
}

// staysPut checks that a running contest leaves the holder and the generation alone.
func (p *watch) staysPut(w *world) error {
	a := w.store.Address(key(ip1))
	b, held := w.store.Holder(key(ip1))
	running := a.Contested()
	if running && !held {
		return fmt.Errorf("a contested address has no holder")
	}
	if running && p.contested && !contestsIn(a)[len(a.Contests)-1].From.After(p.from) &&
		(b.Device != p.device || b.Generation != p.generation) {
		return fmt.Errorf("the holder changed during a contest: from %s, generation %d, to %s, generation %d",
			p.device, p.generation, b.Device, b.Generation)
	}
	p.contested, p.device, p.generation = running, b.Device, b.Generation
	if running {
		p.from = a.Contests[len(a.Contests)-1].From
	}
	return nil
}

// recordKeeps checks that answers from inside a contest wait on the address's record, if the
// contest was known by the time they came, and never make a claim.
func recordKeeps(w *world, seen map[time.Time]bool, applied []item) error {
	a := w.store.Address(key(ip1))
	record := w.store.Record(key(ip1))
	for _, it := range applied {
		if it.obs == nil || !it.obs.MAC.IsZero() || seen[it.obs.ObservedAt] {
			continue
		}
		t := it.obs.ObservedAt
		seen[t] = true
		kept := slices.ContainsFunc(record, func(r identity.Answer) bool { return r.At.Equal(t) }) ||
			slices.ContainsFunc(w.store.AllBindings(), func(b identity.Binding) bool {
				// Between two answers that a binding already has, it could be one of those again.
				return slices.ContainsFunc(b.Sources, func(s identity.Source) bool {
					return s.Method == it.obs.Method && s.First.Before(t) && t.Before(s.Last)
				})
			})
		if !kept && slices.ContainsFunc(contestsIn(a), func(i interval) bool { return i.has(t) }) {
			return fmt.Errorf("the answer at %v is from inside a contest, but joined a binding", t)
		}
	}
	if c := a.Claim; c != nil {
		for _, t := range []time.Time{c.Since, c.Last} {
			if slices.ContainsFunc(contestsIn(a), func(i interval) bool { return i.has(t) }) {
				return fmt.Errorf("a claim starts or ends inside a contest, at %v", t)
			}
		}
	}
	return nil
}

// Property: with two hosts, when an address was contested and who has it afterwards follows
// from what was seen when, whatever order it arrives in, however often, and whatever sweeps
// are missing. Who holds it during a contest is up to the order, but doesn't change.
func TestPropertyContests(t *testing.T) {
	t.Parallel()
	happened := map[string]int{}
	for seed := range seeds(t, 150) {
		r := rand.New(rand.NewPCG(seed, 7))
		s := dispute(r, pick(r, []string{macA, macB}, []string{macA, vrrp}, []string{vrrp, "00:00:0c:07:ac:05"}))
		s.check = func() func(*world, []item) error {
			prev, seen := &watch{}, map[time.Time]bool{}
			return func(w *world, applied []item) error {
				f := addressOf(applied, s.coverage)
				want := f.contests(w.now)
				a := w.store.Address(key(ip1))
				got := contestsIn(a)
				if !slices.EqualFunc(got, want, func(x, y interval) bool { return cmp.Equal(x, y, cmp.AllowUnexported(interval{})) }) {
					return fmt.Errorf("contests %s, want %s", showIntervals(got), showIntervals(want))
				}
				for _, i := range got {
					happened[fmt.Sprintf("running=%v vacant=%v", i.Until.IsZero(), i.vacant)]++
				}
				if !a.Contested() {
					if err := holds(w, f, want); err != nil {
						return err
					}
				}
				if err := prev.staysPut(w); err != nil {
					return err
				}
				return recordKeeps(w, seen, applied)
			}
		}
		s.explore(t, seed)
	}
	if os.Getenv(seedRounds) == "" {
		for _, kind := range []string{"running=true vacant=false", "running=false vacant=false", "running=false vacant=true"} {
			if happened[kind] == 0 {
				t.Errorf("no seed led to a contest that was %s", kind)
			}
		}
	}
}

// Property: deleting the sightings and sweeps from before the horizon changes nothing, however
// long a contest or an outage goes on.
func TestPropertyForgettingChangesNothing(t *testing.T) {
	t.Parallel()
	const horizon = 6 * time.Hour
	long := 0
	for seed := range seeds(t, 60) {
		r := rand.New(rand.NewPCG(seed, 9))
		s := schedule{hold: 24 * time.Hour, horizon: horizon, coverage: []identity.Coverage{covered(0, 0)}}
		if r.IntN(3) == 0 {
			s.coverage = []identity.Coverage{covered(0, 300+r.IntN(2400))}
		}
		all, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		pruned, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		away, down := map[string]bool{}, false
		for n := range 100 {
			var items []item
			if r.IntN(20) == 0 {
				down = !down
			}
			for _, hw := range []string{macA, macB} {
				if r.IntN(25) == 0 {
					away[hw] = !away[hw]
				}
				if !down && !away[hw] && r.IntN(12) > 0 {
					o := arp(30*n+r.IntN(3), ip1, hw)
					items = append(items, item{obs: &o})
				}
			}
			if !down {
				w := sweepOf(30 * n)
				w.FinishedAt = at(30*n + 2)
				items = append(items, item{sweep: &w})
			}
			for _, w := range []*world{all, pruned} {
				w.now = at(30*n + 3)
				if _, err := w.apply(items); err != nil {
					t.Fatalf("seed %d, sweep %d: %v", seed, n, err)
				}
			}
			if a, b := all.dump(), pruned.dump(); a != b {
				t.Fatalf("seed %d, sweep %d: forgetting changed something (-all +pruned):\n%s",
					seed, n, cmp.Diff(strings.Split(a, "\n"), strings.Split(b, "\n")))
			}
			if a := all.store.Address(key(ip1)); a.Contested() && all.now.Sub(a.Contests[len(a.Contests)-1].First) > horizon {
				long++
			}
			// The two are cleaned up separately, and not always.
			if r.IntN(3) > 0 {
				pruned.store.ForgetSightings(pruned.now.Add(-horizon))
			}
			if r.IntN(3) == 0 {
				pruned.store.ForgetSweeps(pruned.now.Add(-horizon))
			}
		}
	}
	if os.Getenv(seedRounds) == "" && long == 0 {
		t.Error("no contest went on for longer than the horizon")
	}
}

// Property: in the middle of a contest, only what was seen lately is loaded, and nothing would be different with
// all of it. That's so whatever arrives late, whoever is merged, and whenever the timer runs.
func TestPropertyRecentLogIsEnough(t *testing.T) {
	t.Parallel()
	recent, all := 0, 0
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 12))
		hosts := pick(r, []string{macA, macB}, []string{macA, macB, macC2}, []string{macA, macB, vrrp}, []string{macA, macB, macC2, phone})
		s := dispute(r, hosts)
		for i := range s.coverage { // another eye that sweeps the same network at its own times
			if r.IntN(3) == 0 {
				second := s.coverage[i]
				second.Interval, second.From = 45*time.Minute, at(r.IntN(200))
				s.coverage = append(s.coverage, second)
			}
		}
		part, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		whole, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		whole.store.WholeLogs = true
		follow := r.IntN(2) == 0 // whether the time is what the evidence says, or long after it
		for n, st := range s.steps {
			items := s.pick(slices.Concat(st.deliver, st.again))
			merge, tick, absent := [2]string{}, r.IntN(3) == 0, r.IntN(6) == 0
			if r.IntN(12) == 0 {
				merge = [2]string{pick(r, hosts...), pick(r, hosts...)}
			}
			for _, w := range []*world{part, whole} {
				w.now = w.now.Add(10 * time.Minute)
				if follow && n == 0 {
					w.now = at(0)
				}
				for _, it := range items {
					w.now = later(w.now, it.at())
				}
				_, err := w.apply(items)
				if tick && err == nil {
					w.now = w.now.Add(time.Minute)
					_, err = w.apply(nil)
				}
				if merge[0] != "" && err == nil {
					err = w.operate(step{merge: merge})
				}
				if absent && err == nil && !w.store.Address(key(ip1)).Contested() {
					err = w.absent(ip1, 0)
				}
				if err != nil {
					t.Fatalf("seed %d, step %d: %v", seed, n, err)
				}
			}
			if a, b := whole.dump(), part.dump(); a != b {
				t.Fatalf("seed %d, step %d: it takes more than what was seen lately (-all +recent):\n%s\nThe schedule:\n%v",
					seed, n, cmp.Diff(strings.Split(a, "\n"), strings.Split(b, "\n")), s)
			}
		}
		recent, all = recent+part.store.LoadedSightings, all+whole.store.LoadedSightings
	}
	if recent >= all {
		t.Errorf("it loaded %d sightings, and all of them are %d", recent, all)
	}
}

// holds checks who has an address that isn't contested.
func holds(w *world, f addressFacts, contests []interval) error {
	hw, last := f.newest(w.now)
	b, held := w.store.Holder(key(ip1))
	if hw == "" || (held && b.MAC.IsZero()) || w.disputed[key(ip1)] {
		return nil // nobody was seen, or not lately
	}
	free := slices.ContainsFunc(contests, func(i interval) bool { return i.vacant && !last.After(i.Until) })
	switch {
	case free && held:
		return fmt.Errorf("%s holds the address, but nobody had been seen when the contest ended", b.MAC)
	case !free && !held:
		return fmt.Errorf("nobody holds the address, want %s", hw)
	case held && b.MAC.String() != hw:
		return fmt.Errorf("%s holds the address, but %s was seen last", b.MAC, hw)
	}
	return nil
}

// Property: with a third host, the order can also decide whether a contest was found in time
// (see State.judge). What stays true is that a contest leaves the holder alone, that a
// running one is still being fought, and that afterwards the last one seen has the address.
func TestPropertyContestsWithAThirdHost(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 120) {
		r := rand.New(rand.NewPCG(seed, 8))
		s := dispute(r, []string{macA, macB, pick(r, macC2, vrrp)})
		s.check = func() func(*world, []item) error {
			prev, seen := &watch{}, map[time.Time]bool{}
			return func(w *world, applied []item) error {
				f := addressOf(applied, s.coverage)
				a := w.store.Address(key(ip1))
				got := contestsIn(a)
				for _, c := range got {
					if len(f.between(c.From, c.From)) == 0 || len(f.between(c.Last, c.Last)) == 0 {
						return fmt.Errorf("nobody was seen when the contest %s started", showIntervals([]interval{c}))
					}
				}
				if a.Contested() {
					last := got[len(got)-1].Last
					var later []identity.Sweep
					for _, x := range f.sweeps {
						if x.StartedAt.After(last) {
							later = append(later, x)
						}
					}
					for i := 0; i+2 < len(later); i++ {
						if len(f.between(later[i].StartedAt, later[i+2].FinishedAt)) <= 1 {
							return fmt.Errorf("the contest %s should be over", showIntervals(got))
						}
					}
				} else if err := holds(w, f, got); err != nil {
					return err
				}
				if err := prev.staysPut(w); err != nil {
					return err
				}
				return recordKeeps(w, seen, applied)
			}
		}
		s.explore(t, seed)
	}
}

// Property: whoever answers for a polled device's own address, the device keeps it, and nobody else's MAC
// becomes part of it. If somebody else keeps answering there in turns with it, that's said once. And once the device
// has gone to another address, whoever gets this one is somebody else.
func TestPropertyPolledAddresses(t *testing.T) {
	t.Parallel()
	heirs, holds, newcomers := 0, 0, 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 11))
		s := schedule{hold: 24 * time.Hour, coverage: []identity.Coverage{covered(0, 0)}}
		if r.IntN(4) == 0 {
			s.coverage = nil
		}
		w, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		const listed = "00:00:5e:00:53:1c"
		w.store.PutDevice(identity.Device{
			ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive, FirstSeen: at(0), LastSeen: at(0),
			MACs: []identity.DeviceMAC{{MAC: mac(listed)}},
		})
		w.store.AddInfrastructureMAC(mac(listed))
		w.store.PutAddress(identity.Address{Key: key(ip1), Router: "router", Answered: at(0), Polled: true})
		others := []string{macA, macB, phone}[:r.IntN(4)]
		shows, gateway := r.IntN(5) > 0, r.IntN(5) == 0
		listedAt, strangers, seen, first := []int{}, 0, map[string]bool{}, ""
		gatewayAt, gateways := -1000, 0 // when it was there last, and how often it turned up
		// The device is read now and then. In half of the worlds it goes away, and somebody else gets its address: one who
		// is new, or was known at another one.
		moving := rand.New(rand.NewPCG(seed, 13))
		const heir = "00:00:5e:00:53:99"
		otherAt, deviceAt := 0, 0
		readAt, every, leaves, heirKnown := 0, 5+moving.IntN(30), 2000, false
		if moving.IntN(2) == 0 {
			leaves = 100 + moving.IntN(500)
			if heirKnown = moving.IntN(2) == 0; heirKnown {
				o := arp(0, ip2, heir)
				if _, err := w.apply([]item{{obs: &o}}); err != nil {
					t.Fatal(err)
				}
			}
		}
		// Somebody goes on asking for it in half of them, or else nobody can tell a new one from the device.
		asked, askedAt, heirAt := moving.IntN(2) == 0, 0, 0
		comes := leaves // often only once the address has been empty for a while, so that nothing speaks against them
		if moving.IntN(4) > 0 {
			comes += 90 + moving.IntN(120)
		}
		for minute := 0; minute < 900; minute += 1 + r.IntN(25) {
			for readAt+every < min(minute, leaves) {
				readAt += every
			}
			for askedAt+every < minute {
				askedAt += every
			}
			a := w.store.Address(key(ip1))
			a.Answered = at(readAt)
			if asked && askedAt > readAt {
				a.Failed = at(askedAt)
			}
			w.store.PutAddress(a)
			hw, by1 := listed, pick(r, "eye1", "eye2")
			switch n := r.IntN(3); {
			case n == 0 && len(others) > 0:
				hw = pick(r, others...)
			case n == 1 && gateway:
				hw = vrrp
			case !shows:
				continue
			}
			if minute >= leaves && minute < comes {
				continue
			}
			if minute >= leaves {
				hw = heir
			}
			if hw == listed {
				listedAt = append(listedAt, minute)
			}
			if hw == vrrp {
				if minute-gatewayAt > 90 {
					gateways++
				}
				gatewayAt = minute
			}
			if seen[hw] = true; first == "" {
				first = hw
			}
			was, wasHeld := w.store.Holder(key(ip1))
			known := w.owner(hw) != "" // one that nobody has still counts as the device, if nothing speaks against it
			o := saw(pick(r, identity.MethodARP, identity.MethodARPSweep), minute, ip1, hw, by(by1))
			items := []item{{obs: &o}}
			w.now = at(minute + 1)
			if _, err := w.apply(items); err != nil {
				t.Fatalf("seed %d, minute %d: %v", seed, minute, err)
			}
			if ch, err := w.apply(items); err != nil || !ch.Empty() {
				t.Fatalf("seed %d, minute %d: the same again changed %s, %v", seed, minute, show(ch), err)
			}
			b, held := w.store.Holder(key(ip1))
			_, isGateway := b.Gateway()
			// Once the device has been gone for as long as contests look back, whoever is there has the address.
			if hw != heir && !known || hw == listed || hw == vrrp {
				deviceAt = minute // that could be it
			}
			if hw != heir {
				otherAt = minute
			} else if heirAt == 0 {
				heirAt = minute
			}
			if hw == heir && !known && minute-heirAt >= 90 && minute-otherAt > 90 && !w.store.Address(key(ip1)).Contested() {
				// If it isn't the device that had the address last, but a gateway, nobody has to ask.
				want := asked && askedAt > heirAt || wasHeld && was.Device != "router" && minute-readAt > 90
				if own := w.owner(heir) != ""; own != want {
					t.Fatalf("seed %d, minute %d: whether the new one that came at %d has a device of its own: %v", seed, minute, heirAt, own)
				} else if own {
					newcomers++
				}
			}
			gone, theirs := minute-deviceAt > 90 && minute-readAt > 90, held && b.Device == w.owner(heir) && b.MAC == mac(heir)
			if hw == heir && known && gone && minute-otherAt > 90 && !w.store.Address(key(ip1)).Contested() {
				holds++
				if !theirs {
					t.Fatalf("seed %d, minute %d: the address is held by %v (%v), and not by who has got it", seed, minute, b.MAC, held)
				}
			} else if !held || b.Device != "router" && !isGateway && (!gone || !theirs) {
				t.Fatalf("seed %d, minute %d: the address is held by %v (%v)", seed, minute, b.MAC, held)
			}
			d, _ := w.store.Device("router")
			if len(d.MACs) != 1 {
				t.Fatalf("seed %d, minute %d: the device has the MACs %v", seed, minute, d.MACs)
			}
			if hw == heir && known {
				heirs++
				if o := w.owner(hw); o == "" || o == "router" || b.Device == "router" && (b.MAC == mac(hw) || slices.Contains(b.Earlier, mac(hw))) {
					t.Fatalf("seed %d, minute %d: who has got the address is taken for the device, which left at %d", seed, minute, leaves)
				}
				if x, _ := w.store.Device(w.owner(hw)); !x.LastSeen.Equal(at(minute)) {
					t.Fatalf("seed %d, minute %d: who has got the address was seen last at %v", seed, minute, x.LastSeen)
				}
			}
			// Somebody else is a device of its own as soon as the listed MAC has been seen around then.
			if hw != listed && hw != vrrp && len(listedAt) > 0 && minute-listedAt[len(listedAt)-1] <= 90 {
				strangers++
				if w.owner(hw) == "" || b.MAC == mac(hw) || slices.Contains(b.Earlier, mac(hw)) {
					t.Fatalf("seed %d, minute %d: %s is taken for the device", seed, minute, hw)
				}
			}
		}
		changed := 0
		if heirKnown {
			changed = 1 // it had another address before
		}
		if n := w.count(identity.EventIPChanged) + w.count(identity.EventMerged); n > changed {
			t.Errorf("seed %d: %d addresses seem to have changed", seed, n)
		}
		// Without a listed MAC, there can still be two others. It's a different conflict if the device's side
		// changes in the middle of it: because somebody else counted as the device at first, or because a
		// gateway turns up that the device is behind, or is gone again.
		most := 1 + 2*gateways
		if first != listed {
			most++
		}
		if n := w.count(identity.EventIPConflict); n > most || n > 0 && (len(seen) < 2 || s.coverage == nil) {
			t.Errorf("seed %d: %d conflicts, with %d sightings of others and %v there", seed, n, strangers, seen)
		}
		for _, ev := range w.events {
			for _, h := range ev.Hosts {
				_, isGateway := identity.ParseVirtualGateway(h.MAC)
				if _, ok := w.store.Device(h.Device); ok == isGateway || len(ev.Hosts) < 2 || ev.Router != "router" {
					t.Errorf("seed %d: a conflict of %+v at the address of %q", seed, ev.Hosts, ev.Router)
				}
			}
		}
	}
	if os.Getenv(seedRounds) == "" && (heirs == 0 || holds == 0 || newcomers == 0) {
		t.Error("nobody has got the address of a device that left")
	}
}

// Property: somebody whom nobody knows gets the address of a polled device that doesn't answer any more. Whatever order
// the sightings come in, they're one device of their own in the end. If an answer of the polled device from right after they
// came is late, they either count as that device or are one of their own, depending on what was known first, but never
// both. And whoever is a device of their own stays that, whatever the polled one does later, and whatever comes again.
func TestPropertySomebodyNewAtAPolledAddress(t *testing.T) {
	t.Parallel()
	const listed, newcomer = "00:00:5e:00:53:1c", "00:00:5e:00:53:9a"
	early, returned := 0, 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 42))
		s := schedule{hold: 24 * time.Hour, coverage: []identity.Coverage{covered(0, 0)}}
		if r.IntN(4) == 0 {
			s.coverage = nil
		}
		w, err := s.world()
		if err != nil {
			t.Fatal(err)
		}
		w.store.PutDevice(identity.Device{
			ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive, FirstSeen: at(0), LastSeen: at(0),
			MACs: []identity.DeviceMAC{{MAC: mac(listed)}},
		})
		w.store.AddInfrastructureMAC(mac(listed))
		w.store.PutAddress(identity.Address{Key: key(ip1), Router: "router", Answered: at(0), Failed: at(210), Polled: true})
		times := []int{200, 230, 260, 290, 320, 350}
		r.Shuffle(len(times), func(i, j int) { times[i], times[j] = times[j], times[i] })
		times = append(times, 380) // one more once everything has arrived
		late, back := -1, false    // before which of them the answer arrives, and whether the device is back after that
		switch r.IntN(3) {
		case 0:
			late = r.IntN(len(times))
		case 1:
			back = true
		}
		w.now = at(381)
		for i, minute := range times {
			if i == late {
				a := w.store.Address(key(ip1))
				a.Answered = at(201 + r.IntN(8))
				w.store.PutAddress(a)
				if w.owner(newcomer) == "" {
					early++
				}
			}
			o, sweep := saw(identity.MethodARPSweep, minute, ip1, newcomer, by("eye1")), sweepOf(minute)
			items := []item{{obs: &o}}
			if s.coverage != nil {
				items = append(items, item{sweep: &sweep})
			}
			if _, err := w.apply(items); err != nil {
				t.Fatalf("seed %d, minute %d: %v", seed, minute, err)
			}
			if ch, err := w.apply(items); err != nil || !ch.Empty() {
				t.Fatalf("seed %d, minute %d: the same again changed %s, %v", seed, minute, show(ch), err)
			}
		}
		was := w.owner(newcomer)
		if back {
			returned++
			now := 380
			see := func(minute int, hw string) {
				t.Helper()
				o, sweep := saw(identity.MethodARPSweep, minute, ip1, hw, by("eye1")), sweepOf(minute)
				items := []item{{obs: &o}}
				if s.coverage != nil {
					items = append(items, item{sweep: &sweep})
				}
				now = max(now, minute)
				w.now = at(now + 1)
				if _, err := w.apply(items); err != nil {
					t.Fatalf("seed %d, minute %d: %v", seed, minute, err)
				}
			}
			state := func(answered, failed int) {
				a := w.store.Address(key(ip1))
				a.Answered, a.Failed = at(answered), at(failed)
				w.store.PutAddress(a)
			}
			state(495+r.IntN(10), 210)
			see(500, listed)
			for minute := 501 + r.IntN(20); minute < 560; minute += 3 + r.IntN(20) {
				see(minute, pick(r, listed, newcomer, newcomer))
				if r.IntN(2) == 0 {
					state(minute+1, 210)
				}
				see(pick(r, times...), newcomer) // again
			}
			state(560, 570)
			for minute := 590; minute <= 800; minute += 30 {
				see(minute, newcomer)
			}
		}
		devices := 0
		for _, d := range w.store.AllDevices() {
			if d.Status != identity.StatusMerged {
				devices++
			}
		}
		b, held := w.store.Holder(key(ip1))
		owner := w.owner(newcomer)
		switch {
		case !held || b.MAC != mac(newcomer) || b.Contested:
			t.Fatalf("seed %d: the address is with %v (%v)", seed, b.MAC, held)
		case late >= 0 && (owner == "" && (b.Device != "router" || devices != 1) || owner != "" && (b.Device != owner || devices != 2)):
			t.Fatalf("seed %d: the address is with %q, the MAC with %q, and there are %d devices", seed, b.Device, owner, devices)
		case back && owner != was:
			t.Fatalf("seed %d: the device was back for a while, and who has got its address was %q and is %q", seed, was, owner)
		case late < 0 && (b.Device == "router" || b.Device != owner || devices != 2):
			t.Fatalf("seed %d: the device is gone, but the address is with %q, the MAC with %q, and there are %d devices", seed, b.Device, owner, devices)
		}
		if d, _ := w.store.Device("router"); len(d.MACs) != 1 {
			t.Fatalf("seed %d: the device has the MACs %v", seed, d.MACs)
		}
	}
	if os.Getenv(seedRounds) == "" && (early == 0 || returned == 0) {
		t.Errorf("%d answers came before somebody was made a device, and %d devices were back", early, returned)
	}
}
