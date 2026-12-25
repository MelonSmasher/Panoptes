package absence_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// still is absence.StillThere in minutes, and step how often the tests read a router.
const (
	still = int(absence.StillThere / 60e9)
	step  = 20 * time.Minute
)

// A host that only a router knows, which is read every 20 minutes. The router always reaches somebody else.
func TestOnlyARouterKnowsIt(t *testing.T) {
	t.Parallel()
	until := func(end int) func(int) bool { return func(m int) bool { return m <= end } }
	never := func(int) bool { return false }
	between := func(from, to int) func(int) bool { return func(m int) bool { return m > from && m < to } }
	for _, tt := range []struct {
		name    string
		reached func(minute int) bool
		change  func(l *lab)
		seen    []identity.Observation
		unread  func(minute int) bool // when nobody can read the router
		mute    func(minute int) bool // when it leaves out what it knows of its entries
		alone   func(minute int) bool // when it reaches nobody at all
		every   time.Duration         // how often it's read, if that's not every 20 minutes
		set     time.Duration         // how often it's to be read, if that's something else
		want    int                   // when it's over, or 0
	}{
		{name: "it's always reached", reached: func(int) bool { return true }},
		{name: "it's reached every six hours", reached: func(m int) bool { return m%360 == 0 }},
		{name: "it leaves", reached: until(120), want: 120 + still},
		{name: "it left before that was written down", reached: never, want: still},
		{name: "the router doesn't tell", reached: until(120), mute: func(int) bool { return true }},
		{name: "the rule isn't in force", reached: until(120), change: func(l *lab) { l.states = l.ruleSince }},
		{name: "nobody can read the router for a while", reached: until(120), unread: between(200, 700), want: 700 + still},
		// Long there, two days without a reading, and then it was gone at once.
		{name: "49 hours without a reading", reached: until(3000), unread: between(3000, 3000+49*60), want: 3000 + 49*60 + still},
		// The first outage passed for how often it's read, so the second one counted as watched.
		{name: "two outages with a reading in between", reached: until(3000), unread: func(m int) bool { return m > 3000 && m < 3000+75*60 && m != 3000+49*60 }, want: 3000 + 75*60 + still},
		{name: "a day without what it knows", reached: until(120), mute: between(200, 200+still), want: 200 + still + still},
		{name: "it's to be read every ten minutes, and it takes 25", reached: until(120), every: 25 * time.Minute, set: 10 * time.Minute},
		{name: "it's read every 40 minutes", reached: until(120), every: 40 * time.Minute},
		// Some say so of every entry. Then it's a plain list.
		{name: "it calls everybody reachable", reached: func(int) bool { return true }, change: func(l *lab) { l.constant = true }},
		{name: "it reaches nobody any more", reached: until(120), alone: func(m int) bool { return m > 120 }},
		{name: "a switch had it on a port for longer", reached: until(120), seen: []identity.Observation{port(1020)}, want: 1020 + still},
		{name: "a switch in another address space had it", reached: until(120), seen: []identity.Observation{elsewhere(port(1020))}, want: 1020 + still},
		{name: "an eye heard it later", reached: until(120), seen: []identity.Observation{saw(identity.MethodDHCP, 1020, ip1, macA)}, want: 1020 + still},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.states = at(0)
			l.watches, l.every = nil, step
			if tt.change != nil {
				tt.change(l)
			}
			l.every = step
			if tt.every > 0 {
				l.every = tt.every
			}
			pause := int(l.every.Minutes())
			if tt.set > 0 {
				l.every = tt.set
			}
			for m := 0; m <= max(tt.want+120, 2*still); m += pause {
				for _, o := range tt.seen {
					if at(m).Equal(o.ObservedAt) {
						l.see(o)
					}
				}
				if tt.unread == nil || !tt.unread(m) {
					l.mute = tt.mute != nil && tt.mute(m)
					l.reaching("router", m, macA, tt.reached(m), tt.alone == nil || !tt.alone(m))
				}
				l.tick(m + 2)
				if got := l.binding(ip1); tt.want > 0 && m == tt.want-20 {
					l.want("20 minutes before", got, "open")
				}
			}
			want, status := "open", "active"
			if tt.want > 0 {
				want, status = fmt.Sprintf("closed at %d", tt.want), "stale"
			}
			l.want("the binding", l.binding(ip1), want)
			l.want("the device", string(l.device(macA).Status), status)
		})
	}
}

// port is a switch that has the host on a port.
func port(minute int) identity.Observation {
	o := saw(identity.MethodSNMPFDB, minute, "", macA)
	o.Reporter = "switch1"
	return o
}

// elsewhere is the same in another address space, as a switch reports it that isn't in the VRF of the router.
func elsewhere(o identity.Observation) identity.Observation {
	o.Space = "s2"
	return o
}

// reaching is a reading of a router that lists a host at the test address, and another host that it can reach too.
func (l *lab) reaching(router string, minute int, hw string, reached, other bool) {
	l.Helper()
	l.watched(router, minute)
	var list []string
	if reached {
		list = append(list, ip1)
	}
	if other {
		list = append(list, ip2)
	}
	if err := l.pollReaching(router, minute, map[string]string{ip1: hw, ip2: macB}, list...); err != nil {
		l.Fatal(err)
	}
}

// If two routers list a host, it's gone once both have told for long enough that they don't reach it. One that has only told for
// a while can't say so yet, and one that doesn't tell never can.
func TestBothRoutersHaveToSaySo(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		second func(minute int) (tells, reaches bool)
		want   string
	}{
		"both tell":                    {func(int) (bool, bool) { return true, false }, fmt.Sprintf("closed at %d", 120+still)},
		"the second one reaches it":    {func(int) (bool, bool) { return true, true }, "open"},
		"the second one tells later":   {func(m int) (bool, bool) { return m >= 600, false }, fmt.Sprintf("closed at %d", 600+still)},
		"the second one doesn't tell":  {func(int) (bool, bool) { return false, false }, "open"},
		"the second one stops telling": {func(m int) (bool, bool) { return m < 600, false }, "open"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.states = at(0)
			l.watches, l.every = nil, step
			for m := 0; m <= still+800; m += 20 {
				l.mute = false
				l.reaching("router", m, macA, m <= 120, true)
				tells, reaches := tt.second(m)
				l.mute = !tells
				l.reaching("router2", m, macA, reaches, true)
				l.tick(m + 2)
			}
			l.want("the binding", l.binding(ip1), tt.want)
		})
	}
}

// Nobody is told of a host that turns out to be gone and had never given a sign since that was written down: it only goes because
// of the update. If it had, it's news like any other.
func TestWhetherAnUnreachedHostIsNews(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		last   int
		silent bool
		second bool // whether another router forgets it 600 minutes after the update
	}{
		"it was there": {120, false, false}, "nobody knows": {-1, true, false},
		// That was taken for a sign of a host that can have left long before.
		"nobody knows, and another router restarts": {-1, true, true}, "it was there, and another router restarts": {120, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.states = at(0)
			l.watches, l.every = nil, step
			for m := 0; m <= still+800; m += 20 {
				l.reaching("router", m, macA, m <= tt.last, true)
				if tt.second {
					l.reads("router2", m, m < 600, false)
				}
				l.tick(m + 2)
			}
			stale := 0
			for _, e := range l.events {
				if e.Type == identity.EventStale {
					stale++
					l.want("whether nobody is told", []bool{e.Unannounced, e.Baseline}, []bool{tt.silent, tt.silent})
				}
			}
			l.want("how often it's in the history", stale, 1)
			if tt.second {
				l.want("the binding", l.binding(ip1), fmt.Sprintf("closed at %d", 600+still))
			}
		})
	}
}

// Property: a host that only a router knows is there for as long as the router reaches it now and then, and it's gone StillThere after
// that, or after the router told again, for good. If it's reached again, it's back at the next reading, though the router had never
// forgotten it. That goes for a router that's read often, and that calls some entries something else than reachable. Whatever else
// a router says, nobody is gone because of it. And while no range has the address, nobody writes down what it says.
func TestPropertyOnlyWhomARouterReaches(t *testing.T) {
	t.Parallel()
	happened := map[string]int{}
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 31))
		l := newLab(t)
		kind := []string{"", "late", "rare", "constant", "changes"}[seed%5] // so that a few seeds have them all
		// How often it's read, and how often it's to be. A device can be too slow for that, or an eye reads it more often.
		every, set := 20, pick(r, 10, 20, 60)
		if kind == "rare" {
			every = pick(r, 25, 40, 60)
			set = pick(r, 5, 10, 20, every)
		}
		gap := 3 * min(set, every)
		// Somebody sets another interval, longer or shorter. The clock can start over a few times then, but nobody ends too soon.
		change, then := 1<<30, 0
		if kind == "changes" {
			pace := []int{5, 10, 20}
			r.Shuffle(3, func(i, j int) { pace[i], pace[j] = pace[j], pace[i] })
			every, set, then, change, gap = pace[0], pace[0], pace[1], 20*(5+r.IntN(still/20)), 1<<30
		}
		l.states, l.watches, l.every, l.constant = at(0), nil, time.Duration(set)*time.Minute, kind == "constant"
		end, ranged := 5*still, 0
		if kind == "changes" {
			end = 3 * still
		}
		if kind == "late" {
			ranged = r.IntN(still)
		}
		there, outages := r.IntN(2) == 0, map[int]bool{}
		for m := 10 * every; m < end; m += every { // it takes a few readings to tell how often it's read
			if r.IntN(120) > 0 || kind == "changes" {
				continue
			}
			// Nobody can read the router for up to three days. Often it's for longer than that, with a reading or two in between.
			for range 1 + r.IntN(3) {
				for range 1 + r.IntN(72*60/every) {
					outages[m] = true
					m += every
				}
				m += every * (1 + r.IntN(2))
			}
		}
		since, read, gone := 0, 0, false // from when it counts that it isn't reached, and the last reading
		for m := 0; m < end; m += every {
			if m >= change && every != then {
				every, l.every = then, time.Duration(then)*time.Minute
			}
			if r.IntN(90*20/every) == 0 { // every 30 hours or so
				there = !there
			}
			if l.mute, l.outside = r.IntN(300) == 0, m < ranged; outages[m] {
				l.tick(m + 2)
				continue
			}
			// One that calls everybody reachable does so whether or not they're there.
			reached := !l.mute && (l.constant || there && r.IntN(6) == 0)
			l.reaching("router", m, macA, reached, true)
			if reached || m-read > gap {
				since = m
			}
			// By what's set alone, an hour would be too rare. At the second reading, it shows that it's read more often.
			if read = m; l.mute || l.outside || m == 0 && set > 20 {
				since = m + every // the next one is the first that counts
			}
			l.tick(m + 2)
			is := l.binding(ip1) == "open"
			latest := since // the clock's last start at the latest: by then, the new interval is what's usual
			if m >= change {
				latest = max(since, change+7*then)
			}
			switch unreached := m - since; {
			case kind == "rare" || kind == "constant":
				if !is {
					t.Fatalf("seed %d: it's gone at %d, by a router that can't tell (%s)", seed, m, kind)
				}
			case unreached < still && !is && !gone:
				t.Fatalf("seed %d: it's gone at %d, and it has only been unreached since %d", seed, m, since)
			case m-latest >= still && is && !l.mute:
				t.Fatalf("seed %d: it's there at %d, and it hasn't been reached since %d", seed, m, since)
			case reached && !is:
				t.Fatalf("seed %d: it's reached at %d, and it's gone", seed, m)
			}
			if gone && is {
				happened["back"]++
			}
			if gone = !is; gone {
				happened["gone "+kind]++
			}
			happened[kind]++
		}
	}
	for _, what := range []string{"gone ", "gone late", "gone changes", "back", "rare", "constant"} {
		if happened[what] == 0 {
			t.Errorf("no seed had %q: %v", what, happened)
		}
	}
}

// Property: two routers list a host, and only one of them ever has to do with it. The other one is on standby: it says how sure it is of its
// entries, and calls that one stale all the time. The first can say nothing, or call everybody reachable, or tell. It forgets a quiet
// host after four hours or never, restarts, can't be read for a while, and either one can be deleted. For as long as the host says
// something every 20 hours, it's never gone. Once it has left, it is, a day after the last of all that.
//
// With the first router's entry, all that was known of the host's signs went.
func TestPropertyAStandbyRouterDoesntDecide(t *testing.T) {
	t.Parallel()
	happened := map[string]int{}
	for seed := range seeds(t, 512) {
		r := rand.New(rand.NewPCG(seed, 32))
		l := newLab(t)
		l.states, l.watches, l.every = at(0), nil, step
		kind := []string{"mute", "constant", "", "mute"}[seed%4]
		l.says = map[string]string{"active": kind}
		forgets := r.IntN(4) > 0
		leaves, end := 1<<30, 5*still
		if r.IntN(2) == 0 {
			leaves = r.IntN(2 * still)
		}
		deleted, when := pick(r, "", "active", "standby"), r.IntN(3*still)/20*20
		spoke, next, learned, latest := 0, r.IntN(1200), 0, 0
		off, since, lost := map[string]int{}, map[string]int{}, 0 // until when nobody can read a router, and from when; when the active one forgot it
		gone, wasListed := map[string]bool{}, true
		for m := 0; m < end; m += 20 {
			// What the host does, and the network.
			passes := m >= next && m < leaves
			if passes {
				spoke, latest, next = m, m, m+20+r.IntN(1180)
				learned = m
				if !gone["active"] && !wasListed && off["active"] > m {
					// The active one had forgotten it when it was read last. Nobody can know that it has it again.
					happened["unknown"]++
					break
				}
			}
			if r.IntN(200) == 0 {
				learned = -1 << 20 // the active one restarts
				happened["restart"]++
			}
			for _, router := range []string{"active", "standby"} {
				if r.IntN(300) == 0 && off[router] <= m {
					since[router] = m
					off[router] = m + 100 + r.IntN(1700) // in a shorter pause, what it reached can go unnoticed
				}
			}
			if deleted != "" && m == when {
				l.ForgetRouter(deleted)
				delete(l.telling, deleted)
				l.watches = slices.DeleteFunc(l.watches, func(w absence.Watch) bool { return w.Reporter == deleted })
				for k := range l.stated { // the others start over
					l.stated[k] = at(m)
				}
				gone[deleted], latest = true, m
				happened["deleted "+deleted]++
			}
			// What there is to read.
			listed := learned >= 0 && (!forgets || m-learned < 240)
			if !gone["active"] && off["active"] <= m {
				if listed != wasListed {
					latest, lost = m, m
				}
				wasListed = listed
				l.reads("active", m, listed, passes)
			}
			if !gone["standby"] && off["standby"] <= m {
				l.reads("standby", m, true, passes && gone["active"]) // it takes over then
			}
			for _, until := range off {
				if m < until+20 {
					latest = m // the clock starts over once it's read again
				}
			}
			l.tick(m + 2)
			if gone["standby"] {
				break // with only one router, it's gone when that has forgotten it, as ever
			}
			if !gone["active"] && !wasListed && off["standby"] > m && lost >= since["standby"]-80 {
				// Nobody can read the only one that still has it. Whoever had it as well and listens decides then, as with one router.
				happened["unread"]++
				break
			}
			is := l.binding(ip1) == "open"
			if m < leaves && !is || !is && m-spoke < still {
				t.Fatalf("seed %d: it's gone at %d, and it said something at %d (the active router: %q, forgets: %v, deleted: %q at %d, forgotten at %d, unread from %v to %v)", seed, m, spoke, kind, forgets, deleted, when, lost, since, off)
			}
			keeps := !gone["active"] && !forgets && learned >= 0 && kind != "" // that one never says that it isn't there
			if m-latest > still+100 && is && !keeps {
				t.Fatalf("seed %d: it's there at %d, and nothing has happened since %d (the active router: %q, forgets: %v, deleted: %q at %d, forgotten at %d, unread from %v to %v)", seed, m, latest, kind, forgets, deleted, when, lost, since, off)
			}
			if !is {
				happened["gone"]++
			}
		}
	}
	for _, what := range []string{"gone", "restart", "deleted active", "deleted standby"} {
		if happened[what] == 0 {
			t.Errorf("no seed had %q: %v", what, happened)
		}
	}
}

// watched notes that a router was read.
func (l *lab) watched(router string, minute int) {
	// It's watched from one reading to the next, unless that took too long.
	i := slices.IndexFunc(l.watches, func(w absence.Watch) bool { return w.Reporter == router && !w.Until.Before(at(minute-120)) })
	if i < 0 {
		l.watches = append(l.watches, absence.Watch{Reporter: router, From: at(minute)})
		i = len(l.watches) - 1
	}
	l.watches[i].Until = at(minute)
}

// reads is a reading of a router that lists the host at the test address or doesn't, and always another one that it has just reached.
func (l *lab) reads(router string, minute int, lists, reached bool) {
	l.Helper()
	l.watched(router, minute)
	has, list := map[string]string{ip2: macB}, []string{ip2}
	if lists {
		if has[ip1] = macA; reached {
			list = append(list, ip1)
		}
	}
	if err := l.pollReaching(router, minute, has, list...); err != nil {
		l.Fatal(err)
	}
}

// Not everybody ends at once, however many it is: a round is one transaction.
func TestHowManyEndAtOnce(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.states, l.watches, l.every = at(0), nil, step
	has := map[string]string{}
	for i := range 510 { // so there are 511, with the one that it reaches
		has[fmt.Sprintf("192.0.%d.%d", 2+i/200, 10+i%200)] = fmt.Sprintf("02:00:5e:00:%02x:%02x", i/200, i%200)
	}
	has["198.51.100.9"] = macB
	for _, m := range []int{0, still + 20} { // and all that it said in between
		l.watched("router", m)
		if err := l.pollReaching("router", m, has, "198.51.100.9"); err != nil {
			t.Fatal(err)
		}
	}
	l.telling["router"] = absence.Telling{From: at(0), Until: at(still + 20), Reached: at(still + 20), Shown: true}
	for round, want := range []int{500, 10, 0} {
		gone, err := l.decide(at(still + 21 + round))
		if err != nil {
			t.Fatal(err)
		}
		l.want(fmt.Sprintf("how many end in round %d", round+1), len(gone.Closed), want)
	}
}
