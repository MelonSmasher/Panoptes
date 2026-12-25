package identity_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// newSwept returns a lab whose test network is swept every half hour.
func newSwept(t *testing.T) *lab {
	t.Helper()
	l := newLab(t)
	l.store.PutCoverage(covered(0, 0))
	return l
}

// contests shows an address's contests.
func (l *lab) contests(ip string) string {
	return showIntervals(contestsIn(l.store.Address(key(ip))))
}

// sweep reports a complete sweep, and the hosts that answered for ip1.
func (l *lab) sweep(started int, macs ...string) *identity.Changes {
	l.Helper()
	b := identity.Batch{Org: "org1", Now: at(started + 1), Sweeps: []identity.Sweep{sweepOf(started)}}
	for _, hw := range macs {
		b.Observations = append(b.Observations, arp(started, ip1, hw))
	}
	return l.batch(b)
}

// tick is what the timer does.
func (l *lab) tick(minute int) *identity.Changes {
	l.Helper()
	return l.batch(identity.Batch{Org: "org1", Now: at(minute)})
}

func (l *lab) count(typ identity.EventType) (n int) {
	for _, ev := range l.events {
		if ev.Type == typ {
			n++
		}
	}
	return n
}

// nobody checks that an address is free.
func (l *lab) nobody(what, ip string) {
	l.Helper()
	if b, held := l.store.Holder(key(ip)); held {
		l.Errorf("%s: %s holds %s", what, b.MAC, ip)
	}
}

// Rule: a contest starts when one MAC was sighted strictly between two sightings of another.
// Arrival order doesn't matter.
func TestContestStartsInAnyOrder(t *testing.T) {
	t.Parallel()
	seen := []identity.Observation{
		arp(0, ip1, macA, receivedAt(100)), arp(31, ip1, macB, receivedAt(100)), arp(61, ip1, macA, receivedAt(100)),
	}
	for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		l := newSwept(t)
		l.apply(seen[order[0]])
		l.apply(seen[order[1]])
		before := l.holder(ip1).Generation
		ch := l.apply(seen[order[2]])
		l.want("contests", l.contests(ip1), "[[31-, started at 61, vacant=false]]")
		b := l.holder(ip1)
		l.want("holder", b.MAC, mac(macA))
		l.want("contested", b.Contested, true)
		// Rule: the generation is bumped once in all, even if the holder changed.
		l.want("generation", b.Generation, before+1)
		// Rule: one device.ip_conflict event names the address and the devices.
		a, other := l.device(macA).ID, l.device(macB).ID
		var got []identity.Event
		for _, ev := range ch.Events {
			if ev.Type == identity.EventIPConflict {
				got = append(got, ev)
			}
		}
		l.want("events", got, []identity.Event{{
			Type: identity.EventIPConflict, Device: a, At: at(61), Space: "s1", IP: key(ip1).IP,
			Hosts: []identity.Host{{Device: a, MAC: mac(macA)}, {Device: other, MAC: mac(macB)}},
		}})
		l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
	}
}

func TestWhatStartsAContest(t *testing.T) {
	t.Parallel()
	const none = "[]"
	type seen struct {
		minute int
		mac    string
	}
	hourly := covered(0, 0)
	hourly.Interval = time.Hour
	quick := covered(0, 0)
	quick.Interval = 5 * time.Minute
	skipping := covered(0, 0)
	skipping.Skipped = []netip.Prefix{prefix("192.0.2.0/30")}
	for _, tc := range []struct {
		name     string
		coverage []identity.Coverage
		seen     []seen
		want     string
	}{
		{"three windows apart", []identity.Coverage{covered(0, 0)}, []seen{{0, macA}, {40, macB}, {90, macA}}, "[[40-, started at 90, vacant=false]]"},
		{"further apart", []identity.Coverage{covered(0, 0)}, []seen{{0, macA}, {40, macB}, {91, macA}}, none},
		{"the window is the sweep's interval", []identity.Coverage{hourly}, []seen{{0, macA}, {40, macB}, {180, macA}}, "[[40-, started at 180, vacant=false]]"},
		{"the longest interval counts", []identity.Coverage{covered(0, 0), hourly}, []seen{{0, macA}, {40, macB}, {180, macA}}, "[[40-, started at 180, vacant=false]]"},
		{"and at least 30 minutes", []identity.Coverage{quick}, []seen{{0, macA}, {40, macB}, {90, macA}}, "[[40-, started at 90, vacant=false]]"},
		{"strictly between: at the first's moment", []identity.Coverage{covered(0, 0)}, []seen{{0, macA}, {0, macB}, {30, macA}}, none},
		{"strictly between: at the last's moment", []identity.Coverage{covered(0, 0)}, []seen{{0, macA}, {30, macB}, {30, macA}}, none},
		{"one after the other", []identity.Coverage{covered(0, 0)}, []seen{{0, macA}, {30, macA}, {60, macB}, {90, macB}}, none},
		{
			"the latest before the middle, and the earliest after", []identity.Coverage{covered(0, 0)},
			[]seen{{0, macA}, {20, macA}, {31, macB}, {109, macA}, {120, macA}}, "[[31-, started at 109, vacant=false]]",
		},
		{
			"of several in the middle, the earliest", []identity.Coverage{covered(0, 0)},
			[]seen{{0, macA}, {31, macB}, {35, macC}, {61, macA}}, "[[31-, started at 61, vacant=false]]",
		},
		{"no scheduled sweep covers it", nil, []seen{{0, macA}, {31, macB}, {61, macA}}, none},
		{"the sweep skips it", []identity.Coverage{skipping}, []seen{{0, macA}, {31, macB}, {61, macA}}, none},
		{"the sweep started later", []identity.Coverage{covered(70, 0)}, []seen{{0, macA}, {31, macB}, {61, macA}}, none},
	} {
		// In one batch, and one at a time backwards.
		for _, together := range []bool{true, false} {
			l := newLab(t)
			for i, c := range tc.coverage {
				if i > 0 {
					c.From = c.From.Add(-time.Minute) // a range of its own
				}
				l.store.PutCoverage(c)
			}
			var batch []identity.Observation
			for _, s := range tc.seen {
				batch = append(batch, arp(s.minute, ip1, s.mac, receivedAt(200)))
			}
			if together {
				l.apply(batch...)
			} else {
				for i := len(batch) - 1; i >= 0; i-- {
					l.apply(batch[i])
				}
			}
			l.want(tc.name, l.contests(ip1), tc.want)
		}
	}
}

// Rule: there's no contest if the address was found free between the two sightings.
func TestAClosureInBetweenIsNotAContest(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 50)
	l.apply(arp(55, ip1, macB))
	l.apply(arp(70, ip1, macA))
	l.want("contests", l.contests(ip1), "[]")
	l.want("bindings", l.history(ip1), "0a[0-50] 0b[55-70] 0a[70-]")
}

// Rule: the arriving sighting is first applied under the ordinary rules, so an old batch
// can't evict a newer host. Whoever then holds the address keeps it for the whole contest.
func TestAnOldBatchCannotEvictANewerHost(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(31, ip1, macB))
	l.apply(arp(70, ip1, macB))
	l.apply(arp(50, ip1, macA, receivedAt(200)))
	l.want("contests", l.contests(ip1), "[[50-, started at 70, vacant=false]]")
	l.want("holder", l.holder(ip1).MAC, mac(macB))

	generation := l.holder(ip1).Generation
	for minute := 80; minute < 200; minute += 10 {
		hw := macA
		if minute%20 == 0 {
			hw = macB
		}
		ch := l.apply(arp(minute, ip1, hw, receivedAt(200)))
		l.want("events", types(ch.Events), "")
	}
	b := l.holder(ip1)
	l.want("holder and generation in the end", []any{b.MAC, b.Generation}, []any{mac(macB), generation})
	// Rule: each MAC's sightings still count for its own device's liveness.
	l.want("the other one's last_seen", l.device(macA).LastSeen, at(190))
}

// Rule: it's all one transaction, and nothing is enriched for a state in between.
func TestAContestFoundInOneBatch(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip2, macB))
	ch := l.apply(arp(0, ip1, macA), arp(31, ip1, macB), arp(61, ip1, macA))
	l.want("events", types(ch.Events), "new ip_conflict") // not that B's address changed
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest(nil))
	l.want("generation", l.holder(ip1).Generation, int64(1))
}

// Rule: a contested address is left out of every job's targets.
func TestContestedAddressesAreNotTargets(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA), arp(31, ip1, macB), arp(61, ip1, macA))
	ch := l.apply(arp(62, ip2, macA))
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest{{
		Device: l.device(macA).ID, Space: "s1", Reason: identity.EnrichIPv4Changed,
		Targets: []identity.Target{{IP: key(ip2).IP, Generation: 1}},
	}})
}

// contested returns a lab in which A holds ip1, B uses it too, and the contest started at 61.
func contested(t *testing.T) *lab {
	t.Helper()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(31, ip1, macB))
	l.apply(arp(61, ip1, macA))
	l.want("contests", l.contests(ip1), "[[31-, started at 61, vacant=false]]")
	return l
}

// Rule: a contest ends at the finish of the first three sweeps in a row, begun after it
// started, that found at most one MAC. The newest sighting then holds the address, the
// generation is bumped once, and the address is enriched.
func TestContestEndsAfterThreeSweeps(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		left   string
		events string
	}{
		"the holder is left":      {macA, ""},
		"the other one is left":   {macB, ""}, // it had the address before
		"a newcomer is left":      {macC, "new"},
		"nobody else is in sight": {"", ""},
	} {
		l := contested(t)
		before := l.holder(ip1)
		l.sweep(60, macB) // it began before the contest did
		l.sweep(90, macA, macB)
		var left []string
		if tc.left != "" {
			left = []string{tc.left}
		}
		first := l.sweep(120, left...)
		l.want(name+": events", types(first.Events), tc.events)
		l.sweep(150, left...)
		l.want(name+": after two", l.store.Address(key(ip1)).Contested(), true)
		ch := l.sweep(180, left...)
		if tc.left == "" {
			// Two sweeps missed everyone, so the absence rules would have closed the binding.
			l.want(name, l.contests(ip1), "[[31-181, started at 61, vacant=true]]")
			l.nobody(name, ip1)
			continue
		}
		l.want(name, l.contests(ip1), "[[31-181, started at 61, vacant=false]]")
		b := l.holder(ip1)
		l.want(name+": holder", b.MAC, mac(tc.left))
		l.want(name+": contested", b.Contested, false)
		l.want(name+": generation", b.Generation, before.Generation+1)
		l.want(name+": the generation began", b.GenerationAt, at(181))
		l.want(name+": enrichment", ch.Enrich, []identity.EnrichRequest{{
			Device: l.device(tc.left).ID, Space: "s1", Reason: identity.EnrichIPv4Changed,
			Targets: []identity.Target{{IP: key(ip1).IP, Generation: before.Generation + 1}},
		}})
	}
}

// A contest can go on for as long as somebody likes, and it's judged again with every sweep, with every sighting,
// and whenever the timer runs. What that takes mustn't grow with it.
func TestALongContestCostsNoMore(t *testing.T) {
	t.Parallel()
	l := contested(t)
	loaded := func(what func()) int {
		before := l.store.LoadedSightings
		what()
		return l.store.LoadedSightings - before
	}
	day := 24 * 60
	last := 4 * day / 30 * 30
	for minute := 90; minute < last; minute += 30 {
		for _, n := range []int{5, 10, 15, 20, 25} {
			l.apply(saw(identity.MethodARP, minute-30+n, ip1, macA), saw(identity.MethodARP, minute-30+n, ip1, macB))
		}
		// Three windows, and what's between the two sweeps before this one, or what was seen last. The lab applies
		// everything twice.
		if n := loaded(func() { l.sweep(minute, macA, macB) }); n > 2*64 {
			t.Fatalf("the sweep at %d loads %d sightings", minute, n)
		}
		if n := loaded(func() { l.want("changes", l.tick(minute+1).Empty(), true) }); n > 2*2 {
			t.Fatalf("the timer at %d loads %d sightings", minute, n)
		}
	}
	// It still ends like any other: when nobody else has been seen for three sweeps.
	for i := range 3 {
		l.want("contested", l.store.Address(key(ip1)).Contested(), true)
		l.sweep(last+30*i, macB)
	}
	l.want("contests", l.contests(ip1), fmt.Sprintf("[[31-%d, started at 61, vacant=false]]", last+61))
	l.want("holder", l.holder(ip1).MAC, mac(macB))
}

// A contest can look as if it had been over before anybody knew of it, so nothing is said. If what comes late shows
// that it went on, it's announced after all, with everybody who was there from the start.
func TestAContestThatWentOnNamesEverybody(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	b := identity.Batch{Org: "org1", Now: at(500)}
	for _, minute := range []int{350, 380, 410} {
		b.Sweeps = append(b.Sweeps, sweepOf(minute))
	}
	l.batch(b)
	l.apply(arp(102, ip1, macB), arp(102, ip1, macA), arp(128, ip1, macC2), arp(189, ip1, macA))
	l.want("contests", l.contests(ip1), "[[128-411, started at 189, vacant=true]]")
	l.want("announced", l.count(identity.EventIPConflict), 0)
	ch := l.apply(arp(380, ip1, macC2), arp(381, ip1, macA))
	l.want("contests", l.contests(ip1), "[[128-, started at 189, vacant=false]]")
	var macs []string
	for _, ev := range ch.Events {
		if ev.Type == identity.EventIPConflict {
			for _, h := range ev.Hosts {
				macs = append(macs, h.MAC.String())
			}
		}
	}
	slices.Sort(macs)
	l.want("who was there", macs, []string{macA, macB, macC2})
}

// After an outage that's longer than what's kept of the sightings, the bindings know who was there last. So it's the
// same whether the sightings have been deleted by then or not.
func TestWhoWasLastBeforeALongOutage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		last  string // seen before the outage
		since int    // when the one that's back has the address again
	}{
		"the other one": {macA, 692}, // so nobody knows when it changed hands before it was seen
		"the same one":  {macB, 690}, // which had it when the contest ended
	} {
		for _, forget := range []bool{false, true} {
			l := newLab(t, func(c *identity.Config) { c.Horizon = 6 * time.Hour })
			l.store.PutCoverage(covered(0, 690))
			l.apply(arp(0, ip1, macA))
			l.apply(arp(31, ip1, macB))
			l.apply(arp(61, ip1, macA))
			l.sweep(90, macB)
			l.sweep(120, macA)
			l.sweep(150, tc.last)
			if forget {
				l.store.ForgetSightings(at(690).Add(-6 * time.Hour))
			}
			back := sweepOf(690)
			back.FinishedAt = at(692)
			l.batch(identity.Batch{Org: "org1", Now: at(693), Sweeps: []identity.Sweep{back}, Observations: []identity.Observation{arp(692, ip1, macB)}})
			what := fmt.Sprintf("%s was the last, forgotten: %t", name, forget)
			l.want(what+": contests", l.contests(ip1), "[[31-690, started at 61, vacant=false]]")
			l.want(what+": who has it", l.holder(ip1).MAC, mac(macB))
			l.want(what+": since when", l.holder(ip1).OpenedAt, at(tc.since))
		}
	}
}

// Someone who showed up only between sweeps still keeps a contest going.
func TestASightingBetweenSweepsCounts(t *testing.T) {
	t.Parallel()
	l := contested(t)
	l.sweep(90, macA)
	l.sweep(120, macA)
	l.apply(saw(identity.MethodARP, 135, ip1, macB))
	l.sweep(150, macA)
	l.sweep(180, macA)
	l.want("after two sweeps without it", l.store.Address(key(ip1)).Contested(), true)
	l.sweep(210, macA)
	l.want("after three", l.contests(ip1), "[[31-211, started at 61, vacant=false]]")
}

// Rule: an outage has no sweeps, so it never ends a contest. (An earlier draft ended it after
// two quiet windows, which an outage is.)
func TestAnOutageDoesNotEndAContest(t *testing.T) {
	t.Parallel()
	l := contested(t)
	for minute := 100; minute < 3000; minute += 100 {
		l.want("changes", l.tick(minute).Empty(), true)
	}
	l.want("contested", l.holder(ip1).Contested, true)
}

// Rule: absence never closes the holder's binding during a contest.
func TestAbsenceLeavesAContestAlone(t *testing.T) {
	t.Parallel()
	l := contested(t)
	l.closeAbsent(ip1, 200)
	l.want("holder", l.holder(ip1).MAC, mac(macA))
}

// Rule: if the address stops being covered, the contest ends at that change. That's found on
// the timer.
func TestLosingCoverageEndsAContest(t *testing.T) {
	t.Parallel()
	l := contested(t)
	before := l.holder(ip1).Generation
	l.store.PutCoverage(covered(0, 200))
	l.want("events", types(l.tick(210).Events), "")
	l.want("contests", l.contests(ip1), "[[31-200, started at 61, vacant=false]]")
	b := l.holder(ip1)
	l.want("holder", []any{b.MAC, b.Contested, b.Generation}, []any{mac(macA), false, before + 1})

	// Another range that covers the address as well keeps it going.
	l = contested(t)
	wider := covered(0, 0)
	wider.Prefix = prefix("192.0.2.0/23")
	l.store.PutCoverage(wider)
	l.store.PutCoverage(covered(0, 200))
	l.tick(210)
	l.want("covered by another range", l.holder(ip1).Contested, true)
}

// Rule (already over): if three such sweeps have finished since, no contest starts and no
// event is sent. The interval is still recorded.
func TestAlreadyOverByThreeSweeps(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(61, ip1, macA))
	l.sweep(90, macA)
	l.sweep(120, macA)
	l.sweep(150, macA)
	ch := l.apply(arp(31, ip1, macB, receivedAt(200)))
	l.want("events", types(ch.Events), "new")
	l.want("contests", l.contests(ip1), "[[31-151, started at 61, vacant=false]]")
	b := l.holder(ip1)
	l.want("holder", []any{b.MAC, b.Contested, b.Generation}, []any{mac(macA), false, int64(1)})
}

// Rule (already over): the same goes if the binding has closed for absence, at the last
// sighting's own moment or later.
func TestAlreadyOverByAbsence(t *testing.T) {
	t.Parallel()
	for closed, want := range map[int]string{
		121: "[[31-121, started at 61, vacant=true]]",
		61:  "[[31-61, started at 61, vacant=true]]",
	} {
		l := newSwept(t)
		l.apply(arp(0, ip1, macA))
		l.apply(arp(61, ip1, macA))
		l.closeAbsent(ip1, closed)
		ch := l.apply(arp(31, ip1, macB, receivedAt(200)))
		l.want("events", types(ch.Events), "new")
		l.want("contests", l.contests(ip1), want)
		l.nobody("after the closure", ip1)
	}
}

// Rule (already over): and if a third MAC has taken the address.
func TestAlreadyOverByAThirdHost(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(61, ip1, macA))
	l.apply(arp(80, ip1, macC))
	ch := l.apply(arp(31, ip1, macB, receivedAt(200)))
	l.want("events", types(ch.Events), "new")
	l.want("contests", l.contests(ip1), "[[31-80, started at 61, vacant=false]]")
	b := l.holder(ip1)
	l.want("holder", []any{b.MAC, b.Contested, b.Generation}, []any{mac(macC), false, int64(2)})
}

// Rule: the sighting in the middle can't be inside an interval that's already recorded, ends
// included, so a host that has left can't start the same contest twice.
func TestADepartedHostCannotStartTheSameContestTwice(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA), arp(5, ip1, macB), arp(10, ip1, macA), arp(12, ip1, macB))
	// B leaves, and A sleeps through three quick sweeps.
	l.sweep(20)
	l.sweep(25)
	l.sweep(30)
	const over = "[[5-31, started at 10, vacant=true]]"
	l.want("contests", l.contests(ip1), over)
	l.apply(arp(45, ip1, macA)) // B at 12 is between A at 10 and this
	l.want("contests when A is back", l.contests(ip1), over)
	l.want("holder", l.holder(ip1).MAC, mac(macA))
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
}

// Rule: a sighting from at or before an absence closure opens no binding.
func TestASightingAtTheClosureOpensNothing(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 60)
	l.apply(arp(60, ip1, macB, receivedAt(70)))
	l.nobody("at the same moment", ip1)
	l.apply(arp(61, ip1, macB, receivedAt(70)))
	l.want("a moment later", l.holder(ip1).MAC, mac(macB))
}

// Rule: IP-only evidence from inside the interval stays on the address record for good. It
// joins no binding and starts no claim, whether it comes later or was waiting already.
func TestAnswersFromInsideAContest(t *testing.T) {
	t.Parallel()
	l := contested(t)
	l.apply(answer(70, ip1, noSource()))
	l.want("devices", len(l.store.AllDevices()), 2)
	l.want("record", l.record(ip1), "70")
	l.want("A isn't credited", l.device(macA).LastSeen, at(61))
	for _, minute := range []int{90, 120, 150} {
		l.sweep(minute, macA)
	}
	l.apply(answer(151, ip1, receivedAt(300))) // the very end counts
	l.apply(answer(152, ip1, receivedAt(300)))
	l.want("record after the contest", l.record(ip1), "70 151")

	// One that was waiting, as a pending claim.
	narrow, late := every(5*time.Minute), receivedAt(200)
	l = newSwept(t)
	l.apply(arp(0, ip1, macA, narrow), arp(40, ip1, macA, narrow))
	l.apply(answer(50, ip1))
	if l.store.Address(key(ip1)).Claim == nil {
		t.Fatal("the answer isn't a claim")
	}
	l.apply(arp(20, ip1, macB, narrow, late))
	l.want("contests", l.contests(ip1), "[[20-, started at 40, vacant=false]]")
	if l.store.Address(key(ip1)).Claim != nil {
		t.Error("an answer from inside the contest is still a claim")
	}
	l.want("events after a sweep", types(l.sweep(60, macA).Events), "")
	l.want("record", l.record(ip1), "50")
}

// A provisional device can't keep an address that hosts turn out to fight over: evidence
// without a MAC never decides who holds it.
func TestAContestDisplacesAProvisionalDevice(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(answer(100, ip1, noSource()))
	p := l.provisional(ip1).ID
	late := receivedAt(200)
	ch := l.apply(arp(10, ip1, macA, late), arp(20, ip1, macB, late), arp(30, ip1, macA, late))
	l.want("events", types(ch.Events), "new new retired ip_conflict")
	l.want("status", l.byID(p).Status, identity.StatusRetired) // nothing says it was one of them
	l.want("holder", l.holder(ip1).MAC, mac(macA))
}

// Whoever holds the address after a contest has done so since its end. When late sweeps show
// that it ended earlier, so does their binding, and so it still accepts what's seen after
// that.
func TestAContestTurnsOutToHaveEndedEarlier(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.PutCoverage(covered(0, 445))
	late := receivedAt(990)
	l.apply(arp(140, ip1, macA, late), arp(199, ip1, macB, late), arp(200, ip1, macA, late), arp(227, ip1, macB, late))
	l.apply(arp(415, ip1, macB, late))
	l.want("contests", l.contests(ip1), "[[199-445, started at 200, vacant=false]]")
	l.want("holder", []any{l.holder(ip1).MAC, l.holder(ip1).OpenedAt}, []any{mac(macB), at(445)})
	device := l.holder(ip1).Device

	late3 := []identity.Sweep{sweepOf(257), sweepOf(285), sweepOf(311)}
	l.batch(identity.Batch{Org: "org1", Now: at(1000), Sweeps: late3})
	l.want("contests after late sweeps", l.contests(ip1), "[[199-312, started at 200, vacant=true]]")
	l.want("holder after late sweeps", []any{l.holder(ip1).Device, l.holder(ip1).OpenedAt}, []any{device, at(415)}) // it was free in between
	generation := l.holder(ip1).Generation

	l.apply(arp(442, ip1, macB, late))
	l.want("the same binding", l.holder(ip1).Generation, generation)
}

// While a contest runs, its holder stays, even if evidence from before the contest's start as
// it was known arrives late and moves that start.
func TestAContestStartsEarlierThanThought(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	late := receivedAt(990)
	l.apply(arp(437, ip1, macA, late), arp(496, ip1, macB, late), arp(497, ip1, macA, late))
	b := l.holder(ip1)
	l.want("contests", l.contests(ip1), "[[496-, started at 497, vacant=false]]")
	l.apply(arp(438, ip1, macB, late))
	l.want("contests with an earlier start", l.contests(ip1), "[[438-, started at 497, vacant=false]]")
	l.want("holder", []any{l.holder(ip1).ID, l.holder(ip1).Generation}, []any{b.ID, b.Generation})
}

// A contest between two hosts can start while a third is the holder. It keeps the address,
// and seeing it again doesn't mean that it took the address since.
func TestAThirdHostHoldsAContestedAddress(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(94, ip1, macC))
	l.apply(arp(129, ip1, macA), arp(130, ip1, macB))
	l.apply(arp(130, ip1, macC))
	l.want("contests", l.contests(ip1), "[[129-, started at 130, vacant=false]]")
	b := l.holder(ip1)
	l.want("holder", b.MAC, mac(macB)) // the lower MAC of the two seen last
	l.apply(arp(158, ip1, macB), arp(190, ip1, macA))
	l.want("contests later", l.contests(ip1), "[[129-, started at 130, vacant=false]]")
	l.want("holder later", l.holder(ip1).ID, b.ID)
}

// Being seen during a contest isn't taking the address, whoever holds it by the time it's
// over, and however often its end is worked out again.
func TestWhoeverHeldAContestedAddressDidNotTakeIt(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.PutCoverage(covered(0, 460))
	late := receivedAt(990)
	l.apply(arp(63, ip1, macC2, late), arp(64, ip1, macB, late))
	l.apply(arp(122, ip1, macC2, late))
	l.apply(arp(295, ip1, macA, late))
	l.want("contests", l.contests(ip1), "[[64-460, started at 122, vacant=false]]")
	l.want("holder", l.holder(ip1).MAC, mac(macA))

	for _, tc := range []struct {
		sweeps []identity.Sweep
		want   string
	}{
		{[]identity.Sweep{sweepOf(309), sweepOf(335)}, "[[64-460, started at 122, vacant=true]]"},
		{[]identity.Sweep{sweepOf(426)}, "[[64-427, started at 122, vacant=true]]"},
	} {
		l.batch(identity.Batch{Org: "org1", Now: at(1000), Sweeps: tc.sweeps})
		l.want("contests after sweeps", l.contests(ip1), tc.want)
		l.nobody("after sweeps that missed everyone", ip1)
	}
}

// A provisional device that a contest displaced never had the address, so it doesn't keep
// the next host from getting it.
func TestADisplacedProvisionalDeviceLeavesTheAddressFree(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	late := receivedAt(990)
	l.apply(arp(16, ip1, macA, late), arp(104, ip1, macA, late), answer(476, ip1, noSource(), late))
	l.want("provisional", l.holder(ip1).Device, l.provisional(ip1).ID)
	l.apply(arp(17, ip1, macB, late))
	l.want("holder during the contest", l.holder(ip1).MAC, mac(macA))
	l.batch(identity.Batch{Org: "org1", Now: at(1000), Sweeps: []identity.Sweep{sweepOf(312), sweepOf(376), sweepOf(407)}})
	l.want("contests", l.contests(ip1), "[[17-408, started at 104, vacant=true]]")
	l.nobody("after the contest", ip1)
	l.apply(arp(439, ip1, macC, late))
	l.want("holder", l.holder(ip1).MAC, mac(macC))
}

// Late sightings can show a contest of hosts that have expired since. The gateway that has the address
// now was in between them, so it's one too.
func TestAContestOfExpiredHosts(t *testing.T) {
	t.Parallel()
	l := newLab(t, func(c *identity.Config) { c.Expiry = time.Hour })
	l.store.PutCoverage(covered(0, 0))
	late := receivedAt(1100)
	l.apply(arp(95, ip1, macB), arp(116, ip1, vrrp))
	l.expire(at(1000))
	l.apply(arp(147, ip1, macB, late))
	l.apply(arp(113, ip1, macA, late))
	l.want("contests", l.contests(ip1), "[[113-, started at 147, vacant=false]]")
	l.want("holder", []any{l.holder(ip1).MAC, l.holder(ip1).Contested}, []any{mac(vrrp), true})
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)

	l.apply(arp(150, ip1, macA, late))
	l.want("holder once a host is back", []any{l.holder(ip1).MAC, l.holder(ip1).Contested}, []any{mac(vrrp), true})
	l.want("ip_conflict events once a host is back", l.count(identity.EventIPConflict), 1)
}

// Rule: the MACs of one device count as one. When a newer sighting shows another MAC of the
// holder's device, the same binding stays open, and only its MAC changes. That doesn't
// trigger enrichment.
func TestOneDevicesMACsAreOneHolder(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
	if _, err := l.merge(l.device(macB).ID, l.device(macA).ID, 5); err != nil {
		t.Fatal(err)
	}
	before := l.holder(ip1)
	ch := l.apply(arp(30, ip1, macB))
	b := l.holder(ip1)
	l.want("binding", b.ID, before.ID)
	l.want("generation", b.Generation, before.Generation)
	l.want("MACs", []any{b.MAC, b.Earlier}, []any{mac(macB), []identity.MAC{mac(macA)}})
	l.want("events", types(ch.Events), "")
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest(nil))

	l.apply(arp(20, ip1, macA, receivedAt(40)))
	l.want("MAC after an older sighting", l.holder(ip1).MAC, mac(macB))
	l.apply(arp(60, ip1, macA), arp(90, ip1, macB))
	l.want("contests", l.contests(ip1), "[]")
}

// Known limit: a host with two NICs on one subnet looks contested until they're merged.
func TestLimitTwoNICsLookContestedUntilMerged(t *testing.T) {
	t.Parallel()
	l := contested(t)
	before := l.holder(ip1)
	if _, err := l.merge(l.device(macB).ID, l.device(macA).ID, 70); err != nil {
		t.Fatal(err)
	}
	l.tick(75)
	b := l.holder(ip1)
	l.want("contests", l.contests(ip1), "[]")
	l.want("binding", []any{b.ID, b.Contested, b.Generation}, []any{before.ID, false, before.Generation + 1})
	l.apply(arp(90, ip1, macB), arp(120, ip1, macA), arp(150, ip1, macB))
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
}

// An eye with a fast clock: a sweep's times are clamped the way its replies' are. Otherwise
// each sweep would seem to have begun after its own replies, and to have missed everyone.
func TestASweepByAFastClock(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	for minute := 0; minute <= 240; minute += 30 {
		received := at(minute + 1)
		w := sweepOf(minute + 60) // by the eye's clock
		w.ReceivedFrom, w.ReceivedUntil = received, received
		l.batch(identity.Batch{Org: "org1", Now: received, Sweeps: []identity.Sweep{w}, Observations: []identity.Observation{
			arp(minute+60, ip1, macA, receivedAt(minute+1)), arp(minute+60, ip1, macB, receivedAt(minute+1)),
		}})
	}
	l.want("contests", l.contests(ip1), "[[32-, started at 62, vacant=false]]")
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
}

// Known limit: a floating IP that fails over and back looks contested for three sweeps.
func TestLimitAFloatingIPLooksContested(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.sweep(0, macA)
	l.sweep(30, macB) // it fails over
	l.want("after failing over", l.contests(ip1), "[]")
	l.sweep(60, macA) // and back
	l.sweep(90, macA)
	l.sweep(120, macA)
	l.want("after two sweeps", l.holder(ip1).Contested, true)
	l.sweep(150, macA)
	l.want("after three", l.contests(ip1), "[[30-151, started at 60, vacant=false]]")
}

// Known limit: if the holder leaves while two others keep conflicting, it stays the holder
// until they stop.
func TestLimitTheHolderLeavesTwoOthersFighting(t *testing.T) {
	t.Parallel()
	l := contested(t)
	for minute := 90; minute <= 210; minute += 30 {
		l.sweep(minute, macB, macC)
	}
	l.want("holder", l.holder(ip1).MAC, mac(macA))
	for minute := 240; minute <= 300; minute += 30 {
		l.sweep(minute, macC)
	}
	l.want("contests", l.contests(ip1), "[[31-301, started at 61, vacant=false]]")
	l.want("holder in the end", l.holder(ip1).MAC, mac(macC))
}

// Known limit: IPv6 is left out, because hosts check for duplicates themselves.
func TestLimitIPv6IsNeverContested(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	wide := covered(0, 0)
	wide.Prefix = prefix("2001:db8::/64")
	l.store.PutCoverage(wide)
	for i, hw := range []string{macA, macB, macA, macB} {
		l.apply(saw(identity.MethodND, 30*i, v6a, hw))
	}
	l.want("contests", l.contests(v6a), "[]")
	l.want("holder", l.holder(v6a).MAC, mac(macB))
}

// Known limit: a record placed before a late sighting arrives isn't moved.
func TestLimitPlacedEvidenceStays(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(answer(20, ip1))
	l.apply(arp(10, ip1, macB, receivedAt(30)))
	l.want("holder", l.holder(ip1).MAC, mac(macB))
	l.want("A keeps the answer", l.device(macA).LastSeen, at(20))
	l.want("B doesn't get it", l.device(macB).LastSeen, at(10))
}

// Rule: forwarders of a gateway taking turns are never a handover, and an answer from a
// gateway's address creates no claim, even while no forwarder has been seen for long.
func TestGatewayForwardersTakeTurns(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	const forwarder1, forwarder2 = "00:07:b4:00:0a:01", "00:07:b4:00:0a:02"
	for i := range 6 {
		l.apply(arp(30*i, ip1, []string{forwarder1, forwarder2}[i%2]))
	}
	b := l.holder(ip1)
	l.want("binding", []any{b.MAC, b.Generation, b.OpenedAt}, []any{mac(forwarder2), int64(1), at(0)})
	l.want("contests", l.contests(ip1), "[]")
	l.want("devices", len(l.store.AllDevices()), 0)

	l.closeAbsent(ip1, 220)
	l.apply(answer(400, ip1, noSource()))
	l.want("devices after an answer", len(l.store.AllDevices()), 0)
}

// Rule: a virtual gateway takes part in contests like a host, each group as one. Broken in review: whoever
// answered for a gateway's address in turns with it only seemed to change its own address again and again.
func TestGatewaysAreContested(t *testing.T) {
	t.Parallel()
	const hsrp, other = "00:00:0c:07:ac:05", "00:00:5e:00:01:08"
	for name, tt := range map[string]struct {
		turns  [2]string
		about  string // the device that the event is about: the one with this MAC
		silent bool
	}{
		"a gateway and a host":            {turns: [2]string{vrrp, macA}, about: macA},
		"a host and a gateway":            {turns: [2]string{macA, vrrp}, about: macA},
		"gateways of two protocols":       {turns: [2]string{vrrp, hsrp}},
		"two groups":                      {turns: [2]string{vrrp, other}},
		"two hosts":                       {turns: [2]string{macA, macB}, about: macA},
		"two forwarders of the same GLBP": {turns: [2]string{"00:07:b4:00:0a:01", "00:07:b4:00:0a:02"}, silent: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newSwept(t)
			for i := range 30 {
				l.apply(arp(2*i, ip1, tt.turns[i%2]))
			}
			want := map[bool]int{false: 1}[tt.silent]
			l.want("ip_conflict events", l.count(identity.EventIPConflict), want)
			l.want("contested", l.holder(ip1).Contested, !tt.silent)
			l.want("changes of address", l.count(identity.EventIPChanged), 0)
			if n := len(l.store.AllBindings()); n > 4 {
				t.Errorf("there are %d bindings", n)
			}
			for _, ev := range l.events {
				if ev.Type != identity.EventIPConflict {
					continue
				}
				var id identity.DeviceID
				if tt.about != "" {
					id = l.device(tt.about).ID
				}
				l.want("who the event is about", ev.Device, id)
				l.want("the hosts", len(ev.Hosts), 2)
				for _, h := range ev.Hosts {
					_, gateway := identity.ParseVirtualGateway(h.MAC)
					l.want("whether a side has a device", h.Device == "", gateway)
				}
			}
		})
	}
}

// A router's address that goes from its own MAC to a VRRP group changes hands once.
func TestAnAddressBecomesAGateways(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	for i := range 10 {
		l.apply(arp(30*i, ip1, []string{macA, vrrp}[i/5]))
	}
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
	l.want("who had it", l.history(ip1), "0a[0-150] 07[150-]")
}

// Rule: snmp_neighbors rows are dropped with a reason, never by failing the batch.
func TestRouterCacheRowsAreDropped(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.apply(
		saw(identity.MethodSNMPNeighbors, 5, ip1, macA), arp(6, ip2, macB), saw(identity.MethodSNMPNeighbors, 7, ip3, vrrp),
	)
	l.want("dropped", ch.Dropped, []identity.Drop{
		{Index: 0, Reason: identity.DropRouterCache}, {Index: 2, Reason: identity.DropRouterCache},
	})
	l.want("devices", len(l.store.AllDevices()), 1)
	l.want("holder", l.holder(ip2).MAC, mac(macB))
	l.nobody("a router's cache row", ip1)
}

// Two hosts that were seen last in the same moment, before an outage that's longer than what's kept of the
// sightings. Nobody has come back when the contest ends, so whoever gets the address has it from then on, and
// not from when they were seen.
func TestTwoAtOnceBeforeALongOutage(t *testing.T) {
	t.Parallel()
	for _, forget := range []bool{false, true} {
		l := newLab(t, func(c *identity.Config) { c.Horizon = 6 * time.Hour })
		l.store.PutCoverage(covered(0, 690))
		l.apply(arp(0, ip1, macB))
		l.apply(arp(31, ip1, macA))
		l.apply(arp(61, ip1, macB))
		l.sweep(90, macA)
		l.batch(identity.Batch{Org: "org1", Now: at(120), Observations: []identity.Observation{arp(120, ip1, macA), arp(120, ip1, macB)}})
		if forget {
			l.store.ForgetSightings(at(690).Add(-6 * time.Hour))
		}
		back := sweepOf(690)
		back.FinishedAt = at(692)
		l.batch(identity.Batch{Org: "org1", Now: at(693), Sweeps: []identity.Sweep{back}})
		what := fmt.Sprintf("forgotten: %t", forget)
		l.want(what+": contests", l.contests(ip1), "[[31-690, started at 61, vacant=false]]")
		l.want(what+": who has it", l.holder(ip1).MAC, mac(macA))
		l.want(what+": since when", l.holder(ip1).OpenedAt, at(690))
	}
}
