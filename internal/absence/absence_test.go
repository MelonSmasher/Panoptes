package absence_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: two consecutive misses close a binding, with no confirmed-alive evidence since.
func TestTwoMissesCloseABinding(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodARPSweep, 0, ip2, macB))
	l.miss(arpSweep(0)) // the run that found them
	l.see(saw(identity.MethodARPSweep, 30, ip2, macB))
	l.miss(arpSweep(30))
	l.want("after one miss", l.binding(ip1), "open")
	l.see(saw(identity.MethodARPSweep, 60, ip2, macB))
	gone := l.miss(arpSweep(60))
	l.want("after two", l.binding(ip1), "closed at 61")
	l.want("the one that answers", l.binding(ip2), "open")
	l.want("decided", len(gone.Closed), 1)
	l.want("the device was heard an hour ago", l.status(l.device(macA)), "stale at 61")
}

// What each method can prove, one kind of run at a time. The binding was last confirmed
// alive at 0, by the methods in seen, and then twice there's a run that finds nobody.
func TestWhatCanMissABinding(t *testing.T) {
	t.Parallel()
	const open, closed = "open", "closed at 31"
	arp, sweep, refresh := identity.MethodARPSweep, identity.MethodIPSweep, identity.MethodARPRefresh
	for _, tc := range []struct {
		name  string
		seen  []identity.Method
		probe absence.Probe
		run   func(started int) absence.Run
		want  string
	}{
		{"an ARP sweep", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s) }, closed},
		{"an ARP sweep by another eye", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s, by("eye2")) }, closed},
		{"an ARP sweep that didn't finish", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s, failed("interface")) }, open},
		{"an excluded address", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s, skipping("192.0.2.0/30")) }, open},
		{"another range", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s, over("192.0.2.128/25")) }, open},
		{"another address space", []identity.Method{arp}, 0, func(s int) absence.Run { return arpSweep(s, inSpace("s2")) }, open},
		{"never confirmed alive", []identity.Method{identity.MethodARP, identity.MethodNeighborTable}, 0, func(s int) absence.Run { return arpSweep(s) }, open},
		{"a refresh that probed it", []identity.Method{arp}, 0, func(s int) absence.Run { return run(refresh, s, silent(ip1, macA)) }, closed},
		{"a refresh that didn't probe it", []identity.Method{arp}, 0, func(s int) absence.Run { return run(refresh, s, silent(ip2, macB)) }, open},
		{"a refresh that asked another MAC", []identity.Method{arp}, 0, func(s int) absence.Run { return run(refresh, s, silent(ip1, macB)) }, open},
		{"an IP sweep, after an ARP sweep only", []identity.Method{arp}, 0, func(s int) absence.Run { return run(sweep, s) }, open},
		{"an IP sweep, after ICMP", []identity.Method{arp, sweep}, absence.ProbeICMP, func(s int) absence.Run { return run(sweep, s) }, closed},
		{"an IP sweep, after a port that it tried", []identity.Method{arp, sweep}, 443, func(s int) absence.Run { return run(sweep, s, ports(22, 443)) }, closed},
		{"an IP sweep, after a port that it no longer tries", []identity.Method{arp, sweep}, 443, func(s int) absence.Run { return run(sweep, s, ports(22)) }, open},
		{"an IP sweep whose path check failed", []identity.Method{arp, sweep}, absence.ProbeICMP, func(s int) absence.Run { return run(sweep, s, failed("path")) }, open},
		{"a blanket responder, after a port", []identity.Method{arp, sweep}, 443, func(s int) absence.Run { return run(sweep, s, ports(443), blanket()) }, open},
		{"a blanket responder, after ICMP", []identity.Method{arp, sweep}, absence.ProbeICMP, func(s int) absence.Run { return run(sweep, s, blanket()) }, closed},
		{"an ARP sweep, after an IP sweep only", []identity.Method{sweep}, absence.ProbeICMP, func(s int) absence.Run { return arpSweep(s) }, closed},
	} {
		l := newLab(t)
		for _, m := range tc.seen {
			if m == sweep {
				l.answer(0, ip1, tc.probe)
			} else {
				l.see(saw(m, 0, ip1, macA))
			}
		}
		l.miss(tc.run(15), tc.run(30))
		l.want(tc.name, l.binding(ip1), tc.want)
	}
}

// Rule: a miss is a missing entry. An address that answered isn't missing, even if nobody could
// tell whose answer it was.
func TestAnUnclaimedAnswerIsNoMiss(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodNeighborTable, 0, ip1, macA))
	l.answer(0, ip1, absence.ProbeICMP)
	for _, minute := range []int{10, 20} {
		l.answers[key(ip1)] = absence.Answer{Addr: key(ip1), Probe: absence.ProbeICMP, At: at(minute)}
		l.miss(run(identity.MethodIPSweep, minute))
	}
	l.want("while it answers", l.binding(ip1), "open")
	l.miss(run(identity.MethodIPSweep, 30))
	l.want("after one miss", l.binding(ip1), "open")
	l.miss(run(identity.MethodIPSweep, 40))
	l.want("after two", l.binding(ip1), "closed at 41")
}

// Rule: network and broadcast addresses are never counted.
// Broken by judging each eye by itself: a router that knows who has the address can't be polled for
// hours, and meanwhile somebody goes on answering there.
func TestAnUnclaimedAnswerIsNoSilence(t *testing.T) {
	t.Parallel()
	for _, answers := range []bool{true, false} {
		l := newLab(t)
		l.see(saw(identity.MethodNeighborTable, 0, ip1, macA))
		l.answer(0, ip1, absence.ProbeICMP)
		for m := 30; m <= 300; m += 30 {
			if answers {
				l.answers[key(ip1)] = absence.Answer{Addr: key(ip1), Probe: 8080, At: at(m)}
			}
			l.miss(run(identity.MethodIPSweep, m))
			l.tick(m + 5)
		}
		l.want("binding", l.binding(ip1) == "open", answers)
	}

	// It doesn't matter who used to look there, and how.
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	l.posts = []absence.Post{away("eye1", 10), {Reporter: "eye2", Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Swept: true}}
	l.watches = append(l.watches, absence.Watch{Reporter: "eye2", From: at(0)})
	for m := 30; m <= 300; m += 30 {
		l.answers[key(ip1)] = absence.Answer{Addr: key(ip1), Probe: absence.ProbeICMP, At: at(m)}
		l.miss(run(identity.MethodIPSweep, m, by("eye2")))
		l.tick(m + 5)
	}
	l.want("binding, when another eye gets the answers", l.binding(ip1), "open")
}

func TestNetworkAndBroadcastAddressesAreNeverMissed(t *testing.T) {
	t.Parallel()
	for prefix, want := range map[string]string{
		"192.0.2.0/30": "open", "192.0.2.2/31": "closed at 31", "192.0.2.3/32": "closed at 31", "192.0.2.0/24": "closed at 31",
	} {
		l := newLab(t)
		l.see(saw(identity.MethodARPSweep, 0, "192.0.2.3", macA)) // the /30's broadcast address
		l.miss(arpSweep(15, over(prefix)), arpSweep(30, over(prefix)))
		l.want(prefix, l.binding("192.0.2.3"), want)
	}
}

// Rule: only confirmed-alive evidence resets the count. Evidence that only observes a
// binding never does.
func TestOnlyADirectAnswerResetsTheCount(t *testing.T) {
	t.Parallel()
	for method, want := range map[identity.Method]string{
		identity.MethodARPSweep:      "open",
		identity.MethodARPRefresh:    "open",
		identity.MethodNeighborTable: "closed at 61",
		identity.MethodARP:           "closed at 61",
	} {
		l := newLab(t)
		l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
		l.miss(arpSweep(30))
		l.see(saw(method, 45, ip1, macA))
		l.miss(arpSweep(60))
		l.want(string(method), l.binding(ip1), want)
	}
}

// A binding can't have ended before it was last observed, if only in a cache.
func TestAClosureIsNotBeforeTheLastObservation(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	l.miss(arpSweep(30))
	l.see(saw(identity.MethodNeighborTable, 70, ip1, macA))
	l.miss(arpSweep(60)) // it was held up
	l.want("binding", l.binding(ip1), "closed at 70")
}

// Rule: a snapshot that has been superseded by newer confirmed-alive evidence can't produce a
// miss. That goes for evidence from while it ran, and evidence that arrives first.
func TestASupersededRunMissesNothing(t *testing.T) {
	t.Parallel()
	for name, minute := range map[string]int{"while it ran": 61, "at its very start": 60, "after it": 65} {
		l := newLab(t)
		l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
		l.miss(arpSweep(30))
		l.see(saw(identity.MethodARPRefresh, minute, ip1, macA))
		l.miss(arpSweep(60))
		l.want(name, l.binding(ip1), "open")
		l.miss(arpSweep(90))
		l.want(name+": and one more miss", l.binding(ip1), "open")
		l.miss(arpSweep(120))
		l.want(name+": and another", l.binding(ip1), "closed at 121")
	}
}

// Rule: misses are counted over comparable runs. Two looks at the same moment aren't two
// misses in a row.
func TestMissesOfDifferentKindsDoNotAddUp(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]absence.Run{
		"another method": run(identity.MethodARPRefresh, 32, silent(ip1, macA)),
		"another eye":    arpSweep(32, by("eye2")),
		"another range":  arpSweep(32, func(r *absence.Run) { r.Range = "range2" }),
	} {
		l := newLab(t)
		l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
		l.miss(arpSweep(30), second)
		l.want(name, l.binding(ip1), "open")
		l.miss(arpSweep(60))
		l.want(name+", and then a second of the first kind", l.binding(ip1), "closed at 61")
	}
}

// Rule: only successful runs count. A failed one in between is no coverage: neither a miss,
// nor a reason to start over.
func TestAFailedRunInBetween(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	l.miss(arpSweep(30), arpSweep(60, failed("guard")), arpSweep(90, failed("guard")))
	l.want("after one miss and two failures", l.binding(ip1), "open")
	l.miss(arpSweep(120))
	l.want("after the next one", l.binding(ip1), "closed at 121")
}

// Rule: an eye outage is no coverage. Nothing closes while it lasts, whatever the timer does.
func TestAnOutageClosesNothing(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.watches[0].Until = at(35)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodND, 0, v6a, macA))
	l.miss(arpSweep(30))
	for minute := 60; minute < 6000; minute += 500 {
		l.tick(minute)
	}
	l.want("binding", l.binding(ip1)+", "+l.binding(v6a), "open, open")
	l.want("device", l.status(l.device(macA)), "active")
}

// Rule: gap markers are no coverage. A miss before one doesn't count together with one after
// it, because the evidence that was lost may have been an answer. Another eye's gap says
// nothing about this one.
func TestAGapSeparatesMisses(t *testing.T) {
	t.Parallel()
	for reporter, want := range map[string]string{"eye1": "open", "eye2": "closed at 61"} {
		l := newLab(t)
		l.gaps = []absence.Gap{{Reporter: reporter, From: at(40), Until: at(45)}}
		l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
		l.miss(arpSweep(30), arpSweep(60))
		l.want(reporter, l.binding(ip1), want)
		l.miss(arpSweep(90))
		l.want(reporter+", after two more", l.binding(ip1) != "open", true)
	}
}

// Rule: misses are counted per generation. A change of the address's owner starts over.
func TestANewOwnerStartsOver(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	l.miss(arpSweep(30))
	l.see(saw(identity.MethodARPSweep, 40, ip1, macB))
	l.miss(arpSweep(60))
	l.want("after one miss each", l.binding(ip1), "open")
	l.miss(arpSweep(90))
	l.want("after two", l.binding(ip1), "closed at 91")
}

// A host came back for a few minutes between two sweeps, a router learned that,
// and went on listing it. Nothing had confirmed that it was there, so nothing could miss it.
func TestAHostThatOnlyACacheKnows(t *testing.T) {
	t.Parallel()
	listed := func(minute int) identity.Observation {
		o := saw(identity.MethodNeighborTable, minute, ip1, macA)
		o.Reporter = "eye3"
		return o
	}
	for _, tt := range []struct {
		name   string
		before []identity.Observation
		run    func(started int) absence.Run
		want   string
	}{
		{"an eye has found it before", []identity.Observation{saw(identity.MethodARPSweep, 0, ip2, macA)}, func(s int) absence.Run { return arpSweep(s) }, "closed at 121"},
		{"another eye sweeps", []identity.Observation{saw(identity.MethodARPSweep, 0, ip2, macA)}, func(s int) absence.Run { return arpSweep(s, by("eye2")) }, "open"},
		{"it was only overheard", []identity.Observation{saw(identity.MethodMDNS, 0, "", macA)}, func(s int) absence.Run { return arpSweep(s) }, "open"},
		{"nobody else has ever seen it", nil, func(s int) absence.Run { return arpSweep(s) }, "open"},
		{"only an IP sweep", []identity.Observation{saw(identity.MethodARPSweep, 0, ip2, macA)}, func(s int) absence.Run { return run(identity.MethodIPSweep, s) }, "open"},
	} {
		l := newLab(t)
		l.watches = append(l.watches, absence.Watch{Reporter: "eye3", From: at(0)})
		if len(tt.before) > 0 {
			l.see(tt.before...)
		}
		l.see(listed(70))
		l.miss(tt.run(60), tt.run(90)) // one from before it was there
		l.want(tt.name+", after one miss", l.binding(ip1), "open")
		l.see(listed(119))
		l.miss(tt.run(120))
		l.want(tt.name, l.binding(ip1), tt.want)
	}
}

// What a host answers for that also does it for others isn't written down as its own. So a sweep finds the host
// everywhere, but never says where, and that's no reason to think that it isn't there.
func TestAHostThatAnswersForOthers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		others map[absence.Speaker]bool
		want   string
	}{
		{"any host", nil, "closed at 91"},
		{"one that answers for others", map[absence.Speaker]bool{{Space: "s1", MAC: mac(macA)}: true}, "open"},
		{"one that does so elsewhere", map[absence.Speaker]bool{{Space: "s2", MAC: mac(macA)}: true}, "closed at 91"},
		{"another one", map[absence.Speaker]bool{{Space: "s1", MAC: mac(macB)}: true}, "closed at 91"},
	} {
		l := newLab(t)
		l.others = tt.others
		l.see(saw(identity.MethodARPSweep, 0, ip2, macA), saw(identity.MethodARP, 50, ip1, macA))
		l.miss(arpSweep(60), arpSweep(90))
		l.want(tt.name, l.binding(ip1), tt.want)
	}
}

// An eye that goes on saying that a host is gone, while another one sees it, is only believed once. After
// that, the host stays until the other eye doesn't see it any more either.
func TestWhoseSilenceItIs(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.watches = append(l.watches, absence.Watch{Reporter: "eye2", From: at(0)})
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	closed := func(gone identity.Absence) []string {
		var out []string
		for _, c := range gone.Closed {
			out = append(out, c.Silent[0].By)
		}
		return out
	}
	l.miss(arpSweep(5, by("eye2")))
	l.want("whose sweeps missed it", closed(l.miss(arpSweep(10, by("eye2")))), []string{"eye2"})
	l.want("the first time", l.binding(ip1), "closed at 11")
	last := 0
	for m := 20; m <= 300; m += 20 {
		l.see(saw(identity.MethodARPSweep, m, ip1, macA))
		for _, x := range []int{5, 10, 15} {
			if _, err := l.decide(at(m+x+1), arpSweep(m+x, by("eye2"))); err != nil {
				t.Fatal(err)
			}
		}
		l.want(fmt.Sprintf("while the other eye sees it, at %d", m), l.binding(ip1), "open")
		last = m
	}
	l.want("bindings", len(l.AllBindings()), 2)
	l.want("device", l.status(l.device(macA)), "active")
	for _, x := range []int{30, 60} {
		if _, err := l.decide(at(last+x+1), arpSweep(last+x)); err != nil {
			t.Fatal(err)
		}
	}
	l.want("when nobody sees it any more", l.binding(ip1), fmt.Sprintf("closed at %d", last+61))
}

// Runs from before a generation began don't count towards it, even if they began after the
// binding was last confirmed alive.
func TestMissesFromBeforeTheGeneration(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	b, _ := l.Holder(key(ip1))
	b.GenerationAt = at(45)
	l.PutBinding(b)
	l.miss(arpSweep(30), arpSweep(60))
	l.want("after a miss before and one after", l.binding(ip1), "open")
	l.miss(arpSweep(75))
	l.want("after two", l.binding(ip1), "closed at 76")
}

// One late run is only one miss, however long after the last one it comes.
func TestOneMissIsNeverEnough(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
	l.miss(arpSweep(0), arpSweep(500))
	l.tick(900)
	l.want("binding", l.binding(ip1), "open")
}

// Rule: absence never closes a contested address.
func TestAContestedAddressStaysOpen(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodARPSweep, 5, ip1, macB), saw(identity.MethodARPSweep, 10, ip1, macA))
	b, _ := l.Holder(key(ip1))
	l.want("contested", b.Contested, true)
	l.miss(arpSweep(30), arpSweep(60), arpSweep(90))
	l.tick(500)
	l.want("binding", l.binding(ip1), "open")
}

// Late runs count as if they had arrived in time.
func TestRunsInAnyOrder(t *testing.T) {
	t.Parallel()
	for _, order := range [][]int{{30, 60, 90}, {90, 60, 30}, {60, 30, 90}, {90, 30, 60}} {
		l := newLab(t)
		l.see(saw(identity.MethodARPSweep, 0, ip1, macA))
		var runs []absence.Run
		for _, m := range order {
			runs = append(runs, arpSweep(m))
		}
		l.decided(at(200), runs...)
		l.want("binding", l.binding(ip1), "closed at 61")
	}
}

// Rule: a binding that no absence-capable method ever confirmed closes when nothing has
// observed it for the freshness interval, while its collectors were listening.
func TestFreshness(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodND, 0, v6a, macA))
	l.tick(59)
	l.want("just before", l.binding(v6a), "open")
	l.tick(200)
	l.want("after", l.binding(v6a), "closed at 60")
	l.want("device", l.status(l.device(macA)), "stale at 60")
}

// Rule: a collector that isn't listening is no coverage. Time counts again from when it is.
func TestFreshnessCountsListeningTimeOnly(t *testing.T) {
	t.Parallel()
	watch := func(reporter string, m identity.Method, from, until int) absence.Watch {
		w := absence.Watch{Reporter: reporter, Method: m, From: at(from)}
		if until > 0 {
			w.Until = at(until)
		}
		return w
	}
	in := func(prefix string, w absence.Watch) absence.Watch {
		w.Prefix = netip.MustParsePrefix(prefix)
		return w
	}
	nd, dhcp := identity.MethodND, identity.MethodDHCPv6
	for _, tc := range []struct {
		name    string
		watches []absence.Watch
		gaps    []absence.Gap
		want    string
	}{
		{"nobody listens", nil, nil, "open"},
		{"another eye listens", []absence.Watch{watch("eye2", "", 0, 0)}, nil, "open"},
		{"an outage", []absence.Watch{watch("eye1", "", 0, 20), watch("eye1", "", 100, 0)}, nil, "closed at 140"},
		{"it never came back", []absence.Watch{watch("eye1", "", 0, 59)}, nil, "open"},
		{"a gap", []absence.Watch{watch("eye1", "", 0, 0)}, []absence.Gap{{Reporter: "eye1", From: at(10), Until: at(30)}}, "closed at 90"},
		{"another eye's gap", []absence.Watch{watch("eye1", "", 0, 0)}, []absence.Gap{{Reporter: "eye2", From: at(10), Until: at(30)}}, "closed at 60"},
		{"a gap in what was overheard", []absence.Watch{watch("eye1", "", 0, 0)}, []absence.Gap{{Reporter: "eye1", From: at(10), Until: at(30), Overheard: true}}, "closed at 90"},
		{"both collectors", []absence.Watch{watch("eye1", nd, 0, 0), watch("eye1", dhcp, 0, 0)}, nil, "closed at 60"},
		{"one of the collectors is off", []absence.Watch{watch("eye1", nd, 0, 0)}, nil, "open"},
		{"they take turns", []absence.Watch{watch("eye1", nd, 0, 200), watch("eye1", dhcp, 150, 0)}, nil, "open"},
		{"they overlap", []absence.Watch{watch("eye1", nd, 0, 210), watch("eye1", dhcp, 150, 0)}, nil, "closed at 210"},
		{"only here", []absence.Watch{in("2001:db8::/64", watch("eye1", "", 0, 0))}, nil, "closed at 60"},
		{"only elsewhere", []absence.Watch{in("2001:db8:1::/64", watch("eye1", "", 0, 0))}, nil, "open"},
		{"another range fails for a while", []absence.Watch{watch("eye1", "", 0, 20), in("2001:db8::/64", watch("eye1", "", 20, 40)), watch("eye1", "", 40, 0)}, nil, "closed at 60"},
		{"this one fails for a while", []absence.Watch{watch("eye1", "", 0, 20), in("2001:db8:1::/64", watch("eye1", "", 20, 40)), watch("eye1", "", 40, 0)}, nil, "closed at 80"},
	} {
		l := newLab(t)
		l.watches, l.gaps = tc.watches, tc.gaps
		l.see(saw(nd, 0, v6a, macA), saw(dhcp, 0, v6a, macA))
		l.tick(300)
		l.want(tc.name, l.binding(v6a), tc.want)
	}
}

// Rule: a device is only given up if somebody listened wherever it was.
func TestADeviceInTwoPlaces(t *testing.T) {
	t.Parallel()
	const elsewhere = "198.51.100.1"
	for _, tc := range []struct {
		name     string
		prefixes []string
		want     string
	}{
		{"in both", []string{"192.0.2.0/24", "198.51.100.0/24"}, "stale at 60"},
		{"in one", []string{"192.0.2.0/24"}, "active"},
		{"in neither", []string{"203.0.113.0/24"}, "active"},
	} {
		l := newLab(t)
		l.watches = nil
		for _, p := range tc.prefixes {
			l.watches = append(l.watches, absence.Watch{Reporter: "eye1", Prefix: netip.MustParsePrefix(p), From: t0})
		}
		l.see(saw(identity.MethodARP, 0, ip1, macA), saw(identity.MethodARP, 0, elsewhere, macA))
		l.tick(300)
		l.want(tc.name, l.status(l.device(macA)), tc.want)
	}
}

// Its collectors are those that reported it lately, not every one that ever did.
func TestACollectorOfLongAgoDoesNotCount(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	roamed := saw(identity.MethodND, 0, v6a, macA)
	roamed.Reporter = "eye2" // it's been off ever since
	l.see(roamed, saw(identity.MethodND, 30, v6a, macA), saw(identity.MethodND, 90, v6a, macA))
	l.tick(300)
	l.want("binding", l.binding(v6a), "closed at 150")
}

// Something that's only looked at every few hours isn't given up between two looks.
func TestFreshnessOfASlowCollector(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	o := saw(identity.MethodIPv6Probe, 0, v6a, macA)
	o.Interval = 4 * time.Hour
	l.see(o)
	l.tick(479)
	l.want("just before", l.binding(v6a), "open")
	l.tick(480)
	l.want("after two intervals", l.binding(v6a), "closed at 480")
}

// If the port that an address answered on isn't tried any more, no run can miss it. Then
// the freshness rule closes it, over the time that sweeps covered.
func TestFreshnessAfterItsProbeIsDropped(t *testing.T) {
	t.Parallel()
	ipSweep := func(started int, opts ...option) absence.Run {
		return run(identity.MethodIPSweep, started, append([]option{ports(22)}, opts...)...)
	}
	l := newLab(t)
	l.answer(0, ip1, 8080)
	l.miss(ipSweep(0), ipSweep(30), ipSweep(60))
	l.want("half an hour after the first run without an answer", l.binding(ip1), "open")
	l.miss(ipSweep(90))
	l.want("an hour after it", l.binding(ip1), "closed at 90")

	// Failed path checks are no coverage, however healthy the eye is.
	l = newLab(t)
	l.answer(0, ip1, 8080)
	l.miss(ipSweep(0))
	for started := 30; started < 300; started += 30 {
		l.miss(ipSweep(started, failed("path")))
	}
	l.tick(330)
	l.want("while the path is down", l.binding(ip1), "open")
	l.miss(ipSweep(330), ipSweep(360))
	l.want("half an hour after it's back", l.binding(ip1), "open")
	l.miss(ipSweep(390))
	l.want("an hour after it's back", l.binding(ip1), "closed at 390")

	// And without any runs there's no coverage either: the range may be gone.
	l = newLab(t)
	l.answer(0, ip1, 8080)
	l.miss(ipSweep(0))
	l.tick(5000)
	l.want("nothing sweeps it any more", l.binding(ip1), "open")
}

// Rule: a device goes stale when none of its bindings is open, and no MAC-level evidence has
// arrived within the freshness interval.
func TestStaleDevices(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodND, 40, v6a, macA))
	l.miss(arpSweep(30), arpSweep(60))
	l.want("IPv4", l.binding(ip1), "closed at 61")
	l.want("with an IPv6 address left", l.status(l.device(macA)), "active")
	l.see(saw(identity.MethodMDNS, 90, "", macA))
	l.tick(110)
	l.want("IPv6", l.binding(v6a), "closed at 100")
	l.want("heard since, without an address", l.status(l.device(macA)), "active")
	l.tick(149)
	l.want("just before", l.status(l.device(macA)), "active")
	l.tick(150)
	l.want("after an hour", l.status(l.device(macA)), "stale at 150")
	l.want("events", l.events[len(l.events)-1], identity.Event{
		Type: identity.EventStale, Device: l.device(macA).ID, At: at(150), LastSeen: at(90),
	})
}

// A device that never had an address goes by its MAC alone. If a switch reports it, it's the
// switch's tables that have to be watched.
func TestStaleWithoutAnAddress(t *testing.T) {
	t.Parallel()
	for watched, want := range map[bool]string{true: "stale at 60", false: "active"} {
		l := newLab(t)
		o := saw(identity.MethodSNMPFDB, 0, "", macA)
		o.Reporter = "switch1"
		l.see(o)
		if watched {
			l.watches = append(l.watches, absence.Watch{Reporter: "switch1", Method: identity.MethodSNMPFDB, Space: "s1", From: t0})
		}
		l.tick(200)
		l.want("status", l.status(l.device(macA)), want)
	}
}

// Rule: an outage or a gap is no coverage for a device either.
func TestAnOutageMakesNoDeviceStale(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.watches[0].Until = at(62)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodMDNS, 50, "", macA))
	l.miss(arpSweep(30), arpSweep(60))
	l.want("binding", l.binding(ip1), "closed at 61")
	l.tick(3000)
	l.want("during the outage", l.status(l.device(macA)), "active")
	l.watches = append(l.watches, absence.Watch{Reporter: "eye1", From: at(3000)})
	l.tick(3100)
	l.want("48 minutes of silence in all, after 12 before", l.status(l.device(macA)), "stale at 3048")
}

// A provisional device is nothing but its address, so it goes with it.
func TestAProvisionalDeviceGoesWithItsAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.answer(0, ip1, absence.ProbeICMP)
	l.miss(run(identity.MethodIPSweep, 30), run(identity.MethodIPSweep, 45))
	l.want("binding", l.binding(ip1), "closed at 46")
	l.want("device", l.status(l.AllDevices()[0]), "stale at 46")
}

// Infrastructure devices have a poller to say whether they're there.
func TestInfrastructureNeverGoesStale(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.PutDevice(identity.Device{
		ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive, FirstSeen: t0, LastSeen: t0,
	})
	l.want("decided", l.tick(5000).Stale, []identity.Staleness(nil))
}

// An eye with a fast clock: a run's times are clamped the way its rows are. Otherwise each
// run would seem to have begun after its own answers.
func TestAFastClockMissesNobody(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	for minute := 0; minute <= 180; minute += 30 {
		o := saw(identity.MethodARPSweep, minute+60, ip1, macA)
		o.ReceivedAt = at(minute + 1)
		l.see(o)
		r := arpSweep(minute + 60)
		r.ReceivedFrom, r.ReceivedUntil = at(minute+1), at(minute+1)
		r = l.rules.Record(r, at(minute+1))
		l.want("recorded", []time.Time{r.StartedAt, r.FinishedAt, r.ReceivedFrom}, []time.Time{at(minute + 2), at(minute + 2), {}})
		l.decided(at(minute+1), r)
	}
	l.want("binding", l.binding(ip1), "open")
}

// The same goes for a gap that it reports. In the future, it would explain nothing.
func TestAGapByAFastClock(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodND, 0, v6a, macA))
	l.miss(arpSweep(30))
	g := l.rules.RecordGap(absence.Gap{Reporter: "eye1", From: at(130), Until: at(135)}, at(44))
	l.want("recorded", g, absence.Gap{Reporter: "eye1", From: at(45), Until: at(45)})
	l.gaps = []absence.Gap{g}
	l.miss(arpSweep(60))
	l.tick(104)
	l.want("bindings", l.binding(ip1)+", "+l.binding(v6a), "open, open")
	l.tick(105)
	l.want("an hour after the gap", l.binding(v6a), "closed at 105")
}

// Rule: coverage is when a range was last swept completely, and whether the last sweep of it
// succeeded.
func TestCoverage(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	runs := []absence.Run{
		arpSweep(0), arpSweep(30), arpSweep(60, failed("interface")),
		run(identity.MethodARPRefresh, 65), arpSweep(70, inSpace("s2")),
	}
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}, {2, 0, 2, 1, 3, 4, 1}} {
		c := absence.Coverage{Space: "s1", Range: "range1"}
		for _, i := range order {
			c = c.Add(runs[i])
		}
		l.want("coverage", c, absence.Coverage{
			Space: "s1", Range: "range1", CompleteAt: at(31), LastRun: runs[2].ID, LastAt: at(61), Reason: "interface",
		})
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	if _, err := absence.New(absence.Config{Freshness: -1}); err == nil {
		t.Error("a negative freshness interval was accepted")
	}
}

// unwatchedAt is how a binding and its device end if nobody is left to look.
const unwatchedAt = "closed at %d, unwatched; stale at %d"

func (l *lab) fate(ip, hw string) string {
	l.Helper()
	return l.binding(ip) + "; " + l.status(l.device(hw))
}

// Rule: when the only eye that saw something is revoked, it ends after the freshness interval, for
// a reason of its own. The same goes for an eye that hasn't been heard for longer than its outbox
// keeps anything, which its post says in the same way.
func TestNobodyWatchesAnyMore(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.posts = []absence.Post{post("eye1", 0, 0)}
	l.watches[0].Until = at(20)
	l.see(saw(identity.MethodARPSweep, 15, ip1, macA), saw(identity.MethodND, 16, v6a, macA))
	l.tick(3000)
	l.want("during an outage, however long", l.fate(ip1, macA), "open; active")

	l.posts = []absence.Post{post("eye1", 0, 5000), away("eye1", 5000)}
	l.tick(5059)
	l.want("just before", l.fate(ip1, macA), "open; active")
	l.tick(5060)
	l.want("after an hour", l.fate(ip1, macA), fmt.Sprintf(unwatchedAt, 5060, 5060))
	l.want("IPv6", l.binding(v6a), "closed at 5060, unwatched")
	l.want("who saw it last", l.unwatched(l.device(macA)), []string{"eye1"})

	// If anybody sees it after all, that's that.
	back := saw(identity.MethodARPSweep, 6000, ip1, macA)
	back.Reporter = "eye2"
	l.see(back)
	l.want("seen again", l.fate(ip1, macA), "open; active")
}

// Rule: an eye that isn't assigned to a network any more has stopped looking there, although it's
// well and looks elsewhere. That isn't the same as looking and finding nobody.
func TestAnEyeThatIsAssignedElsewhere(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	elsewhere := post("eye1", 0, 0)
	elsewhere.Prefix = netip.MustParsePrefix("198.51.100.0/24")
	l.posts = []absence.Post{post("eye1", 0, 100), elsewhere}
	l.see(saw(identity.MethodARP, 95, ip1, macA), saw(identity.MethodARP, 95, "198.51.100.7", macB))
	l.tick(159)
	l.want("just before", l.fate(ip1, macA), "open; active")
	l.tick(160)
	l.want("where it was", l.fate(ip1, macA), fmt.Sprintf(unwatchedAt, 160, 160))
	l.want("where it still is", l.fate("198.51.100.7", macB), "closed at 155; stale at 155")
}

// Rule: a binding that another eye has seen too follows that eye alone. Neither the outage of one
// nor its end holds it up, or ends it.
func TestEachEyeIsJudgedByItself(t *testing.T) {
	t.Parallel()
	watch := func(eye string, until int) absence.Watch {
		w := absence.Watch{Reporter: eye, From: at(0)}
		if until > 0 {
			w.Until = at(until)
		}
		return w
	}
	for _, tc := range []struct {
		name    string
		watches []absence.Watch
		gaps    []absence.Gap
		posts   []absence.Post
		want    string
	}{
		{"both listen", []absence.Watch{watch("eye1", 0), watch("eye2", 0)}, nil, nil, "closed at 65; stale at 65"},
		{"one is out", []absence.Watch{watch("eye1", 10), watch("eye2", 0)}, nil, nil, "closed at 65; stale at 65"},
		{"one lost evidence", []absence.Watch{watch("eye1", 0), watch("eye2", 0)}, []absence.Gap{{Reporter: "eye1", From: at(5), Until: at(290)}}, nil, "closed at 65; stale at 65"},
		{"both are out", []absence.Watch{watch("eye1", 10), watch("eye2", 10)}, nil, nil, "open; active"},
		{"one was revoked, the other is out", []absence.Watch{watch("eye1", 10), watch("eye2", 10)}, nil, []absence.Post{away("eye1", 10), post("eye2", 0, 0)}, "open; active"},
		{"both were revoked", []absence.Watch{watch("eye1", 10), watch("eye2", 20)}, nil, []absence.Post{away("eye1", 10), away("eye2", 20)}, "closed at 80, unwatched; stale at 80"},
	} {
		l := newLab(t)
		l.watches, l.gaps, l.posts = tc.watches, tc.gaps, tc.posts
		other := saw(identity.MethodARP, 3, ip1, macA)
		other.Reporter = "eye2"
		l.see(saw(identity.MethodARP, 5, ip1, macA), other)
		l.tick(300)
		l.want(tc.name, l.fate(ip1, macA), tc.want)
	}
}

// Rule: that goes for an eye that is to look there too, even if it hasn't seen it yet. It gets the
// time that it takes: one that sweeps every six hours isn't asked after one.
func TestSomebodyElseTakesOver(t *testing.T) {
	t.Parallel()
	second := post("eye2", 0, 0)
	second.Swept, second.Every = true, 6*time.Hour
	begin := func() *lab {
		l := newLab(t)
		l.posts = []absence.Post{away("eye1", 100), second}
		l.watches = append(l.watches, absence.Watch{Reporter: "eye2", From: at(0)})
		l.see(saw(identity.MethodARP, 95, ip1, macA))
		l.tick(400)
		l.want("before anybody has looked", l.fate(ip1, macA), "open; active")
		return l
	}
	l := begin()
	l.miss(arpSweep(450, by("eye2")))
	l.tick(700)
	l.want("after one sweep", l.fate(ip1, macA), "open; active")
	l.miss(arpSweep(810, by("eye2")))
	l.tick(900)
	l.want("after two, six hours apart", l.fate(ip1, macA), "open; active")
	l.miss(arpSweep(1170, by("eye2")))
	l.tick(1200)
	l.want("after two whole intervals", l.fate(ip1, macA), "closed at 1170; stale at 1170")
}

// If the sweeps of the one who takes over leave the address out, they'd never show anything. Then
// it's enough that it listens there.
func TestAnAddressThatTheOtherEyeLeavesOut(t *testing.T) {
	t.Parallel()
	for prefix, want := range map[string]string{"192.0.2.0/30": "closed at 160; stale at 160", "192.0.2.128/25": "open; active"} {
		l := newLab(t)
		second := post("eye2", 0, 0)
		second.Swept = true
		l.posts = []absence.Post{away("eye1", 100), second}
		l.watches = append(l.watches, absence.Watch{Reporter: "eye2", From: at(0)})
		l.see(saw(identity.MethodARP, 95, ip1, macA))
		l.miss(arpSweep(110, by("eye2"), skipping(prefix)))
		l.tick(300)
		l.want("left out: "+prefix, l.fate(ip1, macA), want)
	}
}

// A switch forgets a quiet host long before it's gone. That ends nothing that an eye saw which
// can't be heard at the moment.
func TestWhatASwitchForgets(t *testing.T) {
	t.Parallel()
	for _, seen := range []bool{true, false} {
		l := newLab(t)
		l.watches = []absence.Watch{{Reporter: "eye1", From: at(0), Until: at(15)}, {Reporter: "switch1", From: at(0)}}
		o := saw(identity.MethodSNMPFDB, 12, "", macA)
		o.Reporter = "switch1"
		l.see(o)
		want := "stale at 72"
		if seen {
			l.see(saw(identity.MethodMDNS, 10, "", macA))
			want = "active"
		}
		l.tick(300)
		l.want("status", l.status(l.device(macA)), want)

		// Once the eye is gone for good, the switch is all there is.
		if seen {
			l.posts = []absence.Post{away("eye1", 400)}
			l.tick(460)
			l.want("status without the eye", l.status(l.device(macA)), "stale at 460")
			l.want("who didn't look", l.unwatched(l.device(macA)), []string(nil))
		}
	}
}

// Without anybody to say who is to look where, everything is held as before.
func TestWithoutPosts(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.watches[0].Until = at(20)
	l.see(saw(identity.MethodARPSweep, 15, ip1, macA))
	l.tick(50000)
	l.want("fate", l.fate(ip1, macA), "open; active")
}
