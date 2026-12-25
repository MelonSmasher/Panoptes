package identity_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: an IP sweep's answer joins the MAC bound to that IP, if that binding was observed
// within a freshness window around the answer.
// Rule: one eye IP-sweeping a range that another eye is attached to sees the same device.
func TestAnswerJoinsARecentBinding(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA, by("attached-eye")))
	ch := l.apply(answer(25, ip1, by("routed-eye")))
	l.want("events", types(ch.Events), "")
	b := l.holder(ip1)
	l.want("binding observed and alive", []time.Time{b.LastObserved, b.LastConfirmedAlive}, []time.Time{at(25), at(25)})
	l.want("binding last seen with its MAC", b.LastBound, at(0))
	l.want("device last seen", l.device(macA).LastSeen, at(25))
	l.want("record", l.record(ip1), "")

	// An answer doesn't show who holds the address, so it doesn't keep the window open.
	l.apply(answer(50, ip1))
	l.want("device after an answer outside the window", l.device(macA).LastSeen, at(25))
	l.want("record after it", l.record(ip1), "50")
}

// Rule: an answer that no binding was open for joins the next one to open, if that was first
// observed within the window after it. If it wasn't, the one after that is no better: someone
// else had the address in between.
func TestAnAnswerJoinsTheNextBindingOnly(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(10, ip1))
	l.apply(arp(16, ip1, macB, every(5*time.Minute)))
	l.apply(arp(30, ip1, macA)) // its window reaches back to 0
	l.want("record", l.record(ip1), "10")
	l.want("A was first seen", l.device(macA).FirstSeen, at(30))

	l = newLab(t)
	l.apply(answer(10, ip1))
	l.apply(arp(30, ip1, macA))
	l.want("record without the other one", l.record(ip1), "")
}

// Rule: an answer with no recently observed binding becomes a pending claim, not a device.
// During the hold there's nothing to index and nothing to alert on.
func TestPendingClaimIsNotADevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.apply(answer(10, ip1), answer(40, ip1))
	l.want("devices", ch.Devices, []identity.DeviceChange(nil))
	l.want("events", ch.Events, []identity.Event(nil))
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest(nil))
	l.want("bindings", ch.Bindings, []identity.Binding(nil))
	c := l.store.Address(key(ip1)).Claim
	if c == nil {
		t.Fatal("no pending claim")
	}
	l.want("claim", *c, identity.Claim{Since: at(10), Last: at(40), HoldUntil: at(10).Add(24 * time.Hour)})
}

// Rule: the claim waits for one chance for the range's binding sources to supply a MAC. If
// none arrives, it becomes a provisional device: that's when device.new is emitted and the
// first enrichment job is queued.
func TestClaimBecomesProvisionalAfterOneCycle(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(10, ip1))
	l.want("a cycle that started before the answer", types(l.cycle(5, 15).Events), "")
	other := l.batch(identity.Batch{Org: "org1", Now: at(30), Sweeps: []identity.Sweep{
		{ID: "x1", Range: "x", Space: "s2", Prefix: prefix("192.0.2.0/24"), StartedAt: at(20), FinishedAt: at(21)},
		{ID: "y1", Range: "y", Space: "s1", Prefix: prefix("198.51.100.0/24"), StartedAt: at(20), FinishedAt: at(21)},
		{
			ID: "z1", Range: "z", Space: "s1", Prefix: prefix("192.0.2.0/24"), StartedAt: at(20), FinishedAt: at(21),
			Skipped: []netip.Prefix{prefix(ip1 + "/32")},
		},
	}})
	l.want("sweeps that left it out", types(other.Events), "")

	ch := l.cycle(35, 40)
	p := l.provisional(ip1)
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventNew, Device: p.ID, At: at(10), Space: "s1", IP: key(ip1).IP,
	}})
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest{{
		Device: p.ID, Space: "s1", Reason: identity.EnrichNewDevice, Targets: []identity.Target{{IP: key(ip1).IP, Generation: 1}},
	}})
	l.want("kind", p.Kind, identity.KindProvisional)
	l.want("times", []time.Time{p.FirstSeen, p.LastSeen, p.LastConfirmedAlive}, []time.Time{at(10), at(10), at(10)})
	l.want("bindings", l.history(ip1), "ip[10-]")
	if l.store.Address(key(ip1)).Claim != nil {
		t.Error("the claim is still pending")
	}
}

// A binding source whose eye is down never completes a cycle, so the wait has a limit.
func TestClaimDoesNotWaitForever(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(10, ip1))
	tick := func(now time.Time) string { return types(l.batch(identity.Batch{Org: "org1", Now: now}).Events) }
	l.want("just before", tick(at(9).Add(24*time.Hour)), "")
	l.want("at the limit", tick(at(10).Add(24*time.Hour)), "new")
}

// Rule: if the range has no binding source, the claim doesn't wait.
func TestNoBindingSourceNoWait(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.want("events", types(l.apply(answer(10, ip1, noSource())).Events), "new")

	// It still doesn't wait if the source went away while it was waiting.
	l.apply(answer(10, ip2))
	l.want("events", types(l.apply(answer(20, ip2, noSource())).Events), "new")
	l.want("first_seen", l.provisional(ip2).FirstSeen, at(10))

	// In one batch, a MAC still gets its chance.
	l.want("events", types(l.apply(answer(30, ip3, noSource()), arp(31, ip3, macA)).Events), "new")
	l.want("first_seen", l.device(macA).FirstSeen, at(30))
}

// An answer from long before a claim isn't part of it, so it doesn't end its hold either,
// however often it's delivered.
func TestOldAnswerDoesNotEndTheHold(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.want("in one batch", types(l.apply(answer(10, ip1, noSource()), answer(200, ip1)).Events), "")
	l.want("on its own", types(l.apply(answer(20, ip1, noSource(), receivedAt(210))).Events), "")
	l.want("claim", *l.store.Address(key(ip1)).Claim, identity.Claim{
		Since: at(200), Last: at(200), HoldUntil: at(200).Add(24 * time.Hour),
	})
}

// Rule: when a binding arrives in time, each answer joins that MAC's device only if the
// binding was observed within the window around it. The rest stay on the address record. A
// MAC with no device yet gets one as normal, with device.new.
func TestBindingArrivesDuringTheHold(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1), answer(20, ip1), answer(40, ip1))
	ch := l.apply(arp(60, ip1, macA))
	l.want("events", types(ch.Events), "new")
	d := l.device(macA)
	l.want("first and last seen", []time.Time{d.FirstSeen, d.LastSeen}, []time.Time{at(40), at(60)})
	l.want("record", l.record(ip1), "0 20")
	l.want("the cycle that would have ended the hold", types(l.cycle(70, 80).Events), "")
}

// Answers newer than the binding's window keep waiting for a MAC of their own.
func TestLateBindingLeavesTheNewerClaim(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(10, ip1), answer(60, ip1))
	l.apply(arp(20, ip1, macA, receivedAt(70)))
	l.want("record", l.record(ip1), "60")
	l.want("claim", l.store.Address(key(ip1)).Claim.Since, at(60))
	l.want("events", types(l.cycle(75, 80).Events), "new")
	l.want("bindings", l.history(ip1), "0a[20-60] ip[60-]")
}

// Rule: baseline marks everything found in new coverage's first cycle, including a device
// whose claim outlived that cycle.
func TestBaselineSurvivesTheHold(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1, baseline()), answer(0, ip2, baseline()), answer(0, ip3))
	l.apply(answer(30, ip1), answer(30, ip3, baseline()))
	l.want("a MAC that resolves the claim", l.apply(arp(20, ip2, macA, receivedAt(35))).Events[0].Baseline, true)
	ch := l.cycle(40, 50)
	l.want("events", types(ch.Events), "new new")
	l.want("claim that began in the first cycle", ch.Events[0].Baseline, true)
	l.want("claim that began outside it", ch.Events[1].Baseline, false)
}

// Rule: only one active, unmerged provisional device can exist per (address space, IP).
func TestOneProvisionalDevicePerAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1, noSource()))
	l.apply(answer(30, ip1, noSource(), by("eye2")), answer(31, ip1, noSource()))
	l.apply(answer(32, ip1, noSource(), inSpace("s2")))
	l.want("devices", len(l.store.AllDevices()), 2) // one in each address space
	l.want("last_seen", l.provisional(ip1).LastSeen, at(31))
	l.want("generation", l.holder(ip1).Generation, int64(1))
}

// Rule (promotion in place): if the MAC has no device yet, the provisional device becomes
// the MAC device. It keeps its ID and emits device.updated, never a second device.new. Its
// first_seen becomes the earliest evidence that moved.
func TestPromotionInPlace(t *testing.T) {
	t.Parallel()
	for _, hw := range []string{macA, phone} { // a randomized MAC is promoted the same way
		l := newLab(t)
		l.apply(answer(0, ip1, noSource()))
		l.apply(answer(30, ip1), answer(60, ip1))
		p := l.provisional(ip1)
		ch := l.apply(arp(70, ip1, hw))

		l.want("events", ch.Events, []identity.Event{{
			Type: identity.EventUpdated, Device: p.ID, At: at(70), Randomized: hw == phone,
			Space: "s1", IP: key(ip1).IP, Reason: identity.UpdatePromoted,
		}})
		d := l.device(hw)
		l.want("ID", d.ID, p.ID)
		l.want("kind", d.Kind, identity.KindMAC)
		l.want("randomized", d.Randomized, hw == phone)
		l.want("first and last seen", []time.Time{d.FirstSeen, d.LastSeen}, []time.Time{at(60), at(70)})
		l.want("evidence that stays with the address", l.record(ip1), "0 30")
		l.want("devices", len(l.store.AllDevices()), 1)
		l.want("sources", l.holder(ip1).Sources, []identity.Source{
			{Method: identity.MethodARPSweep, Reporter: "eye1", First: at(70), Last: at(70)},
			{Method: identity.MethodIPSweep, Reporter: "eye1", First: at(60), Last: at(60)},
		})
	}
}

// Rule (merge): if the MAC already has a device, the provisional device merges into it with
// device.merged, and an alias redirects its ID. That's allowed for a randomized MAC's
// device too: it isn't a merge of two MAC identities.
func TestProvisionalMergesIntoTheMACsDevice(t *testing.T) {
	t.Parallel()
	for _, hw := range []string{macA, phone} {
		l := newLab(t)
		l.apply(arp(0, ip2, hw))
		l.apply(answer(30, ip1, noSource()))
		l.apply(answer(60, ip1))
		p, d := l.provisional(ip1), l.device(hw)
		held := l.holder(ip1).Generation
		ch := l.apply(arp(70, ip1, hw))

		l.want("events", types(ch.Events), "merged ip_changed")
		l.want("the device that remains", ch.Events[0].Device, d.ID)
		l.want("the device that's gone", ch.Events[0].Merged, p.ID)
		l.want("aliases", ch.Aliases, []identity.Alias{{Old: p.ID, New: d.ID, At: at(70), Addr: key(ip1)}})
		l.want("status", l.byID(p.ID).Status, identity.StatusMerged)
		l.want("devices with a MAC", l.device(hw).ID, d.ID)
		l.want("bindings", l.history(ip1), "ip[30-70] "+hw[15:]+"[70-]")
		l.want("last_seen", l.device(hw).LastSeen, at(70))
		l.want("evidence that stays with the address", l.record(ip1), "30")
		// Rule: the alias table never makes a result from an old generation valid again.
		if b := l.holder(ip1); b.Holds(held) {
			t.Error("a result issued for the provisional device still applies")
		}
	}
}

// Rule (no merges across owners): a provisional device that went stale before its binding
// appeared is retired, not promoted or merged.
func TestStaleProvisionalIsRetired(t *testing.T) {
	t.Parallel()
	for _, known := range []bool{false, true} {
		l := newLab(t)
		want := "new retired"
		if known {
			l.apply(arp(0, ip2, macA))
			want = "retired ip_changed"
		}
		l.apply(answer(0, ip1, noSource()))
		p := l.provisional(ip1)
		l.closeAbsent(ip1, 20)
		l.goStale(p.ID, 20)

		// The binding is within the window of the last answer, and still that isn't enough.
		ch := l.apply(arp(25, ip1, macA))
		l.want("events", types(ch.Events), want)
		l.want("status", l.byID(p.ID).Status, identity.StatusRetired)
		if l.device(macA).ID == p.ID {
			t.Error("a stale provisional device was promoted")
		}
		l.want("aliases", ch.Aliases, []identity.Alias(nil))
	}
}

// The absence rules may not have run yet, for example because the eye was down. A claim
// that was silent for as long as going stale takes counts as stale all the same.
func TestSilentProvisionalIsRetired(t *testing.T) {
	t.Parallel()
	for minute, want := range map[int]string{60: "updated", 61: "new retired"} {
		l := newLab(t)
		l.apply(answer(0, ip1, noSource()))
		l.want("events", types(l.apply(arp(minute, ip1, macA)).Events), want)
	}
}

// A DHCP reassignment after a stale gap never moves history to the
// wrong device. Here the new host answers before its MAC is seen, which brings the old
// host's provisional device back.
func TestReassignmentAfterAStaleGap(t *testing.T) {
	t.Parallel()
	for _, noticed := range []bool{true, false} {
		l := newLab(t)
		l.apply(answer(0, ip1, noSource()))
		l.apply(answer(30, ip1))
		old := l.provisional(ip1)
		if noticed {
			l.closeAbsent(ip1, 90)
			l.goStale(old.ID, 90)
		}
		l.apply(answer(300, ip1))
		l.want("status when the address answers again", l.byID(old.ID).Status, identity.StatusActive)
		l.want("devices", len(l.store.AllDevices()), 1)

		l.want("events", types(l.apply(arp(310, ip1, macB)).Events), "new retired")
		b := l.device(macB)
		l.want("the new host's first_seen", b.FirstSeen, at(300))
		if b.ID == old.ID {
			t.Error("the new host took over the old one's device")
		}
	}
}

// Rule (a known limit): if DHCP hands an address straight to a new host with no gap, the
// window rule limits how much history can be attributed to the wrong host.
func TestReassignmentWithoutAGap(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1, noSource())) // one host
	l.apply(answer(30, ip1))
	l.apply(answer(60, ip1)) // another
	l.apply(arp(80, ip1, macB))
	l.want("first_seen", l.device(macB).FirstSeen, at(60))
	l.want("record", l.record(ip1), "0 30")
}

// Rule (late arrivals): an answer for a time no binding covers never creates an active
// provisional device if a newer binding for that IP exists. It's kept as history.
func TestLateAnswerNeverCreatesADevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(100, ip1, macA))
	ch := l.apply(answer(10, ip1, noSource(), receivedAt(110)))
	l.want("events", types(ch.Events), "")
	l.want("record", l.record(ip1), "10")
	l.want("device", l.device(macA).FirstSeen, at(100))
	l.want("devices", len(l.store.AllDevices()), 1)
}

func TestLateAnswersAndAProvisionalDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(300, ip1, noSource()))
	l.apply(answer(10, ip1, receivedAt(310)))
	l.want("first_seen after an answer from long before", l.provisional(ip1).FirstSeen, at(300))
	l.apply(answer(270, ip1, receivedAt(310)))
	l.want("first_seen after one from shortly before", l.provisional(ip1).FirstSeen, at(270))
	l.want("record", l.record(ip1), "10 270 300")
	l.apply(answer(180, ip1, receivedAt(310)))
	l.apply(answer(220, ip1, receivedAt(310)))
	l.want("first_seen once another answer is close enough", l.provisional(ip1).FirstSeen, at(220))

	l.closeAbsent(ip1, 360)
	l.goStale(l.provisional(ip1).ID, 360)
	l.apply(answer(320, ip1, receivedAt(400)))
	l.want("status after an answer from before it went stale", l.provisional(ip1).Status, identity.StatusStale)
}

// A binding that arrives late, for a time before the provisional device's newest answers,
// takes the answers in its window and leaves the device alone.
func TestLateBindingDoesNotTouchANewerProvisional(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(100, ip1, noSource()))
	l.apply(answer(150, ip1), answer(200, ip1))
	p := l.provisional(ip1)
	ch := l.apply(arp(110, ip1, macA, receivedAt(210)))
	l.want("events", types(ch.Events), "new")
	l.want("provisional device", l.provisional(ip1).ID, p.ID)
	l.want("bindings", l.history(ip1), "ip[100-] 0a[110-110]")
	l.want("the MAC's first_seen", l.device(macA).FirstSeen, at(100))
	l.want("record", l.record(ip1), "150 200")
}

// Rule (binding generations): a promotion keeps the generation, but only if the binding
// window covers the issue time of any in-flight enrichment job. Then the job's results
// still apply, and there's no rescan. Otherwise the generation is bumped.
func TestPromotionAndJobsInFlight(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		jobs       []time.Time
		generation int64
		rescan     bool
	}{
		{"a job inside the window", []time.Time{at(62)}, 1, false},
		{"a job from before the window", []time.Time{at(39)}, 2, true},
		{"one of each", []time.Time{at(39), at(62)}, 2, true},
		// Nothing says what's running on the host by now, so it's scanned again.
		{"no job in flight", nil, 1, true},
	} {
		l := newLab(t)
		l.apply(answer(60, ip1, noSource()))
		a := l.store.Address(key(ip1))
		a.Jobs = tc.jobs
		l.store.PutAddress(a)
		ch := l.apply(arp(70, ip1, macA)) // the window is 40 to 100

		l.want(tc.name+": generation", l.holder(ip1).Generation, tc.generation)
		var want []identity.EnrichRequest
		if tc.rescan {
			want = []identity.EnrichRequest{{
				Device: l.device(macA).ID, Space: "s1", Reason: identity.EnrichMACChanged,
				Targets: []identity.Target{{IP: key(ip1).IP, Generation: tc.generation}},
			}}
		}
		l.want(tc.name+": enrichment", ch.Enrich, want)
	}
}

// Rule: gateway addresses aren't devices, so an answer from one never becomes a claim.
func TestGatewayAnswersAreNotClaims(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, vrrp), answer(10, ip2), answer(10, ip3, noSource()))
	l.apply(answer(500, ip1, noSource()))
	l.want("binding", l.holder(ip1).LastConfirmedAlive, at(500))

	ch := l.apply(arp(60, ip2, vrrp), arp(20, ip3, vrrp))
	l.want("a provisional device that turns out to be a gateway", types(ch.Events), "retired")
	l.apply(answer(300, ip2, noSource()))
	for _, d := range l.store.AllDevices() {
		l.want("status of every device", d.Status, identity.StatusRetired)
	}
	if l.store.Address(key(ip2)).Claim != nil {
		t.Error("a gateway address still has a claim")
	}

	l = newLab(t)
	l.store.PutDevice(identity.Device{
		ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive,
		FirstSeen: at(0), LastSeen: at(0),
	})
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: "router", Answered: at(0)})
	l.apply(answer(5, ip1, noSource()))
	l.want("devices", len(l.store.AllDevices()), 1)
	l.want("the router is alive", l.byID("router").LastConfirmedAlive, at(5))
}

// An address has one holder. A provisional device takes it from a MAC that a complete cycle
// didn't find, and gives it back if that MAC turns up after all.
func TestProvisionalClaimsAnUnobservedBinding(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(answer(100, ip1))
	l.want("bindings during the hold", l.history(ip1), "0a[0-]")
	l.want("events", types(l.cycle(105, 110).Events), "new")
	l.want("bindings after it", l.history(ip1), "0a[0-100] ip[100-]")

	l.want("events", types(l.apply(arp(130, ip1, macA)).Events), "merged")
	l.want("bindings once the MAC is back", l.history(ip1), "0a[0-100] ip[100-130] 0a[130-]")
}

// Which binding an answer joins is decided with everything in its batch in view, so a
// second delivery decides the same.
func TestAnswerJoinsTheBestBindingInItsBatch(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(40, ip1, macA))
	l.apply(answer(20, ip1, receivedAt(50)), arp(25, ip1, macB, receivedAt(50)))
	l.want("the MAC seen soonest after it", l.device(macB).FirstSeen, at(20))
	l.want("the MAC seen later", l.device(macA).FirstSeen, at(40))
}
