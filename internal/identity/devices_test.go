package identity_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: a universally administered MAC is one device per (org, MAC).
// Rule: a device seen by an ARP sweep, an eye's neighbor table and a switch's forwarding
// table is one device with one history.
func TestOneDevicePerMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(10, ip1, macA))
	l.apply(saw(identity.MethodNeighborTable, 20, ip1, macA, by("eye2")))
	l.apply(saw(identity.MethodSNMPFDB, 30, "", macA, by("switch1")))
	l.apply(saw(identity.MethodDHCP, 40, ip2, macA))
	l.apply(arp(200, ip1, macA, inSpace("s2")))
	l.want("devices", len(l.store.AllDevices()), 1)
	d := l.device(macA)
	l.want("first and last seen", []time.Time{d.FirstSeen, d.LastSeen, d.LastConfirmedAlive}, []time.Time{at(10), at(200), at(200)})
	l.want("events", types(l.events), "new ip_changed") // it got a second address at 40

	// Another organization's inventory is separate.
	b := identity.Batch{Org: "org2", Now: at(300), Observations: []identity.Observation{arp(300, ip3, macA, inSpace("s9"))}}
	l.want("events in org2", types(l.batch(b).Events), "new")
	l.want("devices", len(l.store.AllDevices()), 2)
}

// Rule: several eyes seeing the same device resolve to it the same way.
func TestTwoEyesOnOneVLAN(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA, by("eye1")), arp(1, ip1, macA, by("eye2")))
	l.want("devices", len(l.store.AllDevices()), 1)
	l.want("generation", l.holder(ip1).Generation, int64(1))
}

// A MAC remembers who reported it, with or without an address. The absence rules go by whose
// silence counts.
func TestAMACRemembersWhoReportedIt(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), saw(identity.MethodSNMPFDB, 5, "", macA, by("switch1")))
	l.apply(arp(30, ip1, macA), answer(31, ip1, by("eye2")))
	l.want("sources", l.device(macA).MACs[0].Presence[0].Sources, []identity.Source{
		{Method: identity.MethodARPSweep, Reporter: "eye1", First: at(0), Last: at(30)},
		{Method: identity.MethodSNMPFDB, Reporter: "switch1", First: at(5), Last: at(5)},
	})
}

// Rule: a locally administered (randomized) MAC is its own device, flagged randomized.
// QEMU, Docker and a configurable list aren't.
func TestRandomizedDevices(t *testing.T) {
	t.Parallel()
	custom, err := identity.ParseMACPrefix("06:00:5e")
	if err != nil {
		t.Fatal(err)
	}
	l := newLab(t, func(c *identity.Config) { c.Rules = identity.NewMACRules(custom) })
	for hw, want := range map[string]bool{
		macA: false, phone: true, "52:54:00:00:00:01": false, "02:42:c0:00:02:01": false, "06:00:5e:00:00:01": false,
	} {
		ch := l.apply(saw(identity.MethodSNMPFDB, 0, "", hw))
		l.want(hw+" is randomized", l.device(hw).Randomized, want)
		l.want(hw+" in its event", ch.Events[0].Randomized, want)
	}
}

// Rule: multi-NIC hosts stay separate devices until a user merges them.
// An administrator adds a convention while the engine is running. The device is still the same one, and isn't
// randomized any more once it's seen again. The other way round, it's the same.
func TestANewConvention(t *testing.T) {
	t.Parallel()
	custom, err := identity.ParseMACPrefix("da:a1:19")
	if err != nil {
		t.Fatal(err)
	}
	l := newLab(t)
	l.apply(saw(identity.MethodARP, 0, ip1, phone))
	before := l.device(phone)
	own := l.eng
	for _, tt := range []struct {
		engine *identity.Engine
		want   bool
	}{{own, true}, {own.With(identity.NewMACRules(custom)), false}, {own, true}} {
		l.eng = tt.engine
		ch := l.apply(saw(identity.MethodARP, 10, ip1, phone))
		d := l.device(phone)
		l.want("randomized", d.Randomized, tt.want)
		l.want("the device", d.ID, before.ID)
		l.want("the events", len(ch.Events), 0)
	}
}

// Rule: a randomized MAC is never merged automatically with another MAC-bearing device.
func TestMACsAreNeverMergedAutomatically(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(1, ip1, phone), arp(2, ip1, phone2), arp(3, ip1, macB))
	l.want("devices", len(l.store.AllDevices()), 4)
}

// Rule: link-local addresses are evidence for the MAC and its liveness only, and never
// stored as address-space bindings.
func TestLinkLocalIsEvidenceForTheMACOnly(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{"fe80::1", "169.254.7.7", "0.0.0.0"} {
		l := newLab(t)
		ch := l.apply(saw(identity.MethodIPv6Probe, 5, ip, macA))
		l.want(ip+": bindings", l.store.AllBindings(), []identity.Binding(nil))
		l.want(ip+": addresses", ch.Addresses, []identity.Address(nil))
		l.want(ip+": enrichment", ch.Enrich, []identity.EnrichRequest(nil))
		l.want(ip+": alive", l.device(macA).LastConfirmedAlive, at(5))
	}
}

// Rule: a device's site comes from the range, segment or switch where it was found, not
// from the eye that saw it. The newest evidence wins.
func TestSiteComesFromTheEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(10, ip1, macA, atSite("north"), by("eye1")))
	l.apply(arp(20, ip1, macA, atSite("south"), by("eye1")))
	l.apply(arp(5, ip1, macA, atSite("west"), receivedAt(30)))
	l.apply(arp(40, ip1, macA, atSite("")))
	l.want("site", l.device(macA).Site, identity.SiteID("south"))
}

// Rule: older evidence never produces returned events or overwrites newer state, so what a
// stale device did before it went stale doesn't bring it back.
func TestOnlyNewerEvidenceRevivesADevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 90)
	l.goStale(l.device(macA).ID, 90)

	l.apply(arp(60, ip2, macA, receivedAt(100)))
	d := l.device(macA)
	l.want("status after older evidence", d.Status, identity.StatusStale)
	l.want("last_seen after older evidence", d.LastSeen, at(60))
	l.want("the older address", l.history(ip2), "0a[60-60]")

	l.apply(arp(120, ip1, macA))
	l.want("status after newer evidence", l.device(macA).Status, identity.StatusActive)
	l.want("its address", l.history(ip1), "0a[0-90] 0a[120-]")
}

// Rule: every change to a field the search index shows bumps the version and triggers an
// index update. last_seen on its own only does when it advances by a set step.
func TestIndexTriggers(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	step := func(what string, version int64, reindex bool, obs identity.Observation) {
		t.Helper()
		ch := l.apply(obs)
		if len(ch.Devices) != 1 || ch.Devices[0].Reindex != reindex {
			t.Errorf("%s: %s, want one device with reindex=%v", what, show(ch), reindex)
		}
		l.want(what+": version", l.device(macA).Version, version)
	}
	step("a new device", 1, true, arp(0, ip1, macA))
	step("five minutes later", 1, false, arp(5, ip1, macA))
	step("ten minutes later", 1, false, arp(10, ip1, macA))
	step("fifteen minutes later", 2, true, arp(15, ip1, macA))
	step("a second address", 3, true, arp(16, ip2, macA))
	step("another site", 4, true, arp(17, ip1, macA, atSite("north")))

	ch := l.apply(arp(18, ip1, macB))
	l.want("devices reindexed when an address changes hands", len(ch.Devices), 2)
	l.want("version of the one that lost it", l.device(macA).Version, int64(5))
}

// Rule: a new device triggers enrichment, with every targetable IP it has in the address
// space in one job.
func TestNewDeviceIsEnriched(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.apply(arp(0, ip1, macA), saw(identity.MethodIPv6Probe, 1, v6a, macA), arp(2, ip2, macA, inSpace("s2")))
	l.want("requests", ch.Enrich, []identity.EnrichRequest{{
		Device: l.device(macA).ID, Space: "s1", Reason: identity.EnrichNewDevice,
		Targets: []identity.Target{
			{IP: key(ip1).IP, Generation: 1},
			{IP: key(v6a).IP, Generation: 1},
		},
	}, {
		Device: l.device(macA).ID, Space: "s2", Reason: identity.EnrichIPv4Changed,
		Targets: []identity.Target{{IP: key(ip2).IP, Generation: 1}},
	}})
}

// Rule: devices found in new coverage's first complete cycle are announced as usual, but
// marked baseline.
func TestBaselineMarksNewDevices(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.want("in the first cycle", l.apply(arp(0, ip1, macA, baseline())).Events[0].Baseline, true)
	l.want("after it", l.apply(arp(30, ip2, macB)).Events[0].Baseline, false)
}

// Rule: every day on which a device was seen is known, and no other, also if the evidence arrives late.
// A device that was seen all day is noted once.
func TestDaysSeen(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	first := l.apply(arp(0, ip1, macA), arp(90, ip1, macA))
	id := l.device(macA).ID
	l.want("the first day", first.Days, []identity.DeviceDay{{Device: id, Day: at(-22 * 60)}})
	l.want("later that day", l.apply(arp(100, ip1, macA)).Days, []identity.DeviceDay(nil))

	l.apply(arp(2*day+121, ip1, macA)) // two minutes past midnight, two days later
	l.want("days after two days away", l.seenOn(id), "0 3")
	l.want("the same day again", l.apply(arp(2*day+200, ip1, macA)).Days, []identity.DeviceDay(nil))

	l.apply(arp(day, ip1, macA, receivedAt(2*day+300)))
	l.want("days after older evidence", l.seenOn(id), "0 1 3")
	l.want("last seen", l.byID(id).LastSeen, at(2*day+200))

	l.apply(arp(5*day, ip1, macA, receivedAt(8*day)), arp(6*day, ip1, macA, receivedAt(8*day)), arp(8*day, ip1, macA))
	l.want("days after several at once", l.seenOn(id), "0 1 3 5 6 8")
}

// The day on which an address first answered counts too once it's known whose it was.
func TestDaysOfAnswers(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	l.apply(answer(0, ip1, noSource()))
	id := l.provisional(ip1).ID
	l.want("an address without a MAC", l.seenOn(id), "0")
	l.apply(answer(day, ip1, noSource()))
	l.apply(arp(2*day, ip2, macA))
	l.want("a second day", l.seenOn(id), "0 1")
	l.want("another device", l.seenOn(l.device(macA).ID), "2")
}

// A device that was seen just before midnight is indexed again as soon as it's seen after that, and then
// not again until it's worth it.
func TestIndexedOnEachDay(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(110, ip1, macA)) // 23:50
	for _, x := range []struct {
		minute  int
		reindex bool
	}{{115, false}, {119, false}, {121, true}, {125, false}, {136, true}} {
		ch := l.apply(arp(x.minute, ip1, macA))
		if len(ch.Devices) != 1 || ch.Devices[0].Reindex != x.reindex {
			t.Errorf("at %v, it's indexed again: %v, want %v", at(x.minute).Format("15:04"), !x.reindex, x.reindex)
		}
	}
	l.want("what the index has", l.device(macA).IndexedLastSeen, at(136))
}
