package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: device.returned says that a stale device was seen again. Older evidence never
// produces it.
func TestReturned(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 90)
	l.goStale(l.device(macA).ID, 90)
	l.want("events for older evidence", types(l.apply(arp(30, ip1, macA, receivedAt(100))).Events), "")

	ch := l.apply(arp(120, ip1, macA, baseline()), arp(121, ip1, macA))
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventReturned, Device: l.device(macA).ID, At: at(120), Baseline: true,
		Space: "s1", IP: key(ip1).IP, LastSeen: at(30),
	}})
	l.want("status", l.device(macA).Status, identity.StatusActive)
	l.want("enrichment at the address it had before", ch.Enrich, []identity.EnrichRequest(nil))
}

func TestReturnedAtAnotherAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 90)
	l.goStale(l.device(macA).ID, 90)
	l.want("events", types(l.apply(arp(120, ip2, macA)).Events), "returned ip_changed")
}

func TestProvisionalDeviceReturns(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1, noSource()))
	id := l.provisional(ip1).ID
	l.closeAbsent(ip1, 90)
	l.goStale(id, 90)
	l.want("events", types(l.apply(answer(300, ip1)).Events), "returned")
	l.want("device", l.provisional(ip1).ID, id)
	l.want("bindings", l.history(ip1), "ip[0-90] ip[300-]")
	l.want("generation", l.holder(ip1).Generation, int64(2))
}

// Rule: device.ip_changed comes from IPv4 bindings, and a changed IPv4 binding triggers
// enrichment.
func TestIPChanged(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.want("the first address", types(l.apply(arp(0, ip1, macA)).Events), "new")
	ch := l.apply(arp(10, ip2, macA))
	id := l.device(macA).ID
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventIPChanged, Device: id, At: at(10), Space: "s1", IP: key(ip2).IP, OldIP: key(ip1).IP,
	}})
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest{{
		Device: id, Space: "s1", Reason: identity.EnrichIPv4Changed,
		Targets: []identity.Target{{IP: key(ip1).IP, Generation: 1}, {IP: key(ip2).IP, Generation: 1}},
	}})
	l.want("both addresses again", types(l.apply(arp(40, ip1, macA), arp(41, ip2, macA)).Events), "")

	l.want("an address in another space", types(l.apply(arp(200, ip3, macA, inSpace("s2"))).Events), "")
	l.want("a second one there", types(l.apply(arp(201, ip1, macA, inSpace("s2"))).Events), "ip_changed")
}

// Rule: older evidence never overwrites newer state, so an address the device had before
// its current one isn't announced.
func TestAnOlderAddressIsNotAChange(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(100, ip2, macA))
	l.want("events", types(l.apply(arp(50, ip1, macA, receivedAt(110))).Events), "")
}

// Coming back to the same address isn't a change, whether the binding closed for absence
// or another host had the address for a while.
func TestBackAtTheSameAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 90)
	l.want("after an absence", types(l.apply(arp(100, ip1, macA)).Events), "")
	l.apply(arp(110, ip1, macB))
	ch := l.apply(arp(120, ip1, macA))
	l.want("after another host", types(ch.Events), "")
	l.want("enrichment", ch.Enrich, []identity.EnrichRequest(nil))
	l.want("generation", l.holder(ip1).Generation, int64(4))

	l.apply(arp(130, ip2, macA))
	l.closeAbsent(ip1, 200)
	l.want("after moving away and back", types(l.apply(arp(210, ip1, macA)).Events), "ip_changed")
}

// Rule: IPv6 address churn is quiet. Global and ULA bindings update without
// device.ip_changed or enrichment, but still trigger the index.
func TestIPv6ChurnIsQuiet(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	for i, ip := range []string{v6a, v6b, "fd00::a"} {
		ch := l.apply(saw(identity.MethodIPv6Probe, i+1, ip, macA))
		l.want(ip+": events", types(ch.Events), "")
		l.want(ip+": enrichment", ch.Enrich, []identity.EnrichRequest(nil))
		l.want(ip+": index trigger", len(ch.Devices) == 1 && ch.Devices[0].Reindex, true)
		l.want(ip+": holder", l.holder(ip).MAC, mac(macA))
	}
	// An IPv6 address that closed later doesn't hide which IPv4 address was the last.
	l.closeAbsent(ip1, 90)
	l.closeAbsent(v6a, 100)
	l.want("a new IPv4 address", types(l.apply(arp(110, ip2, macA)).Events), "ip_changed")
}

// Rule: a device known only from a forwarding table is enriched once it has an IPv4
// address.
func TestFirstAddressOfAKnownMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.apply(saw(identity.MethodSNMPFDB, 0, "", macA))
	l.want("enrichment without an address", ch.Enrich, []identity.EnrichRequest(nil))
	ch = l.apply(arp(5, ip1, macA))
	l.want("events", types(ch.Events), "")
	l.want("requests", len(ch.Enrich), 1)
}

// Rule: the same MAC in two address spaces at the same time is flagged as a conflict. That
// doesn't produce a move, and a user can split the device.
func TestConflict(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA, atSite("north")))
	l.want("seen once in the other space", types(l.apply(arp(10, ip2, macA, inSpace("s2"), atSite("south"))).Events), "")
	ch := l.apply(arp(20, ip1, macA, atSite("north")))
	id := l.device(macA).ID
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventConflict, Device: id, At: at(20), MAC: mac(macA), Spaces: []identity.SpaceID{"s1", "s2"},
	}})
	l.want("index trigger", ch.Devices[0].Reindex, true)
	l.want("events once it's flagged", types(l.apply(
		arp(40, ip1, macA, atSite("north")), arp(50, ip2, macA, inSpace("s2"), atSite("south")),
	).Events), "")
	l.want("the site it was at first", l.device(macA).Site, identity.SiteID("north"))
	l.want("devices", len(l.store.AllDevices()), 1)

	made, _, err := l.split(id, macA, "s2", 60)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range l.store.AllDevices() {
		l.want("conflicts after the split", d.Conflicts, []identity.Conflict(nil))
	}
	l.want("events after the split", types(l.apply(
		arp(70, ip1, macA, atSite("north")), arp(80, ip2, macA, inSpace("s2"), atSite("south")),
	).Events), "")
	l.want("site in s2", l.byID(made).Site, identity.SiteID("south"))
}

// A device that moves to another address space isn't a conflict, and a table that still
// remembers it isn't evidence that it's still there.
func TestRoamingIsNotAConflict(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(30, ip1, macA))
	for minute := 40; minute <= 120; minute += 20 {
		ch := l.apply(
			arp(minute, ip2, macA, inSpace("s2")),
			saw(identity.MethodNeighborTable, minute+5, ip1, macA),
			saw(identity.MethodSNMPFDB, minute+6, "", macA),
		)
		l.want("events", types(ch.Events), "")
	}
	l.want("conflicts", l.device(macA).Conflicts, []identity.Conflict(nil))
}

// A cloned MAC in a merged device takes its conflict along when it's split off again.
func TestConflictFollowsItsMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip3, macB))
	for minute := range 4 {
		space := identity.SpaceID("s1")
		if minute%2 == 1 {
			space = "s2"
		}
		l.apply(arp(minute, ip1, macA, inSpace(space)))
	}
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(a, b, 10); err != nil {
		t.Fatal(err)
	}
	want := []identity.Conflict{{MAC: mac(macA), Spaces: []identity.SpaceID{"s1", "s2"}}}
	l.want("after the merge", l.byID(b).Conflicts, want)
	made, _, err := l.split(b, macA, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	l.want("on the device it left", l.byID(b).Conflicts, []identity.Conflict(nil))
	l.want("on its own device", l.byID(made).Conflicts, want)
}

// expire runs the expiry job over every device.
func (l *lab) expire(now time.Time) *identity.Changes {
	l.Helper()
	var ids []identity.DeviceID
	for _, d := range l.store.AllDevices() {
		ids = append(ids, d.ID)
	}
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", ids...)
	if err != nil {
		l.Fatalf("LoadDevices: %v", err)
	}
	ch, err := l.eng.Expire(st, now)
	if err != nil {
		l.Fatalf("Expire: %v", err)
	}
	l.commit(ch)
	return ch
}

// Rule (expiry): unnamed, untagged devices unseen for 90 days are retired. Randomized ones
// are retired sooner.
func TestExpiry(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	l := newLab(t)
	l.store.PutDevice(identity.Device{
		ID: "switch", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive,
		FirstSeen: at(0), LastSeen: at(0),
	})
	l.apply(
		arp(0, ip1, macA), arp(0, ip2, phone), arp(0, v6a, macB), arp(0, v6b, macC),
		answer(0, ip3, noSource()),
	)
	// A name from the network doesn't make a device worth keeping; one from a user does.
	l.names(named(identity.NameDHCP, 0, macA, "laptop"))
	d := l.device(macB)
	d.Names = []identity.Name{{Source: identity.NameUser, Name: "Dana's laptop", First: at(0), Last: at(0)}}
	l.store.PutDevice(d)
	d = l.device(macC)
	d.Curated = true
	l.store.PutDevice(d)
	p := l.provisional(ip3).ID

	l.want("just before 30 days", types(l.expire(at(-1).Add(30*day)).Events), "")
	ch := l.expire(at(0).Add(30 * day))
	l.want("after 30 days", types(ch.Events), "retired")
	l.want("randomized", ch.Events[0].Device, l.device(phone).ID)
	l.want("just before 90 days", types(l.expire(at(-1).Add(90*day)).Events), "")
	l.want("after 90 days", types(l.expire(at(0).Add(90*day)).Events), "retired retired")
	for id, want := range map[identity.DeviceID]identity.DeviceStatus{
		l.device(macA).ID: identity.StatusRetired,
		p:                 identity.StatusRetired,
		l.device(macB).ID: identity.StatusActive,
		l.device(macC).ID: identity.StatusActive,
		"switch":          identity.StatusActive,
	} {
		l.want("status of "+string(id), l.byID(id).Status, want)
	}
	l.want("expiring again", l.expire(at(1).Add(90*day)).Empty(), true)

	// Rule: one device per (org, MAC), so a MAC that turns up again gets its device back.
	id := l.device(macA).ID
	back := arp(0, ip1, macA)
	back.ObservedAt = at(0).Add(100 * day)
	back.ReceivedAt = back.ObservedAt
	l.want("events when it's back", types(l.apply(back).Events), "returned")
	l.want("device", l.device(macA).ID, id)
	// A retired provisional device stays retired: only an active one stands for its address.
	again := answer(0, ip3, noSource())
	again.ObservedAt, again.ReceivedAt = back.ObservedAt, back.ObservedAt
	l.want("events when its address answers", types(l.apply(again).Events), "new")
}

// Rule (expiry): of the randomized MACs, those that never answered anyone and hold no address go
// first.
func TestUnconfirmedExpiry(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	const quiet, holds, answered = "da:a1:19:00:00:02", "da:a1:19:00:00:03", "da:a1:19:00:00:04"
	l := newLab(t)
	l.apply(
		saw(identity.MethodMDNS, 0, "", quiet), saw(identity.MethodARP, 0, ip1, holds), arp(0, "", answered),
		saw(identity.MethodMDNS, 0, "", macA), // it isn't randomized
	)
	l.want("just before a day", types(l.expire(at(-1).Add(day)).Events), "")
	ch := l.expire(at(0).Add(day))
	l.want("after a day", types(ch.Events), "retired")
	l.want("which one", ch.Events[0].Device, l.device(quiet).ID)
	l.want("just before 30 days", types(l.expire(at(-1).Add(30*day)).Events), "")
	l.want("after 30 days", types(l.expire(at(0).Add(30*day)).Events), "retired retired")
	l.want("the one that isn't randomized", l.device(macA).Status, identity.StatusActive)
}
