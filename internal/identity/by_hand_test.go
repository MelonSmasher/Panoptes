package identity_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: what a user merged can be taken apart again. Then everything is as it was, and what has been seen of
// each since is its own.
func TestUserUndoesAMerge(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(10, ip2, macB), arp(20, ip3, macC))
	a, b, c := l.device(macA).ID, l.device(macB).ID, l.device(macC).ID
	if _, err := l.merge(c, b, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := l.merge(b, a, 31); err != nil {
		t.Fatal(err)
	}
	l.names(named(identity.NameDHCP, 35, macC, "gamma"))
	l.apply(arp(40, ip2, macB), arp(50, ip1, macA))
	both := part(macB, "")
	both.MACs = append(both.MACs, part(macC, "").MACs...)
	ch, err := l.unmerge(b, both, 60)
	if err != nil {
		t.Fatal(err)
	}
	l.want("events", types(ch.Events), "updated updated")
	l.want("the days of both", []any{l.seenOn(a), l.seenOn(b)}, []any{"0", "0"})
	ch.Partings[0].Took, ch.Partings[0].Left = nil, nil
	l.want("what's been taken apart", ch.Partings, []identity.Parting{{From: a, To: b, Since: at(10), Undone: true, Recorded: true, Merged: at(31)}})
	l.want("owners", []any{l.device(macA).ID, l.device(macB).ID, l.device(macC).ID}, []any{a, b, b})
	l.want("where the merged ones lead", []any{l.store.Resolve(b), l.store.Resolve(c)}, []any{b, b})
	l.want("holders", []any{l.holder(ip1).Device, l.holder(ip2).Device, l.holder(ip3).Device}, []any{a, b, b})
	l.want("generations", []any{l.holder(ip1).Generation, l.holder(ip2).Generation}, []any{int64(1), int64(2)})
	l.want("names", []any{len(l.byID(a).Names), l.byID(b).PrimaryName().Name}, []any{0, "gamma"})
	da, db := l.byID(a), l.byID(b)
	l.want("times", []any{da.FirstSeen, da.LastSeen, db.FirstSeen, db.LastSeen}, []any{at(0), at(50), at(10), at(40)})
	l.want("status", []any{db.Status, db.MergedInto}, []any{identity.StatusActive, identity.DeviceID("")})

	if _, err := l.unmerge(b, both, 70); !errors.Is(err, identity.ErrNotMerged) {
		t.Errorf("undoing it again: %v, want ErrNotMerged", err)
	}
	if _, err := l.unmerge(c, part(macC, ""), 70); err != nil {
		t.Fatal(err)
	}
	l.want("owner after the first one is undone too", l.device(macC).ID, c)
	l.want("events after more evidence", types(l.apply(arp(80, ip2, macB), arp(80, ip3, macC)).Events), "")
}

// The one that stays gets its own times back, if it had them from the other one.
func TestUndoneMergeLeavesNoTimes(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(60, ip2, macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(a, b, 70); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(90, ip1, macA))
	d := l.byID(b)
	l.want("times while they're one", []any{d.FirstSeen, d.LastSeen}, []any{at(0), at(90)})
	if _, err := l.unmerge(a, part(macA, ""), 100); err != nil {
		t.Fatal(err)
	}
	d = l.byID(b)
	l.want("times afterwards", []any{d.FirstSeen, d.LastSeen, d.LastConfirmedAlive}, []any{at(60), at(60), at(60)})
}

// An address that answers without a MAC can be merged into a device, and leaves it again.
func TestUserUndoesTheMergeOfAnAddress(t *testing.T) {
	t.Parallel()
	for _, quiet := range []bool{false, true} {
		l := newLab(t)
		l.apply(arp(0, ip2, macA), answer(0, ip1, noSource()))
		p, a := l.provisional(ip1).ID, l.device(macA).ID
		if _, err := l.merge(p, a, 10); err != nil {
			t.Fatal(err)
		}
		l.apply(answer(20, ip1, noSource()))
		l.names(named(identity.NameMDNS, 21, ip1, "printer"))
		want, status, minute := []any{p, p}, identity.StatusActive, 40
		if quiet {
			l.closeAbsent(ip1, 100)
			want, status, minute = []any{identity.DeviceID(""), identity.DeviceID("")}, identity.StatusRetired, 110
		}
		if _, err := l.unmerge(p, identity.SplitOff{Addrs: []identity.AddrKey{key(ip1)}}, minute); err != nil {
			t.Fatal(err)
		}
		holder, _ := l.store.Holder(key(ip1))
		l.want("whose the address is", []any{l.store.Address(key(ip1)).Provisional, holder.Device}, want)
		l.want("status", l.byID(p).Status, status)
		if !quiet {
			l.want("names", []any{l.byID(p).PrimaryName().Name, len(l.byID(a).Names)}, []any{"printer", 0})
			l.want("last seen", []any{l.byID(p).LastSeen, l.byID(a).LastSeen}, []any{at(20), at(0)})
			// A MAC that turns up there is still that device's.
			l.apply(answer(50, ip1, noSource()))
			l.apply(arp(55, ip1, macB))
			l.want("the owner of its MAC", l.device(macB).ID, p)
		}
	}
}

// Rule: what the other one brought along goes again when a merge is undone, and what's known of the device from
// before stays, also from an address that it had a while ago.
func TestUndoneMergeLeavesThePast(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(saw(identity.MethodARP, 0, ip1, macA), answer(5, ip2, noSource(), atSite("site2")))
	a := l.device(macA).ID
	if _, err := l.merge(l.provisional(ip2).ID, a, 10); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(20, ip2, macC), arp(21, ip3, macB)) // somebody else has the address now
	was, b := l.byID(a), l.device(macB).ID
	if _, err := l.merge(b, a, 30); err != nil {
		t.Fatal(err)
	}
	l.want("while they're one", []any{l.byID(a).LastConfirmedAlive, l.byID(a).Site}, []any{at(21), identity.SiteID("site1")})
	if _, err := l.unmerge(b, part(macB, ""), 40); err != nil {
		t.Fatal(err)
	}
	is := l.byID(a)
	l.want("once that's undone", is.Past(&was), was.Past(&was))
	l.want("when it last answered, and where", []any{was.LastConfirmedAlive, was.Site}, []any{at(5), identity.SiteID("site2")})
}

// Rule: the site of a device that's in several address spaces at once stays what it is, also when a merge with it
// is undone.
func TestUndoneMergeWithAConflict(t *testing.T) {
	t.Parallel()
	for _, cloned := range []string{macA, macB} {
		l := newLab(t)
		for minute, site := range []identity.SiteID{"north", "south", "north", "south"} {
			space := identity.SpaceID("s1")
			if site == "south" {
				space = "s2"
			}
			l.apply(arp(10*minute, ip1, cloned, inSpace(space), atSite(site)))
		}
		other := map[string]string{macA: macB, macB: macA}[cloned]
		l.apply(arp(45, ip2, other, atSite("east")))
		a, b := l.device(macA).ID, l.device(macB).ID
		was := []identity.SiteID{l.byID(a).Site, l.byID(b).Site}
		l.want("conflicts of the one that's cloned", len(l.device(cloned).Conflicts), 1)
		if _, err := l.merge(b, a, 50); err != nil {
			t.Fatal(err)
		}
		if _, err := l.unmerge(b, part(macB, ""), 51); err != nil {
			t.Fatal(err)
		}
		l.want("the sites, with "+cloned+" cloned", []identity.SiteID{l.byID(a).Site, l.byID(b).Site}, was)
	}
}

// Rule: only what the merged one had goes back to it. If somebody else had its address before, whom a user has
// merged into the same device, that stays there.
func TestUndoneMergeOfTheSecondAtAnAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), answer(0, ip2, noSource()))
	a := l.device(macA).ID
	if _, err := l.merge(l.provisional(ip2).ID, a, 10); err != nil {
		t.Fatal(err)
	}
	l.closeAbsent(ip2, 60)
	l.apply(answer(100, ip2, noSource()))
	second := l.provisional(ip2).ID
	if _, err := l.merge(second, a, 110); err != nil {
		t.Fatal(err)
	}
	l.apply(answer(90, ip2, noSource(), receivedAt(115))) // it was there a bit earlier
	if _, err := l.unmerge(second, identity.SplitOff{Addrs: []identity.AddrKey{key(ip2)}}, 120); err != nil {
		t.Fatal(err)
	}
	owners := map[time.Time]identity.DeviceID{}
	for _, b := range l.store.AllBindings() {
		if b.Addr == key(ip2) {
			owners[b.OpenedAt] = b.Device
		}
	}
	l.want("who had the address, by when", owners, map[time.Time]identity.DeviceID{at(0): a, at(90): second})
	l.want("when the second one was first seen", l.byID(second).FirstSeen, at(90))
}

// Rule: what's known of an address from when the two were one before says nothing about either of them now.
func TestSecondMergeOfTheSameTwo(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodSNMPFDB, 5, "", macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(b, a, 10); err != nil {
		t.Fatal(err)
	}
	l.apply(saw(identity.MethodNeighborTable, 20, ip1, macB)) // the address is still the same device's
	if _, err := l.unmerge(b, part(macB, ""), 30); err != nil {
		t.Fatal(err)
	}
	was := l.byID(b)
	if _, err := l.merge(a, b, 40); err != nil { // the other way round
		t.Fatal(err)
	}
	if _, err := l.unmerge(a, part(macA, ""), 50); err != nil {
		t.Fatal(err)
	}
	is := l.byID(b)
	l.want("the second one's past", is.Past(&was), was.Past(&was))
}

// Rule: old evidence that comes again is no news after a split either. Whether what's left is gone is for the absence
// rules to say.
func TestOldEvidenceAfterASplit(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA, inSpace("s2")), arp(10, ip2, macA))
	l.closeAbsent(ip2, 70)
	if _, _, err := l.split(l.device(macA).ID, macA, "s2", 80); err != nil {
		t.Fatal(err)
	}
	l.want("what's left", l.device(macA).Status, identity.StatusActive)
	l.want("events when that comes again", types(l.apply(arp(10, ip2, macA)).Events), "")
}

// Rule: an address that two had as one device doesn't say when either was there.
func TestTimesAfterTwoSplits(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(200, ip1, macA, every(2*time.Hour)))
	l.apply(saw(identity.MethodARPSweep, 46, ip1, macB, inSpace("s2")))
	if _, err := l.merge(l.device(macB).ID, l.device(macA).ID, 300); err != nil {
		t.Fatal(err)
	}
	l.apply(answer(246, ip1)) // either of the two
	l.apply(saw(identity.MethodNeighborTable, 225, ip1, macB, every(2*time.Hour)))
	for _, space := range []identity.SpaceID{"", "s2"} {
		if _, _, err := l.split(l.device(macB).ID, macB, space, 310); err != nil {
			t.Fatal(err)
		}
		for _, d := range l.store.AllDevices() {
			if d.LastConfirmedAlive.After(d.LastSeen) {
				t.Errorf("%s answered at %v, and was last seen at %v", d.ID, d.LastConfirmedAlive, d.LastSeen)
			}
		}
	}
}

// Rule: a name goes back with whoever had it, also if both were known only by an address once.
func TestUndoneMergeOfANameWithoutAMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), answer(0, ip2, noSource()), answer(0, ip3, noSource()))
	named := func(minute int, ip string, source identity.NameSource, name string) {
		l.names(identity.NameObservation{Space: "s1", IP: key(ip).IP, Source: source, Name: name, Reporter: "eye1", ObservedAt: at(minute), ReceivedAt: at(minute)})
	}
	named(5, ip2, identity.NameMDNS, "alpha")
	named(6, ip3, identity.NameMDNS, "beta") // it takes the place of the other one's while they're one
	named(6, ip3, identity.NameNetBIOS, "BETA")
	a, first, second := l.device(macA).ID, l.provisional(ip2).ID, l.provisional(ip3).ID
	names := func(id identity.DeviceID) (out []string) {
		for _, n := range l.byID(id).Names {
			out = append(out, n.Name)
		}
		return out
	}
	for i, id := range []identity.DeviceID{first, second} {
		if _, err := l.merge(id, a, 10+i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.unmerge(second, identity.SplitOff{Addrs: []identity.AddrKey{key(ip3)}}, 20); err != nil {
		t.Fatal(err)
	}
	l.want("the names once one is undone", [][]string{names(a), names(second)}, [][]string{{"alpha"}, {"beta", "BETA"}})
	if _, err := l.unmerge(first, identity.SplitOff{Addrs: []identity.AddrKey{key(ip2)}}, 21); err != nil {
		t.Fatal(err)
	}
	l.want("the names once both are undone", [][]string{names(a), names(first)}, [][]string{nil, {"alpha"}})

	// What's left of an address that's gone stays, though the other one had the last that's still there.
	if _, err := l.merge(first, a, 30); err != nil {
		t.Fatal(err)
	}
	l.closeAbsent(ip2, 90)
	l.apply(answer(100, "192.0.2.9", noSource()))
	third := l.provisional("192.0.2.9").ID
	if _, err := l.merge(third, a, 110); err != nil {
		t.Fatal(err)
	}
	if _, err := l.unmerge(third, identity.SplitOff{Addrs: []identity.AddrKey{key("192.0.2.9")}}, 120); err != nil {
		t.Fatal(err)
	}
	l.want("the names once the third is undone", [][]string{names(a), names(third)}, [][]string{{"alpha"}, nil})
}

// Rule: a device that's gone doesn't come back with a merge, just because old evidence is delivered again.
func TestOldEvidenceAfterAMerge(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.expire(at(200 * day))
	l.want("the first one", l.device(macA).Status, identity.StatusRetired)
	l.apply(arp(100*day, ip2, macB))
	b := l.device(macB).ID
	l.closeAbsent(ip2, 101*day)
	l.goStale(b, 101*day)
	seen := arp(150*day, ip1, macA, receivedAt(201*day)) // from before it was retired
	l.want("events of old evidence", types(l.apply(seen).Events), "")
	if _, err := l.merge(l.device(macA).ID, b, 202*day); err != nil {
		t.Fatal(err)
	}
	l.want("events when that comes again", types(l.apply(seen).Events), "")
	l.want("the device", l.byID(b).Status, identity.StatusStale)
}

// Rule: a device that nobody had seen at any site has none again.
func TestUndoneMergeIntoOneWithoutASite(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(1, ip2, macB, atSite("")))
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(a, b, 10); err != nil {
		t.Fatal(err)
	}
	l.want("while they're one", l.byID(b).Site, identity.SiteID("site1"))
	if _, err := l.unmerge(a, part(macA, ""), 20); err != nil {
		t.Fatal(err)
	}
	l.want("once they're two", []identity.SiteID{l.byID(a).Site, l.byID(b).Site}, []identity.SiteID{"site1", ""})
}

// Rule: a device that was only there because of the other one isn't there any more once they're two again. That's
// no news.
func TestUndoneMergeOfOneThatsGone(t *testing.T) {
	t.Parallel()
	for _, goes := range []string{macA, macB} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
		gone := l.device(goes).ID
		l.closeAbsent(map[string]string{macA: ip1, macB: ip2}[goes], 60)
		l.goStale(gone, 60)
		a, b := l.device(macA).ID, l.device(macB).ID
		if _, err := l.merge(b, a, 80); err != nil {
			t.Fatal(err)
		}
		l.want("while they're one", l.byID(a).Status, identity.StatusActive)
		ch, err := l.unmerge(b, part(macB, ""), 90)
		if err != nil {
			t.Fatal(err)
		}
		want := map[identity.DeviceID]identity.DeviceStatus{a: identity.StatusActive, b: identity.StatusActive}
		want[gone] = identity.StatusStale
		l.want("once they're two, with "+goes+" gone", map[identity.DeviceID]identity.DeviceStatus{a: l.byID(a).Status, b: l.byID(b).Status}, want)
		l.want("events", types(ch.Events), "updated updated")
	}
}

// Rule: what neither was before a merge, no undoing makes of it. One that had gone, and that somebody has seen while
// it was a part of the other, is there. So is one that nobody has seen since, if nobody had found it gone before.
func TestUndoneMergeCallsNobodyGone(t *testing.T) {
	t.Parallel()
	for _, back := range []bool{true, false} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
		a, b := l.device(macA).ID, l.device(macB).ID
		if back {
			l.closeAbsent(ip2, 60)
			l.goStale(b, 60)
		}
		if _, err := l.merge(b, a, 80); err != nil {
			t.Fatal(err)
		}
		if back {
			l.apply(saw(identity.MethodSNMPFDB, 85, "", macB)) // which says nothing about its address
		} else {
			l.closeAbsent(ip2, 90)
		}
		if _, err := l.unmerge(b, part(macB, ""), 100); err != nil {
			t.Fatal(err)
		}
		l.want(fmt.Sprintf("the statuses, if it was back: %v", back), []identity.DeviceStatus{l.byID(a).Status, l.byID(b).Status}, []identity.DeviceStatus{identity.StatusActive, identity.StatusActive})
		if back {
			continue
		}
		// An undone merge from before anybody kept what each was.
		l.apply(arp(110, ip2, macB))
		if _, err := l.merge(b, a, 120); err != nil {
			t.Fatal(err)
		}
		l.past[b] = identity.Past{}
		l.closeAbsent(ip2, 130)
		if _, err := l.unmerge(b, part(macB, ""), 140); err != nil {
			t.Fatal(err)
		}
		l.want("the status if nobody remembers", l.byID(b).Status, identity.StatusActive)
	}
}

// Rule: what a MAC has had goes with it when it's split off, also what the device that it came with had before a merge.
// That has the old device's ID, which leads to the other one.
func TestSplitTakesOldAddressesAlong(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip2, macC2, inSpace("s2")))
	l.closeAbsent(ip2, 60)
	l.apply(arp(100, ip3, macB))
	l.closeAbsent(ip3, 160)
	l.apply(arp(200, "192.0.2.4", macB))
	a, b, c := l.device(macA).ID, l.device(macB).ID, l.device(macC2).ID
	whose := func() map[string]identity.DeviceID {
		out := map[string]identity.DeviceID{}
		for _, x := range l.store.AllBindings() {
			out[string(x.Addr.Space)+" "+x.Addr.IP.String()] = l.store.Resolve(x.Device)
		}
		return out
	}
	is := func(what string, of identity.DeviceID) {
		t.Helper()
		l.want(what, whose(), map[string]identity.DeviceID{"s1 " + ip1: a, "s1 " + ip2: of, "s1 " + ip3: of, "s1 192.0.2.4": of, "s2 " + ip2: l.device(macC2).ID})
	}
	is("before", b)
	if _, err := l.merge(c, b, 205); err != nil { // so that it goes over two steps
		t.Fatal(err)
	}
	if _, err := l.merge(b, a, 210); err != nil {
		t.Fatal(err)
	}
	is("while they're one", a)
	made, _, err := l.split(a, macB, "", 220)
	if err != nil {
		t.Fatal(err)
	}
	is("once the MAC is split off", made)
	if _, err := l.merge(made, a, 230); err != nil {
		t.Fatal(err)
	}
	is("once that's undone", a)
	l.past[b] = identity.Past{}
	both := part(macB, "")
	both.MACs = append(both.MACs, part(macC2, "").MACs...)
	if _, err := l.unmerge(b, both, 240); err != nil {
		t.Fatal(err)
	}
	is("once the merge is undone too", b)
	if _, err := l.unmerge(c, part(macC2, ""), 250); err != nil {
		t.Fatal(err)
	}
	is("and the first one", b)
	l.want("the third one", l.device(macC2).ID, c)
}

// Rule: only what somebody has seen can be split off, and in an address space only what was seen there. Nobody would
// miss any other.
func TestSplitNeedsSomebodyWhoSawIt(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(5, ip1, macA, inSpace("s2")))
	a := l.device(macA).ID
	for _, tc := range []struct {
		hw    string
		space identity.SpaceID
		want  error
	}{{macA, "s3", identity.ErrNotSeen}, {macB, "s2", identity.ErrNotOwned}, {macA, "s2", nil}, {macA, "s2", identity.ErrNotOwned}} {
		if _, _, err := l.split(a, tc.hw, tc.space, 10); !errors.Is(err, tc.want) {
			t.Errorf("splitting off %s in %s: %v, want %v", tc.hw, tc.space, err, tc.want)
		}
	}
	l.want("the devices", len(l.store.AllDevices()), 3)
	l.want("the one in s2", []any{l.store.AllDevices()[2].FirstSeen, l.store.AllDevices()[2].LastSeen}, []any{at(5), at(5)})

	// An interface that only the switch itself has ever listed.
	id, _ := l.poll("", 20, macC, macC2)
	if _, _, err := l.split(id, macC2, "", 30); !errors.Is(err, identity.ErrNotSeen) {
		t.Errorf("splitting off what only a switch lists: %v, want ErrNotSeen", err)
	}
	// If a rule takes one of those away, it's not from now.
	l.names(named(identity.NameDHCP, 25, macC2, "kiosk"))
	l.pollOf(identity.Poll{
		Device: id, Address: key(ip1), Interfaces: at(30), At: at(40),
		Seen: map[identity.MAC]identity.Seen{mac(macC): {Answering: at(20), Anywhere: true, Listed: true}},
	}, macC, macC2)
	d := l.device(macC2)
	l.want("a host that said its name", []any{d.ID == id, d.FirstSeen, d.LastSeen}, []any{false, at(25), at(25)})
}

// Rule: a device that a user has decided about doesn't expire, until they take that back.
func TestExpiryKeepsWhatUsersDecided(t *testing.T) {
	t.Parallel()
	const year = 365 * 24 * time.Hour
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC))
	old, into := l.device(macB).ID, l.device(macA).ID
	if _, err := l.merge(old, into, 1); err != nil {
		t.Fatal(err)
	}
	l.want("after a year", types(l.expire(at(0).Add(year)).Events), "retired")
	l.want("the device that was merged", l.byID(into).Status, identity.StatusActive)
	if _, err := l.unmerge(old, part(macB, ""), 2); err != nil {
		t.Fatal(err)
	}
	l.store.Undecide(old)
	l.store.Undecide(into)
	l.want("once that's undone", types(l.expire(at(0).Add(year)).Events), "retired retired")
}

// Rule: a user can split off several MACs at once, or an address without one.
func TestUserSplitsOffMore(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC), answer(0, "192.0.2.9", noSource()))
	a := l.device(macA).ID
	for _, id := range []identity.DeviceID{l.device(macB).ID, l.device(macC).ID, l.provisional("192.0.2.9").ID} {
		if _, err := l.merge(id, a, 10); err != nil {
			t.Fatal(err)
		}
	}
	split := func(off identity.SplitOff, minute int) (identity.DeviceID, error) {
		st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", a)
		if err != nil {
			t.Fatal(err)
		}
		id, ch, err := l.eng.Split(st, a, off, at(minute))
		if err == nil {
			l.want("what's been taken apart", ch.Partings, []identity.Parting{{From: a, To: id, Addrs: off.Addrs}})
			l.commit(ch)
		}
		return id, err
	}
	two := identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: mac(macB)}, {MAC: mac(macC)}}}
	made, err := split(two, 20)
	if err != nil {
		t.Fatal(err)
	}
	l.want("owners", []any{l.device(macB).ID, l.device(macC).ID, l.device(macA).ID}, []any{made, made, a})
	l.want("holders", []any{l.holder(ip2).Device, l.holder(ip3).Device, l.holder("192.0.2.9").Device}, []any{made, made, a})
	alone, err := split(identity.SplitOff{Addrs: []identity.AddrKey{key("192.0.2.9")}}, 30)
	if err != nil {
		t.Fatal(err)
	}
	l.want("the device of the address", l.provisional("192.0.2.9").ID, alone)
	l.want("its status", l.byID(alone).Status, identity.StatusActive)

	for name, tc := range map[string]struct {
		off  identity.SplitOff
		want error
	}{
		"the last MAC":              {part(macA, ""), identity.ErrLastMAC},
		"nothing":                   {identity.SplitOff{}, identity.ErrNotOwned},
		"another device's MAC":      {two, identity.ErrNotOwned},
		"an address with a MAC":     {identity.SplitOff{Addrs: []identity.AddrKey{key(ip1)}}, identity.ErrNotOwned},
		"another device's address":  {identity.SplitOff{Addrs: []identity.AddrKey{key("192.0.2.9")}}, identity.ErrNotOwned},
		"two addresses without one": {identity.SplitOff{Addrs: []identity.AddrKey{key(ip1), key("192.0.2.9")}}, identity.ErrOneAddress},
	} {
		if _, err := split(tc.off, 40); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// Rule: what a user merged stays merged, whatever a polled device lists, and what a user split stays split.
func TestPollsLeaveAloneWhatUsersDecided(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC), arp(0, "192.0.2.4", macC2))
	poll := func(minute int, device identity.DeviceID) identity.Poll {
		return identity.Poll{Device: device, Address: key(ip1), New: true, Interfaces: at(minute - 1), Addresses: at(minute - 1), At: at(minute),
			Seen: map[identity.MAC]identity.Seen{mac(macA): {Answering: at(0), Anywhere: true}, mac(macB): {Anywhere: true, Strange: at(0)}}}
	}
	leg, host := l.device(macB).ID, l.device(macC).ID
	id, _ := l.pollOf(poll(10, ""), macA)
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Generation: 1})
	if _, err := l.merge(leg, id, 20); err != nil {
		t.Fatal(err)
	}
	// It has an address and a name of its own. Without the user, that would be reason enough.
	l.names(named(identity.NameDHCP, 21, macB, "uplink"))
	_, ch := l.pollOf(poll(30, id), macA, macB)
	l.want("the leg's owner after a poll", l.device(macB).ID, id)
	l.want("events", types(ch.Events), "")

	// The device doesn't list the leg's address, but it's still seen there, sweep after sweep.
	for minute := 40; minute < 400; minute += 30 {
		ch := l.apply(arp(minute, ip2, macB), arp(minute, ip1, macA))
		l.want("rows that were dropped", len(ch.Dropped), 0)
	}
	l.want("the leg's address", []any{l.holder(ip2).Device, l.holder(ip2).LastObserved}, []any{id, at(370)})

	// Split off again, it isn't taken any more, although the device lists its MAC and address.
	if _, err := l.unmerge(leg, part(macB, ""), 400); err != nil {
		t.Fatal(err)
	}
	p := poll(410, id)
	p.Seen[mac(macB)] = identity.Seen{Anywhere: true, Listed: true, AtInterface: true}
	_, ch = l.pollOf(p, macA, macB)
	l.want("the leg's owner after it's undone", l.device(macB).ID, leg)
	l.want("what isn't its own", ch.NotItsOwn, []identity.Claimed{{Host: identity.Host{Device: leg, MAC: mac(macB)}, Surely: true}})

	// Two that a user has merged can turn out to be a polled device themselves.
	if _, err := l.merge(host, l.device(macC2).ID, 420); err != nil {
		t.Fatal(err)
	}
	p = identity.Poll{Address: key(ip3), New: true, At: at(430), Seen: map[identity.MAC]identity.Seen{mac(macC): {Answering: at(0), Anywhere: true}}}
	other, _ := l.pollOf(p, macC, macB)
	l.want("the other polled device", []any{other, l.device(macC).ID, l.device(macB).ID}, []any{l.device(macC2).ID, other, leg})
	// It answers for others, like many routers. So the MAC that it's polled at isn't evidence at an address that it
	// doesn't list. The one that a user has merged into it is.
	l.want("rows that were dropped", len(l.apply(arp(440, "192.0.2.77", macC)).Dropped), 1)
	l.want("rows that were dropped", len(l.apply(arp(441, "192.0.2.78", macC2)).Dropped), 0)
}

// likeness is what an undone merge has to give back: everything but the generations and when it happened.
func (w *world) likeness() string {
	var b strings.Builder
	holder, past := map[identity.DeviceID][]string{}, map[identity.DeviceID][]string{}
	for _, x := range w.store.AllBindings() {
		if x.Open() {
			holder[x.Device] = append(holder[x.Device], fmt.Sprintf("%v by %v, last observed %v", x.Addr, x.MAC, x.LastObserved))
		} else if x.Device != "" {
			is := w.store.Resolve(x.Device) // whose page has it
			past[is] = append(past[is], fmt.Sprintf("%v by %v from %v until %v (%s)", x.Addr, x.MAC, x.OpenedAt, x.ClosedAt, x.CloseReason))
		}
	}
	for _, d := range w.store.AllDevices() {
		slices.Sort(holder[d.ID])
		if d.Status != identity.StatusMerged && len(holder[d.ID]) == 0 {
			// Whether it's still there, the absence rules and the expiry job find out. And its reverse DNS name
			// is that of the last address among those that are loaded.
			d.Status = "without an address"
			d.Names = slices.DeleteFunc(slices.Clone(d.Names), func(n identity.Name) bool { return n.Source == identity.NameRDNS })
		}
		fmt.Fprintf(&b, "%s is %s, %s, part of %q, leads to %s, at %s, randomized %v, conflicts %v\n", d.ID, d.Kind, d.Status, d.MergedInto, w.store.Resolve(d.ID), d.Site, d.Randomized, d.Conflicts)
		fmt.Fprintf(&b, "  seen from %v to %v, alive %v\n", d.FirstSeen, d.LastSeen, d.LastConfirmedAlive)
		for _, m := range d.MACs {
			fmt.Fprintf(&b, "  has %v %s: %v\n", m.MAC, m.Space, m.Presence)
		}
		for _, n := range d.Names {
			fmt.Fprintf(&b, "  goes by %s (%s) for %v %s\n", n.Name, n.Source, n.MAC, n.Space)
		}
		for _, h := range holder[d.ID] {
			fmt.Fprintf(&b, "  holds %s\n", h)
		}
		slices.Sort(past[d.ID])
		for _, h := range past[d.ID] {
			fmt.Fprintf(&b, "  held %s\n", h)
		}
	}
	return b.String()
}

// apart returns the addresses that a device's page has, though another one has the MAC address that had them.
func (w *world) apart() error {
	for _, x := range w.store.AllBindings() {
		if x.MAC.IsZero() || x.Device == "" {
			continue
		}
		is, owner := w.store.Resolve(x.Device), w.ownerIn(x.MAC, x.Addr.Space)
		if d, _ := w.store.Device(is); owner != "" && is != owner && d.Kind != identity.KindInfrastructure {
			return fmt.Errorf("%s has that %v was at %v from %v until %v, and the MAC is %s's", is, x.MAC, x.Addr, x.OpenedAt, x.ClosedAt, owner)
		}
	}
	return nil
}

// ownerIn returns the device that owns a MAC in an address space.
func (w *world) ownerIn(m identity.MAC, space identity.SpaceID) (id identity.DeviceID) {
	for _, d := range w.store.AllDevices() {
		for _, o := range d.MACs {
			if o.MAC == m && (o.Space == space || o.Space == "" && id == "") {
				id = d.ID
			}
			if o.MAC == m && o.Space == space {
				return id
			}
		}
	}
	return id
}

// Property: whatever users merge, split and take back, in whatever order, every address that a MAC has had is with the
// device that has the MAC, also the ones from long ago.
func TestPropertyAddressesGoWithTheirMAC(t *testing.T) {
	t.Parallel()
	split := 0
	for seed := range seeds(t, 6000) {
		r := rand.New(rand.NewPCG(seed, 23))
		s := anything(r)
		s.router = false
		var ops []step
		for range 12 {
			ops = append(ops, pick(r, step{undo: true}, step{split: pick(r, macA, macB, phone)}, step{split: pick(r, macA, macB, phone), space: pick[identity.SpaceID](r, "s1", "s2")},
				step{merge: [2]string{pick(r, macA, macB, phone, ip1, ip2), pick(r, macA, macB, phone)}}, step{merge: [2]string{pick(r, macA, macB, phone), pick(r, macA, macB, phone)}}))
		}
		s.check = func() func(*world, []item) error {
			left := ops
			return func(w *world, _ []item) error {
				for i := 0; i < 2 && len(left) > 0; i++ {
					n := len(w.decisions)
					if err := w.operate(left[0]); err != nil {
						return err
					}
					if len(w.decisions) > n && left[0].split != "" {
						split++
					}
					if err := w.apart(); err != nil {
						return fmt.Errorf("after %s%w", schedule{steps: left[:1]}, err)
					}
					left = left[1:]
				}
				return w.apart()
			}
		}
		s.exploreOnce(t, seed)
	}
	if split == 0 {
		t.Error("nothing was split")
	}
}

// alone returns all that's known of the device that has a MAC in an address space, apart from what depends on when it
// got its ID, and from whether it's still there if it has no address, unless standing asks for that: it's for the
// absence rules.
func (w *world) alone(hw string, space identity.SpaceID, standing bool) string {
	var b strings.Builder
	d, _ := w.store.Device(w.ownerIn(mac(hw), space))
	var open bool
	var had []string
	for _, x := range w.store.AllBindings() {
		if x.Device != "" && w.store.Resolve(x.Device) == d.ID {
			open = open || x.Open()
			x.ID, x.Device, x.Generation, x.GenerationAt = "", "", 0, time.Time{}
			had = append(had, fmt.Sprintf("  address %+v\n", x))
		}
	}
	switch {
	case standing && d.Status != identity.StatusActive:
		fmt.Fprintf(&b, "%s since %v, ", d.Status, d.StatusAt)
	case !open && !standing:
		d.Status = "without an address"
	}
	if len(d.Conflicts) > 0 {
		d.Site, d.SiteAt = "any of several", time.Time{} // nothing says which one it's at
	}
	fmt.Fprintf(&b, "%s, %s, at %s since %v, randomized %v, conflicts %v, seen from %v to %v, alive %v\n", d.Kind, d.Status, d.Site, d.SiteAt, d.Randomized, d.Conflicts, d.FirstSeen, d.LastSeen, d.LastConfirmedAlive)
	for _, m := range d.MACs {
		fmt.Fprintf(&b, "  has %v %s: %+v\n", m.MAC, m.Space, m.Presence)
	}
	for _, n := range d.Names {
		if n.Source != identity.NameRDNS || open {
			fmt.Fprintf(&b, "  name %+v\n", n)
		}
	}
	slices.Sort(had)
	return b.String() + strings.Join(had, "")
}

// leaves has the absence rules find a device gone: all of its addresses, and then the device. It reports when that was.
// The holder of a contested address stays.
func (w *world) leaves(id identity.DeviceID) (time.Time, error) {
	a := identity.Absence{Org: "org1"}
	var last time.Time
	for _, b := range w.store.AllBindings() {
		if b.Device != id || !b.Open() {
			continue
		}
		if b.Contested {
			return time.Time{}, nil
		}
		a.Closed = append(a.Closed, identity.Closure{Binding: b.ID, Addr: b.Addr, At: b.LastObserved.Add(2 * window)})
	}
	d, _ := w.store.Device(id)
	last = d.LastSeen.Add(2 * window)
	a.Stale = []identity.Staleness{{Device: id, At: last}}
	return last, w.applyAbsence(a)
}

// Property: once two are two again, everything about both is as if they had never been merged, whatever was seen of
// them before, meanwhile and afterwards. It makes no difference whether the merge is undone, or whether what the
// other one brought along is split off again.
func TestPropertyAsIfNeverMerged(t *testing.T) {
	t.Parallel()
	type host struct {
		mac    string
		spaces []identity.SpaceID
		ips    []string
	}
	for seed := range seeds(t, 4000) {
		r := rand.New(rand.NewPCG(seed, 24))
		one, two := host{macA, []identity.SpaceID{"s1"}, []string{ip1, v6a, "192.0.2.11"}}, host{macB, []identity.SpaceID{"s1", "s2"}, []string{ip2, v6b, "192.0.2.12"}}
		if r.IntN(3) == 0 {
			two = host{phone, []identity.SpaceID{"s1"}, []string{ip2, ip3}}
		}
		cloned := r.IntN(3) == 0 // the two are one MAC, in an address space each
		// Often, both use the same address, as two network cards of one computer do. While the two are one, nobody can say
		// which of them had it. But who had it before that stays.
		shared := !cloned && r.IntN(3) == 0
		if shared {
			two.ips = append(slices.Clone(two.ips), ip1, ip1)
		}
		if cloned {
			one.spaces, two.mac, two.spaces = []identity.SpaceID{"s1"}, macA, []identity.SpaceID{"s2"}
		}
		other := host{macC2, []identity.SpaceID{"s1", "s2"}, []string{"192.0.2.9"}}
		var log []string
		fail := func(format string, args ...any) {
			t.Fatalf("seed %d: %s\n%s", seed, fmt.Sprintf(format, args...), strings.Join(log, "\n"))
		}
		var worlds [3]*world                                        // never merged, undone, and split off again
		hold := pick(r, 24*time.Hour, 24*time.Hour, 30*time.Minute) // for how long nobody knows whose an answer without a MAC is
		for i := range worlds {
			w, err := schedule{hold: hold}.world()
			if err != nil {
				t.Fatal(err)
			}
			worlds[i] = w
		}
		evidence := func(h host) item {
			w := worlds[0]
			at, ip, space := w.now.Add(-time.Duration(r.IntN(50))*time.Minute), pick(r, h.ips...), pick(r, h.spaces...)
			var o identity.Observation
			switch r.IntN(8) {
			case 0:
				n := named(pick(r, identity.NameDHCP, identity.NameMDNS), 0, h.mac, pick(r, "alpha", "beta", "gamma"))
				n.ObservedAt, n.ReceivedAt, n.Space = at, w.now, space
				return item{name: &n}
			case 1:
				o = saw(identity.MethodSNMPFDB, 0, "", h.mac)
			case 2, 3:
				if o = answer(0, ip); shared {
					o = saw(identity.MethodARPSweep, 0, ip, h.mac) // an answer without a MAC could be from either
				}
			default:
				o = saw(pick(r, identity.MethodARPSweep, identity.MethodARP, identity.MethodNeighborTable), 0, ip, h.mac)
			}
			o.ObservedAt, o.ReceivedAt, o.Space, o.Site, o.Reporter = at, w.now, space, pick[identity.SiteID](r, "north", "south"), pick(r, "eye1", "eye2")
			return item{obs: &o}
		}
		all := func(f func(w *world) error) {
			for _, w := range worlds {
				if err := f(w); err != nil {
					fail("%v", err)
				}
			}
		}
		more := func(steps int) {
			for range steps {
				all(func(w *world) error { w.now = w.now.Add(20 * time.Minute); return nil })
				if h := pick(r, one, two); r.IntN(6) == 0 {
					ip := pick(r, h.ips...)
					log = append(log, "nobody answers at "+ip)
					// Evidence from before that would come too late for one that's gone, and not for one that's still
					// there because of the other.
					all(func(w *world) error { w.now = w.now.Add(2 * time.Hour); return w.absent(ip, 0) })
					continue
				}
				var batch []item
				for range 1 + r.IntN(3) {
					batch = append(batch, evidence(pick(r, one, one, two, two, other)))
					log = append(log, batch[len(batch)-1].String())
				}
				all(func(w *world) error { _, err := w.apply(batch); return err })
			}
		}
		first := []item{}
		for _, h := range []host{one, two} {
			for _, s := range h.spaces {
				o := saw(identity.MethodARPSweep, 0, h.ips[0], h.mac)
				o.ObservedAt, o.ReceivedAt, o.Space = worlds[0].now, worlds[0].now, s
				first = append(first, item{obs: &o})
				log = append(log, first[len(first)-1].String())
			}
		}
		all(func(w *world) error { _, err := w.apply(first); return err })
		if cloned {
			all(func(w *world) error { return w.operate(step{split: macA, space: "s2"}) })
			log = append(log, "a user splits off s2")
		}
		more(r.IntN(8))
		// Often, one or both are gone by the time of the merge, one after the other, and one can have left the inventory.
		type standing struct {
			since time.Time
			gone  bool
		}
		was := map[*host]standing{}
		device := func(w *world, h *host) identity.Device {
			d, _ := w.store.Device(w.ownerIn(mac(h.mac), h.spaces[0]))
			return d
		}
		if r.IntN(2) == 0 {
			order := []*host{&one, &two}
			if r.IntN(2) == 0 {
				slices.Reverse(order)
			}
			for i, h := range order[:1+r.IntN(2)] {
				all(func(w *world) error {
					w.now = w.now.Add(2 * time.Hour)
					if i > 0 { // it was there for longer
						o := saw(identity.MethodARPSweep, 0, h.ips[0], h.mac)
						o.ObservedAt, o.ReceivedAt, o.Space = w.now, w.now, h.spaces[0]
						if _, err := w.apply([]item{{obs: &o}}); err != nil {
							return err
						}
						w.now = w.now.Add(2 * time.Hour)
					}
					_, err := w.leaves(device(w, h).ID)
					return err
				})
				log = append(log, h.mac+" leaves")
				if r.IntN(3) == 0 {
					log = append(log, "three months later")
					all(func(w *world) error {
						w.now = w.now.Add(100 * 24 * time.Hour)
						return w.other(step{expire: true})
					})
				}
			}
			// What's seen from now on is seen after both have left. What isn't comes late, see below.
			all(func(w *world) error { w.now = w.now.Add(time.Hour); return nil })
			for _, h := range order {
				d := device(worlds[0], h)
				was[h] = standing{d.StatusAt, d.Status != identity.StatusActive}
			}
		}
		looked := false // whether the absence rules have decided something since the merge
		tardy := false  // whether something from before the merge arrived after it
		late := func(h *host) {
			from, to := was[&one].since, was[&two].since
			if to.Before(from) {
				from, to = to, from
			}
			if from.IsZero() || worlds[0].now.Sub(from) > 24*time.Hour {
				return
			}
			o := saw(identity.MethodARPSweep, 0, h.ips[0], h.mac)
			o.ObservedAt = from.Add(time.Duration(r.Float64() * float64(to.Sub(from)+time.Hour))).Truncate(time.Second)
			o.ReceivedAt, o.Space = worlds[0].now, h.spaces[0]
			tardy = true
			log = append(log, "late: "+item{obs: &o}.String())
			all(func(w *world) error { _, err := w.apply([]item{{obs: &o}}); return err })
		}
		x, y := one, two
		if r.IntN(2) == 0 {
			x, y = two, one
		}
		log = append(log, fmt.Sprintf("a user merges %s %v into %s %v", y.mac, y.spaces, x.mac, x.spaces))
		scope := func(h host) (space identity.SpaceID) {
			if cloned && h.spaces[0] == "s2" {
				space = "s2"
			}
			return space
		}
		// had says which of the two had an address at some time, as the page about an address does.
		type moment struct {
			addr identity.AddrKey
			at   time.Time
		}
		had := func(w *world, m moment) string {
			var who []string
			all := w.store.AllBindings()
			for _, b := range all {
				if b.ClosedAt.Equal(m.at) && slices.ContainsFunc(all, func(o identity.Binding) bool { return o.Addr == b.Addr && o.ID != b.ID && o.OpenedAt.Equal(m.at) }) {
					continue // the next one was there by then
				}
				if b.Addr == m.addr && !b.MAC.IsZero() && b.CloseReason != identity.CloseContested && !b.OpenedAt.After(m.at) && (b.Open() || !b.ClosedAt.Before(m.at)) {
					if id := w.store.Resolve(b.Device); !slices.Contains(who, string(id)) {
						who = append(who, string(id))
					}
				}
			}
			for i, id := range who {
				for _, h := range []*host{&one, &two} {
					if id == string(device(w, h).ID) {
						who[i] = h.mac + string(h.spaces[0])
					}
				}
			}
			slices.Sort(who)
			return strings.Join(who, " and ")
		}
		// Bindings from before the merge keep their IDs. An older merge can have them in its record too.
		ids := map[identity.BindingID]identity.Binding{}
		for _, b := range worlds[1].store.AllBindings() {
			ids[b.ID] = b
		}
		days := map[*host][]time.Time{}
		for _, h := range []*host{&one, &two} {
			days[h] = worlds[0].store.SeenOn(device(worlds[0], h).ID)
		}
		before := map[moment]string{}
		for _, b := range worlds[0].store.AllBindings() {
			for _, t := range []time.Time{b.OpenedAt, b.OpenedAt.Add(b.LastHeld().Sub(b.OpenedAt) / 2), b.LastHeld()} {
				// Two that were seen there at the very same moment have taken turns: either answer is right.
				turns := slices.ContainsFunc(worlds[0].store.AllBindings(), func(o identity.Binding) bool {
					return o.Addr == b.Addr && o.ID != b.ID && (o.OpenedAt.Equal(t) || o.LastHeld().Equal(t))
				})
				if m := (moment{b.Addr, t}); t.Before(worlds[0].now) && !turns {
					before[m] = had(worlds[0], m)
				}
			}
		}
		for i, w := range worlds[1:] {
			from, into := w.ownerIn(mac(y.mac), y.spaces[0]), w.ownerIn(mac(x.mac), x.spaces[0])
			stays, _ := w.store.Device(into)
			goes, _ := w.store.Device(from)
			d := decision{old: from, id: from, off: w.has(from), was: w.past(&stays, &goes)}
			if err := w.change(func(st *identity.State) (*identity.Changes, error) { return w.eng.Merge(st, from, into, w.now) }, from, into); err != nil {
				fail("merging in world %d: %v", i+1, err)
			}
			w.decisions = []decision{d}
			if got := w.store.Resolve(from); got != into {
				fail("%s leads to %s, want %s", from, got, into)
			}
		}
		if r.IntN(2) == 0 {
			late(pick(r, &one, &two))
		}
		if len(was) == 0 || r.IntN(2) == 0 {
			lines := len(log)
			more(r.IntN(8))
			looked = slices.ContainsFunc(log[lines:], func(l string) bool { return strings.HasPrefix(l, "nobody answers") })
		}
		log = append(log, "they're two again")
		if err := worlds[1].undo(); err != nil {
			fail("undoing it: %v", err)
		}
		if w := worlds[2]; scope(y) == "" && cloned {
			// Then it's what's left that has one address space only.
			if err := w.operate(step{split: x.mac, space: scope(x)}); err != nil {
				fail("splitting it: %v", err)
			}
		} else if err := w.operate(step{split: y.mac, space: scope(y)}); err != nil {
			fail("splitting it: %v", err)
		}
		// If the other one's MAC was seen at an address while they were one, nobody can tell whose it was when.
		same := func(when string) {
			for m, want := range before {
				// What turned up late counts too, as far as it does if they've never been one.
				if got := had(worlds[1], m); want != "" && got != want && got != had(worlds[0], m) {
					fail("%s, %v had %v at %v, and before the merge that was %v (never merged: %s)", when, got, m.addr, m.at, want, had(worlds[0], m))
				}
			}
			used := map[string]bool{}
			for _, b := range worlds[1].store.AllBindings() {
				k := fmt.Sprint(b.Addr, b.Generation)
				if was, known := ids[b.ID]; known && was.Device != "" && !was.MAC.IsZero() && b.OpenedAt.After(was.OpenedAt) {
					fail("%s, %s was there from %v on, and now it's from %v", when, b.ID, was.OpenedAt, b.OpenedAt)
				}
				if b.Generation > 0 && used[k] {
					fail("%s, two bindings at %v have the generation %d", when, b.Addr, b.Generation)
				}
				used[k] = true
			}
			// On which days each was seen. On some since the merge, nobody can say: the page says so.
			for _, h := range []*host{&one, &two} {
				is, want := worlds[1].store.SeenOn(device(worlds[1], h).ID), worlds[0].store.SeenOn(device(worlds[0], h).ID)
				// Whoever had an address before and after a day was there on it, as long as somebody was. Here, the absence
				// rules don't look all the time.
				held := func(day time.Time) bool {
					return slices.ContainsFunc(worlds[0].store.AllBindings(), func(b identity.Binding) bool {
						return b.Device == device(worlds[0], h).ID && b.OpenedAt.Before(day.Add(24*time.Hour)) && b.LastObserved.After(day)
					})
				}
				for _, day := range is {
					if !slices.ContainsFunc(want, day.Equal) && !shared && !tardy && !held(day) {
						fail("%s, %s was seen on %v, and if it had never been merged, it wasn't", when, h.mac, day)
					}
				}
				for _, day := range days[h] {
					if !slices.ContainsFunc(is, day.Equal) {
						fail("%s, %s wasn't seen on %v any more, before the merge", when, h.mac, day)
					}
				}
			}
			if shared {
				return
			}
			for _, h := range []*host{&one, &two, &other} {
				// One that was gone is gone again, unless it was seen since. If it was, and the absence rules have looked
				// while the two were one, they had more to go by.
				stood := was[h].gone && (!looked || !device(worlds[0], h).LastSeen.After(was[h].since))
				for i, w := range worlds[1:] {
					if i == 1 && len(was) > 0 {
						continue // a split doesn't know how they stood before
					}
					want, got := worlds[0].alone(h.mac, h.spaces[0], stood), w.alone(h.mac, h.spaces[0], stood)
					if tardy {
						// Whether an address is still somebody's after late evidence depends on whether that one was there
						// by then, and the two together may have been. And whose an answer without a MAC is, depends on that.
						// So only how they stand is the same. One that still has an address is there until the absence rules
						// look.
						want, _, _ = strings.Cut(strings.Replace(want, ", active,", ", without an address,", 1), ", at ")
						got, _, _ = strings.Cut(strings.Replace(got, ", active,", ", without an address,", 1), ", at ")
						if stood && slices.ContainsFunc(w.store.AllBindings(), func(b identity.Binding) bool { return b.Open() && b.Device == device(w, h).ID }) {
							continue
						}
					}
					if got != want {
						fail("%s, %s isn't as if they had never been merged, after %s (-never +once):\n%s", when, h.mac, []string{"undoing it", "a split"}[i], cmp.Diff(strings.Split(want, "\n"), strings.Split(got, "\n")))
					}
				}
			}
		}
		same("right after")
		if tardy {
			continue // the absence rules would have to look at one that has no address
		}
		more(r.IntN(6))
		same("some time later")
	}
}

// Property: whatever is split off, somebody has seen it, and also what stays. Nobody else could ever find that one of the
// two is gone.
func TestPropertyNoGhostsAfterASplit(t *testing.T) {
	t.Parallel()
	done, refused := 0, 0
	for seed := range seeds(t, 2000) {
		r := rand.New(rand.NewPCG(seed, 25))
		w, err := schedule{hold: 24 * time.Hour}.world()
		if err != nil {
			t.Fatal(err)
		}
		macs, spaces := []string{macA, macB}[:1+r.IntN(2)], []identity.SpaceID{"s1", "s2", "s3"}
		seen := map[identity.OwnedMAC]bool{}
		for _, m := range macs {
			for i, s := range r.Perm(len(spaces))[:1+r.IntN(len(spaces))] {
				o := saw(identity.MethodARPSweep, 0, map[string]string{macA: ip1, macB: ip2}[m], m)
				o.ObservedAt, o.ReceivedAt, o.Space = w.now.Add(time.Duration(i-10)*time.Minute), w.now, spaces[s]
				if _, err := w.apply([]item{{obs: &o}}); err != nil {
					t.Fatal(err)
				}
				seen[identity.OwnedMAC{MAC: mac(m), Space: spaces[s]}] = true
			}
		}
		id := w.owner(macA)
		if len(macs) == 2 {
			if err := w.operate(step{merge: [2]string{macB, macA}}); err != nil {
				t.Fatal(err)
			}
		}
		var off identity.SplitOff
		gone, valid := map[identity.OwnedMAC]bool{}, true
		for _, m := range macs {
			switch r.IntN(4) {
			case 0: // everywhere
				off.MACs = append(off.MACs, identity.OwnedMAC{MAC: mac(m)})
				for k := range seen {
					if k.MAC == mac(m) {
						gone[k] = true
					}
				}
			case 1, 2: // some address spaces
				for _, s := range r.Perm(len(spaces))[:1+r.IntN(len(spaces))] {
					k := identity.OwnedMAC{MAC: mac(m), Space: spaces[s]}
					off.MACs, gone[k], valid = append(off.MACs, k), true, valid && seen[k]
				}
			}
		}
		if len(off.MACs) == 0 {
			continue
		}
		stays := 0
		for k := range seen {
			if !gone[k] {
				stays++
			}
		}
		var made identity.DeviceID
		err = w.change(func(st *identity.State) (ch *identity.Changes, err error) {
			made, ch, err = w.eng.Split(st, id, off, w.now)
			return ch, err
		}, id)
		if want := valid && stays > 0; (err == nil) != want || err != nil && possible(err) != nil {
			t.Fatalf("seed %d: of %v, splitting off %v gives %v, and it's possible: %v", seed, seen, off.MACs, err, want)
		}
		if err != nil {
			refused++
			continue
		}
		done++
		for _, id := range []identity.DeviceID{id, made} {
			d, _ := w.store.Device(id)
			if !slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool {
				return slices.ContainsFunc(m.Presence, func(p identity.Presence) bool { return len(p.Sources) > 0 })
			}) {
				t.Fatalf("seed %d: of %v, %v was split off, and nobody has ever seen %s: %+v", seed, seen, off.MACs, id, d.MACs)
			}
		}
	}
	if done == 0 || refused == 0 {
		t.Errorf("%d were split, and %d weren't", done, refused)
	}
}

// Property: a merge that's undone at once leaves everything as it was.
func TestPropertyUndoneMergeLeavesNothing(t *testing.T) {
	t.Parallel()
	undone := 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 21))
		s := anything(r)
		merge := [2]string{pick(r, macA, macB, phone, ip1, ip2), pick(r, macA, macB, phone)}
		var before, after string
		s.check = func() func(*world, []item) error {
			return func(w *world, _ []item) error {
				n := len(w.decisions)
				before = w.likeness()
				if err := w.operate(step{merge: merge}); err != nil || len(w.decisions) == n {
					return err
				}
				if err := w.undo(); err != nil {
					return err
				}
				undone++
				if after = w.likeness(); after != before {
					return fmt.Errorf("after merging %s into %s and undoing it (-before +after):\n%s", merge[0], merge[1],
						cmp.Diff(strings.Split(before, "\n"), strings.Split(after, "\n")))
				}
				return nil
			}
		}
		s.exploreOnce(t, seed)
	}
	if undone == 0 {
		t.Error("nothing was merged")
	}
}

// Property: no poll undoes what users have decided. What they put together stays together, and what they
// took apart stays apart.
func TestPropertyPollsLeaveDecisionsAlone(t *testing.T) {
	t.Parallel()
	hosts := []string{macA, macB, macC2, phone, phone2}
	ips := []string{ip1, ip2, ip3, "192.0.2.4"}
	decided, polled := 0, 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 22))
		w, err := schedule{hold: 24 * time.Hour}.world()
		if err != nil {
			t.Fatal(err)
		}
		var log []string
		fail := func(format string, args ...any) {
			t.Fatalf("seed %d: %s\n%s", seed, fmt.Sprintf(format, args...), strings.Join(log, "\n"))
		}
		switches := map[string]identity.DeviceID{} // by the address that they're polled at
		answered := map[string]bool{}
		// decidedOn has the owners of the MACs that a user has decided about: the marked ones, and all of the
		// devices that the last decision was about. A polled device has the others from polls.
		decidedOn := func(last decision) map[string]identity.DeviceID {
			about := []identity.DeviceID{w.store.Resolve(last.old), w.store.Resolve(last.id), w.store.Resolve(last.made)}
			out := map[string]identity.DeviceID{}
			for _, d := range w.store.AllDevices() {
				for _, m := range d.MACs {
					if m.ByHand || d.Kind == identity.KindMAC && slices.Contains(about, d.ID) {
						out[m.MAC.String()] = d.ID
					}
				}
			}
			return out
		}
		var have map[string]identity.DeviceID
		for range 5 + r.IntN(25) {
			w.now = w.now.Add(10 * time.Minute)
			var last *decision
			switch r.IntN(8) {
			case 0, 1, 2:
				o := saw(identity.MethodARPSweep, 0, pick(r, ips...), pick(r, hosts...))
				o.ObservedAt, o.ReceivedAt = w.now, w.now
				if _, err := w.apply([]item{{obs: &o}}); err != nil {
					fail("%v", err)
				}
				log = append(log, item{obs: &o}.String())
			case 3:
				n := named(identity.NameDHCP, 0, pick(r, hosts...), pick(r, "alpha", "beta"))
				n.ObservedAt, n.ReceivedAt = w.now, w.now
				if _, err := w.apply([]item{{name: &n}}); err != nil {
					fail("%v", err)
				}
				log = append(log, item{name: &n}.String())
			case 4:
				last = &decision{}
				if n := len(w.decisions); n > 0 {
					*last = w.decisions[n-1] // this is what an undo takes back
				}
				s := pick(r, step{undo: true}, step{split: pick(r, hosts...)}, step{merge: [2]string{pick(r, hosts...), pick(r, hosts...)}}, step{merge: [2]string{pick(r, hosts...), pick(r, hosts...)}})
				if err := w.operate(s); err != nil {
					fail("%v", err)
				}
				if n := len(w.decisions); n > 0 && !s.undo {
					*last = w.decisions[n-1]
				}
				log = append(log, schedule{steps: []step{s}}.String())
			default:
				polled++
				i := r.IntN(2)
				ip := ips[i]
				p := identity.Poll{Org: "org1", Device: switches[ip], Address: key(ip), Seen: map[identity.MAC]identity.Seen{}, New: r.IntN(2) == 0, Interfaces: w.now, Addresses: w.now, Space: "s1", Site: "north", At: w.now, Reporter: "sw" + ip}
				some := func(list []string) (out []string) {
					for _, x := range list {
						if r.IntN(2) == 0 {
							out = append(out, x)
						}
					}
					return out
				}
				for _, m := range some(hosts) {
					p.MACs = append(p.MACs, mac(m))
				}
				for _, m := range some(hosts) {
					x := identity.Seen{Anywhere: r.IntN(3) > 0, Listed: r.IntN(2) == 0, AtInterface: r.IntN(3) == 0, Elsewhere: r.IntN(3) == 0}
					if r.IntN(3) == 0 {
						x.Strange = w.now
					}
					if r.IntN(4) == 0 {
						x.Left = w.now
					}
					p.Seen[mac(m)] = x
				}
				if answered[ip] || r.IntN(3) > 0 { // that stays known
					answered[ip] = true
					p.Seen[mac(hosts[i])] = identity.Seen{Answering: at(0), Anywhere: true, Listed: true}
				}
				st, err := w.eng.LoadPoll(t.Context(), w.store, p)
				if err != nil {
					fail("%v", err)
				}
				id, ch, err := w.eng.ApplyPoll(st, p, w.now)
				if err == nil {
					err = w.commit(ch)
				}
				if err != nil {
					fail("%v", err)
				}
				switches[ip] = id
				log = append(log, fmt.Sprintf("poll at %s: %s has %v, new %v, seen %+v", ip, id, p.MACs, p.New, p.Seen))
			}
			if last != nil {
				have = decidedOn(*last)
				decided += len(have)
				continue
			}
			for m, id := range have {
				if is := w.owner(m); is != id {
					fail("%s was %s's, and now it's %s's", m, id, is)
				}
			}
		}
	}
	if decided == 0 || polled == 0 {
		t.Errorf("%d decisions and %d polls", decided, polled)
	}
}
