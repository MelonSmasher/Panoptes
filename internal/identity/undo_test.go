package identity_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: undoing a merge gives each device the addresses back that it had, also one that both have used since. What was
// before the merge keeps its ID, and which of the two it was after that, nobody can say.
func TestUndoneMergeGivesASharedAddressBack(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(20, ip1, macA))
	a, b, was := l.device(macA).ID, l.device(macB).ID, l.holder(ip1)
	if _, err := l.merge(b, a, 30); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(40, ip1, macB), arp(50, ip1, macA), arp(60, ip1, macB))
	l.want("the merged device has it all along", l.holder(ip1).ID, was.ID)
	ch, err := l.unmerge(b, part(macB, ""), 70)
	if err != nil {
		t.Fatal(err)
	}
	l.want("what nobody can say", ch.Partings[0].Shared, []identity.SharedTime{{Addr: key(ip1), From: at(30), To: at(60)}})
	now := l.holder(ip1)
	l.want("who has it", []any{now.Device, now.MAC, now.OpenedAt, len(now.Earlier), now.Generation}, []any{b, mac(macB), at(30), 0, l.store.Address(key(ip1)).Generation})
	for _, x := range l.store.AllBindings() {
		if x.ID == was.ID {
			l.want("who had it", []any{x.Device, x.MAC, x.OpenedAt, x.ClosedAt, x.LastBound, len(x.Earlier), x.Generation}, []any{a, mac(macA), at(0), at(30), at(20), 0, was.Generation})
			return
		}
	}
	t.Error("the binding from before the merge is gone")
}

// Rule: merges on top of each other are undone from the newest to the oldest, and each time everything is right again,
// also at an address that all of them used.
func TestUndoneMergesOnTopOfEachOther(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macB), arp(0, ip2, macA), arp(0, ip3, macC), arp(10, ip1, macB))
	a, b, c, was := l.device(macA).ID, l.device(macB).ID, l.device(macC).ID, l.holder(ip1).ID
	who := func(when string, want ...identity.DeviceID) {
		t.Helper()
		var got []any
		var wanted []any
		for i, minute := range []int{5, 35, 45} {
			var id identity.DeviceID
			for _, x := range l.store.AllBindings() {
				if x.Addr == key(ip1) && !x.OpenedAt.After(at(minute)) && (x.Open() || x.ClosedAt.After(at(minute))) {
					id = l.store.Resolve(x.Device)
				}
			}
			got, wanted = append(got, id), append(wanted, want[i])
		}
		l.want(when, got, wanted)
	}
	if _, err := l.merge(b, a, 20); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(30, ip1, macA))
	if _, err := l.merge(c, a, 40); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(50, ip1, macC))
	who("as one", a, a, a)
	if _, err := l.unmerge(c, part(macC, ""), 60); err != nil {
		t.Fatal(err)
	}
	who("the newest is undone", a, a, c)
	if _, err := l.unmerge(b, part(macB, ""), 70); err != nil {
		t.Fatal(err)
	}
	who("both are undone", b, a, c)
	for _, x := range l.store.AllBindings() {
		if x.ID == was {
			l.want("the first one still has its ID", x.Device, b)
		}
	}
}

// Rule: each of the two stands as it did before the merge, whatever has happened to the other one since.
func TestUndoneMergeOfTwoThatWereGone(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		late  int // when the one that left first was still seen, if that only turned out after the merge
		want  identity.DeviceStatus
		since time.Time
	}{"nothing new": {0, identity.StatusStale, at(100)}, "it was seen after it had left": {150, identity.StatusActive, at(150)}, "before that": {90, identity.StatusStale, at(100)}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
			a, b := l.device(macA).ID, l.device(macB).ID
			for i, id := range []identity.DeviceID{b, a} {
				d := l.byID(id)
				d.Status, d.StatusAt = identity.StatusStale, at(100+i*100)
				l.store.PutDevice(d)
				x := l.holder(map[identity.DeviceID]string{a: ip1, b: ip2}[id])
				x.ClosedAt, x.CloseReason = d.StatusAt, identity.CloseAbsent
				l.store.PutBinding(x)
			}
			if _, err := l.merge(b, a, 300); err != nil {
				t.Fatal(err)
			}
			if tc.late > 0 {
				o := arp(tc.late, ip2, macB)
				o.ReceivedAt = at(310)
				l.apply(o)
			}
			if _, err := l.unmerge(b, part(macB, ""), 320); err != nil {
				t.Fatal(err)
			}
			l.want("the one that left first", []any{l.byID(b).Status, l.byID(b).StatusAt}, []any{tc.want, tc.since})
			l.want("the other one", []any{l.byID(a).Status, l.byID(a).StatusAt}, []any{identity.StatusStale, at(200)})
		})
	}
}

// Rule: since when each of the two has been there is its own, too.
func TestUndoneMergeOfTwoThatAreThere(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(20, ip2, macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	was := []time.Time{l.byID(a).StatusAt, l.byID(b).StatusAt}
	if was[0].Equal(was[1]) {
		t.Fatalf("both have been there since %v", was[0])
	}
	for _, x := range [][2]identity.DeviceID{{b, a}, {a, b}} {
		if _, err := l.merge(x[0], x[1], 30); err != nil {
			t.Fatal(err)
		}
		l.apply(arp(40, ip1, macA), arp(40, ip2, macB))
		if _, err := l.unmerge(x[0], part(map[identity.DeviceID]string{a: macA, b: macB}[x[0]], ""), 50); err != nil {
			t.Fatal(err)
		}
		l.want("since when they're there", []time.Time{l.byID(a).StatusAt, l.byID(b).StatusAt}, was)
	}
}

// Rule: somebody else's address stays that. A contested binding was never what's looked up there, and no half of it is.
func TestUndoneMergeOfAContestedAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macC), arp(0, ip2, macA), arp(0, ip3, macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	x := l.holder(ip2)
	x.ID, x.Addr, x.Generation, x.GenerationAt, x.OpenedAt, x.ClosedAt, x.CloseReason = "contested", key(ip1), 0, time.Time{}, at(5), at(10), identity.CloseContested
	x.LastBound, x.LastObserved, x.LastConfirmedAlive = at(10), at(10), time.Time{}
	l.store.PutBinding(x)
	if _, err := l.merge(b, a, 20); err != nil {
		t.Fatal(err)
	}
	x.MAC, x.Earlier, x.ClosedAt, x.LastBound, x.LastObserved = mac(macB), []identity.MAC{mac(macA)}, at(30), at(30), at(30)
	l.store.PutBinding(x)
	l.closeAbsent(ip1, 40)
	if _, err := l.unmerge(b, part(macB, ""), 50); err != nil {
		t.Fatal(err)
	}
	halves := 0
	for _, x := range l.store.AllBindings() {
		if x.CloseReason == identity.CloseContested {
			halves++
			l.want("the generation of "+string(x.ID), x.Generation, int64(0))
		}
	}
	l.want("its halves", halves, 2)
}

// Rule: what each is called by its addresses is right away as if they had never been one, also if one's only address has gone
// to the other one meanwhile.
func TestUndoneMergeAndTheNamesOfAddresses(t *testing.T) {
	t.Parallel()
	var called [2][2][]string
	l := newLab(t)
	for i := range called {
		l = newLab(t)
		l.apply(arp(0, ip2, macA), arp(0, ip1, macB)) // B's sorts first
		l.lookups(looked(1, ip2, "gate.example.com"), looked(1, ip1, "printer.example.com"))
		a, b := l.device(macA).ID, l.device(macB).ID
		if i == 1 {
			if _, err := l.merge(b, a, 20); err != nil {
				t.Fatal(err)
			}
		}
		l.lookups(looked(15, ip1, "renamed.example.com")) // it arrives late
		l.apply(arp(40, ip1, macA))
		if i == 1 {
			if _, err := l.unmerge(b, part(macB, ""), 50); err != nil {
				t.Fatal(err)
			}
		}
		for k, id := range []identity.DeviceID{a, b} {
			for _, n := range l.byID(id).Names {
				called[i][k] = append(called[i][k], n.Name)
			}
		}
	}
	l.want("what the two are called", called[1], called[0])
}

// Rule: that an address was shared shows, also if it still has the ID of a device that had been merged before.
func TestUndoneMergeSharesWithAnEarlierPart(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC))
	a, b, d := l.device(macA).ID, l.device(macB).ID, l.device(macC).ID
	x := l.holder(ip3)
	x.ID, x.Addr, x.OpenedAt, x.ClosedAt, x.CloseReason, x.LastBound, x.LastObserved = "old", key("192.0.2.77"), at(1), at(9), identity.CloseAbsent, at(9), at(9)
	l.store.PutAddress(identity.Address{Key: x.Addr, Generation: x.Generation})
	l.store.PutBinding(x)
	if _, err := l.merge(d, a, 10); err != nil {
		t.Fatal(err)
	}
	x.Device = d // as it stays, if it isn't the last one that has ended
	l.store.PutBinding(x)
	if _, err := l.merge(b, a, 20); err != nil {
		t.Fatal(err)
	}
	x.Earlier, x.LastBound, x.LastObserved, x.ClosedAt = []identity.MAC{mac(macB)}, at(35), at(35), at(36)
	l.store.PutBinding(x)
	ch, err := l.unmerge(b, part(macB, ""), 50)
	if err != nil {
		t.Fatal(err)
	}
	l.want("what nobody can say", ch.Partings[0].Shared, []identity.SharedTime{{Addr: x.Addr, From: at(20), To: at(35)}})
	for _, y := range l.store.AllBindings() {
		if y.ID == x.ID {
			l.want("whose it is", []any{y.Device, len(y.Earlier)}, []any{d, 0})
		}
	}
}

// Rule: a poll says that a device was there on a day, and leaves no other trace. So an undo takes no day from one that's polled.
func TestUndoneMergeKeepsTheDaysOfAPolledDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	const day = 24 * 60
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(b, a, 20); err != nil {
		t.Fatal(err)
	}
	d := l.byID(a)
	d.Kind = identity.KindInfrastructure
	l.store.PutDevice(d)
	poll := identity.Poll{Org: "org1", Device: a, Space: "s1", Site: "north", At: at(2 * day), Name: "switch"}
	st, err := l.eng.LoadPoll(t.Context(), l.store, poll)
	if err != nil {
		t.Fatal(err)
	}
	_, ch, err := l.eng.ApplyPoll(st, poll, at(2*day))
	if err != nil {
		t.Fatal(err)
	}
	l.commit(ch)
	l.want("while they're one", l.seenOn(a), "0 2")
	l.closeAbsent(ip1, 100)
	l.apply(arp(4*day, ip1, macA))
	if _, err := l.unmerge(b, part(macB, ""), 4*day+10); err != nil {
		t.Fatal(err)
	}
	l.want("afterwards", l.seenOn(a), "0 2 4")
}
