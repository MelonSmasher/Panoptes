package identity_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// gone has a polled device go out of service, as the review of the switches does: nobody asks it any more, so what it
// said about its addresses ends.
func (l *lab) gone(id identity.DeviceID, minute int) {
	l.Helper()
	a := identity.Absence{Org: "org1", Stale: []identity.Staleness{{Device: id, At: at(minute)}}}
	for _, b := range l.store.AllBindings() {
		if b.Device == id && b.Open() {
			a.Closed = append(a.Closed, identity.Closure{Binding: b.ID, Addr: b.Addr, At: at(minute), Unwatched: true})
		}
	}
	st, err := l.eng.LoadAbsence(context.Background(), l.store, a)
	if err != nil {
		l.Fatal(err)
	}
	ch, err := l.eng.ApplyAbsence(st, a, at(minute))
	if err != nil {
		l.Fatal(err)
	}
	l.commit(ch)
}

func (l *lab) hasAll(id identity.DeviceID) (off identity.SplitOff) {
	d := l.byID(id)
	for _, m := range d.MACs {
		off.MACs = append(off.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
	}
	for _, b := range l.store.AllBindings() {
		if b.Device == id && b.MAC.IsZero() && !slices.Contains(off.Addrs, b.Addr) {
			off.Addrs = append(off.Addrs, b.Addr)
		}
	}
	return off
}

// Rule: a switch that somebody has added again is one with its old record, if they say so, and it's two again if they
// take that back. It lists the same MACs in both, and only the older record has them.
func TestOneSwitchAgain(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	first, _ := l.poll("", 0, macA, macB)
	l.gone(first, 60)
	again, _ := l.poll("", 100, macA, macB)
	if again == first || len(l.byID(again).MACs) != 0 || len(l.byID(first).MACs) != 2 {
		t.Fatalf("the second record is %s with %v, and the first %s with %v", again, l.byID(again).MACs, first, l.byID(first).MACs)
	}
	before := []identity.Device{l.byID(first), l.byID(again)}
	off := l.hasAll(again)
	if _, err := l.merge(again, first, 200); !errors.Is(err, identity.ErrInfrastructure) {
		t.Errorf("two switches are merged like hosts: %v", err)
	}
	if _, err := l.mergeWith(l.eng.MergePolled, again, first, 200); err != nil {
		t.Fatal(err)
	}
	one := l.byID(first)
	l.want("which it is", []any{l.store.Resolve(again), one.Kind, one.Status, one.FirstSeen, one.LastSeen, len(one.MACs)}, []any{first, identity.KindInfrastructure, identity.StatusActive, at(0), at(100), 2})
	if id, _ := l.poll(first, 210, macA, macB); id != first {
		t.Errorf("the next poll makes it %s", id)
	}
	if _, err := l.unmerge(again, off, 300); err != nil {
		t.Fatal(err)
	}
	is := l.byID(first)
	l.want("the first one's MACs", len(is.MACs), 2)
	l.want("the first one's beginning", is.FirstSeen, at(0))
	is = l.byID(again)
	l.want("the second one", []any{is.Kind, is.Status, is.FirstSeen, len(is.MACs)}, []any{identity.KindInfrastructure, identity.StatusActive, before[1].FirstSeen, 0})
	// No reading puts them together, and each one's goes on.
	if id, _ := l.poll(again, 310, macA, macB); id != again {
		t.Errorf("the next poll of the second one makes it %s", id)
	}
	l.want("the first one is still there", l.store.Resolve(first), first)

	for name, pair := range map[string][2]identity.DeviceID{"a host into a switch": {l.host(macC, ip3), first}, "a switch into a host": {first, l.host(macC, ip3)}} {
		if _, err := l.mergeWith(l.eng.MergePolled, pair[0], pair[1], 400); !errors.Is(err, identity.ErrNotInfrastructure) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func (l *lab) host(hw, ip string) identity.DeviceID {
	l.Helper()
	l.apply(arp(390, ip, hw))
	return l.device(hw).ID
}

// Property: if it's taken back before anything else is read, everything is as if the two had never been one, whichever
// was merged into the other, and whichever has the MACs.
func TestPropertyOneSwitchAsIfNeverMerged(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 2000) {
		r := rand.New(rand.NewPCG(seed, 31))
		var story []string
		l := newLab(t)
		pick := func() (macs []string) {
			for _, m := range []string{macA, macB, macC, macC2} {
				if r.IntN(2) == 0 {
					macs = append(macs, m)
				}
			}
			return macs
		}
		minute := 0
		read := func(id identity.DeviceID, addr string, macs []string) identity.DeviceID {
			p := identity.Poll{Device: id, Address: key(addr), New: true, At: at(minute)}
			got, _ := l.pollOf(l.seen(p, macs), macs...)
			story = append(story, fmt.Sprintf("%d: %q is read at %s with %v and is %s", minute, id, addr, macs, got))
			minute += 1 + r.IntN(100)
			return got
		}
		if r.IntN(2) == 0 {
			l.apply(arp(0, ip1, macA))
			story = append(story, "0: macA is seen at ip1")
		}
		macs := pick()
		first := read("", ip1, macs)
		for range r.IntN(3) {
			first = read(first, ip1, macs)
		}
		l.gone(first, minute)
		story = append(story, fmt.Sprintf("%d: it goes out of service", minute))
		minute += 1 + r.IntN(3000)
		if r.IntN(3) == 0 {
			macs = pick()
		}
		where := ip1
		if r.IntN(3) == 0 {
			where = ip2
		}
		again := read("", where, macs)
		for range r.IntN(3) {
			again = read(again, where, macs)
		}
		if again == first {
			continue // nobody has to say anything
		}
		if r.IntN(3) == 0 {
			l.gone(again, minute)
			minute += 1 + r.IntN(100)
			story = append(story, "the second one goes out of service")
		}
		likeness := func() string {
			var out []string
			for _, id := range []identity.DeviceID{first, again} {
				d := l.byID(id)
				var macs, addrs []string
				for _, m := range d.MACs {
					macs = append(macs, fmt.Sprintf("%v in %q by hand %v", m.MAC, m.Space, m.ByHand))
				}
				for _, b := range l.store.AllBindings() {
					if b.Device == id {
						addrs = append(addrs, fmt.Sprintf("%v by %v from %v to %v (%s), last %v", b.Addr, b.MAC, b.OpenedAt, b.ClosedAt, b.CloseReason, b.LastObserved))
					}
				}
				slices.Sort(macs)
				slices.Sort(addrs)
				out = append(out, fmt.Sprintf("%s %s %s since %v, seen %v to %v, alive %v, at %s since %v\n  %v\n  %s", id, d.Kind, d.Status, d.StatusAt, d.FirstSeen, d.LastSeen, d.LastConfirmedAlive, d.Site, d.SiteAt, macs, strings.Join(addrs, "\n  ")))
			}
			return strings.Join(out, "\n")
		}
		before := likeness()
		from, into := again, first
		if r.IntN(3) == 0 {
			from, into = first, again
		}
		off := l.hasAll(from)
		story = append(story, fmt.Sprintf("%d: %s is merged into %s", minute, from, into))
		if _, err := l.mergeWith(l.eng.MergePolled, from, into, minute); err != nil {
			t.Fatalf("seed %d: %v\n%s", seed, err, strings.Join(story, "\n"))
		}
		minute += r.IntN(100)
		if _, err := l.unmerge(from, off, minute); err != nil {
			t.Fatalf("seed %d: taking it back: %v\n%s", seed, err, strings.Join(story, "\n"))
		}
		if after := likeness(); after != before {
			t.Fatalf("seed %d:\n%s\nbefore:\n%s\nafter:\n%s", seed, strings.Join(story, "\n"), before, after)
		}
	}
}
