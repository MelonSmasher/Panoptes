package identity_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	guest1 = "198.51.100.11"
	guest2 = "198.51.100.12"
	office = "192.0.2.11"
)

// guestsAndOffice has a network for visitors, 198.51.100.0/24, and an ordinary one, 192.0.2.0/24.
func guestsAndOffice(cfg *identity.Config) {
	cfg.Places = func(_ identity.SpaceID, ip netip.Addr) identity.Place {
		switch {
		case prefix("198.51.100.0/24").Contains(ip):
			return identity.Place{Visitors: "guests"}
		case prefix("192.0.2.0/24").Contains(ip):
			return identity.Place{Ordinary: true}
		}
		return identity.Place{}
	}
}

// onGuests and inOffice are what an interface or a VLAN says about a row.
func onGuests() option {
	return func(o *identity.Observation) { o.Place = identity.Place{Visitors: "guests"} }
}
func inOffice() option {
	return func(o *identity.Observation) { o.Place = identity.Place{Ordinary: true} }
}

// news lists the device.new events, as whether each was a visitor's, and whether it's about one that had been one.
func (l *lab) news() (out []string) {
	for _, e := range l.events {
		switch {
		case e.Type != identity.EventNew:
		case e.Visitor:
			out = append(out, "visitor")
		case !e.VisitorSince.IsZero():
			out = append(out, "joined")
		default:
			out = append(out, "new")
		}
	}
	return out
}

func (l *lab) wantNews(want ...string) {
	l.Helper()
	if got := l.news(); !slices.Equal(got, want) {
		l.Errorf("news: %v, want %v", got, want)
	}
}

func TestVisitors(t *testing.T) {
	wanted := func(ch *identity.Changes) bool {
		return slices.ContainsFunc(ch.Enrich, func(r identity.EnrichRequest) bool { return r.Reason == identity.EnrichNewDevice })
	}

	t.Run("one that's only seen among visitors is one", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(arp(0, guest1, phone))
		l.apply(arp(60, guest2, phone))
		d := l.device(phone)
		if !d.VisitorSince.Equal(at(0)) || !d.JoinedAt.IsZero() {
			t.Errorf("visitor since %v, joined %v", d.VisitorSince, d.JoinedAt)
		}
		l.wantNews("visitor")
		for _, e := range l.events {
			if !e.Visitor {
				t.Errorf("%s doesn't say that it's a visitor's", e.Type)
			}
		}
		if b := l.bindingsAt(guest2); len(b) != 1 || b[0].Visitors != "guests" {
			t.Errorf("bindings: %+v", b)
		}
	})

	t.Run("the first time in the office is news", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(arp(0, guest1, macA))
		ch := l.apply(arp(60, office, macA))
		d := l.device(macA)
		if d.Visitor() || !d.JoinedAt.Equal(at(60)) {
			t.Errorf("visitor since %v, joined %v", d.VisitorSince, d.JoinedAt)
		}
		l.wantNews("visitor", "joined")
		if !wanted(ch) {
			t.Error("nobody looks at it")
		}
		// Only the first time. And it doesn't become a visitor again.
		l.apply(arp(120, guest1, macA))
		l.apply(arp(180, office, macA))
		l.wantNews("visitor", "joined")
		if isVisitor(l.device(macA)) {
			t.Error("it's a visitor again")
		}
	})

	t.Run("also weeks later, and then nothing says that it's back", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(arp(0, guest1, macA))
		l.expire(at(24 * 60))
		if s := l.device(macA).Status; s != identity.StatusRetired {
			t.Fatalf("after a day, it's %s", s)
		}
		l.apply(arp(20*24*60, office, macA))
		l.wantNews("visitor", "joined")
		if slices.ContainsFunc(l.events, func(e identity.Event) bool { return e.Type == identity.EventReturned }) {
			t.Error("it's back as well as new")
		}
	})

	t.Run("a device of ours is still ours on the guests' network", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(arp(0, office, macA))
		l.apply(arp(60, guest1, macA))
		if isVisitor(l.device(macA)) {
			t.Error("it's a visitor")
		}
		if b := l.bindingsAt(guest1); len(b) != 1 || b[0].Visitors != "guests" {
			t.Errorf("its address there doesn't say where it is: %+v", b)
		}
		l.wantNews("new")
	})

	t.Run("an address in no network says nothing, the interface does", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(saw(identity.MethodND, 0, v6a, phone, onGuests()))
		l.apply(saw(identity.MethodND, 5, v6b, phone))
		if !isVisitor(l.device(phone)) {
			t.Error("an address that nobody has configured made it ordinary")
		}
		if b := l.bindingsAt(v6a); len(b) != 1 || b[0].Visitors != "guests" {
			t.Errorf("bindings: %+v", b)
		}
		l.apply(saw(identity.MethodND, 10, v6b, phone, inOffice()))
		l.wantNews("visitor", "joined")
	})

	t.Run("the address goes before the guests' interface, but not before one of ours", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(arp(0, office, macA, onGuests()))
		l.apply(arp(0, guest1, macB, inOffice())) // anybody can take that address
		if isVisitor(l.device(macA)) || isVisitor(l.device(macB)) {
			t.Error("one that's in the office is a visitor")
		}
		l.apply(arp(5, guest1, macB)) // it stays one of ours
		l.wantNews("new", "new")
	})

	t.Run("one from a switch is decided by the first that can tell", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(saw(identity.MethodSNMPFDB, 0, "", phone))
		if d := l.device(phone); d.Visitor() || !d.Unplaced {
			t.Fatalf("visitor %v, unplaced %v", d.Visitor(), d.Unplaced)
		}
		l.apply(arp(3, guest1, phone))
		if d := l.device(phone); !d.Visitor() || d.Unplaced {
			t.Errorf("visitor %v, unplaced %v", d.Visitor(), d.Unplaced)
		}
		// With its VLAN, it's known at once.
		l.apply(saw(identity.MethodSNMPFDB, 5, "", phone2, onGuests()), saw(identity.MethodSNMPFDB, 5, "", macB, inOffice()))
		l.apply(arp(6, guest2, macB))
		if !isVisitor(l.device(phone2)) || isVisitor(l.device(macB)) {
			t.Error("the VLAN didn't count")
		}
	})

	t.Run("an address without a MAC is one too", func(t *testing.T) {
		l := newLab(t, guestsAndOffice)
		l.apply(answer(0, guest1, noSource()), answer(0, office, noSource()))
		if !isVisitor(l.provisional(guest1)) || isVisitor(l.provisional(office)) {
			t.Error("its address didn't count")
		}
		l.wantNews("new", "visitor")
	})

	t.Run("without any network for visitors, nothing is different", func(t *testing.T) {
		l := newLab(t)
		l.apply(arp(0, guest1, macA), saw(identity.MethodSNMPFDB, 0, "", phone))
		l.wantNews("new", "new")
	})
}

func isVisitor(d identity.Device) bool { return d.Visitor() }

func (l *lab) bindingsAt(ip string) (out []identity.Binding) {
	for _, b := range l.store.AllBindings() {
		if b.Addr == key(ip) {
			out = append(out, b)
		}
	}
	return out
}

func TestVisitorsMerged(t *testing.T) {
	for _, c := range []struct {
		name string
		from string
		want bool
	}{{"two visitors are one", guest2, true}, {"a visitor and one of ours are ours", office, false}} {
		for _, turned := range []bool{false, true} {
			l := newLab(t, guestsAndOffice)
			l.apply(arp(0, guest1, macA))
			l.apply(arp(10, c.from, macB))
			from, into := macB, macA
			if turned {
				from, into = into, from
			}
			gone := l.device(from).ID
			if _, err := l.merge(gone, l.device(into).ID, 20); err != nil {
				t.Fatal(err)
			}
			if got := isVisitor(l.device(into)); got != c.want {
				t.Errorf("%s (turned %v): %v", c.name, turned, got)
			}
			// Nobody knows any more whose sightings those were.
			if _, err := l.unmerge(gone, part(from, ""), 30); err != nil {
				t.Fatal(err)
			}
			if a, b := isVisitor(l.device(macA)), isVisitor(l.device(macB)); a != c.want || b != c.want {
				t.Errorf("%s, taken apart (turned %v): %v and %v", c.name, turned, a, b)
			}
		}
	}
}

func TestVisitorsAreHiddenSooner(t *testing.T) {
	l := newLab(t, guestsAndOffice)
	l.apply(arp(0, guest1, macA), arp(0, office, macB), arp(0, guest2, macC))
	kept := l.device(macC)
	kept.Curated = true
	l.store.PutDevice(kept)
	l.expire(at(24*60 - 1))
	if s := l.device(macA).Status; s != identity.StatusActive {
		t.Errorf("before the day is over, it's %s", s)
	}
	l.expire(at(24 * 60))
	for hw, want := range map[string]identity.DeviceStatus{macA: identity.StatusRetired, macB: identity.StatusActive, macC: identity.StatusActive} {
		if got := l.device(hw).Status; got != want {
			t.Errorf("%s is %s, want %s", hw, got, want)
		}
	}
	l.eng = l.eng.Visiting(nil, 48*time.Hour)
	l.apply(arp(3*24*60, guest1, macA, onGuests()))
	l.expire(at(4*24*60 + 60))
	if s := l.device(macA).Status; s != identity.StatusActive {
		t.Errorf("with two days set, it's %s after one", s)
	}
}

// A visitor is hidden after a day. If it turns out later that it had been in the office before that, it's a device like
// the others, and those stay for months. People hear of it, so they have to find it as well.
func TestAVisitorThatWasInTheOfficeIsntHidden(t *testing.T) {
	l := newLab(t, guestsAndOffice)
	l.apply(arp(0, guest1, macA), arp(0, guest2, macB))
	l.expire(at(24 * 60))
	l.apply(arp(23*60, office, macA), arp(23*60, guest2, macB)) // both late
	for hw, want := range map[string]identity.DeviceStatus{macA: identity.StatusActive, macB: identity.StatusRetired} {
		if d := l.device(hw); d.Status != want || !d.LastSeen.Equal(at(23*60)) {
			t.Errorf("%s is %s, last seen %v, want %s", hw, d.Status, d.LastSeen, want)
		}
	}
	l.wantNews("visitor", "visitor", "joined")
	if b := l.bindingsAt(office); len(b) != 1 || !b[0].Open() {
		t.Errorf("in the office, it has %+v", b)
	}
	const day = 24 * 60
	l.expire(at(89 * day))
	if s := l.device(macA).Status; s != identity.StatusActive {
		t.Errorf("after 89 days, it's %s", s)
	}
	l.expire(at(23*60 + 90*day))
	if s := l.device(macA).Status; s != identity.StatusRetired {
		t.Errorf("after 90 days, it's %s", s)
	}
}

// Whatever order the evidence comes in, a device ends up as the same.
func TestVisitorsInAnyOrder(t *testing.T) {
	rows := []identity.Observation{
		saw(identity.MethodSNMPFDB, 0, "", macA), arp(5, guest1, macA), arp(10, guest2, macA), arp(15, office, macA),
	}
	for _, n := range []int{3, 4} { // without the office, and with it
		permute(rows[:n], func(list []identity.Observation) {
			l := newLab(t, guestsAndOffice)
			for _, o := range list {
				l.apply(o)
			}
			d := l.device(macA)
			if d.Visitor() != (n == 3) || n == 3 && !d.VisitorSince.Equal(at(5)) || d.Unplaced {
				t.Errorf("%v: visitor since %v, unplaced %v", list, d.VisitorSince, d.Unplaced)
			}
		})
	}
}

func permute[T any](list []T, f func([]T)) {
	var place func(done, left []T)
	place = func(done, left []T) {
		if len(left) == 0 {
			f(done)
			return
		}
		for i := range left {
			place(append(slices.Clone(done), left[i]), slices.Delete(slices.Clone(left), i, i+1))
		}
	}
	place(nil, list)
}

// Nobody hears of a new device that could be a visitor until something says where it is. But that has an end.
func TestUnsureDevicesWait(t *testing.T) {
	bare := func(minute int, hw string, o ...option) identity.Observation {
		return saw(identity.MethodSNMPFDB, minute, "", hw, o...)
	}
	for name, c := range map[string]struct {
		then []identity.Observation
		tell int // when somebody looks who has waited for long enough
		want []string
		ours bool
	}{
		"a guest gets an address":                {[]identity.Observation{arp(2, guest1, macA)}, 20, []string{"visitor"}, false},
		"it's in the office":                     {[]identity.Observation{arp(2, office, macA)}, 20, []string{"new"}, true},
		"it's found by a first look there":       {[]identity.Observation{first(arp(2, office, macA))}, 20, []string{"new"}, true},
		"its VLAN is known at the next reading":  {[]identity.Observation{bare(5, macA, onGuests())}, 20, []string{"visitor"}, false},
		"nothing says so, and it's too soon":     {nil, 14, nil, false},
		"nothing says so":                        {nil, 15, []string{"new"}, true},
		"it's only among the guests after that":  {[]identity.Observation{arp(30, guest1, macA)}, 15, []string{"new"}, true},
		"it's seen again and again, and no more": {[]identity.Observation{bare(5, macA), bare(10, macA)}, 16, []string{"new"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, guestsAndOffice)
			ch := l.apply(bare(0, macA))
			if len(ch.Events)+len(ch.Enrich) > 0 {
				t.Errorf("at first: %v, %v", ch.Events, ch.Enrich)
			}
			told := false
			for _, o := range c.then {
				if !told && !o.ObservedAt.Before(at(c.tell)) {
					l.tellWaiting(at(c.tell))
					told = true
				}
				l.apply(o)
			}
			l.tellWaiting(at(c.tell))
			l.tellWaiting(at(c.tell + 60)) // once is enough
			if name == "nothing says so, and it's too soon" {
				return
			}
			l.wantNews(c.want...)
			if d := l.device(macA); d.Visitor() == c.ours || d.Unplaced || d.Untold {
				t.Errorf("it's %+v", d)
			}
			for _, e := range l.events {
				if e.Type == identity.EventNew && (!e.At.Equal(at(0)) || e.Baseline) {
					t.Errorf("it's new since %v, baseline %v", e.At, e.Baseline)
				}
			}
		})
	}
	l := newLab(t, guestsAndOffice)
	o := bare(0, macA)
	o.Baseline = true
	l.apply(o)
	l.wantNews("new") // that's no news, so it doesn't have to wait
	l.apply(arp(5, guest1, macA))
	if !isVisitor(l.device(macA)) {
		t.Error("one that was there from the start, and that nobody was told of, isn't a visitor")
	}
}

func first(o identity.Observation) identity.Observation { o.Baseline = true; return o }

func (l *lab) tellWaiting(now time.Time) {
	l.Helper()
	var ids []identity.DeviceID
	for _, d := range l.store.AllDevices() {
		ids = append(ids, d.ID)
	}
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", ids...)
	if err != nil {
		l.Fatal(err)
	}
	ch, err := l.eng.Tell(st, now)
	if err != nil {
		l.Fatal(err)
	}
	l.commit(ch)
}

// A device that's polled is one of the organization's own, and stays that when nobody polls it any more.
func TestPolledDevicesDontVisit(t *testing.T) {
	l := newLab(t, func(cfg *identity.Config) {
		cfg.Places = func(identity.SpaceID, netip.Addr) identity.Place { return identity.Place{Visitors: "guests"} }
	})
	l.apply(arp(0, ip1, macA))
	if !isVisitor(l.device(macA)) {
		t.Fatal("it isn't a visitor before that")
	}
	id, _ := l.poll("", 10, macA)
	if d := l.byID(id); d.Visitor() || d.ID != l.device(macA).ID {
		t.Errorf("polled, it's %+v", d)
	}
	if _, err := l.release(id, 20); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(30, ip1, macA))
	if isVisitor(l.byID(id)) {
		t.Error("not polled any more, it's a visitor again")
	}
}

func TestBothPartsKeepTheOfficeVisit(t *testing.T) {
	l := newLab(t, guestsAndOffice)
	l.apply(arp(0, guest1, macA), arp(0, guest2, macB))
	gone := l.device(macB).ID
	if _, err := l.merge(gone, l.device(macA).ID, 10); err != nil {
		t.Fatal(err)
	}
	l.apply(arp(20, office, macA))
	if _, err := l.unmerge(gone, part(macB, ""), 30); err != nil {
		t.Fatal(err)
	}
	if !l.device(macB).JoinedAt.Equal(at(20)) {
		t.Error("the separated part lost the office visit")
	}
}
