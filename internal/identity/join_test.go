package identity_test

import (
	"errors"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Gear that's polled can turn out to be a device that was known by one of its MACs, or by nothing but an address. A person can
// take that back.
func TestGearTurnsOutToBeADevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip2, macB), answer(0, ip3, noSource()))
	host, address := l.device(macB), l.provisional(ip3)
	gear, _ := l.poll("", 10, macC)
	for _, id := range []identity.DeviceID{host.ID, address.ID} {
		ch, err := l.mergeWith(l.eng.Join, id, gear, 20)
		if err != nil {
			t.Fatal(err)
		}
		l.want("events", types(ch.Events), "merged")
	}
	l.want("who has the MAC", l.device(macB).ID, gear)
	l.want("who has the addresses", []any{l.holder(ip2).Device, l.holder(ip3).Device}, []any{gear, gear})
	for _, m := range l.device(macB).MACs {
		l.want("whether somebody has decided it", m.ByHand, false)
	}
	l.want("events when the address answers again", types(l.apply(answer(30, ip3, noSource())).Events), "")
	l.want("who has it then", l.holder(ip3).Device, gear)

	// Taking it back brings both back, and nothing puts the one with a MAC there again.
	if _, err := l.unmerge(address.ID, identity.SplitOff{Addrs: []identity.AddrKey{key(ip3)}}, 40); err != nil {
		t.Fatal(err)
	}
	l.want("who has the address without a MAC", l.holder(ip3).Device, address.ID)
	if _, err := l.unmerge(host.ID, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: mac(macB)}}}, 41); err != nil {
		t.Fatal(err)
	}
	l.want("who has the MAC again", l.device(macB).ID, host.ID)
	if _, err := l.mergeWith(l.eng.Join, host.ID, gear, 50); !errors.Is(err, identity.ErrDecided) {
		t.Errorf("after somebody has decided it: %v, want ErrDecided", err)
	}
}

// Gear can be there without any MAC, if the only one that it lists was somebody else's until now. It's that again once the merge is
// taken back.
func TestGearLosesTheOnlyMACThatItGot(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip2, macB))
	host := l.device(macB)
	gear, _ := l.poll("", 10)
	if _, err := l.mergeWith(l.eng.Join, host.ID, gear, 20); err != nil {
		t.Fatal(err)
	}
	l.want("who has the MAC", l.device(macB).ID, gear)
	if _, err := l.unmerge(host.ID, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: mac(macB)}}}, 30); err != nil {
		t.Fatal(err)
	}
	l.want("who has it again", l.device(macB).ID, host.ID)
	l.want("what the gear is", []any{l.byID(gear).Kind, l.byID(gear).Status, len(l.byID(gear).MACs)}, []any{identity.KindInfrastructure, identity.StatusActive, 0})
	l.want("who has the address", l.holder(ip2).Device, host.ID)
}

// An address without a MAC can go to somebody else. Then the gear lets go of just that one, and whoever answers there next is a device of its own.
func TestGearLeavesAnAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macC), answer(0, ip2, noSource()), answer(0, ip3, noSource()))
	gear, _ := l.poll("", 10, macC)
	for _, ip := range []string{ip2, ip3} {
		if _, err := l.mergeWith(l.eng.Join, l.provisional(ip).ID, gear, 20); err != nil {
			t.Fatal(err)
		}
	}
	leave := func(id identity.DeviceID, ip string, minute int) error {
		st, err := l.eng.LoadDevices(t.Context(), l.store, "org1", id)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := l.eng.Leave(st, id, key(ip), at(minute))
		if err == nil {
			l.commit(ch)
		}
		return err
	}
	if err := leave(gear, ip2, 30); err != nil {
		t.Fatal(err)
	}
	l.want("who has the others", []any{l.holder(ip3).Device, l.holder(ip1).Device}, []any{gear, gear})
	l.want("the address that it has left", l.history(ip2), "ip[0-30]")
	l.apply(answer(40, ip2, noSource()))
	if d := l.holder(ip2).Device; d == gear || d != l.provisional(ip2).ID {
		t.Errorf("whoever answers there is %s", d)
	}
	if err := leave(l.provisional(ip2).ID, ip2, 50); !errors.Is(err, identity.ErrNotInfrastructure) {
		t.Errorf("a host: %v, want ErrNotInfrastructure", err)
	}
}

// People hear of a device later, if it came quietly.
func TestAnnounce(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip2, noSource()))
	d := l.provisional(ip2)
	st, err := l.eng.LoadDevices(t.Context(), l.store, "org1", d.ID)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := l.eng.Announce(st, d.ID, key(ip2), at(30))
	if err != nil {
		t.Fatal(err)
	}
	l.commit(ch)
	if len(ch.Events) != 1 || ch.Events[0].Type != identity.EventNew || ch.Events[0].Device != d.ID || ch.Events[0].Baseline || ch.Events[0].IP != key(ip2).IP {
		t.Errorf("people hear %v", ch.Events)
	}
	l.want("what it is", l.provisional(ip2), d)
}

func TestJoinRefusals(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip2, macB), arp(0, ip3, macA))
	gear, _ := l.poll("", 10, macC)
	a, b := l.device(macA).ID, l.device(macB).ID
	for name, tc := range map[string]struct {
		from, into identity.DeviceID
		want       error
	}{
		"itself":            {gear, gear, identity.ErrSameDevice},
		"into a host":       {a, b, identity.ErrNotInfrastructure},
		"gear, into a host": {gear, a, identity.ErrNotInfrastructure},
	} {
		if _, err := l.mergeWith(l.eng.Join, tc.from, tc.into, 20); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// What has turned out to be the gear stays that, though an eye goes on seeing it at an address that the gear doesn't list. A name
// of its own still speaks against it.
func TestWhatHasJoinedStays(t *testing.T) {
	t.Parallel()
	gear := identity.Device{ID: "gear", Org: "org1", Kind: identity.KindInfrastructure, FirstSeen: at(0), MACs: []identity.DeviceMAC{{MAC: mac(macB)}, {MAC: mac(macC)}}}
	p := identity.Poll{Org: "org1", Device: gear.ID, SystemName: "gate", Interfaces: at(1000), Addresses: at(1000), Since: at(500),
		Seen: map[identity.MAC]identity.Seen{mac(macB): {Anywhere: true, Strange: at(10)}}}
	if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != identity.SomebodyElses || row != 5 {
		t.Errorf("without that: %s by row %d", w, row)
	}
	p.Seen[mac(macB)] = identity.Seen{Anywhere: true, Strange: at(10), Joined: true}
	if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != identity.TheDevices || row != 12 {
		t.Errorf("it's %s by row %d", w, row)
	}
	// The gear has stopped listing it, and it's still there: that's what was a part of a stack, or the switch that was there before.
	for name, seen := range map[string]identity.Seen{
		"at an address that the gear doesn't list": {Anywhere: true, Strange: at(10), Joined: true, Left: at(600)},
		"at one that it lists":                     {Anywhere: true, Listed: true, Joined: true, Left: at(600)},
		"and the gear lists no others":             {Anywhere: true, Joined: true, Left: at(600)},
	} {
		p.Seen[mac(macB)] = seen
		if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != identity.SomebodyElses {
			t.Errorf("after it has left and was seen %s, it's %s by row %d", name, w, row)
		}
	}
	p.Seen[mac(macB)] = identity.Seen{Anywhere: true, Joined: true, Left: at(1100)}
	if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != identity.NotKnown {
		t.Errorf("before a second reading, it's %s by row %d", w, row)
	}
	// Somebody has looked at both since, and they're two after all.
	for name, tt := range map[string]struct {
		looked int
		want   identity.Whose
	}{"before the last two readings": {600, identity.SomebodyElses}, "before a second reading": {1100, identity.NotKnown}} {
		p.Seen[mac(macB)] = identity.Seen{Anywhere: true, Joined: true, Apart: at(tt.looked)}
		if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != tt.want {
			t.Errorf("after somebody has looked %s, it's %s by row %d", name, w, row)
		}
	}
	p.Seen[mac(macB)] = identity.Seen{Anywhere: true, Strange: at(10), Joined: true}
	gear.Names = []identity.Name{{Source: identity.NameDHCP, Name: "attic", MAC: mac(macB), First: at(20), Last: at(20)}}
	if w, row := p.Whose(mac(macB), gear, identity.Device{ID: "x", Org: "org1"}); w != identity.SomebodyElses || row != 3 {
		t.Errorf("with a name of its own, it's %s by row %d", w, row)
	}
}
