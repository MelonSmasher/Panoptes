package identity_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// poll has a polled device answer, twice, because delivery is at least once.
func (l *lab) poll(device identity.DeviceID, minute int, macs ...string) (identity.DeviceID, *identity.Changes) {
	l.Helper()
	p := identity.Poll{Device: device, Address: key(ip1), New: true, At: at(minute)}
	return l.pollOf(l.seen(p, macs, key(ip2), key(ip3), keyIn("s2", ip2)), macs...)
}

// seen fills in what has been seen of a polled device's MACs, by the bindings. lists are the addresses that it
// lists, apart from the one that it's polled at.
func (l *lab) seen(p identity.Poll, macs []string, lists ...identity.AddrKey) identity.Poll {
	p.Seen = map[identity.MAC]identity.Seen{}
	for _, b := range l.store.AllBindings() {
		if !slices.Contains(macs, b.MAC.String()) {
			continue
		}
		x := p.Seen[b.MAC]
		x.Anywhere = true
		switch {
		case b.Addr == p.Address:
			x.Answering, x.Listed = b.OpenedAt, true
		case slices.Contains(lists, b.Addr):
			x.Listed = true
		case len(lists) > 0:
			x.Strange = b.OpenedAt
		}
		p.Seen[b.MAC] = x
	}
	return p
}

// pollOf is poll for a device with other addresses.
func (l *lab) pollOf(p identity.Poll, macs ...string) (identity.DeviceID, *identity.Changes) {
	l.Helper()
	p.Org, p.Space, p.Site, p.Reporter = "org1", "s1", "site1", "sw1"
	for _, m := range macs {
		p.MACs = append(p.MACs, mac(m))
	}
	apply := func() (identity.DeviceID, *identity.Changes) {
		st, err := l.eng.LoadPoll(context.Background(), l.store, p)
		if err != nil {
			l.Fatalf("LoadPoll: %v", err)
		}
		id, ch, err := l.eng.ApplyPoll(st, p, p.At)
		if err != nil {
			l.Fatalf("ApplyPoll: %v", err)
		}
		return id, ch
	}
	id, ch := apply()
	l.commit(ch)
	p.Device = id
	if again, more := apply(); again != id || !more.Empty() {
		l.Fatalf("the same poll again gave %s instead of %s, and %s", again, id, show(more))
	}
	return id, ch
}

func (l *lab) release(id identity.DeviceID, minute int) (*identity.Changes, error) {
	l.Helper()
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", id)
	if err != nil {
		l.Fatalf("LoadDevices: %v", err)
	}
	ch, err := l.eng.Release(st, id, at(minute))
	if err == nil {
		l.commit(ch)
	}
	return ch, err
}

// Rule: infrastructure devices are linked to a device record.
func TestPolledDeviceGetsARecord(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	id, ch := l.poll("", 0) // its interfaces haven't been read yet
	l.want("events", types(ch.Events), "new")
	again, ch := l.poll(id, 5, macA, macB)
	l.want("ID", again, id)
	l.want("events when its MACs are known", types(ch.Events), "")
	d := l.device(macB)
	l.want("the device", []any{d.ID, d.Kind, d.Status, len(d.MACs), d.Site}, []any{id, identity.KindInfrastructure, identity.StatusActive, 2, identity.SiteID("site1")})
	l.want("times", []any{d.FirstSeen, d.LastSeen, d.LastConfirmedAlive}, []any{at(0), at(5), at(5)})

	// An answer that arrives late says nothing new.
	l.poll(id, 3)
	l.want("last_seen", l.byID(id).LastSeen, at(5))
}

// A switch that was found by its MAC before anyone polled it stays the same device.
func TestPolledDeviceWasKnownBefore(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macC))
	was := l.device(macA)
	id, ch := l.poll("", 10, macA, macB)
	l.want("ID", id, was.ID)
	l.want("events", types(ch.Events), "")
	l.want("it has to be indexed again", ch.Devices[0].Reindex, true)
	l.want("the holder of its address", l.holder(ip1).Device, id)
	l.want("others", l.device(macC).Kind, identity.KindMAC)

	// From now on, its MACs only count at the addresses that it says it has.
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Generation: 1})
	ch = l.apply(arp(20, ip1, macB), arp(20, ip3, macB))
	l.want("dropped", ch.Dropped, []identity.Drop{{Index: 1, Reason: identity.DropInfrastructureMAC}})
	l.want("who had the address", l.history(ip1), "0b[0-]") // the same holder, by its newest MAC
	l.want("last_seen", l.byID(id).LastSeen, at(20))
}

// What had one of its interfaces' MACs each was one device all along.
func TestPolledDeviceMergesItsInterfaces(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(5, ip2, macB), arp(10, ip3, macC))
	b := l.device(macB)
	b.Curated = true // this is the one that people know
	l.store.PutDevice(b)
	id, ch := l.poll("", 20, macA, macB, macC2)
	l.want("ID", id, b.ID)
	l.want("events", types(ch.Events), "merged")
	d := l.byID(id)
	l.want("MACs and first_seen", []any{len(d.MACs), d.FirstSeen}, []any{3, at(0)})
	l.want("holders", []any{l.holder(ip1).Device, l.holder(ip2).Device, l.holder(ip3).Device}, []any{id, id, l.device(macC).ID})

	// An interface that's found later joins too.
	_, ch = l.poll(id, 30, macA, macB, macC)
	l.want("events when another interface shows up", types(ch.Events), "merged")
	l.want("the last holder", l.holder(ip3).Device, id)
}

// The table at Poll.whose, row by row. Each has one answer, for a host that has the MAC and for the device that
// has it already.
func TestWhoseAMACIs(t *testing.T) {
	t.Parallel()
	const answers, next, vlan, other = "00:00:5e:00:53:80", "00:00:5e:00:53:81", "02:00:5e:00:53:80", "00:00:5e:00:53:e0"
	type is = identity.Seen
	early, late := at(1000), at(1990) // two readings have begun after the first one, and none after the second one
	for name, tt := range map[string]struct {
		row    int
		mac    string
		unseen bool // whether nobody has seen what answers
		old    bool // whether neither the device nor the MAC is new
		seen   identity.Seen
		named  string // the name that has been heard from it
		lately bool   // whether that was after the last two readings
		before string // another name that it had been heard with long before
		also   string // a name that what answers has been heard with
		want   identity.Whose
	}{
		"it answers":             {row: 2, mac: other, old: true, seen: is{Answering: early, Anywhere: true}, named: "printer", want: identity.TheDevices},
		"a name of its own":      {row: 3, mac: other, named: "printer", want: identity.SomebodyElses},
		"a name of its own, kin": {row: 3, mac: next, named: "printer", want: identity.SomebodyElses},
		"a name of its own, nobody sees what answers":                 {row: 3, mac: other, unseen: true, named: "printer", want: identity.SomebodyElses},
		"a name of its own, heard just now":                           {row: 3, mac: other, named: "printer", lately: true, want: identity.NotKnown},
		"a name of its own, and another one just now":                 {row: 3, mac: other, named: "printer", lately: true, before: "copier", want: identity.SomebodyElses},
		"kin, plugged in elsewhere":                                   {row: 4, mac: next, old: true, seen: is{Elsewhere: true}, want: identity.TheDevices},
		"kin, at an address that isn't listed":                        {row: 4, mac: vlan, old: true, seen: is{Anywhere: true, Strange: early}, want: identity.TheDevices},
		"kin, by the name that the device says":                       {row: 4, mac: vlan, old: true, named: "gate", want: identity.TheDevices},
		"an address of its own":                                       {row: 5, mac: other, seen: is{Anywhere: true, Strange: early}, want: identity.SomebodyElses},
		"an address of its own, lately":                               {row: 5, mac: other, seen: is{Anywhere: true, Strange: late}, want: identity.NotKnown},
		"some address, and the device lists none":                     {row: 5, mac: other, seen: is{Anywhere: true}, want: identity.NotKnown},
		"the same, by the name that the device says":                  {row: 5, mac: other, seen: is{Anywhere: true, Strange: early}, named: "gate", want: identity.SomebodyElses},
		"the same, and nobody sees what answers":                      {row: 5, mac: other, unseen: true, seen: is{Anywhere: true, Strange: early}, named: "gate", want: identity.SomebodyElses},
		"seen at another address before":                              {row: 11, mac: other, old: true, seen: is{Anywhere: true, Listed: true, Strange: early}, want: identity.NotKnown},
		"not listed any more":                                         {row: 6, mac: other, seen: is{Anywhere: true, Listed: true, AtInterface: true, Left: early}, want: identity.SomebodyElses},
		"not listed at the last reading":                              {row: 6, mac: other, seen: is{Anywhere: true, Listed: true, Left: late}, want: identity.NotKnown},
		"nobody has seen anything":                                    {row: 7, mac: other, unseen: true, want: identity.TheDevices},
		"the same, plugged in elsewhere":                              {row: 7, mac: other, unseen: true, seen: is{Elsewhere: true}, want: identity.TheDevices},
		"the same, with the name that the device says":                {row: 7, mac: other, unseen: true, named: "gate", want: identity.TheDevices},
		"seen in another network of the device":                       {row: 7, mac: other, unseen: true, seen: is{Anywhere: true, Listed: true, AtInterface: true}, want: identity.TheDevices},
		"the same, with the settings' name":                           {row: 7, mac: other, unseen: true, seen: is{Anywhere: true, Listed: true, AtInterface: true}, named: "Basement.example.net", want: identity.TheDevices},
		"the same, with the name that the device says, at an address": {row: 8, mac: other, unseen: true, seen: is{Anywhere: true, Listed: true, AtInterface: true}, named: "gate", want: identity.NotKnown},
		"at an address of another interface":                          {row: 8, mac: other, unseen: true, seen: is{Anywhere: true, Listed: true}, want: identity.NotKnown},
		"nobody has seen anything for long":                           {row: 8, mac: other, unseen: true, old: true, want: identity.NotKnown},
		"only the device says that's its name":                        {row: 9, mac: other, named: "gate", want: identity.NotKnown},
		"plugged in elsewhere":                                        {row: 9, mac: other, seen: is{Anywhere: true, Listed: true, AtInterface: true, Elsewhere: true}, want: identity.NotKnown},
		"what answers has the same name":                              {row: 10, mac: other, named: "gate", also: "gate.example.org", want: identity.TheDevices},
		"nothing speaks against it":                                   {row: 10, mac: other, seen: is{Anywhere: true, Listed: true, AtInterface: true}, want: identity.TheDevices},
		"nothing speaks against it, and nobody saw it":                {row: 10, mac: other, want: identity.TheDevices},
		"it's been there for long":                                    {row: 11, mac: other, old: true, seen: is{Anywhere: true, Listed: true, AtInterface: true}, want: identity.NotKnown},
		"it's been there for long, with the right name":               {row: 11, mac: other, old: true, named: "basement", want: identity.NotKnown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			poll := func(device identity.DeviceID) identity.Poll {
				p := identity.Poll{
					Device: device, Address: key(ip1), Name: "basement", SystemName: "gate.example.net", New: !tt.old, Since: at(1900),
					Interfaces: at(1980), Addresses: at(1980), At: at(2000), Seen: map[identity.MAC]identity.Seen{},
				}
				if !tt.unseen {
					p.Seen[mac(answers)] = is{Answering: at(0), Anywhere: true}
				}
				if tt.seen != (is{}) {
					p.Seen[mac(tt.mac)] = tt.seen
				}
				return p
			}
			hear := func(l *lab) {
				if tt.also != "" {
					l.names(named(identity.NameMDNS, 5, answers, tt.also))
				}
				if tt.before != "" {
					l.names(named(identity.NameMDNS, 5, tt.mac, tt.before))
				}
				if tt.named != "" {
					l.names(named(identity.NameDHCP, map[bool]int{false: 5, true: 1995}[tt.lately], tt.mac, tt.named))
				}
			}

			l := newLab(t)
			l.apply(saw(identity.MethodARP, 0, "", answers), saw(identity.MethodARP, 0, "", tt.mac))
			host := l.device(tt.mac).ID
			hear(l)
			listed := []string{answers, tt.mac}
			if tt.row == 6 {
				listed = []string{answers} // so there's nothing to claim
			}
			p := poll("")
			id, ch := l.pollOf(p, listed...)
			claimed := l.device(tt.mac).ID == id
			l.want("whether the host is the device now", claimed, tt.want == identity.TheDevices)
			if tt.row != 6 {
				l.want("whether it's reported", slices.Contains(ch.NotItsOwn, identity.Claimed{Host: identity.Host{Device: host, MAC: mac(tt.mac)}, Surely: tt.want == identity.SomebodyElses}), !claimed)
			}

			l = newLab(t)
			first := identity.Poll{Address: key(ip1), New: true, At: at(1)}
			id, _ = l.pollOf(first, answers, tt.mac, macA)
			l.apply(saw(identity.MethodARP, 2, "", answers), saw(identity.MethodARP, 2, "", tt.mac))
			hear(l)
			l.pollOf(poll(id), append(listed, macA)...)
			l.want("whether the device still has it", l.device(tt.mac).ID == id, tt.want != identity.SomebodyElses)
			l.want("whether it has the others", []any{l.device(answers).ID, l.device(macA).ID}, []any{id, id})

			whose, row := poll("").Whose(mac(tt.mac), l.device(tt.mac), l.device(answers))
			l.want("the answer", fmt.Sprint(whose, " by row ", row), fmt.Sprint(tt.want, " by row ", tt.row))
		})
	}
}

// A device lost all of its MACs, down to none. The last one stays, whatever speaks against it.
func TestPolledDeviceKeepsItsLastMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	id, _ := l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}, macA, macB)
	l.names(named(identity.NameDHCP, 1, macA, "printer"), named(identity.NameDHCP, 1, macB, "camera"))
	for minute := 100; minute < 200; minute += 20 {
		l.pollOf(identity.Poll{Device: id, Address: key(ip1), New: true, Interfaces: at(minute - 10), At: at(minute)}, macA, macB)
		l.want("how many MACs it has", len(l.byID(id).MACs), 1)
	}
}

// A host with several MACs is only a polled device's if all of them are.
func TestPolledDeviceListsOneOfAHostsMACs(t *testing.T) {
	t.Parallel()
	for _, all := range []bool{false, true} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA), arp(5, ip2, macB))
		b := l.device(macB)
		b.MACs = append(b.MACs, identity.DeviceMAC{MAC: mac(macC2)})
		l.store.PutDevice(b)
		macs := []string{macA, macB}
		if all {
			macs = append(macs, macC2)
		}
		id, ch := l.pollOf(l.seen(identity.Poll{Address: key(ip1), New: true, At: at(20)}, macs, key(ip2)), macs...)
		l.want("whether it's the device's", []any{l.device(macB).ID == id, len(ch.NotItsOwn)}, []any{all, map[bool]int{false: 1}[all]})
		if !all {
			l.want("dropped when it's seen again", len(l.apply(arp(30, ip2, macB)).Dropped), 0)
			l.want("last_seen", l.byID(b.ID).LastSeen, at(30))
		}
	}
}

// polled is a lab with a sweep's coverage and a device that's polled at ip1, and lists macC and macC2.
func polled(t *testing.T) (*lab, identity.DeviceID) {
	t.Helper()
	l := newSwept(t)
	id, _ := l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}, macC, macC2)
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Answered: at(0), Polled: true})
	return l, id
}

// openAt returns the MACs that a device has at an address, if it's the one that has the address.
func (l *lab) openAt(ip string, id identity.DeviceID) (out []string) {
	b, held := l.store.Holder(key(ip))
	if !held || b.Device != id {
		return nil
	}
	for _, m := range append([]identity.MAC{b.MAC}, b.Earlier...) {
		out = append(out, m.String())
	}
	return out
}

// atDevice returns the MACs that a device has had at an address, as far as it's known which.
func (l *lab) atDevice(ip string, id identity.DeviceID) []string {
	var out []string
	for _, b := range l.store.AllBindings() {
		if b.Addr != key(ip) || b.Device != id {
			continue
		}
		for _, m := range append([]identity.MAC{b.MAC}, b.Earlier...) {
			if !m.IsZero() {
				out = append(out, m.String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// answered says that the polled device has answered a reading at ip1.
func (l *lab) answered(minute int) {
	a := l.store.Address(key(ip1))
	a.Answered = at(minute)
	l.store.PutAddress(a)
}

// whoHas returns the device that has a MAC, or nil.
func (l *lab) whoHas(hw string) *identity.Device {
	l.Helper()
	if d, ok := l.find(hw); ok {
		return &d
	}
	return nil
}

// failedPoll says that a reading of the polled device at ip1 started and failed.
func (l *lab) failedPoll(minute int) {
	a := l.store.Address(key(ip1))
	a.Failed = at(minute)
	l.store.PutAddress(a)
}

// Whoever answered for the address of a polled router was taken for the router, so that
// nobody heard of it.
func TestSomebodyAnswersForAPolledDevice(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		eyes     [2]string // who sees the device, and who sees the other one
		disputed bool
	}{
		"one eye sees both":     {[2]string{"eye1", "eye1"}, false},
		"two eyes see one each": {[2]string{"eye1", "eye2"}, true},
	} {
		for _, first := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s, and it's number %d", name, first), func(t *testing.T) {
				t.Parallel()
				l, id := polled(t)
				for i := range 30 {
					n := (i + first) % 2
					l.apply(arp(2+2*i, ip1, []string{macC, macA}[n], by(tt.eyes[n])))
				}
				l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
				for _, ev := range l.events {
					if ev.Type == identity.EventIPConflict {
						l.want("whose address it is, and who it's about", []any{ev.Router, ev.Device, ev.Disputed}, []any{id, id, tt.disputed})
						l.want("the hosts", ev.Hosts, []identity.Host{{Device: l.device(macA).ID, MAC: mac(macA)}, {Device: id, MAC: mac(macC)}})
					}
				}
				b := l.holder(ip1)
				l.want("who has the address", []any{b.Device, b.MAC, len(b.Earlier), b.Contested}, []any{id, mac(macC), 0, true})
				l.want("the other one", l.device(macA).Kind, identity.KindMAC)
				l.want("the device's MACs", len(l.byID(id).MACs), 2)
			})
		}
	}
}

// All of a device's MACs are on the same side. One that it doesn't list is too, as long as it's the only
// one that answers there.
func TestAPolledDeviceAnswersWithSeveralMACs(t *testing.T) {
	t.Parallel()
	for name, turns := range map[string][]string{
		"those that it lists":        {macC, macC2},
		"only one that it doesn't":   {macA},
		"a gateway that it's behind": {macC, vrrp},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			for i := range 30 {
				l.apply(arp(2+2*i, ip1, turns[i%len(turns)]))
			}
			l.want("events", types(l.events), "new")
			l.want("contests", l.contests(ip1), "[]")
			if name != "a gateway that it's behind" {
				l.want("who has the address", l.holder(ip1).Device, id)
				l.want("last_seen", l.byID(id).LastSeen, at(60))
			}
		})
	}
}

// A router gets another network card. Its new MAC is a stranger's until the router lists it, and then it's
// the router's own, without a conflict. If it never does, the router's answers still tell that it's there.
func TestAPolledDeviceGetsAnotherMAC(t *testing.T) {
	t.Parallel()
	for name, listed := range map[string]bool{"and lists it": true, "and never lists it": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			for i := range 4 {
				l.apply(arp(2+30*i, ip1, macC))
			}
			for i := range 8 {
				l.apply(arp(110+30*i, ip1, macA))
				l.answered(115 + 30*i)
				if i == 0 && listed {
					l.pollOf(l.seen(identity.Poll{Device: id, Address: key(ip1), Since: at(80), At: at(115)}, []string{macA, macC, macC2}), macA, macC2)
				}
			}
			l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
			l.want("who has the address in the end", l.holder(ip1).Device, id)
			l.want("whose MAC it is", l.device(macA).ID == id, listed)
		})
	}
}

// An access point was given another address, and a printer got its old one. An hour and a half after
// the access point had been seen there last, the printer was taken for it, for good.
func TestSomebodyGetsAPolledDevicesOldAddress(t *testing.T) {
	t.Parallel()
	for name, known := range map[string]bool{"somebody new": false, "somebody who was known at another address": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			if known {
				l.apply(arp(1, ip3, macA))
			}
			l.apply(arp(2, ip1, macC))
			for minute := 20; minute <= 600; minute += 30 {
				l.apply(arp(minute, ip1, macA))
				b := l.holder(ip1)
				if d, ok := l.find(macA); !ok || d.ID == id || !d.LastSeen.Equal(at(minute)) || b.Device == id && b.MAC == mac(macA) {
					t.Fatalf("minute %d: the printer is %+v, and the address is with %s at %s", minute, d, b.MAC, b.Device)
				}
				l.want(fmt.Sprintf("whether it has the address at minute %d", minute), b.Device == l.device(macA).ID, minute > 92)
			}
			rows := 0
			for _, b := range l.store.AllBindings() {
				if b.Addr == key(ip1) && b.MAC == mac(macA) {
					rows++
				}
			}
			l.want("how many rows it takes: one while the device could still be there, and one since then", rows, 2)
			l.want("ip_changed events", l.count(identity.EventIPChanged), map[bool]int{true: 1}[known])
			l.want("the device was seen last", l.byID(id).LastSeen, at(2))
			l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)

			// The device is back, and the printer is still there.
			l.apply(arp(610, ip1, macC))
			l.want("who has the address when the device is back", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macC)})
			l.apply(arp(620, ip1, macA))
			l.want("who has it in the contest", []any{l.holder(ip1).Device, l.holder(ip1).Contested}, []any{id, true})
			l.want("ip_conflict events then", l.count(identity.EventIPConflict), 1)
		})
	}
}

// Somebody has a polled device's old address. The device comes back to it for a while, is read there, and leaves again.
// What it answered then doesn't make the other one the device.
func TestAPolledDeviceComesBackForAWhile(t *testing.T) {
	t.Parallel()
	for name, swept := range map[string]bool{"swept": true, "only overheard": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			if !swept {
				l = newLab(t)
				id, _ = l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}, macC, macC2)
				l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Answered: at(0)})
			}
			l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
			for minute := 30; minute <= 1200; minute += 30 {
				there := []string{macA}
				if minute >= 480 && minute < 600 {
					there = append(there, macC)
				}
				if swept {
					l.sweep(minute, there...)
				} else {
					for _, hw := range there {
						l.apply(arp(minute, ip1, hw))
					}
				}
				if len(there) > 1 {
					l.answered(minute + 5)
				}
				for _, b := range l.store.AllBindings() {
					if b.Addr == key(ip1) && b.Device == id && (b.MAC == mac(macA) || slices.Contains(b.Earlier, mac(macA))) {
						t.Fatalf("minute %d: the other one is taken for the device: %+v", minute, b)
					}
				}
			}
			b := l.holder(ip1)
			l.want("who has the address in the end", []any{b.Device == l.device(macA).ID, b.Contested}, []any{true, false})
		})
	}
}

// What a polled device answered while it was back at its old address for a while made somebody else
// the device for good, once it had left again. It's enough if that goes on for as long as contests look back.
func TestAPolledDeviceAnswersOnceMoreAndLeaves(t *testing.T) {
	t.Parallel()
	const seen, read = "seen", "read"
	type visit struct {
		minute int
		what   string
	}
	for name, tt := range map[string][]visit{
		"it's seen once, and answers much later": {{480, seen}, {580, read}},
		"it's never seen, and answers twice":     {{500, read}, {510, read}},
		"it's seen and read for two hours":       {{480, seen}, {485, read}, {510, seen}, {515, read}, {540, seen}, {545, read}, {570, seen}, {575, read}},
	} {
		for _, swept := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, swept %v", name, swept), func(t *testing.T) {
				t.Parallel()
				l, id := polled(t)
				if !swept {
					l = newLab(t)
					id, _ = l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}, macC, macC2)
					l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Answered: at(0)})
				}
				l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
				l.failedPoll(10)
				last := tt[len(tt)-1].minute
				for minute := 100; minute <= 1500; minute += 5 {
					for _, v := range tt {
						switch {
						case v.minute != minute:
						case v.what == seen:
							l.apply(arp(minute, ip1, macC))
						default:
							l.answered(minute)
						}
					}
					if minute == last+5 {
						l.failedPoll(minute)
					}
					if minute%30 != 15 {
						continue
					}
					if swept {
						l.sweep(minute, macA)
					} else {
						l.apply(arp(minute, ip1, macA))
					}
					if d := l.device(macA); minute > last+90 && (d.ID == id || !d.LastSeen.Equal(at(minute)) || slices.Contains(l.openAt(ip1, id), macA)) {
						t.Fatalf("minute %d: the other one is taken for the device", minute)
					}
				}
			})
		}
	}
}

// The same, if it's been taken for the device already: it's put right when it's seen the next time.
func TestSomebodyIsNoLongerTakenForAPolledDevice(t *testing.T) {
	t.Parallel()
	l, id := polled(t)
	l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
	for minute := 110; minute <= 260; minute += 30 {
		l.apply(arp(minute, ip1, macA))
		l.answered(minute + 5) // so that whoever is there counts as the device
	}
	l.want("who's taken for the device", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macA)})
	l.failedPoll(270)
	l.apply(arp(630, ip1, macA))
	b, d := l.holder(ip1), l.device(macA)
	l.want("who has the address", b.Device, d.ID)
	l.want("what's left at the device", l.atDevice(ip1, id), []string{macC})
	l.want("the other one", []any{d.ID == id, d.LastSeen}, []any{false, at(630)})
}

// The same with a device that lists no MAC at all: the other one's mustn't stay with it.
func TestSomebodyIsNoLongerTakenForADeviceWithoutMACs(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before string // what the device was seen with
		want   []string
	}{"it was never seen": {"", nil}, "it was seen": {macC, []string{macC}}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newSwept(t)
			id, _ := l.poll("", 0)
			l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Answered: at(0)})
			l.apply(arp(1, ip3, macA))
			if tt.before != "" {
				l.apply(arp(2, ip1, tt.before))
			}
			for minute := 120; minute <= 510; minute += 30 {
				l.apply(arp(minute, ip1, macA))
				l.answered(minute + 5)
			}
			l.want("who's taken for the device", l.holder(ip1).MAC, mac(macA))
			l.failedPoll(520)
			for minute := 630; minute <= 900; minute += 30 {
				l.apply(arp(minute, ip1, macA))
				b, d := l.holder(ip1), l.device(macA)
				l.want("who has the address", b.Device, d.ID)
				l.want("what's left at the device", l.atDevice(ip1, id), tt.want)
				l.want("the other one", []any{d.ID == id, d.LastSeen}, []any{false, at(minute)})
			}
			// The device is back, with a MAC that nobody has.
			l.answered(1195)
			l.apply(arp(1200, ip1, phone))
			l.want("who has the address then", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(phone)})
		})
	}
}

// The device's own MAC, which it doesn't list, has a device of its own from before. Whether the device's answer comes in
// before or after the first sighting, it has the address with that MAC from the next one on, also if all of it comes again.
func TestAnAnswerComesInAfterTheSighting(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]bool{"the answer first": false, "the sighting first": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			l.apply(arp(1, ip3, macA))
			first := arp(100, ip1, macA)
			if late {
				l.apply(first)
			}
			l.answered(105)
			if !late {
				l.apply(first)
			}
			check := func(when string, minute int) {
				t.Helper()
				b := l.holder(ip1)
				l.want("who has the address "+when, []any{b.Device, b.MAC, b.LastBound, l.byID(id).LastSeen}, []any{id, mac(macA), at(minute), at(minute)})
			}
			l.apply(arp(130, ip1, macA))
			check("after the next sighting", 130)
			l.apply(first)
			l.apply(arp(130, ip1, macA))
			check("when all of it comes again", 130)
			l.apply(arp(160, ip1, macA))
			check("later", 160)
			l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
		})
	}
}

// Whatever order the sightings come in, none of what's seen of the one who has got a polled device's address goes to the
// device. Who has the address can depend on the order for as long as something about the device comes late, and as long
// as it's in dispute. After that, and one more sighting, it's the same in every order. That stays so if all of it comes again.
func TestSomebodyGetsAPolledDevicesOldAddressInAnyOrder(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		read  int
		also  []identity.Observation // when the device was there for a while
		again bool                   // whether it's there in the end
	}{
		"read before it was seen last":   {read: 1},
		"read after that":                {read: 10},
		"it was there for a moment":      {read: 10, also: []identity.Observation{arp(200, ip1, macC), arp(205, ip1, macC2)}},
		"it's back in the end":           {read: 10, also: []identity.Observation{arp(200, ip1, macC)}, again: true},
		"it hasn't been there meanwhile": {read: 10, again: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(60) {
				l, id := polled(t)
				l.answered(tt.read)
				l.apply(arp(1, ip3, macA))
				all := append([]identity.Observation{arp(2, ip1, macC), arp(5, ip1, macC2)}, tt.also...)
				for minute := 20; minute <= 400; minute += 30 {
					all = append(all, arp(minute, ip1, macA))
				}
				r := rand.New(rand.NewPCG(seed, 14))
				switch seed {
				case 0:
					slices.SortStableFunc(all, func(a, b identity.Observation) int { return a.ObservedAt.Compare(b.ObservedAt) })
				case 1:
					slices.SortStableFunc(all, func(a, b identity.Observation) int { return b.ObservedAt.Compare(a.ObservedAt) })
				default:
					r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
				}
				apply := func(o identity.Observation) {
					t.Helper()
					l.apply(o)
					if slices.Contains(l.atDevice(ip1, id), macA) {
						t.Fatalf("seed %d: the other one is taken for the device", seed)
					}
				}
				for _, o := range all {
					apply(o)
				}
				for minute := 420; minute <= 600; minute += 30 { // which ends what's in dispute
					l.sweep(minute, macA)
				}
				last := arp(610, ip1, macA)
				if tt.again {
					last = arp(610, ip1, macC)
				}
				apply(last)
				check := func(when string) {
					t.Helper()
					b := l.holder(ip1)
					l.want(fmt.Sprintf("who has the address %s, seed %d", when, seed), []any{b.Device == id, b.Device == l.device(macA).ID, b.Contested}, []any{tt.again, !tt.again, false})
				}
				check("after one more sighting")
				for _, o := range all {
					apply(o)
					check("when all of it comes again")
				}
				l.want("whose MAC it is", l.device(macA).ID == id, false)
			}
		})
	}
}

// Two others who had a polled device's old address one after the other must not get in each other's way for an hour
// and a half as if either of them could be the device.
func TestAPolledDevicesOldAddressChangesHands(t *testing.T) {
	t.Parallel()
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		l, _ := polled(t)
		l.apply(arp(1, ip3, macA), arp(1, ip2, macB), arp(2, ip1, macC))
		all := []identity.Observation{arp(100, ip1, macA), arp(120, ip1, macB)}
		for _, n := range order {
			l.apply(all[n])
		}
		l.want(fmt.Sprintf("who has the address, in the order %v", order), l.holder(ip1).Device, l.device(macB).ID)
	}
}

// A known printer has a silent device's address, and isn't seen for hours. Meanwhile, the device answers there. So the printer's
// MAC is one that the device doesn't list, and that's still so when the same message comes again (see lab.batch), and for the
// next sightings, until the device has been silent for as long as contests look back.
func TestWhoCountsAsThePolledDeviceGoesOnDoingSo(t *testing.T) {
	t.Parallel()
	l, id := polled(t)
	l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
	l.apply(arp(110, ip1, macA))
	l.want("who has the address while the device is silent", l.holder(ip1).Device, l.device(macA).ID)
	l.answered(300)
	for _, minute := range []int{310, 340, 370} {
		l.apply(arp(minute, ip1, macA))
		l.want(fmt.Sprintf("who has it at minute %d", minute), []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macA)})
	}
	l.failedPoll(380)
	l.apply(arp(400, ip1, macA))
	l.want("who has it once the device is silent again", l.holder(ip1).Device, l.device(macA).ID)
}

// The switch itself follows on a printer at its address, seen with a MAC that it lists. So the printer doesn't count as the
// switch, although the switch's binding begins right where the printer's ended, and has answered since the printer came.
func TestAPrinterDoesNotCountAsWhoFollowsIt(t *testing.T) {
	t.Parallel()
	l, id := polled(t)
	l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
	l.apply(arp(110, ip1, macA))
	l.want("who has the address while the device is silent", l.holder(ip1).Device, l.device(macA).ID)
	l.apply(arp(300, ip1, macC))
	l.answered(305)
	ended := time.Time{}
	for _, b := range l.store.AllBindings() {
		if b.Addr == key(ip1) && b.Device == l.device(macA).ID && !b.Open() {
			ended = b.ClosedAt
		}
	}
	l.want("where the device's binding begins, and the printer's ended", l.holder(ip1).OpenedAt, ended)
	for _, minute := range []int{310, 340, 370} {
		l.apply(arp(minute, ip1, macA))
		l.want(fmt.Sprintf("whether the printer counts as the device at minute %d", minute), slices.Contains(l.atDevice(ip1, id), macA), false)
	}
	l.want("who has it", l.holder(ip1).Device, id)
}

// If a polled device was read at its address before it was seen there, whoever was seen in between must leave the
// device's row once the device is seen there, even if they aren't seen there again.
func TestSomebodyIsSeenBetweenTheAnswerAndTheDevice(t *testing.T) {
	t.Parallel()
	l, id := polled(t)
	l.apply(arp(1, ip3, macA), arp(100, ip1, macA))
	l.answered(120)
	l.apply(arp(125, ip1, macA))
	l.want("who's taken for the device", l.atDevice(ip1, id), []string{macA})
	l.apply(arp(130, ip1, macC)) // in a message of its own: together, it would be known at once
	l.want("what the device has had there", l.atDevice(ip1, id), []string{macC})
	l.want("who has the address", l.holder(ip1).Device, id)
}

// Somebody was at a polled device's address in turns with it. After a power cut, another polled device
// had the address, and the first one was gone. That one's sightings were left out, so the dispute seemed to be over,
// and its MAC was filed at the device whose address it had been.
func TestAnotherPolledDeviceGetsAPolledDevicesAddress(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		shared bool // whether the first one lists the other's MAC as well
		host   bool // whether the host is still there after the power cut
		want   bool // whether it's in dispute after that
	}{
		"and the host stays":         {host: true, want: true},
		"and the host goes":          {},
		"which they have in common":  {shared: true, host: true, want: true},
		"in common, without anybody": {shared: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			other, _ := l.pollOf(identity.Poll{Address: key(ip3), New: true, At: at(0)}, macB)
			if tt.shared {
				a := l.store.Address(key(ip1))
				a.Shared = []identity.MAC{mac(macB)}
				l.store.PutAddress(a)
			}
			for minute := 0; minute < 300; minute += 30 {
				l.answered(minute)
				l.sweep(minute, macC, macA)
			}
			l.want("in dispute at first", []any{l.holder(ip1).Device, l.holder(ip1).Contested}, []any{id, true})
			there := []string{macB}
			if tt.host {
				there = append(there, macA)
			}
			for minute := 300; minute < 900; minute += 30 {
				l.sweep(minute, there...)
			}
			l.want("whether it's in dispute now", l.store.Address(key(ip1)).Contested(), tt.want)
			l.want("whether the MAC is filed at the first one", slices.Contains(l.atDevice(ip1, id), macB), tt.shared)
			last := map[bool]identity.DeviceID{false: other, true: id}[tt.shared]
			l.want("who was seen last", l.byID(last).LastSeen, at(870))
			l.want("whose MAC it is", l.device(macB).ID, other)
			l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
		})
	}
}

// Broken in the made-up network: a host has an access point's address, and after a power cut that one and another access
// point have each other's. Nothing has been read since then. What was in dispute still is, and neither one's MAC is
// filed at the other.
func TestAccessPointsSwapAddressesWhileAHostHasOne(t *testing.T) {
	t.Parallel()
	const hour = 60
	l, b := polled(t) // read at ip1, where the host is
	a, _ := l.pollOf(identity.Poll{Address: key(ip2), New: true, At: at(0)}, macB)
	l.store.PutAddress(identity.Address{Key: key(ip2), Router: a, Answered: at(0), Polled: true})
	for minute := 10; minute <= 18*hour; minute += 10 {
		seen := []identity.Observation{arp(minute, ip1, macC), arp(minute, ip2, macB)}
		if minute > 10*hour {
			seen = []identity.Observation{arp(minute, ip1, macB), arp(minute, ip2, macC)}
		}
		if minute > 5*hour {
			seen = append(seen, arp(minute, ip1, macA))
		}
		if minute%20 == 0 {
			slices.Reverse(seen)
		}
		if minute <= 10*hour {
			for _, ip := range []string{ip1, ip2} {
				x := l.store.Address(key(ip))
				x.Answered = at(minute)
				l.store.PutAddress(x)
			}
		}
		l.batch(identity.Batch{Org: "org1", Now: at(minute + 1), Sweeps: []identity.Sweep{sweepOf(minute)}, Observations: seen})
		if minute > 5*hour+20 {
			l.want(fmt.Sprintf("whether the host's address is in dispute at minute %d", minute), l.store.Address(key(ip1)).Contested(), true)
		}
	}
	l.want("what's filed at the one that had the host's address", l.atDevice(ip1, b), []string{macC})
	l.want("what's filed at the other one, where it was", l.atDevice(ip2, a), []string{macB})
	l.want("whose the MACs are", []any{l.device(macB).ID, l.device(macC).ID, l.device(macA).Kind}, []any{a, b, identity.KindMAC})
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
}

// As long as an address record didn't name the device that's read there, because that hadn't answered
// yet or was out of service, other polled devices didn't count there.
func TestPolledDevicesWhereNobodyHasAnsweredYet(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		read bool     // whether a device is read there, by the settings
		turn []string // who's seen there in each sweep
		want bool
	}{
		"one and a host":                            {true, []string{macB, macA}, true},
		"two of them":                               {true, []string{macB, macC}, true},
		"one of them":                               {true, []string{macB}, false},
		"one behind a gateway":                      {true, []string{macB, vrrp}, false},
		"two behind a gateway":                      {true, []string{macB, macC, vrrp}, false},
		"one behind a gateway, and a host":          {true, []string{macB, vrrp, macA}, true},
		"one and a host, and nothing is read there": {false, []string{macB, macA}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newSwept(t)
			l.pollOf(identity.Poll{Address: key(ip3), New: true, At: at(0)}, macB)
			l.pollOf(identity.Poll{Address: key(ip2), New: true, At: at(0)}, macC)
			l.store.PutAddress(identity.Address{Key: key(ip1), Polled: tt.read})
			for minute := 0; minute < 400; minute += 30 {
				l.sweep(minute, tt.turn...)
			}
			l.want("whether it's in dispute", l.holder(ip1).Contested, tt.want)
			l.want("ip_conflict events", l.count(identity.EventIPConflict), map[bool]int{true: 1}[tt.want])
			for _, ev := range l.events {
				for _, h := range ev.Hosts {
					if slices.Contains(tt.turn, vrrp) && h.MAC == mac(macB) {
						t.Error("the router behind the gateway is one of those in conflict")
					}
				}
			}
			// What the device says about it itself shows nothing.
			if ch := l.apply(saw(identity.MethodSNMPAddresses, 500, ip1, macB, by("sw1"))); len(ch.Dropped) != 1 {
				t.Errorf("its own word isn't dropped: %s", show(ch))
			}
		})
	}
}

// Two routers share an address that both list, without a virtual MAC. Neither is read there.
func TestPolledRoutersShareAnAddress(t *testing.T) {
	t.Parallel()
	l, _ := polled(t)
	l.pollOf(identity.Poll{Address: key(ip3), New: true, At: at(0)}, macB)
	a := l.store.Address(key(ip1))
	a.Polled = false
	l.store.PutAddress(a)
	for i := range 60 {
		l.apply(arp(2+5*i, ip1, []string{macC, macB}[i%2]))
	}
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
	l.want("contests", l.contests(ip1), "[]")
}

// Routers behind one virtual gateway aren't against each other at its address, whichever of them answers there, and
// with its own MAC.
func TestRoutersBehindAGatewayAreNotInConflict(t *testing.T) {
	t.Parallel()
	l, _ := polled(t)
	other, _ := l.pollOf(identity.Poll{Address: key(ip3), New: true, At: at(0)}, macB)
	turns := []string{vrrp, macC, macB}
	for i := range 60 {
		l.apply(arp(2+5*i, ip1, turns[i%len(turns)]))
	}
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
	l.want("contests", l.contests(ip1), "[]")
	b := l.holder(ip1)
	_, gateway := b.Gateway()
	l.want("whether the gateway has the address", gateway, true)
	l.want("the other one was seen", l.byID(other).LastSeen, at(297))
}

// A host that was known before anybody polled the device can be an interface that the device doesn't list. If the
// device goes on answering, it's the device.
func TestAPolledDeviceDoesNotListTheMACItWasFoundBy(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	for minute := 0; minute < 200; minute += 30 {
		l.apply(arp(minute, ip1, macA))
	}
	id, _ := l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(200)}, macC, macC2)
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Generation: 1})
	for minute := 210; minute < 600; minute += 30 {
		l.answered(minute - 5)
		l.apply(arp(minute, ip1, macA))
	}
	l.want("who has the address", l.holder(ip1).Device, id)
	l.want("last_seen", l.byID(id).LastSeen, at(570))
	l.want("ip_conflict events", l.count(identity.EventIPConflict), 0)
}

// Somebody who answered for a polled device's address first, then the device, and then again
// that one, wasn't a contest, because the one that came first still counted as the device.
func TestSomebodyIsThereBeforeThePolledDevice(t *testing.T) {
	t.Parallel()
	for name, together := range map[string]bool{"one by one": false, "in one batch": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			all := []identity.Observation{arp(2, ip1, macA), arp(4, ip1, macC), arp(6, ip1, macA)}
			if together {
				l.apply(all...)
			} else {
				for _, o := range all {
					l.apply(o)
				}
			}
			l.apply(arp(30, ip1, macA))
			l.want("ip_conflict events", l.count(identity.EventIPConflict), 1)
			l.want("who has the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macC)})
		})
	}
}

// One eye had seen both the polled device and somebody else at its address, and another eye saw that
// one later. What the first eye had seen of them didn't go along, so it looked as if the two eyes contradicted each other.
func TestOneEyeSawBothAtAPolledAddress(t *testing.T) {
	t.Parallel()
	l, _ := polled(t)
	var last identity.Event
	for _, o := range []identity.Observation{arp(0, ip1, macA, by("eye1")), arp(2, ip1, macC, by("eye1")), arp(4, ip1, macA, by("eye2"))} {
		for _, e := range l.apply(o).Events {
			if e.Type == identity.EventIPConflict {
				last = e
			}
		}
	}
	l.want("how many hosts are in conflict", len(last.Hosts), 2)
	l.want("whether it's the eyes' word against each other", last.Disputed, false)
}

// If the device's own word came late, whoever had answered before and after it counted as the device
// for good, and the conflict was between the device and itself.
func TestSomebodyIsAroundThePolledDevice(t *testing.T) {
	t.Parallel()
	all := []identity.Observation{arp(2, ip1, macA), arp(4, ip1, macC), arp(6, ip1, macA)}
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {2, 0, 1}, {1, 0, 2}, {1, 2, 0}, {2, 1, 0}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			var conflicts []identity.Event
			for _, n := range order {
				for _, e := range l.apply(all[n]).Events {
					if e.Type == identity.EventIPConflict {
						conflicts = append(conflicts, e)
					}
				}
			}
			if len(conflicts) != 1 {
				t.Fatalf("%d conflicts, want one", len(conflicts))
			}
			var who []identity.DeviceID
			for _, h := range conflicts[0].Hosts {
				who = append(who, h.Device)
			}
			other := l.device(macA)
			l.want("who's in conflict", who, []identity.DeviceID{other.ID, id})
			l.want("the device's MACs", len(l.byID(id).MACs), 2)
			l.want("who has the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macC)})
		})
	}
}

// A polled device that lists a MAC took it in every address space, though a user had given it
// to a host in one of them. Then nothing that was seen of that host counted.
func TestPolledDeviceListsAMACThatAUserHasGivenToAHost(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.PutDevice(identity.Device{ID: "host", Org: "org1", Version: 1, Kind: identity.KindMAC, Status: identity.StatusActive, FirstSeen: at(0), LastSeen: at(0),
		MACs: []identity.DeviceMAC{{MAC: mac(macB), Space: "s1", ByHand: true}}})
	l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(10)}, macA, macB)
	ch := l.apply(arp(30, ip2, macB))
	l.want("dropped", ch.Dropped, []identity.Drop(nil))
	l.want("who has the address", l.holder(ip2).Device, identity.DeviceID("host"))
}

func TestPolledDevicesKeepTheirOwnMACs(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	one, _ := l.poll("", 0, macA, macB)
	two, ch := l.poll("", 1, macB, macC)
	l.want("events", types(ch.Events), "new")
	if one == two {
		t.Fatal("two switches became one device")
	}
	l.want("the MAC that both have", l.device(macB).ID, one)
	l.want("the other's own", l.device(macC).ID, two)
	l.want("the other's MACs", len(l.byID(two).MACs), 1)
}

func TestPolledDeviceComesBack(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	id, _ := l.poll("", 0, macA)
	l.goStale(id, 60)
	_, ch := l.poll(id, 50)
	l.want("events from before that", types(ch.Events), "")
	_, ch = l.poll(id, 70)
	l.want("events", types(ch.Events), "returned")
	l.want("status", l.byID(id).Status, identity.StatusActive)
}

// A router has the same MAC in several networks, and that's not a conflict.
func TestRoutersAreNeverInConflict(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(20, ip1, macA))
	l.apply(arp(10, ip2, macA, inSpace("s2")))
	l.want("conflicts before it's polled", len(l.device(macA).Conflicts), 1)
	id, _ := l.poll("", 30, macA)
	l.want("conflicts", len(l.byID(id).Conflicts), 0)
	for _, k := range []identity.AddrKey{key(ip1), keyIn("s2", ip2)} {
		a := l.store.Address(k)
		a.Router = id
		l.store.PutAddress(a)
	}
	ch := l.apply(arp(40, ip1, macA), arp(41, ip2, macA, inSpace("s2")), arp(42, ip1, macA), arp(43, ip2, macA, inSpace("s2")))
	l.want("events", types(ch.Events), "")
	l.want("conflicts after more of the same", len(l.byID(id).Conflicts), 0)
}

// The addresses that a device lists as its own are as good as an answer from it.
func TestPolledDeviceListsItsAddresses(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(0, ip1, noSource()))
	was := l.provisional(ip1).ID
	id, _ := l.poll("", 10, macA)
	a := l.store.Address(key(ip1))
	a.Router = id
	l.store.PutAddress(a)
	l.apply(saw(identity.MethodSNMPAddresses, 12, ip1, macA, by("sw1")))
	b := l.holder(ip1)
	l.want("the holder", []any{b.Device, b.MAC, b.LastConfirmedAlive}, []any{id, mac(macA), at(12)})
	l.want("the device that stood in for it", l.byID(was).Status, identity.StatusRetired)
	ch := l.apply(answer(20, ip1, noSource()))
	l.want("events when it answers a sweep", types(ch.Events), "")
	l.want("last_seen", l.byID(id).LastSeen, at(20))
}

func TestRelease(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	id, _ := l.poll("", 0, macA)
	bare, _ := l.poll("", 0)
	l.apply(arp(1, ip2, macC))
	if _, err := l.release(l.device(macC).ID, 5); !errors.Is(err, identity.ErrNotInfrastructure) {
		t.Errorf("releasing a device that isn't polled: %v", err)
	}
	for _, d := range []identity.DeviceID{id, bare} {
		if _, err := l.release(d, 10); err != nil {
			t.Fatal(err)
		}
	}
	l.want("kind", l.byID(id).Kind, identity.KindMAC)
	l.want("the one without a MAC", l.byID(bare).Status, identity.StatusRetired)
	l.apply(arp(20, ip1, macA))
	l.want("its MAC counts again", l.holder(ip1).Device, id)
	again, _ := l.poll("", 30, macA)
	l.want("when it's polled again", again, id)
}

// Evidence absorbed from an earlier contested binding can have src.First before b.OpenedAt. Clamping it to
// b.OpenedAt keeps an answer from before the binding opened from looking newer than the current holder.
func TestReplayedAddressAfterAContestedSourceMoves(t *testing.T) {
	t.Parallel()
	l, router := polled(t)
	l.apply(arp(72, ip1, macA))
	l.apply(arp(115, ip1, macB))
	l.answered(168)
	l.apply(arp(192, ip1, macB, by("eye2")))
	l.answered(192)
	l.apply(arp(208, ip1, macB))
	l.want("the other device was seen", l.device(macB).LastSeen, at(208))
	d, _ := l.store.Device(router)
	l.want("the replay did not touch the router", d.LastSeen, at(192))
	l.answered(216)
	l.apply(arp(218, ip1, macB))
	l.want("a fresh answer counts for the router", l.openAt(ip1, router), []string{macB, macA})
	l.apply(arp(208, ip1, macB))
	l.want("a replay cannot undo a later answer", l.openAt(ip1, router), []string{macB, macA})
}

func TestAbsorbedContestSourceDoesNotMakeSwitchClaimNewHolder(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.sweep(10, macA)
	l.sweep(12, macB)
	l.sweep(14, macA)
	l.sweep(16, macB)
	l.sweep(18, macA)
	l.sweep(48, macB)
	l.sweep(78)
	// A 5-minute sweep ends the contest at minute 113 while observing macB at minute 108, so macB's winning
	// binding opens at 113 after absorbing its earlier contested source from minute 16 (whose LastBound is 108).
	endSweep := sweepOf(108)
	endSweep.FinishedAt = at(113)
	l.batch(identity.Batch{Org: "org1", Now: at(114), Sweeps: []identity.Sweep{endSweep}, Observations: []identity.Observation{arp(108, ip1, macB)}})
	b := l.holder(ip1)
	l.want("winner holds the address after the contest ends", []any{b.Device == l.device(macB).ID, b.Contested}, []any{true, false})
	l.want("absorbed source precedes OpenedAt", b.OpenedAt.Equal(at(113)) && len(b.Sources) > 0 && b.Sources[0].First.Before(b.OpenedAt), true)

	l.apply(arp(140, ip1, macB), arp(170, ip1, macB), arp(195, ip1, macB))

	// At minute 200 (window back to 110), the old contested binding (LastBound 108) is outside the window, while
	// the switch answered at 111: after the absorbed source (16), within the window (>= 110), and before OpenedAt (113).
	id, _ := l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}, macC, macC2)
	a := l.store.Address(key(ip1))
	a.Router, a.Answered, a.Polled = id, at(111), true
	l.store.PutAddress(a)

	l.apply(arp(200, ip1, macB))
	l.want("winner keeps the address on the next sighting", l.holder(ip1).Device, l.device(macB).ID)
	l.want("the switch does not take the holder's MAC", l.holder(ip1).Device == id, false)
}

// An unknown newcomer at a polled device's address becomes a device of its own once the polled device hasn't
// answered since it came, a poll has failed since then, and it has been alone there for three windows.
func TestNewcomerTakesPolledDevicesOldAddress(t *testing.T) {
	t.Parallel()
	const printer = "00:00:5e:00:53:41"
	for name, tt := range map[string]struct {
		answered int  // when the AP last answered
		failed   int  // when a poll failed (0 = none)
		until    int  // last sweep minute for the newcomer
		other    bool // another MAC around at the end
		wantOwn  bool
	}{
		"breaks in evening, printer arrives next morning": {answered: 0, failed: 210, until: 290, wantOwn: true},
		"eye is down (no failed poll since it came)":      {answered: 0, failed: 0, until: 400, wantOwn: false},
		"failed poll was before the printer arrived":      {answered: 0, failed: 190, until: 400, wantOwn: false},
		"fewer than three windows":                        {answered: 0, failed: 210, until: 260, wantOwn: false},
		"AP answered after the printer came":              {answered: 205, failed: 210, until: 400, wantOwn: false},
		"another MAC is around":                           {answered: 0, failed: 210, until: 290, other: true, wantOwn: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			l.sweep(0, macC)
			l.answered(tt.answered)
			if tt.failed > 0 {
				l.failedPoll(tt.failed)
			}
			for m := 200; m <= tt.until; m += 30 {
				if tt.other && m == tt.until {
					l.sweep(m, printer, macB)
				} else {
					l.sweep(m, printer)
				}
			}
			d := l.whoHas(printer)
			if !tt.wantOwn {
				if d != nil {
					t.Fatalf("newcomer became its own device %s, want none", d.ID)
				}
				l.want("AP still holds address", l.holder(ip1).Device, id)
				if tt.other {
					l.want("whether the other one counts as the AP", l.device(macB).ID == id, false)
				}
				return
			}
			if d == nil {
				t.Fatal("newcomer did not become its own device")
			}
			l.want("newcomer holds the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{d.ID, mac(printer)})
			l.want("AP's binding no longer names printer", slices.Contains(l.atDevice(ip1, id), printer), false)
			since := d.LastSeen
			for _, b := range l.store.AllBindings() {
				if b.Addr == key(ip1) && b.Device == d.ID && b.OpenedAt.Before(since) {
					since = b.OpenedAt
				}
			}
			l.want("since when it's known there", []any{d.FirstSeen, since}, []any{at(200), at(200)})
			l.want("what its first sighting changes when it comes again", l.apply(arp(200, ip1, printer)).Empty(), true)
		})
	}
}

// Edge cases for an unknown newcomer at a polled device's address: replacing an unlisted MAC, and a polled device that
// lists no MACs of its own.
func TestNewcomerAtSilentPolledAddressEdgeCases(t *testing.T) {
	t.Parallel()
	t.Run("unlisted MAC then unknown printer does not disappear permanently", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		const unlistedA, printerB = "00:00:5e:00:53:41", "00:00:5e:00:53:42"
		l.sweep(0, unlistedA)
		l.answered(100)
		l.sweep(110, printerB)
		l.failedPoll(120)
		l.sweep(140, printerB)
		l.sweep(170, printerB)
		l.sweep(210, printerB)
		d := l.whoHas(printerB)
		if d == nil {
			t.Fatal("printer B disappeared into the AP")
		}
		l.want("printer B holds the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{d.ID, mac(printerB)})
		l.want("AP binding no longer has printer B", slices.Contains(l.atDevice(ip1, id), printerB), false)
	})

	t.Run("AP lists no MACs, outOf clears printer from AP binding", func(t *testing.T) {
		t.Parallel()
		l := newSwept(t)
		id, _ := l.pollOf(identity.Poll{Address: key(ip1), New: true, At: at(0)}) // lists zero MACs
		l.store.PutAddress(identity.Address{Key: key(ip1), Router: id, Answered: at(0), Polled: true})
		const printerB = "00:00:5e:00:53:42"
		l.sweep(10, printerB)
		l.failedPoll(20)
		l.sweep(40, printerB)
		l.sweep(70, printerB)
		l.sweep(110, printerB)
		d := l.whoHas(printerB)
		if d == nil {
			t.Fatal("printer B did not become a device")
		}
		l.want("printer B holds the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{d.ID, mac(printerB)})
		l.want("AP has no binding naming printer B", l.atDevice(ip1, id), []string(nil))
	})
}

// An unlisted management MAC that was there before the last answer: neither daily answers, nor an eye that's down for a
// day, nor a password that's wrong for a week make it a device of its own.
func TestUnlistedManagementMACStaysThePolledDevices(t *testing.T) {
	t.Parallel()
	const mgmt = "00:00:5e:00:53:44"
	const day = 24 * 60

	t.Run("in 7-day log from the start with daily answers", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		for d := 0; d < 8; d++ {
			l.answered(d * day)
			for h := 0; h < 24; h += 4 {
				l.sweep(d*day+h*60, mgmt)
			}
		}
		// Even if polling fails for a full day after 8 days of presence, mgmt is in the 7-day log from the start.
		l.failedPoll(8*day + 60)
		l.sweep(8*day+120, mgmt)
		l.sweep(8*day+240, mgmt)
		l.want("no duplicate created", l.whoHas(mgmt) == nil, true)
		l.want("AP still holds address", l.holder(ip1).Device, id)
	})

	t.Run("no answer for longer than the log goes back", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		l.sweep(10, mgmt)
		l.answered(100)
		for minute := 200; minute <= 9*day; minute += 240 { // somebody has changed the password
			l.failedPoll(minute)
			l.sweep(minute+5, mgmt)
			if d := l.whoHas(mgmt); d != nil {
				t.Fatalf("day %d: the MAC that was there before the last answer is a device of its own", minute/day)
			}
		}
		l.want("AP still holds address", l.holder(ip1).Device, id)
	})

	t.Run("there for more than a week when somebody asks in vain for the first time", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		l.answered(0)
		for minute := 10; minute <= 9*day; minute += 240 {
			if minute > 8*day {
				l.failedPoll(minute - 5)
			}
			l.sweep(minute, mgmt)
		}
		l.want("no duplicate created", l.whoHas(mgmt) == nil, true)
		l.want("AP still holds address", l.holder(ip1).Device, id)
	})

	t.Run("eye down for a day", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		l.answered(0)
		l.sweep(10, mgmt)
		// Eye stops polling for 24h (no Failed after 10).
		l.sweep(day+10, mgmt)
		l.want("no duplicate while eye is down", l.whoHas(mgmt) == nil, true)
		l.want("AP still holds address", l.holder(ip1).Device, id)
	})
}

// Somebody else has a polled device's old address, and then another one that nobody has seen before gets it. That one is a
// device of its own from then on. If the device goes on answering there, the address is the device's again, with that MAC: it
// can be one that it doesn't list. After a single answer, it isn't for long.
func TestSomebodyNewGetsTheAddressFromWhoeverGotIt(t *testing.T) {
	t.Parallel()
	for name, answers := range map[string][]int{"the device stays away": nil, "it was back for a moment": {230}, "it's back": {230, 300, 360, 420}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const newcomer = "00:00:5e:00:53:46"
			l, id := polled(t)
			l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
			l.apply(arp(100, ip1, macA))
			l.want("who has the old address first", l.holder(ip1).Device, l.device(macA).ID)
			l.apply(arp(220, ip1, newcomer))
			d := l.whoHas(newcomer)
			if d == nil {
				t.Fatal("the new one was taken for the device")
			}
			l.want("who has the address then", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{d.ID, mac(newcomer)})
			for minute := 230; minute <= 460; minute += 10 {
				if slices.Contains(answers, minute) {
					l.answered(minute)
				} else if len(answers) < 2 {
					l.failedPoll(minute)
				}
				if minute%30 == 10 {
					l.apply(arp(minute, ip1, newcomer))
				}
			}
			want := d.ID
			if len(answers) > 1 {
				want = id
			}
			l.want("who has it in the end", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{want, mac(newcomer)})
			l.want("whose the MAC is", []any{l.device(newcomer).ID, l.count(identity.EventMerged)}, []any{d.ID, 0})
		})
	}
}

// A switch answers with a MAC that it doesn't list, and breaks. Somebody else gets its address. Then it's repaired, and an eye
// hears it before the next reading. That MAC was there before the switch answered last, so it's the switch.
func TestARepairedDeviceIsBackWithItsOwnMAC(t *testing.T) {
	t.Parallel()
	const unlisted, printer = "00:00:5e:00:53:4a", "00:00:5e:00:53:4b"
	for name, other := range map[string]string{"somebody new has the address": printer, "somebody known has it": macA} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			l.apply(arp(1, ip3, macA))
			for minute := 10; minute <= 100; minute += 30 {
				l.sweep(minute, unlisted)
				l.answered(minute + 1)
			}
			l.sweep(105, macC) // one that it lists, too
			for minute := 200; minute <= 380; minute += 30 {
				l.failedPoll(minute - 5)
				l.sweep(minute, other)
			}
			l.want("who has the address meanwhile", l.holder(ip1).Device, l.device(other).ID)
			l.apply(arp(400, ip1, unlisted))
			l.want("whether the switch's own MAC is another device's", l.whoHas(unlisted) != nil, false)
			for minute := 420; minute <= 540; minute += 30 {
				l.answered(minute)
				l.sweep(minute+10, unlisted)
			}
			l.want("whether it is in the end", l.whoHas(unlisted) != nil, false)
			l.want("who has the address in the end", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(unlisted)})
		})
	}
}

// Nobody asks a silent device for hours after a printer got its address, because its eye is off. So it's only known then that the
// printer is somebody else, and what was seen of it hours before goes with it as well.
func TestANewcomerTakesItsWholeHistoryAlong(t *testing.T) {
	t.Parallel()
	const printer = "00:00:5e:00:53:4d"
	l, id := polled(t)
	l.sweep(0, macC)
	l.answered(0)
	for minute := 200; minute <= 500; minute += 30 {
		l.sweep(minute, printer)
	}
	l.want("who has the address while nobody asks", []any{l.holder(ip1).Device, l.whoHas(printer) == nil}, []any{id, true})
	l.failedPoll(505)
	l.sweep(530, printer)
	d := l.whoHas(printer)
	if d == nil {
		t.Fatal("the printer has no device")
	}
	l.want("since when the printer is known", d.FirstSeen, at(200))
	l.want("what the device has had there", slices.Contains(l.atDevice(ip1, id), printer), false)
	for _, minute := range []int{200, 320, 500} {
		l.want(fmt.Sprintf("whether the sighting at %d changes something when it comes again", minute), l.apply(arp(minute, ip1, printer)).Empty(), true)
	}
}

// Nobody asks a device for hours, and a MAC that it doesn't list counts as it. Later, somebody else gets the address. If the
// first sighting comes again after that, nothing changes: the other one wasn't there yet.
func TestAnOldSightingComesAgainOnceSomebodyElseHasTheAddress(t *testing.T) {
	t.Parallel()
	const unlisted = "00:00:5e:00:53:4c"
	l, id := polled(t)
	l.apply(arp(1, ip3, macA))
	l.apply(arp(110, ip1, unlisted))
	l.want("who has the address at first", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(unlisted)})
	l.apply(arp(300, ip1, macA))
	l.want("who has it then", l.holder(ip1).Device, l.device(macA).ID)
	l.want("whether the old sighting changes something", l.apply(arp(110, ip1, unlisted)).Empty(), true)
	l.want("whose the MAC is", []any{l.whoHas(unlisted) == nil, slices.Contains(l.atDevice(ip1, id), unlisted)}, []any{true, true})
}

// A printer has got a silent device's address, and a device of its own. Whatever the device does then, and whatever comes
// again, the printer stays who it is. It has the address whenever the device doesn't answer there.
func TestAPrinterStaysWhoItIs(t *testing.T) {
	t.Parallel()
	const printer, unlisted = "00:00:5e:00:53:47", "00:00:5e:00:53:48"
	goesOn := func(l *lab, from int) {
		for minute := from; minute <= from+300; minute += 30 {
			l.sweep(minute, printer)
		}
	}
	for name, tt := range map[string]struct {
		play func(l *lab)
		back bool // whether the device has the address in the end
	}{
		"back for ten minutes, and the printer is seen after it": {func(l *lab) {
			l.apply(arp(410, ip1, macC))
			l.apply(arp(411, ip1, printer))
			l.answered(415)
			l.failedPoll(425)
			goesOn(l, 440)
		}, false},
		"the same with a MAC that it doesn't list": {func(l *lab) {
			l.answered(405)
			l.apply(arp(406, ip1, printer))
			l.apply(arp(410, ip1, unlisted))
			l.answered(415)
			l.failedPoll(425)
			goesOn(l, 440)
		}, false},
		"back for a moment, no eye saw it, and it answered twice": {func(l *lab) {
			l.answered(415)
			l.apply(arp(410, ip1, printer)) // which comes in late
			l.apply(arp(416, ip1, printer))
			l.answered(420)
			l.failedPoll(425)
			goesOn(l, 440)
		}, false},
		"it had the address in between": {func(l *lab) {
			l.answered(505)
			l.apply(arp(520, ip1, unlisted))
			l.failedPoll(550)
			goesOn(l, 700)
		}, false},
		"it's back for good, and an old sighting comes again": {func(l *lab) {
			l.sweep(500, macC)
			l.answered(510)
			l.apply(arp(295, ip1, printer))
			l.apply(arp(230, ip1, printer))
			l.sweep(530, macC)
		}, true},
		"it's back for good, and only the printer is heard": {func(l *lab) {
			for minute := 415; minute <= 900; minute += 30 {
				l.answered(minute)
				l.sweep(minute+5, printer)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, id := polled(t)
			l.sweep(200, printer)
			l.failedPoll(210)
			for _, minute := range []int{230, 260, 295} {
				l.sweep(minute, printer)
			}
			d := l.whoHas(printer)
			if d == nil {
				t.Fatal("the printer has no device")
			}
			tt.play(l)
			l.want("who the printer is", []any{l.device(printer).ID, l.count(identity.EventMerged)}, []any{d.ID, 0})
			want := d.ID
			if tt.back {
				want = id
			}
			l.want("who has the address", l.holder(ip1).Device, want)
		})
	}
}

// Somebody changes a switch's passphrase right after it got another MAC, one that it doesn't list. So that's a device of its
// own after an hour and a half. Once the passphrase is right, the switch has its address again, and the other device has none
// and isn't seen any more. If the switch falls silent, it has the address again, and nobody is told that it's back. And once
// the switch lists the MAC, the two are one.
func TestWhatIsLeftOfANewcomerThatWasTheDevice(t *testing.T) {
	t.Parallel()
	const mgmt = "00:00:5e:00:53:44"
	l, id := polled(t)
	l.answered(0)
	l.sweep(10, mgmt)
	l.failedPoll(20)
	for _, minute := range []int{40, 70, 105} {
		l.sweep(minute, mgmt)
	}
	d := l.whoHas(mgmt)
	if d == nil {
		t.Fatal("the MAC has no device while the passphrase is wrong")
	}
	l.want("who has the address while it's wrong", l.holder(ip1).Device, d.ID)
	for minute := 300; minute <= 600; minute += 30 {
		l.answered(minute)
		l.sweep(minute+10, mgmt)
		l.want(fmt.Sprintf("who has it at minute %d", minute), []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(mgmt)})
	}
	l.want("what the other device has", []any{len(l.openAt(ip1, d.ID)), l.device(mgmt).ID, l.byID(d.ID).LastSeen}, []any{0, d.ID, at(105)})
	l.goStale(d.ID, 610)

	l.failedPoll(620)
	for minute := 640; minute <= 760; minute += 30 {
		l.sweep(minute, mgmt)
	}
	l.want("who has it once the switch is silent", []any{l.holder(ip1).Device, l.byID(d.ID).Status}, []any{d.ID, identity.StatusActive})
	l.want("how often it was said to be back", l.count(identity.EventReturned), 0)

	l.answered(800)
	l.poll(id, 800, macC, macC2, mgmt)
	l.want("what became of it once the switch lists the MAC", []any{l.byID(d.ID).Status, l.byID(d.ID).MergedInto, l.device(mgmt).ID}, []any{identity.StatusMerged, id, id})
}

// Silence only says something about a device that somebody has asked. While its eye is off or its login is held back, one of
// its MACs that it doesn't list stays its own, also if that had a device before. But whoever has never been taken for the
// device gets its old address without that: of a device without an eye, no reading ever fails.
func TestAPolledDeviceThatNobodyAsks(t *testing.T) {
	t.Parallel()
	t.Run("one of its own", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		l.apply(arp(-60, ip3, macA))
		l.apply(arp(10, ip1, macA))
		l.answered(20)
		l.apply(arp(40, ip1, macA))
		l.answered(100)
		l.want("who has the address", []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macA)})
		for minute := 130; minute <= 600; minute += 30 {
			l.apply(arp(minute, ip1, macA))
			l.want(fmt.Sprintf("who has it at minute %d", minute), []any{l.holder(ip1).Device, l.holder(ip1).MAC}, []any{id, mac(macA)})
		}
		l.want("ip_changed events", l.count(identity.EventIPChanged), 0)
		l.failedPoll(610)
		l.apply(arp(630, ip1, macA))
		l.want("who has it once a reading has failed", l.holder(ip1).Device, l.device(macA).ID)
	})
	t.Run("somebody else", func(t *testing.T) {
		t.Parallel()
		l, id := polled(t)
		l.apply(arp(1, ip3, macA), arp(2, ip1, macC))
		l.apply(arp(60, ip1, macA))
		l.want("who has the address while the device could be there", l.holder(ip1).Device, id)
		l.apply(arp(110, ip1, macA))
		l.want("who has it after that", l.holder(ip1).Device, l.device(macA).ID)
	})
}

func TestPollOwnerMACsKeepsTheFirstAnswer(t *testing.T) {
	t.Parallel()
	a, b, c := mac(macA), mac(macB), mac(macC)
	// The interface list may share storage with another slice.
	list := []identity.MAC{c, b}
	p := identity.Poll{MACs: list[:1], Seen: map[identity.MAC]identity.Seen{
		b: {Answering: at(4)},
		a: {Answering: at(4)},
	}}
	if got := p.OwnerMACs(); !slices.Equal(got, []identity.MAC{c, a}) || list[1] != b {
		t.Fatalf("owners %v, backing slice %v", got, list)
	}
	p.Seen[b] = identity.Seen{Answering: at(3)}
	if got := p.OwnerMACs(); !slices.Equal(got, []identity.MAC{c, b}) {
		t.Fatalf("owners with an earlier answer: %v", got)
	}
	p.Seen = nil
	if got := p.OwnerMACs(); !slices.Equal(got, []identity.MAC{c}) {
		t.Fatalf("owners without an answer: %v", got)
	}
}
