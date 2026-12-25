package identity_test

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

func TestPartedFromPolledDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	id, _ := l.poll("", 0, macB)
	a := l.store.Address(key(ip1))
	a.Router, a.Answered = id, at(5)
	l.store.PutAddress(a)

	// Unlisted macA answers at the polled device's own IP -> attributed to id via atHome.
	l.apply(arp(20, ip1, macA))
	l.want("attributed to gear", l.holder(ip1).Device, id)

	// Listed macB arrives slightly earlier -> unmask -> intrude -> outOf strips macA from id
	// and creates a host device for macA, recording the parting in Changes.Parted.
	ch := l.apply(arp(19, ip1, macB))
	host := l.device(macA).ID
	want := [2]identity.DeviceID{id, host}
	if want[0] > want[1] {
		want[0], want[1] = want[1], want[0]
	}
	l.want("parted from outOf", ch.Parted, [][2]identity.DeviceID{want})

	// An already-owned host MAC seen at a polled device's IP while the device still answers
	// is bound via atHome and also recorded as parted.
	l2 := newLab(t)
	g2, _ := l2.poll("", 0, macB)
	a2 := l2.store.Address(key(ip1))
	a2.Router, a2.Answered = g2, at(5)
	l2.store.PutAddress(a2)
	l2.apply(arp(10, ip2, macA))
	h2 := l2.device(macA).ID
	l2.apply(arp(20, ip1, macA))
	a2 = l2.store.Address(key(ip1))
	a2.Answered = at(25)
	l2.store.PutAddress(a2)
	ch2 := l2.apply(arp(30, ip1, macA))
	want2 := [2]identity.DeviceID{g2, h2}
	if want2[0] > want2[1] {
		want2[0], want2[1] = want2[1], want2[0]
	}
	l2.want("parted from atHome", ch2.Parted, [][2]identity.DeviceID{want2})
}
