package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: merge is an explicit operation, and a device_alias redirects references.
// Rule: multi-NIC hosts stay separate devices until a user merges them.
func TestUserMergesTwoNICs(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, phone), arp(10, ip2, macB), arp(20, ip3, macC))
	a, b, c := l.device(phone).ID, l.device(macB).ID, l.device(macC).ID
	if _, err := l.merge(c, b, 30); err != nil {
		t.Fatal(err)
	}
	ch, err := l.merge(b, a, 30)
	if err != nil {
		t.Fatal(err)
	}
	l.want("events", types(ch.Events), "merged")
	l.want("where the first merge leads now", l.store.Resolve(c), a)

	d := l.device(macC)
	l.want("the device that owns every MAC", []any{d.ID, len(d.MACs), d.Randomized}, []any{a, 3, false})
	l.want("first and last seen", []any{d.FirstSeen, d.LastSeen}, []any{at(0), at(20)})
	l.want("generation", l.holder(ip3).Generation, int64(1))
	l.want("holder", l.holder(ip3).Device, a)

	ch = l.apply(arp(40, ip2, macB), arp(40, ip3, macC))
	l.want("events after more evidence", types(ch.Events), "")
	l.want("last_seen", l.byID(a).LastSeen, at(40))
}

// Rule: a device was also seen on the days on which one that was merged into it was seen.
func TestDaysOfMergedDevices(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
	l.apply(arp(2*day, ip1, macA))
	l.apply(arp(4*day, ip2, macB))
	a, b := l.device(macA).ID, l.device(macB).ID
	if _, err := l.merge(b, a, 4*day+10); err != nil {
		t.Fatal(err)
	}
	l.want("days", l.seenOn(a), "0 2 4")
	l.apply(arp(day, ip2, macB, receivedAt(4*day+20)), arp(5*day, ip2, macB))
	l.want("days after more of the merged one's MAC", l.seenOn(a), "0 1 2 4 5")

	made, _, err := l.split(a, macB, "", 5*day+10)
	if err != nil {
		t.Fatal(err)
	}
	l.want("the day of the last evidence of what was split off", l.seenOn(made), "5")
}

// A provisional device merged by a user stays merged while its address keeps answering.
func TestUserMergesAProvisionalDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip2, macA), answer(0, ip1, noSource()))
	if _, err := l.merge(l.provisional(ip1).ID, l.device(macA).ID, 10); err != nil {
		t.Fatal(err)
	}
	l.want("events", types(l.apply(answer(30, ip1, noSource())).Events), "")
	l.want("holder", l.holder(ip1).Device, l.device(macA).ID)
	l.want("last_seen", l.device(macA).LastSeen, at(30))
	l.apply(arp(40, ip1, macA))
	l.want("bindings", l.history(ip1), "ip[0-40] 0a[40-]")
	l.want("devices merged", len(l.store.AllDevices()), 2)
}

func TestMergeRefusals(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.PutDevice(identity.Device{
		ID: "switch", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive,
		FirstSeen: at(0), LastSeen: at(0),
	})
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB), answer(0, ip3, noSource()))
	a, b, p := l.device(macA).ID, l.device(macB).ID, l.provisional(ip3).ID
	for _, tc := range []struct {
		name       string
		from, into identity.DeviceID
		want       error
	}{
		{"itself", a, a, identity.ErrSameDevice},
		{"an infrastructure device", "switch", a, identity.ErrInfrastructure},
		{"into a provisional device", a, p, identity.ErrProvisionalTarget},
	} {
		if _, err := l.merge(tc.from, tc.into, 10); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := l.merge(a, "switch", 10); err != nil {
		t.Errorf("into an infrastructure device: %v", err)
	}
	for _, pair := range [][2]identity.DeviceID{{a, b}, {b, a}} {
		if _, err := l.merge(pair[0], pair[1], 20); !errors.Is(err, identity.ErrMerged) {
			t.Errorf("merging %v after a merge: %v, want ErrMerged", pair, err)
		}
	}
}

// Rule: split is an explicit operation. It undoes a merge.
func TestUserSplitsAMerge(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(10, ip2, macB))
	a := l.device(macA).ID
	if _, err := l.merge(l.device(macB).ID, a, 20); err != nil {
		t.Fatal(err)
	}
	made, ch, err := l.split(a, macB, "", 30)
	if err != nil {
		t.Fatal(err)
	}
	l.want("events", types(ch.Events), "updated updated") // nothing new showed up on the network
	l.want("owner of the MAC", l.device(macB).ID, made)
	l.want("holder", l.holder(ip2).Device, made)
	l.want("generation", l.holder(ip2).Generation, int64(2))
	l.want("the other address", l.holder(ip1).Generation, int64(1))
	d := l.device(macB)
	l.want("first and last seen", []any{d.FirstSeen, d.LastSeen}, []any{at(10), at(10)})

	if _, _, err := l.split(a, macA, "", 40); !errors.Is(err, identity.ErrLastMAC) {
		t.Errorf("splitting off the only MAC: %v, want ErrLastMAC", err)
	}
	if _, _, err := l.split(a, macB, "", 40); !errors.Is(err, identity.ErrNotOwned) {
		t.Errorf("splitting off another device's MAC: %v, want ErrNotOwned", err)
	}
}

// Rule: a user can split a device whose MAC was cloned, by address space.
func TestUserSplitsAClonedMAC(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(1, ip1, macA, inSpace("s2")))
	old := l.device(macA).ID
	made, _, err := l.split(old, macA, "s2", 10)
	if err != nil {
		t.Fatal(err)
	}
	l.want("events", types(l.apply(arp(30, ip1, macA), arp(31, ip1, macA, inSpace("s2"))).Events), "")
	l.want("last seen in s1", l.byID(old).LastSeen, at(30))
	l.want("last seen in s2", l.byID(made).LastSeen, at(31))
	if _, _, err := l.split(made, macA, "s2", 40); !errors.Is(err, identity.ErrLastMAC) {
		t.Errorf("splitting it off again: %v, want ErrLastMAC", err)
	}
}

// A concurrent edit can introduce a binding after the preview.
type emptyBindingPlan struct{ identity.Loader }

func (emptyBindingPlan) PlanDeviceBindings(context.Context, []identity.DeviceID) ([]identity.Binding, error) {
	return nil, nil
}

func TestNewAddressAfterDevicePlan(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, phone))
	id := l.device(phone).ID
	if _, err := l.eng.LoadDevices(t.Context(), emptyBindingPlan{l.store}, "org1", id); !errors.Is(err, identity.ErrBindingsChanged) {
		t.Fatalf("new address after preview: got %v, want a retry", err)
	}
	if _, err := l.eng.LoadDevices(t.Context(), l.store, "org1", id); err != nil {
		t.Fatal(err)
	}
}
