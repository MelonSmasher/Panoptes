package identity_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: older evidence never overwrites newer state.
func TestOlderEvidenceNeverTakesAnAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(60, ip1, macB))
	before := l.holder(ip1)
	ch := l.apply(arp(20, ip1, macA, receivedAt(70)))

	l.want("holder", l.holder(ip1), before)
	l.want("history", l.history(ip1), "0a[20-60] 0b[60-]")
	l.want("events", types(ch.Events), "new") // the device is news; its old address isn't
	l.want("last_seen", l.device(macA).LastSeen, at(20))
	l.want("generation of a binding that was never current", l.store.AllBindings()[1].Generation, int64(0))
}

// Rule: a binding is open from when it's first observed until another MAC takes the IP.
// Rule: an IP has one active MAC per address space.
// Rule: a different MAC taking the IP bumps the generation.
func TestAnotherMACTakesTheAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(30, ip1, macA))
	l.want("generation while the holder stays", l.holder(ip1).Generation, int64(1))
	l.apply(arp(60, ip1, macB))

	l.want("history", l.history(ip1), "0a[0-60] 0b[60-]")
	b := l.holder(ip1)
	l.want("generation after the handover", b.Generation, int64(2))
	l.want("holder", b.Device, l.device(macB).ID)
	if b.Holds(1) || !b.Holds(2) {
		t.Error("a result for the old generation still applies, or one for the new doesn't")
	}
}

// Rule: every routable IP is (address space, IP), so the same address in two spaces has two
// holders.
func TestAddressSpacesAreIndependent(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(1, ip1, macB, inSpace("s2")))
	l.want("holder in s1", l.holder(ip1).MAC, mac(macA))
	other, _ := l.store.Holder(keyIn("s2", ip1))
	l.want("holder in s2", other.MAC, mac(macB))
}

func TestLateEvidenceExtendsBindings(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(100, ip1, macA))
	l.apply(arp(200, ip1, macB))
	late := func(minute int, hw string) { l.apply(arp(minute, ip1, hw, receivedAt(300))) }

	late(120, macA)
	l.want("A was still there at 120", l.history(ip1), "0a[100-200] 0b[200-]")
	late(180, macB)
	l.want("B was there by 180", l.history(ip1), "0a[100-180] 0b[180-]")
	late(50, macA)
	l.want("A was there by 50", l.history(ip1), "0a[50-180] 0b[180-]")
	late(110, macB)
	l.want("B was there at 110, inside A's time", l.history(ip1), "0a[50-180] 0b[110-110] 0b[180-]")
	late(20, macC)
	l.want("C was there before both", l.history(ip1), "0c[20-50] 0a[50-180] 0b[110-110] 0b[180-]")
	l.want("generation", l.holder(ip1).Generation, int64(2))
}

// Two sightings at the same instant give the same holder in either order.
func TestTiesDoNotDependOnOrder(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{macA, macB}, {macB, macA}} {
		l := newLab(t)
		l.apply(arp(0, ip1, order[0]))
		l.apply(arp(0, ip1, order[1]))
		l.want("holder", l.holder(ip1).MAC, mac(macA))
	}
}

// Rule: a binding closes for absence, and only newer evidence opens the address again.
func TestAfterAbsence(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.closeAbsent(ip1, 90)

	l.apply(saw(identity.MethodNeighborTable, 60, ip1, macA, receivedAt(100)))
	l.want("evidence from before it closed", l.history(ip1), "0a[0-90]")
	l.apply(arp(80, ip1, macB, receivedAt(100)))
	l.want("another MAC, from before it closed", l.history(ip1), "0a[0-90] 0b[80-80]")
	l.apply(arp(120, ip1, macA))
	l.want("evidence from after it closed", l.history(ip1), "0a[0-90] 0b[80-80] 0a[120-]")
	l.want("generation, since nobody vouched for the gap", l.holder(ip1).Generation, int64(2))
}

// Rule: observed_at is clamped to received_at plus a tolerance (default 60 s) before
// merging, and the eye is flagged as skewed. A fast clock can't win merges.
func TestFastClockCannotWinMerges(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.apply(arp(500, ip1, macA, receivedAt(0), by("fast-eye")))
	l.want("skew", ch.Skewed, []identity.Skew{{Reporter: "fast-eye", Ahead: 500 * time.Minute}})
	l.want("clamped time", l.holder(ip1).LastBound, at(1))
	l.apply(arp(10, ip1, macB))
	l.want("holder", l.holder(ip1).MAC, mac(macB))

	within := arp(20, ip2, macA, receivedAt(20))
	within.ObservedAt = within.ReceivedAt.Add(time.Minute)
	ch = l.apply(within)
	l.want("skew within the tolerance", ch.Skewed, []identity.Skew(nil))
	l.want("time within the tolerance", l.holder(ip2).LastBound, at(21))
}

// Rule: last_observed is any evidence. last_confirmed_alive is a direct response from the
// device itself, which router caches, the neighbor table and forwarding tables never are.
func TestOnlyDirectResponsesConfirmAlive(t *testing.T) {
	t.Parallel()
	for m, alive := range map[identity.Method]bool{
		identity.MethodARPSweep:      true,
		identity.MethodARPRefresh:    true,
		identity.MethodIPv6Probe:     true,
		identity.MethodNeighborTable: false,
		identity.MethodSNMPFDB:       false,
		identity.MethodARP:           false,
		identity.MethodDHCP:          false,
	} {
		l := newLab(t)
		l.apply(saw(m, 5, ip1, macA))
		want := time.Time{}
		if alive {
			want = at(5)
		}
		if b, ok := l.store.Holder(key(ip1)); ok {
			l.want(string(m)+": binding observed", b.LastObserved, at(5))
			l.want(string(m)+": binding alive", b.LastConfirmedAlive, want)
		} else if m != identity.MethodSNMPFDB { // it doesn't show the address in use
			t.Errorf("%s: no binding", m)
		}
		l.want(string(m)+": device seen", l.device(macA).LastSeen, at(5))
		l.want(string(m)+": device alive", l.device(macA).LastConfirmedAlive, want)
	}
}

// Rule: every binding records which method and which eye or switch reported it, with first
// and last seen times.
func TestBindingProvenance(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(30, ip1, macA), arp(0, ip1, macA), arp(10, ip1, macA, by("eye2")))
	l.apply(saw(identity.MethodNeighborTable, 40, ip1, macA, by("eye3")))
	l.want("sources", l.holder(ip1).Sources, []identity.Source{
		{Method: identity.MethodARPSweep, Reporter: "eye1", First: at(0), Last: at(30)},
		{Method: identity.MethodARPSweep, Reporter: "eye2", First: at(10), Last: at(10)},
		{Method: identity.MethodNeighborTable, Reporter: "eye3", First: at(40), Last: at(40)},
	})
}

// Rule: from any source, a row with a VRRP or HSRP virtual MAC becomes a gateway address
// record. Gateway addresses aren't devices.
func TestVirtualGatewayIsNotADevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	for i, m := range []identity.Method{identity.MethodARPSweep, identity.MethodNeighborTable, identity.MethodARP} {
		ch := l.apply(saw(m, i, ip1, vrrp))
		l.want("events", types(ch.Events), "")
	}
	l.want("devices", l.store.AllDevices(), []identity.Device(nil))
	b := l.holder(ip1)
	l.want("device", b.Device, identity.DeviceID(""))
	group, ok := b.Gateway()
	l.want("group", group, identity.VirtualGateway{Protocol: identity.VRRPv4, Group: 7})
	l.want("is a gateway", ok, true)

	ch := l.apply(saw(identity.MethodSNMPFDB, 5, "", vrrp))
	l.want("a virtual MAC in a forwarding table", ch.Dropped, []identity.Drop{{Index: 0, Reason: identity.DropGatewayMAC}})
}

// Rule: rows for a router's own interface addresses join that router, and both kinds of
// gateway address are resolved before the MAC filter runs.
func TestRouterAddressesJoinTheRouter(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.PutDevice(identity.Device{
		ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive,
		FirstSeen: at(0), LastSeen: at(0),
	})
	l.store.PutAddress(identity.Address{Key: key(ip1), Router: "router", Answered: at(10)})
	l.store.AddInfrastructureMAC(mac(macA))

	ch := l.apply(arp(10, ip1, macA), arp(10, ip2, macA))
	l.want("holder", l.holder(ip1).Device, identity.DeviceID("router"))
	l.want("the same MAC at another address", ch.Dropped, []identity.Drop{{Index: 1, Reason: identity.DropInfrastructureMAC}})
	l.want("devices", len(l.store.AllDevices()), 1)
	l.want("last_seen", l.store.AllDevices()[0].LastSeen, at(10))
}

// Rule (MAC filter): drop broadcast, zero, multicast and infrastructure MACs.
func TestFilteredRowsChangeNothing(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.store.AddInfrastructureMAC(mac(macC))
	noTime := arp(0, ip1, macA)
	noTime.ObservedAt = time.Time{}
	ch := l.apply(
		arp(0, ip1, "00:00:00:00:00:00"),
		arp(0, ip1, "ff:ff:ff:ff:ff:ff"),
		arp(0, ip1, "01:00:5e:00:00:fb"),
		arp(0, ip1, macC),
		noTime,
	)
	l.want("dropped", ch.Dropped, []identity.Drop{
		{Index: 0, Reason: identity.DropZeroMAC},
		{Index: 1, Reason: identity.DropBroadcastMAC},
		{Index: 2, Reason: identity.DropMulticastMAC},
		{Index: 3, Reason: identity.DropInfrastructureMAC},
		{Index: 4, Reason: identity.DropNoTime},
	})
	if !ch.Empty() {
		t.Errorf("filtered rows changed something: %s", show(ch))
	}
}
