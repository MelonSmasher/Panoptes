package ingest

import (
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A switch's snapshots for different VLANs and VRFs count apart in the hourly limit, so one busy
// switch with many VLANs isn't capped as if it were one.
func TestContextKeyTellsVlansApart(t *testing.T) {
	t.Parallel()
	dev := func(c *envelopev1.SnmpContext) *run {
		return &run{header: &envelopev1.SnapshotHeader{Target: &envelopev1.Target{Target: &envelopev1.Target_Device{
			Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1", Context: c},
		}}}}
	}
	seen := map[string]bool{}
	for _, c := range []*envelopev1.SnmpContext{
		nil,
		{Context: &envelopev1.SnmpContext_VlanId{VlanId: 10}},
		{Context: &envelopev1.SnmpContext_VlanId{VlanId: 20}},
		{Context: &envelopev1.SnmpContext_Vrf{Vrf: "red"}},
		{Context: &envelopev1.SnmpContext_Vrf{Vrf: "blue"}},
	} {
		k := dev(c).contextKey()
		if seen[k] {
			t.Errorf("context key %q is not unique", k)
		}
		seen[k] = true
	}
}

// A made-up SNMP context, or a VLAN out of range, is refused, so an eye can't store rows under
// endless invented contexts and load them all into memory at once.
func TestValidContextRejectsMadeUpContexts(t *testing.T) {
	t.Parallel()
	mk := func(m envelopev1.Method, c *envelopev1.SnmpContext) *run {
		return &run{header: &envelopev1.SnapshotHeader{Method: m, Target: &envelopev1.Target{Target: &envelopev1.Target_Device{
			Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1", Context: c},
		}}}}
	}
	vlan := func(id uint32) *envelopev1.SnmpContext {
		return &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: id}}
	}
	vrf := func(n string) *envelopev1.SnmpContext {
		return &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: n}}
	}
	for _, r := range []*run{
		mk(envelopev1.Method_METHOD_SNMP_SYSTEM, nil),
		mk(envelopev1.Method_METHOD_SNMP_ADDRESSES, nil),
		mk(envelopev1.Method_METHOD_SNMP_FDB, vlan(1)),
		mk(envelopev1.Method_METHOD_SNMP_FDB, vlan(4094)),
		mk(envelopev1.Method_METHOD_SNMP_ADDRESSES, vrf("red")),
		mk(envelopev1.Method_METHOD_SNMP_NEIGHBORS, vrf("blue")),
	} {
		if err := r.validContext(); err != nil {
			t.Errorf("a valid context on %v was refused: %v", r.header.GetMethod(), err)
		}
	}
	for _, r := range []*run{
		mk(envelopev1.Method_METHOD_SNMP_SYSTEM, vlan(10)),       // a method with no context at all
		mk(envelopev1.Method_METHOD_SNMP_INTERFACES, vrf("red")), // same
		mk(envelopev1.Method_METHOD_SNMP_ADDRESSES, vlan(10)),    // addresses has VRFs, not VLANs
		mk(envelopev1.Method_METHOD_SNMP_FDB, vrf("red")),        // forwarding has VLANs, not VRFs
		mk(envelopev1.Method_METHOD_SNMP_FDB, vlan(0)),           // out of range
		mk(envelopev1.Method_METHOD_SNMP_FDB, vlan(4095)),        // out of range
	} {
		if r.validContext() == nil {
			t.Errorf("a made-up context on %v was accepted", r.header.GetMethod())
		}
	}
}
