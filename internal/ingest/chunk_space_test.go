package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A part of a list leaves deleted devices out by the same address space as the whole list does later. An eye can have interfaces in several.
func TestTheAddressSpaceOfAPartOfAList(t *testing.T) {
	t.Parallel()
	x := &taking{net: &network{devices: []deviceRow{{ID: "sw", Space: "lan", VRFs: map[string]string{"guests": "visitors"}}}}}
	device := func(vrf string) *envelopev1.Target {
		d := &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw"}
		if vrf != "" {
			d.Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: vrf}}
		}
		return &envelopev1.Target{Target: &envelopev1.Target_Device{Device: d}}
	}
	for name, c := range map[string]struct {
		target *envelopev1.Target
		want   string
	}{
		"an interface":     {&envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: "eth1", AddressSpaceId: proto.String("lab")}}}, "lab"},
		"single addresses": {&envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: &envelopev1.AddressesTarget{AddressSpaceId: "lab"}}}, "lab"},
		"a switch":         {device(""), "lan"},
		"a VRF of it":      {device("guests"), "visitors"},
	} {
		m := &message{snapshot: &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Target: c.target}}}
		if got := x.chunkSpace(m); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if _, _, whole, _ := (&run{header: m.snapshot.GetHeader()}).target(); whole != "" && whole != c.want {
			t.Errorf("%s: the whole list goes by %q", name, whole)
		}
	}
}
