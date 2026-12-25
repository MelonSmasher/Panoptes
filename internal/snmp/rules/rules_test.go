package rules

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestShowsLocation(t *testing.T) {
	t.Parallel()
	for status, want := range map[envelopev1.FdbStatus]bool{
		envelopev1.FdbStatus_FDB_STATUS_UNSPECIFIED: true, // the switch left it out
		envelopev1.FdbStatus_FDB_STATUS_OTHER:       true,
		envelopev1.FdbStatus_FDB_STATUS_INVALID:     false,
		envelopev1.FdbStatus_FDB_STATUS_LEARNED:     true,
		envelopev1.FdbStatus_FDB_STATUS_SELF:        false,
		envelopev1.FdbStatus_FDB_STATUS_MGMT:        true,
	} {
		row := &envelopev1.FdbRow{BridgePort: proto.Uint32(3)}
		if status != 0 {
			row.Status = status.Enum()
		}
		if got := ShowsLocation(row); got != want {
			t.Errorf("%v: %v", status, got)
		}
		row.BridgePort = proto.Uint32(0)
		if ShowsLocation(row) {
			t.Errorf("%v: it shows a location without a port", status)
		}
	}
	if ShowsLocation(&envelopev1.FdbRow{}) {
		t.Error("an entry that says nothing shows a location")
	}
}

func TestForwardingVLANs(t *testing.T) {
	t.Parallel()
	vlan := ForwardingVLANs(&envelopev1.SnmpFdbRows{Vlans: []*envelopev1.FdbVlanRow{
		{FdbId: 3, VlanId: 30}, {FdbId: 3, VlanId: 30}, {FdbId: 5, VlanId: 50}, {FdbId: 5, VlanId: 51}, {FdbId: 5, VlanId: 52},
	}})
	for name, test := range map[string]struct {
		row  *envelopev1.FdbRow
		want uint32
	}{
		"mapped":      {&envelopev1.FdbRow{FdbId: proto.Uint32(3)}, 30},
		"shared":      {&envelopev1.FdbRow{FdbId: proto.Uint32(5)}, 0},
		"not mapped":  {&envelopev1.FdbRow{FdbId: proto.Uint32(40)}, 40},
		"too large":   {&envelopev1.FdbRow{FdbId: proto.Uint32(70000)}, 0},
		"no ID":       {&envelopev1.FdbRow{}, 0},
		"has its own": {&envelopev1.FdbRow{VlanId: proto.Uint32(7), FdbId: proto.Uint32(3)}, 7},
	} {
		if got := vlan(test.row); got != test.want {
			t.Errorf("%s: %d, want %d", name, got, test.want)
		}
	}
}

func TestLLDPInterfaces(t *testing.T) {
	t.Parallel()
	named := func(port uint32, id, description string) *envelopev1.LldpLocalPortRow {
		return &envelopev1.LldpLocalPortRow{
			LocalPortNum: port, PortDescription: proto.String(description),
			PortId: &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte(id)},
		}
	}
	device := &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			{IfIndex: 1, IfName: proto.String("mgmt"), IfDescr: proto.String("management")},
			{IfIndex: 1001, IfName: proto.String("1:1"), IfDescr: proto.String("Port 1:1"), IfAlias: proto.String("desk 12")},
			{IfIndex: 1002, IfName: proto.String("1:2"), IfDescr: proto.String("Port 1:2"), IfAlias: proto.String("uplink")},
			{IfIndex: 1003, IfName: proto.String("1:3"), IfDescr: proto.String("Port 1:3"), IfAlias: proto.String("uplink")},
			{IfIndex: 1004, IfName: proto.String("1:4"), Mac: []byte{2, 0, 0x5e, 0, 4, 4}},
		},
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 1001}, {BridgePort: 9, IfIndex: 1004}},
	}
	lldp := &envelopev1.SnmpLldpRows{
		LocalPorts: []*envelopev1.LldpLocalPortRow{
			named(20, "whatever", "Port 1:2"),  // the interface's description
			named(21, "whatever", "desk 12"),   // its alias
			named(22, "1:3", "uplink"),         // two have that alias, so it's by name
			named(23, "Port 1:3", ""),          // the ID is a description
			named(1002, "whatever", "nothing"), // only the number is left
			named(24, "whatever", "nothing"),   // and here not even that
			{LocalPortNum: 25, PortId: &envelopev1.LldpPortId{
				Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS, Value: []byte{2, 0, 0x5e, 0, 4, 4},
			}},
		},
		Neighbors: []*envelopev1.LldpNeighborRow{
			{LocalPortNum: 9},    // a bridge port
			{LocalPortNum: 1},    // both an interface and a bridge port
			{LocalPortNum: 20},   // known already
			{LocalPortNum: 4000}, // neither
		},
	}
	want := map[uint32]uint32{20: 1002, 21: 1001, 22: 1003, 23: 1003, 1002: 1002, 25: 1004, 9: 1004, 1: 1}
	if diff := cmp.Diff(want, LLDPInterfaces(lldp, device)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if got := LLDPInterfaces(nil, nil); len(got) != 0 {
		t.Errorf("without rows: %v", got)
	}
}

func TestUnread(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		code    envelopev1.SnapshotErrorCode
		message string
		want    bool
	}{
		{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, "the device doesn't have this table", false},
		{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, LeftOut + "3 values that make no sense", false},
		{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the device answered with the error GenErr", true},
		{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "the device answers, but not for this table", true},
	} {
		if got := Unread(&envelopev1.SnapshotError{Code: test.code, Message: test.message}); got != test.want {
			t.Errorf("%v, %q: %v", test.code, test.message, got)
		}
	}
}
