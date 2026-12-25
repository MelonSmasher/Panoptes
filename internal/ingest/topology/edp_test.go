package topology

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestReadEDP(t *testing.T) {
	t.Parallel()
	ports := ReadPorts(&envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{eth(1001, "1:1"), eth(1002, "1:2")}})
	list := ReadEDP(example(t, "snmp_edp.json").GetSnmpEdp(), ReadPorts(example(t, "snmp_interfaces.json").GetSnmpInterfaces()))
	if len(list) != 1 || list[0].Name != "closet-2" || list[0].MAC.String() != "02:00:5e:00:09:00" || list[0].ID != "02:00:5e:00:09:00" || list[0].RemotePort != "2:39" || list[0].Description != "Version 30.9.8.7" {
		t.Errorf("the example has %+v", list)
	}
	id := []byte{0, 0, 2, 0, 0x5e, 0, 9, 1}
	list = ReadEDP(&envelopev1.SnmpEdpRows{Neighbors: []*envelopev1.EdpNeighborRow{
		{LocalIfIndex: 1002, DeviceId: id, Port: proto.Uint32(7)}, {LocalIfIndex: 1002, DeviceId: id, Port: proto.Uint32(7)}, // twice
		{LocalIfIndex: 1009, DeviceId: id},                             // on a port that doesn't exist
		{LocalIfIndex: 1001, DeviceId: []byte{1, 2, 3, 4, 5, 6, 7, 8}}, // no MAC in there
	}}, ports)
	if len(list) != 2 || list[0].Port != "1:1" || !list[0].MAC.IsZero() || list[0].ID != "01:02:03:04:05:06:07:08" || list[1].RemotePort != "7" {
		t.Errorf("got %+v", list)
	}
}

// Over EDP, a switch that isn't in a stack is slot 1. It can call its ports 1:39 or 39.
func TestPortsOverEDP(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"1:39": "1:39", "39": "39", "2:39": ""} {
		r := NewResolver([]Identity{{Device: "far", Name: "closet-2", Ports: []Port{{Name: name, Type: typeEthernet}}}})
		if got := r.RemotePort("far", Neighbor{Protocol: EDP, RemotePort: "1:39"}); got != want {
			t.Errorf("port %s is %q, want %q", name, got, want)
		}
	}
	r := NewResolver([]Identity{{Device: "far", Ports: []Port{{Name: "39", Type: typeEthernet}}}})
	if got := r.RemotePort("far", Neighbor{Protocol: LLDP, RemotePort: "1:39"}); got != "" {
		t.Errorf("over LLDP, it's %q", got)
	}
}

func TestSameNeighbor(t *testing.T) {
	t.Parallel()
	one := Neighbor{Port: "1:1", MAC: hw(1), Name: "closet-2"}
	for what, test := range map[string]struct {
		other Neighbor
		want  bool
	}{
		"the same MAC":               {Neighbor{Port: "1:1", MAC: hw(1), Name: "other"}, true},
		"on another port":            {Neighbor{Port: "1:2", MAC: hw(1), Name: "closet-2"}, false},
		"another MAC, the same name": {Neighbor{Port: "1:1", MAC: hw(2), Name: "closet-2"}, false},
		"only a name":                {Neighbor{Port: "1:1", Name: "Closet-2.example.com"}, true},
		"nothing":                    {Neighbor{Port: "1:1"}, false},
	} {
		if one.Same(test.other) != test.want || test.other.Same(one) != test.want {
			t.Errorf("%s: want %v", what, test.want)
		}
	}
}
