package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Which port a row is about shows by the names and numbers of the interfaces, or it isn't known.
func TestPowerPorts(t *testing.T) {
	t.Parallel()
	type ports = map[uint32]string // the names of the interfaces, by number
	span := func(first uint32, format string, from, to int) ports {
		out := ports{}
		for n := from; n <= to; n++ {
			out[first+uint32(n-from)] = fmt.Sprintf(format, n)
		}
		return out
	}
	both := func(all ...ports) ports {
		out := ports{}
		for _, p := range all {
			maps.Copy(out, p)
		}
		return out
	}
	for name, test := range map[string]struct {
		interfaces ports
		rows       string // group.port, or the interface's number after an i
		want       string // the interface of each, by its number
	}{
		"by its number":                         {span(1, "%d", 1, 4), "1.1 1.2 1.4", "1 2 4"},
		"the interface's number":                {both(span(1, "A%d", 1, 2), span(25, "B%d", 1, 2)), "1.1 1.2 2.25 2.26", "1 2 25 26"},
		"a stack":                               {both(span(1001, "1:%d", 1, 4), span(2001, "2:%d", 1, 4)), "1.1 1.2 2.1", "1001 1002 2001"},
		"a unit that's called 0":                {span(10_101, "Gi0/%d", 1, 4), "1.2 1.3", "10102 10103"},
		"the slot after the one with the ports": {both(span(9, "Gi1/0/%d", 1, 4), span(57, "Te1/1/%d", 1, 4)), "1.1 1.2 1.3", "9 10 11"},
		"another kind with the same numbers":    {both(span(10_101, "Gi1/0/%d", 1, 8), span(10_201, "Te1/0/%d", 1, 2)), "1.1 1.2 1.3", "10101 10102 10103"},
		"two kinds that share the numbers": {both(span(9, "Tw1/0/%d", 1, 3), span(12, "Te1/0/%d", 4, 6), span(57, "Te1/1/%d", 1, 4), span(70, "Ap1/0/%d", 1, 1)),
			"1.1 1.2 1.3 1.4 1.5 1.6", "9 10 11 12 13 14"},
		"two kinds that have both": {both(span(9, "Gi1/0/%d", 1, 3), span(19, "Te1/0/%d", 1, 3)), "1.1 1.2", ""},
		"two ports of one name":    {ports{5: "Gi1/0/1", 6: "Gi1/0/1", 7: "Gi1/0/2"}, "1.1 1.2", ""},
		"Junos":                    {both(span(501, "ge-0/0/%d", 0, 3), span(601, "ge-1/0/%d", 0, 3), span(701, "xe-0/1/%d", 0, 3)), "1.1 1.4 2.1", "501 504 601"},
		"chassis and slots":        {both(span(1001, "1/1/%d", 1, 4), span(101_001, "2/1/%d", 1, 4), span(2001, "1/2/%d", 1, 4)), "1.1 2.4 1001.2", "1001 2004 101002"},
		// The numbers are those of other interfaces, and the names say something else. Nobody knows which is right.
		"two ways that differ":         {span(1, "Gi1/0/%d", 3, 6), "1.3 1.4", ""},
		"one row that has no port":     {span(1001, "1:%d", 1, 4), "1.1 1.2 1.5", ""},
		"one that's no Ethernet":       {ports{1001: "1:1", 1002: "1:2 vlan"}, "1.1 1.2", ""},
		"names without numbers":        {ports{1001: "wan", 1002: "lan"}, "1.1", ""},
		"by interface":                 {span(5, "eth %d", 1, 3), "i5 i7 i9", "5 7"},
		"by interface and by a number": {span(5, "eth %d", 1, 3), "1.1 1.2 i5 i7", "5 6 7"},
		"two rows for one interface":   {span(1, "%d", 1, 4), "1.1 2.1", ""},
		"none":                         {span(1, "%d", 1, 4), "", ""},
		// Only module B gives power, and numbers its ports from 1. Those are the interfaces of module A.
		"numbers within a module":         {both(span(1, "A%d", 1, 4), span(25, "B%d", 1, 4)), "2.1 2.2 2.3", ""},
		"the second switch, and its name": {span(1, "2/0/%d", 1, 4), "2.1 2.2", "1 2"},
		"a module with its own numbers":   {both(span(1, "A%d", 1, 4), span(25, "B%d", 1, 4)), "2.25 2.26", "25 26"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var interfaces []*envelopev1.InterfaceRow
			for _, i := range slices.Sorted(maps.Keys(test.interfaces)) {
				row := &envelopev1.InterfaceRow{IfIndex: i, IfName: proto.String(test.interfaces[i]), IfType: proto.Uint32(6)}
				if s, vlan := strings.CutSuffix(row.GetIfName(), " vlan"); vlan {
					row.IfName, row.IfType = &s, proto.Uint32(53)
				}
				interfaces = append(interfaces, row)
			}
			var rows []*envelopev1.PowerPortRow
			for n, s := range strings.Fields(test.rows) {
				row := &envelopev1.PowerPortRow{Milliwatts: proto.Uint32(uint32(n))}
				if _, err := fmt.Sscanf(s, "i%d", &row.IfIndex); err != nil {
					if _, err := fmt.Sscanf(s, "%d.%d", &row.Group, &row.Port); err != nil {
						t.Fatal(err)
					}
				}
				rows = append(rows, row)
			}
			found := PowerPorts(rows, interfaces)
			var got []string
			for _, i := range slices.Sorted(maps.Keys(found)) {
				if got = append(got, fmt.Sprint(i)); found[i].IfIndex != i {
					t.Errorf("the row of interface %d says %d", i, found[i].IfIndex)
				}
			}
			if got := strings.Join(got, " "); got != test.want {
				t.Errorf("%q, want %q", got, test.want)
			}
		})
	}
}

// What two tables say about one port comes together.
func TestPowerPortsFromTwoTables(t *testing.T) {
	t.Parallel()
	interfaces := []*envelopev1.InterfaceRow{{IfIndex: 7, IfName: proto.String("Gi0/1"), IfType: proto.Uint32(117)}}
	standard := &envelopev1.PowerPortRow{Group: 1, Port: 1, State: envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING, Class: proto.Uint32(0)}
	for name, own := range map[string]*envelopev1.PowerPortRow{
		"by number":    {Group: 1, Port: 1, Milliwatts: proto.Uint32(6_200)},
		"by interface": {IfIndex: 7, Milliwatts: proto.Uint32(6_200)},
	} {
		got := PowerPorts([]*envelopev1.PowerPortRow{standard, own}, interfaces)[7]
		if got.GetMilliwatts() != 6_200 || got.Class == nil || got.GetState() != standard.State {
			t.Errorf("%s: %v", name, got)
		}
	}
	if standard.Milliwatts != nil || standard.IfIndex != 0 {
		t.Errorf("the row that it was given has changed: %v", standard)
	}
}

// Whoever gets power is mostly connected as well. If most of them aren't, it's about other ports.
func TestPowerOfPortsThatAreDown(t *testing.T) {
	t.Parallel()
	const giving, idle = envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING, envelopev1.PowerPortState_POWER_PORT_STATE_SEARCHING
	const up, down = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN
	for name, test := range map[string]struct {
		state []envelopev1.PowerPortState
		link  []envelopev1.InterfaceOperStatus
		want  int
	}{
		"all are up":                 {[]envelopev1.PowerPortState{giving, giving, idle}, []envelopev1.InterfaceOperStatus{up, up, down}, 3},
		"one is still starting":      {[]envelopev1.PowerPortState{giving, giving, idle}, []envelopev1.InterfaceOperStatus{up, down, down}, 3},
		"most are down":              {[]envelopev1.PowerPortState{giving, giving, giving}, []envelopev1.InterfaceOperStatus{up, down, down}, 0},
		"nobody gets any":            {[]envelopev1.PowerPortState{idle, idle, idle}, []envelopev1.InterfaceOperStatus{down, down, down}, 3},
		"it doesn't say what's down": {[]envelopev1.PowerPortState{giving, giving, giving}, []envelopev1.InterfaceOperStatus{0, 0, 0}, 3},
	} {
		var interfaces []*envelopev1.InterfaceRow
		var rows []*envelopev1.PowerPortRow
		for i := range uint32(3) {
			interfaces = append(interfaces, &envelopev1.InterfaceRow{IfIndex: 100 + i, IfName: proto.String(fmt.Sprintf("1/%d", i+1)), IfType: proto.Uint32(6), OperStatus: test.link[i].Enum()})
			rows = append(rows, &envelopev1.PowerPortRow{Group: 1, Port: i + 1, State: test.state[i]})
		}
		if got := len(PowerPorts(rows, interfaces)); got != test.want {
			t.Errorf("%s: %d ports, want %d", name, got, test.want)
		}
	}
}
