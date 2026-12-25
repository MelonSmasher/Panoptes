package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// EXOS says in two places which ports a VLAN has: in the standard tables, by bridge port, with 128 for each slot, and
// in its own, by slot. No port that either of them has may be lost.
func TestExtremeVLANPorts(t *testing.T) {
	t.Parallel()
	row := func(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }
	both := func(v *view, egress, untagged, slot1Tagged, slot1Untagged, slot2Tagged, slot2Untagged byte) {
		row(v, dot1qVlanCurrentTable, "0.30", columns{4: snmptest.Bytes(egress), 5: snmptest.Bytes(untagged)})
		row(v, extremeVlanOpaqueTable, "1000005.1", columns{1: snmptest.Bytes(slot1Tagged), 2: snmptest.Bytes(slot1Untagged)})
		row(v, extremeVlanOpaqueTable, "1000005.2", columns{1: snmptest.Bytes(slot2Tagged), 2: snmptest.Bytes(slot2Untagged)})
	}
	for name, test := range map[string]struct {
		serve func(*view)
		want  string
	}{
		"the standard list ends before the second slot": {func(v *view) {
			both(v, 0xc0, 0x80, 0x40, 0x80, 0x40, 0x80)
		}, `ports={egress_if_indexes=[1001 1002 2001 2002] untagged_if_indexes=[1001 2001]}`},
		"only the standard list has the first slot": {func(v *view) {
			both(v, 0xc0, 0x80, 0, 0, 0x80, 0)
		}, `ports={egress_bridge_ports=[1 2] untagged_bridge_ports=[1] egress_if_indexes=[2001]}`},
		"they disagree about what's untagged": {func(v *view) {
			both(v, 0xc0, 0x40, 0x40, 0x80, 0, 0)
		}, `ports={egress_if_indexes=[1001 1002] untagged_if_indexes=[1001]}`},
		"another VLAN has a standard list": {func(v *view) {
			row(v, dot1qVlanCurrentTable, "0.40", columns{4: snmptest.Bytes(0x80), 5: snmptest.Bytes(0)})
			row(v, extremeVlanOpaqueTable, "1000005.2", columns{1: snmptest.Bytes(0x80), 2: snmptest.Bytes(0)})
		}, `ports={egress_if_indexes=[2001]}`},
		"its own table can't be read": {func(v *view) {
			row(v, dot1qVlanCurrentTable, "0.30", columns{4: snmptest.Bytes(0xc0), 5: snmptest.Bytes(0x80)})
		}, `ports={egress_bridge_ports=[1 2] untagged_bridge_ports=[1]}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				for port, ifIndex := range map[int]int64{1: 1001, 2: 1002, 129: 2001, 130: 2002} {
					row(v, ifTable, fmt.Sprint(ifIndex), columns{3: snmptest.Int(typeEthernet)})
					row(v, dot1dBasePortTable, fmt.Sprint(port), columns{2: snmptest.Int(ifIndex)})
				}
				row(v, extremeVlanIfTable, "1000005", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
				test.serve(v)
				d := testDevice()
				d.Profile = ProfileExtremeEXOS
				got := text(readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces))
				if want := `vlan_id=30 name="lab" ` + test.want + "\n"; !strings.Contains(got, want) {
					t.Errorf("there's no line %q in\n%s", want, got)
				}
			})
		})
	}
}

// RFC 3635 has every kind of Ethernet be type 6. Before it, there was one for each speed, and a switch that still
// uses those has ports all the same.
func TestExtremeOlderKindsOfEthernet(t *testing.T) {
	t.Parallel()
	for _, kind := range []int64{62, 69, 117} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				for port := range 3 {
					v.Row(ifTable.entry.String(), fmt.Sprint(port+1), columns{3: snmptest.Int(kind)})
				}
				v.Row(extremeVlanIfTable.entry.String(), "31", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
				v.Row(extremeVlanOpaqueTable.entry.String(), "31.1", columns{1: snmptest.Bytes(0x20), 2: snmptest.Bytes(0xc0)})
				d := testDevice()
				d.Profile = ProfileExtremeEXOS
				got := text(readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces))
				for _, want := range []string{"bridge_port=3 if_index=3\n", "ports={egress_if_indexes=[1 2 3] untagged_if_indexes=[1 2]}\n"} {
					if !strings.Contains(got, want) {
						t.Errorf("there's no %q in\n%s", want, got)
					}
				}
			})
		})
	}
}
