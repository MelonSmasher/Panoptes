package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		id, descr string
		want      Profile
	}{
		{"1.3.6.1.4.1.9.1.99999", "Cisco IOS Software, C0000X Software, Version 15.0(2)SE", ProfileCiscoIOS},
		{"1.3.6.1.4.1.9.1.99998", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software", ProfileCiscoIOS},
		{"1.3.6.1.4.1.9.12.3.1.3.1", "Cisco NX-OS(tm) n9000, Software", ProfileStandard},
		{"1.3.6.1.4.1.9.6.1.999", "28-Port Gigabit Smart Switch", ProfileStandard},
		{"1.3.6.1.4.1.99.1", "not IOS", ProfileStandard},
		{"1.3.6.1.4.1.1916.2.999", "ExtremeXOS (Stack) version 30.9.8.7", ProfileExtremeEXOS},
		{"1.3.6.1.4.1.1916.2.998", "Switch Engine (0000-24T) version 30.9.8.7", ProfileExtremeEXOS},
		{"1.3.6.1.4.1.1916.2.997", "0000-24T-FabricEngine (9.8.7.6)", ProfileStandard},
		{"1.3.6.1.4.1.8072.3.2.10", "Linux switch 1.2.3", ProfileStandard},
		{"", "", ProfileStandard},
	} {
		rows := &envelopev1.SnmpSystemRows{SysObjectId: &test.id, SysDescr: &test.descr}
		if got := detect(rows); got != test.want {
			t.Errorf("%q, %q: %q, want %q", test.id, test.descr, got, test.want)
		}
	}
	if got := detect(&envelopev1.SnmpSystemRows{}); got != ProfileStandard {
		t.Errorf("a device that says nothing: %q", got)
	}
}

// The corners of the vendors' profiles that the walks in the fixture bank don't have. want
// has some of the lines that text prints, without the indentation.
func TestVendorTables(t *testing.T) {
	t.Parallel()
	row := func(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }
	ethernet := func(v *view, ports ...int) {
		for _, p := range ports {
			row(v, ifTable, fmt.Sprint(p), columns{3: snmptest.Int(typeEthernet)})
		}
	}
	for name, test := range map[string]struct {
		profile Profile
		method  envelopev1.Method
		serve   func(contexts map[string]*view)
		want    string
		not     string // a part of a line that isn't there
	}{
		"cisco: LAGs without LACP": {ProfileCiscoIOS, interfaces, func(c map[string]*view) {
			v := c[""]
			ethernet(v, 1, 2, 3, 4)
			row(v, ifTable, "50", columns{3: snmptest.Int(typePropVirtual)})
			row(v, ifTable, "60", columns{3: snmptest.Int(typePropVirtual)}) // a VLAN
			for _, s := range []string{"50.1", "50.2", "60.3"} {
				row(v, ifStackTable, s, columns{3: snmptest.Int(1)})
			}
			row(v, pagpEtherChannelTable, "1", columns{1: snmptest.Int(2), 8: snmptest.Int(0)})
			row(v, pagpEtherChannelTable, "2", columns{1: snmptest.Int(3), 8: snmptest.Int(50)})
			row(v, pagpEtherChannelTable, "3", columns{1: snmptest.Int(1), 8: snmptest.Int(3)})
			row(v, clagAggPortListTable, "51", columns{2: snmptest.Bytes(0, 0, 0, 4)})
		}, `lag_members:
port_if_index=1 lag_if_index=50
port_if_index=2 lag_if_index=50
port_if_index=4 lag_if_index=51`, "dot3adAggPortTable"},
		"cisco: a switch with the standard tables": {ProfileCiscoIOS, fdb, func(c map[string]*view) {
			row(c[""], dot1qTpFdbTable, "7.2.0.94.0.0.10", columns{2: snmptest.Int(1)})
		}, `mac=02:00:5e:00:00:0a fdb_id=7 bridge_port=1
table=Q_BRIDGE`, "INCOMPLETE"},
		"cisco: VLANs, and nothing about ports": {ProfileCiscoIOS, interfaces, func(c map[string]*view) {
			row(c[""], vtpVlanTable, "1.10", columns{2: snmptest.Int(1), 4: snmptest.Str("lab")})
			row(c[""], dot1dBasePortTable, "3", columns{2: snmptest.Int(103)})
		}, `bridge_port=3 if_index=103
vlan_id=10 name="lab"`, "ports="},
		"cisco: larger VLANs": {ProfileCiscoIOS, interfaces, func(c map[string]*view) {
			for _, vlan := range []string{"1", "1024", "2047", "2048", "4094"} {
				row(c[""], vtpVlanTable, "1."+vlan, columns{2: snmptest.Int(1)})
			}
			first, last := make([]byte, 128), make([]byte, 128)
			first[0], last[127] = 0x80, 0x03 // VLAN 1024, and VLANs 4094 and 4095
			row(c[""], vlanTrunkPortTable, "101", columns{
				4: snmptest.Bytes(first...), 5: snmptest.Int(1), 13: snmptest.Int(1), 17: snmptest.Bytes(first...), 18: snmptest.Bytes(first...), 19: snmptest.Bytes(last...),
			})
			row(c[""], dot1dBasePortTable, "1", columns{2: snmptest.Int(101)})
		}, `bridge_port=1 if_index=101 pvid=1
vlan_id=1 ports={}
vlan_id=1024 ports={egress_if_indexes=[101]}
vlan_id=2047 ports={}
vlan_id=2048 ports={egress_if_indexes=[101]}
vlan_id=4094 ports={egress_if_indexes=[101]}`, "INCOMPLETE"},

		"extreme: a small switch that counts ports from 1": {ProfileExtremeEXOS, interfaces, func(c map[string]*view) {
			v := c[""]
			ethernet(v, 1, 2, 3)
			row(v, extremeVlanIfTable, "31", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
			row(v, extremeVlanOpaqueTable, "31.0", columns{1: snmptest.Bytes(0x20), 2: snmptest.Bytes(0xc0)})
		}, `vlan_id=30 name="lab" ports={egress_if_indexes=[1 2 3] untagged_if_indexes=[1 2]}`, "dot1qVlanCurrentTable"},
		"extreme: a switch with the standard tables": {ProfileExtremeEXOS, interfaces, func(c map[string]*view) {
			v := c[""]
			ethernet(v, 1001, 1002)
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1001)})
			row(v, dot1qVlanCurrentTable, "0.30", columns{4: snmptest.Bytes(0x80), 5: snmptest.Bytes(0x80)})
			row(v, extremeVlanIfTable, "1000005", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
			row(v, extremeVlanOpaqueTable, "1000005.1", columns{1: snmptest.Bytes(0xff), 2: snmptest.Bytes(0)})
			row(v, dot3adAggPortTable, "1001", columns{13: snmptest.Int(1002)})
		}, `port_if_index=1001 lag_if_index=1002
bridge_port=1 if_index=1001
vlan_id=30 name="lab" ports={egress_if_indexes=[1001 1002]}`, "UNSUPPORTED"},
		"extreme: a small switch that calls itself slot 1": {ProfileExtremeEXOS, interfaces, func(c map[string]*view) {
			v := c[""]
			ethernet(v, 1, 2, 3)
			row(v, extremeVlanIfTable, "31", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
			row(v, extremeVlanOpaqueTable, "31.1", columns{1: snmptest.Bytes(0x20), 2: snmptest.Bytes(0xc0)})
		}, `vlan_id=30 name="lab" ports={egress_if_indexes=[1 2 3] untagged_if_indexes=[1 2]}`, "dot1qVlanCurrentTable"},
		"extreme: a stack, where the first interface is something else": {ProfileExtremeEXOS, interfaces, func(c map[string]*view) {
			v := c[""]
			row(v, ifTable, "1", columns{3: snmptest.Int(24)}) // loopback
			ethernet(v, 1001, 1002, 2001)
			row(v, extremeVlanIfTable, "31", columns{2: snmptest.Str("lab"), 10: snmptest.Int(30)})
			row(v, extremeVlanOpaqueTable, "31.1", columns{1: snmptest.Bytes(0x80), 2: snmptest.Bytes(0x40)})
			row(v, extremeVlanOpaqueTable, "31.2", columns{1: snmptest.Bytes(0x80), 2: snmptest.Bytes(0)})
		}, `vlan_id=30 name="lab" ports={egress_if_indexes=[1001 1002 2001] untagged_if_indexes=[1002]}`, "INCOMPLETE"},
		"extreme: its own forwarding table, by standard bridge ports": {ProfileExtremeEXOS, fdb, func(c map[string]*view) {
			v := c[""]
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1001)})
			row(v, extremeFdbMacFdbTable, "9.1", columns{3: macA, 4: snmptest.Int(1001), 5: snmptest.Int(3)})
			// Ports that the standard table leaves out. One goes by a number that's another port there.
			row(v, dot1dBasePortTable, "2", columns{2: snmptest.Int(1003)})
			row(v, dot1dBasePortTable, "1002", columns{2: snmptest.Int(1004)})
			row(v, extremeFdbMacFdbTable, "9.2", columns{3: macB, 4: snmptest.Int(1002)})
			row(v, extremeFdbMacFdbTable, "9.3", columns{3: snmptest.MAC("02:00:5e:00:00:0c"), 4: snmptest.Int(1009)})
			row(v, extremeFdbMacFdbTable, "9.4", columns{3: snmptest.MAC("02:00:5e:00:00:0d"), 4: snmptest.Int(0)})
			row(v, extremeFdbMacFdbTable, "9.5", columns{3: snmptest.MAC("02:00:5e:00:00:0e"), 4: snmptest.Int(1002)})
		}, `mac=02:00:5e:00:00:0a bridge_port=1 status=LEARNED
mac=02:00:5e:00:00:0b bridge_port=1003
mac=02:00:5e:00:00:0c bridge_port=1009
mac=02:00:5e:00:00:0d bridge_port=0
mac=02:00:5e:00:00:0e bridge_port=1003
bridge_port=1 if_index=1001
bridge_port=1002 if_index=1004
bridge_port=1003 if_index=1002
bridge_port=1009 if_index=1009
table=EXTREME`, "UNSUPPORTED"},
		"extreme: MLAG, listed by a member, and a peer spelled out": {ProfileExtremeEXOS, interfaces, func(c map[string]*view) {
			v := c[""]
			ethernet(v, 1001, 1002, 1003)
			row(v, extremePortLoadshare2Table, "1001.1002", columns{4: snmptest.Int(1)})
			row(v, extremeMlagPortTable, "1002", columns{2: snmptest.Int(7), 3: snmptest.Str("left")})
			row(v, extremeMlagPortTable, "1003", columns{2: snmptest.Int(8), 3: snmptest.Str("")})
			row(v, extremeMlagPeerTable, "4.108.101.102.116", columns{7: snmptest.Str("192.0.2.130")})
			row(v, extremeMlagPeerTable, "5.114.105.103.104.116", columns{7: snmptest.Bytes(192, 0, 2, 131)})
			row(v, extremeMlagPeerTable, "5.111.116.104.101.114", columns{7: snmptest.IP("192.0.2.133")}) // what its MIB says
			row(v, extremeMlagPeerTable, "4.110.111.110.101", columns{7: snmptest.IP("0.0.0.0")})
			row(v, extremeMlagPeerTable, "9.108", columns{7: snmptest.Bytes(192, 0, 2, 132)})
			row(v, extremeMlagPeerTable, "3.110.101.119", columns{7: snmptest.Str("")})
		}, `! code=BAD_ANSWER message="left out 1 values that make no sense" subject="extremeMlagPeerTable"
if_index=1001 mlag_id=7 peer_name="left"
if_index=1003 mlag_id=8
name="new"
name="none"
name="other" ip=192.0.2.133
name="left" ip=192.0.2.130
name="right" ip=192.0.2.131`, "INCOMPLETE"},
		"extreme: nothing at all": {ProfileExtremeEXOS, fdb, func(map[string]*view) {}, `! code=UNSUPPORTED message="the device doesn't have this table" subject="dot1dTpFdbTable"`, "INCOMPLETE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				contexts := map[string]*view{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))}
				test.serve(contexts)
				d := testDevice()
				d.Profile = test.profile
				got := text(readOne(t, d, testAgent(t, contexts), test.method))
				lines := map[string]bool{}
				for _, line := range strings.Split(got, "\n") {
					lines[strings.TrimSpace(line)] = true
				}
				for _, want := range strings.Split(test.want, "\n") {
					if !lines[want] {
						t.Errorf("there's no line %q", want)
					}
				}
				if test.not != "" && strings.Contains(got, test.not) {
					t.Errorf("there's a line with %q", test.not)
				}
				if t.Failed() {
					t.Log(got)
				}
			})
		})
	}
}

// What the eye reads from each vendor is enough to find the interface of an LLDP neighbor.
func TestLLDPInterfacesOfVendors(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		profile Profile
		want    map[uint32]uint32 // by LLDP's number of the port
	}{
		"access-switch": {ProfileStandard, map[uint32]uint32{1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8}},
		"exos-stack":    {ProfileExtremeEXOS, map[uint32]uint32{1: 1001, 2: 1002, 3: 1003, 129: 2001, 130: 2002}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, recorded(t, name))
				d := testDevice()
				d.Profile = test.profile
				got := rules.LLDPInterfaces(readOne(t, d, a, lldp).GetSnmpLldp(), readOne(t, d, a, interfaces).GetSnmpInterfaces())
				if diff := cmp.Diff(test.want, got); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}

// Every VLAN of a Cisco switch is its own snapshot, and a switch that can't say which VLANs it
// has still leaves one.
func TestVLANSnapshots(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		faults []snmptest.Fault
		want   []string
		fails  bool
	}{
		"fine": {nil, []string{"1 true", "10 true", "20 true"}, false},
		"one VLAN is closed": {
			[]snmptest.Fault{snmptest.InContext("vlan-10", snmptest.Silence())}, []string{"1 true", "10 false", "20 true"}, false,
		},
		"no VLANs": {
			[]snmptest.Fault{snmptest.ErrorUnder(vtpVlanTable.entry.String(), snmptest.GenErr)}, []string{"0 false", "0 true"}, false,
		},
		"gone": {[]snmptest.Fault{snmptest.Silence()}, []string{"0 false"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, recorded(t, "cisco-switch"))
				a.SetFaults(test.faults...)
				var got []string
				var complete []*envelopev1.SnmpContext
				err := open(t, testDevice(), a).collect(t.Context(), fdb, ciscoIOS{}, func(c *envelopev1.SnapshotChunk) {
					context := c.Header.Target.GetDevice().Context
					vlan := context.GetVlanId()
					if c.Header.Complete && vlan != 0 {
						complete = append(complete, context)
						if context.GetVlanRound().AsTime().After(c.Header.GetStartedAt().AsTime()) {
							t.Error("the table was read before the round started")
						}
					} else if context.GetVlanRound() != nil || context.GetVlanCount() != 0 {
						t.Errorf("a failed or unscoped table counts in the reading: %v", context)
					}
					got = append(got, fmt.Sprint(vlan, " ", c.Header.Complete))
					for _, e := range c.GetSnmpFdb().Entries {
						if vlan != 0 && !proto.Equal(e, &envelopev1.FdbRow{Mac: e.Mac, VlanId: &vlan, BridgePort: e.BridgePort, Status: e.Status}) {
							t.Errorf("VLAN %d has %v", vlan, e)
						}
					}
				})
				for _, at := range complete {
					if int(at.GetVlanCount()) != len(complete) || at.GetVlanRound() == nil || !proto.Equal(at.GetVlanRound(), complete[0].GetVlanRound()) {
						t.Errorf("the %d complete tables should have one round, got %v", len(complete), at)
					}
				}
				if (err != nil) != test.fails {
					t.Errorf("error %v", err)
				}
				if diff := cmp.Diff(test.want, got); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}
