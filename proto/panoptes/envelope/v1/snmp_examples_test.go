package envelope

import (
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The example network: switch-1 has edge ports 1 and 2, and a LAG of ports 23 and 24 that
// goes up to router-1. Bridge port numbers are ifIndex minus 100, except for the LAG.
const (
	ifPort1  = 101
	ifPort2  = 102
	ifPort23 = 123
	ifPort24 = 124
	ifLAG    = 501
	brLAG    = 65
)

// The LLDP and CDP neighbors of the example network. The passive examples use them too.
func lldpRouter() *envelopev1.LldpSystem {
	return &envelopev1.LldpSystem{
		ChassisId: &envelopev1.LldpChassisId{
			Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS,
			Value:   mac("02:00:5e:00:01:01"),
		},
		PortId: &envelopev1.LldpPortId{
			Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME,
			Value:   []byte("lag1"),
		},
		PortDescription:   proto.String("to switch-1"),
		SystemName:        proto.String("router-1"),
		SystemDescription: proto.String("Example Router OS 1.0"),
		Capabilities: &envelopev1.LldpCapabilities{
			Supported: []envelopev1.LldpCapability{
				envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE,
				envelopev1.LldpCapability_LLDP_CAPABILITY_ROUTER,
			},
			Enabled: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_ROUTER},
		},
		ManagementAddresses: []*envelopev1.LldpManagementAddress{
			{Ip: ip("192.0.2.1"), IfIndex: proto.Uint32(1)},
			{Ip: ip("2001:db8:0:30::1")},
		},
	}
}

// lldpPhone goes by its address, as many telephones do, and says over LLDP-MED what it is.
func lldpPhone() *envelopev1.LldpSystem {
	return &envelopev1.LldpSystem{
		ChassisId: &envelopev1.LldpChassisId{
			Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS,
			Value:   append([]byte{1}, ip("192.0.2.20")...),
		},
		PortId: &envelopev1.LldpPortId{
			Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS,
			Value:   mac("02:00:5e:00:00:20"),
		},
		Capabilities: &envelopev1.LldpCapabilities{Enabled: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_TELEPHONE}},
		Med: &envelopev1.LldpMed{
			DeviceClass: envelopev1.LldpMedDeviceClass_LLDP_MED_DEVICE_CLASS_ENDPOINT_3, Manufacturer: proto.String("Example Phones"),
			Model: proto.String("EX 411"), HardwareRevision: proto.String("3111-1"), FirmwareRevision: proto.String("5.9.0"),
			SoftwareRevision: proto.String("5.9.7"), SerialNumber: proto.String("02005E000020"), AssetId: proto.String("A-20"),
			PowerRequired: proto.Uint32(6_400),
		},
	}
}

func cdpPhone() *envelopev1.CdpSystem {
	return &envelopev1.CdpSystem{
		DeviceId: "phone-20",
		PortId:   proto.String("Port 1"),
		Platform: proto.String("Example IP Phone"),
		Version:  proto.String("phone-1.2.3"),
		Capabilities: &envelopev1.CdpCapabilities{Capabilities: []envelopev1.CdpCapability{
			envelopev1.CdpCapability_CDP_CAPABILITY_HOST,
			envelopev1.CdpCapability_CDP_CAPABILITY_PHONE,
		}},
		Ips:           [][]byte{ip("192.0.2.20")},
		ManagementIps: [][]byte{ip("192.0.2.20")},
		NativeVlanId:  proto.Uint32(30),
	}
}

func bridgePorts(pvid *uint32) []*envelopev1.BridgePortRow {
	return []*envelopev1.BridgePortRow{
		{BridgePort: 1, IfIndex: ifPort1, Pvid: pvid},
		{BridgePort: 2, IfIndex: ifPort2, Pvid: pvid},
		{BridgePort: brLAG, IfIndex: ifLAG},
	}
}

func snmpExamples() []example {
	up := envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP.Enum()
	operUp := envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()
	operDown := envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN.Enum()

	signed := deviceHeader(118, envelopev1.Method_METHOD_SNMP_SYSTEM, "switch-1", nil)
	signed.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04switch-1"), Boots: 3, Seconds: 86_400}
	noLAGs := deviceHeader(121, envelopev1.Method_METHOD_SNMP_INTERFACES, "switch-2", nil)
	noLAGs.Errors = []*envelopev1.SnapshotError{{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED,
		Message: "the device has no LAG table",
		Subject: proto.String("dot3adAggPortTable"),
	}}
	timedOut := deviceHeader(124, envelopev1.Method_METHOD_SNMP_FDB, "switch-1", nil)
	timedOut.Complete = false
	timedOut.Errors = []*envelopev1.SnapshotError{{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT,
		Message: "the device stopped answering after 1 of its tables",
	}}
	badAnswer := deviceHeader(131, envelopev1.Method_METHOD_SNMP_INTERFACES, "switch-4", nil)
	badAnswer.Complete = false
	badAnswer.Errors = []*envelopev1.SnapshotError{{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
		Message: "the device answered with the error GenErr",
		Subject: proto.String("ifStackTable"),
	}}
	vlan30 := &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: 30}, VlanRound: at(0), VlanCount: 3}
	guest := &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: "guest"}}

	return []example{
		{
			path: "snapshots/snmp_system.json",
			note: "a device that leaves out sysName",
			msg: snapshot(20, &envelopev1.SnapshotChunk{
				Header: deviceHeader(119, envelopev1.Method_METHOD_SNMP_SYSTEM, "switch-2", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{
					SysDescr:    proto.String("Example Switch OS 4.5"),
					SysObjectId: proto.String("1.3.6.1.4.1.32473.1.7"),
				}},
			}),
		},
		{
			path: "snapshots/snmp_system_named.json",
			note: "every column of the system group, and a stack of two switches with a line card",
			msg: snapshot(21, &envelopev1.SnapshotChunk{
				Header: signed, ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{
					SysDescr:    proto.String("Example Switch OS 4.5"),
					SysObjectId: proto.String("1.3.6.1.4.1.32473.1.1"),
					SysName:     proto.String("switch-1"),
					SysLocation: proto.String("Lab, rack 2"),
					SysContact:  proto.String("network team"),
					Units: []*envelopev1.PhysicalUnitRow{
						{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK, Name: proto.String("Stack")},
						{
							Index: 1000, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, ContainedIn: proto.Uint32(1),
							Name: proto.String("Switch 1"), Description: proto.String("Example 24-port switch"), Model: proto.String("EX-24"),
							SerialNumber: proto.String("EXAMPLE0001"), SoftwareVersion: proto.String("4.5"), FirmwareVersion: proto.String("1.0"),
						},
						{
							Index: 2000, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, ContainedIn: proto.Uint32(1),
							Name: proto.String("Switch 2"), Model: proto.String("EX-24"), SerialNumber: proto.String("EXAMPLE0002"),
						},
						{
							Index: 2010, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_MODULE, ContainedIn: proto.Uint32(2000),
							Name: proto.String("Uplink module"), Model: proto.String("EX-UP-2"), SerialNumber: proto.String("EXAMPLE0003"),
						},
					},
				}},
			}),
		},
		{
			path: "snapshots/snmp_system_wifi.json",
			note: "an access point with the names of its Wi-Fi, of which it can have more",
			msg: snapshot(42, &envelopev1.SnapshotChunk{
				Header: deviceHeader(142, envelopev1.Method_METHOD_SNMP_SYSTEM, "access-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{
					SysDescr: proto.String("Example Access Point 2.1"),
					SysName:  proto.String("access-1"),
					WifiNames: []*envelopev1.WifiNameRow{
						{Ssid: []byte("Home"), IfIndex: proto.Uint32(5)},
						{Ssid: []byte("Guests"), Interface: "wlan1"},
					},
					MoreWifiNames: proto.Bool(true),
				}},
			}),
		},
		{
			path: "snapshots/snmp_interfaces.json",
			note: "two access ports and a two-port LAG that carries VLAN 30 tagged, on a switch that started 100 days before",
			msg: snapshot(22, &envelopev1.SnapshotChunk{
				Header: deviceHeader(120, envelopev1.Method_METHOD_SNMP_INTERFACES, "switch-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{
					Interfaces: []*envelopev1.InterfaceRow{
						{
							IfIndex: ifPort1, IfName: proto.String("1/1"), IfDescr: proto.String("Port 1"), IfAlias: proto.String("desk 12"),
							IfType: proto.Uint32(6), Mac: mac("02:00:5e:00:02:01"), AdminStatus: up, OperStatus: operUp,
							SpeedBps: proto.Uint64(1e9), Mtu: proto.Uint32(1500),
							// An hour ago.
							LastChange: proto.Uint32(863_640_000), Duplex: envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_FULL.Enum(),
							InErrors: proto.Uint32(1_240), OutErrors: proto.Uint32(3), FcsErrors: proto.Uint32(1_180), CountersReset: proto.Uint32(0),
						},
						{
							// A set, empty alias: the device reported that there isn't one.
							IfIndex: ifPort2, IfName: proto.String("1/2"), IfDescr: proto.String("Port 2"), IfAlias: proto.String(""),
							IfType: proto.Uint32(6), Mac: mac("02:00:5e:00:02:02"), AdminStatus: up, OperStatus: operDown,
							SpeedBps: proto.Uint64(0), Mtu: proto.Uint32(1500),
							// Ever since the switch started.
							LastChange: proto.Uint32(0), Duplex: envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_UNKNOWN.Enum(),
							InErrors: proto.Uint32(0), OutErrors: proto.Uint32(0), FcsErrors: proto.Uint32(0), CountersReset: proto.Uint32(0),
						},
						{IfIndex: ifPort23, IfName: proto.String("1/23"), IfType: proto.Uint32(6), AdminStatus: up, OperStatus: operUp, SpeedBps: proto.Uint64(10e9)},
						{IfIndex: ifPort24, IfName: proto.String("1/24"), IfType: proto.Uint32(6), AdminStatus: up, OperStatus: operUp, SpeedBps: proto.Uint64(10e9)},
						{IfIndex: ifLAG, IfName: proto.String("lag1"), IfType: proto.Uint32(161), AdminStatus: up, OperStatus: operUp, SpeedBps: proto.Uint64(20e9)},
					},
					Stack: []*envelopev1.InterfaceStackRow{
						{HigherIfIndex: ifLAG, LowerIfIndex: ifPort23},
						{HigherIfIndex: ifLAG, LowerIfIndex: ifPort24},
					},
					LagMembers: []*envelopev1.LagMemberRow{
						{PortIfIndex: ifPort23, LagIfIndex: ifLAG},
						{PortIfIndex: ifPort24, LagIfIndex: ifLAG},
					},
					BridgePorts: bridgePorts(proto.Uint32(30)),
					Vlans: []*envelopev1.VlanRow{
						{VlanId: 30, Name: proto.String("lab"), Ports: &envelopev1.VlanPorts{
							EgressBridgePorts: []uint32{1, 2, brLAG}, UntaggedBridgePorts: []uint32{1, 2},
						}},
						// No port carries this one.
						{VlanId: 40, Name: proto.String("spare"), Ports: &envelopev1.VlanPorts{}},
					},
					UpTime: proto.Uint32(864_000_000), UpTimeReadAfter: proto.Uint32(1000), EngineTime: proto.Uint32(8_640_000), BaseMac: mac("02:00:5e:00:02:00"),
					// A telephone on the first port, and nobody on the second one who needs any.
					PowerPorts: []*envelopev1.PowerPortRow{
						{Group: 1, Port: 1, State: envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING, Class: proto.Uint32(3), Denied: proto.Uint32(0), Milliwatts: proto.Uint32(6_200)},
						{Group: 1, Port: 2, State: envelopev1.PowerPortState_POWER_PORT_STATE_SEARCHING, Denied: proto.Uint32(0)},
					},
					PowerUnits: []*envelopev1.PowerUnitRow{
						{Group: 1, CapacityWatts: proto.Uint32(740), State: envelopev1.PowerUnitState_POWER_UNIT_STATE_ON, UsedWatts: proto.Uint32(210)},
					},
				}},
			}),
		},
		{
			path: "snapshots/snmp_interfaces_no_lag_table.json",
			note: "a complete walk of a device that can't say whether it has LAGs, or which ports carry its VLAN",
			msg: snapshot(23, &envelopev1.SnapshotChunk{
				Header: noLAGs, ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{
					Interfaces:  []*envelopev1.InterfaceRow{{IfIndex: 1, IfDescr: proto.String("port 1")}},
					BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 1}},
					Vlans:       []*envelopev1.VlanRow{{VlanId: 1}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_interfaces_mlag.json",
			note: "a device that lists a VLAN's ports by ifIndex, with a LAG that it shares with another switch, and a table that it can't read",
			msg: snapshot(33, &envelopev1.SnapshotChunk{
				Header: badAnswer, ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{
					Interfaces: []*envelopev1.InterfaceRow{{IfIndex: 1001, IfName: proto.String("1:1")}, {IfIndex: 1003, IfName: proto.String("1:3")}},
					Vlans: []*envelopev1.VlanRow{{VlanId: 30, Ports: &envelopev1.VlanPorts{
						EgressIfIndexes: []uint32{1001, 1003}, UntaggedIfIndexes: []uint32{1001},
					}}},
					MlagPorts: []*envelopev1.MlagPortRow{{IfIndex: 1003, MlagId: 7, PeerName: proto.String("closet-2")}},
					MlagPeers: []*envelopev1.MlagPeerRow{{Name: "closet-2", Ip: ip("192.0.2.130")}},
					// Its maker's table lists the ports with power by their interfaces, and only says how much each gives.
					PowerPorts: []*envelopev1.PowerPortRow{{IfIndex: 1001, Milliwatts: proto.Uint32(4_500)}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_interfaces_stp.json",
			note: "a switch with spanning tree: one root port forwarding, one redundant link blocked, and a port whose state across several trees isn't known",
			msg: snapshot(40, &envelopev1.SnapshotChunk{
				Header: deviceHeader(140, envelopev1.Method_METHOD_SNMP_INTERFACES, "switch-2", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{
					Interfaces: []*envelopev1.InterfaceRow{
						{IfIndex: ifPort23, IfName: proto.String("1/23"), IfType: proto.Uint32(6), AdminStatus: up, OperStatus: operUp, SpeedBps: proto.Uint64(10e9)},
						{IfIndex: ifPort24, IfName: proto.String("1/24"), IfType: proto.Uint32(6), AdminStatus: up, OperStatus: operUp, SpeedBps: proto.Uint64(10e9)},
					},
					BridgePorts: []*envelopev1.BridgePortRow{
						{BridgePort: 23, IfIndex: ifPort23},
						{BridgePort: 24, IfIndex: ifPort24},
					},
					StpBridgeMac:               mac("02:00:5e:00:02:02"),
					StpRootMac:                 mac("02:00:5e:00:02:01"),
					StpRootPriority:            proto.Uint32(4096),
					StpRootPort:                proto.Uint32(23),
					StpRootIfIndex:             proto.Uint32(ifPort23),
					StpTimeSinceTopologyChange: proto.Uint32(360_000),
					StpTopologyChanges:         proto.Uint32(3),
					StpMultipleTrees:           proto.Bool(true),
					StpSkipped:                 proto.Bool(false),
					StpPorts: []*envelopev1.StpPortRow{
						{
							BridgePort: 23,
							IfIndex:    proto.Uint32(ifPort23),
							State:      envelopev1.StpPortState_STP_PORT_STATE_FORWARDING,
						},
						{
							BridgePort: 24,
							State:      envelopev1.StpPortState_STP_PORT_STATE_BLOCKING,
						},
					},
				}},
			}),
		},
		{
			path: "snapshots/snmp_fdb_extreme.json",
			note: "Extreme's own forwarding table, where every entry has its VLAN",
			msg: snapshot(34, &envelopev1.SnapshotChunk{
				Header: deviceHeader(132, envelopev1.Method_METHOD_SNMP_FDB, "switch-4", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{
					Entries: []*envelopev1.FdbRow{{
						Mac: mac("02:00:5e:00:00:0e"), VlanId: proto.Uint32(30), BridgePort: proto.Uint32(1001),
						Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum(),
					}},
					BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1001, IfIndex: 1001}},
					Table:       envelopev1.FdbTable_FDB_TABLE_EXTREME,
				}},
			}),
		},
		{
			path: "snapshots/snmp_fdb.json",
			note: "Q-BRIDGE entries whose FDB ID isn't the VLAN ID, one with no status, and one with no known port",
			msg: snapshot(24, &envelopev1.SnapshotChunk{
				Header: deviceHeader(122, envelopev1.Method_METHOD_SNMP_FDB, "switch-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{
					Entries: []*envelopev1.FdbRow{
						{Mac: mac("02:00:5e:00:00:0a"), FdbId: proto.Uint32(3), BridgePort: proto.Uint32(1), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum()},
						{Mac: mac("02:00:5e:00:00:0b"), FdbId: proto.Uint32(3), BridgePort: proto.Uint32(brLAG)},
						{Mac: mac("02:00:5e:00:00:0c"), FdbId: proto.Uint32(3), BridgePort: proto.Uint32(0), Status: envelopev1.FdbStatus_FDB_STATUS_OTHER.Enum()},
						{Mac: mac("02:00:5e:00:02:01"), FdbId: proto.Uint32(3), BridgePort: proto.Uint32(1), Status: envelopev1.FdbStatus_FDB_STATUS_SELF.Enum()},
					},
					Vlans:            []*envelopev1.FdbVlanRow{{FdbId: 3, VlanId: 30}},
					BridgePorts:      bridgePorts(nil),
					Table:            envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE,
					AgingTimeSeconds: proto.Uint32(300),
				}},
			}),
		},
		{
			path: "snapshots/snmp_fdb_vlan_context.json",
			note: "a device that keeps one BRIDGE-MIB table for each VLAN",
			msg: snapshot(25, &envelopev1.SnapshotChunk{
				Header: deviceHeader(123, envelopev1.Method_METHOD_SNMP_FDB, "switch-3", vlan30), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{
					Entries: []*envelopev1.FdbRow{
						{Mac: mac("02:00:5e:00:00:0d"), VlanId: proto.Uint32(30), BridgePort: proto.Uint32(7), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum()},
					},
					BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 7, IfIndex: 10107}},
					Table:       envelopev1.FdbTable_FDB_TABLE_BRIDGE,
				}},
			}),
		},
		{
			path: "snapshots/snmp_fdb_timed_out.json",
			note: "an incomplete walk: the entries are missing, not gone",
			msg: snapshot(26, &envelopev1.SnapshotChunk{
				Header: timedOut, ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{
					BridgePorts: bridgePorts(nil),
					Table:       envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE,
				}},
			}),
		},
		{
			path: "snapshots/snmp_neighbors.json",
			note: "IPv4 and IPv6 entries from different tables, and one of the router's own addresses",
			msg: snapshot(27, &envelopev1.SnapshotChunk{
				Header: deviceHeader(125, envelopev1.Method_METHOD_SNMP_NEIGHBORS, "router-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: &envelopev1.SnmpNeighborsRows{
					Entries: []*envelopev1.RouterNeighborRow{
						{
							Ip: ip("192.0.2.10"), Mac: mac("02:00:5e:00:00:0a"), IfIndex: 30,
							Type:  envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_DYNAMIC.Enum(),
							Table: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_MEDIA,
							State: envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_STALE.Enum(),
						},
						{
							Ip: ip("2001:db8:0:30::a"), Mac: mac("02:00:5e:00:00:0a"), IfIndex: 30,
							Table: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_PHYSICAL,
						},
						{
							Ip: ip("2001:db8:0:30::1"), Mac: mac("02:00:5e:00:01:01"), IfIndex: 30,
							Type:  envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL.Enum(),
							Table: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_PHYSICAL,
						},
					},
				}},
			}),
		},
		{
			path: "snapshots/snmp_neighbors_vrf.json",
			note: "the same address as snmp_neighbors.json in another VRF, which is another host",
			msg: snapshot(28, &envelopev1.SnapshotChunk{
				Header: deviceHeader(126, envelopev1.Method_METHOD_SNMP_NEIGHBORS, "router-1", guest), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: &envelopev1.SnmpNeighborsRows{
					Entries: []*envelopev1.RouterNeighborRow{{
						Ip: ip("192.0.2.10"), Mac: mac("02:00:5e:00:00:e1"), IfIndex: 90, Vrf: proto.String("guest"),
						Type:  envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_DYNAMIC.Enum(),
						Table: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_MEDIA,
					}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_lldp.json",
			note: "a neighbor on local port number 23, which isn't an ifIndex, and a phone with LLDP-MED",
			msg: snapshot(29, &envelopev1.SnapshotChunk{
				Header: deviceHeader(127, envelopev1.Method_METHOD_SNMP_LLDP, "switch-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{
					Neighbors: []*envelopev1.LldpNeighborRow{
						{LocalPortNum: 23, RemoteIndex: 1, System: lldpRouter()}, {LocalPortNum: 24, RemoteIndex: 2, System: lldpPhone()},
					},
					LocalPorts: []*envelopev1.LldpLocalPortRow{{
						LocalPortNum: 23,
						PortId: &envelopev1.LldpPortId{
							Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("1/23"),
						},
						PortDescription: proto.String("Port 23"),
					}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_cdp.json",
			note: "a phone on an access port",
			msg: snapshot(30, &envelopev1.SnapshotChunk{
				Header: deviceHeader(128, envelopev1.Method_METHOD_SNMP_CDP, "switch-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpCdp{SnmpCdp: &envelopev1.SnmpCdpRows{
					Neighbors:  []*envelopev1.CdpNeighborRow{{LocalIfIndex: ifPort1, DeviceIndex: 4, System: cdpPhone()}},
					LocalPorts: []*envelopev1.CdpLocalPortRow{{LocalIfIndex: ifPort1, Name: proto.String("1/1")}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_edp.json",
			note: "another switch of Extreme's at the end of a cable",
			msg: snapshot(41, &envelopev1.SnapshotChunk{
				Header: deviceHeader(141, envelopev1.Method_METHOD_SNMP_EDP, "switch-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: &envelopev1.SnmpEdpRows{
					Neighbors: []*envelopev1.EdpNeighborRow{{
						LocalIfIndex: ifPort1, DeviceId: []byte{0, 0, 0x02, 0x00, 0x5e, 0x00, 0x09, 0x00}, Name: proto.String("closet-2"),
						Version: proto.String("30.9.8.7"), Slot: proto.Uint32(2), Port: proto.Uint32(39),
					}},
				}},
			}),
		},
		{
			path: "snapshots/snmp_addresses.json",
			note: "a router's addresses in two VRFs, one without a prefix length",
			msg: snapshot(31, &envelopev1.SnapshotChunk{
				Header: deviceHeader(129, envelopev1.Method_METHOD_SNMP_ADDRESSES, "router-1", nil), ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{
					DefaultRoutes: []*envelopev1.DefaultRouteRow{
						{IfIndex: 2, NextHopIp: []byte{198, 51, 100, 1}, Vrf: proto.String("guest")},
					},
					Addresses: []*envelopev1.InterfaceAddressRow{
						{Ip: ip("192.0.2.1"), IfIndex: 30, PrefixLength: proto.Uint32(24), Type: envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNICAST.Enum()},
						{Ip: ip("2001:db8:0:30::1"), IfIndex: 30, PrefixLength: proto.Uint32(64), Type: envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNICAST.Enum()},
						{Ip: ip("203.0.113.1"), IfIndex: 90, Vrf: proto.String("guest")},
					},
				}},
			}),
		},
	}
}

func deviceHeader(run uint64, method envelopev1.Method, device string, context *envelopev1.SnmpContext) *envelopev1.SnapshotHeader {
	return header(run, method, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{
		InfrastructureDeviceId: device,
		Context:                context,
	}}})
}
