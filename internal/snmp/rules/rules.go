// Package rules has what it takes to interpret the rows of the snmp_* methods: the small
// decisions that the eye leaves to whoever reads its snapshots. They're ported from NetDisco
// and SNMP::Info, except where a comment says otherwise. Nothing in here talks to a device.
package rules

import (
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// ShowsLocation is whether a forwarding entry says where a host is. It doesn't if it has aged
// out, if it's one of the switch's own addresses, or if the switch doesn't know the port. An
// entry without a status counts, because many switches leave it out.
//
// NetDisco never looks at the status. Which addresses to ignore is another question.
func ShowsLocation(row *envelopev1.FdbRow) bool {
	switch row.GetStatus() {
	case envelopev1.FdbStatus_FDB_STATUS_INVALID, envelopev1.FdbStatus_FDB_STATUS_SELF:
		return false
	}
	return row.GetBridgePort() != 0
}

// maxVLAN is the largest VLAN number.
const maxVLAN = 4094

// ForwardingVLANs returns a function that says which VLAN an entry of a forwarding table is
// in, or 0 if that can't be known.
//
// Several VLANs can share an FDB ID, and then an entry could be in any of them. Many switches
// don't say which VLANs use an ID at all. Those use the VLAN's number as the ID.
func ForwardingVLANs(rows *envelopev1.SnmpFdbRows) func(*envelopev1.FdbRow) uint32 {
	vlans := map[uint32]uint32{} // by FDB ID, or 0 if there are several
	for _, v := range rows.Vlans {
		if known, ok := vlans[v.FdbId]; ok && known != v.VlanId {
			vlans[v.FdbId] = 0
		} else {
			vlans[v.FdbId] = v.VlanId
		}
	}
	return func(row *envelopev1.FdbRow) uint32 {
		if row.VlanId != nil {
			return *row.VlanId
		}
		if row.FdbId == nil {
			return 0
		}
		if vlan, ok := vlans[*row.FdbId]; ok {
			return vlan
		}
		if *row.FdbId > maxVLAN {
			return 0
		}
		return *row.FdbId
	}
}

// LLDPInterfaces maps LLDP's numbers for a device's own ports to ifIndexes, for every port
// that has a neighbor or a description.
//
// The number is often an ifIndex, and that can't be relied on. What the device announces
// about the port is a better guide, if exactly one interface goes by it: first the
// description, then the ID. After that, the number itself is tried as an ifIndex, and last
// as a bridge port, which is what Extreme's switches use. A port that nothing fits is left
// out.
func LLDPInterfaces(lldp *envelopev1.SnmpLldpRows, device *envelopev1.SnmpInterfacesRows) map[uint32]uint32 {
	names := map[string]map[string]uint32{} // by what kind of name it is
	exists := map[uint32]bool{}
	add := func(kind, name string, ifIndex uint32) {
		if name == "" {
			return
		}
		if names[kind] == nil {
			names[kind] = map[string]uint32{}
		}
		if _, taken := names[kind][name]; taken {
			ifIndex = 0
		}
		names[kind][name] = ifIndex
	}
	for _, i := range device.GetInterfaces() {
		exists[i.IfIndex] = true
		add("descr", i.GetIfDescr(), i.IfIndex)
		add("alias", i.GetIfAlias(), i.IfIndex)
		add("name", i.GetIfName(), i.IfIndex)
		add("mac", string(i.Mac), i.IfIndex)
	}
	bridge := map[uint32]uint32{}
	for _, p := range device.GetBridgePorts() {
		bridge[p.BridgePort] = p.IfIndex
	}

	found := map[uint32]uint32{}
	number := func(port uint32) {
		if _, ok := found[port]; ok {
			return
		}
		if exists[port] {
			found[port] = port
		} else if i := bridge[port]; i != 0 {
			found[port] = i
		}
	}
	for _, p := range lldp.GetLocalPorts() {
		id := p.GetPortId().GetValue()
		candidates := []uint32{names["descr"][p.GetPortDescription()], names["alias"][p.GetPortDescription()]}
		if p.GetPortId().GetSubtype() == envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS {
			candidates = append(candidates, names["mac"][string(id)])
		} else {
			candidates = append(candidates, names["name"][string(id)], names["descr"][string(id)])
		}
		for _, i := range candidates {
			if i != 0 {
				found[p.LocalPortNum] = i
				break
			}
		}
		number(p.LocalPortNum)
	}
	for _, n := range lldp.GetNeighbors() {
		number(n.LocalPortNum)
	}
	return found
}

// LeftOut is how the message about single values starts that make no sense. The rest of their table
// is there.
const LeftOut = "left out "

// NotAsked is how the message about a table starts that the eye leaves alone, because asking for it could harm the device.
// What follows says why, and what to do about it.
const NotAsked = "not asked, because "

// ByVLAN is how the message starts that says that a switch is read in a way that nobody has compared with a real one yet. What
// follows is how long that takes, if it's long.
const ByVLAN = "read VLAN by VLAN, which nobody has tried on a real Nexus yet; "

// OnlyVLAN1 is how the message starts that says that a switch only shows the devices of VLAN 1. What follows says why.
const OnlyVLAN1 = "only the devices of VLAN 1 are read, because "

// Unread is whether an error of a snapshot means that a table is missing in it, or a part of one,
// although the device has it. A snapshot can be complete without some of them.
func Unread(e *envelopev1.SnapshotError) bool {
	return e.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED && !strings.HasPrefix(e.GetMessage(), LeftOut)
}
