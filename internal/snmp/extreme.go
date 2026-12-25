package snmp

import (
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Extreme's tables.
var (
	extremeVlanIfTable         = mib("extremeVlanIfTable", "1.3.6.1.4.1.1916.1.2.1.2.1")
	extremeVlanOpaqueTable     = mib("extremeVlanOpaqueTable", "1.3.6.1.4.1.1916.1.2.6.1.1")
	extremePortLoadshare2Table = mib("extremePortLoadshare2Table", "1.3.6.1.4.1.1916.1.4.3.1")
	extremeFdbMacFdbTable      = mib("extremeFdbMacFdbTable", "1.3.6.1.4.1.1916.1.16.1.1")
	extremeFdbMacExosFdbTable  = mib("extremeFdbMacExosFdbTable", "1.3.6.1.4.1.1916.1.16.4.1")
	extremeEdpTable            = mib("extremeEdpTable", "1.3.6.1.4.1.1916.1.13.2.1")
	extremeEdpNeighborTable    = mib("extremeEdpNeighborTable", "1.3.6.1.4.1.1916.1.13.3.1")
	extremeMlagPeerTable       = mib("extremeMlagPeerTable", "1.3.6.1.4.1.1916.1.41.1.1.1")
	extremeMlagPortTable       = mib("extremeMlagPortTable", "1.3.6.1.4.1.1916.1.41.1.2.1")
)

// extremeEXOS follows SNMP::Info's Layer3::Extreme class: the standard tables come first, and
// for what they leave out, Extreme's.
type extremeEXOS struct{ standard }

func (extremeEXOS) methods() []envelopev1.Method {
	all := standard{}.methods()
	lldp := slices.Index(all, envelopev1.Method_METHOD_SNMP_LLDP)
	return slices.Insert(all, lldp+1, envelopev1.Method_METHOD_SNMP_EDP)
}

// readEDP reads which other switches of Extreme's a switch hears. See exosBugs for why it does that so carefully: a row at a
// time, never to the last column, and only on versions where nothing can happen if there are no rows.
//
// If the switch goes quiet over it, that may be its EDP process, so it isn't asked again: not for that row, not for the other
// columns, and not for an hour. Only one that has just answered can go quiet over EDP. Any other was gone before.
func readEDP(p profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	if why := r.session.notAsked(p, envelopev1.Method_METHOD_SNMP_EDP); why != nil {
		r.notes, r.session.left = append(r.notes, why), true
		return
	}
	if r.scalars(system, sysUpTime); r.over() || len(r.broken) > 0 {
		return
	}
	tries := r.session.tries
	r.session.tries = 1
	defer func() { r.session.tries = tries }()
	rows := chunk.GetSnmpEdp()
	byIndex := map[string]*envelopev1.EdpNeighborRow{}
	column := func(column uint32, f func(n *envelopev1.EdpNeighborRow, v value) bool) bool {
		_, ok := r.each(extremeEdpTable, column, func(index oid.OID, v value) bool {
			n := byIndex[key(index)]
			if n == nil {
				// By the MIB, the identifier has eight bytes, so there's no length in front of it.
				if len(index) != 9 || index[0] == 0 {
					return false
				}
				id, fits := index[1:].Bytes()
				if !fits {
					return false
				}
				n = &envelopev1.EdpNeighborRow{LocalIfIndex: index[0], DeviceId: id}
				rows.Neighbors = append(rows.Neighbors, n)
				byIndex[key(index)] = n
			}
			return f(n, v)
		})
		return ok
	}
	ok := column(3, func(n *envelopev1.EdpNeighborRow, v value) bool { return put(&n.Name)(v.text()) })
	if len(rows.Neighbors) == 0 {
		if ok && !r.over() {
			r.unsupported(extremeEdpTable) // or it has none: that can't be told apart
		}
		return
	}
	_ = ok && column(4, func(n *envelopev1.EdpNeighborRow, v value) bool { return put(&n.Version)(v.text()) }) &&
		column(5, func(n *envelopev1.EdpNeighborRow, v value) bool { return put(&n.Slot)(v.uint32()) }) &&
		column(6, func(n *envelopev1.EdpNeighborRow, v value) bool { return put(&n.Port)(v.uint32()) })
}

// lagMembers reads EXOS's load sharing groups. A group has no interface of its own: its
// master, which is one of the ports, stands for it.
func (extremeEXOS) lagMembers(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow, stack []*envelopev1.InterfaceStackRow) ([]*envelopev1.LagMemberRow, bool) {
	m := members{}
	rows, ok := r.each(extremePortLoadshare2Table, 4, func(index oid.OID, _ value) bool {
		if len(index) != 2 {
			return false
		}
		m.add(index[1], index[0])
		return true
	})
	if rows > 0 {
		return m.rows(), true
	}
	others, found := standard{}.lagMembers(r, interfaces, stack)
	return others, found || !ok
}

// isEthernet is whether a port is Ethernet. There used to be a type for each speed: fastEther, fastEtherFX and
// gigabitEthernet. RFC 3635 has them all be the first one.
func isEthernet(ifType uint32) bool {
	return ifType == typeEthernet || ifType == 62 || ifType == 69 || ifType == 117
}

// extremePorts are the bridge ports. Where the switch doesn't list them, they have the same
// numbers as the interfaces.
func (r *reading) extremePorts(interfaces map[uint32]*envelopev1.InterfaceRow) map[uint32]*envelopev1.BridgePortRow {
	ports, ok := r.bridgePorts()
	if len(ports) > 0 || !ok {
		return ports
	}
	for i, row := range interfaces {
		if isEthernet(row.GetIfType()) {
			ports[i] = &envelopev1.BridgePortRow{BridgePort: i, IfIndex: i}
		}
	}
	return ports
}

// extremeVLANIDs maps the interface that EXOS has for each VLAN to its number.
func (r *reading) extremeVLANIDs() map[uint32]uint32 {
	ids := map[uint32]uint32{}
	r.ifIndexes(extremeVlanIfTable, 10, func(ifIndex, vlan uint32) {
		if vlan != 0 && vlan <= maxVLAN {
			ids[ifIndex] = vlan
		}
	})
	return ids
}

func (extremeEXOS) vlans(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	ports := r.extremePorts(interfaces)
	if len(ports) == 0 && !r.over() && len(r.broken) == 0 {
		r.unsupported(dot1dBasePortTable)
	}
	var vlans []*envelopev1.VlanRow
	r.minor(func() {
		r.pvids(ports)
		vlans = r.extremeVLANs(interfaces, ports)
	})
	return vlans, sorted(ports)
}

func (r *reading) extremeVLANs(interfaces map[uint32]*envelopev1.InterfaceRow, bridge map[uint32]*envelopev1.BridgePortRow) []*envelopev1.VlanRow {
	rows := map[uint32]*envelopev1.VlanRow{}
	standardRows, ok := r.qBridgeVLANs()
	for _, row := range standardRows {
		rows[row.VlanId] = row
	}
	ids := r.extremeVLANIDs()
	for _, vlan := range ids {
		if rows[vlan] == nil {
			rows[vlan] = &envelopev1.VlanRow{VlanId: vlan}
		}
	}
	r.each(extremeVlanIfTable, 2, func(index oid.OID, v value) bool {
		name, ok := v.text()
		if len(index) == 1 && ok && rows[ids[index[0]]] != nil {
			rows[ids[index[0]]].Name = &name
		}
		return ok && len(index) == 1
	})
	missing := slices.ContainsFunc(slices.Collect(maps.Values(ids)), func(vlan uint32) bool { return rows[vlan].Ports == nil })
	if len(ids) > 0 && (missing || r.session.limits.exos.mayAsk(extremeVlanOpaqueTable)) {
		r.extremeMembers(rows, ids, interfaces, bridge)
	}
	if len(rows) == 0 && ok && !r.over() {
		r.unsupported(dot1qVlanCurrentTable)
	}
	return sorted(rows)
}

// extremeMembers fills in which ports carry each VLAN. The table has a list of ports for each
// VLAN and slot.
//
// The standard lists can lack a VLAN, or end too soon, and some versions leave VLANs out of this table. So a VLAN has the
// ports of both. If they disagree about whether a port sends it untagged, this table is right: it has a list of the
// tagged ports too, and in the standard ones a port only counts as tagged because it isn't in the untagged list.
//
// The ifIndex of a port is a thousand for each slot and its number there. On some switches that
// aren't part of a stack, it's just its number, whether they call themselves slot 0 or 1. So it's
// whichever fits the interfaces that there are.
func (r *reading) extremeMembers(rows map[uint32]*envelopev1.VlanRow, ids map[uint32]uint32, interfaces map[uint32]*envelopev1.InterfaceRow, bridge map[uint32]*envelopev1.BridgePortRow) {
	type member struct {
		vlan, slot, port uint32
		untagged         bool
	}
	var members []member
	carries := map[uint32]map[uint32]bool{} // whether a VLAN's port sends it untagged
	column := func(column uint32, untagged bool) bool {
		_, ok := r.each(extremeVlanOpaqueTable, column, func(index oid.OID, v value) bool {
			list, ok := r.portList(v)
			if len(index) != 2 || !ok {
				return false
			}
			vlan := ids[index[0]]
			if vlan == 0 {
				return true
			}
			if carries[vlan] == nil {
				carries[vlan] = map[uint32]bool{}
			}
			for _, n := range list {
				members = append(members, member{vlan, index[1], n, untagged})
			}
			return true
		})
		return ok
	}
	if tagged, untagged := column(1, false), column(2, true); !tagged || !untagged {
		return // half of it would be wrong
	}
	bySlot := func(m member) uint32 { return 1000*m.slot + m.port }
	byPort := func(m member) uint32 { return m.port }
	fits := func(number func(member) uint32) (n int) {
		for _, m := range members {
			if i := interfaces[number(m)]; isEthernet(i.GetIfType()) {
				n++
			}
		}
		return n
	}
	number := bySlot
	if fits(byPort) > fits(bySlot) {
		number = byPort
	}
	for _, m := range members {
		if ifIndex := number(m); interfaces[ifIndex] != nil {
			carries[m.vlan][ifIndex] = m.untagged
		}
	}
	for vlan, on := range carries {
		ports := &envelopev1.VlanPorts{EgressIfIndexes: sortedKeys(on)}
		for _, ifIndex := range ports.EgressIfIndexes {
			if on[ifIndex] {
				ports.UntaggedIfIndexes = append(ports.UntaggedIfIndexes, ifIndex)
			}
		}
		others := func(all []uint32) []uint32 {
			return slices.DeleteFunc(slices.Clone(all), func(port uint32) bool {
				_, here := on[bridge[port].GetIfIndex()]
				return here
			})
		}
		listed := rows[vlan].Ports
		ports.EgressBridgePorts, ports.UntaggedBridgePorts = others(listed.GetEgressBridgePorts()), others(listed.GetUntaggedBridgePorts())
		rows[vlan].Ports = ports
	}
}

// mlag reads the LAGs that the switch shares with another one.
func (extremeEXOS) mlag(r *reading, lags []*envelopev1.LagMemberRow) ([]*envelopev1.MlagPortRow, []*envelopev1.MlagPeerRow) {
	lagOf := map[uint32]uint32{}
	for _, m := range lags {
		lagOf[m.PortIfIndex] = m.LagIfIndex
	}
	ports := map[uint32]*envelopev1.MlagPortRow{}
	r.ifIndexes(extremeMlagPortTable, 2, func(ifIndex, id uint32) {
		// The switch lists a LAG by any one of its ports.
		if lag := lagOf[ifIndex]; lag != 0 {
			ifIndex = lag
		}
		ports[ifIndex] = &envelopev1.MlagPortRow{IfIndex: ifIndex, MlagId: id}
	})
	if len(ports) > 0 {
		r.each(extremeMlagPortTable, 3, func(index oid.OID, v value) bool {
			name, ok := v.text()
			if !ok || len(index) != 1 {
				return false
			}
			ifIndex := index[0]
			if lag := lagOf[ifIndex]; lag != 0 {
				ifIndex = lag
			}
			if port := ports[ifIndex]; port != nil && name != "" {
				port.PeerName = &name
			}
			return true
		})
	}
	var peers []*envelopev1.MlagPeerRow
	r.each(extremeMlagPeerTable, 7, func(index oid.OID, v value) bool {
		address, ok := v.address()
		name, isName := mlagPeerName(index)
		if !ok || !isName {
			return false
		}
		peer := &envelopev1.MlagPeerRow{Name: name}
		if address.IsValid() && !address.IsUnspecified() {
			peer.Ip = address.AsSlice()
		}
		peers = append(peers, peer)
		return true
	})
	return sorted(ports), peers
}

// fdb reads Q-BRIDGE-MIB's table, or if that's empty, the first of these that isn't: EXOS's own, ExtremeWare's, and
// BRIDGE-MIB's. That comes last because it's the only one that doesn't say which VLAN an address is in.
func (extremeEXOS) fdb(r *reading, rows *envelopev1.SnmpFdbRows) {
	ports, _ := r.bridgePorts()
	rows.BridgePorts = sorted(ports)
	ok := r.qBridgeFDB(rows)
	if len(rows.Entries) > 0 {
		return
	}
	for _, read := range []func(*envelopev1.SnmpFdbRows) ([]*envelopev1.FdbRow, bool){r.exosFDB, r.extremeFDB} {
		entries, whole := read(rows)
		if len(entries) > 0 {
			rows.Table, rows.Vlans, rows.Entries = envelopev1.FdbTable_FDB_TABLE_EXTREME, nil, entries
			return
		}
		ok = ok && whole
	}
	hasQBridge := rows.Table == envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE
	ok = r.bridgeFDB(rows) && ok
	if len(rows.Entries) == 0 && len(ports) == 0 && !hasQBridge && ok {
		r.unsupported(dot1dTpFdbTable)
	}
}

// exosFDB reads the forwarding table that only EXOS has. Its rows go by address and VLAN.
func (r *reading) exosFDB(rows *envelopev1.SnmpFdbRows) ([]*envelopev1.FdbRow, bool) {
	type spot struct{ vlan, port uint32 } // by ifIndex
	var entries []*envelopev1.FdbRow
	var places []spot
	byIndex := map[string]*envelopev1.FdbRow{}
	_, ok := r.each(extremeFdbMacExosFdbTable, 3, func(index oid.OID, v value) bool {
		port, isNumber := v.uint32()
		if len(index) != 7 || !isNumber {
			return false
		}
		mac, fits := index[:6].Bytes()
		if !fits {
			return false
		}
		e := &envelopev1.FdbRow{Mac: mac}
		entries, places = append(entries, e), append(places, spot{index[6], port})
		byIndex[key(index)] = e
		return true
	})
	if len(entries) == 0 {
		return nil, ok
	}
	ids := r.extremeVLANIDs()
	number, numbered := bridgePortNumbers(rows)
	for i, e := range entries {
		if vlan := ids[places[i].vlan]; vlan != 0 {
			e.VlanId = &vlan
		}
		e.BridgePort = proto.Uint32(number(places[i].port))
	}
	rows.BridgePorts = numbered()
	r.each(extremeFdbMacExosFdbTable, 4, func(index oid.OID, v value) bool {
		e := byIndex[key(index)]
		return e == nil || put(&e.Status)(enum(v, envelopev1.FdbStatus_FDB_STATUS_MGMT))
	})
	return entries, ok
}

// bridgePortNumbers is for tables that have the ifIndex of each port. number returns its bridge port. Those that aren't
// among the bridge ports, such as LAGs on some versions, get a number that no other has. numbered returns all of them.
func bridgePortNumbers(rows *envelopev1.SnmpFdbRows) (number func(ifIndex uint32) uint32, numbered func() []*envelopev1.BridgePortRow) {
	bridgePort, ports := map[uint32]uint32{}, map[uint32]*envelopev1.BridgePortRow{}
	for _, row := range rows.BridgePorts {
		bridgePort[row.IfIndex], ports[row.BridgePort] = row.BridgePort, row
	}
	return func(ifIndex uint32) uint32 {
		if port, known := bridgePort[ifIndex]; known || ifIndex == 0 {
			return port
		}
		port := ifIndex
		for ports[port] != nil {
			port++
		}
		bridgePort[ifIndex], ports[port] = port, &envelopev1.BridgePortRow{BridgePort: port, IfIndex: ifIndex}
		return port
	}, func() []*envelopev1.BridgePortRow { return sorted(ports) }
}

// extremeFDB reads the forwarding table that ExtremeWare has instead. Its rows are numbered, by VLAN.
func (r *reading) extremeFDB(rows *envelopev1.SnmpFdbRows) ([]*envelopev1.FdbRow, bool) {
	var entries []*envelopev1.FdbRow
	byIndex := map[string]*envelopev1.FdbRow{}
	_, ok := r.each(extremeFdbMacFdbTable, 3, func(index oid.OID, v value) bool {
		mac, isMAC := v.bytes()
		if len(index) != 2 || !isMAC || len(mac) != 6 {
			return false
		}
		e := &envelopev1.FdbRow{Mac: mac}
		entries = append(entries, e)
		byIndex[key(index)] = e
		return true
	})
	if len(entries) == 0 {
		return nil, ok
	}
	ids := r.extremeVLANIDs()
	number, numbered := bridgePortNumbers(rows)
	r.each(extremeFdbMacFdbTable, 4, func(index oid.OID, v value) bool {
		ifIndex, ok := v.uint32()
		e := byIndex[key(index)]
		if e == nil || !ok {
			return ok
		}
		if vlan := ids[index[0]]; vlan != 0 {
			e.VlanId = &vlan
		}
		e.BridgePort = proto.Uint32(number(ifIndex))
		return true
	})
	r.each(extremeFdbMacFdbTable, 5, func(index oid.OID, v value) bool {
		e := byIndex[key(index)]
		return e == nil || put(&e.Status)(enum(v, envelopev1.FdbStatus_FDB_STATUS_MGMT))
	})
	rows.BridgePorts = numbered()
	return entries, ok
}

// lldpPorts says which interfaces the numbers in the neighbor table are, for a switch that
// doesn't: on EXOS they're bridge ports.
func (extremeEXOS) lldpPorts(r *reading) []*envelopev1.LldpLocalPortRow {
	ports, _ := r.bridgePorts()
	names := map[uint32]string{}
	r.each(ifXTable, 1, func(index oid.OID, v value) bool {
		name, ok := v.text()
		if ok && len(index) == 1 {
			names[index[0]] = name
		}
		return ok && len(index) == 1
	})
	rows := map[uint32]*envelopev1.LldpLocalPortRow{}
	add := func(port, ifIndex uint32) {
		if names[ifIndex] != "" {
			rows[port] = &envelopev1.LldpLocalPortRow{LocalPortNum: port, PortId: &envelopev1.LldpPortId{
				Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte(names[ifIndex]),
			}}
		}
	}
	for port, row := range ports {
		add(port, row.IfIndex)
	}
	if len(ports) == 0 {
		for ifIndex := range names {
			add(ifIndex, ifIndex)
		}
	}
	return sorted(rows)
}

// mlagPeerName reads the name of an MLAG peer from an index. By the MIB, its length is in front. SNMP::Info also takes it
// without that. A name starts with a letter and has 32 characters at most, so a length is never taken for a letter.
func mlagPeerName(index oid.OID) (string, bool) {
	name, fits := index.Bytes()
	if !fits || len(name) == 0 {
		return "", false
	}
	if n := len(name) - 1; n > 0 && int(name[0]) == n {
		return strings.ToValidUTF8(strings.ReplaceAll(string(name[1:]), "\x00", "\uFFFD"), "\uFFFD"), true
	}
	letter := name[0]|0x20 >= 'a' && name[0]|0x20 <= 'z'
	return string(name), letter && !slices.ContainsFunc(name, func(c byte) bool { return c <= ' ' || c > '~' })
}
