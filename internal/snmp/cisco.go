package snmp

import (
	"encoding/binary"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Cisco's tables. Unlike the standard ones, they list ports by ifIndex.
var (
	vtpVersion            = mib("vtpVersion", "1.3.6.1.4.1.9.9.46.1.1.1")
	vtpVlanTable          = mib("vtpVlanTable", "1.3.6.1.4.1.9.9.46.1.3.1.1")
	vlanTrunkPortTable    = mib("vlanTrunkPortTable", "1.3.6.1.4.1.9.9.46.1.6.1.1")
	vmMembershipTable     = mib("vmMembershipTable", "1.3.6.1.4.1.9.9.68.1.2.2.1")
	vmVoiceVlanTable      = mib("vmVoiceVlanTable", "1.3.6.1.4.1.9.9.68.1.5.1.1")
	pagpEtherChannelTable = mib("pagpEtherChannelTable", "1.3.6.1.4.1.9.9.98.1.1.1.1")
	clagAggPortListTable  = mib("clagAggPortListTable", "1.3.6.1.4.1.9.9.225.1.4.1.1")
)

// ciscoIOS follows SNMP::Info's CiscoVTP, CiscoAgg and Layer3::Cisco classes.
type ciscoIOS struct{ standard }

func (ciscoIOS) methods() []envelopev1.Method {
	all := standard{}.methods()
	lldp := slices.Index(all, envelopev1.Method_METHOD_SNMP_LLDP)
	return slices.Insert(all, lldp+1, envelopev1.Method_METHOD_SNMP_CDP)
}

// ciscoVLANs is what Cisco's tables say about VLANs.
type ciscoVLANs struct {
	rows map[uint32]*envelopev1.VlanRow
	live map[uint32]bool // that the switch forwards frames in
	// The ports that carry each VLAN, by ifIndex, and the one VLAN that each sends untagged.
	ports    map[uint32]map[uint32]bool
	untagged map[uint32]uint32
	// unsure says that this is only a part of the ports, because a table couldn't be read.
	unsure bool
}

// used are the live VLANs that some port carries, in order. If the switch doesn't say which
// ports carry what, it's all of them.
func (v *ciscoVLANs) used() []uint32 {
	var all []uint32
	for _, vlan := range sortedKeys(v.live) {
		if len(v.ports[vlan]) > 0 || len(v.ports) == 0 || v.unsure {
			all = append(all, vlan)
		}
	}
	return all
}

func (v *ciscoVLANs) add(vlan, ifIndex uint32) {
	if v.ports[vlan] == nil {
		v.ports[vlan] = map[uint32]bool{}
	}
	v.ports[vlan][ifIndex] = true
}

func (r *reading) ciscoVLANs() *ciscoVLANs {
	v := &ciscoVLANs{
		rows: map[uint32]*envelopev1.VlanRow{}, live: map[uint32]bool{},
		ports: map[uint32]map[uint32]bool{}, untagged: map[uint32]uint32{},
	}
	// The index is a VTP domain, of which there's one, and the VLAN.
	column := func(column uint32, f func(vlan uint32, value value) bool) {
		r.each(vtpVlanTable, column, func(index oid.OID, value value) bool {
			return len(index) == 2 && index[1] != 0 && index[1] <= maxVLAN && f(index[1], value)
		})
	}
	const operational, ethernet = 1, 1
	column(2, func(vlan uint32, value value) bool {
		state, ok := value.uint32()
		v.rows[vlan] = &envelopev1.VlanRow{VlanId: vlan}
		if state == operational {
			v.live[vlan] = true
		}
		return ok
	})
	if len(v.rows) == 0 {
		return v
	}
	r.expecting(len(v.rows), func() {
		column(3, func(vlan uint32, value value) bool {
			kind, ok := value.uint32()
			if ok && kind != ethernet { // every switch still has four for FDDI and token ring
				delete(v.rows, vlan)
				delete(v.live, vlan)
			}
			return ok
		})
	})
	r.minor(func() {
		column(4, func(vlan uint32, value value) bool {
			name, ok := value.text()
			if row := v.rows[vlan]; row != nil && ok {
				row.Name = &name
			}
			return ok
		})
		r.ciscoPorts(v)
	})
	return v
}

// ciscoPorts finds out which ports carry each VLAN.
func (r *reading) ciscoPorts(v *ciscoVLANs) {
	sure := func(_ int, ok bool) { v.unsure = v.unsure || !ok }
	// A port that's down has no status, but it can be set to always be a trunk.
	trunk := map[uint32]bool{}
	const on, onNoNegotiate, trunking = 1, 5, 1
	sure(r.ifIndexes(vlanTrunkPortTable, 13, func(port, state uint32) {
		if state == on || state == onNoNegotiate {
			trunk[port] = true
		}
	}))
	sure(r.ifIndexes(vlanTrunkPortTable, 14, func(port, status uint32) {
		if status == trunking {
			trunk[port] = true
		}
	}))
	sure(r.ifIndexes(vlanTrunkPortTable, 5, func(port, vlan uint32) {
		if trunk[port] {
			v.untagged[port] = vlan
		}
	}))
	// The lists have 1024 VLANs each. VLAN 0 is the first bit of the first one.
	for i, list := range []uint32{4, 17, 18, 19} {
		sure(r.each(vlanTrunkPortTable, list, func(index oid.OID, value value) bool {
			if len(index) != 1 {
				return false
			}
			vlan := func(bit uint32) uint32 { return uint32(i)*1024 + bit - 1 } //nolint:gosec // 0 to 3
			// Most ports allow all 4,094, and only a few of those are there.
			bits, ok := r.portListOf(value, func(bit uint32) bool { return trunk[index[0]] && v.live[vlan(bit)] })
			for _, bit := range bits {
				v.add(vlan(bit), index[0])
			}
			return ok
		}))
	}
	sure(r.ifIndexes(vmMembershipTable, 2, func(port, vlan uint32) {
		if !trunk[port] && vlan != 0 {
			v.add(vlan, port)
			v.untagged[port] = vlan
		}
	}))
	sure(r.ifIndexes(vmVoiceVlanTable, 1, func(port, vlan uint32) {
		if !trunk[port] && vlan != 0 && vlan <= maxVLAN { // larger ones mean that there's none
			v.add(vlan, port)
		}
	}))
}

// remember keeps which VLANs have a forwarding table, if that's certain. These tables are large on a
// switch with many VLANs, and take it a while. They're read with the interfaces anyway.
func (r *reading) remember(v *ciscoVLANs) {
	if len(v.rows) > 0 && !v.unsure && len(r.broken) == 0 && !r.over() {
		r.session.limits.vlans, r.session.limits.vlansAt = v.used(), time.Now()
	}
}

// vlans lists the VLANs from VTP. Cisco's tables have ports by ifIndex, and so has the
// contract. That's just as well: a port that's down has no bridge port number, and the others'
// are spread over the contexts of the VLANs.
func (ciscoIOS) vlans(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	v := r.ciscoVLANs()
	if len(v.rows) == 0 {
		return standard{}.vlans(r, interfaces)
	}
	r.remember(v)
	return r.vlanRows(v)
}

// vlanRows are what VTP says, in the contract's terms.
func (r *reading) vlanRows(v *ciscoVLANs) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	ports, _ := r.bridgePorts() // those of VLAN 1
	for _, row := range ports {
		if vlan := v.untagged[row.IfIndex]; vlan != 0 && vlan <= maxVLAN && !v.unsure {
			row.Pvid = proto.Uint32(vlan)
		}
	}
	for vlan, row := range v.rows {
		if len(v.ports) == 0 || v.unsure {
			break // the switch doesn't say, or only in part
		}
		row.Ports = &envelopev1.VlanPorts{EgressIfIndexes: sortedKeys(v.ports[vlan])}
		for _, ifIndex := range row.Ports.EgressIfIndexes {
			if v.untagged[ifIndex] == vlan {
				row.Ports.UntaggedIfIndexes = append(row.Ports.UntaggedIfIndexes, ifIndex)
			}
		}
	}
	return sorted(v.rows), sorted(ports)
}

// fdbPlaces are the VLANs, if the switch has a forwarding table for each. SNMP::Info takes
// having VTP as the sign for that.
func (ciscoIOS) fdbPlaces(r *reading) []place {
	l := r.session.limits
	got := r.scalars(vtpVersion, vtpVersion.entry.Append(0), sysUpTime)
	if !r.stillUp(got[1]) {
		return nil
	}
	version, _ := got[0].uint32()
	if version == 0 {
		return nil
	}
	vlans := l.vlans
	if vlans == nil || time.Since(l.vlansAt) >= rarely {
		v := r.ciscoVLANs()
		r.remember(v)
		vlans = v.used()
	}
	var all []place
	for _, vlan := range vlans {
		all = append(all, place{vlan: vlan})
	}
	return all
}

func (ciscoIOS) fdb(r *reading, rows *envelopev1.SnmpFdbRows) {
	if r.place.vlan == 0 {
		standard{}.fdb(r, rows)
		return
	}
	// A VLAN with nobody in it has empty tables, so there's no telling that they're missing.
	ports, _ := r.bridgePorts()
	rows.BridgePorts = sorted(ports)
	r.bridgeFDB(rows)
}

// lagMembers puts together what five tables know, because which of them has a LAG depends on
// the protocol that made it. The later ones know better.
func (ciscoIOS) lagMembers(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow, stack []*envelopev1.InterfaceStackRow) ([]*envelopev1.LagMemberRow, bool) {
	m := members{}
	const manual, pagpOn = 2, 3
	bundled := map[uint32]bool{}
	modes, ok1 := r.ifIndexes(pagpEtherChannelTable, 1, func(port, mode uint32) { bundled[port] = mode == manual || mode == pagpOn })
	for _, s := range stack {
		// VLANs have the same type as LAGs here, so what's below has to be a bundled port.
		if bundled[s.LowerIfIndex] {
			m.addStacked(interfaces, []*envelopev1.InterfaceStackRow{s}, typePropVirtual)
		}
	}
	m.addStacked(interfaces, stack, typeLAG, typePropMultiplexor)
	_, ok2 := r.ifIndexes(pagpEtherChannelTable, 8, m.add)
	attached, ok3 := r.ifIndexes(dot3adAggPortTable, 13, m.add)
	lists, ok4 := r.each(clagAggPortListTable, 2, func(index oid.OID, v value) bool {
		ports, ok := v.bytes()
		if !ok || len(index) != 1 || len(ports)%4 != 0 {
			return false
		}
		for ; len(ports) > 0; ports = ports[4:] {
			m.add(binary.BigEndian.Uint32(ports), index[0])
		}
		return true
	})
	found := modes+attached+lists+len(m) > 0
	return m.rows(), found || !ok1 || !ok2 || !ok3 || !ok4
}
