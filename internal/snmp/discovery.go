package snmp

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The tables of what a device hears from its neighbors.
var (
	lldpLocPortTable    = mib("lldpLocPortTable", "1.0.8802.1.1.2.1.3.7.1")
	lldpRemTable        = mib("lldpRemTable", "1.0.8802.1.1.2.1.4.1.1")
	lldpRemManAddrTable = mib("lldpRemManAddrTable", "1.0.8802.1.1.2.1.4.2.1")
	// LLDP-EXT-MED-MIB is below lldpExtensions by the number of TIA's OUI, 00-12-BB.
	lldpXMedRemCapabilitiesTable = mib("lldpXMedRemCapabilitiesTable", "1.0.8802.1.1.2.1.5.4795.1.3.1.1")
	lldpXMedRemInventoryTable    = mib("lldpXMedRemInventoryTable", "1.0.8802.1.1.2.1.5.4795.1.3.3.1")

	cdpInterfaceTable = mib("cdpInterfaceTable", "1.3.6.1.4.1.9.9.23.1.1.1.1")
	cdpCacheTable     = mib("cdpCacheTable", "1.3.6.1.4.1.9.9.23.1.2.1.1")
)

// lldpRow is a row of lldpRemTable, with both IDs still as they came.
type lldpRow struct {
	row                       *envelopev1.LldpNeighborRow
	chassisSubtype, idSubtype uint32
	chassis, id               []byte
	supported, enabled        []byte
	mark                      mark
}

func readLLDP(p profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpLldp()
	if why := r.session.notAsked(p, envelopev1.Method_METHOD_SNMP_LLDP); why != nil {
		r.notes, r.session.left = append(r.notes, why), true
		return
	}
	if v := r.session.limits.ios; v != nil && v.is && r.session.device.Careful != CarefulAnyway && !r.stillTheSame() {
		return
	}

	order, ok := r.lldpNeighbors()
	unswapCapabilities(order)
	byIndex, heard := map[string]*envelopev1.LldpSystem{}, map[string]*lldpRow{}
	for _, n := range order {
		system := n.row.System
		chassis, chassisOK := lldpID(n.chassis, n.chassisSubtype,
			uint32(envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS),
			uint32(envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS))
		id, idOK := lldpID(n.id, n.idSubtype,
			uint32(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS),
			uint32(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_NETWORK_ADDRESS))
		if !chassisOK || !idOK {
			r.makesNoSense(lldpRemTable)
			continue
		}
		system.ChassisId = &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype(n.chassisSubtype), Value: chassis} //nolint:gosec // 1 to 7
		system.PortId = &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype(n.idSubtype), Value: id}                    //nolint:gosec // 1 to 7
		if len(n.supported) > 0 || len(n.enabled) > 0 {
			system.Capabilities = &envelopev1.LldpCapabilities{
				Supported: lldpCapabilities(n.supported), Enabled: lldpCapabilities(n.enabled),
			}
		}
		rows.Neighbors = append(rows.Neighbors, n.row)
		at := key(oid.OID{n.row.LocalPortNum, n.row.RemoteIndex})
		byIndex[at], heard[at] = system, n
	}
	if len(byIndex) > 0 {
		r.managementAddresses(byIndex)
	}

	local, localOK := r.lldpLocalPorts()
	if len(local) == 0 && len(order) > 0 {
		local = p.lldpPorts(r)
	}
	rows.LocalPorts = local
	if len(local) == 0 && len(order) == 0 && ok && localOK {
		r.unsupported(lldpRemTable)
	}
	r.lldpMED(heard)
}

const (
	medExtra = "LLDP-MED"
	// medTime is how long it may take to read what neighbors say over LLDP-MED.
	medTime = 10 * time.Second
)

// lldpMED adds what the neighbors say over LLDP-MED, if there are any. Nothing else may fail because of it, so it comes last, and
// it has limits of its own. What isn't read to the end has a note, and so does what isn't asked for because the device has enough
// to do: whoever uses the rows has to know that something can be missing.
//
// A device that has nothing in the tables is asked again after an hour. That costs two questions.
func (r *reading) lldpMED(neighbors map[string]*lldpRow) {
	l := r.session.limits
	if len(neighbors) == 0 || r.over() || len(r.broken) > 0 || !l.noMEDAt.IsZero() && time.Since(l.noMEDAt) < rarely {
		return
	}
	note := func(code envelopev1.SnapshotErrorCode, message string) {
		r.notes = append(r.notes, &envelopev1.SnapshotError{Code: code, Message: message, Subject: &lldpXMedRemInventoryTable.name})
	}
	// The rest can have been hard for it, though its few neighbors aren't.
	if !l.worthwhile(medExtra, r.hard() || l.busy()) {
		if !l.noMEDAt.IsZero() {
			return // it had nothing to say the last time
		}
		note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, rules.NotAsked+"it was too much for the device lately; what neighbors said over LLDP-MED before still counts")
		return
	}
	var why error
	r.extra(medExtra, medTime, func(x *reading) bool {
		some := x.readMED(neighbors, r.makesNoSense)
		why = cmp.Or(x.stopped, x.closed)
		if l.noMEDAt = (time.Time{}); !some && why == nil {
			l.noMEDAt = time.Now()
		}
		return why == nil
	})
	if why != nil {
		note(snapshotError(why).Code, "what neighbors say over LLDP-MED wasn't read to the end")
	}
}

// readMED reads the two tables, and returns whether there's anything in them. They have the same index as lldpRemTable.
func (r *reading) readMED(neighbors map[string]*lldpRow, makesNoSense func(table)) (some bool) {
	at := map[string]oid.OID{} // the whole index of who says something, by the one without its time
	column := func(t table, column uint32, f func(m *envelopev1.LldpMed, v value) bool) (rows int) {
		cells, _ := r.timedColumn(t, column)
		for _, c := range cells {
			n := neighbors[key(c.index)]
			if n == nil || c.mark.before(n.mark) {
				continue // it's about nobody who's there now
			}
			m := cmp.Or(n.row.System.Med, &envelopev1.LldpMed{})
			if !f(m, c.value) {
				makesNoSense(t)
			}
			if proto.Size(m) > 0 {
				n.row.System.Med = m
				at[key(c.index)] = slices.Concat(oid.OID{c.mark.at}, c.index)
			}
		}
		return len(cells)
	}
	text := func(field func(*envelopev1.LldpMed) **string) func(*envelopev1.LldpMed, value) bool {
		return func(m *envelopev1.LldpMed, v value) bool {
			s, ok := v.text()
			if strings.TrimSpace(s) != "" {
				*field(m) = &s
			}
			return ok
		}
	}
	classes := column(lldpXMedRemCapabilitiesTable, 3, func(m *envelopev1.LldpMed, v value) bool {
		n, ok := v.uint32()
		if ok = ok && n < uint32(envelopev1.LldpMedDeviceClass_LLDP_MED_DEVICE_CLASS_NETWORK_CONNECTIVITY); ok {
			m.DeviceClass = envelopev1.LldpMedDeviceClass(n + 1) //nolint:gosec // 0 to 4
		}
		return ok
	})
	maker := text(func(m *envelopev1.LldpMed) **string { return &m.Manufacturer })
	model := text(func(m *envelopev1.LldpMed) **string { return &m.Model })
	inventory := column(lldpXMedRemInventoryTable, 5, maker)
	if inventory+classes > 0 { // a device with neither table isn't asked for a third time
		inventory += column(lldpXMedRemInventoryTable, 6, model)
	}
	if inventory > 0 {
		// What matters most comes first, in case that's all there is time for.
		for _, c := range []struct {
			column uint32
			field  func(*envelopev1.LldpMed) **string
		}{
			{3, func(m *envelopev1.LldpMed) **string { return &m.SoftwareRevision }},
			{4, func(m *envelopev1.LldpMed) **string { return &m.SerialNumber }},
			{2, func(m *envelopev1.LldpMed) **string { return &m.FirmwareRevision }},
			{1, func(m *envelopev1.LldpMed) **string { return &m.HardwareRevision }},
			{7, func(m *envelopev1.LldpMed) **string { return &m.AssetId }},
		} {
			column(lldpXMedRemInventoryTable, c.column, text(c.field))
		}
	}
	// What they ask for is only read once in a while. See askedFor.
	h := r.session.health
	h.who = nil
	for _, k := range slices.Sorted(maps.Keys(at)) {
		h.who = append(h.who, at[k])
		if n, asks := h.asks[key(at[k])]; asks && h.on.Load() {
			neighbors[k].row.System.Med.PowerRequired = &n
		}
	}
	return inventory+classes > 0
}

func (r *reading) lldpNeighbors() ([]*lldpRow, bool) {
	var order []*lldpRow
	byIndex := map[string]*lldpRow{}
	allOK := true
	column := func(column uint32, f func(n *lldpRow, v value) bool) {
		cells, ok := r.timedColumn(lldpRemTable, column)
		allOK = allOK && ok
		for _, c := range cells {
			if len(c.index) != 2 {
				r.makesNoSense(lldpRemTable)
				continue
			}
			n := byIndex[key(c.index)]
			if n == nil {
				n = &lldpRow{row: &envelopev1.LldpNeighborRow{
					LocalPortNum: c.index[0], RemoteIndex: c.index[1], System: &envelopev1.LldpSystem{},
				}}
				order = append(order, n)
				byIndex[key(c.index)] = n
			}
			// Who it is says when it came. The rest can change later.
			if column <= 7 {
				if n.mark.at == 0 || c.mark.at != 0 && earlier(c.mark.at, n.mark.at) {
					n.mark.at = c.mark.at
				}
				n.mark.ticks = n.mark.ticks || c.mark.ticks
			}
			if !f(n, c.value) {
				r.makesNoSense(lldpRemTable)
			}
		}
	}
	number := func(field func(*lldpRow) *uint32) func(*lldpRow, value) bool {
		return func(n *lldpRow, v value) (ok bool) { *field(n), ok = v.uint32(); return ok }
	}
	raw := func(field func(*lldpRow) *[]byte) func(*lldpRow, value) bool {
		return func(n *lldpRow, v value) (ok bool) { *field(n), ok = v.bytes(); return ok }
	}
	column(4, number(func(n *lldpRow) *uint32 { return &n.chassisSubtype }))
	column(5, raw(func(n *lldpRow) *[]byte { return &n.chassis }))
	column(6, number(func(n *lldpRow) *uint32 { return &n.idSubtype }))
	column(7, raw(func(n *lldpRow) *[]byte { return &n.id }))
	column(8, func(n *lldpRow, v value) bool { return put(&n.row.System.PortDescription)(v.text()) })
	column(9, func(n *lldpRow, v value) bool { return put(&n.row.System.SystemName)(v.text()) })
	column(10, func(n *lldpRow, v value) bool { return put(&n.row.System.SystemDescription)(v.text()) })
	column(11, raw(func(n *lldpRow) *[]byte { return &n.supported }))
	column(12, raw(func(n *lldpRow) *[]byte { return &n.enabled }))
	return order, allOK
}

// lldpID checks a chassis or port ID, and returns it as the frame had it. mac and network are
// the subtypes that hold addresses, which the two number differently.
func lldpID(id []byte, subtype, mac, network uint32) ([]byte, bool) {
	if len(id) == 0 || subtype < 1 || subtype > 7 {
		return nil, false
	}
	switch subtype {
	case mac:
		if len(id) != 6 {
			// Some devices spell it out, with colons/hyphens (SONiC) or spaces (Dell OS9).
			if parsed, err := net.ParseMAC(strings.TrimRight(string(id), "\x00")); err == nil && len(parsed) == 6 {
				return parsed, true
			}
			return parseSpacedMAC(id)
		}
	case network:
		return id, id[0] == kindIPv4 && len(id) == 5 || id[0] == kindIPv6 && len(id) == 17 ||
			id[0] != kindIPv4 && id[0] != kindIPv6 && len(id) > 1
	default:
		trimmed := id
		for len(trimmed) > 1 && trimmed[len(trimmed)-1] == 0 {
			trimmed = trimmed[:len(trimmed)-1]
		}
		return trimmed, true
	}
	return id, true
}

// unswapCapabilities puts the two bytes of each neighbor's capabilities in order, if the device has them the
// wrong way round. Some do, going by what they answer: then every neighbor is a "two-port MAC relay", which
// hardly anything is, and none is a bridge. What stands for a relay in the second byte stands for a bridge in
// the first.
//
// The second byte only has kinds of bridges, and bits that nobody has defined. So a value with nothing but
// that makes no sense. A single neighbor whose bytes are in order shows that all of them are.
func unswapCapabilities(rows []*lldpRow) {
	swapped := false
	for _, n := range rows {
		for _, b := range [][]byte{n.supported, n.enabled} {
			switch {
			case len(b) != 2:
			case b[0] != 0 && b[1] == 0:
				return
			case b[0] == 0 && b[1] != 0:
				swapped = true
			}
		}
	}
	if !swapped {
		return
	}
	for _, n := range rows {
		for _, b := range []*[]byte{&n.supported, &n.enabled} {
			if len(*b) == 2 {
				*b = []byte{(*b)[1], (*b)[0]}
			}
		}
	}
}

// lldpCapabilities reads a list of bits, starting with the highest of the first byte.
func lldpCapabilities(b []byte) []envelopev1.LldpCapability {
	var all []envelopev1.LldpCapability
	for c := envelopev1.LldpCapability_LLDP_CAPABILITY_OTHER; c <= envelopev1.LldpCapability_LLDP_CAPABILITY_TWO_PORT_MAC_RELAY; c++ {
		if bit := int(c) - 1; bit/8 < len(b) && b[bit/8]>>(7-bit%8)&1 == 1 {
			all = append(all, c)
		}
	}
	return all
}

// managementAddresses adds the neighbors' addresses, which are in the index of a table of
// their own, after the neighbor's.
func (r *reading) managementAddresses(neighbors map[string]*envelopev1.LldpSystem) {
	type found struct {
		row       *envelopev1.LldpManagementAddress
		byIfIndex bool
	}
	byIndex := map[string]*found{}
	cells, _ := r.timedColumn(lldpRemManAddrTable, 3)
	for _, c := range cells {
		if len(c.index) < 4 {
			r.makesNoSense(lldpRemManAddrTable)
			continue
		}
		system := neighbors[key(c.index[:2])]
		family := c.index[2]
		if system == nil || family != kindIPv4 && family != kindIPv6 {
			continue
		}
		address, ok := typedAddress(c.index[2:])
		if !ok {
			r.makesNoSense(lldpRemManAddrTable)
			continue
		}
		numbering, _ := c.value.uint32()
		const isIfIndex = 2
		f := &found{&envelopev1.LldpManagementAddress{Ip: address.AsSlice()}, numbering == isIfIndex}
		system.ManagementAddresses = append(system.ManagementAddresses, f.row)
		byIndex[key(c.index)] = f
	}
	if len(byIndex) == 0 {
		return
	}
	cells, _ = r.timedColumn(lldpRemManAddrTable, 4)
	for _, c := range cells {
		if f := byIndex[key(c.index)]; f != nil && f.byIfIndex && !put(&f.row.IfIndex)(c.value.uint32()) {
			r.makesNoSense(lldpRemManAddrTable)
		}
	}
}

func (r *reading) lldpLocalPorts() ([]*envelopev1.LldpLocalPortRow, bool) {
	type port struct {
		subtype     uint32
		id          []byte
		description *string
	}
	ports := map[uint32]*port{}
	allOK := true
	column := func(column uint32, f func(p *port, v value) bool) {
		_, ok := r.each(lldpLocPortTable, column, func(index oid.OID, v value) bool {
			if len(index) != 1 {
				return false
			}
			if ports[index[0]] == nil {
				ports[index[0]] = &port{}
			}
			return f(ports[index[0]], v)
		})
		allOK = allOK && ok
	}
	column(2, func(p *port, v value) (ok bool) { p.subtype, ok = v.uint32(); return ok })
	column(3, func(p *port, v value) (ok bool) { p.id, ok = v.bytes(); return ok })
	column(4, func(p *port, v value) bool { return put(&p.description)(v.text()) })

	rows := map[uint32]*envelopev1.LldpLocalPortRow{}
	for n, p := range ports {
		row := &envelopev1.LldpLocalPortRow{LocalPortNum: n, PortDescription: p.description}
		id, ok := lldpID(p.id, p.subtype,
			uint32(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS),
			uint32(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_NETWORK_ADDRESS))
		if ok {
			row.PortId = &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype(p.subtype), Value: id} //nolint:gosec // 1 to 7
		} else if len(p.id) > 0 {
			r.makesNoSense(lldpLocPortTable)
		}
		rows[n] = row
	}
	return sorted(rows), allOK
}

// How cdpCacheTable names the protocol of an address.
const (
	cdpIPv4 = 1
	cdpIPv6 = 20
)

func readCDP(p profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpCdp()
	_, isIOS := p.(ciscoIOS)

	// An address and its protocol, for each of the three that a neighbor can have here.
	type address struct {
		protocol uint32
		bytes    []byte
	}
	type neighbor struct {
		row   *envelopev1.CdpNeighborRow
		addrs [3]address
	}
	var order []*neighbor
	byIndex := map[string]*neighbor{}
	allOK := true
	column := func(column uint32, f func(n *neighbor, v value) bool) {
		_, ok := r.each(cdpCacheTable, column, func(index oid.OID, v value) bool {
			if len(index) != 2 {
				return false
			}
			n := byIndex[key(index)]
			if n == nil {
				n = &neighbor{row: &envelopev1.CdpNeighborRow{
					LocalIfIndex: index[0], DeviceIndex: index[1], System: &envelopev1.CdpSystem{},
				}}
				order = append(order, n)
				byIndex[key(index)] = n
			}
			return f(n, v)
		})
		allOK = allOK && ok
	}
	column(6, func(n *neighbor, v value) (ok bool) { n.row.System.DeviceId, ok = v.text(); return ok })
	if !isIOS && len(order) == 0 {
		if allOK && !r.over() {
			r.unsupported(cdpCacheTable)
		}
		return
	}
	column(7, func(n *neighbor, v value) bool { return put(&n.row.System.PortId)(v.text()) })
	column(8, func(n *neighbor, v value) bool { return put(&n.row.System.Platform)(v.text()) })
	column(5, func(n *neighbor, v value) bool { return put(&n.row.System.Version)(v.text()) })
	column(9, func(n *neighbor, v value) bool {
		b, ok := v.bytes()
		if len(b) == 0 {
			return ok // the neighbor didn't list any
		}
		if len(b) > 4 {
			return false
		}
		n.row.System.Capabilities = &envelopev1.CdpCapabilities{Capabilities: cdpCapabilities(b)}
		return true
	})
	column(11, func(n *neighbor, v value) bool {
		vlan, ok := v.uint32()
		if vlan != 0 { // which means that the neighbor didn't say
			n.row.System.NativeVlanId = &vlan
		}
		return ok
	})
	for i, first := range []uint32{3, 19, 21} {
		column(first, func(n *neighbor, v value) (ok bool) { n.addrs[i].protocol, ok = v.uint32(); return ok })
		column(first+1, func(n *neighbor, v value) (ok bool) { n.addrs[i].bytes, ok = v.bytes(); return ok })
	}
	for _, n := range order {
		for i, a := range n.addrs {
			ip, ok := netip.AddrFromSlice(a.bytes)
			isIPv4 := a.protocol == cdpIPv4 && len(a.bytes) == 4
			if !ok || ip.IsUnspecified() || ip.Is4In6() || !isIPv4 && (a.protocol != cdpIPv6 || len(a.bytes) != 16) {
				continue // there's none, or it isn't IP
			}
			if i == 0 {
				n.row.System.Ips = append(n.row.System.Ips, a.bytes)
			} else {
				n.row.System.ManagementIps = append(n.row.System.ManagementIps, a.bytes)
			}
		}
		rows.Neighbors = append(rows.Neighbors, n.row)
	}
	r.each(cdpInterfaceTable, 6, func(index oid.OID, v value) bool {
		name, ok := v.text()
		if len(index) != 1 || !ok {
			return false
		}
		rows.LocalPorts = append(rows.LocalPorts, &envelopev1.CdpLocalPortRow{LocalIfIndex: index[0], Name: proto.String(name)})
		return true
	})
	if len(rows.Neighbors) == 0 && len(rows.LocalPorts) == 0 && allOK && !r.over() {
		r.unsupported(cdpCacheTable)
	}
}

// cdpCapabilities reads a number of up to four bytes, whose lowest bit is the first.
func cdpCapabilities(b []byte) []envelopev1.CdpCapability {
	bits := binary.BigEndian.Uint32(append(make([]byte, 4-len(b), 4), b...))
	var all []envelopev1.CdpCapability
	for c := envelopev1.CdpCapability_CDP_CAPABILITY_ROUTER; c <= envelopev1.CdpCapability_CDP_CAPABILITY_REMOTELY_MANAGED; c++ {
		if bits>>(c-1)&1 == 1 {
			all = append(all, c)
		}
	}
	return all
}
