package snmp

import (
	"bytes"
	"cmp"
	"maps"
	"math"
	"regexp"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The tables of the standard MIBs.
var (
	system    = mib("system", "1.3.6.1.2.1.1")
	sysUpTime = oid.MustParse("1.3.6.1.2.1.1.3.0")

	ifTable      = mib("ifTable", "1.3.6.1.2.1.2.2.1")
	ifXTable     = mib("ifXTable", "1.3.6.1.2.1.31.1.1.1")
	ifStackTable = mib("ifStackTable", "1.3.6.1.2.1.31.1.2.1")

	dot3adAggPortTable = mib("dot3adAggPortTable", "1.2.840.10006.300.43.1.2.1.1")

	dot1dBase             = mib("dot1dBase", "1.3.6.1.2.1.17.1")
	dot1dBasePortTable    = mib("dot1dBasePortTable", "1.3.6.1.2.1.17.1.4.1")
	dot1dTpAgingTime      = mib("dot1dTpAgingTime", "1.3.6.1.2.1.17.4.2")
	dot1dTpFdbTable       = mib("dot1dTpFdbTable", "1.3.6.1.2.1.17.4.3.1")
	dot1qTpFdbTable       = mib("dot1qTpFdbTable", "1.3.6.1.2.1.17.7.1.2.2.1")
	dot1qVlanCurrentTable = mib("dot1qVlanCurrentTable", "1.3.6.1.2.1.17.7.1.4.2.1")
	dot1qVlanStaticTable  = mib("dot1qVlanStaticTable", "1.3.6.1.2.1.17.7.1.4.3.1")
	dot1qPortVlanTable    = mib("dot1qPortVlanTable", "1.3.6.1.2.1.17.7.1.4.5.1")

	ieee8021QBridgeVlanCurrentTable = mib("ieee8021QBridgeVlanCurrentTable", "1.3.111.2.802.1.1.4.1.4.2.1")
	ieee8021QBridgeVlanStaticTable  = mib("ieee8021QBridgeVlanStaticTable", "1.3.111.2.802.1.1.4.1.4.3.1")

	enterprisePrefix = oid.MustParse("1.3.6.1.4.1")
)

// IANA Private Enterprise Numbers used to scope vendor-specific quirks.
const (
	penCisco    = 9
	penHP       = 11
	penDell     = 674
	penExtreme  = 1916
	penFoundry  = 1991 // Brocade and Ruckus have taken it over
	penHuawei   = 2011
	penJuniper  = 2636
	penBroadcom = 4413
	penNetgear  = 4526
	penAlcatel  = 6486
	penTPLink   = 11863
	penFortinet = 12356
	penMikroTik = 14988
	penH3C      = 25506
	penArubaCX  = 47196
)

// enterpriseOf returns the IANA Private Enterprise Number from 1.3.6.1.4.1.<pen>[...], or 0.
func enterpriseOf(id oid.OID) uint32 {
	if len(id) > len(enterprisePrefix) && id.HasPrefix(enterprisePrefix) {
		return id[len(enterprisePrefix)]
	}
	return 0
}

func (r *reading) enterprise() uint32 {
	if r.session != nil && r.session.limits != nil {
		return r.session.limits.enterprise
	}
	return 0
}

// Interface types, as IANA numbers them.
const (
	typeEthernet        = 6
	typePropVirtual     = 53
	typePropMultiplexor = 54
	typeLAG             = 161
)

const (
	maxVLAN = 4094
	// noPVID is the IEEE 802.1Q / Q-BRIDGE-MIB sentinel meaning a port has no PVID (e.g. tagged-only).
	noPVID = 4095
)

// profile is where the devices of one family differ from the others. Each method reads what
// its name says, and falls back to other tables that have the same.
type profile interface {
	// methods are the ones that make sense for the family, in the order to run them in. What
	// the network looks like comes before who is on it, because whoever reads the forwarding
	// tables needs that first.
	methods() []envelopev1.Method
	// lagMembers returns false if the device can't say.
	lagMembers(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow, stack []*envelopev1.InterfaceStackRow) ([]*envelopev1.LagMemberRow, bool)
	// vlans returns the VLANs, and the bridge ports, by which some devices list them.
	vlans(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow)
	// mlag returns the ports whose LAG goes on in another switch, and those switches.
	mlag(r *reading, lags []*envelopev1.LagMemberRow) ([]*envelopev1.MlagPortRow, []*envelopev1.MlagPeerRow)
	// fdb fills in the entries, and what it takes to read them.
	fdb(r *reading, rows *envelopev1.SnmpFdbRows)
	// fdbPlaces are the places that have forwarding tables of their own. If there are any, the
	// default context's isn't worth reading.
	fdbPlaces(r *reading) []place
	// lldpPorts stands in for a table of local ports that the device doesn't have.
	lldpPorts(r *reading) []*envelopev1.LldpLocalPortRow
	// stp reads spanning tree bridge and port states into rows, returning false if cut short.
	stp(r *reading, rows *envelopev1.SnmpInterfacesRows, interfaces map[uint32]*envelopev1.InterfaceRow) bool
}

var profiles = map[Profile]profile{
	ProfileStandard:    standard{},
	ProfileCiscoIOS:    ciscoIOS{},
	ProfileExtremeEXOS: extremeEXOS{},
}

var (
	isCiscoIOS    = regexp.MustCompile(`\bIOS\b`)
	isExtremeEXOS = regexp.MustCompile(`(?i)xos|switch ?engine`)
)

// detect picks the profile for a device from what it says it is. Both vendors also make
// devices that follow the standards.
func detect(rows *envelopev1.SnmpSystemRows) Profile {
	id, _ := oid.Parse(rows.GetSysObjectId())
	switch {
	case id.HasPrefix(oid.MustParse("1.3.6.1.4.1.9")) && isCiscoIOS.MatchString(rows.GetSysDescr()):
		return ProfileCiscoIOS
	case id.HasPrefix(oid.MustParse("1.3.6.1.4.1.1916")) && isExtremeEXOS.MatchString(rows.GetSysDescr()):
		return ProfileExtremeEXOS
	}
	return ProfileStandard
}

// standard is the profile of devices that follow the standard MIBs. The others start from it.
type standard struct{}

func (standard) methods() []envelopev1.Method {
	return []envelopev1.Method{
		envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES,
		envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_LLDP,
		envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
	}
}

func (standard) fdbPlaces(*reading) []place { return nil }

func (standard) mlag(*reading, []*envelopev1.LagMemberRow) ([]*envelopev1.MlagPortRow, []*envelopev1.MlagPeerRow) {
	return nil, nil
}

func (standard) lldpPorts(*reading) []*envelopev1.LldpLocalPortRow { return nil }

// put sets an optional field to what a value says, if it says anything that makes sense.
func put[T any](field **T) func(v T, ok bool) bool {
	return func(v T, ok bool) bool {
		if ok {
			*field = &v
		}
		return ok
	}
}

func sortedKeys[T any](rows map[uint32]T) []uint32 { return slices.Sorted(maps.Keys(rows)) }

func sorted[T any](rows map[uint32]T) []T {
	out := make([]T, 0, len(rows))
	for _, k := range sortedKeys(rows) {
		out = append(out, rows[k])
	}
	return out
}

func readSystem(_ profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpSystem()
	at := func(column uint32) oid.OID { return system.entry.Append(column, 0) }
	got := r.scalars(system, at(1), at(2), at(5), at(6), at(4))
	missing := 0
	for i, field := range []**string{&rows.SysDescr, nil, &rows.SysName, &rows.SysLocation, &rows.SysContact} {
		switch {
		case got[i].missing():
			missing++
		case field != nil:
			if !put(field)(got[i].text()) {
				r.makesNoSense(system)
			}
		default:
			if id, ok := got[i].oid(); ok {
				rows.SysObjectId = proto.String(id.String())
				if r.session != nil && r.session.limits != nil {
					r.session.limits.setEnterprise(enterpriseOf(id))
				}
			} else {
				r.makesNoSense(system)
			}
		}
	}
	if r.session != nil && r.session.limits != nil && rows.SysDescr != nil {
		r.session.limits.uniFi = calledUniFi.MatchString(rows.GetSysDescr())
		r.session.limits.exos = exosVersionOf(r.enterprise(), rows.GetSysDescr())
		r.session.limits.ios = iosVersionOf(r.enterprise(), rows.GetSysDescr())
		before := r.session.limits.nxos
		r.session.limits.nxos = nxosVersionOf(r.enterprise(), rows.GetSysDescr())
		if before != nil && before.said != r.session.limits.nxos.said {
			r.session.limits.contexts.anew()
		}
		told := r.session.limits.toldAt
		r.session.limits.toldAt = time.Time{}
		if r.session.limits.exos != nil || r.session.limits.ios.is || r.session.limits.nxos.is {
			// By this, it's known later whether it's still the one that has said so. It isn't in the question above, because
			// some devices can't answer more at once than that.
			r.minor(func() {
				up := r.scalars(system, sysUpTime)[0]
				if _, says := up.uint64(); says {
					r.session.limits.toldAt = told
				}
				// It can have started since the last round, and still have the same version. Nobody could tell that any more after this.
				if r.session.limits.isAnother(up) {
					r.session.limits.contexts.anew()
				}
			})
		}
	}
	if missing == len(got) && !r.over() && len(r.broken) == 0 {
		r.unsupported(system)
		return
	}
	if got[1].missing() && !r.over() && len(r.broken) == 0 && r.session != nil && r.session.limits != nil {
		r.session.limits.setEnterprise(0)
	}
	if r.session.forNames {
		r.wifi(rows)
		return
	}
	r.units(rows)
}

func readInterfaces(p profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpInterfaces()
	r.peeks = true
	interfaces := r.interfaces()
	rows.Interfaces = sorted(interfaces)
	r.minor(func() {
		if mac, ok := r.scalars(dot1dBase, dot1dBase.entry.Append(1, 0))[0].mac(); ok && len(mac) == 6 {
			rows.BaseMac = mac
		}
	})
	if r.firstLook() { // that's all that says which device it is, apart from its chassis, which are asked for next
		if len(interfaces) > 0 && !r.over() {
			r.session.limits.tried, r.session.limits.strained = true, r.hard()
		}
		return
	}
	rows.Stack = r.stack()
	var ok bool
	if rows.LagMembers, ok = p.lagMembers(r, interfaces, rows.Stack); !ok {
		r.unsupported(dot3adAggPortTable)
	}
	rows.Vlans, rows.BridgePorts = p.vlans(r, interfaces)
	r.minor(func() { rows.MlagPorts, rows.MlagPeers = p.mlag(r, rows.LagMembers) })
	r.changes(rows, interfaces)
	if r.session.limits.stpThrottled() {
		rows.StpSkipped = proto.Bool(true)
	} else if r.session.limits.stpDue() {
		r.extra("spanning tree", 0, func(x *reading) bool {
			x.extremeVlanIDs = r.extremeVlanIDs
			return p.stp(x, rows, interfaces)
		})
	}
	r.health(rows, interfaces)
}

// interfaces reads ifTable and ifXTable. It takes the names, the types and the addresses to place
// hosts on ports, and to tell the device's own addresses from theirs. The rest is good to know.
func (r *reading) interfaces() map[uint32]*envelopev1.InterfaceRow {
	rows := map[uint32]*envelopev1.InterfaceRow{}
	column := func(t table, column uint32, f func(row *envelopev1.InterfaceRow, v value) bool) {
		r.expecting(len(rows), func() {
			r.each(t, column, func(index oid.OID, v value) bool {
				if len(index) != 1 || index[0] == 0 {
					return false
				}
				row := rows[index[0]]
				if row == nil {
					row = &envelopev1.InterfaceRow{IfIndex: index[0]}
					rows[index[0]] = row
				}
				return f(row, v)
			})
		})
	}
	column(ifTable, 2, func(row *envelopev1.InterfaceRow, v value) bool { return put(&row.IfDescr)(v.text()) })
	column(ifTable, 3, func(row *envelopev1.InterfaceRow, v value) bool { return put(&row.IfType)(v.uint32()) })
	column(ifTable, 6, func(row *envelopev1.InterfaceRow, v value) bool {
		mac, ok := v.mac()
		if len(mac) == 6 {
			row.Mac = mac
		}
		return ok
	})
	column(ifXTable, 1, func(row *envelopev1.InterfaceRow, v value) bool { return put(&row.IfName)(v.text()) })
	r.minor(func() {
		column(ifTable, 4, func(row *envelopev1.InterfaceRow, v value) bool { return put(&row.Mtu)(v.uint32()) })
		column(ifTable, 5, func(row *envelopev1.InterfaceRow, v value) bool {
			bps, ok := v.uint64()
			if ok && bps < math.MaxUint32 { // which stands for anything faster
				row.SpeedBps = &bps
			}
			return ok
		})
		column(ifTable, 7, func(row *envelopev1.InterfaceRow, v value) bool {
			return put(&row.AdminStatus)(enum(v, envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_TESTING))
		})
		column(ifTable, 8, func(row *envelopev1.InterfaceRow, v value) bool {
			return put(&row.OperStatus)(enum(v, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_LOWER_LAYER_DOWN))
		})
		column(ifXTable, 15, func(row *envelopev1.InterfaceRow, v value) bool {
			mbps, ok := v.uint64()
			// 0 is also what it says for anything slower than half a megabit.
			if ok && (mbps > 0 || row.SpeedBps == nil) {
				row.SpeedBps = proto.Uint64(mbps * 1e6)
			}
			return ok
		})
		column(ifXTable, 18, func(row *envelopev1.InterfaceRow, v value) bool { return put(&row.IfAlias)(v.text()) })
	})
	if len(rows) == 0 && !r.over() && len(r.broken) == 0 {
		r.unsupported(ifTable)
	}
	return rows
}

// enum reads a number that has the same meaning in the MIB and in the contract, from 1 to
// last.
func enum[T ~int32](v value, last T) (T, bool) {
	n, ok := v.uint32()
	return T(min(n, math.MaxInt32)), ok && n >= 1 && n <= uint32(last) //nolint:gosec // both are small
}

const rowActive = 1 // in a RowStatus

func (r *reading) stack() []*envelopev1.InterfaceStackRow {
	var rows []*envelopev1.InterfaceStackRow
	r.each(ifStackTable, 3, func(index oid.OID, v value) bool {
		status, ok := v.uint32()
		if len(index) != 2 || !ok {
			return false
		}
		if index[0] != 0 && index[1] != 0 && status == rowActive {
			rows = append(rows, &envelopev1.InterfaceStackRow{HigherIfIndex: index[0], LowerIfIndex: index[1]})
		}
		return true
	})
	return rows
}

// members are LAG members by the ifIndex of the port, with the ifIndex of the LAG.
type members map[uint32]uint32

func (m members) add(port, lag uint32) {
	// A port that is its own LAG is on its own.
	if port != 0 && lag != 0 && port != lag {
		m[port] = lag
	}
}

func (m members) rows() []*envelopev1.LagMemberRow {
	rows := map[uint32]*envelopev1.LagMemberRow{}
	for port, lag := range m {
		rows[port] = &envelopev1.LagMemberRow{PortIfIndex: port, LagIfIndex: lag}
	}
	return sorted(rows)
}

// ifIndexes reads a column that has an ifIndex for each ifIndex, or 0.
func (r *reading) ifIndexes(t table, column uint32, add func(from, to uint32)) (rows int, ok bool) {
	return r.each(t, column, func(index oid.OID, v value) bool {
		to, ok := v.uint32()
		if ok && len(index) == 1 {
			add(index[0], to)
		}
		return ok && len(index) == 1
	})
}

// addStacked adds the ports that ifStackTable has under an interface of one of these types.
func (m members) addStacked(interfaces map[uint32]*envelopev1.InterfaceRow, stack []*envelopev1.InterfaceStackRow, types ...uint32) {
	for _, s := range stack {
		if higher := interfaces[s.HigherIfIndex]; higher != nil && higher.IfType != nil && slices.Contains(types, *higher.IfType) {
			m.add(s.LowerIfIndex, s.HigherIfIndex)
		}
	}
}

func (standard) lagMembers(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow, stack []*envelopev1.InterfaceStackRow) ([]*envelopev1.LagMemberRow, bool) {
	m := members{}
	rows, ok := r.ifIndexes(dot3adAggPortTable, 13, m.add)
	if rows == 0 {
		m.addStacked(interfaces, stack, typeLAG)
	}
	return m.rows(), rows > 0 || len(m) > 0 || !ok
}

// bridgePorts reads the map from bridge ports to interfaces.
func (r *reading) bridgePorts() (map[uint32]*envelopev1.BridgePortRow, bool) {
	rows := map[uint32]*envelopev1.BridgePortRow{}
	_, ok := r.ifIndexes(dot1dBasePortTable, 2, func(port, ifIndex uint32) {
		if port != 0 && ifIndex != 0 {
			rows[port] = &envelopev1.BridgePortRow{BridgePort: port, IfIndex: ifIndex}
		}
	})
	return rows, ok
}

func (standard) vlans(r *reading, _ map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	ports := r.portsOrUnsupported()
	var vlans []*envelopev1.VlanRow
	var ok bool
	r.minor(func() {
		r.pvids(ports)
		vlans, ok = r.qBridgeVLANs()
	})
	if len(vlans) == 0 && ok {
		r.unsupported(dot1qVlanCurrentTable)
	}
	return vlans, sorted(ports)
}

func (r *reading) portsOrUnsupported() map[uint32]*envelopev1.BridgePortRow {
	ports, ok := r.bridgePorts()
	if len(ports) == 0 && ok {
		r.unsupported(dot1dBasePortTable)
	}
	return ports
}

func (r *reading) pvids(ports map[uint32]*envelopev1.BridgePortRow) {
	r.each(dot1qPortVlanTable, 1, func(index oid.OID, v value) bool {
		vlan, ok := v.uint32()
		if !ok || len(index) != 1 || vlan > noPVID {
			return false
		}
		if port := ports[index[0]]; port != nil && vlan != 0 && vlan <= maxVLAN {
			port.Pvid = &vlan
		}
		return true
	})
}

// qBridgeVLANs reads the VLANs from Q-BRIDGE-MIB: from what's in force, and where a device
// leaves that out, from what's configured. When legacy Q-BRIDGE-MIB is empty, falls back to
// IEEE8021-Q-BRIDGE-MIB (single component only), remembering its absence for rarely. If it can't
// be told which ports send a VLAN untagged, the VLAN has no ports.
func (r *reading) qBridgeVLANs() ([]*envelopev1.VlanRow, bool) {
	rows := map[uint32]*envelopev1.VlanRow{}
	allOK, listed := true, true
	lists := func(t table, cells []cell, ok bool) (map[uint32][]uint32, map[uint32]bool) {
		allOK, listed = allOK && ok, ok // the last one is for the untagged ports
		ascii := r.enterprise() == penJuniper && columnIsJunosASCII(cells)
		out := map[uint32][]uint32{}
		bad := map[uint32]bool{}
		for _, c := range cells {
			ports, ok := r.qBridgePortList(c.value, ascii)
			if !ok || len(c.index) != 1 {
				r.makesNoSense(t)
				if len(c.index) == 1 {
					bad[c.index[0]] = true
				}
				continue
			}
			out[c.index[0]] = ports
		}
		return out, bad
	}
	row := func(vlan uint32) *envelopev1.VlanRow {
		if vlan == 0 || vlan > maxVLAN {
			return nil // the standard keeps larger numbers for the device's own use
		}
		if rows[vlan] == nil {
			rows[vlan] = &envelopev1.VlanRow{VlanId: vlan}
		}
		return rows[vlan]
	}
	fill := func(egress map[uint32][]uint32, egressBad map[uint32]bool, untagged map[uint32][]uint32, untaggedBad map[uint32]bool) {
		for vlan, ports := range egress {
			v := row(vlan)
			if v == nil || v.Ports != nil || egressBad[vlan] || untaggedBad[vlan] {
				continue
			}
			if listed || untagged[vlan] != nil {
				v.Ports = &envelopev1.VlanPorts{EgressBridgePorts: ports, UntaggedBridgePorts: both(ports, untagged[vlan])}
			}
		}
	}
	curEgressCells, curEgressOK := r.timedColumn(dot1qVlanCurrentTable, 4)
	curEgress, curEgressBad := lists(dot1qVlanCurrentTable, curEgressCells, curEgressOK)
	curUntaggedCells, curUntaggedOK := r.timedColumn(dot1qVlanCurrentTable, 5)
	curUntagged, curUntaggedBad := lists(dot1qVlanCurrentTable, curUntaggedCells, curUntaggedOK)
	fill(curEgress, curEgressBad, curUntagged, curUntaggedBad)
	fromCurrent := len(rows) > 0

	_, ok := r.each(dot1qVlanStaticTable, 1, func(index oid.OID, v value) bool {
		if len(index) != 1 {
			return false
		}
		vlan := row(index[0])
		return vlan == nil || put(&vlan.Name)(v.text())
	})
	allOK = allOK && ok
	if !fromCurrent {
		stEgressCells, stEgressOK := r.column(dot1qVlanStaticTable, 2)
		stEgress, stEgressBad := lists(dot1qVlanStaticTable, stEgressCells, stEgressOK)
		stUntaggedCells, stUntaggedOK := r.column(dot1qVlanStaticTable, 4)
		stUntagged, stUntaggedBad := lists(dot1qVlanStaticTable, stUntaggedCells, stUntaggedOK)
		fill(stEgress, stEgressBad, stUntagged, stUntaggedBad)
	}
	if len(rows) > 0 || !allOK || r.session.limits.noIEEEVLANs() {
		return sorted(rows), allOK
	}
	notesBefore := len(r.notes)
	repeatedBefore := r.session.repeated
	triesBefore := r.session.tries
	r.session.tries = min(r.session.tries, 2)
	ieeeRows, ieeeOK := r.ieeeQBridgeVLANs()
	r.session.tries = triesBefore
	if len(ieeeRows) == 0 && !r.over() {
		if r.session != nil && r.session.limits != nil {
			now := time.Now()
			r.session.limits.noIEEEVLANsAt = now
			r.session.limits.noIEEEFDBVLANsAt = now
		}
		r.notes = r.notes[:notesBefore]
		r.session.repeated = repeatedBefore
		return nil, true
	}
	return ieeeRows, allOK && ieeeOK
}

// singleComponent checks that every 2-element (componentId, vlanId) cell shares one non-zero componentId.
// Component 0 is invalid (IEEE8021PbbComponentIdentifier starts at 1), and multiple components are never merged.
func singleComponent(comp *uint32, cells []cell) bool {
	for _, c := range cells {
		if len(c.index) != 2 {
			continue
		}
		if c.index[0] == 0 {
			return false
		}
		if *comp == 0 {
			*comp = c.index[0]
		} else if *comp != c.index[0] {
			return false
		}
	}
	return true
}

// ieeeQBridgeVLANs reads IEEE8021-Q-BRIDGE-MIB (cols 5/6 current, cols 3/4/6 static), enforcing a single componentId.
func (r *reading) ieeeQBridgeVLANs() ([]*envelopev1.VlanRow, bool) {
	rows := map[uint32]*envelopev1.VlanRow{}
	allOK, listed := true, true
	var comp uint32
	multi := false
	lists := func(t table, cells []cell, ok bool) (map[uint32][]uint32, map[uint32]bool) {
		allOK, listed = allOK && ok, ok
		if !singleComponent(&comp, cells) {
			multi = true
			return nil, nil
		}
		ascii := r.enterprise() == penJuniper && columnIsJunosASCII(cells)
		out := map[uint32][]uint32{}
		bad := map[uint32]bool{}
		for _, c := range cells {
			ports, ok := r.qBridgePortList(c.value, ascii)
			if !ok || len(c.index) != 2 {
				r.makesNoSense(t)
				if len(c.index) == 2 {
					bad[c.index[1]] = true
				}
				continue
			}
			out[c.index[1]] = ports
		}
		return out, bad
	}
	row := func(vlan uint32) *envelopev1.VlanRow {
		if vlan == 0 || vlan > maxVLAN {
			return nil
		}
		if rows[vlan] == nil {
			rows[vlan] = &envelopev1.VlanRow{VlanId: vlan}
		}
		return rows[vlan]
	}
	fill := func(egress map[uint32][]uint32, egressBad map[uint32]bool, untagged map[uint32][]uint32, untaggedBad map[uint32]bool) {
		for vlan, ports := range egress {
			v := row(vlan)
			if v == nil || v.Ports != nil || egressBad[vlan] || untaggedBad[vlan] {
				continue
			}
			if listed || untagged[vlan] != nil {
				v.Ports = &envelopev1.VlanPorts{EgressBridgePorts: ports, UntaggedBridgePorts: both(ports, untagged[vlan])}
			}
		}
	}

	curEgressCells, curEgressOK := r.timedColumn(ieee8021QBridgeVlanCurrentTable, 5)
	allOK = allOK && curEgressOK
	if !curEgressOK && len(curEgressCells) == 0 {
		return nil, false
	}
	if len(curEgressCells) > 0 {
		curEgress, curEgressBad := lists(ieee8021QBridgeVlanCurrentTable, curEgressCells, curEgressOK)
		if multi {
			return nil, allOK
		}
		curUntaggedCells, curUntaggedOK := r.timedColumn(ieee8021QBridgeVlanCurrentTable, 6)
		curUntagged, curUntaggedBad := lists(ieee8021QBridgeVlanCurrentTable, curUntaggedCells, curUntaggedOK)
		if multi {
			return nil, allOK
		}
		fill(curEgress, curEgressBad, curUntagged, curUntaggedBad)
	}
	fromCurrent := len(rows) > 0

	nameCells, nameOK := r.column(ieee8021QBridgeVlanStaticTable, 3)
	allOK = allOK && nameOK
	if !nameOK && len(nameCells) == 0 && len(rows) == 0 {
		return nil, false
	}
	if !singleComponent(&comp, nameCells) {
		return nil, allOK
	}
	for _, c := range nameCells {
		if len(c.index) != 2 {
			r.makesNoSense(ieee8021QBridgeVlanStaticTable)
			continue
		}
		if vlan := row(c.index[1]); vlan != nil && !put(&vlan.Name)(c.value.text()) {
			r.makesNoSense(ieee8021QBridgeVlanStaticTable)
		}
	}
	if !fromCurrent {
		stEgressCells, stEgressOK := r.column(ieee8021QBridgeVlanStaticTable, 4)
		allOK = allOK && stEgressOK
		if len(stEgressCells) > 0 {
			stEgress, stEgressBad := lists(ieee8021QBridgeVlanStaticTable, stEgressCells, stEgressOK)
			if multi {
				return nil, allOK
			}
			stUntaggedCells, stUntaggedOK := r.column(ieee8021QBridgeVlanStaticTable, 6)
			stUntagged, stUntaggedBad := lists(ieee8021QBridgeVlanStaticTable, stUntaggedCells, stUntaggedOK)
			if multi {
				return nil, allOK
			}
			fill(stEgress, stEgressBad, stUntagged, stUntaggedBad)
		}
	}
	return sorted(rows), allOK
}

// columnIsJunosASCII reports whether a column of PortList cells shows Junos ASCII decimal
// encoding: either a cell contains a comma (valid digits/commas), or every non-empty cell is
// digits/commas and at least one is multi-byte. Single-byte values like 0x30 or 0x33 alone
// remain valid bitmaps.
func columnIsJunosASCII(cells []cell) bool {
	hasMulti := false
	allASCII := true
	for _, c := range cells {
		b, ok := c.value.bytes()
		if !ok || len(b) == 0 {
			continue
		}
		if !isJunosASCIIPortList(b) {
			allASCII = false
			continue
		}
		if bytes.IndexByte(b, ',') >= 0 {
			return true
		}
		if len(b) >= 2 {
			hasMulti = true
		}
	}
	return allASCII && hasMulti
}

// isJunosASCIIPortList reports whether b is a comma-separated ASCII decimal port list
// (such as "3" or "0,4097,4099") that Junos puts into Q-BRIDGE-MIB PortList columns.
func isJunosASCIIPortList(b []byte) bool {
	if len(b) == 0 || b[0] < '0' || b[0] > '9' || b[len(b)-1] < '0' || b[len(b)-1] > '9' {
		return false
	}
	prevComma := false
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			prevComma = false
		case c == ',':
			if prevComma {
				return false
			}
			prevComma = true
		default:
			return false
		}
	}
	return true
}

func (r *reading) qBridgePortList(v value, junosASCII bool) ([]uint32, bool) {
	if r.over() {
		return nil, true
	}
	if b, ok := v.bytes(); ok && junosASCII && isJunosASCIIPortList(b) {
		return nil, false
	}
	return r.portList(v)
}

// portList reads a list of ports that has a bit for each, starting with the highest bit of
// the first byte, for port 1. It's empty if there's no room for it in the run's budget. Then the run is
// over, too.
func (r *reading) portList(v value) ([]uint32, bool) {
	return r.portListOf(v, func(uint32) bool { return true })
}

// portListOf is portList for only some of the ports. The others don't count for what a run may take.
func (r *reading) portListOf(v value, wanted func(port uint32) bool) ([]uint32, bool) {
	if r.over() {
		return nil, true
	}
	b, ok := v.bytes()
	each := func(f func(port uint32)) {
		port := uint32(0)
		for _, octet := range b {
			for bit := 7; bit >= 0; bit-- {
				port++
				if octet>>bit&1 == 1 && wanted(port) {
					f(port)
				}
			}
		}
	}
	count := 0
	each(func(uint32) { count++ })
	if budget := r.session.budget; count == 0 || budget != nil && r.spend(budget.unpack(r.ctx, count)) != nil {
		return nil, ok
	}
	ports := make([]uint32, 0, count)
	each(func(port uint32) { ports = append(ports, port) })
	return ports, ok
}

// both returns the numbers that are in both lists, which are in order.
func both(a, b []uint32) []uint32 {
	var out []uint32
	for _, n := range a {
		if _, ok := slices.BinarySearch(b, n); ok {
			out = append(out, n)
		}
	}
	return out
}

func compareFDBVLANs(a, b *envelopev1.FdbVlanRow) int {
	return cmp.Or(cmp.Compare(a.FdbId, b.FdbId), cmp.Compare(a.VlanId, b.VlanId))
}
