package snmp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Spanning tree MIBs: standard BRIDGE-MIB (RFC 4188), RSTP-MIB (RFC 4318), IEEE8021-MSTP-MIB,
// Cisco's CISCO-STP-EXTENSIONS-MIB, and Extreme's EXTREME-STP-EXTENSIONS-MIB.
var (
	dot1dBaseBridgeAddress          = oid.MustParse("1.3.6.1.2.1.17.1.1.0")
	dot1dStp                        = mib("dot1dStp", "1.3.6.1.2.1.17.2")
	dot1dStpTimeSinceTopologyChange = oid.MustParse("1.3.6.1.2.1.17.2.3.0")
	dot1dStpTopChanges              = oid.MustParse("1.3.6.1.2.1.17.2.4.0")
	dot1dStpDesignatedRoot          = oid.MustParse("1.3.6.1.2.1.17.2.5.0")
	dot1dStpRootPort                = oid.MustParse("1.3.6.1.2.1.17.2.7.0")
	dot1dStpPortTable               = mib("dot1dStpPortTable", "1.3.6.1.2.1.17.2.15.1")
	dot1dStpVersion                 = oid.MustParse("1.3.6.1.2.1.17.2.16.0")

	ieee8021MstpTable     = mib("ieee8021MstpTable", "1.3.111.2.802.1.1.6.1.2.1")
	ieee8021MstpPortTable = mib("ieee8021MstpPortTable", "1.3.111.2.802.1.1.6.1.4.1")

	stpxSpanningTreeType = oid.MustParse("1.3.6.1.4.1.9.9.82.1.6.1.0")
	stpxPVSTVlanTable    = mib("stpxPVSTVlanTable", "1.3.6.1.4.1.9.9.82.1.2.2.1")

	extremeStpDomainTable   = mib("extremeStpDomainTable", "1.3.6.1.4.1.1916.1.17.1.1")
	extremeStpPortTable     = mib("extremeStpPortTable", "1.3.6.1.4.1.1916.1.17.2.1")
	extremeStpVlanPortTable = mib("extremeStpVlanPortTable", "1.3.6.1.4.1.1916.1.17.3.1")
)

const (
	// maxCiscoSTPVlans is the most per-VLAN contexts read during METHOD_SNMP_INTERFACES.
	// Beyond this, reading every VLAN's STP table isn't cheap, so ports are reported as unknown.
	maxCiscoSTPVlans = 8
	// maxExtremeSTPDomains is the most enabled Extreme STP domains walked in extremeStpPortTable.
	// Above this, port states are reported as unknown rather than paying 100+ GetBulk requests.
	maxExtremeSTPDomains = 4
	// ciscoSTPVlanTimeout bounds each extra VLAN context probe so a silent context doesn't
	// consume the whole extra budget.
	ciscoSTPVlanTimeout = 500 * time.Millisecond
	// stpVersionMSTP is the IEEE 802.1s / vendor dot1dStpVersion value for MSTP.
	stpVersionMSTP = 3
)

var zeroMAC = [6]byte{}

// parseBridgeID decodes an RFC 4188 BridgeId: 2-byte big-endian priority followed by 6-byte MAC.
func parseBridgeID(v value) (priority uint32, mac []byte, ok bool) {
	b, isBytes := v.bytes()
	if !isBytes || len(b) != 8 || bytes.Equal(b[2:8], zeroMAC[:]) {
		return 0, nil, false
	}
	return uint32(binary.BigEndian.Uint16(b[:2])), slices.Clone(b[2:8]), true
}

// stpResult holds spanning tree data collected during an extra read before committing to rows.
// Nothing is written to rows unless reading finishes cleanly without being cut short.
type stpResult struct {
	bridgeMAC     []byte
	rootMAC       []byte
	rootPriority  *uint32
	rootPort      *uint32
	rootIfIndex   *uint32
	timeSinceTC   *uint32
	topChanges    *uint32
	stpVersion    *uint32
	multipleTrees bool
	ports         map[uint32]*envelopev1.StpPortRow // keyed by bridgePort (or ifIndex when byIfIndex)
	byIfIndex     bool
}

func (s *stpResult) hasData() bool {
	return len(s.rootMAC) > 0 || len(s.ports) > 0
}

func (s *stpResult) apply(rows *envelopev1.SnmpInterfacesRows) {
	if s == nil || !s.hasData() {
		return
	}
	if len(s.bridgeMAC) == 6 {
		rows.StpBridgeMac = s.bridgeMAC
	}
	if len(s.rootMAC) == 6 {
		rows.StpRootMac = s.rootMAC
	}
	rows.StpRootPriority = s.rootPriority
	rows.StpRootPort = s.rootPort
	rows.StpRootIfIndex = s.rootIfIndex
	rows.StpTimeSinceTopologyChange = s.timeSinceTC
	rows.StpTopologyChanges = s.topChanges
	if s.multipleTrees {
		rows.StpMultipleTrees = proto.Bool(true)
	}
	list := make([]*envelopev1.StpPortRow, 0, len(s.ports))
	for _, p := range s.ports {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b *envelopev1.StpPortRow) int {
		return cmp.Or(cmp.Compare(a.GetBridgePort(), b.GetBridgePort()), cmp.Compare(a.GetIfIndex(), b.GetIfIndex()))
	})
	rows.StpPorts = list
}

// markUncertain downgrades any port whose state isn't known across all trees so it is never
// falsely reported as forwarding (or blocking from only one tree).
func markUncertain(ports map[uint32]*envelopev1.StpPortRow) {
	for _, p := range ports {
		if p.State != envelopev1.StpPortState_STP_PORT_STATE_DISABLED && p.State != envelopev1.StpPortState_STP_PORT_STATE_BROKEN {
			p.State = envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
		}
	}
}

// combineStates returns the agreed state if every tree reports the same state, or UNKNOWN if trees disagree.
func combineStates(states []envelopev1.StpPortState) envelopev1.StpPortState {
	if len(states) == 0 {
		return envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
	}
	first := states[0]
	for _, st := range states[1:] {
		if st != first {
			return envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
		}
	}
	return first
}

// readStandardSTP reads BRIDGE-MIB dot1dStp scalars (plus RSTP-MIB dot1dStpVersion) and
// dot1dStpPortState. Designated bridge is not read because nothing uses it.
// Returns ok=false if the read was cut short or failed, so partial tables are never used.
func (r *reading) readStandardSTP(rows *envelopev1.SnmpInterfacesRows) (*stpResult, bool) {
	res := &stpResult{ports: map[uint32]*envelopev1.StpPortRow{}}
	got := r.scalars(dot1dStp,
		dot1dBaseBridgeAddress,
		dot1dStpTimeSinceTopologyChange,
		dot1dStpTopChanges,
		dot1dStpDesignatedRoot,
		dot1dStpRootPort,
		dot1dStpVersion,
	)
	if r.over() {
		return nil, false
	}
	if mac, ok := got[0].mac(); ok && len(mac) == 6 && !bytes.Equal(mac, zeroMAC[:]) {
		res.bridgeMAC = mac
	}
	put(&res.timeSinceTC)(got[1].uint32())
	put(&res.topChanges)(got[2].uint32())
	if prio, mac, ok := parseBridgeID(got[3]); ok {
		res.rootPriority, res.rootMAC = &prio, mac
	}
	put(&res.rootPort)(got[4].uint32())
	put(&res.stpVersion)(got[5].uint32())

	_, stateOK := r.each(dot1dStpPortTable, 3, func(index oid.OID, v value) bool {
		if len(index) != 1 || index[0] == 0 {
			return false
		}
		st, ok := enum(v, envelopev1.StpPortState_STP_PORT_STATE_BROKEN)
		if !ok {
			return false
		}
		res.ports[index[0]] = &envelopev1.StpPortRow{BridgePort: index[0], State: st}
		return true
	})
	if !stateOK || r.over() {
		return nil, false
	}
	if len(res.ports) == 0 {
		return res, true
	}
	if len(rows.BridgePorts) == 0 {
		if bp, ok := r.bridgePorts(); ok && len(bp) > 0 {
			rows.BridgePorts = sorted(bp)
		}
	}
	return res, true
}

// ieeeMstpState maps IEEE8021-MSTP-MIB ieee8021MstpPortState (1=disabled, 2=listening, 3=learning,
// 4=forwarding, 5=blocking) to StpPortState.
func ieeeMstpState(v value) (envelopev1.StpPortState, bool) {
	n, ok := v.uint32()
	if !ok {
		return 0, false
	}
	switch n {
	case 1:
		return envelopev1.StpPortState_STP_PORT_STATE_DISABLED, true
	case 2:
		return envelopev1.StpPortState_STP_PORT_STATE_LISTENING, true
	case 3:
		return envelopev1.StpPortState_STP_PORT_STATE_LEARNING, true
	case 4:
		return envelopev1.StpPortState_STP_PORT_STATE_FORWARDING, true
	case 5:
		return envelopev1.StpPortState_STP_PORT_STATE_BLOCKING, true
	}
	return 0, false
}

// checkIEEEMSTP checks IEEE8021-MSTP-MIB for non-CIST MSTIs. If any exist, reads
// ieee8021MstpPortTable and reconciles port states across all instances; if they disagree or
// cannot be verified, marks affected ports as UNKNOWN (never FORWARDING).
// If dot1dStpVersion says MSTP (3) but IEEE8021-MSTP-MIB is absent, ports become UNKNOWN.
func (r *reading) checkIEEEMSTP(res *stpResult) bool {
	isMSTP := res.stpVersion != nil && *res.stpVersion == stpVersionMSTP
	if r.session.limits.noMSTP() {
		if isMSTP {
			markUncertain(res.ports)
		}
		return true
	}
	cells, ok := r.column(ieee8021MstpTable, 7)
	if !ok || r.over() {
		return false
	}
	if len(cells) == 0 {
		r.session.limits.noMSTPAt = time.Now()
		if isMSTP {
			markUncertain(res.ports)
		}
		return true
	}
	res.multipleTrees = true
	var comp uint32
	if !singleComponent(&comp, cells) {
		markUncertain(res.ports)
		return true
	}
	portCells, portOK := r.column(ieee8021MstpPortTable, 5)
	if !portOK || r.over() {
		markUncertain(res.ports)
		return true
	}
	byPort := map[uint32][]envelopev1.StpPortState{}
	for _, c := range portCells {
		if len(c.index) != 3 {
			continue
		}
		if c.index[0] == 0 || (comp != 0 && c.index[0] != comp) {
			markUncertain(res.ports)
			return true
		}
		if st, valid := ieeeMstpState(c.value); valid {
			portNum := c.index[2]
			byPort[portNum] = append(byPort[portNum], st)
		}
	}
	if len(byPort) == 0 {
		markUncertain(res.ports)
		return true
	}
	for bp, row := range res.ports {
		if mstStates := byPort[bp]; len(mstStates) > 0 {
			all := append([]envelopev1.StpPortState{row.State}, mstStates...)
			row.State = combineStates(all)
		} else if row.State != envelopev1.StpPortState_STP_PORT_STATE_DISABLED && row.State != envelopev1.StpPortState_STP_PORT_STATE_BROKEN {
			// Port wasn't in MSTI port table; don't trust CIST forwarding alone when MSTIs exist.
			row.State = envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
		}
	}
	return true
}

func (standard) stp(r *reading, rows *envelopev1.SnmpInterfacesRows, _ map[uint32]*envelopev1.InterfaceRow) bool {
	res, ok := r.readStandardSTP(rows)
	if !ok {
		return false
	}
	if !res.hasData() {
		r.session.limits.noSTPAt = time.Now()
		return true
	}
	if r.enterprise() == penCisco {
		// A Nexus, for example, has a tree for each VLAN unless somebody changes that, and BRIDGE-MIB shows one of them. Others
		// don't answer this, and are like any switch.
		mode, says := r.scalars(dot1dStp, stpxSpanningTreeType)[0].uint32()
		if r.over() {
			return false
		}
		if says {
			if !r.ciscoTrees(mode, res, func() { markUncertain(res.ports) }) {
				return false
			}
			res.apply(rows)
			r.session.limits.stpAt = time.Now()
			return true
		}
	}
	if !r.checkIEEEMSTP(res) {
		return false
	}
	res.apply(rows)
	r.session.limits.stpAt = time.Now()
	return true
}

func (ciscoIOS) stp(r *reading, rows *envelopev1.SnmpInterfacesRows, _ map[uint32]*envelopev1.InterfaceRow) bool {
	res, ok := r.readStandardSTP(rows)
	if !ok {
		return false
	}
	if !res.hasData() {
		r.session.limits.noSTPAt = time.Now()
		return true
	}
	mode, _ := r.scalars(dot1dStp, stpxSpanningTreeType)[0].uint32()
	if r.over() || !r.ciscoTrees(mode, res, func() { r.ciscoPVST(res, rows) }) {
		return false
	}
	res.apply(rows)
	r.session.limits.stpAt = time.Now()
	return true
}

// ciscoTrees sees to it that no port counts as blocked or forwarding by one tree while others aren't known. Which ones there are
// depends on the mode, stpxSpanningTreeType. perVLAN is for those with a tree for each VLAN. Without a mode nobody knows, and
// that there are several is only said if there's proof.
func (r *reading) ciscoTrees(mode uint32, res *stpResult, perVLAN func()) bool {
	const (
		pvstPlus      = 1
		mistp         = 2
		mistpPvstPlus = 3
		mst           = 4
		rapidPvstPlus = 5
	)
	switch mode {
	case mst, mistp:
		if !r.checkIEEEMSTP(res) {
			return false
		}
		if !res.multipleTrees {
			markUncertain(res.ports)
		}
	case pvstPlus, mistpPvstPlus, rapidPvstPlus:
		perVLAN()
	default:
		markUncertain(res.ports)
	}
	// If it was cut off because it's too much for the device, nobody knows less than before.
	return r.session.strain == nil || r.session.strain.cut == nil
}

// ciscoPVST checks how many VLANs run PVST+/Rapid-PVST+. When rows.Vlans already has more than
// maxCiscoSTPVlans, it skips stpxPVSTVlanTable immediately. When there are <= maxCiscoSTPVlans
// VLANs, it reads each extra VLAN context and reconciles states by ifIndex; if no VLAN list is
// available, too many VLANs exist, or any context is refused/silent, ports become UNKNOWN.
func (r *reading) ciscoPVST(res *stpResult, rows *envelopev1.SnmpInterfacesRows) {
	if len(rows.Vlans) > maxCiscoSTPVlans {
		res.multipleTrees = true
		markUncertain(res.ports)
		return
	}
	var vlans []uint32
	off := false
	_, ok := r.each(stpxPVSTVlanTable, 2, func(index oid.OID, v value) bool {
		if len(index) != 1 || index[0] == 0 || index[0] > maxVLAN {
			return false
		}
		en, valid := v.uint32()
		if valid && en == 1 {
			vlans = append(vlans, index[0])
		}
		off = off || valid && en != 1
		return valid
	})
	// A VLAN without spanning tree goes through a port that's blocked for the others.
	if !ok || r.over() || off {
		markUncertain(res.ports)
		return
	}
	if len(vlans) == 0 {
		for _, v := range rows.Vlans {
			if v.VlanId > 0 && v.VlanId <= maxVLAN {
				vlans = append(vlans, v.VlanId)
			}
		}
	}
	if len(vlans) == 0 {
		// PVST+/Rapid-PVST+ with no VLAN list: cannot verify whether other VLANs run STP.
		markUncertain(res.ports)
		return
	}
	if len(vlans) == 1 {
		return
	}
	res.multipleTrees = true
	if len(vlans) > maxCiscoSTPVlans {
		markUncertain(res.ports)
		return
	}

	bpToIf := map[uint32]uint32{}
	for _, b := range rows.BridgePorts {
		bpToIf[b.BridgePort] = b.IfIndex
	}
	byIf := map[uint32][]envelopev1.StpPortState{}
	for bp, row := range res.ports {
		if ifIdx := bpToIf[bp]; ifIdx != 0 {
			byIf[ifIdx] = append(byIf[ifIdx], row.State)
		}
	}

	origTimeout, origTries := r.session.timeout, r.session.tries
	r.session.timeout, r.session.tries = min(origTimeout, ciscoSTPVlanTimeout), 1
	defer func() {
		r.session.timeout, r.session.tries = origTimeout, origTries
		r.session.enter(place{})
	}()
	for _, vlan := range vlans {
		if vlan == 1 {
			continue
		}
		at := place{vlan: vlan}
		if r.session.limits.turnedDown(at) != nil {
			markUncertain(res.ports)
			return
		}
		if !r.goesOn() {
			markUncertain(res.ports)
			return
		}
		r.session.enter(at)
		vCtx, cancel := context.WithTimeout(r.ctx, ciscoSTPVlanTimeout)
		sub := &reading{ctx: vCtx, session: r.session, place: at, brittle: true, rushed: true, started: r.started, waited: r.waited}
		vBP, bpOK := sub.bridgePorts()
		vStates := map[uint32]envelopev1.StpPortState{}
		_, stOK := sub.each(dot1dStpPortTable, 3, func(index oid.OID, v value) bool {
			if len(index) != 1 || index[0] == 0 {
				return false
			}
			st, valid := enum(v, envelopev1.StpPortState_STP_PORT_STATE_BROKEN)
			if valid {
				vStates[index[0]] = st
			}
			return valid
		})
		cancel()
		if sub.stopped != nil {
			var f *failure
			if errors.As(sub.stopped, &f) && f.code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
				r.session.limits.refuse(at, f)
			}
		}
		if !bpOK || !stOK || sub.over() || len(vStates) == 0 {
			markUncertain(res.ports)
			return
		}
		for bp, st := range vStates {
			if row := vBP[bp]; row != nil && row.IfIndex != 0 {
				byIf[row.IfIndex] = append(byIf[row.IfIndex], st)
			}
		}
	}

	for bp, row := range res.ports {
		if ifIdx := bpToIf[bp]; ifIdx != 0 && len(byIf[ifIdx]) > 0 {
			row.State = combineStates(byIf[ifIdx])
		} else if row.State != envelopev1.StpPortState_STP_PORT_STATE_DISABLED && row.State != envelopev1.StpPortState_STP_PORT_STATE_BROKEN {
			row.State = envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
		}
	}
}

// portVLANMap maps each port ifIndex to the set of VLAN IDs carried on it from rows.Vlans and BridgePorts.
func portVLANMap(rows *envelopev1.SnmpInterfacesRows) map[uint32]map[uint32]bool {
	bpToIf := map[uint32]uint32{}
	out := map[uint32]map[uint32]bool{}
	add := func(ifIdx, vlan uint32) {
		if ifIdx == 0 || vlan == 0 || vlan > maxVLAN {
			return
		}
		if out[ifIdx] == nil {
			out[ifIdx] = map[uint32]bool{}
		}
		out[ifIdx][vlan] = true
	}
	for _, b := range rows.BridgePorts {
		bpToIf[b.BridgePort] = b.IfIndex
		if b.Pvid != nil {
			add(b.IfIndex, *b.Pvid)
		}
	}
	for _, v := range rows.Vlans {
		if v.VlanId == 0 || v.VlanId > maxVLAN || v.Ports == nil {
			continue
		}
		for _, bp := range v.Ports.EgressBridgePorts {
			add(bpToIf[bp], v.VlanId)
		}
		for _, bp := range v.Ports.UntaggedBridgePorts {
			add(bpToIf[bp], v.VlanId)
		}
		for _, ifIdx := range v.Ports.EgressIfIndexes {
			add(ifIdx, v.VlanId)
		}
		for _, ifIdx := range v.Ports.UntaggedIfIndexes {
			add(ifIdx, v.VlanId)
		}
	}
	return out
}

func (extremeEXOS) stp(r *reading, rows *envelopev1.SnmpInterfacesRows, _ map[uint32]*envelopev1.InterfaceRow) bool {
	// EXTREME-STP-EXTENSIONS-MIB: read domains first so we never waste requests on s0's dot1dStp
	// when Extreme's own tables are present.
	enabled := map[uint32]bool{}
	_, domOK := r.each(extremeStpDomainTable, 3, func(index oid.OID, v value) bool {
		if len(index) != 1 {
			return false
		}
		val, valid := v.uint32()
		if valid && val == 1 { // TruthValue true(1)
			enabled[index[0]] = true
		}
		return valid
	})
	if !domOK || r.over() {
		return false
	}
	if len(enabled) == 0 {
		// All domains are off, or the switch doesn't show them. There's always at least s0, so without the table nobody can
		// tell which domains are on and which VLANs are in them. BRIDGE-MIB only has s0, on or off. Its ports can block
		// while other VLANs go through, and the other way round, and it's its own root while it's off.
		r.session.limits.noSTPAt = time.Now()
		return true
	}

	res := &stpResult{ports: map[uint32]*envelopev1.StpPortRow{}, byIfIndex: true}
	if len(enabled) > 1 {
		res.multipleTrees = true
	}

	firstDomain := slices.Min(sortedKeys(enabled))
	at := func(col uint32) oid.OID { return extremeStpDomainTable.entry.Append(col, firstDomain) }
	got := r.scalars(extremeStpDomainTable, dot1dBaseBridgeAddress, at(9), at(10), at(20), at(21))
	if r.over() {
		return false
	}
	if mac, ok := got[0].mac(); ok && len(mac) == 6 && !bytes.Equal(mac, zeroMAC[:]) {
		res.bridgeMAC = mac
	}
	if prio, mac, valid := parseBridgeID(got[1]); valid {
		res.rootPriority, res.rootMAC = &prio, mac
	}
	if rp, valid := got[2].uint32(); valid {
		res.rootIfIndex = &rp
	}
	put(&res.topChanges)(got[3].uint32())
	put(&res.timeSinceTC)(got[4].uint32())

	// Above maxExtremeSTPDomains enabled domains, walking extremeStpPortTable per domain isn't
	// cheap; keep switch root info and report bridge ports as unknown instead.
	if len(enabled) > maxExtremeSTPDomains {
		for _, b := range rows.BridgePorts {
			if b.IfIndex != 0 {
				res.ports[b.IfIndex] = &envelopev1.StpPortRow{
					BridgePort: b.BridgePort,
					IfIndex:    proto.Uint32(b.IfIndex),
					State:      envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN,
				}
			}
		}
		res.apply(rows)
		r.session.limits.stpAt = time.Now()
		return true
	}

	// Read extremeStpVlanPortTable col 2 (RowStatus) to see which VLANs belong to each enabled
	// STP domain. Reuse extremeVlanIfIndex -> vlanID cached during extremeVLANs when available.
	vlanIfIDs := r.extremeVlanIDs
	if len(vlanIfIDs) == 0 && len(rows.Vlans) > 0 {
		vlanIfIDs = r.extremeVLANIDs()
		if r.over() {
			return false
		}
	}
	vlanDomains := map[uint32]map[uint32]bool{} // vlanID -> set of enabled domain instances
	_, vpOK := r.each(extremeStpVlanPortTable, 2, func(index oid.OID, v value) bool {
		if len(index) != 2 {
			return false
		}
		status, valid := v.uint32()
		if !valid {
			return false
		}
		if status != rowActive || !enabled[index[1]] {
			return true
		}
		if vlanID := vlanIfIDs[index[0]]; vlanID != 0 {
			if vlanDomains[vlanID] == nil {
				vlanDomains[vlanID] = map[uint32]bool{}
			}
			vlanDomains[vlanID][index[1]] = true
		}
		return true
	})
	if !vpOK || r.over() {
		return false
	}

	// Walk extremeStpPortTable col 4 (PortState) ONLY for enabled domains (domain is the first
	// index component), so disabled domains cost zero requests.
	byIf := map[uint32]map[uint32]envelopev1.StpPortState{} // ifIndex -> domain -> state
	domPortCol := table{name: extremeStpPortTable.name, entry: extremeStpPortTable.entry.Append(4)}
	for _, dom := range sortedKeys(enabled) {
		_, stOK := r.each(domPortCol, dom, func(index oid.OID, v value) bool {
			if len(index) != 1 || index[0] == 0 {
				return false
			}
			st, valid := enum(v, envelopev1.StpPortState_STP_PORT_STATE_FORWARDING)
			if !valid {
				return false
			}
			ifIdx := index[0]
			if byIf[ifIdx] == nil {
				byIf[ifIdx] = map[uint32]envelopev1.StpPortState{}
			}
			byIf[ifIdx][dom] = st
			return true
		})
		if !stOK || r.over() {
			return false
		}
	}

	portVLANs := portVLANMap(rows)
	// A VLAN whose port list couldn't be read (Ports == nil) may be on any port; unless every such
	// VLAN is covered by an enabled domain that reported a state for the port, don't trust blocking
	// or forwarding.
	var unknownPortVLANs []uint32
	for _, v := range rows.Vlans {
		if v.VlanId > 0 && v.VlanId <= maxVLAN && v.Ports == nil {
			unknownPortVLANs = append(unknownPortVLANs, v.VlanId)
		}
	}
	ifToBP := map[uint32]uint32{}
	for _, b := range rows.BridgePorts {
		ifToBP[b.IfIndex] = b.BridgePort
	}

	for ifIdx, domStates := range byIf {
		states := make([]envelopev1.StpPortState, 0, len(domStates))
		for _, st := range domStates {
			states = append(states, st)
		}
		state := combineStates(states)
		// An Extreme STP domain only governs its member VLANs. Keep blocking/forwarding only if
		// every VLAN carried on this port (and any VLAN whose port list couldn't be read) belongs
		// to an enabled domain that reported a state for it.
		if state != envelopev1.StpPortState_STP_PORT_STATE_DISABLED && state != envelopev1.StpPortState_STP_PORT_STATE_BROKEN && state != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
			coveredBy := func(vlanID uint32) bool {
				for dom := range vlanDomains[vlanID] {
					if _, has := domStates[dom]; has {
						return true
					}
				}
				return false
			}
			vlans := portVLANs[ifIdx]
			covered := len(vlans) > 0
			for vlanID := range vlans {
				if !coveredBy(vlanID) {
					covered = false
					break
				}
			}
			if covered {
				for _, vlanID := range unknownPortVLANs {
					if !coveredBy(vlanID) {
						covered = false
						break
					}
				}
			}
			if !covered {
				state = envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
			}
		}
		res.ports[ifIdx] = &envelopev1.StpPortRow{
			BridgePort: ifToBP[ifIdx],
			IfIndex:    proto.Uint32(ifIdx),
			State:      state,
		}
	}
	res.apply(rows)
	r.session.limits.stpAt = time.Now()
	return true
}
