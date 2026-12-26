package snmp

import (
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func readFDB(p profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpFdb()
	names := []oid.OID{dot1dTpAgingTime.entry.Append(0)}
	if r.place == (place{}) {
		names = append(names, sysUpTime)
	}
	opening := func() []value { return r.scalars(dot1dTpAgingTime, names...) }
	if r.place.vlan != 0 && r.session.inTurns(p) {
		opening = func() []value {
			r.goesOn() // to it, the tables of its VLANs are a single long one
			// If it doesn't want to hear about this VLAN, each question can end up in its log.
			tries := r.session.tries
			r.session.once, r.session.tries = true, min(tries, 2)
			defer func() { r.session.once, r.session.tries = false, tries }()
			return r.scalars(dot1dTpAgingTime, names...)
		}
	}
	got := opening()
	if len(got) > 1 && !r.stillUp(got[1]) {
		return
	}
	if v := got[0]; !v.missing() {
		if !put(&rows.AgingTimeSeconds)(v.uint32()) {
			r.makesNoSense(dot1dTpAgingTime)
		}
	}
	p.fdb(r, rows)
	if vlan := r.place.vlan; vlan != 0 {
		for _, e := range rows.Entries {
			e.VlanId = proto.Uint32(vlan)
		}
	}
	// It can also have started anew meanwhile, or while the table of another VLAN was read. The context of
	// a VLAN may not say so.
	r.session.enter(place{})
	r.stillUp(r.scalars(system, sysUpTime)[0])
	r.session.enter(r.place)
}

func (standard) fdb(r *reading, rows *envelopev1.SnmpFdbRows) {
	if !r.standardFDB(rows) {
		r.unsupported(dot1dTpFdbTable)
	}
}

// standardFDB reads Q-BRIDGE-MIB's table, or if that's empty, BRIDGE-MIB's. A device that has
// both has the same addresses in them, and only the first says which VLAN they're in. It
// returns false if the device has neither. A bridge that just hasn't seen anyone has them.
func (r *reading) standardFDB(rows *envelopev1.SnmpFdbRows) bool {
	ports, _ := r.bridgePorts()
	rows.BridgePorts = sorted(ports)
	ok := r.qBridgeFDB(rows)
	if len(rows.Entries) > 0 {
		return true
	}
	hasQBridge := rows.Table == envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE
	ok = r.bridgeFDB(rows) && ok
	return len(rows.Entries) > 0 || len(ports) > 0 || hasQBridge || !ok
}

func (r *reading) qBridgeFDB(rows *envelopev1.SnmpFdbRows) bool {
	entries, ok := r.fdbEntries(dot1qTpFdbTable, 1)
	if !ok && len(entries) == 0 {
		return false
	}
	// Which VLANs use an FDB ID.
	cells, mapped := r.timedColumn(dot1qVlanCurrentTable, 3)
	for _, c := range cells {
		id, ok := c.value.uint32()
		if !ok || len(c.index) != 1 {
			r.makesNoSense(dot1qVlanCurrentTable)
			continue
		}
		if vlan := c.index[0]; vlan != 0 && vlan <= maxVLAN {
			rows.Vlans = append(rows.Vlans, &envelopev1.FdbVlanRow{FdbId: id, VlanId: vlan})
		}
	}
	if len(rows.Vlans) == 0 && mapped && !r.session.limits.noIEEEFDBVLANs() {
		notesBefore := len(r.notes)
		repeatedBefore := r.session.repeated
		triesBefore := r.session.tries
		r.session.tries = min(r.session.tries, 2)
		var ieeeMapped bool
		r.minor(func() {
			var ieeeCells []cell
			ieeeCells, ieeeMapped = r.timedColumn(ieee8021QBridgeVlanCurrentTable, 4)
			var comp uint32
			if singleComponent(&comp, ieeeCells) {
				for _, c := range ieeeCells {
					id, ok := c.value.uint32()
					if !ok || len(c.index) != 2 {
						r.makesNoSense(ieee8021QBridgeVlanCurrentTable)
						continue
					}
					if vlan := c.index[1]; vlan != 0 && vlan <= maxVLAN {
						rows.Vlans = append(rows.Vlans, &envelopev1.FdbVlanRow{FdbId: id, VlanId: vlan})
					}
				}
			}
		})
		r.session.tries = triesBefore
		if len(rows.Vlans) == 0 && !r.over() {
			if r.session != nil && r.session.limits != nil {
				now := time.Now()
				r.session.limits.noIEEEFDBVLANsAt = now
				if !ieeeMapped {
					r.session.limits.noIEEEVLANsAt = now
				}
			}
			r.notes = r.notes[:notesBefore]
			r.session.repeated = repeatedBefore
		} else {
			mapped = mapped && ieeeMapped
		}
	}
	slices.SortFunc(rows.Vlans, compareFDBVLANs)
	if len(entries) == 0 {
		if len(rows.Vlans) > 0 {
			rows.Table = envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE
		}
		return ok
	}
	if len(rows.Vlans) == 0 && mapped {
		r.unsupported(dot1qVlanCurrentTable)
	}
	rows.Table, rows.Entries = envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE, entries
	return ok
}

func (r *reading) bridgeFDB(rows *envelopev1.SnmpFdbRows) bool {
	entries, ok := r.fdbEntries(dot1dTpFdbTable, 0)
	if len(entries) > 0 {
		rows.Table, rows.Entries, rows.Vlans = envelopev1.FdbTable_FDB_TABLE_BRIDGE, entries, nil
	}
	return ok
}

// fdbEntries reads a forwarding table whose index is some FDB IDs, one or none, and then the
// MAC address. Its second column is the port and its third the status.
//
// Some switches (such as FortiSwitch) index BRIDGE-MIB's dot1dTpFdbTable sequentially (a single
// integer index) and put the MAC in column 1. Column 1 is walked only when sequential rows are
// seen and no MAC-indexed rows were found; the two forms are never mixed.
//
// Entries of every status are kept: whoever reads the snapshot drops what it doesn't want.
func (r *reading) fdbEntries(t table, ids int) ([]*envelopev1.FdbRow, bool) {
	var entries []*envelopev1.FdbRow
	byIndex := map[string]*envelopev1.FdbRow{}
	type seqRow struct {
		idx uint32
		row *envelopev1.FdbRow
	}
	var seqOrder []seqRow
	seqByIndex := map[uint32]*envelopev1.FdbRow{}

	_, ok := r.each(t, 2, func(index oid.OID, v value) bool {
		if len(index) < ids {
			return false
		}
		if ids == 0 && len(index) == 1 {
			e := &envelopev1.FdbRow{}
			if !put(&e.BridgePort)(v.uint32()) {
				return false
			}
			seqOrder = append(seqOrder, seqRow{index[0], e})
			seqByIndex[index[0]] = e
			return true
		}
		mac := index[ids:]
		// Some devices put the length of the address in front of it.
		if len(mac) == 7 && mac[0] == 6 {
			mac = mac[1:]
		}
		b, fits := mac.Bytes()
		if len(b) != 6 || !fits {
			return false
		}
		e := &envelopev1.FdbRow{Mac: b}
		if ids > 0 {
			e.FdbId = proto.Uint32(index[0])
		}
		entries = append(entries, e)
		byIndex[key(index)] = e
		return put(&e.BridgePort)(v.uint32())
	})
	if len(entries) == 0 && ids == 0 && len(seqOrder) > 0 {
		_, addrOK := r.each(t, 1, func(index oid.OID, v value) bool {
			if len(index) != 1 {
				return false
			}
			e := seqByIndex[index[0]]
			if e == nil {
				return true
			}
			mac, isMAC := v.mac()
			if len(mac) != 6 || !isMAC {
				return false
			}
			e.Mac = mac
			return true
		})
		ok = ok && addrOK
		for _, s := range seqOrder {
			if len(s.row.Mac) == 6 {
				entries = append(entries, s.row)
				byIndex[key(oid.OID{s.idx})] = s.row
			}
		}
	}
	if len(entries) == 0 {
		return nil, ok
	}
	_, statusOK := r.each(t, 3, func(index oid.OID, v value) bool {
		e := byIndex[key(index)]
		// An entry can also have come up since.
		return e == nil || put(&e.Status)(enum(v, envelopev1.FdbStatus_FDB_STATUS_MGMT))
	})
	return entries, ok && statusOK
}
