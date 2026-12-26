package snmp

import (
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/testing/protocmp"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func randomMAC(r *rand.Rand) []byte {
	return []byte{0x02, 0x00, 0x5e, byte(r.IntN(3)), byte(r.IntN(256)), byte(r.IntN(256))}
}

func dotted(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = strconv.Itoa(int(c))
	}
	return strings.Join(parts, ".")
}

// maybe returns v or nothing.
func maybe[T any](r *rand.Rand, v T) *T {
	if r.IntN(4) == 0 {
		return nil
	}
	return &v
}

// A made-up device: what it serves, and the rows that should come out.
type madeUp struct {
	view       *snmptest.View
	system     *envelopev1.SnmpSystemRows
	interfaces *envelopev1.SnmpInterfacesRows
	fdb        *envelopev1.SnmpFdbRows
	neighbors  *envelopev1.SnmpNeighborsRows
	lldp       *envelopev1.SnmpLldpRows
}

func makeUp(r *rand.Rand) madeUp {
	d := madeUp{
		view: snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1)), system: &envelopev1.SnmpSystemRows{SysName: proto.String("made up")},
		// These two are always there, so that nothing counts as unsupported.
		interfaces: &envelopev1.SnmpInterfacesRows{}, fdb: &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_BRIDGE},
		neighbors: &envelopev1.SnmpNeighborsRows{}, lldp: &envelopev1.SnmpLldpRows{},
	}
	d.view.Set("1.3.6.1.2.1.1.5.0", snmptest.Str("made up"))
	d.interfaces.UpTime = proto.Uint32(1)
	d.makeInterfaces(r)
	d.makeUnits(r)
	d.makeFDB(r)
	d.makeNeighbors(r)
	d.makeLLDP(r)
	return d
}

func (d *madeUp) makeInterfaces(r *rand.Rand) {
	ifIndex := uint32(0)
	for port := uint32(1); port <= uint32(1+r.IntN(70)); port++ {
		ifIndex += uint32(1 + r.IntN(300)) // past 255, where numbers take more bytes
		row := &envelopev1.InterfaceRow{
			IfIndex: ifIndex, IfDescr: proto.String(fmt.Sprintf("port %d", port)),
			IfName: maybe(r, strings.Repeat("x", r.IntN(40))), IfAlias: maybe(r, "alias"),
			IfType: maybe(r, uint32(1+r.IntN(300))), Mtu: maybe(r, r.Uint32N(70000)),
			AdminStatus: maybe(r, envelopev1.InterfaceAdminStatus(1+r.IntN(3))), OperStatus: maybe(r, envelopev1.InterfaceOperStatus(1+r.IntN(7))),
			LastChange: maybe(r, r.Uint32()), Duplex: maybe(r, envelopev1.InterfaceDuplex(1+r.IntN(3))),
		}
		c := snmptest.Columns{2: snmptest.Str(*row.IfDescr)}
		if row.IfType != nil {
			c[3] = snmptest.Int(int64(*row.IfType))
		}
		if row.Mtu != nil {
			c[4] = snmptest.Int(int64(*row.Mtu))
		}
		if row.AdminStatus != nil {
			c[7] = snmptest.Int(int64(*row.AdminStatus))
		}
		if row.OperStatus != nil {
			c[8] = snmptest.Int(int64(*row.OperStatus))
		}
		if r.IntN(3) > 0 {
			row.Mac = randomMAC(r)
			c[6] = snmptest.Bytes(row.Mac...)
		}
		index := strconv.Itoa(int(ifIndex))
		if row.LastChange != nil {
			c[9] = snmptest.Ticks(*row.LastChange)
		}
		if row.Duplex != nil {
			d.view.Row(dot3StatsTable.entry.String(), index, snmptest.Columns{19: snmptest.Int(int64(*row.Duplex))})
		}
		x := snmptest.Columns{}
		if row.IfName != nil {
			x[1] = snmptest.Str(*row.IfName)
		}
		if row.IfAlias != nil {
			x[18] = snmptest.Str(*row.IfAlias)
		}
		if mbps := r.Uint32N(100001); r.IntN(2) == 0 {
			x[15], c[5] = snmptest.Gauge(mbps), snmptest.Gauge(uint32(min(uint64(mbps)*1e6, 1<<32-1)))
			row.SpeedBps = proto.Uint64(uint64(mbps) * 1e6)
		}
		d.view.Row(ifTable.entry.String(), index, c).Row(ifXTable.entry.String(), index, x)
		d.interfaces.Interfaces = append(d.interfaces.Interfaces, row)

		bridge := &envelopev1.BridgePortRow{BridgePort: port, IfIndex: ifIndex, Pvid: maybe(r, uint32(1+r.IntN(4094)))}
		index = strconv.Itoa(int(port))
		d.view.Row(dot1dBasePortTable.entry.String(), index, snmptest.Columns{2: snmptest.Int(int64(ifIndex))})
		if bridge.Pvid != nil {
			d.view.Row(dot1qPortVlanTable.entry.String(), index, snmptest.Columns{1: snmptest.Gauge(*bridge.Pvid)})
		}
		d.interfaces.BridgePorts = append(d.interfaces.BridgePorts, bridge)
		d.fdb.BridgePorts = append(d.fdb.BridgePorts, &envelopev1.BridgePortRow{BridgePort: port, IfIndex: ifIndex})
		// Whether or not it's in a LAG, the table has a row for it.
		lag := uint32(0)
		if r.IntN(3) == 0 {
			lag = 100000 + r.Uint32N(3)
			d.interfaces.LagMembers = append(d.interfaces.LagMembers, &envelopev1.LagMemberRow{PortIfIndex: ifIndex, LagIfIndex: lag})
		}
		d.view.Row(dot3adAggPortTable.entry.String(), strconv.Itoa(int(ifIndex)), snmptest.Columns{13: snmptest.Int(int64(lag))})
	}
	ids := map[uint32]uint32{}
	mark := strconv.Itoa(r.IntN(3))
	for vlan := uint32(1); vlan < 40; vlan += uint32(1 + r.IntN(20)) {
		row := &envelopev1.VlanRow{VlanId: vlan, Name: proto.String(fmt.Sprintf("vlan %d", vlan)), Ports: &envelopev1.VlanPorts{}}
		egress, untagged := make([]byte, 10), make([]byte, 10)
		for port := range uint32(80) {
			if r.IntN(3) == 0 {
				egress[port/8] |= 0x80 >> (port % 8)
				row.Ports.EgressBridgePorts = append(row.Ports.EgressBridgePorts, port+1)
				if r.IntN(2) == 0 {
					untagged[port/8] |= 0x80 >> (port % 8)
					row.Ports.UntaggedBridgePorts = append(row.Ports.UntaggedBridgePorts, port+1)
				}
			}
		}
		ids[vlan] = r.Uint32N(2000)
		index := strconv.Itoa(int(vlan))
		columns := snmptest.Columns{3: snmptest.Gauge(ids[vlan]), 4: snmptest.Bytes(egress...), 5: snmptest.Bytes(untagged...)}
		d.view.Row(dot1qVlanCurrentTable.entry.String(), mark+"."+index, columns)
		d.view.Row(dot1qVlanStaticTable.entry.String(), index, snmptest.Columns{1: snmptest.Str(*row.Name)})
		d.interfaces.Vlans = append(d.interfaces.Vlans, row)
		d.fdb.Vlans = append(d.fdb.Vlans, &envelopev1.FdbVlanRow{FdbId: ids[vlan], VlanId: vlan})
	}
	slices.SortFunc(d.fdb.Vlans, compareFDBVLANs)
	if r.IntN(3) == 0 { // keeping to the standard, the table starts over for each tick
		for later := range 4 {
			for _, v := range d.interfaces.Vlans[r.IntN(len(d.interfaces.Vlans)):] {
				index := fmt.Sprintf("%d.%d", 10+later, v.VlanId)
				d.view.Row(dot1qVlanCurrentTable.entry.String(), index, snmptest.Columns{3: snmptest.Gauge(ids[v.VlanId])})
			}
		}
	}
}

// makeUnits makes a tree of parts. Which are in the snapshot, and what each is in then, is worked out here
// in another way: from the outside in.
func (d *madeUp) makeUnits(r *rand.Rand) {
	type part struct {
		class  uint32
		within *envelopev1.PhysicalUnitRow // the nearest one in the snapshot
	}
	parts := map[uint32]part{0: {}}
	numbers := []uint32{0}
	stacks := map[uint32]*envelopev1.PhysicalUnitRow{}
	holds := map[uint32]bool{}
	for range r.IntN(40) {
		i, in := 1+r.Uint32N(5000), numbers[r.IntN(len(numbers))]
		if _, taken := parts[i]; taken {
			continue
		}
		class := uint32(1 + r.IntN(12))
		row := &envelopev1.PhysicalUnitRow{Index: i, Name: maybe(r, "a part"), Description: maybe(r, "of the device"), Model: maybe(r, "EX-1")}
		if r.IntN(2) == 0 {
			row.SerialNumber = proto.String(fmt.Sprint("EXAMPLE", i))
			row.SoftwareVersion, row.FirmwareVersion = maybe(r, "1.2.3"), maybe(r, "0.1")
		}
		c := snmptest.Columns{4: snmptest.Int(int64(in)), 5: snmptest.Int(int64(class)), 11: snmptest.Str(" ")}
		for column, text := range map[int]*string{2: row.Description, 7: row.Name, 9: row.FirmwareVersion, 10: row.SoftwareVersion, 11: row.SerialNumber, 13: row.Model} {
			if text != nil {
				c[column] = snmptest.Str(*text)
			}
		}
		d.view.Row(entPhysicalTree.entry.String(), strconv.Itoa(int(i)), c)
		p := part{class: class, within: parts[in].within}
		row.Class = envelopev1.PhysicalClass(class)
		isStack := row.Class == envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK
		if isStack || row.Class == envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS && (row.Model != nil || row.SerialNumber != nil) ||
			row.Class == envelopev1.PhysicalClass_PHYSICAL_CLASS_MODULE && row.SerialNumber != nil {
			if p.within != nil {
				row.ContainedIn = &p.within.Index
				holds[p.within.Index] = true
			}
			p.within = row
			d.system.Units = append(d.system.Units, row)
			if isStack && row.SerialNumber == nil {
				stacks[i] = row
			}
		}
		parts[i], numbers = p, append(numbers, i)
	}
	// A stack that nothing is in, and that has no number, isn't worth a word.
	d.system.Units = slices.DeleteFunc(d.system.Units, func(u *envelopev1.PhysicalUnitRow) bool { return stacks[u.Index] != nil && !holds[u.Index] })
	slices.SortFunc(d.system.Units, func(a, b *envelopev1.PhysicalUnitRow) int { return int(a.Index) - int(b.Index) })
}

func (d *madeUp) makeFDB(r *rand.Rand) {
	d.fdb.Table = envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE
	d.fdb.AgingTimeSeconds = proto.Uint32(uint32(10 + r.IntN(1000000)))
	d.view.Set(dot1dTpAgingTime.entry.String()+".0", snmptest.Int(int64(*d.fdb.AgingTimeSeconds)))
	length := ""
	if r.IntN(4) == 0 {
		length = "6."
	}
	plain, count := r.IntN(3) == 0, r.IntN(200)
	entry := dot1qTpFdbTable.entry.String()
	if plain && count > 0 {
		d.fdb.Table, d.fdb.Vlans, entry = envelopev1.FdbTable_FDB_TABLE_BRIDGE, nil, dot1dTpFdbTable.entry.String()
	}
	seen := map[string]bool{}
	for range count {
		row := &envelopev1.FdbRow{
			Mac: randomMAC(r), BridgePort: proto.Uint32(r.Uint32N(80)), Status: maybe(r, envelopev1.FdbStatus(1+r.IntN(5))),
		}
		index := length + dotted(row.Mac)
		if !plain {
			row.FdbId = proto.Uint32(r.Uint32N(4000))
			index = fmt.Sprintf("%d.%s", *row.FdbId, index)
		}
		if seen[index] {
			continue
		}
		seen[index] = true
		c := snmptest.Columns{2: snmptest.Int(int64(*row.BridgePort))}
		if row.Status != nil {
			c[3] = snmptest.Int(int64(*row.Status))
		}
		d.view.Row(entry, index, c)
		d.fdb.Entries = append(d.fdb.Entries, row)
	}
}

func (d *madeUp) makeNeighbors(r *rand.Rand) {
	table := []cache{cacheNetToMedia, cacheAT, cacheNetToPhysical}[r.IntN(3)]
	table6 := []cache{cacheNetToPhysical, cacheCisco, cacheIPv6}[r.IntN(3)]
	for i := range 1 + r.IntN(120) {
		row := &envelopev1.RouterNeighborRow{IfIndex: uint32(1 + r.IntN(500)), Mac: randomMAC(r)}
		from := table
		if r.IntN(3) == 0 {
			from = table6
			row.Ip = append([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, byte(r.IntN(256)), byte(i))
		} else {
			row.Ip = []byte{198, 51, 100, byte(i)}
		}
		row.Table = from.from
		index := dotted(row.Ip)
		switch from.table.name {
		case atTable.name:
			index = "1." + index
		case ipNetToPhysicalTable.name, cInetNetToMediaTable.name:
			kind := kindIPv4 + len(row.Ip)/16
			index = fmt.Sprintf("%d.%d.%s", kind, len(row.Ip), index)
			if i%5 == 0 {
				index = fmt.Sprintf("%d.%s", kind, dotted(row.Ip)) // without the length
			}
		}
		c := snmptest.Columns{int(from.mac): snmptest.Bytes(row.Mac...)}
		if n := 1 + r.IntN(4); from.kind != 0 && r.IntN(4) > 0 {
			c[int(from.kind)] = snmptest.Int(int64(n))
			row.Type = envelopev1.RouterNeighborType(n).Enum()
			if from.types != nil {
				row.Type = from.types[uint32(n)].Enum()
			}
		}
		if r.IntN(10) == 0 {
			c[int(from.mac)] = snmptest.Str("") // still looking for it
			row = nil
		}
		d.view.Row(from.table.entry.String(), fmt.Sprintf("%d.%s", 1+i, index), c)
		if row != nil {
			row.IfIndex = uint32(1 + i)
			d.neighbors.Entries = append(d.neighbors.Entries, row)
		}
	}
}

func (d *madeUp) makeLLDP(r *rand.Rand) {
	mark := r.IntN(3)
	for port := uint32(1); port <= uint32(1+r.IntN(30)); port++ {
		local := &envelopev1.LldpLocalPortRow{
			LocalPortNum:    port,
			PortId:          &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_LOCAL, Value: []byte(strconv.Itoa(int(port)))},
			PortDescription: maybe(r, "a port"),
		}
		c := snmptest.Columns{2: snmptest.Int(7), 3: snmptest.Bytes(local.PortId.Value...)}
		if local.PortDescription != nil {
			c[4] = snmptest.Str(*local.PortDescription)
		}
		d.view.Row(lldpLocPortTable.entry.String(), strconv.Itoa(int(port)), c)
		d.lldp.LocalPorts = append(d.lldp.LocalPorts, local)
		for index := range uint32(r.IntN(3)) {
			system := &envelopev1.LldpSystem{
				ChassisId:  &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: randomMAC(r)},
				PortId:     &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("ge-0/0/1")},
				SystemName: maybe(r, "neighbor"),
			}
			at := fmt.Sprintf("%d.%d.%d", mark, port, index+1)
			c := snmptest.Columns{4: snmptest.Int(4), 5: snmptest.Bytes(system.ChassisId.Value...), 6: snmptest.Int(5), 7: snmptest.Bytes(system.PortId.Value...)}
			if r.IntN(4) == 0 { // some devices spell it out
				c[5] = snmptest.Str(net.HardwareAddr(system.ChassisId.Value).String())
			}
			if system.SystemName != nil {
				c[9] = snmptest.Str(*system.SystemName)
			}
			if r.IntN(2) == 0 {
				// The last three are kinds of bridges, and on their own they'd make no sense.
				some := func() int {
					if n := r.IntN(1 << 11); n>>3 != 0 {
						return n
					}
					return 0
				}
				supported, enabled := some(), some()
				c[11], c[12] = snmptest.Bytes(byte(supported>>3), byte(supported<<5)), snmptest.Bytes(byte(enabled>>3), byte(enabled<<5))
				system.Capabilities = &envelopev1.LldpCapabilities{}
				for bit := range 11 {
					if supported>>(10-bit)&1 == 1 {
						system.Capabilities.Supported = append(system.Capabilities.Supported, envelopev1.LldpCapability(bit+1))
					}
					if enabled>>(10-bit)&1 == 1 {
						system.Capabilities.Enabled = append(system.Capabilities.Enabled, envelopev1.LldpCapability(bit+1))
					}
				}
			}
			for n := range r.IntN(3) {
				a := &envelopev1.LldpManagementAddress{Ip: []byte{192, 0, 2, byte(10*n + r.IntN(10))}, IfIndex: maybe(r, r.Uint32N(5000))}
				c := snmptest.Columns{3: snmptest.Int(1), 4: snmptest.Int(77)}
				if a.IfIndex != nil {
					c = snmptest.Columns{3: snmptest.Int(2), 4: snmptest.Int(int64(*a.IfIndex))}
				}
				d.view.Row(lldpRemManAddrTable.entry.String(), fmt.Sprintf("%s.1.4.%s", at, dotted(a.Ip)), c)
				system.ManagementAddresses = append(system.ManagementAddresses, a)
			}
			d.view.Row(lldpRemTable.entry.String(), at, c)
			d.lldp.Neighbors = append(d.lldp.Neighbors, &envelopev1.LldpNeighborRow{LocalPortNum: port, RemoteIndex: index + 1, System: system})
		}
	}
}

// harmless makes an agent difficult in ways that shouldn't cost any rows.
func harmless(r *rand.Rand) []snmptest.Fault {
	var all []snmptest.Fault
	if r.IntN(3) == 0 {
		all = append(all, snmptest.AtMost(1+r.IntN(30)))
	}
	if r.IntN(3) == 0 {
		all = append(all, snmptest.Lossy(2+r.IntN(10)))
	}
	switch r.IntN(4) {
	case 0:
		all = append(all, snmptest.SilentOver(1+r.IntN(30)))
	case 1:
		all = append(all, snmptest.TooBigOver(1+r.IntN(30)))
	}
	if r.IntN(3) == 0 {
		all = append(all, snmptest.Slow(time.Duration(r.IntN(1900))*time.Millisecond))
	}
	return all
}

// Whatever a device has comes out as it is, whichever tables it keeps it in, and however
// slowly or badly it answers.
func TestPropertyRowsSurvive(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 12) {
		synctest.Test(t, func(t *testing.T) {
			r := randomFor(seed)
			d := makeUp(r)
			a := snmptest.New(t, snmptest.Options{
				Community: testCommunity, Contexts: map[string]*snmptest.View{"": d.view}, MaxMessage: 484 + r.IntN(1000),
			})
			faults := harmless(r)
			a.SetFaults(faults...)
			device := testDevice()
			device.MaxRepetitions = 1 + r.IntN(50)
			s := open(t, device, a)
			// How one went can decide what the next one asks for, so the order comes from the seed as well.
			type run struct {
				m    envelopev1.Method
				want proto.Message
			}
			runs := []run{
				{envelopev1.Method_METHOD_SNMP_INTERFACES, d.interfaces},
				{envelopev1.Method_METHOD_SNMP_FDB, d.fdb},
				{envelopev1.Method_METHOD_SNMP_NEIGHBORS, d.neighbors},
				{envelopev1.Method_METHOD_SNMP_LLDP, d.lldp},
				{envelopev1.Method_METHOD_SNMP_SYSTEM, d.system},
			}
			r.Shuffle(len(runs), func(i, j int) { runs[i], runs[j] = runs[j], runs[i] })
			for _, x := range runs {
				m, want := x.m, x.want
				s.limits.tried = true
				chunk, _ := s.read(t.Context(), m, standard{}, place{})
				// LLDP-MED only gets a little time. If that isn't enough for a difficult device, the reading says so.
				errs := slices.DeleteFunc(slices.Clone(chunk.Header.Errors), func(e *envelopev1.SnapshotError) bool {
					return len(faults) > 0 && e.GetSubject() == lldpXMedRemInventoryTable.name
				})
				if len(errs) > 0 || !chunk.Header.Complete {
					t.Errorf("seed %d: %v: complete is %v, with %v", seed, m, chunk.Header.Complete, errs)
				}
				var got proto.Message
				switch rows := chunk.Rows.(type) {
				case *envelopev1.SnapshotChunk_SnmpInterfaces:
					got = rows.SnmpInterfaces
					want = extrasOf(d.interfaces, rows.SnmpInterfaces, len(faults) == 0)
				case *envelopev1.SnapshotChunk_SnmpSystem:
					got = rows.SnmpSystem
					if len(faults) > 0 && len(rows.SnmpSystem.Units) == 0 { // it's all of them or none
						want = &envelopev1.SnmpSystemRows{SysName: d.system.SysName}
					}
				case *envelopev1.SnapshotChunk_SnmpFdb:
					got = rows.SnmpFdb
				case *envelopev1.SnapshotChunk_SnmpNeighbors:
					got = rows.SnmpNeighbors
				case *envelopev1.SnapshotChunk_SnmpLldp:
					got = rows.SnmpLldp
				}
				options := []cmp.Option{
					protocmp.Transform(), protocmp.SortRepeated(func(a, b *envelopev1.FdbRow) bool { return a.String() < b.String() }),
					protocmp.SortRepeated(func(a, b *envelopev1.RouterNeighborRow) bool { return a.String() < b.String() }),
				}
				if diff := cmp.Diff(want, got, options...); diff != "" {
					t.Errorf("seed %d: %v (-want +got):\n%s", seed, m, diff)
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}

// extrasOf returns what's expected of the interfaces of a device, some of which may be missing if it's a
// difficult one: when ports last changed, together with the clock, and any of the duplex modes.
func extrasOf(all, got *envelopev1.SnmpInterfacesRows, easy bool) *envelopev1.SnmpInterfacesRows {
	want := proto.CloneOf(all)
	want.UpTimeReadAfter = got.UpTimeReadAfter
	for i, row := range want.Interfaces {
		if !easy && got.UpTime == nil {
			want.UpTime, row.LastChange = nil, nil
		}
		if !easy && i < len(got.Interfaces) && got.Interfaces[i].Duplex == nil {
			row.Duplex = nil
		}
	}
	return want
}

// A device that talks nonsense can't break anything: a run ends, and what it reports keeps to
// the contract.
func TestPropertyNonsense(t *testing.T) {
	t.Parallel()
	tables := []table{
		system, ifTable, ifXTable, dot3StatsTable, entPhysicalTree, ifStackTable, dot3adAggPortTable, dot1dBasePortTable, dot1dTpFdbTable, dot1qTpFdbTable,
		dot1qVlanCurrentTable, dot1qVlanStaticTable, dot1qPortVlanTable, atTable, ipNetToMediaTable, ipNetToPhysicalTable,
		ipv6NetToMediaTable, cInetNetToMediaTable, ipAddrTable, ipAddressTable, ipv6AddrTable, cIpAddressTable,
		lldpLocPortTable, lldpRemTable, lldpRemManAddrTable, cdpInterfaceTable, cdpCacheTable,
		vtpVersion, vtpVlanTable, vlanTrunkPortTable, vmMembershipTable, vmVoiceVlanTable, pagpEtherChannelTable, clagAggPortListTable,
		extremeVlanIfTable, extremeVlanOpaqueTable, extremePortLoadshare2Table, extremeFdbMacFdbTable, extremeMlagPeerTable, extremeMlagPortTable,
		dot1dStp, dot1dStpPortTable, ieee8021MstpTable, ieee8021MstpPortTable, stpxPVSTVlanTable, extremeStpDomainTable, extremeStpPortTable, extremeStpVlanPortTable,
	}
	for seed := range seeds(t, 24) {
		synctest.Test(t, func(t *testing.T) {
			r := randomFor(seed)
			d := makeUp(r)
			var names []string
			for range r.IntN(400) {
				from := tables[r.IntN(len(tables))]
				var index []string
				lengths := []int{0, 1, 2, 3, 5, 6, 7, 8, 17, 18, 21}
				for range lengths[r.IntN(len(lengths))] {
					index = append(index, strconv.Itoa([]int{0, 1, 2, 4, 6, 16, 30, 255, 256, 70000}[r.IntN(10)]))
				}
				name := strings.TrimSuffix(fmt.Sprintf("%v.%d.%s", from.entry, r.IntN(22), strings.Join(index, ".")), ".")
				names = append(names, name)
				d.view.Set(name, nonsense(r))
			}
			for range r.IntN(4) {
				if len(names) > 1 {
					d.view.Jump(names[r.IntN(len(names))], names[r.IntN(len(names))])
				}
			}
			a := testAgent(t, map[string]*snmptest.View{"": d.view})
			faults := harmless(r)
			switch r.IntN(6) {
			case 0:
				faults = append(faults, snmptest.SilentAfter(r.IntN(100)))
			case 1:
				faults = append(faults, snmptest.SilentUnder(tables[r.IntN(len(tables))].entry.String()))
			case 2:
				faults = append(faults, snmptest.ErrorUnder(tables[r.IntN(len(tables))].entry.String(), 1+r.IntN(18)))
			}
			a.SetFaults(faults...)
			s := open(t, testDevice(), a)
			for m := range collectors {
				for _, p := range profiles {
					s.limits.forget()
					s.limits.tried = true
					started := time.Now()
					_ = s.collect(t.Context(), m, p, func(chunk *envelopev1.SnapshotChunk) { checkContract(t, seed, chunk) })
					if took := time.Since(started); took > 6*time.Hour {
						t.Errorf("seed %d: %v took %v", seed, m, took)
					}
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}

func nonsense(r *rand.Rand) snmptest.Value {
	b := make([]byte, []int{0, 1, 4, 5, 6, 6, 6, 8, 16, 17, 40}[r.IntN(11)])
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	switch r.IntN(8) {
	case 0:
		return snmptest.Bytes(b...)
	case 1:
		return snmptest.Int(int64(r.IntN(9) - 1))
	case 2:
		return snmptest.Int(int64(int32(r.Uint32())))
	case 3:
		return snmptest.Gauge(r.Uint32())
	case 4:
		return snmptest.OID([]string{"0.0", "1.3.6.1.4.1", "1.3.6.1.2.1.4.32.1.5.3.1.4.192.0.2.0.99", "1.3.6.1.2.1.4.32.1.5.3.1.4.192.0.2.0.24"}[r.IntN(4)])
	case 5:
		return snmptest.IP("255.0.255.0")
	case 6:
		return snmptest.Ticks(r.Uint32())
	}
	return snmptest.Str("text with \xff and \x00 in it\x00\x00")
}

// checkContract checks what the contract says about every message.
func checkContract(t *testing.T, seed uint64, chunk *envelopev1.SnapshotChunk) {
	t.Helper()
	if _, err := proto.Marshal(chunk); err != nil {
		t.Errorf("seed %d: %v", seed, err)
	}
	h := chunk.Header
	// The first error says why it isn't complete. Without the tables that place hosts on ports, a list
	// of interfaces never is.
	essential := []string{ifStackTable.name, dot3adAggPortTable.name, dot1dBasePortTable.name, pagpEtherChannelTable.name, clagAggPortListTable.name, extremePortLoadshare2Table.name}
	why := func(e *envelopev1.SnapshotError) bool {
		switch {
		case !rules.Unread(e):
			return false
		case e.Subject == nil:
			return true
		case h.Method == neighbors:
			return e.GetSubject() != ipNetToPhysicalTable.name // it can be about the states
		}
		return h.Method != interfaces || slices.Contains(essential, e.GetSubject())
	}
	if h.Complete && slices.ContainsFunc(h.Errors, why) || !h.Complete && (len(h.Errors) == 0 || !rules.Unread(h.Errors[0])) {
		t.Errorf("seed %d: %v: complete is %v, with %v", seed, h.Method, h.Complete, h.Errors)
	}
	m := chunk.ProtoReflect()
	rows := m.WhichOneof(m.Descriptor().Oneofs().ByName("rows"))
	if rows == nil || int32(rows.Number()) != 100+int32(h.Method) {
		t.Fatalf("seed %d: %v has rows %v", seed, h.Method, rows)
	}
	checkMessage(t, seed, m.Get(rows).Message())
}

func checkMessage(t *testing.T, seed uint64, m protoreflect.Message) {
	t.Helper()
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		check := func(v protoreflect.Value) {
			switch f.Kind() {
			case protoreflect.MessageKind:
				checkMessage(t, seed, v.Message())
			case protoreflect.EnumKind:
				if v.Enum() == 0 || f.Enum().Values().ByNumber(v.Enum()) == nil {
					t.Errorf("seed %d: %s is %d", seed, f.FullName(), v.Enum())
				}
			case protoreflect.StringKind:
				if s := v.String(); !utf8.ValidString(s) || strings.Contains(s, "\x00") {
					t.Errorf("seed %d: %s is %q", seed, f.FullName(), s)
				}
			case protoreflect.BytesKind:
				n, name := len(v.Bytes()), string(f.Name())
				isIP := name == "ip" || strings.HasSuffix(name, "_ips") || name == "ips"
				if name == "mac" && n != 6 || isIP && n != 4 && n != 16 || n == 0 {
					t.Errorf("seed %d: %s is %d bytes long", seed, f.FullName(), n)
				}
			}
		}
		if !f.IsList() {
			check(v)
			return true
		}
		for i := range v.List().Len() {
			check(v.List().Get(i))
		}
		return true
	})
	for _, required := range []string{"system", "chassis_id"} {
		if f := m.Descriptor().Fields().ByName(protoreflect.Name(required)); f != nil && !m.Has(f) {
			t.Errorf("seed %d: %s has no %s", seed, m.Descriptor().Name(), required)
		}
	}
}
