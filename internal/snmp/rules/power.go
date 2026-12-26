package rules

import (
	"cmp"
	"maps"
	"math"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Physical is whether an interface is a port that a cable goes into, and not a VLAN, a LAG or the like.
func Physical(row *envelopev1.InterfaceRow) bool {
	switch row.GetIfType() {
	case 6, 62, 69, 117: // the last three are Ethernet of 100 Mbit/s and 1 Gbit/s, by names that are no longer used
		return true
	}
	return false
}

// PowerPorts returns what's known about the power of each interface, by its number.
//
// POWER-ETHERNET-MIB lists ports by a group and a number, and leaves it to the maker what those are (RFC 3621, section 4). So
// each of the known ways is tried on the device itself. One is only right if it finds a port for every row, and another one for
// each. If there's none, or if two of them find different ports, nobody is told anything: power that's shown at the wrong port is
// worse than none.
func PowerPorts(rows []*envelopev1.PowerPortRow, interfaces []*envelopev1.InterfaceRow) map[uint32]*envelopev1.PowerPortRow {
	out := map[uint32]*envelopev1.PowerPortRow{}
	numbered := map[numbers]*envelopev1.PowerPortRow{}
	merge := func(into *envelopev1.PowerPortRow, row *envelopev1.PowerPortRow) *envelopev1.PowerPortRow {
		if into == nil {
			return proto.CloneOf(row)
		}
		proto.Merge(into, row)
		return into
	}
	for _, row := range rows {
		if row.GetIfIndex() == 0 {
			k := numbers{row.GetGroup(), row.GetPort()}
			numbered[k] = merge(numbered[k], row)
		}
	}
	known, down := map[uint32]bool{}, map[uint32]bool{}
	for _, i := range interfaces {
		known[i.GetIfIndex()], down[i.GetIfIndex()] = Physical(i), isDown(i)
	}
	ports := whichPorts(numbered, interfaces)
	giving, idle := 0, 0
	for k, i := range ports {
		if numbered[k].GetState() == envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING {
			if giving++; down[i] {
				idle++
			}
		}
	}
	if idle*2 > giving { // whoever gets power is mostly connected, too
		ports = nil
	}
	for k, i := range ports {
		out[i] = numbered[k]
		out[i].IfIndex = i
	}
	for _, row := range rows {
		if i := row.GetIfIndex(); known[i] {
			out[i] = merge(out[i], row)
		}
	}
	return out
}

// isDown is whether nothing is connected to a port, as far as it says so.
func isDown(i *envelopev1.InterfaceRow) bool {
	switch i.GetOperStatus() {
	case envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_NOT_PRESENT,
		envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_LOWER_LAYER_DOWN:
		return true
	}
	return false
}

// numbers are what a row of the table goes by: its group and its port.
type numbers struct{ group, port uint32 }

func whichPorts(rows map[numbers]*envelopev1.PowerPortRow, interfaces []*envelopev1.InterfaceRow) map[numbers]uint32 {
	var found map[numbers]uint32
	ways := 0
	for n, way := range []func([]*envelopev1.InterfaceRow, map[numbers]*envelopev1.PowerPortRow) map[numbers]uint32{byIndex, byName, byJunosName, byChassis} {
		ports := way(interfaces, rows)
		one, fits := make(map[numbers]uint32, len(rows)), true
		taken := map[uint32]bool{}
		for k := range rows {
			i := ports[k]
			fits = fits && i != 0 && !taken[i]
			one[k], taken[i] = i, true
		}
		if fits {
			ways |= 1 << n
		}
		switch {
		case !fits:
		case found == nil:
			found = one
		case !maps.Equal(found, one):
			return nil
		}
	}
	if ways == 1 && countsWithin(rows) {
		return nil
	}
	return found
}

// countsWithin is whether the only group isn't the first one, and its ports are numbered from 1. Then they're most likely those of one module
// among several, and their numbers are those of other interfaces only by chance.
func countsWithin(rows map[numbers]*envelopev1.PowerPortRow) bool {
	first, group, groups := uint32(math.MaxUint32), uint32(0), map[uint32]bool{}
	for k := range rows {
		first, group, groups[k.group] = min(first, k.port), k.group, true
	}
	return len(groups) == 1 && group != 1 && first == 1
}

// byIndex is for those whose number is the interface's own.
func byIndex(interfaces []*envelopev1.InterfaceRow, rows map[numbers]*envelopev1.PowerPortRow) map[numbers]uint32 {
	is := map[uint32]bool{}
	for _, i := range interfaces {
		is[i.GetIfIndex()] = Physical(i)
	}
	out := map[numbers]uint32{}
	for k := range rows {
		if is[k.port] {
			out[k] = k.port
		}
	}
	return out
}

// twoOfThem stands for the interface if two have the same name.
const twoOfThem = math.MaxUint32

// byName is for those that go by the first and the last number of its name: 2/0/14, 2:14 and 2/14 are all port 14 of group 2, and
// so is 14 or 0/14 of group 1.
//
// A switch can have two ports for which that's the same, such as Gi1/0/1 and Te1/0/1. Then it's the kind of port that has all
// of the group's numbers. If there are several of those, or none, it's the one in the first slot.
func byName(interfaces []*envelopev1.InterfaceRow, rows map[numbers]*envelopev1.PowerPortRow) map[numbers]uint32 {
	type kind struct {
		group, first, slot uint32
		letters            string
	}
	kinds := map[kind]map[uint32]uint32{} // the interface, by the number of the port
	for _, i := range interfaces {
		letters, n := portName(i)
		if !Physical(i) || len(n) == 0 || len(n) > 3 || notPowered(letters) || isJunos(letters) {
			continue
		}
		k := kind{group: 1, letters: letters}
		if len(n) > 1 {
			k.group, k.first = max(n[0], 1), n[0]
		}
		if len(n) > 2 {
			k.slot = n[1]
		}
		if kinds[k] == nil {
			kinds[k] = map[uint32]uint32{}
		}
		if port := n[len(n)-1]; kinds[k][port] == 0 {
			kinds[k][port] = i.GetIfIndex()
		} else {
			kinds[k][port] = twoOfThem
		}
	}
	wanted := map[uint32][]uint32{} // the ports of each group
	for k := range rows {
		wanted[k.group] = append(wanted[k.group], k.port)
	}
	complete := map[uint32]bool{} // the groups for which one kind has all of them
	hasAll := func(k kind) bool {
		for _, port := range wanted[k.group] {
			if i := kinds[k][port]; i == 0 || i == twoOfThem {
				return false
			}
		}
		return true
	}
	for k := range kinds {
		complete[k.group] = complete[k.group] || hasAll(k)
	}
	type found struct {
		slot, index uint32
		twice       bool
	}
	best := map[numbers]found{}
	for k, ports := range kinds {
		if complete[k.group] && !hasAll(k) {
			continue
		}
		for port, index := range ports {
			at := numbers{k.group, port}
			b, known := best[at]
			switch {
			case !known || k.slot < b.slot:
				best[at] = found{slot: k.slot, index: index, twice: index == twoOfThem}
			case k.slot == b.slot:
				b.twice = true
				best[at] = b
			}
		}
	}
	out := map[numbers]uint32{}
	for at, b := range best {
		if !b.twice {
			out[at] = b.index
		}
	}
	return out
}

// byJunosName is for Junos, which counts from 0 in its names, as in ge-0/0/13, and from 1 in the table.
func byJunosName(interfaces []*envelopev1.InterfaceRow, _ map[numbers]*envelopev1.PowerPortRow) map[numbers]uint32 {
	return unlessTwice(interfaces, func(letters string, n []uint32) (numbers, bool) {
		if !isJunos(letters) || len(n) != 3 || n[1] != 0 {
			return numbers{}, false
		}
		return numbers{n[0] + 1, n[2] + 1}, true
	})
}

// byChassis is for Alcatel's switches, where a port is named by its chassis, its slot and its number, and the first two are a
// single number in the table: 2/1/14 is port 14 of group 1001. There are no letters in its name.
func byChassis(interfaces []*envelopev1.InterfaceRow, _ map[numbers]*envelopev1.PowerPortRow) map[numbers]uint32 {
	return unlessTwice(interfaces, func(letters string, n []uint32) (numbers, bool) {
		if letters != "" || len(n) != 3 || n[0] == 0 || n[0] > 1000 {
			return numbers{}, false
		}
		return numbers{(n[0]-1)*1000 + n[1], n[2]}, true
	})
}

// unlessTwice leaves out the numbers that two ports would have.
func unlessTwice(interfaces []*envelopev1.InterfaceRow, which func(letters string, n []uint32) (numbers, bool)) map[numbers]uint32 {
	out := map[numbers]uint32{}
	for _, i := range interfaces {
		k, ok := which(portName(i))
		if !ok || !Physical(i) {
			continue
		}
		if _, twice := out[k]; twice {
			out[k] = 0
		} else {
			out[k] = i.GetIfIndex()
		}
	}
	return out
}

// isJunos is whether a name is one of Junos', by its letters: a kind of Ethernet, and a dash.
func isJunos(letters string) bool {
	switch letters {
	case "ge-", "mge-", "xe-", "et-", "fe-":
		return true
	}
	return false
}

// notPowered is whether a port only leads to something inside the switch, or is there to manage it.
func notPowered(letters string) bool {
	return letters == "ap" || strings.HasPrefix(letters, "appgig") || strings.HasPrefix(letters, "mgmt") || strings.HasPrefix(letters, "management")
}

// portName takes a port's name apart: the letters that it begins with, in lower case, and its numbers. There are none if it isn't
// a name like that.
func portName(i *envelopev1.InterfaceRow) (letters string, n []uint32) {
	name := strings.ToLower(strings.TrimSpace(cmp.Or(i.GetIfName(), i.GetIfDescr())))
	first := strings.IndexAny(name, "0123456789")
	if first < 0 {
		return name, nil
	}
	letters = strings.TrimSpace(name[:first])
	for part := range strings.FieldsFuncSeq(name[first:], func(r rune) bool { return r == '/' || r == ':' }) {
		v, err := strconv.ParseUint(part, 10, 16)
		if err != nil {
			return letters, nil
		}
		n = append(n, uint32(v))
	}
	return letters, n
}
