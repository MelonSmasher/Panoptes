package snmp

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Some versions of EXOS have bugs that end a process of the switch when it's asked for certain things. exosBugs has what
// isn't asked, or not in the same way, and of which versions. It's from the lists of resolved issues in Extreme's release
// notes. To add one, look for "SNMP", "MIB" and "polling" in the notes of all later versions: they say what was still broken.
//
// The notes describe what can happen, and mostly not how rarely. Other programs have asked such switches for all of this for
// years. So an entry leaves out as little as it can, and asks in another way for what people want to know.
//
// A GETBULK goes on past the end of a table. So if a table is in here, look at the one right before it, too.
var exosBugs = []exosBug{
	// "When snmpwalk is done for entity_mib (1.3.6.1.2.1.47.1.1.1.1) and if a QSFP-to-SFP adapter is present in the switch,
	// process devmgr ends unexpectedly." So there are no walks, and only the chassis and the modules in them are asked for,
	// each by its number. See exosUnits. The notes of 16.x don't have it.
	{table: entPhysicalTree, since: exosVersion{17}, fixed: exosVersion{22, 7, 2}, id: "xos0078271", notes: notes227},
	// ENTITY-MIB comes right after it, and nothing else needs it on EXOS.
	{table: ifStackTable, since: exosVersion{17}, fixed: exosVersion{22, 7, 2}, id: "xos0078271", notes: notes227},
	// "FDB process crash was seen when polling fdb.ipNetToPhysicalEnt MIB." It doesn't say with what. The MAC addresses are
	// asked for a few at a time, which is what NetDisco asks for as well, and not how sure the switch is of each.
	{table: ipNetToPhysicalTable, fixed: exosVersion{32, 7, 1}, id: "CFD-10300", notes: notes327, columns: []uint32{4}, rows: 10},
	// "VLAN process ends unexpectedly while doing SNMP polling on EXTREME-VLAN-PORT MIB." No MIB is called that. This is
	// Extreme's table of the ports of each VLAN. It's only asked for if the standard ones lack a VLAN.
	{table: extremeVlanOpaqueTable, fixed: exosVersion{16, 2, 5, 22}, id: "EXOS-23878", notes: notes162},
	{table: extremeVlanOpaqueTable, since: exosVersion{17}, fixed: exosVersion{22, 7, 2, 3}, id: "EXOS-23879", notes: notes227},
	// "EDP process crash occurs when executing extremeEdpNeighborTable table", which has the VLANs of each neighbor, and
	// "Switch restarts due to EDP process crash while polling an OID with the wrong table indices". That table isn't read. But it
	// comes right after extremeEdpTable. If that has no rows, the first question for them already goes on into the other one, and
	// nothing says beforehand whether there are any: EXTREME-EDP-MIB has no count of them, only whether each port speaks EDP. A
	// neighbor that leaves between two questions makes the index wrong as well. So these versions aren't asked for either.
	//
	// SNMP::Info, and so NetDisco, does read extremeEdpNeighborTable, on every version: hasEDP in
	// https://github.com/netdisco/snmp-info/blob/master/lib/SNMP/Info/EDP.pm
	{table: extremeEdpTable, fixed: exosVersion{32, 7, 3}, id: "CFD-12951, CFD-14139", notes: notes327, missing: edpOnly},
	{table: extremeEdpTable, since: exosVersion{33}, fixed: exosVersion{33, 4, 1}, id: "CFD-12699, CFD-14029", notes: notes334, missing: edpOnly},
	// "FDB process crash occurs when sending the SNMPGET with an invalid length."
	{table: impossible, fixed: exosVersion{32, 7, 3, 66}, id: "CFD-16241", notes: notes327},
	{table: impossible, since: exosVersion{33}, fixed: exosVersion{33, 6, 1}, id: "CFD-16077", notes: notes336},
	// Checked against notes162, notes227, notes327 and notes336 for spanning tree reads:
	// dot1dStp, extremeStpDomainTable, extremeStpPortTable and extremeStpVlanPortTable have no
	// known read-only SNMP crash bugs in those releases (only a historical 12.5.3 SNMP SET issue on dot1dStp).
}

type exosBug struct {
	table table
	// since is the first version that this is about, and fixed the first one that has it mended.
	since, fixed exosVersion
	id, notes    string
	// columns are the ones that can be asked for all the same, with this many rows at a time.
	columns []uint32
	rows    uint32
	// missing is what people don't get to see because of it. It's empty if that's nothing.
	missing string
}

// note tells people what wasn't asked, and what to do about it.
func (b *exosBug) note() *envelopev1.SnapshotError {
	return &envelopev1.SnapshotError{
		Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Subject: proto.String(b.table.name),
		Message: fmt.Sprintf(rules.NotAsked+"this version of EXOS can crash when it's asked for this (%s); update the switch to %v or newer to see %s", b.id, b.fixed, b.missing),
	}
}

const (
	notes162 = "https://documentation.extremenetworks.com/release_notes/ExtremeXOS/16.2.5-Patch1-31/downloads/ExtremeXOS_16.2.5-Patch1-31_RelNotes.pdf"
	notes227 = "https://documentation.extremenetworks.com/release_notes/ExtremeXOS/22.7.4-Patch1-1/downloads/ExtremeXOS_22.7.4-Patch1-1_RelNotes.pdf"
	notes327 = "https://documentation.extremenetworks.com/ExtremeXOS%20v32.7.4%20Release%20Notes/downloads/ExtremeXOS_32_7_4_Release_Notes.pdf"
	// 33.4.1 has CFD-14029, and says that it has all of 33.3.1, whose notes have CFD-12699.
	notes334 = "https://documentation.extremenetworks.com/ExtremeXOS%20v33.4.1-Patch1-1%20Release%20Notes/Switch_Operating_Systems/ExtremeXOS/Release_Notes/resolved_issues_in_extremexos_33_4_1.shtml"
	notes336 = "https://documentation.extremenetworks.com/ExtremeXOS%20v33.6.1%20Release%20Notes/downloads/ExtremeXOS_33_6_1_Release_Notes.pdf"
)

// edpOnly is what's missing without EDP.
const edpOnly = "neighbors that only speak EDP"

var (
	extremeSystemID         = oid.MustParse("1.3.6.1.4.1.1916.1.1.1.16.0")
	extremeStackMemberTable = mib("extremeStackMemberTable", "1.3.6.1.4.1.1916.1.33.2.1")
	// impossible stands for a question with an index that no table can have, which shows where a column ends.
	impossible = table{name: "an index that can't be"}
)

// bug returns why a table can't be asked for like any other, by what's known about the version, or nil if it can be.
func (v exosVersion) bug(t table) *exosBug {
	if v == nil {
		return nil // it isn't EXOS
	}
	i := slices.IndexFunc(exosBugs, func(b exosBug) bool {
		return b.table.name == t.name && (len(v) == 0 || !v.before(b.since) && v.before(b.fixed))
	})
	if i < 0 {
		return nil
	}
	return &exosBugs[i]
}

// mayAsk is whether a table can be asked for at all.
func (v exosVersion) mayAsk(t table) bool {
	b := v.bug(t)
	return b == nil || len(b.columns) > 0
}

// leftOut is whether a column isn't asked for, and if it is, how many rows of it at a time, or 0 for as many as the device
// can send. If people miss something without it, they're told, once in each run.
func (r *reading) leftOut(t table, column uint32) (out bool, rows uint32) {
	b := r.session.limits.exos.bug(t)
	switch {
	case t.name == extremeEdpTable.name:
		return false, 1 // readEDP has seen to it that it can be asked for
	case b == nil:
		return false, 0
	case slices.Contains(b.columns, column):
		return false, b.rows
	}
	if b.missing != "" && !slices.ContainsFunc(r.notes, func(e *envelopev1.SnapshotError) bool { return e.GetSubject() == t.name }) {
		r.notes = append(r.notes, b.note())
	}
	return true, 0
}

// exosVersion is a version such as 16.2.5.99 with patch1-21: 16, 2, 5 and 21. It's nil if it isn't EXOS, and empty if the
// switch doesn't say which one it has. Then all of the bugs count.
type exosVersion []int

func (v exosVersion) String() string {
	parts := make([]string, 0, 3)
	for _, n := range v[:min(3, len(v))] {
		parts = append(parts, strconv.Itoa(n))
	}
	if len(v) > 3 && v[3] > 0 {
		return strings.Join(parts, ".") + "-patch1-" + strconv.Itoa(v[3])
	}
	return strings.Join(parts, ".")
}

var (
	exosVersions = regexp.MustCompile(`(?i)\bversion (\d{1,4})\.(\d{1,4})\.(\d{1,4})\.\d+(?:.*?-patch\d+-(\d{1,4}))?`)
	exosModel    = regexp.MustCompile(`\(([A-Za-z0-9-]+)\) version `)
)

// exosVersionOf reads the version of an Extreme switch, or returns nil if it doesn't have EXOS.
func exosVersionOf(enterprise uint32, descr string) exosVersion {
	if enterprise != penExtreme || !isExtremeEXOS.MatchString(descr) {
		return nil
	}
	m := exosVersions.FindStringSubmatch(descr)
	if m == nil {
		return exosVersion{}
	}
	v := make(exosVersion, 4)
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1]) // there needn't be a patch
	}
	return v
}

// knowEXOS has all bugs count for a switch that's read as one with EXOS, until it has said which version it has.
func (l *limits) knowEXOS(p profile) {
	if _, is := p.(extremeEXOS); is && l.exos == nil {
		l.exos = exosVersion{}
	}
}

// before is whether a version is older than another.
func (v exosVersion) before(other exosVersion) bool { return slices.Compare(v, other) < 0 }

// exosUnits finds out what a switch is made of without walking ENTITY-MIB. The first entry of a switch is its chassis, and
// the next two are its only slot and the module in there. After that come the ports, and what's plugged into them. In a
// stack, extremeStackMemberTable has the number of each member's first entry.
//
// down is whether a member isn't there, and ok whether this is all of them: a stack that doesn't list its members isn't one switch.
func (r *reading) exosUnits(descr string) (units []*envelopev1.PhysicalUnitRow, down, ok bool) {
	const isStack, isChassis, isModule = envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK, envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, envelopev1.PhysicalClass_PHYSICAL_CLASS_MODULE
	stack := strings.Contains(descr, "(Stack)")
	var first []uint32
	if stack {
		r.each(extremeStackMemberTable, 5, func(_ oid.OID, v value) bool {
			i, isNumber := v.uint32()
			if isNumber && i == 0 {
				down = true // it has no entry then
			} else if isNumber && !slices.Contains(first, i) && len(first) < maxChassis {
				first = append(first, i)
			}
			return isNumber
		})
	}
	if stack && len(first) == 0 {
		return nil, down, false
	}
	if len(first) == 0 {
		first = []uint32{1}
	}
	serial := false
	for _, i := range first {
		at := func(n uint32) oid.OID { return entPhysicalTree.entry.Append(5, i+n) }
		there := false
		for n, v := range r.several(at(0), at(1), at(2)) {
			class, isClass := enum(v, envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK)
			if !isClass || class != isStack && class != isChassis && class != isModule {
				continue
			}
			u := r.unit(i+uint32(n), class) //nolint:gosec // one of three
			if u.SerialNumber == nil && (class != isChassis || stack && u.Model == nil) {
				continue
			}
			there = true
			if class == isModule {
				u.ContainedIn = &i
			}
			units, serial = append(units, u), serial || u.SerialNumber != nil
		}
		down = down || stack && !there // it's listed, and hasn't said anything about itself yet
	}
	if serial || stack || r.over() {
		return units, down, true // what follows is only about one switch
	}
	id, _ := r.several(extremeSystemID)[0].text()
	fields := strings.Fields(id) // the part number, and the serial number
	if len(fields) == 0 {
		return units, false, true
	}
	u := &envelopev1.PhysicalUnitRow{Index: 1, Class: isChassis, SerialNumber: proto.String(fields[len(fields)-1])}
	if len(fields) == 2 {
		u.Model = &fields[0]
	}
	if m := exosModel.FindStringSubmatch(descr); m != nil {
		u.Description = &m[1]
	}
	return []*envelopev1.PhysicalUnitRow{u}, false, true
}
