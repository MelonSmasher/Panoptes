package snmp

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// nxosVersion is whether a device is a Nexus with NX-OS, and which version it has: 7, 3, 4 and the train N for 7.3(4)N1(1).
// The numbers are missing if it doesn't say, or not in a way that's known here.
type nxosVersion struct {
	is      bool
	numbers []int
	train   string // N is for Nexus 5000 and 6000, D for 7000, and I, U, A and F for older versions of 3000 and 9000
	said    string
}

var (
	// Others have NX-OS too: MDS has no VLANs, and nobody has tried the fabric interconnects of UCS or a Nexus 1000V. What's
	// between the brackets is from recordings and from Cisco's own examples: n7000, Nexus9000 C0000X-Y2 and nxos.9.3.2.bin.
	isNexus      = regexp.MustCompile(`(?i)^Cisco NX-OS\(tm\) (?:n[35679]\d{3}|Nexus ?\d{4}|nxos)\b`)
	nxosVersions = regexp.MustCompile(`\bVersion ((\d{1,3})\.(\d{1,3})\((\d{1,3})[a-z]*\)([A-Z]*)[0-9A-Za-z().]*)`)
)

// nxosVersionOf reads the version from what a device says about itself.
func nxosVersionOf(enterprise uint32, descr string) *nxosVersion {
	if enterprise != penCisco || !isNexus.MatchString(descr) {
		return &nxosVersion{}
	}
	v := &nxosVersion{is: true}
	if m := nxosVersions.FindStringSubmatch(descr); m != nil {
		v.said, v.train = m[1], m[5]
		for _, n := range m[2:5] {
			i, _ := strconv.Atoi(n) // at most three digits
			v.numbers = append(v.numbers, i)
		}
	}
	return v
}

// The versions of NX-OS with bugs in what reading each VLAN asks for. They're about the load on the switch's SNMP process,
// and end in it hanging or crashing. Some of them only happen "under heavy polling", and this isn't much. Still, whoever
// has such a version gets the reading from before, until it's updated or somebody says to do it anyway. See Careful.
//
// A version counts from the first one of its line that has all of these mended. Cisco's bug search needs a login. So what's
// marked "Cisco" was seen in its own release notes, and "copy" only in a public copy of its bug list, findbugzero.com.
//
//   - CSCvj24868, "MTS buffers' leak while constantly polling objects in BRIDGE-MIB". Then the SNMP process crashes.
//     Cisco: mended in 7.3(4)N1(1), 7.3(5)D1(1) and 8.2(5). Copy: seen with 7.3(2)N1(1), and mended in 9.2(1).
//   - CSCui46891, "mts recv_q SNMP Response SAP - stp+dot1dBridge+qBridge". Cisco: mended in 8.2(5). Copy: and in 5.2(10),
//     6.1(5) and 6.2(6), 5.2(1)N1(8) and 7.0(1)N1(1).
//   - CSCvu31150, "snmpd hangs and/or crashes after continuous SNMP polling", on Nexus 9000 and 3000. Only starting the
//     switch anew helps. Copy: seen with 9.3(2), and mended in 9.3(5).
//   - CSCue56335, snmpd crashes when vlanTrunkPortVlansXmitJoined is read. Nobody asks for that, but it's in a table that's
//     read here, and a GETBULK can go on into it. Copy: mended in 5.2(10), 6.1(4a), 6.2(2), 7.0(6)N1(1) and 7.1(1)N1(1).
//   - CSCtw72949 and CSCtr65682: much CPU, and a memory leak, when BRIDGE-MIB is read. Copy: mended in 5.2(4), 6.1(1), 6.2(2),
//     5.2(1)N1(4) and 5.0(3)N2(2).
//   - CSCuq49866: reading CISCO-VTP-MIB over SNMPv3 times out. Copy: mended in 6.2(10).
//   - CSCuw57140: vtpVlanTable has only VLAN 1, with a wrong number. Copy: mended in 7.0(3)I2(2).
//
// The release notes:
//
//	https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5500/sw/release/notes/7x/Nexus5500_Release_Notes_7x.html
//	https://www.cisco.com/c/en/us/td/docs/switches/datacenter/sw/7_x/nx-os/release/notes/7x_nx-os_release_note.html
//	https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus7000/sw/release/notes/cisco_nexus7000_release_notes_8x.html
//
// CSCwd53084 isn't here, because it crashes nothing: after weeks, 9.3(5) to 9.3(10) and some of 10.1 to 10.3 answer as if a
// table were empty. Cisco doesn't say which ones. So a VLAN that had devices has to show one, or its table isn't believed at
// first, and if none of them does, nothing is read. And with CSCwm47657, 9.3(13), 10.2(6) and 10.3(4a) say nothing at all about a
// context that doesn't exist.
const (
	bugsOf5000 = "CSCvj24868, CSCue56335"
	bugsOf7000 = "CSCvj24868, CSCui46891"
	bugsOf9000 = "CSCvu31150, CSCvj24868"
)

// trouble says why a version isn't asked for the table of each VLAN, or nothing if it is.
func (v *nxosVersion) trouble() string {
	before := func(numbers ...int) bool { return slices.Compare(v.numbers, numbers) < 0 }
	bugs, mended := "", ""
	switch {
	case v.numbers == nil:
	case v.train == "N":
		if !before(7, 3, 4) {
			return ""
		}
		bugs, mended = bugsOf5000, "7.3(4)N1(1)"
	case v.train == "D":
		if !before(7, 3, 5) {
			return ""
		}
		bugs, mended = bugsOf7000, "7.3(5)D1(1) or 8.2(5)"
	case !before(9): // whatever comes after the numbers, such as 9.2(1)I9(1)
		if !before(9, 3, 5) {
			return ""
		}
		bugs, mended = bugsOf9000, "9.3(5)"
	case slices.Contains([]string{"I", "IX", "U", "A", "F"}, v.train):
		bugs, mended = bugsOf9000, "9.3(5)"
	case v.train != "":
	case before(8, 2, 5):
		bugs, mended = bugsOf7000, "8.2(5)"
	case before(8, 3):
		return ""
	}
	switch {
	case bugs != "":
		return fmt.Sprintf("version %s of NX-OS has bugs that can crash its SNMP process when the devices of each VLAN are read (%s); update the switch to %s or newer to see more than those of VLAN 1", v.said, bugs, mended)
	case v.said == "":
		return "some versions of NX-OS have bugs that can crash their SNMP process when the devices of each VLAN are read, and the switch doesn't say which version it has; only those of VLAN 1 are read"
	}
	// Such as 8.3 and 8.4: Cisco's notes don't say whether these have CSCvj24868.
	return fmt.Sprintf("some versions of NX-OS have bugs that can crash their SNMP process when the devices of each VLAN are read, and it isn't known whether %s is one; only those of VLAN 1 are read", v.said)
}

// pace is how long to wait between two questions about VLANs. The bugs above need "multiple requests per second", and the
// one with the largest leak was reported for Nexus 5000 and 6000. So these get less than one, and so does every version that's only
// asked because somebody wants it.
func (v *nxosVersion) pace() time.Duration {
	if v == nil || v.slow() {
		return 1100 * time.Millisecond
	}
	return 100 * time.Millisecond
}

func (v *nxosVersion) slow() bool { return v.train == "N" || v.trouble() != "" }

// nexusAsBefore reads a Nexus by the standards only: without a context, it shows the devices of VLAN 1. why is told.
type nexusAsBefore struct {
	standard
	why string
}

// vlans says that VTP's list isn't asked for, if there's no other. Ingest keeps the VLANs that it knows because of this, and with them who's
// in them: a switch can have been read VLAN by VLAN until now.
func (p nexusAsBefore) vlans(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	vlans, ports := p.standard.vlans(r, interfaces)
	if len(vlans) == 0 {
		r.notes = append(r.notes, notAsked(vtpVlanTable, "only the devices of VLAN 1 are read"))
	}
	return vlans, ports
}

func (p nexusAsBefore) fdb(r *reading, rows *envelopev1.SnmpFdbRows) {
	p.standard.fdb(r, rows)
	if len(rows.Entries) == 0 || rows.Table != envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE { // that has the devices of all VLANs
		r.notes = append(r.notes, notAsked(vtpVlanTable, p.why))
	}
}

// byVLAN is a note about how a switch is read. Its subject isn't a forwarding table, so it isn't taken for one that's missing.
func byVLAN(more string) *envelopev1.SnapshotError {
	return &envelopev1.SnapshotError{
		Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Subject: proto.String(vtpVlanTable.name),
		Message: strings.TrimSuffix(rules.ByVLAN+more, "; "),
	}
}
