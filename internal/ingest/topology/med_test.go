package topology

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What comes over LLDP-MED is from anybody who's plugged in, so it's cleaned like the rest.
func TestReadMED(t *testing.T) {
	t.Parallel()
	read := func(m *envelopev1.LldpMed) *MED { return FromLLDP("1", &envelopev1.LldpSystem{Med: m}).MED }
	got := read(&envelopev1.LldpMed{
		DeviceClass: envelopev1.LldpMedDeviceClass_LLDP_MED_DEVICE_CLASS_ENDPOINT_3, Manufacturer: proto.String("Example\r\n\x1b[31m Phones\x00"), Model: proto.String("EX\u202e 411"),
		HardwareRevision: proto.String("1"), FirmwareRevision: proto.String("5.9.0"), SoftwareRevision: proto.String("5.9.7"), SerialNumber: proto.String("\xff1"), AssetId: proto.String(strings.Repeat("é", 500)),
		PowerRequired: proto.Uint32(6400),
	})
	if want := (MED{3, "Example [31m Phones", "EX 411", "1", "5.9.0", "5.9.7", "\uFFFD1", strings.Repeat("é", 32), 6400}); got == nil || *got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	for name, m := range map[string]*envelopev1.LldpMed{
		"none": nil, "an empty one": {}, "only blanks": {Model: proto.String(" \x00")},
		"a class that says nothing": {DeviceClass: envelopev1.LldpMedDeviceClass_LLDP_MED_DEVICE_CLASS_NOT_DEFINED}, "a class of later on": {DeviceClass: 9},
	} {
		if got := read(m); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The example that every lane goes by: a telephone that goes by its IP address.
	rows := example(t, "snmp_lldp.json").GetSnmpLldp().GetNeighbors()
	n := FromLLDP("24", rows[len(rows)-1].System)
	if !n.MAC.IsZero() || n.PortMAC().String() != "02:00:5e:00:00:20" || n.MED == nil || n.MED.Model != "EX 411" {
		t.Errorf("the example is %+v with %+v", n, n.MED)
	}
}

// A port's address only says who somebody is if it's a single machine's.
func TestPortMAC(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]string{
		"02:00:5e:00:00:20": "02:00:5e:00:00:20", "02-00-5E-00-00-20": "02:00:5e:00:00:20", "0200.5e00.0020": "02:00:5e:00:00:20",
		"00:00:00:00:00:00": "", "ff:ff:ff:ff:ff:ff": "", "01:80:c2:00:00:0e": "", "00:00:5e:00:01:07": "", "eth0": "",
	} {
		got := ""
		if m := (&Neighbor{RemotePort: id}).PortMAC(); !m.IsZero() {
			got = m.String()
		}
		if got != want {
			t.Errorf("%s is %q, want %q", id, got, want)
		}
	}
}

// Only the whole text counts, and what says nothing isn't shown anywhere, also not at the port.
func TestReadMEDThatNobodyFilledIn(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"To Be Filled By O.E.M.", "Default string", "SYSTEM PRODUCT NAME", "null", "na", "N/A", "0", "00000000", "Not Set", "TBD", "No Asset Tag", "FFFFFFFFFFFF", " none\x00"} {
		if got := readMED(&envelopev1.LldpMed{Manufacturer: &s, Model: &s, SoftwareRevision: &s, SerialNumber: &s, AssetId: &s}); got != nil {
			t.Errorf("%q is %+v", s, got)
		}
	}
	for _, s := range []string{"OEM-42", "Asset Tag 104", "NONE-123", "100", "0000A1", "ff", "System 9"} {
		if got := readMED(&envelopev1.LldpMed{AssetId: &s}); got == nil || got.Asset != s {
			t.Errorf("%q is %+v", s, got)
		}
	}
}

// What's stored of a neighbor can be put back into a later reading of it, and then the same is read again.
func TestWhatIsStoredOfMEDIsReadAgain(t *testing.T) {
	t.Parallel()
	all := MED{Class: 3, Maker: "Example", Model: "EX 411", Hardware: "A2", Firmware: "1.1", Software: "2.2", Serial: "SN-1", Asset: "Desk 4", Power: 6490}
	for _, m := range []MED{all, {Class: 1}, {Class: 4, Model: "AP 9"}, {Serial: "SN-2"}, {Power: 3840}} {
		if got := readMED(m.Message()); got == nil || *got != m {
			t.Errorf("%+v is read as %+v", m, got)
		}
	}
}
