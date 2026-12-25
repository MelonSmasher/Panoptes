package topology

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][2]string{ // as a line, and as a text
		"core-1":                                {"core-1", "core-1"},
		"":                                      {"", ""},
		" \x00core\x1b[31m-1\x07\x7f ":          {"core[31m-1", "core[31m-1"},
		"core\u202e1-\u2066x\u2069\u200f\u061c": {"core1-x", "core1-x"},
		"co\u200bre\ufeff\u00ad-1":              {"core-1", "core-1"},
		"one\r\ntwo\rthree\u2028four\tfive":     {"one two three four five", "one\ntwo\nthree\nfour five"},
		"\xffcore":                              {"\uFFFDcore", "\uFFFDcore"},
		"Büro 東京 👩\u200d💻":                      {"Büro 東京 👩\u200d💻", "Büro 東京 👩\u200d💻"},
		strings.Repeat("ü", 600):                {strings.Repeat("ü", 512), strings.Repeat("ü", 512)},
	} {
		if got := [2]string{Line(in), Text(in)}; got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}

// Wherever a name comes from, it's clean.
func TestNamesAreClean(t *testing.T) {
	t.Parallel()
	const dirty, clean = "\u202eGi\n0/1\x1b", "Gi 0/1"
	ports := ReadPorts(&envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{{IfIndex: 1, IfName: proto.String(dirty), IfDescr: proto.String(dirty + "x"), IfAlias: proto.String(dirty)}},
		Vlans:      []*envelopev1.VlanRow{{VlanId: 30, Name: proto.String(dirty)}},
		MlagPeers:  []*envelopev1.MlagPeerRow{{Name: dirty}},
	})
	lldp := FromLLDP("1", &envelopev1.LldpSystem{
		SystemName: proto.String(dirty), PortDescription: proto.String(dirty), SystemDescription: proto.String(dirty),
		ChassisId: &envelopev1.LldpChassisId{Value: []byte("\u202eGi0/1")}, PortId: &envelopev1.LldpPortId{Value: []byte("\u202eGi0/1")},
	})
	cdp := FromCDP("1", &envelopev1.CdpSystem{DeviceId: dirty, PortId: proto.String(dirty), Platform: proto.String(dirty), Version: proto.String("2")})
	for what, got := range map[string][2]string{
		"a port": {ports.List[0].Name, clean}, "its description": {ports.List[0].Description, clean + "x"}, "its alias": {ports.List[0].Alias, clean},
		"a VLAN": {ports.VLANs[0].Name, clean}, "an MLAG peer": {ports.MLAGPeers[0].Name, clean},
		"an LLDP name": {lldp.Name, clean}, "its port's description": {lldp.RemotePortDescription, clean}, "its LLDP description": {lldp.Description, "Gi\n0/1"},
		"its chassis": {lldp.ID, "Gi0/1"}, "its port": {lldp.RemotePort, "Gi0/1"},
		"a CDP name": {cdp.Name, clean}, "its CDP port": {cdp.RemotePort, clean}, "its platform": {cdp.Description, "Gi\n0/1\n2"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s is %q, want %q", what, got[0], got[1])
		}
	}
}
