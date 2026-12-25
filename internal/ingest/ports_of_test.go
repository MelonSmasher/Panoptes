package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// Some switches say no MAC address of any port. Then the one of their bridge says which one it is, or that of the interface
// that they're managed on.
func TestWhatIsLeftWithoutPortMACs(t *testing.T) {
	t.Parallel()
	port, base, cpu := []byte{0, 0, 0x5e, 0, 0x10, 1}, []byte{0, 0, 0x5e, 0, 0x10, 2}, []byte{0, 0, 0x5e, 0, 0x10, 3}
	for name, test := range map[string]struct{ port, base, cpu, want []byte }{
		"it says those of its ports": {port, base, cpu, port},
		"only its bridge has one":    {nil, base, cpu, base},
		"only an interface has":      {nil, nil, cpu, cpu},
		"it says none":               {},
	} {
		got := portsOf(topology.ReadPorts(&envelopev1.SnmpInterfacesRows{BaseMac: test.base, Interfaces: []*envelopev1.InterfaceRow{
			{IfIndex: 1, IfName: proto.String("0/1"), IfType: proto.Uint32(6), Mac: test.port}, {IfIndex: 2, IfName: proto.String("cpu"), IfType: proto.Uint32(53), Mac: test.cpu},
		}}))
		var is []byte
		if len(got) == 1 {
			is = got[0][:]
		}
		if len(got) > 1 || string(is) != string(test.want) && (len(test.want) > 0 || len(is) > 0 && !got[0].IsZero()) {
			t.Errorf("%s: %v, want %x", name, got, test.want)
		}
	}
}

func TestSerialNumbersThatSayNothing(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"SN1": "SN1", " FOC1234X0AB ": "FOC1234X0AB", "000000000000": "", "FFFFFFFF": "", "00-00-00": "", "Default string": "", "To be filled by O.E.M.": "", "Not Applicable": "", "": "",
	} {
		if got := meaning(text); got != want {
			t.Errorf("%q means %q, want %q", text, got, want)
		}
	}
}
