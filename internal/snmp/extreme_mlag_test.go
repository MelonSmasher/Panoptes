package snmp

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// By its MIB, the index of an MLAG peer is its name, with the length in front. SNMP::Info also takes one without it.
// A name starts with a letter and has 32 characters at most, so the two can't be mixed up.
func TestExtremeMLAGPeerNames(t *testing.T) {
	t.Parallel()
	for index, want := range map[string]string{
		"4.108.101.102.116":     `name="left" ip=192.0.2.130`,
		"108.101.102.116":       `name="left" ip=192.0.2.130`,
		"1.108":                 `name="l" ip=192.0.2.130`,
		"108":                   `name="l" ip=192.0.2.130`,
		"9.108":                 "",
		"5.108.101.102.116":     "",
		"108.101.0.116":         "",
		"108.300":               "",
		"108.101.102.116.45.50": `name="left-2" ip=192.0.2.130`,
	} {
		t.Run(index, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				v.Row(extremeMlagPeerTable.entry.String(), index, columns{7: snmptest.Bytes(192, 0, 2, 130)})
				d := testDevice()
				d.Profile = ProfileExtremeEXOS
				got := text(readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces))
				if want != "" && !strings.Contains(got, want+"\n") || want == "" && strings.Contains(got, "mlag_peers") {
					t.Errorf("want %q in\n%s", want, got)
				}
			})
		})
	}
}
