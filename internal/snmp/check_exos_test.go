package snmp

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// EXOS answers for VR-Default only, unless it's asked for another virtual router. So an empty ARP table doesn't mean that
// the switch has none, and people are told which ones were asked.
func TestWhichVirtualRoutersWereAsked(t *testing.T) {
	t.Parallel()
	const first = "Its virtual router VR-Default has no ARP table. "
	for name, test := range map[string]struct {
		profile Profile
		vrfs    []VRF
		want    []string
	}{
		"only the first":  {ProfileExtremeEXOS, nil, []string{first, "No other virtual router was asked."}},
		"others too":      {ProfileExtremeEXOS, []VRF{{Name: "guest"}, {Name: "lab"}}, []string{first, "Also asked: guest, lab."}},
		"another company": {ProfileStandard, nil, []string{"It has no ARP table. That's normal for a switch that doesn't route."}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := testDevice()
				d.Profile, d.VRFs = test.profile, test.vrfs
				d.Off = []envelopev1.Method{interfaces, addrs, lldp, envelopev1.Method_METHOD_SNMP_EDP, fdb}
				b.agents[d.ID] = testAgent(t, map[string]*view{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))})
				report := (&polled{poller: b.Poller, device: d, turn: make(chan struct{}, 1)}).test(t.Context())
				if len(report.Checks) != 1+len(test.vrfs) || report.Checks[0].State != CheckMissing {
					t.Fatalf("got %+v", report)
				}
				for _, want := range test.want {
					if !strings.Contains(report.Checks[0].Message, want) {
						t.Errorf("there's no %q in %q", want, report.Checks[0].Message)
					}
				}
			})
		})
	}
}
