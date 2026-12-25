package snmp

import (
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Over SNMPv2c, EXOS takes the name of a virtual router in front of the community string. Others take it behind that.
// Each router is read once in a run.
func TestCommunityOfVirtualRouters(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		profile Profile
		vrf     VRF
		want    string
	}{
		"EXOS":                      {ProfileExtremeEXOS, VRF{Name: "guest"}, "guest@" + testCommunity},
		"EXOS, with a context":      {ProfileExtremeEXOS, VRF{Name: "guest", Context: "VR-Guest"}, "VR-Guest@" + testCommunity},
		"EXOS, with one of its own": {ProfileExtremeEXOS, VRF{Name: "guest", Community: NewSecret("made-up-other")}, "made-up-other"},
		"another company's":         {ProfileStandard, VRF{Name: "guest"}, testCommunity + "@guest"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := testDevice()
				d.VRFs = []VRF{test.vrf}
				s := open(t, d, testAgent(t, map[string]*view{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))}))
				runs := 0
				if err := s.collect(t.Context(), neighbors, profiles[test.profile], func(c *envelopev1.SnapshotChunk) {
					if c.Header.Target.GetDevice().Context.GetVrf() == "guest" {
						runs++
					}
				}); err != nil {
					t.Error(err)
				}
				s.enter(place{vrf: &test.vrf})
				if s.client.Community != test.want || runs != 1 {
					t.Errorf("it's asked with %q in %d runs, want %q", s.client.Community, runs, test.want)
				}
			})
		})
	}
}
