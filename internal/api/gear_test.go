package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The page says how somebody made themselves known. What's heard over EDP mustn't be called LLDP.
func TestEachProtocolHasItsOwnMark(t *testing.T) {
	t.Parallel()
	by := map[apiv1.GearMark]string{}
	for _, protocol := range []string{"lldp", "cdp", "edp"} { // all that infrastructure_neighbors takes
		var f find
		f.Gear = &apiv1.Gear{}
		f.marked(gearMarks[protocol])
		mark := f.GetMarks()[0]
		if other := by[mark]; mark == apiv1.GearMark_GEAR_MARK_UNSPECIFIED || other != "" {
			t.Errorf("%s is marked as %v, like %q", protocol, mark, other)
		}
		by[mark] = protocol
	}
}
