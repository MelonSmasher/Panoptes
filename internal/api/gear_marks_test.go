package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Each neighbor protocol has a mark of its own. Those and an automatic classification come from the network itself. All others are
// no reason to send a login anywhere, and neither is a mark that's added later, unless somebody says so here.
func TestWhichMarksComeFromTheNetwork(t *testing.T) {
	t.Parallel()
	network := map[apiv1.GearMark]bool{
		apiv1.GearMark_GEAR_MARK_LLDP: true, apiv1.GearMark_GEAR_MARK_CDP: true, apiv1.GearMark_GEAR_MARK_EDP: true, apiv1.GearMark_GEAR_MARK_CLASSIFIED: true,
	}
	for n, name := range apiv1.GearMark_name {
		if m := apiv1.GearMark(n); networkMarked(m) != network[m] {
			t.Errorf("%s comes from the network: %t, want %t", name, networkMarked(m), network[m])
		}
	}
	for _, protocol := range []string{"lldp", "cdp", "edp"} {
		if !networkMarked(gearMarks[protocol]) {
			t.Errorf("whoever speaks %s has the mark %s", protocol, gearMarks[protocol])
		}
	}
}
