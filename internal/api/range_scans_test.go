package api

import (
	"net/netip"
	"slices"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A range is scanned by whoever is in charge at its site, and by nobody else, however well they could.
func TestWhoScansARangeOfASite(t *testing.T) {
	t.Parallel()
	worker := func(name string, online, waits bool) scanWorker {
		return scanWorker{named: &apiv1.Named{Id: name, Name: name}, spaces: []string{"lan"}, online: online, waits: waits}
	}
	n := netip.MustParsePrefix("192.0.2.0/24")
	all := []scanWorker{worker("any", true, false), worker("away", false, false), worker("waits", true, true)}
	for _, c := range []struct {
		mine  []string
		space string
		state apiv1.PortScan_State
		by    string
	}{
		{[]string{"any"}, "lan", apiv1.PortScan_STATE_SCANNED, "any"},
		{[]string{"away"}, "lan", apiv1.PortScan_STATE_WORKER_OFFLINE, "away"},
		{[]string{"waits"}, "lan", apiv1.PortScan_STATE_WAITS_FOR_GUARD, "waits"},
		{[]string{"away", "waits"}, "lan", apiv1.PortScan_STATE_WAITS_FOR_GUARD, "waits"},
		{nil, "lan", apiv1.PortScan_STATE_NO_WORKER_AT_SITE, ""},
		{nil, "lab", apiv1.PortScan_STATE_NO_WORKER, ""},
	} {
		scans := &rangeScans{workers: all, inCharge: func(space, site string) []string {
			if space != c.space || site != "harbor" {
				return nil
			}
			return slices.Clone(c.mine)
		}}
		if got := scans.of(c.space, "harbor", n, false); got.GetState() != c.state || got.GetWorker().GetName() != c.by {
			t.Errorf("with %v in charge: %v", c.mine, got)
		}
	}
}
