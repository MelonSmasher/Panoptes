package api

import (
	"net/netip"
	"slices"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A range is scanned by whoever is in charge at its site, and by nobody else as long as one of those gets in there, however well they could.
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

// Where a site's own worker doesn't get in, the page of the range says who does, and what that one is waiting for.
func TestWhoScansWhereItsOwnDontGetIn(t *testing.T) {
	t.Parallel()
	open := func(networks ...string) *guardReach {
		g := &guardReach{Only: true}
		for _, n := range networks {
			g.Open = append(g.Open, guardNetwork{Network: netip.MustParsePrefix(n)})
		}
		return g
	}
	worker := func(name string, online bool, reach *guardReach) scanWorker {
		return scanWorker{named: &apiv1.Named{Id: name, Name: name}, online: online, lately: true, reach: reach, spaces: []string{"lan"}}
	}
	waiting := func(yields bool) scanWorker {
		w := worker("own", true, open("192.0.2.0/24"))
		w.waits, w.yields = true, yields
		return w
	}
	gone := worker("own2", false, nil)
	gone.lately = false
	in := netip.MustParsePrefix("192.0.2.0/24")
	for what, tt := range map[string]struct {
		workers []scanWorker
		who     string
		state   apiv1.PortScan_State
	}{
		"its own gets in":                            {[]scanWorker{worker("own", true, open("192.0.2.0/24")), worker("other", true, nil)}, "own", apiv1.PortScan_STATE_SCANNED},
		"its own gets into a part":                   {[]scanWorker{worker("own", true, open("192.0.2.0/26")), worker("other", true, nil)}, "own", apiv1.PortScan_STATE_PARTLY},
		"its own doesn't":                            {[]scanWorker{worker("own", true, open("198.51.100.0/24")), worker("other", true, nil)}, "other", apiv1.PortScan_STATE_SCANNED},
		"its own doesn't, and the other one is away": {[]scanWorker{worker("own", true, open("198.51.100.0/24")), worker("other", false, nil)}, "other", apiv1.PortScan_STATE_WORKER_OFFLINE},
		"its own waits, and somebody has chosen it":  {[]scanWorker{waiting(false), worker("other", true, nil)}, "own", apiv1.PortScan_STATE_WAITS_FOR_GUARD},
		"it waits, and nobody has":                   {[]scanWorker{waiting(true), worker("other", true, nil)}, "other", apiv1.PortScan_STATE_SCANNED},
		"it waits, and nobody else gets in":          {[]scanWorker{waiting(true), worker("other", true, open("198.51.100.0/24"))}, "own", apiv1.PortScan_STATE_WAITS_FOR_GUARD},
		"another of its own does, and is away":       {[]scanWorker{worker("own", true, open("198.51.100.0/24")), worker("own2", false, nil), worker("other", true, nil)}, "own2", apiv1.PortScan_STATE_WORKER_OFFLINE},
		"that one has been away for hours":           {[]scanWorker{worker("own", true, open("198.51.100.0/24")), gone, worker("other", true, nil)}, "other", apiv1.PortScan_STATE_SCANNED},
		"for hours, and nobody else gets in":         {[]scanWorker{worker("own", true, open("198.51.100.0/24")), gone}, "own2", apiv1.PortScan_STATE_WORKER_OFFLINE},
		"nobody does":                                {[]scanWorker{worker("own", true, open("198.51.100.0/24")), worker("other", true, open("198.51.100.0/24"))}, "own", apiv1.PortScan_STATE_GUARDED},
	} {
		s := &rangeScans{workers: tt.workers, inCharge: func(_, site string) []string {
			if site == "" {
				return []string{"other"}
			}
			return []string{"own", "own2"}
		}}
		if got := s.of("lan", "mill", in, false); got.GetWorker().GetName() != tt.who || got.GetState() != tt.state {
			t.Errorf("%s: %v by %q, want %v by %q", what, got.GetState(), got.GetWorker().GetName(), tt.state, tt.who)
		}
	}
}
