package api

import (
	"slices"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Triangle of three switches: core (router/gateway + STP root), office, attic.
// attic's port 2 to office is blocked by spanning tree.
func stpTriangle() *pullInput {
	in := pullable("core", "office", "attic")
	in.router("core", officeNet)
	in.cable("core", "1", "office", "1")
	in.cable("core", "2", "attic", "1")
	in.cable("office", "2", "attic", "2")
	in.ports = append(in.ports,
		mapPort{device: "core", name: "1", order: 1, stpState: "forwarding"},
		mapPort{device: "core", name: "2", order: 2, stpState: "forwarding"},
		mapPort{device: "office", name: "1", order: 1, stpState: "forwarding", stpRootPort: true},
		mapPort{device: "office", name: "2", order: 2, stpState: "forwarding"},
		mapPort{device: "attic", name: "1", order: 1, stpState: "forwarding", stpRootPort: true},
		mapPort{device: "attic", name: "2", order: 2, stpState: "blocking"},
	)
	in.plugIn(4, "office", "10", officeNet, 10)
	in.plugIn(6, "attic", "10", officeNet, 10)
	return in
}

func TestMapShowsBlockedLink(t *testing.T) {
	t.Parallel()
	in := stpTriangle()
	resp := drawMap(in.mapInput)
	var blocked, forwarding int
	for _, l := range resp.GetLinks() {
		switch l.GetStpState() {
		case apiv1.TopologyLink_STP_STATE_BLOCKED:
			blocked++
			if l.GetBlockedBy() != "d-attic" {
				t.Errorf("blocked_by = %q, want d-attic", l.GetBlockedBy())
			}
		case apiv1.TopologyLink_STP_STATE_FORWARDING:
			forwarding++
		}
	}
	if blocked != 1 || forwarding != 2 {
		t.Errorf("links: blocked=%d forwarding=%d, want 1 and 2", blocked, forwarding)
	}
}

func TestMapMultipleTreesUnknownNeverForwarding(t *testing.T) {
	t.Parallel()
	in := pullable("core", "edge")
	in.cable("core", "1", "edge", "1")
	in.ports = append(in.ports,
		mapPort{device: "core", name: "1", order: 1, stpState: "forwarding"},
		mapPort{device: "edge", name: "1", order: 1, stpState: "unknown"},
	)
	resp := drawMap(in.mapInput)
	if len(resp.GetLinks()) != 1 || resp.GetLinks()[0].GetStpState() != apiv1.TopologyLink_STP_STATE_UNKNOWN {
		t.Errorf("got stp_state = %v, want STP_STATE_UNKNOWN", resp.GetLinks()[0].GetStpState())
	}
}

// If only one end is read, it has to be its root port for the link to forward. For a LAG, its own state wins over its members'.
func TestMapSTPOneEndAndLAG(t *testing.T) {
	t.Parallel()

	t.Run("one non-root forwarding end is UNKNOWN", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		in.cable("core", "1", "edge", "1")
		in.ports = append(in.ports, mapPort{device: "core", name: "1", order: 1, stpState: "forwarding"})
		resp := drawMap(in.mapInput)
		if got := resp.GetLinks()[0].GetStpState(); got != apiv1.TopologyLink_STP_STATE_UNKNOWN {
			t.Errorf("got %v, want STP_STATE_UNKNOWN", got)
		}
	})

	t.Run("one forwarding root port end is FORWARDING", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		in.cable("core", "1", "edge", "1")
		in.ports = append(in.ports, mapPort{device: "edge", name: "1", order: 1, stpState: "forwarding", stpRootPort: true})
		resp := drawMap(in.mapInput)
		if got := resp.GetLinks()[0].GetStpState(); got != apiv1.TopologyLink_STP_STATE_FORWARDING {
			t.Errorf("got %v, want STP_STATE_FORWARDING", got)
		}
	})

	// With multiple spanning trees, a sole root port forwarding end is not proof for other trees.
	t.Run("one forwarding root port end with multiple trees is UNKNOWN", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		for i := range in.devices {
			if in.devices[i].id == "edge" {
				in.devices[i].stpMultipleTrees = true
			}
		}
		in.cable("core", "1", "edge", "1")
		in.ports = append(in.ports, mapPort{device: "edge", name: "1", order: 1, stpState: "forwarding", stpRootPort: true})
		resp := drawMap(in.mapInput)
		if got := resp.GetLinks()[0].GetStpState(); got != apiv1.TopologyLink_STP_STATE_UNKNOWN {
			t.Errorf("got %v, want STP_STATE_UNKNOWN", got)
		}
	})

	t.Run("LAG own forwarding state overrides blocked member", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		in.cable("core", "1", "edge", "1")
		in.cable("core", "2", "edge", "2")
		in.ports = append(in.ports,
			mapPort{device: "core", name: "Po1", order: 10, stpState: "forwarding"},
			mapPort{device: "core", name: "1", order: 1, lag: "Po1", stpState: "blocking"},
			mapPort{device: "core", name: "2", order: 2, lag: "Po1", stpState: "forwarding"},
			mapPort{device: "edge", name: "Po1", order: 10, stpState: "forwarding"},
			mapPort{device: "edge", name: "1", order: 1, lag: "Po1"},
			mapPort{device: "edge", name: "2", order: 2, lag: "Po1"},
		)
		resp := drawMap(in.mapInput)
		if len(resp.GetLinks()) != 1 || resp.GetLinks()[0].GetStpState() != apiv1.TopologyLink_STP_STATE_FORWARDING {
			t.Errorf("LAG with own forwarding state: got %+v, want STP_STATE_FORWARDING", resp.GetLinks())
		}
	})

	t.Run("LAG without own state and mixed members is UNKNOWN", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		in.cable("core", "1", "edge", "1")
		in.cable("core", "2", "edge", "2")
		in.ports = append(in.ports,
			mapPort{device: "core", name: "Po1", order: 10},
			mapPort{device: "core", name: "1", order: 1, lag: "Po1", stpState: "blocking"},
			mapPort{device: "core", name: "2", order: 2, lag: "Po1", stpState: "forwarding"},
			mapPort{device: "edge", name: "Po1", order: 10, stpState: "forwarding"},
			mapPort{device: "edge", name: "1", order: 1, lag: "Po1"},
			mapPort{device: "edge", name: "2", order: 2, lag: "Po1"},
		)
		resp := drawMap(in.mapInput)
		if len(resp.GetLinks()) != 1 || resp.GetLinks()[0].GetStpState() != apiv1.TopologyLink_STP_STATE_UNKNOWN {
			t.Errorf("LAG with mixed members: got %+v, want STP_STATE_UNKNOWN", resp.GetLinks())
		}
	})

	t.Run("LAG without own state and all members blocking is BLOCKED", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "edge")
		in.cable("core", "1", "edge", "1")
		in.cable("core", "2", "edge", "2")
		in.ports = append(in.ports,
			mapPort{device: "core", name: "Po1", order: 10},
			mapPort{device: "core", name: "1", order: 1, lag: "Po1", stpState: "blocking"},
			mapPort{device: "core", name: "2", order: 2, lag: "Po1", stpState: "blocking"},
			mapPort{device: "edge", name: "Po1", order: 10, stpState: "forwarding"},
			mapPort{device: "edge", name: "1", order: 1, lag: "Po1"},
			mapPort{device: "edge", name: "2", order: 2, lag: "Po1"},
		)
		resp := drawMap(in.mapInput)
		if len(resp.GetLinks()) != 1 || resp.GetLinks()[0].GetStpState() != apiv1.TopologyLink_STP_STATE_BLOCKED {
			t.Errorf("LAG with all members blocking: got %+v, want STP_STATE_BLOCKED", resp.GetLinks())
		}
	})
}

func TestPullWithSpanningTreeTriangle(t *testing.T) {
	t.Parallel()

	t.Run("pulling the blocked cable affects nothing now", func(t *testing.T) {
		t.Parallel()
		resp, err := whatIfPulled(stpTriangle(), &apiv1.WhatIfPulledRequest{
			SiteId: "hq", NodeId: "d-office", Port: "2", OtherNodeId: "d-attic", OtherPort: "2",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !resp.GetStpBlocked() {
			t.Errorf("expected stp_blocked=true")
		}
		if resp.GetDevices() != 0 || resp.GetAnotherWay() != 0 {
			t.Errorf("devices=%d another_way=%d, want 0 and 0", resp.GetDevices(), resp.GetAnotherWay())
		}
	})

	// A slow switch is asked once an hour. Until then, it's said when it was asked, whichever end was picked and also for the port.
	t.Run("a state that was read before is said with its time", func(t *testing.T) {
		t.Parallel()
		read := time.Date(2026, 3, 1, 11, 20, 0, 0, time.UTC)
		in := stpTriangle()
		for i := range in.devices {
			if in.devices[i].id == "attic" {
				in.devices[i].stpReadAt = &read
			}
		}
		for _, l := range drawMap(in.mapInput).GetLinks() {
			if blocked := l.GetStpState() == apiv1.TopologyLink_STP_STATE_BLOCKED; blocked != (l.GetStpReadAt() != nil) || blocked && !l.GetStpReadAt().AsTime().Equal(read) {
				t.Errorf("%s to %s: %v, read at %v", l.GetA().GetNodeId(), l.GetB().GetNodeId(), l.GetStpState(), l.GetStpReadAt())
			}
		}
		for _, req := range []*apiv1.WhatIfPulledRequest{
			{SiteId: "hq", NodeId: "d-office", Port: "2", OtherNodeId: "d-attic", OtherPort: "2"},
			{SiteId: "hq", NodeId: "d-attic", Port: "2", OtherNodeId: "d-office", OtherPort: "2"},
			{SiteId: "hq", NodeId: "d-attic", Port: "2"},
		} {
			resp, err := whatIfPulled(in, req)
			if err != nil {
				t.Fatal(err)
			}
			if !resp.GetStpBlocked() || resp.GetStpReadAt() == nil || !resp.GetStpReadAt().AsTime().Equal(read) {
				t.Errorf("%v: blocked is %v, read at %v, want %v", req, resp.GetStpBlocked(), resp.GetStpReadAt(), read)
			}
		}
	})

	// The only cable to a switch on the map is a blocked one. So its active way isn't on the map, or the cable has taken over since
	// that was read. Whichever end is picked, and also for its port, nobody can say what happens to it and to who's on it.
	t.Run("a blocked cable that's the only way is unknown, not cut off and not a backup", func(t *testing.T) {
		t.Parallel()
		for _, req := range []*apiv1.WhatIfPulledRequest{
			{SiteId: "hq", NodeId: "d-core", Port: "1", OtherNodeId: "d-edge", OtherPort: "1"},
			{SiteId: "hq", NodeId: "d-edge", Port: "1", OtherNodeId: "d-core", OtherPort: "1"},
			{SiteId: "hq", NodeId: "d-edge", Port: "1"},
			{SiteId: "hq", NodeId: "d-core", Port: "1"},
		} {
			in := pullable("core", "edge")
			in.router("core", officeNet)
			in.cable("core", "1", "edge", "1")
			in.ports = append(in.ports,
				mapPort{device: "core", name: "1", order: 1, stpState: "forwarding"},
				mapPort{device: "edge", name: "1", order: 1, stpState: "blocking"},
			)
			in.plugIn(5, "edge", "10", officeNet, 10)
			in.critical["edge-dev"] = true
			resp, err := whatIfPulled(in, req)
			if err != nil {
				t.Fatal(err)
			}
			// core's own port forwards, so by itself it doesn't say that the cable is blocked.
			if blocked := req.GetOtherNodeId() != "" || req.GetNodeId() == "d-edge"; resp.GetStpBlocked() != blocked || resp.GetDevices() != 0 {
				t.Errorf("%v: blocked is %v, and %d devices are cut off, want %v and none", req, resp.GetStpBlocked(), resp.GetDevices(), blocked)
			}
			if b := resp.GetBehind(); len(b) != 1 || b[0].GetNodeId() != "d-edge" || !b[0].GetWayUnknown() || !b[0].GetCritical() {
				t.Errorf("%v: behind it is %v, want edge, which is critical, with an unknown way", req, b)
			}
			if !slices.ContainsFunc(resp.GetUnknown(), func(u *apiv1.WhatIfPulledResponse_Unknown) bool {
				return u.GetReason() == apiv1.WhatIfPulledResponse_Unknown_REASON_NO_WAY && u.GetDevices() == 5
			}) {
				t.Errorf("%v: expected 5 unknown with REASON_NO_WAY, got %+v", req, resp.GetUnknown())
			}
		}
	})

	// Pulling switch A when B is connected to A only via a blocked cable (B's active way
	// is off-map) still names B in Behind with WayUnknown=true, even when B has 0 devices.
	t.Run("pulling switch A names blocked-only neighbor B as way_unknown", func(t *testing.T) {
		t.Parallel()
		in := pullable("core", "sw-a", "sw-b")
		in.router("core", officeNet)
		in.cable("core", "1", "sw-a", "1")
		in.cable("sw-a", "2", "sw-b", "1")
		in.ports = append(in.ports,
			mapPort{device: "core", name: "1", order: 1, stpState: "forwarding"},
			mapPort{device: "sw-a", name: "1", order: 1, stpState: "forwarding", stpRootPort: true},
			mapPort{device: "sw-a", name: "2", order: 2, stpState: "forwarding"},
			mapPort{device: "sw-b", name: "1", order: 1, stpState: "blocking"},
		)
		in.critical["sw-b-dev"] = true
		resp, err := whatIfPulled(in, &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-sw-a"})
		if err != nil {
			t.Fatal(err)
		}
		var gotB *apiv1.WhatIfPulledResponse_Machine
		for _, m := range resp.GetBehind() {
			if m.GetNodeId() == "d-sw-b" {
				gotB = m
			}
		}
		if gotB == nil || !gotB.GetWayUnknown() || !gotB.GetCritical() {
			t.Errorf("expected d-sw-b in Behind with way_unknown=true and critical=true, got %+v", resp.GetBehind())
		}
	})

	t.Run("pulling the active cable to attic uses the blocked backup way and does not touch office", func(t *testing.T) {
		t.Parallel()
		resp, err := whatIfPulled(stpTriangle(), &apiv1.WhatIfPulledRequest{
			SiteId: "hq", NodeId: "d-core", Port: "2", OtherNodeId: "d-attic", OtherPort: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetStpBlocked() {
			t.Errorf("active cable must not be marked stp_blocked")
		}
		// Only attic's 6 devices rely on the backup way; office's 4 stay on core-office untouched.
		if resp.GetDevices() != 0 || resp.GetAnotherWay() != 6 {
			t.Errorf("devices=%d another_way=%d, want 0 and 6", resp.GetDevices(), resp.GetAnotherWay())
		}
		if !slices.ContainsFunc(resp.GetWays(), func(w *apiv1.WhatIfPulledResponse_Way) bool {
			return w.GetStpBlocked() && !w.GetStpUnknown()
		}) {
			t.Errorf("expected backup way marked stp_blocked=true, got %v", resp.GetWays())
		}
	})

	t.Run("pulling a cable with unknown STP keeps stp_unknown on the backup way", func(t *testing.T) {
		t.Parallel()
		in := stpTriangle()
		for i := range in.ports {
			if in.ports[i].stpState == "blocking" {
				in.ports[i].stpState = "unknown"
			}
		}
		resp, err := whatIfPulled(in, &apiv1.WhatIfPulledRequest{
			SiteId: "hq", NodeId: "d-core", Port: "2", OtherNodeId: "d-attic", OtherPort: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetStpBlocked() {
			t.Errorf("must not claim stp_blocked when state is unknown")
		}
		if !slices.ContainsFunc(resp.GetWays(), func(w *apiv1.WhatIfPulledResponse_Way) bool {
			return !w.GetStpBlocked() && w.GetStpUnknown()
		}) {
			t.Errorf("expected backup way marked stp_unknown=true, got %v", resp.GetWays())
		}
	})
}
