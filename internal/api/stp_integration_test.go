//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationSwitchAndTopologySpanningTree(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()

	// f.switches() sets interfaces_at = noon - 1m, answered_at = noon.
	ifAt := noon.Add(-time.Minute)
	changed := noon.Add(-2 * time.Hour)
	firstRead := noon.Add(-2 * time.Hour)
	since := noon.Add(-45 * time.Minute)
	f.exec(`UPDATE infrastructure_state
		SET stp_bridge_mac = '02:00:5e:00:02:02', stp_root_mac = '02:00:5e:00:01:01',
			stp_root_priority = 4096, stp_root_infrastructure_device_id = 'core',
			stp_is_root = false, stp_root_port = '0/2',
			stp_topology_changed_at = $1, stp_topology_changes = 3,
			stp_multiple_trees = false, stp_read_at = $2, stp_checked_at = $2
		WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, changed, ifAt)
	// Port 0/2 changed state after first_read (since > first_read -> Since is returned);
	// port 0/1 has since == first_read -> Since is omitted.
	f.exec(`INSERT INTO stp_port_states (org_id, infrastructure_device_id, port, state, since, is_root_port, first_read) VALUES
		('acme', 'edge', '0/2', 'blocking', $1, false, $2),
		('acme', 'edge', '0/1', 'forwarding', $1, false, $1)`, since, firstRead)

	b := f.as("acme-member")
	sw, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.Msg.GetSpanningTree()
	if st == nil {
		t.Fatalf("expected spanning_tree on GetSwitchResponse")
	}
	if st.GetIsRoot() || st.GetRoot().GetId() != "core-dev" || st.GetRoot().GetName() != "acme core" {
		t.Errorf("root = %v (is_root=%v), want core-dev / acme core", st.GetRoot(), st.GetIsRoot())
	}
	if st.GetRootPriority() != 4096 || st.GetRootPort() != "0/2" || !st.GetTopologyChangedAt().AsTime().Equal(changed) || st.GetReadAt() != nil {
		t.Errorf("stp summary = %+v (want read_at nil when read with latest ports)", st)
	}

	var foundBlocked, foundForwarding bool
	for _, p := range sw.Msg.GetPorts() {
		switch p.GetName() {
		case "0/2":
			ps := p.GetSpanningTree()
			if ps == nil || ps.GetState() != "blocking" || ps.GetSince() == nil || !ps.GetSince().AsTime().Equal(since) {
				t.Fatalf("port 0/2 stp = %+v, want blocking since %v", ps, since)
			}
			foundBlocked = true
		case "0/1":
			ps := p.GetSpanningTree()
			if ps == nil || ps.GetState() != "forwarding" || ps.GetSince() != nil {
				t.Fatalf("port 0/1 stp = %+v, want forwarding with omitted since (first_read)", ps)
			}
			foundForwarding = true
		}
	}
	if !foundBlocked || !foundForwarding {
		t.Fatalf("expected ports 0/2 and 0/1 in GetSwitchResponse")
	}

	topo, err := b.topology().GetTopology(t.Context(), connect.NewRequest(&apiv1.GetTopologyRequest{SiteId: "hq"}))
	if err != nil {
		t.Fatal(err)
	}
	var linkBlocked bool
	for _, l := range topo.Msg.GetLinks() {
		if l.GetStpState() == apiv1.TopologyLink_STP_STATE_BLOCKED && l.GetBlockedBy() == "d-edge" && l.GetStpReadAt() == nil {
			linkBlocked = true
		}
	}
	if !linkBlocked {
		t.Errorf("expected blocked link on d-edge in GetTopologyResponse, got %+v", topo.Msg.GetLinks())
	}

	// On a throttled slow switch (stp_checked_at = interfaces_at, stp_read_at 40m ago within 2h),
	// GetSwitch and GetTopology still show STP and expose ReadAt so the page can show its age.
	olderSTP := noon.Add(-40 * time.Minute)
	f.exec(`UPDATE infrastructure_state SET stp_read_at = $1, stp_checked_at = $2 WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, olderSTP, ifAt)
	swThrottled, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := swThrottled.Msg.GetSpanningTree(); got == nil || got.GetReadAt() == nil || !got.GetReadAt().AsTime().Equal(olderSTP) {
		t.Errorf("throttled switch: expected spanning_tree with read_at=%v, got %+v", olderSTP, got)
	}
	topoThrottled, err := b.topology().GetTopology(t.Context(), connect.NewRequest(&apiv1.GetTopologyRequest{SiteId: "hq"}))
	if err != nil {
		t.Fatal(err)
	}
	var throttledBlocked bool
	for _, l := range topoThrottled.Msg.GetLinks() {
		if l.GetStpState() == apiv1.TopologyLink_STP_STATE_BLOCKED && l.GetBlockedBy() == "d-edge" {
			throttledBlocked = true
			if l.GetStpReadAt() == nil || !l.GetStpReadAt().AsTime().Equal(olderSTP) {
				t.Errorf("throttled switch: the link's stp_read_at = %v, want %v", l.GetStpReadAt(), olderSTP)
			}
		}
	}
	if !throttledBlocked {
		t.Errorf("throttled switch within 2h: expected blocked link on GetTopologyResponse")
	}

	// Read with the ports, but 40 minutes ago, because this switch is seldom read: that isn't now either. And a port that's down
	// doesn't show as blocked, whatever the switch says about it.
	f.exec(`UPDATE infrastructure_state SET interfaces_at = $1, stp_read_at = $1, stp_checked_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, olderSTP)
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'down' WHERE org_id = 'acme' AND infrastructure_device_id = 'edge' AND name = '0/2'`)
	seldom := call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "edge-dev"})
	if got := seldom.GetSpanningTree(); !got.GetReadAt().AsTime().Equal(olderSTP) {
		t.Errorf("a switch that's seldom read: spanning_tree = %v, want read_at %v", got, olderSTP)
	}
	for _, p := range seldom.GetPorts() {
		if state := p.GetSpanningTree().GetState(); p.GetName() == "0/2" && state != "" || p.GetName() == "0/1" && state != "forwarding" {
			t.Errorf("port %s, with 0/2 down, is %q", p.GetName(), state)
		}
	}
	f.exec(`UPDATE infrastructure_interfaces SET oper_status = 'up' WHERE org_id = 'acme' AND infrastructure_device_id = 'edge' AND name = '0/2'`)
	seldomBlocked := false
	for _, l := range call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}).GetLinks() {
		seldomBlocked = seldomBlocked || l.GetBlockedBy() == "d-edge" && l.GetStpReadAt().AsTime().Equal(olderSTP)
	}
	if !seldomBlocked {
		t.Error("a switch that's seldom read: the blocked link doesn't say when that was read")
	}

	// If a newer interfaces reading didn't include STP (stp_checked_at < interfaces_at),
	// neither GetSwitch nor GetTopology may present the old STP state as current.
	f.exec(`UPDATE infrastructure_state SET interfaces_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, noon)
	swStale, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if swStale.Msg.GetSpanningTree() != nil {
		t.Errorf("expected nil spanning_tree when stp_checked_at < interfaces_at, got %+v", swStale.Msg.GetSpanningTree())
	}
	for _, p := range swStale.Msg.GetPorts() {
		if p.GetSpanningTree() != nil {
			t.Errorf("port %s: expected nil spanning_tree when stp_checked_at < interfaces_at, got %+v", p.GetName(), p.GetSpanningTree())
		}
	}
	topoStale, err := b.topology().GetTopology(t.Context(), connect.NewRequest(&apiv1.GetTopologyRequest{SiteId: "hq"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range topoStale.Msg.GetLinks() {
		if l.GetStpState() != apiv1.TopologyLink_STP_STATE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED stp_state when stp_checked_at < interfaces_at, got %+v", l)
		}
	}

	// If interfaces readings stopped 3h ago (so interfaces_at = stp_read_at = stp_checked_at = noon-3h)
	// while answered_at is still fresh, old STP (>2h) must not count as current.
	oldAt := noon.Add(-3 * time.Hour)
	f.exec(`UPDATE infrastructure_state SET answered_at = $1, interfaces_at = $2, stp_read_at = $2, stp_checked_at = $2 WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, noon, oldAt)
	swOldSTP, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if swOldSTP.Msg.GetSpanningTree() != nil {
		t.Errorf("expected nil spanning_tree when stp_read_at < now-quietSwitch even with fresh answered_at, got %+v", swOldSTP.Msg.GetSpanningTree())
	}
	topoOldSTP, err := b.topology().GetTopology(t.Context(), connect.NewRequest(&apiv1.GetTopologyRequest{SiteId: "hq"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range topoOldSTP.Msg.GetLinks() {
		if l.GetStpState() != apiv1.TopologyLink_STP_STATE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED stp_state when stp_read_at < now-quietSwitch, got %+v", l)
		}
	}

	// A quiet switch hides STP.
	f.exec(`UPDATE infrastructure_state SET answered_at = $1, interfaces_at = $1, stp_read_at = $1, stp_checked_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'edge'`, oldAt)
	swQuiet, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if swQuiet.Msg.GetSpanningTree() != nil {
		t.Errorf("expected nil spanning_tree on quiet switch, got %+v", swQuiet.Msg.GetSpanningTree())
	}
	topoQuiet, err := b.topology().GetTopology(t.Context(), connect.NewRequest(&apiv1.GetTopologyRequest{SiteId: "hq"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range topoQuiet.Msg.GetLinks() {
		if l.GetStpState() != apiv1.TopologyLink_STP_STATE_UNSPECIFIED {
			t.Errorf("expected UNSPECIFIED stp_state on quiet switch, got %+v", l)
		}
	}
}
