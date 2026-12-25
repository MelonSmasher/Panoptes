//go:build integration

package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) ports() apiv1connect.PortServiceClient {
	return apiv1connect.NewPortServiceClient(b, b.f.web.URL)
}

// ending is a network with ports of all kinds, and two switches whose cables have two ends: those of
// f.switches, and more. Other organizations have the same ones.
func (f *fixture) ending() {
	f.t.Helper()
	f.switches()
	for _, org := range []string{"other", "acme"} {
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, description, admin_status, oper_status, speed_bps, duplex, pvid,
				tagged_vlans, untagged_vlans, lag, role, role_reason) VALUES
			($1, 'core', 'GigabitEthernet1', 1, 6, true, '', 'Port 1', 'up', 'up', 1000000000, 'half', 1, '{30}', '{1}', NULL, 'edge', ''),
			($1, 'core', 'GigabitEthernet2', 2, 6, true, 'Spare 100%_', 'Port 2', 'down', 'down', 0, '', 1, '{}', '{1}', NULL, 'edge', ''),
			($1, 'core', 'GigabitEthernet3', 3, 6, true, 'Reception', 'Port 3', 'up', 'not_present', 0, 'unknown', 1, '{}', '{1}', NULL, 'edge', ''),
			($1, 'core', 'GigabitEthernet4', 4, 6, true, '', 'Port 4', 'up', 'lower_layer_down', 0, '', 1, '{}', '{1}', NULL, 'edge', ''),
			($1, 'core', 'GigabitEthernet5', 5, 6, true, '', 'Port 5', 'up', 'dormant', 0, '', 1, '{}', '{1}', NULL, 'edge', ''),
			($1, 'core', 'Vlan1', 6, 53, false, '', 'Vlan 1', 'up', 'up', 0, '', NULL, '{}', '{}', NULL, 'edge', '')`, org)
		f.exec(`UPDATE infrastructure_interfaces SET duplex = 'full' WHERE org_id = $1 AND infrastructure_device_id = 'edge' AND name = '0/2'`, org)
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, first_seen, last_seen, current, remote_device_id, remote_interface) VALUES
			($1, 'core', 'GigabitEthernet1', 'cdp', 'x', '0/2', 'edge-1', $2, $2, true, 'edge', '0/2'), ($1, 'core', 'GigabitEthernet1', 'lldp', 'x', '0/2', 'edge-1', $2, $2, true, 'edge', '0/2'),
			($1, 'core', 'GigabitEthernet5', 'lldp', 'y', '0/1', 'edge-1', $2, $2, true, 'edge', '0/1'), ($1, 'core', 'GigabitEthernet5', 'lldp', 'z', '0/3', 'edge-1', $2, $2, true, 'edge', '0/3')`, org, noon)
		day := func(n float64) time.Time { return noon.Add(-time.Duration(n * 24 * float64(time.Hour))) }
		f.exec(`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_after, link_by, link_basis, first_read) VALUES
			($1, 'core', 'GigabitEthernet2', 'down', 'down', $2, $2, '', $5), ($1, 'core', 'GigabitEthernet3', 'not_present', 'down', $3, $3, '', $5),
			($1, 'core', 'GigabitEthernet4', 'lower_layer_down', 'down', NULL, $2, 'start', $5), ($1, 'edge', '0/10', 'down', 'down', NULL, $4, 'first', $4),
			($1, 'edge', '0/2', 'up', 'up', $4, $4, '', $5)`, org, day(200), day(100), day(10), day(20))
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason) VALUES
			($1, '00:00:5e:00:53:02', 1, 'core', 'core-dev', 'GigabitEthernet3', $2, $3, $4, 'moved'), ($1, '00:00:5e:00:53:77', 1, 'core', 'core-dev', 'GigabitEthernet3', $2, $2, $3, 'moved'),
			($1, '00:00:5e:00:53:78', 1, 'core', 'core-dev', 'GigabitEthernet4', $2, $3, $4, 'rewired')`, org, day(150), day(101), day(99))
	}
	f.exec(`UPDATE infrastructure_interfaces SET alias = 'Only the other one''s' WHERE org_id = 'other' AND name = '0/1'`)
}

func listedPorts(resp *apiv1.ListPortsResponse) string {
	var all []string
	for _, p := range resp.GetPorts() {
		all = append(all, strings.TrimPrefix(p.GetSwitch().GetName(), "acme ")+" "+strings.TrimPrefix(p.GetPort().GetName(), "GigabitEthernet"))
	}
	return strings.Join(all, ", ")
}

func TestIntegrationListPorts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.viewer()
	b := f.as("acme-viewer")
	const everything = "core 1, core 2, core 3, core 4, core 5, edge 0/1, edge 0/2, edge 0/3, edge 0/10"
	vlan, speed, duplex := apiv1.PortMismatch_PORT_MISMATCH_VLAN, apiv1.PortMismatch_PORT_MISMATCH_SPEED, apiv1.PortMismatch_PORT_MISMATCH_DUPLEX
	for name, tt := range map[string]struct {
		req    *apiv1.ListPortsRequest
		want   string
		counts string // up, down, switched off, and unsure
	}{
		"everything":             {&apiv1.ListPortsRequest{}, everything, "5 3 1 0"},
		"a site":                 {&apiv1.ListPortsRequest{SiteId: "hq"}, everything, "5 3 1 0"},
		"a switch":               {&apiv1.ListPortsRequest{DeviceId: "edge-dev"}, "edge 0/1, edge 0/2, edge 0/3, edge 0/10", "3 1 0 0"},
		"up":                     {&apiv1.ListPortsRequest{State: apiv1.PortState_PORT_STATE_UP}, "core 1, core 5, edge 0/1, edge 0/2, edge 0/3", "5 3 1 0"},
		"down":                   {&apiv1.ListPortsRequest{State: apiv1.PortState_PORT_STATE_DOWN}, "core 3, core 4, edge 0/10", "5 3 1 0"},
		"switched off":           {&apiv1.ListPortsRequest{State: apiv1.PortState_PORT_STATE_SWITCHED_OFF}, "core 2", "5 3 1 0"},
		"a name":                 {&apiv1.ListPortsRequest{Text: "0/1"}, "edge 0/1, edge 0/10", "1 1 0 0"},
		"what's written on it":   {&apiv1.ListPortsRequest{Text: " RECEPT "}, "core 3", "0 1 0 0"},
		"no wildcards":           {&apiv1.ListPortsRequest{Text: "0%_"}, "core 2", "0 0 1 0"},
		"a zero byte":            {&apiv1.ListPortsRequest{Text: "a\x00b"}, "", "0 0 0 0"},
		"a VLAN":                 {&apiv1.ListPortsRequest{Vlan: 30}, "core 1, edge 0/1, edge 0/2, edge 0/3", "4 0 0 0"},
		"a neighbor":             {&apiv1.ListPortsRequest{Neighbor: "PHONE"}, "edge 0/1", "1 0 0 0"},
		"a neighbor's address":   {&apiv1.ListPortsRequest{Neighbor: "53:09"}, "edge 0/1", "1 0 0 0"},
		"a neighbor that's gone": {&apiv1.ListPortsRequest{Neighbor: "phone-19"}, "", "0 0 0 0"},
		"free for a day":         {&apiv1.ListPortsRequest{FreeDays: 1}, "core 4, core 3, edge 0/10", "0 3 0 0"},
		"free for a month":       {&apiv1.ListPortsRequest{FreeDays: 30}, "core 4, core 3", "0 2 0 1"},
		"free for half a year":   {&apiv1.ListPortsRequest{FreeDays: 180}, "core 4", "0 1 0 1"},
		"free, and up":           {&apiv1.ListPortsRequest{FreeDays: 30, State: apiv1.PortState_PORT_STATE_UP}, "", "0 2 0 1"},
		"another VLAN":           {&apiv1.ListPortsRequest{Mismatches: []apiv1.PortMismatch{vlan}}, "core 1, edge 0/2", "2 0 0 0"},
		"another speed or mode":  {&apiv1.ListPortsRequest{Mismatches: []apiv1.PortMismatch{speed, duplex}}, "core 1, edge 0/2", "2 0 0 0"},
		"several":                {&apiv1.ListPortsRequest{Vlan: 30, DeviceId: "edge-dev", Text: "core"}, "edge 0/2", "1 0 0 0"},
	} {
		resp, err := b.ports().ListPorts(t.Context(), connect.NewRequest(tt.req))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		counts := fmt.Sprint(resp.Msg.GetUp(), resp.Msg.GetDown(), resp.Msg.GetSwitchedOff(), resp.Msg.GetUnsure())
		if got := listedPorts(resp.Msg); got != tt.want || counts != tt.counts || int(resp.Msg.GetTotal()) != len(resp.Msg.GetPorts()) || resp.Msg.GetNextCursor() != "" {
			t.Errorf("%s: got %q (%s, %d in all), want %q (%s)", name, got, counts, resp.Msg.GetTotal(), tt.want, tt.counts)
		}

		// One at a time, it's the same list, and the file has it too.
		var one []string
		req := proto.CloneOf(tt.req)
		req.PageSize = 1
		for {
			page, err := b.ports().ListPorts(t.Context(), connect.NewRequest(req))
			if err != nil {
				t.Fatalf("%s after %q: %v", name, req.GetCursor(), err)
			}
			if p := listedPorts(page.Msg); p != "" {
				one = append(one, p)
			}
			if req.Cursor = page.Msg.GetNextCursor(); req.GetCursor() == "" {
				break
			}
		}
		if got := strings.Join(one, ", "); got != tt.want {
			t.Errorf("%s, one at a time: got %q, want %q", name, got, tt.want)
		}
	}
	for name, tt := range map[string]struct {
		req  *apiv1.ListPortsRequest
		code connect.Code
	}{
		"a site that isn't there":   {&apiv1.ListPortsRequest{SiteId: "nowhere"}, connect.CodeNotFound},
		"a device that's no switch": {&apiv1.ListPortsRequest{DeviceId: "pc"}, connect.CodeNotFound},
		"no such state":             {&apiv1.ListPortsRequest{State: 9}, connect.CodeInvalidArgument},
		"no such mismatch":          {&apiv1.ListPortsRequest{Mismatches: []apiv1.PortMismatch{0}}, connect.CodeInvalidArgument},
		"no such VLAN":              {&apiv1.ListPortsRequest{Vlan: 5000}, connect.CodeInvalidArgument},
		"for ever":                  {&apiv1.ListPortsRequest{FreeDays: 1 << 31}, connect.CodeInvalidArgument},
		"another cursor":            {&apiv1.ListPortsRequest{Cursor: "x"}, connect.CodeInvalidArgument},
	} {
		_, err := b.ports().ListPorts(t.Context(), connect.NewRequest(tt.req))
		wantCode(t, err, tt.code, name)
	}
	_, err := f.browser().ports().ListPorts(t.Context(), connect.NewRequest(&apiv1.ListPortsRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated, "without signing in")
}

func TestIntegrationAListedPort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.viewer()
	b := f.as("acme-viewer")
	resp, err := b.ports().ListPorts(t.Context(), connect.NewRequest(&apiv1.ListPortsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*apiv1.ListedPort{}
	for _, p := range resp.Msg.GetPorts() {
		got[p.GetSwitch().GetId()+" "+p.GetPort().GetName()] = p
		if q := f.srv.parse(p.GetQuery()); q.Err() != nil {
			t.Errorf("the query %s: %v", p.GetQuery(), q.Err())
		}
	}
	hq, core, edge := &apiv1.Named{Id: "hq", Name: "acme HQ"}, &apiv1.Named{Id: "core-dev", Name: "acme core"}, &apiv1.Named{Id: "edge-dev", Name: "acme edge"}
	days := func(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }
	for name, want := range map[string]*apiv1.ListedPort{
		"edge-dev 0/2": {
			Switch: edge, Site: hq, State: apiv1.PortState_PORT_STATE_UP, WatchedSince: at(days(20)), Query: `switch:edge-dev switch.port:0/2`,
			Port: &apiv1.GetSwitchResponse_Port{
				Name: "0/2", Description: "Port 2", Alias: "to the core", Physical: true, AdminStatus: "up", Status: "up", SpeedBps: 10_000_000_000, Duplex: "full", Pvid: proto.Uint32(1), TaggedVlans: []uint32{30, 40},
				UntaggedVlans: []uint32{1}, Role: apiv1.GetSwitchResponse_ROLE_UPLINK, RoleReason: "neighbor", LeadsTo: core, LinkSince: &apiv1.Since{After: at(days(10)), By: at(days(10))},
				Neighbors: []*apiv1.Neighbor{{Protocol: "lldp", Name: "core-1", Capabilities: []string{"router"}, Port: "Gi1", Device: &apiv1.PortRef{Device: core, Port: "GigabitEthernet1"}, LastSeenAt: at(0)}},
			},
			OtherEnd:   &apiv1.ListedPort_OtherEnd{Port: &apiv1.PortRef{Device: core, Port: "GigabitEthernet1"}, Status: "up", SpeedBps: 1_000_000_000, Duplex: "half", TaggedVlans: []uint32{30}, UntaggedVlans: []uint32{1}},
			Mismatches: []apiv1.PortMismatch{apiv1.PortMismatch_PORT_MISMATCH_VLAN, apiv1.PortMismatch_PORT_MISMATCH_SPEED, apiv1.PortMismatch_PORT_MISMATCH_DUPLEX},
		},
		// Who's on a member of a LAG is on the LAG, and its VLANs are the LAG's.
		"edge-dev 0/3": {
			Switch: edge, Site: hq, State: apiv1.PortState_PORT_STATE_UP, Query: `switch:edge-dev switch.port:lag1`,
			Port: &apiv1.GetSwitchResponse_Port{
				Name: "0/3", Description: "Port 3", Physical: true, Lag: "lag1", AdminStatus: "up", Status: "up", SpeedBps: 1_000_000_000, Pvid: proto.Uint32(30), UntaggedVlans: []uint32{30},
				Role: apiv1.GetSwitchResponse_ROLE_EDGE, Neighbors: []*apiv1.Neighbor{{Protocol: "cdp", Name: "nas", Port: "eth0", LastSeenAt: at(0)}},
			},
			LastHost: &apiv1.PortHost{Device: &apiv1.Named{Id: "nas", Name: "NAS"}, Mac: "00:00:5e:00:53:02", From: at(time.Hour), LastSeenAt: at(time.Hour)},
		},
		"core-dev GigabitEthernet3": {
			Switch: core, Site: hq, State: apiv1.PortState_PORT_STATE_DOWN, WatchedSince: at(days(20)), Query: `switch:core-dev switch.port:GigabitEthernet3`,
			Port: &apiv1.GetSwitchResponse_Port{
				Name: "GigabitEthernet3", Description: "Port 3", Alias: "Reception", Physical: true, AdminStatus: "up", Status: "not_present", Duplex: "unknown", Pvid: proto.Uint32(1), UntaggedVlans: []uint32{1},
				Role: apiv1.GetSwitchResponse_ROLE_EDGE, LinkSince: &apiv1.Since{After: at(days(100)), By: at(days(100))},
			},
			LastHost: &apiv1.PortHost{Device: &apiv1.Named{Id: "nas", Name: "NAS"}, Mac: "00:00:5e:00:53:02", Vlan: proto.Uint32(1), From: at(days(150)), To: at(days(99)), LastSeenAt: at(days(101))},
		},
		// Whoever was here really was behind another switch.
		"core-dev GigabitEthernet4": {
			Switch: core, Site: hq, State: apiv1.PortState_PORT_STATE_DOWN, WatchedSince: at(days(20)), Query: `switch:core-dev switch.port:GigabitEthernet4`,
			Port: &apiv1.GetSwitchResponse_Port{
				Name: "GigabitEthernet4", Description: "Port 4", Physical: true, AdminStatus: "up", Status: "lower_layer_down", Pvid: proto.Uint32(1), UntaggedVlans: []uint32{1},
				Role: apiv1.GetSwitchResponse_ROLE_EDGE, LinkSince: &apiv1.Since{By: at(days(200)), Basis: apiv1.Since_BASIS_SWITCH_STARTED},
			},
		},
	} {
		if diff := cmp.Diff(want, got[name], protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
	// With two of them on a cable, there's something in between, and no other end.
	if p := got["core-dev GigabitEthernet5"]; p.GetOtherEnd() != nil || len(p.GetPort().GetNeighbors()) != 2 {
		t.Errorf("a port with two neighbors is %v", p)
	}
}

func TestIntegrationStoryOfAPort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.viewer()
	b := f.as("acme-viewer")
	hosts := func(device, port, cursor string) *apiv1.ListPortHostsResponse {
		t.Helper()
		resp, err := b.ports().ListPortHosts(t.Context(), connect.NewRequest(&apiv1.ListPortHostsRequest{DeviceId: device, Port: port, Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	say := func(list []*apiv1.PortHost) string {
		var all []string
		for _, h := range list {
			state := map[bool]string{true: "here", false: "gone"}[h.GetCurrent()]
			all = append(all, fmt.Sprintf("%s %s %d %s %v", h.GetDevice().GetName(), h.GetMac()[12:], h.GetVlan(), state, h.GetTo() != nil))
		}
		return strings.Join(all, ", ")
	}
	for port, want := range map[string]string{
		"edge-dev 0/1":              "00:00:5e:00:53:01 53:01 30 here false, 00:00:5e:00:53:01 53:03 40 here false,  53:0f 40 gone false",
		"edge-dev 0/3":              "NAS 53:02 0 gone false", // it's on the LAG
		"edge-dev lag1":             "NAS 53:02 0 gone false",
		"core-dev GigabitEthernet3": "NAS 53:02 1 gone true,  53:77 1 gone true",
		"core-dev GigabitEthernet4": "",
		"core-dev nothing":          "",
	} {
		device, name, _ := strings.Cut(port, " ")
		if got := say(hosts(device, name, "").GetHosts()); got != want {
			t.Errorf("on %s, there's %q, want %q", port, got, want)
		}
	}
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT 'acme', '00:00:5e:00:53:01', 1, 'core', 'core-dev', 'busy', $1::timestamptz - n * interval '1 day', $1::timestamptz - n * interval '1 day', $1::timestamptz - n * interval '1 day', 'moved' FROM generate_series(1, 250) n`, noon)
	seen, cursor := 0, ""
	last := noon
	for range 3 {
		page := hosts("core-dev", "busy", cursor)
		for _, h := range page.GetHosts() {
			if !h.GetTo().AsTime().Before(last) {
				t.Fatalf("%v comes after %v", h.GetTo().AsTime(), last)
			}
			last = h.GetTo().AsTime()
		}
		seen, cursor = seen+len(page.GetHosts()), page.GetNextCursor()
	}
	if seen != 250 || cursor != "" {
		t.Errorf("there were %d hosts, and then %q", seen, cursor)
	}

	changes := func(cursor string) *apiv1.ListPortChangesResponse {
		t.Helper()
		resp, err := b.ports().ListPortChanges(t.Context(), connect.NewRequest(&apiv1.ListPortChangesRequest{DeviceId: "core-dev", Port: "GigabitEthernet3", Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	if got := changes(""); len(got.GetChanges()) != 0 || got.GetNextCursor() != "" {
		t.Errorf("before anything has changed: %v", got)
	}
	f.exec(`INSERT INTO port_changes (org_id, infrastructure_device_id, port, month, at, unsure, what, left_out) VALUES
		('acme', 'core', 'GigabitEthernet3', '2026-02-01', '{60,3600}', '{0,900}', '{1,2}', 0), ('acme', 'core', 'GigabitEthernet3', '2026-03-01', '{120,240}', '{1,2}', '{4,3}', 7), ('acme', 'core', 'GigabitEthernet2', '2026-03-01', '{1}', '{1}', '{1}', 1)`)
	month := func(m time.Month, seconds int) time.Time { return time.Date(2026, m, 1, 0, 0, seconds, 0, time.UTC) }
	want := &apiv1.ListPortChangesResponse{LeftOut: 7}
	for _, c := range []struct {
		what      apiv1.PortChange_What
		after, by time.Time
	}{
		{apiv1.PortChange_WHAT_SWITCHED_ON, month(3, 238), month(3, 240)}, {apiv1.PortChange_WHAT_SWITCHED_OFF, month(3, 119), month(3, 120)},
		{apiv1.PortChange_WHAT_DOWN, month(2, 2700), month(2, 3600)}, {apiv1.PortChange_WHAT_UP, month(2, 60), month(2, 60)},
	} {
		want.Changes = append(want.Changes, &apiv1.PortChange{What: c.what, Since: &apiv1.Since{After: timestamp(&c.after), By: timestamp(&c.by)}})
	}
	if diff := cmp.Diff(want, changes(""), protocmp.Transform()); diff != "" {
		t.Errorf("the changes (-want +got):\n%s", diff)
	}
	_, err := b.ports().ListPortHosts(t.Context(), connect.NewRequest(&apiv1.ListPortHostsRequest{DeviceId: "nas", Port: "0/1"}))
	wantCode(t, err, connect.CodeNotFound, "the hosts of a port of a NAS")
	_, err = b.ports().ListPortChanges(t.Context(), connect.NewRequest(&apiv1.ListPortChangesRequest{DeviceId: "nobody", Port: "0/1"}))
	wantCode(t, err, connect.CodeNotFound, "the changes of a port of nobody")
}

// get asks for a file of ports.
func (b *browser) portFile(asked url.Values) reply {
	b.f.t.Helper()
	req, err := http.NewRequestWithContext(b.f.t.Context(), http.MethodGet, b.f.web.URL+"/api/v1/export/ports?"+asked.Encode(), nil)
	if err != nil {
		b.f.t.Fatal(err)
	}
	resp, err := b.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.f.t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header, string(body)}
}

func TestIntegrationExportPorts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.viewer()
	f.exec(`UPDATE infrastructure_interfaces SET alias = '=cmd|x' WHERE org_id = 'acme' AND name = '0/2'`)
	b := f.as("acme-viewer")
	exports := func() []string {
		t.Helper()
		var all []string
		for _, e := range f.logOf("acme") {
			if _, what, is := strings.Cut(e, " export.made "); is {
				all = append(all, what)
			}
		}
		return all
	}
	got := b.portFile(url.Values{"format": {"csv"}, "mismatches": {"vlan", "speed"}, "device_id": {"edge-dev"}})
	if got.status != http.StatusOK || !strings.HasPrefix(got.header.Get("Content-Disposition"), `attachment; filename="panoptes-ports-20`) || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("got %+v", got)
	}
	rows, err := csv.NewReader(strings.NewReader(got.body)).ReadAll()
	if err != nil || len(rows) != 2 || !slices.Equal(rows[0], portColumns) {
		t.Fatalf("the file has %q, %v", rows, err)
	}
	cells := map[string]string{}
	for i, name := range rows[0] {
		if rows[1][i] != "" {
			cells[name] = rows[1][i]
		}
	}
	day := func(n int) string { return noon.Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339) }
	want := map[string]string{
		"switch_id": "edge-dev", "switch": "acme edge", "site": "acme HQ", "port": "0/2", "description": "Port 2", "alias": "'=cmd|x", "state": "up", "since_after": day(10), "since_by": day(10),
		"watched_since": day(20), "speed_bps": "10000000000", "duplex": "full", "untagged_vlans": "1", "tagged_vlans": "30, 40", "neighbors": "core-1",
		"other_switch": "acme core", "other_port": "GigabitEthernet1", "other_speed_bps": "1000000000", "other_duplex": "half", "differ": "vlan, speed, duplex",
	}
	if diff := cmp.Diff(want, cells); diff != "" {
		t.Errorf("the port (-want +got):\n%s", diff)
	}

	got = b.portFile(url.Values{"format": {"json"}, "free_days": {"30"}, "text": {"port"}, "vlan": {"1"}, "state": {"down"}, "site_id": {"hq"}})
	var file struct {
		More  bool
		Ports []json.RawMessage
	}
	if err := json.Unmarshal([]byte(got.body), &file); err != nil || file.More || len(file.Ports) != 2 {
		t.Fatalf("the file is %s, %v", got.body, err)
	}
	resp, err := b.ports().ListPorts(t.Context(), connect.NewRequest(&apiv1.ListPortsRequest{FreeDays: 30}))
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range file.Ports {
		var p apiv1.ListedPort
		if err := protojson.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(resp.Msg.GetPorts()[i], &p, protocmp.Transform()); diff != "" {
			t.Errorf("port %d isn't the same as in the list (-list +file):\n%s", i, diff)
		}
	}
	logged := []string{`{"per": "port", "ports": "1", "format": "csv"}`, `{"per": "port", "ports": "2", "format": "json"}`}
	if got := exports(); !slices.Equal(got, logged) {
		t.Errorf("the log has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(logged, "\n"))
	}
	for name, asked := range map[string]url.Values{
		"no format": {}, "another format": {"format": {"xml"}}, "a state that isn't one": {"format": {"csv"}, "state": {"tired"}}, "a mismatch that isn't one": {"format": {"csv"}, "mismatches": {"color"}},
		"a VLAN that isn't one": {"format": {"csv"}, "vlan": {"x"}}, "too many days": {"format": {"csv"}, "free_days": {"99999"}},
	} {
		if got := b.portFile(asked); got.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	if got := b.portFile(url.Values{"format": {"csv"}, "site_id": {"nowhere"}}); got.status != http.StatusNotFound {
		t.Errorf("a site that isn't there: %d %s", got.status, got.body)
	}
	if got := f.browser().portFile(url.Values{"format": {"csv"}}); got.status != http.StatusUnauthorized {
		t.Errorf("without signing in: %d %s", got.status, got.body)
	}
	if n := len(exports()); n != 2 {
		t.Errorf("there are %d exports in the log after that", n)
	}
}
