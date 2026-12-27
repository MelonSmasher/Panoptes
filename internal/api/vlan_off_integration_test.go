//go:build integration

package api

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationVLANOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	b := f.as("acme-member").topology()
	want := func(what string, req *apiv1.WhatIfPulledRequest, want string) *apiv1.WhatIfPulledResponse {
		t.Helper()
		got := call(t, b.WhatIfPulled, req)
		if s := vlanOutcome(got); s != want {
			t.Errorf("%s:\n        got  %s\n        want %s", what, s, want)
		}
		return got
	}
	// The core has the VLAN's address on an interface, and its end of the cable lists the VLAN.
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, forwarding_at) VALUES ('acme', 'core', $1, $1, $1) ON CONFLICT DO NOTHING`, noon)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, description, admin_status, oper_status, speed_bps, tagged_vlans, untagged_vlans, role, role_reason) VALUES
		('acme', 'core', 'GigabitEthernet1', 1, 6, true, '', '', 'up', 'up', 1, '{30,40}', '{1}', 'uplink', ''), ('acme', 'core', 'Vlan30', 30, 53, false, '', '', 'up', 'up', 1, '{}', '{}', 'edge', '')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'core', 'lan', '203.0.113.1', 30, 24)`)
	f.exec(`UPDATE infrastructure_neighbors SET capabilities = '{bridge,router}' WHERE org_id = 'acme' AND remote_device_id = 'core'`)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'core-dev', 'router', 0.9, 'x', '[]', 1, $1)`, noon)
	f.bind("acme", "pc", "lan", "203.0.113.50", noon, "", noon)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '00:00:5e:00:53:01', 30, '0/1', $1), ('acme', 'core', '00:00:5e:00:53:01', 30, 'GigabitEthernet1', $1),
		('other', 'edge', '00:00:5e:00:53:01', 30, '0/1', $1)`, noon)
	f.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 30, 'Guests'), ('acme', 'hq', 40, 'Staff')`)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'pc', 'Critical')`)

	// The pc is heard in VLAN 40, too, and has no address there.
	whole := want("all of it", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Vlan: 30}, "1 rest unknown; Wi-Fi Guests on 0")
	v := whole.GetVlanOff()
	if v.GetName() != "acme" || len(v.GetNetworks()) != 1 || v.GetNetworks()[0] != "203.0.113.0/24" || len(v.GetSites()) != 1 || len(whole.GetGateways()) != 1 || !whole.GetGateways()[0].GetPulled() || whole.GetGateways()[0].GetDeviceId() != "core-dev" {
		t.Errorf("it's %v, with the gateways %v", v, whole.GetGateways())
	}
	if len(v.GetServers()) != 1 || v.GetServers()[0].GetDevice().GetDevice().GetName() == "" || v.GetServers()[0].GetDevice().GetAddress() != "203.0.113.50" || v.GetServers()[0].GetOnDeviceId() != "edge-dev" {
		t.Errorf("the critical one doesn't stand by itself: %v", v.GetServers())
	}
	f.exec(`DELETE FROM device_tags WHERE org_id = 'acme'`)
	want("the cable", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-edge", Port: "0/2", Vlan: 30}, "1 rest unknown; on acme edge 1")
	want("the port", &apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/1", Vlan: 30}, "1 rest unknown; on acme edge 1; untagged")
	want("without a switch", &apiv1.WhatIfPulledRequest{SiteId: "hq", Vlan: 30}, "1 rest unknown; on acme edge 1; Wi-Fi Guests on 0")

	// The switches' ends of the cable don't list it any more. It's still there as long as somebody is heard on it.
	f.exec(`UPDATE infrastructure_interfaces SET tagged_vlans = '{40}' WHERE org_id = 'acme' AND name IN ('0/2', 'GigabitEthernet1')`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:01', 'core-dev')`)
	cable := &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-core", Port: "GigabitEthernet1", Vlan: 30}
	if _, err := b.WhatIfPulled(t.Context(), connect.NewRequest(&apiv1.WhatIfPulledRequest{DeviceId: "edge-dev", Port: "0/2", Vlan: 30})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("nobody is heard on the edge's end: %v", err)
	}
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'edge', '02:00:5e:00:00:01', 30, '0/2', $1)`, noon)
	want("heard at both ends", cable, "1 rest unknown; on acme edge 1")

	for what, req := range map[string]*apiv1.WhatIfPulledRequest{
		"a VLAN that isn't on the port": {DeviceId: "edge-dev", Port: "0/3", Vlan: 40}, "a VLAN that isn't there": {DeviceId: "edge-dev", Vlan: 77}, "no VLAN at all": {DeviceId: "edge-dev", Vlan: 5000},
	} {
		if _, err := b.WhatIfPulled(t.Context(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// vlan20 makes a large site whose switches have six devices each in VLAN 20.
func (f *fixture) vlan20(switches int) {
	f.t.Helper()
	f.networks()
	f.largeSite(switches)
	for _, sql := range pullSeed[:len(pullSeed)-2] {
		f.exec(sql, switches)
	}
	// Six ports of each switch are in VLAN 20, and four servers on each tenth switch have it next to 39 others.
	f.exec(`DELETE FROM locations WHERE org_id = 'acme' AND vlan = 20 AND infrastructure_device_id NOT LIKE '%0'`)
	f.exec(`UPDATE locations SET vlan = 20 WHERE org_id = 'acme' AND vlan = 1 AND port ~ '/[1-6]$'`)
	f.exec(`UPDATE infrastructure_interfaces SET pvid = 20, untagged_vlans = '{20}' WHERE org_id = 'acme' AND name ~ '/[1-6]$'`)
	f.exec(`UPDATE infrastructure_interfaces SET tagged_vlans = '{20}' WHERE org_id = 'acme' AND if_index BETWEEN 11 AND 48`)
	f.exec(`UPDATE bindings SET ip = ip + 3145728 WHERE org_id = 'acme' AND device_id ~ '-[1-6]$'`) // 10.16.0.0/12 becomes 10.64.0.0/12
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias, speed_bps) VALUES ('acme', 'sw1', 'Vlan20', 2020, 53, false, '', 0)`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'sw1', 'lan', '10.79.255.1', 2020, 12)`)
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at)
		SELECT 'acme', 'sw' || i, ('00:00:' || to_hex(o / 256) || ':' || to_hex(o % 256) || ':00:' || to_hex(p))::macaddr, CASE WHEN p <= 6 OR p % 10 = 0 AND o % 10 = 0 THEN 20 ELSE 1 END, 'GigabitEthernet1/0/' || CASE WHEN o > i THEN 49 WHEN o < i THEN 50 ELSE p END, now()
		FROM generate_series(1, $1::integer) i, generate_series(1, $1) o, generate_series(1, 48) p`, switches)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'sw1-device', 'router', 0.9, 'x', '[]', 1, now())`)
}

// TestIntegrationVLANOffStaysBatched is the same as the next one with few switches, and always runs. With five times as many devices, it takes as many
// queries.
func TestIntegrationVLANOffStaysBatched(t *testing.T) {
	t.Parallel()
	count := func(switches int) (queries int) {
		f := newFixture(t)
		f.vlan20(switches)
		cfg := f.pool.Config().ConnConfig.Copy()
		cfg.Tracer = countsQueries{&queries}
		conn, err := pgx.ConnectConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
		tx, err := conn.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		queries = 0
		in, err := loadVLANOff(t.Context(), tx, "acme", "hq", 20, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		o, err := whatIfVLANOff(in, &apiv1.WhatIfPulledRequest{NodeId: "d-sw1", Vlan: 20})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := whoNeeds(t.Context(), tx, "acme", o.lostTo(), o.nets, func(netip.Addr) bool { return false }, time.Now()); err != nil {
			t.Fatal(err)
		}
		if n := 6*switches + 4*(switches/10); len(o.fates) != n {
			t.Errorf("with %d switches, %d devices lose it, want %d", switches, len(o.fates), n)
		}
		return queries
	}
	if few, many := count(4), count(20); few != many || many == 0 {
		t.Errorf("4 switches take %d queries, and 20 take %d", few, many)
	}
}

// TestIntegrationVLANOffLoad measures how long somebody waits for a VLAN with 2,300 devices on 360 switches in a row. It only runs when it's asked for, with
// a Postgres of its own:
//
//	ws soak -- sh -c 'PANOPTES_LOAD_SWITCHES=360 go test -tags integration -run "^TestIntegrationVLANOffLoad$" -v ./internal/api/'
func TestIntegrationVLANOffLoad(t *testing.T) {
	switches, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_SWITCHES"))
	if switches == 0 {
		t.Skip("it only runs when it's asked for")
	}
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App)
	f.vlan20(switches)
	base.Analyze(t)
	b := f.as("acme-member").topology()
	half := switches / 2
	in20 := func(from int) int { return 6*(switches-from) + 4*(switches/10-from/10) }
	for _, tt := range []struct {
		what string
		req  *apiv1.WhatIfPulledRequest
		lost int
	}{
		{"all of it", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-sw1", Vlan: 20}, in20(0)},
		{"all of it, once more", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: "d-sw1", Vlan: 20}, in20(0)},
		{"a cable in the middle", &apiv1.WhatIfPulledRequest{SiteId: "hq", NodeId: fmt.Sprint("d-sw", half), Port: "GigabitEthernet1/0/49", OtherNodeId: fmt.Sprint("d-sw", half+1), OtherPort: "GigabitEthernet1/0/50", Vlan: 20}, in20(half)},
		{"a port", &apiv1.WhatIfPulledRequest{DeviceId: "sw2-device", Port: "GigabitEthernet1/0/3", Vlan: 20}, 1},
	} {
		start := time.Now()
		got := call(t, b.WhatIfPulled, tt.req)
		took := time.Since(start)
		v := got.GetVlanOff()
		if n := int(got.GetDevices() + v.GetLose() + v.GetLoseRestUnknown()); n != tt.lost || v.GetMayLose() > 0 {
			t.Errorf("%s: %d devices lose it, want %d, and %d may", tt.what, n, tt.lost, v.GetMayLose())
		}
		t.Logf("%s: %v; %d devices, %.0f kB", tt.what, took.Round(time.Millisecond), tt.lost, float64(proto.Size(got))/1e3)
	}
	// Where the time goes.
	slow := &everyQuery{slowQueries: slowQueries{all: map[string]slowQuery{}}}
	cfg := f.pool.Config().ConnConfig.Copy()
	cfg.Tracer = slow
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	lap := func(what string) { t.Logf("  %s: %v", what, time.Since(at).Round(time.Millisecond)); at = time.Now() }
	in, err := loadVLANOff(t.Context(), tx, "acme", "hq", 20, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	lap("reading")
	o, err := whatIfVLANOff(in, &apiv1.WhatIfPulledRequest{NodeId: "d-sw1", Vlan: 20})
	if err != nil {
		t.Fatal(err)
	}
	lap("working it out")
	if _, err := whoNeeds(t.Context(), tx, "acme", o.lostTo(), o.nets, func(netip.Addr) bool { return false }, time.Now()); err != nil {
		t.Fatal(err)
	}
	lap("who needs them")
	slices.SortFunc(slow.list, func(a, b slowQuery) int { return cmp.Compare(b.took, a.took) })
	for _, q := range slow.list[:min(8, len(slow.list))] {
		t.Logf("    %v: %.130s", q.took.Round(time.Millisecond), strings.Join(strings.Fields(q.sql), " "))
	}
	slow.explain(t, f.pool)
}

// everyQuery also notes those that weren't slow.
type everyQuery struct {
	slowQueries
	list []slowQuery
}

func (e *everyQuery) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, d pgx.TraceQueryEndData) {
	if q, ok := ctx.Value(slowKey{}).(slowQuery); ok {
		q.took = time.Duration(time.Now().UnixNano()) - q.took
		e.list = append(e.list, q)
	}
	e.slowQueries.TraceQueryEnd(ctx, conn, d)
}

func TestIntegrationVLANOffInferredPrefix(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.vlan20(3)
	// The prefix is known but no interface names its VLAN. One client has no port.
	f.exec(`DELETE FROM infrastructure_addresses WHERE org_id='acme' AND if_index=2020`)
	f.exec(`UPDATE ranges SET cidr='10.64.0.0/12' WHERE org_id='acme' AND range_id='r'`)
	f.exec(`DELETE FROM locations WHERE org_id='acme' AND mac='00:00:00:01:00:01'`)
	in, err := loadVLANOff(t.Context(), f.pool, "acme", "hq", 20, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(in.networks[20]) != 0 || !slices.ContainsFunc(in.placeless, func(x pulledMAC) bool { return x.device == "d1-1" }) {
		t.Fatalf("expected address-only d1-1 via inferred prefix, got %v, %v", in.networks[20], in.placeless)
	}
}

// An explicit prefix in another site must not suppress local inference.
func TestIntegrationVLANOffMixedPrefixes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.vlan20(3)
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme','remote','Remote','lan')`)
	f.exec(`UPDATE infrastructure_devices SET site_id='remote' WHERE org_id='acme' AND infrastructure_device_id='sw1'`)
	f.exec(`UPDATE infrastructure_addresses SET ip='192.0.2.1',prefix_length=24 WHERE org_id='acme' AND if_index=2020`)
	f.exec(`UPDATE ranges SET cidr='10.64.0.0/12' WHERE org_id='acme' AND range_id='r'`)
	f.exec(`DELETE FROM locations WHERE org_id='acme' AND mac='00:00:00:02:00:01'`)
	in, err := loadVLANOff(t.Context(), f.pool, "acme", "hq", 20, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(in.networks[20]) == 0 || !slices.ContainsFunc(in.placeless, func(x pulledMAC) bool { return x.device == "d2-1" }) {
		t.Fatalf("missing binding beside explicit prefix: %v, %v", in.networks[20], in.placeless)
	}
}
