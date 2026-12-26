//go:build integration

package api

import (
	"encoding/csv"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// healthy gives the switches of f.ending ports with errors, and ports with power. Other organizations have the same ones, with
// other numbers.
func (f *fixture) healthy() {
	f.t.Helper()
	f.ending()
	day := func(ago int) string { return noon.UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	for org, times := range map[string]int{"acme": 1, "other": 7} {
		f.exec(`INSERT INTO port_counters (org_id, infrastructure_device_id, port, in_errors, out_errors, read_at, judged_at, clean_since, counted_since)
			SELECT $1, d, p, 5000, 0, at, at, at, counted FROM (VALUES ('edge', '0/1', $2::timestamptz, $3::timestamptz), ('edge', '0/2', $2, $4), ('edge', '0/3', $3, $3), ('edge', '0/10', $2, NULL),
				('core', 'GigabitEthernet1', $2, $4)) x (d, p, at, counted)`,
			org, noon.Add(-time.Hour), noon.Add(-3*24*time.Hour), noon.Add(-4*time.Hour))
		f.exec(`INSERT INTO port_errors (org_id, infrastructure_device_id, port, day, errors, damaged) SELECT $1, d, p, day::date, errors * $2::integer, damaged * $2::integer FROM (VALUES
			('edge', '0/1', $3, 1200, 1100), ('edge', '0/1', $4, 40, 0), ('edge', '0/1', $5, 9000, 9000), ('edge', '0/2', $5, 9000, 0), ('core', 'GigabitEthernet1', $4, 7000000000, 0)) x (d, p, day, errors, damaged)`,
			org, times, day(1), day(0), day(2))
		f.exec(`INSERT INTO port_power (org_id, infrastructure_device_id, port, read_at, unit, state, class, milliwatts, denied_at)
			SELECT $1, d, p, at, 1, state, class, milliwatts * $4::integer, at FROM (VALUES ('edge', '0/1', $2::timestamptz, 'delivering', 3, 6200), ('edge', '0/2', $2, 'searching', NULL, NULL),
				('edge', '0/3', $3, 'delivering', 1, 1000), ('edge', '0/10', $2, 'delivering', 2, NULL)) x (d, p, at, state, class, milliwatts)`,
			org, noon.Add(-time.Hour), noon.Add(-3*24*time.Hour), times)
		f.exec(`INSERT INTO power_units (org_id, infrastructure_device_id, unit, read_at, capacity, used) VALUES
			($1, 'edge', 1, $2, 740, 210), ($1, 'edge', 2, $2, 190, 3800), ($1, 'edge', 3, $3, 740, 100)`, org, noon.Add(-time.Hour), noon.Add(-3*24*time.Hour))
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, first_seen, last_seen, current, med)
			VALUES ($1, 'edge', '0/10', 'lldp', 'h', '1', 'phone-7', $2, $2, true, '{"class": 3, "power": 6400}')`, org, noon)
	}
}

// How ports are doing is on the switch's page, in the list of ports and in its file.
func TestIntegrationHowPortsAreDoing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.healthy()
	b := f.as("acme-member")
	read := timestamppb.New(noon.Add(-time.Hour))
	since := timestamppb.New(yesterday(noon))
	type doing struct {
		errors *apiv1.PortErrors
		power  *apiv1.PortPower
	}
	want := map[string]doing{
		"0/1": {&apiv1.PortErrors{Count: 1240, Damaged: 1100, Since: since}, &apiv1.PortPower{State: "delivering", Class: proto.Uint32(3), Milliwatts: proto.Uint32(6200), ReadAt: read}},
		"0/2": {&apiv1.PortErrors{Since: timestamppb.New(noon.Add(-4 * time.Hour))}, &apiv1.PortPower{State: "searching", ReadAt: read}}, // it's only been counted since then
		"0/3": {},                                                                                                                        // it was asked days ago
		// There's nothing yet to compare its 5,000 errors with.
		"0/10": {nil, &apiv1.PortPower{State: "delivering", Class: proto.Uint32(2), ReadAt: read, AsksMilliwatts: proto.Uint32(6400)}},
		"lag1": {},
	}
	same := func(where string, p *apiv1.GetSwitchResponse_Port) {
		t.Helper()
		w := want[p.GetName()]
		if diff := cmp.Diff(w.errors, p.GetErrors(), protocmp.Transform()) + cmp.Diff(w.power, p.GetPower(), protocmp.Transform()); diff != "" {
			t.Errorf("port %s %s (-want +got):\n%s", p.GetName(), where, diff)
		}
	}
	got, err := b.devices().GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "edge-dev"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Msg.GetPorts()) != len(want) {
		t.Errorf("it has %d ports", len(got.Msg.GetPorts()))
	}
	for _, p := range got.Msg.GetPorts() {
		same("of the switch", p)
	}
	units := &apiv1.GetSwitchResponse{PowerUnits: []*apiv1.GetSwitchResponse_PowerUnit{{Unit: 1, UsedWatts: 210, CapacityWatts: 740, ReadAt: read}}}
	if diff := cmp.Diff(units, &apiv1.GetSwitchResponse{PowerUnits: got.Msg.GetPowerUnits()}, protocmp.Transform()); diff != "" {
		t.Errorf("the units (-want +got):\n%s", diff)
	}

	list := func(req *apiv1.ListPortsRequest) *apiv1.ListPortsResponse {
		t.Helper()
		resp, err := b.ports().ListPorts(t.Context(), connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	for _, p := range list(&apiv1.ListPortsRequest{DeviceId: "edge-dev"}).GetPorts() {
		same("in the list", p.GetPort())
	}
	for name, tt := range map[string]struct {
		req  *apiv1.ListPortsRequest
		want string
	}{
		"with errors, the worst first": {&apiv1.ListPortsRequest{WithErrors: true}, "core 1, edge 0/1"},
		"of one switch":                {&apiv1.ListPortsRequest{WithErrors: true, DeviceId: "edge-dev"}, "edge 0/1"},
		"that are up":                  {&apiv1.ListPortsRequest{WithErrors: true, State: apiv1.PortState_PORT_STATE_UP}, "core 1, edge 0/1"},
		"that are free":                {&apiv1.ListPortsRequest{WithErrors: true, FreeDays: 1}, ""},
	} {
		resp := list(tt.req)
		if got := listedPorts(resp); got != tt.want || int(resp.GetTotal()) != len(resp.GetPorts()) {
			t.Errorf("ports %s: got %q, %d in all, want %q", name, got, resp.GetTotal(), tt.want)
		}
	}

	file := b.portFile(url.Values{"format": {"csv"}, "with_errors": {"true"}, "device_id": {"edge-dev"}})
	rows, err := csv.NewReader(strings.NewReader(file.body)).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("the file has %q, %v", rows, err)
	}
	if got := inColumns(t, rows, 1, "errors_since_yesterday", "damaged_since_yesterday", "power_milliwatts", "power_class"); got != "1240 1100 6200 3" || len(rows[0]) != len(rows[1]) {
		t.Errorf("the file has %q", got)
	}
}

// The power of a port is that of whoever gets it.
func TestIntegrationPowerOfADevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.healthy()
	b := f.as("acme-member")
	power := func(id string) []*apiv1.PortPower {
		t.Helper()
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		var list []*apiv1.PortPower
		for _, l := range d.GetLocations() {
			if l.GetPower() != nil {
				list = append(list, l.GetPower())
			}
		}
		return list
	}
	if got := power("pc"); len(got) > 0 {
		t.Errorf("a computer behind a telephone gets %v", got)
	}
	f.exec(`UPDATE infrastructure_neighbors SET current = false WHERE port = '0/1'`)
	if got := power("pc"); len(got) != 2 || got[0].GetMilliwatts() != 6200 || got[0].GetClass() != 3 { // it's there with two MAC addresses
		t.Errorf("the only device on the port gets %v", got)
	}
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		VALUES ('acme', '00:00:5e:00:53:60', 30, 'edge', 'edge-dev', '0/1', $1, $1, true)`, noon)
	if got := power("pc"); len(got) > 0 {
		t.Errorf("one of two devices on the port gets %v", got)
	}
	f.exec(`DELETE FROM locations WHERE mac = '00:00:5e:00:53:60'`)
	f.exec(`UPDATE port_power SET state = 'searching', milliwatts = 0`)
	if got := power("pc"); len(got) > 0 {
		t.Errorf("a device that needs none gets %v", got)
	}
}
