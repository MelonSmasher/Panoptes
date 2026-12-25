//go:build integration

package api

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The page of a device says which ports aren't counted, and the one of the router for how many devices that's so. Where
// it can't be told from outside, somebody can say that the device really has it.
func TestIntegrationAnsweredInPlace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, d := range []string{"dev", "neighbor", "gw", "sw"} {
		f.device("acme", d, "active")
	}
	f.merged("acme", "before", "dev")
	f.bind("acme", "dev", "lan", "10.0.5.10", noon, "", time.Time{})
	f.bind("acme", "neighbor", "lan", "10.0.5.11", noon, "", time.Time{})
	f.bind("acme", "gw", "lan", "10.0.5.1", noon, "", time.Time{})
	f.bind("acme", "sw", "lan", "10.0.5.2", noon, "", time.Time{})
	f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', 'eth0', '10.0.5.1', '00:00:5e:00:53:01', $1, 'gw')`, noon)
	answered := func(ip, transport string, port int, protocol, over string) {
		f.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, protocol, first_at, last_at, over_job) VALUES ('acme', 'lan', $1::text::inet, $2, $3, 'w1', $4, $5, $6, $6, nullif($7, ''))`,
			ip, transport, port, make([]byte, 32), protocol, noon, over)
	}
	answered("10.0.5.10", "udp", 53, "dns", "")
	answered("10.0.5.10", "tcp", 0, "", "")
	answered("10.0.5.10", "tcp", 80, "http", "a job that found that it's over")
	answered("10.0.5.11", "udp", 53, "dns", "")
	answered("10.0.6.11", "udp", 53, "dns", "")
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
		SELECT org_id, address_space_id, ip, 'udp', 53, generation, device_id, '', 'w2', $1, $1, $1 FROM bindings WHERE org_id = 'acme' AND device_id = 'neighbor'`, noon)

	says := func(device string) (out []string) {
		t.Helper()
		r := call(t, f.as("acme-viewer").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: device})
		for _, a := range r.GetAnsweredInPlace() {
			out = append(out, fmt.Sprint(a.GetIp(), " ", a.GetTransport(), "/", a.GetPort(), " ", a.GetProtocol(), " listed ", a.GetListed()))
		}
		for _, a := range r.GetMayAnswerFor() {
			out = append(out, fmt.Sprint(a.GetAddresses(), " in ", a.GetNetwork(), ": ", a.GetTransport(), "/", a.GetPort(), " ", a.GetProtocol()))
		}
		for _, o := range r.GetOwnPorts() {
			out = append(out, fmt.Sprint(o.GetBy().GetName(), " says ", o.GetTransport(), "/", o.GetPort()))
		}
		return out
	}
	want := func(what, device string, want ...string) {
		t.Helper()
		if got := says(device); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	f.viewer()
	want("a device", "before", "10.0.5.10 tcp/0  listed false", "10.0.5.10 udp/53 dns listed false")
	want("one that has it for another worker", "neighbor", "10.0.5.11 udp/53 dns listed true")
	want("the router", "gw", "1 in 10.0.5.0/24: tcp/0 ", "2 in 10.0.5.0/24: udp/53 dns")
	want("a switch", "sw")

	b := f.as("acme-member")
	set := func(own bool) {
		t.Helper()
		call(t, b.scans().SetOwnPort, &apiv1.SetOwnPortRequest{DeviceId: "before", Transport: "udp", Port: 53, Own: own})
	}
	set(true)
	set(true)
	want("somebody has said so", "dev", "10.0.5.10 tcp/0  listed false", "10.0.5.10 udp/53 dns listed false", "acme-member says udp/53")
	set(false)
	want("and has taken it back", "dev", "10.0.5.10 tcp/0  listed false", "10.0.5.10 udp/53 dns listed false")
	var logged int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE org_id = 'acme' AND action IN ('device.port_own', 'device.port_not_own')`).Scan(&logged); err != nil || logged != 2 {
		t.Errorf("the log has %d changes, %v; want 2", logged, err)
	}
	for _, bad := range []*apiv1.SetOwnPortRequest{{DeviceId: "dev", Transport: "udp"}, {DeviceId: "dev", Transport: "sctp", Port: 1}, {DeviceId: "dev", Transport: "tcp", Port: 65536}} {
		refused(t, fmt.Sprint(bad), b.scans().SetOwnPort, bad, connect.CodeInvalidArgument, "isn't a port")
	}
}
