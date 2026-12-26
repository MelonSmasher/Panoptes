//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// triesEveryPort switches it on for acme.
func (f *fixture) triesEveryPort() {
	f.t.Helper()
	call(f.t, f.as("acme-admin").settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{Enabled: true})
}

// everyPortWorld has a network with a few computers, a printer in it, and one with a controller and a computer.
func everyPortWorld(t *testing.T, edit ...func(*Config)) *fixture {
	f := newFixture(t, edit...)
	f.networks()
	f.staffed("lan")
	now := f.clock.now()
	f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme' AND worker_id = 'w-lan'`, now)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0'), ('acme', 'plant', 'hq', 'lan', 'east', 'attached', '198.51.100.0/24', 'eth1')`)
	for id, ip := range map[string]string{"pc": "192.0.2.10", "nas": "192.0.2.11", "printer": "192.0.2.12", "plc": "198.51.100.5", "panel": "198.51.100.6"} {
		f.device("acme", id, "active")
		f.bind("acme", id, "lan", ip, now.Add(-time.Hour), "", time.Time{})
		f.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'scheduled')`, id, now.Add(time.Hour))
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) VALUES
		('acme', 'lan', '192.0.2.12', 'tcp', 9100, 1, 'printer', '', '', 'w-lan', $1, $1, $1), ('acme', 'lan', '198.51.100.5', 'tcp', 502, 1, 'plc', 'modbus', '', 'w-lan', $1, $1, $1)`, now)
	return f
}

func TestIntegrationEveryPort(t *testing.T) {
	t.Parallel()
	f := everyPortWorld(t)
	admin := f.as("acme-admin")
	get := func() *apiv1.GetEveryPortResponse {
		t.Helper()
		return call(t, admin.settings().GetEveryPort, &apiv1.GetEveryPortRequest{})
	}
	named := func(id, name string) *apiv1.Named { return &apiv1.Named{Id: id, Name: name} }
	lan := named("lan", "acme LAN")
	want := &apiv1.GetEveryPortResponse{
		Available: true,
		Estimates: []*apiv1.EveryPortEstimate{{AddressSpace: lan, Devices: 2, Days: 7, Workers: 1, ConnectionsPerHour: 780, MostPerHour: 108_000, MayBeRouted: 2}},
		Ranges: []*apiv1.EveryPortRange{
			{Range: named("office", "192.0.2.0/24"), AddressSpace: lan},
			{Range: named("plant", "198.51.100.0/24"), AddressSpace: lan, Because: named("plc", "198.51.100.5")},
		},
		Machines: &apiv1.EveryPortLeftOut{Total: 1, Devices: []*apiv1.Named{named("plc", "198.51.100.5")}},
		Printers: &apiv1.EveryPortLeftOut{Total: 1, Devices: []*apiv1.Named{named("printer", "192.0.2.12")}},
		Troubled: &apiv1.EveryPortLeftOut{}, Unscanned: &apiv1.EveryPortLeftOut{}, Neighbors: 1,
	}
	if diff := cmp.Diff(want, get(), protocmp.Transform()); diff != "" {
		t.Errorf("before anybody has decided (-want +got):\n%s", diff)
	}

	// The worker's host is in the office's network, by the interface that the eye has there. That it is, one device can show.
	f.exec(`SELECT note_guard_reach(nkey, '{"host": "h", "only": true, "open": [{"network": "192.0.2.0/24", "interface": "eth0"}], "closed": []}') FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan'`)
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 1, 'pc', 'ssh', '', 'w-lan', $1, $1, $1)`, f.clock.now())
	if e := get().GetEstimates()[0]; e.GetDevices() != 2 || e.GetMayBeRouted() != 1 || e.GetConnectionsPerHour() != 390 {
		t.Errorf("with a worker in the same network: %v", e)
	}
	f.exec(`SELECT note_guard_reach(nkey, '{"host": "h", "only": true, "open": [{"network": "192.0.2.0/24", "interface": "eth9"}], "closed": []}') FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan'`)
	if e := get().GetEstimates()[0]; e.GetMayBeRouted() != 2 {
		t.Errorf("with a worker that only has a way there: %v", e)
	}

	// One that answers nobody but its eye takes months. So it isn't among those that a round is over in a week.
	f.exec(`UPDATE enrichment_schedule SET silent = true WHERE device_id = 'nas'`)
	if e := get().GetEstimates()[0]; e.GetDevices() != 1 || e.GetSilent() != 1 {
		t.Errorf("with a silent device: %v", e)
	}
	f.exec(`UPDATE enrichment_schedule SET silent = false`)

	// A no is an answer too, and in the log.
	call(t, admin.settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{})
	call(t, admin.settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{}) // which changes nothing
	// The old way for a single device, all ports at once, doesn't come back by itself when this is switched off again.
	f.exec(`INSERT INTO enrichment_settings (org_id, device_id, profile) VALUES ('acme', 'pc', 'full')`)
	if got := get(); got.GetEnabled() || !got.GetAnswered() {
		t.Errorf("after a no: enabled %v, answered %v", got.GetEnabled(), got.GetAnswered())
	}
	f.triesEveryPort()
	if s := call(t, admin.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "pc"}).GetSettings(); s.GetAllPorts() {
		t.Errorf("after switching on, a device's own choice is %v", s)
	}
	brief := call(t, admin.settings().GetEveryPort, &apiv1.GetEveryPortRequest{Brief: true})
	if diff := cmp.Diff(&apiv1.GetEveryPortResponse{Available: true, Enabled: true, Answered: true}, brief, protocmp.Transform()); diff != "" {
		t.Errorf("in short (-want +got):\n%s", diff)
	}
	// Nobody has asked the worker before whether it can do it.
	if got := get().GetEstimates()[0].GetProblem(); got != apiv1.EveryPortEstimate_PROBLEM_OLD_WORKER {
		t.Errorf("with an old worker, the problem is %v", got)
	}
	f.exec(`SELECT note_worker_blocks(nkey, true) FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan'`)
	// Nothing has been scanned yet, and it says why: the computer has had its usual scan, and the NAS hasn't.
	f.exec(`UPDATE devices SET first_seen = $1 WHERE device_id = 'nas'`, f.clock.now())
	f.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, scanned_at, first_scan_at, looked_at) VALUES ('acme', 'pc', 'lan', $1, $1, $1)`, f.clock.now())
	f.exec(`UPDATE devices SET first_seen = $1 WHERE device_id = 'printer'`, f.clock.now().Add(-48*time.Hour))
	f.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, looked_at) VALUES ('acme', 'printer', 'lan', $1)`, f.clock.now())
	if diff := cmp.Diff(&apiv1.EveryPortStandstill{WhyNot: "range_not_scanned", Because: named("nas", "192.0.2.11")}, get().GetStandstill(), protocmp.Transform()); diff != "" {
		t.Errorf("why nothing has been scanned (-want +got):\n%s", diff)
	}
	f.exec(`UPDATE device_block_state SET looked_at = $1, last_block_at = $1 WHERE device_id = 'pc'`, f.clock.now())
	if got := get().GetStandstill(); got != nil {
		t.Errorf("after a part, it says why there's none: %v", got)
	}
	f.exec(`DELETE FROM device_block_state`)

	// A range that's left out is a stop for the server and the workers, wherever it moves, until it's taken in again.
	stops := func(want string) {
		t.Helper()
		var got string
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(address_space_id || ' ' || cidr || ' ' || reason, ', '), '') FROM block_stops WHERE org_id = 'acme' AND until_at > now() + interval '1000 years'`).Scan(&got); err != nil || got != want {
			t.Errorf("the stops are %q, %v, want %q", got, err, want)
		}
	}
	off := call(t, admin.settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "office", Off: true}).GetRange()
	if diff := cmp.Diff(&apiv1.EveryPortRange{Range: named("office", "192.0.2.0/24"), AddressSpace: lan, Off: true}, off, protocmp.Transform()); diff != "" {
		t.Errorf("a range that's left out (-want +got):\n%s", diff)
	}
	stops("lan 192.0.2.0/24 switched_off")
	var alone []string
	if err := f.pool.QueryRow(t.Context(), `SELECT leave_alone::text[] FROM worker_block_stops((SELECT nkey FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan'))`).Scan(&alone); err != nil || !slices.Equal(alone, []string{"192.0.2.0/24"}) {
		t.Errorf("the worker leaves %q alone, %v", alone, err)
	}
	if got := get(); len(got.GetEstimates()) != 0 || got.GetPrinters().GetTotal() != 0 || got.GetMachines().GetTotal() != 1 {
		t.Errorf("with nobody left to take part: %v", got)
	}
	why := call(t, admin.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "pc"}).GetScans()[0].GetBlocks().GetWhyNot()
	if why != "range_off" {
		t.Errorf("its device's page says %q", why)
	}
	f.exec(`UPDATE ranges SET cidr = '192.0.2.0/25' WHERE range_id = 'office'`)
	stops("lan 192.0.2.0/25 switched_off")
	call(t, admin.settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "office"})
	stops("")
	call(t, admin.settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "office", Off: true})
	f.exec(`DELETE FROM ranges WHERE range_id = 'office'`)
	stops("")

	refused(t, "a range that isn't there", admin.settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "office"}, connect.CodeNotFound, "no such range")
	refused(t, "another organization's", f.as("other-admin").settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "plant", Off: true}, connect.CodeNotFound, "no such range")
	refused(t, "a member", f.as("acme-member").settings().GetEveryPort, &apiv1.GetEveryPortRequest{}, connect.CodePermissionDenied, "")
}

// Until this version has it, nothing of it is to be seen, and nothing is asked of the database for it.
func TestIntegrationEveryPortIsInvisible(t *testing.T) {
	t.Parallel()
	f := everyPortWorld(t, func(c *Config) { c.noEveryPort = true })
	admin := f.as("acme-admin")
	if diff := cmp.Diff(&apiv1.GetEveryPortResponse{}, call(t, admin.settings().GetEveryPort, &apiv1.GetEveryPortRequest{}), protocmp.Transform()); diff != "" {
		t.Errorf("the settings have something (-want +got):\n%s", diff)
	}
	refused(t, "switching it on", admin.settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{Enabled: true}, connect.CodeFailedPrecondition, "can't scan every port")
	refused(t, "leaving out a range", admin.settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "office", Off: true}, connect.CodeFailedPrecondition, "can't scan every port")
	for _, trigger := range call(t, admin.notifications().GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers() {
		if trigger.GetTrigger() == string(alert.EveryPort) {
			t.Error("there's an alert about it")
		}
	}
	for _, typ := range call(t, admin.events().ListEvents, &apiv1.ListEventsRequest{}).GetTypes() {
		if roundTypes[typ] {
			t.Errorf("the log can be filtered by %s", typ)
		}
	}
	// Somebody switched it on while the setting still named some. A no is written all the same, because the workers go by what's stored.
	f.exec(`UPDATE organizations SET whole_blocks = true, every_port_answered = true, every_port_names = '{pc}' WHERE org_id = 'acme'`)
	call(t, admin.settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{})
	var stored bool
	if err := f.pool.QueryRow(t.Context(), `SELECT whole_blocks FROM organizations WHERE org_id = 'acme'`).Scan(&stored); err != nil || stored {
		t.Errorf("after a no, it's still stored as on: %v, %v", stored, err)
	}
	f.found("pc", "192.0.2.10", 41235, f.clock.now())
	for _, e := range call(t, admin.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "pc"}).GetEntries() {
		if e.GetPortsFound() != nil {
			t.Error("the timeline has a round")
		}
	}
}

// found adds an open port that a round came across.
func (f *fixture) found(device, ip string, port int, at time.Time) {
	f.t.Helper()
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', $1, 'tcp', $2, 1, $3, 'http', 'Fern', '', 'w-lan', $4, $4, $4)`, ip, port, device, at)
	f.exec(`INSERT INTO round_finds (org_id, job_id, address_space_id, ip, port, device_id, found_at, ended_at) VALUES ('acme', 'part', 'lan', $1, $2, $3, $4, $4::timestamptz + interval '1 minute')`, ip, port, device, at)
}

func TestIntegrationTimelineOfARound(t *testing.T) {
	t.Parallel()
	f := everyPortWorld(t)
	f.device("acme", "old", "active")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'old', 'pc', now())`)
	when := f.clock.now().Add(-10 * time.Minute).Truncate(time.Second)
	f.found("pc", "192.0.2.10", 41235, when)
	f.found("old", "192.0.2.10", 50022, when)
	// This one has closed since, so nobody can say any more what it was.
	f.exec(`DELETE FROM active_services WHERE port = 50022`)
	// And this one a usual scan found.
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 1, 'pc', 'ssh', '', 'w-lan', $1, $1, $1)`, when)

	var got []*apiv1.TimelineEntry
	for _, e := range call(t, f.as("acme-member").devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "pc"}).GetEntries() {
		if e.GetAddressGained() == nil {
			got = append(got, e)
		}
	}
	want := []*apiv1.TimelineEntry{
		{At: timestamp(ptr(when.Add(time.Minute))), What: &apiv1.TimelineEntry_PortsFound_{PortsFound: &apiv1.TimelineEntry_PortsFound{Total: 2, Ports: []*apiv1.TimelineEntry_PortsFound_Port{
			{Port: 41235, Protocol: "http", Label: "Fern"}, {Port: 50022},
		}}}},
		{At: timestamp(&when), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: &apiv1.TimelineEntry_ServiceChange{Protocol: "ssh", Port: 22, Transport: "tcp"}}},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// Somebody has changed the setting, and only restarted the API. The page is about the devices that the role results goes by, and there's no yes until
// both have the same. A no always works.
func TestIntegrationEveryPortWithAnotherSetting(t *testing.T) {
	t.Parallel()
	f := everyPortWorld(t)
	admin := f.as("acme-admin")
	set := func(on bool) error {
		_, err := admin.settings().SetWholeBlocks(t.Context(), connect.NewRequest(&apiv1.SetWholeBlocksRequest{Enabled: on}))
		return err
	}
	is := func(when string, enabled, differs bool, trial ...string) {
		t.Helper()
		got := call(t, admin.settings().GetEveryPort, &apiv1.GetEveryPortRequest{})
		var ids []string
		for _, d := range got.GetTrial().GetDevices() {
			ids = append(ids, d.GetId())
		}
		if !got.GetAvailable() || got.GetEnabled() != enabled || got.GetSettingDiffers() != differs || !slices.Equal(ids, trial) {
			t.Errorf("%s: available %v, enabled %v, differs %v, for %q", when, got.GetAvailable(), got.GetEnabled(), got.GetSettingDiffers(), ids)
		}
	}
	is("before results has said anything", false, false)
	f.exec(`UPDATE organizations SET whole_blocks = true, every_port_names = '{pc}', every_port_results = '{pc}' WHERE org_id = 'acme'`)
	is("results still has a list", true, true, "pc")
	if err := set(false); err != nil {
		t.Errorf("no: %v", err)
	}
	is("after a no", false, true, "pc")
	if err := set(true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("yes: %v", err)
	}
	f.exec(`UPDATE organizations SET every_port_results = '{}' WHERE org_id = 'acme'`)
	if err := set(true); err != nil {
		t.Errorf("yes, with the same setting: %v", err)
	}
	is("with the same setting", true, false)
}
