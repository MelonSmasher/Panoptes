//go:build integration

package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func (b *browser) scans() apiv1connect.ScanServiceClient {
	return apiv1connect.NewScanServiceClient(b, b.f.web.URL)
}

// scansText is one line that says how it stands in each address space.
func (f *fixture) scansText(scans []*apiv1.DeviceScan) string {
	var out []string
	for _, d := range scans {
		line := d.GetAddressSpace().GetId() + " " + strings.ToLower(strings.TrimPrefix(d.GetState().String(), "SCAN_STATE_"))
		if d.GetDueAt() != nil {
			line += fmt.Sprintf(" in %v", d.GetDueAt().AsTime().Sub(f.clock.now()))
		}
		if d.GetAgain() {
			line += " and again"
		}
		if d.GetCancelled() {
			line += " and cancelled"
		}
		if d.GetLastFinishedAt() != nil {
			line += fmt.Sprintf(", %s %v ago by %s", strings.ToLower(strings.TrimPrefix(d.GetLastOutcome().String(), "SCAN_OUTCOME_")),
				f.clock.now().Sub(d.GetLastFinishedAt().AsTime()), d.GetLastWorker().GetName())
		}
		if d.GetLastSilent() {
			line += ", silent"
		}
		if d.GetLastCancelled() {
			line += ", somebody cancelled it"
		}
		if n := d.GetStoppedAnswering(); n > 0 {
			line += fmt.Sprintf(", stopped answering %d times", n)
		}
		for _, r := range d.GetLastRefused() {
			line += fmt.Sprintf(", not %s: %s", r.GetIp(), strings.ToLower(strings.TrimPrefix(r.GetReason().String(), "SCAN_REFUSAL_")))
		}
		if w := d.GetWithheld(); w != nil {
			line += strings.TrimSuffix(fmt.Sprintf(", not asked: %s %s", strings.ToLower(strings.TrimPrefix(w.GetReason().String(), "REASON_")), w.GetIp()), " ")
		}
		out = append(out, line)
	}
	return strings.Join(out, "; ")
}

// staffed gives an address space of acme a worker that has enrolled.
func (f *fixture) staffed(space string) {
	f.t.Helper()
	_, nkey := natstest.NewUser(f.t)
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w-' || $1::text, 'Scanner ' || $1::text)`, space)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', 'w-' || $1::text, $2, $3)`, space, nkey, f.clock.now())
	f.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w-' || $1::text, $1::text)`, space)
}

func TestIntegrationScans(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "before", "dev")
	f.device("other", "theirs", "active")
	b := f.as("acme-admin")
	want := func(what, text string) {
		t.Helper()
		// Everyone can see it, and by any ID that the device has had.
		for _, id := range []string{"dev", "before"} {
			if got := f.scansText(call(t, f.as("acme-member").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: id}).GetScans()); got != text {
				t.Errorf("%s: got %q, want %q", what, got, text)
			}
		}
	}
	now := func(want string) {
		t.Helper()
		if got := f.scansText(call(t, b.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: "before"}).GetScans()); got != want {
			t.Errorf("after asking for a scan: got %q, want %q", got, want)
		}
	}
	notNow := func(what, says string) {
		t.Helper()
		refused(t, what, b.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: "dev"}, connect.CodeFailedPrecondition, says)
	}
	want("a device without an address", "")
	notNow("a device without an address", "no address")
	f.bind("acme", "dev", "lan", "192.0.2.10", noon, "", time.Time{})
	want("an address on the internet", "lan not_ours")
	notNow("an address on the internet", "somebody else's")
	call(t, b.settings().AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "192.0.2.0/24"})
	want("nobody to do it", "lan no_worker")
	notNow("nobody to do it", "no worker for acme LAN")
	f.staffed("lan")
	f.exec(`INSERT INTO unsettled_addresses (org_id, address_space_id, ip, since) VALUES ('acme', 'lan', '192.0.2.10', $1)`, noon)
	want("an address that keeps changing hands", "lan unsettled")
	notNow("an address that keeps changing hands", "keeps changing hands")
	f.exec(`DELETE FROM unsettled_addresses`)
	now("lan planned in 0s")

	// What the role results does.
	f.exec(`UPDATE enrichment_schedule SET job_id = 'j', issued_at = $1::timestamptz, due_at = $1::timestamptz + interval '90 minutes'`, f.clock.now())
	want("underway", "lan underway")
	f.clock.advance(time.Second)
	now("lan underway and again")
	now("lan underway and again")
	f.exec(`UPDATE enrichment_schedule SET finished_at = $1::timestamptz, outcome = 'cut_short', due_at = $1::timestamptz + interval '2 hours', asked_at = NULL`, f.clock.now())
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id)
		VALUES ('acme', 'j', 'dev', 'lan', $1, $1, '', $1, 'cut_short', 'w-lan')`, f.clock.now())
	want("done", "lan planned in 2h0m0s, cut_short 0s ago by Scanner lan")
	f.exec(`UPDATE enrichment_schedule SET silent = true, refusals = '[{"ip": "192.0.2.11", "why": "forbidden"}, {"ip": "2001:db8::1", "why": "news"}]'`)
	want("some of it wasn't looked at", "lan planned in 2h0m0s, cut_short 0s ago by Scanner lan, silent, not 192.0.2.11: forbidden, not 2001:db8::1: unspecified")
	f.exec(`UPDATE enrichment_schedule SET silent = false, refusals = '[]', withheld = 'address', withheld_ip = '192.0.2.12'`)
	want("one of its addresses isn't scanned", "lan planned in 2h0m0s, cut_short 0s ago by Scanner lan, not asked: address 192.0.2.12")
	f.exec(`UPDATE enrichment_schedule SET withheld = 'machine', withheld_ip = NULL`)
	want("it may be a machine", "lan planned in 2h0m0s, cut_short 0s ago by Scanner lan, not asked: machine")
	f.exec(`UPDATE enrichment_schedule SET withheld = NULL`)

	f.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '192.0.2.0/24')`)
	want("excluded", "lan excluded, cut_short 0s ago by Scanner lan")
	notNow("excluded", "excluded")
	f.exec(`DELETE FROM exclusions`)
	now("lan planned in 0s, cut_short 0s ago by Scanner lan")

	// Settings.
	settings := func(what string, s *apiv1.ScanSettings, text string) {
		t.Helper()
		resp := call(t, b.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "before", Settings: s})
		read := call(t, f.as("acme-member").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}).GetSettings()
		if s == nil {
			s = &apiv1.ScanSettings{}
		}
		if !proto.Equal(resp.GetSettings(), s) || !proto.Equal(read, s) {
			t.Errorf("%s: it says %v, and then %v", what, resp.GetSettings(), read)
		}
		if got := f.scansText(resp.GetScans()); got != text {
			t.Errorf("%s: got %q, want %q", what, got, text)
		}
	}
	settings("less often", &apiv1.ScanSettings{EveryHours: 2160, AllPorts: true}, "lan planned in 2160h0m0s, cut_short 0s ago by Scanner lan")
	settings("off", &apiv1.ScanSettings{Off: true}, "lan off, cut_short 0s ago by Scanner lan")
	notNow("off", "switched off")
	settings("as usual", nil, "lan planned in 0s, cut_short 0s ago by Scanner lan")
	refused(t, "too seldom", b.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "dev", Settings: &apiv1.ScanSettings{EveryHours: 2161}}, connect.CodeInvalidArgument, "90 days")

	// Who may, and whose.
	for name, code := range map[string]connect.Code{"acme-member": connect.CodePermissionDenied, "": connect.CodeUnauthenticated} {
		who := f.browser()
		if name != "" {
			who = f.as(name)
		} else {
			refused(t, "looking by nobody", who.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}, code, "")
		}
		refused(t, "a scan by "+name, who.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: "dev"}, code, "")
		refused(t, "settings by "+name, who.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "dev"}, code, "")
	}
	for _, id := range []string{"theirs", "nothing", ""} {
		refused(t, "looking at "+id, b.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: id}, connect.CodeNotFound, "no device")
		refused(t, "scanning "+id, b.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: id}, connect.CodeNotFound, "no device")
		refused(t, "changing "+id, b.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: id}, connect.CodeNotFound, "no device")
	}
}

// A scan that's underway is cancelled until the worker has stopped, and one that waits is taken out of the queue.
func TestIntegrationCancelAScan(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.10", f.clock.now(), "", time.Time{})
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24') ON CONFLICT DO NOTHING`)
	f.staffed("lan")
	b := f.as("acme-admin")
	cancel := func(want string) {
		t.Helper()
		if got := f.scansText(call(t, b.scans().CancelScan, &apiv1.CancelScanRequest{DeviceId: "dev"}).GetScans()); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	nothing := func(what string) {
		t.Helper()
		refused(t, what, b.scans().CancelScan, &apiv1.CancelScanRequest{DeviceId: "dev"}, connect.CodeFailedPrecondition, "isn't being scanned")
	}
	nothing("nobody has asked for a scan")
	call(t, b.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: "dev"})
	cancel("lan planned in 24h0m0s")
	nothing("it has been taken back")

	now := f.clock.now()
	f.exec(`UPDATE enrichment_schedule SET job_id = 'j1', issued_at = $1, asked_at = NULL, due_at = $1::timestamptz + interval '2 hours'`, now)
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, lost_at, job) VALUES ('acme', 'j1', 'dev', 'lan', $1, $1, $1::timestamptz + interval '2 hours', '')`, now)
	cancel("lan underway and cancelled")
	nothing("it has been cancelled")
	// How the last one ended.
	for want, set := range map[string]string{
		"lan planned in 24h0m0s, cancelled 0s ago by Scanner lan, somebody cancelled it":     `outcome = 'cancelled', cancelled = true, stopped_at = NULL, stopped_looks = 0`,
		"lan planned in 24h0m0s, complete 0s ago by Scanner lan, somebody cancelled it":      `outcome = 'complete', cancelled = true, stopped_at = NULL, stopped_looks = 0`,
		"lan planned in 24h0m0s, cut_short 0s ago by Scanner lan, stopped answering 2 times": `outcome = 'cut_short', cancelled = false, stopped_at = $1, stopped_looks = 2`,
		"lan planned in 24h0m0s, cut_short 0s ago by Scanner lan":                            `outcome = 'cut_short', cancelled = false, stopped_at = $1::timestamptz - interval '1 day', stopped_looks = 2`,
	} {
		f.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'complete', worker_id = 'w-lan'`, now)
		f.exec(`UPDATE enrichment_schedule SET finished_at = $1, due_at = $1::timestamptz + interval '1 day', `+set, now)
		if got := f.scansText(call(t, b.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}).GetScans()); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	refused(t, "a member cancels", f.as("acme-member").scans().CancelScan, &apiv1.CancelScanRequest{DeviceId: "dev"}, connect.CodePermissionDenied, "")
}

func TestIntegrationWholeBlocksAPI(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.10", f.clock.now(), "", time.Time{})
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24') ON CONFLICT DO NOTHING`)
	f.staffed("lan")
	admin, member := f.as("acme-admin"), f.as("acme-member")

	// Default installation setting is off.
	gotSet := call(t, admin.settings().GetSettings, &apiv1.GetSettingsRequest{})
	if gotSet.GetWholeBlocks() {
		t.Fatal("whole_blocks should default to false")
	}
	// ScanAllPorts fails while whole_blocks is off.
	refused(t, "while off", admin.scans().ScanAllPorts, &apiv1.ScanAllPortsRequest{DeviceId: "dev"}, connect.CodeFailedPrecondition, "switched off")
	// Members cannot change whole_blocks or call ScanAllPorts.
	refused(t, "member SetWholeBlocks", member.settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{Enabled: true}, connect.CodePermissionDenied, "")
	refused(t, "member ScanAllPorts", member.scans().ScanAllPorts, &apiv1.ScanAllPortsRequest{DeviceId: "dev"}, connect.CodePermissionDenied, "")

	// Enable whole_blocks, but worker w-lan does not yet support blocks (old worker).
	f.triesEveryPort()
	if !call(t, admin.settings().GetSettings, &apiv1.GetSettingsRequest{}).GetWholeBlocks() {
		t.Fatal("whole_blocks should now be true")
	}
	f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme' AND worker_id = 'w-lan'`, f.clock.now())
	f.exec(`SELECT note_worker_blocks(nkey, false) FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan' AND revoked_at IS NULL`)
	refused(t, "old worker", admin.scans().ScanAllPorts, &apiv1.ScanAllPortsRequest{DeviceId: "dev"}, connect.CodeFailedPrecondition, "older worker")

	// Upgrade worker -> ScanAllPorts succeeds and reports BlockCoverage.
	f.exec(`SELECT note_worker_blocks(nkey, true) FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan' AND revoked_at IS NULL`)
	resp := call(t, admin.scans().ScanAllPorts, &apiv1.ScanAllPortsRequest{DeviceId: "dev"})
	if len(resp.GetScans()) != 1 {
		t.Fatalf("scans = %v", resp.GetScans())
	}
	bc := resp.GetScans()[0].GetBlocks()
	if !bc.GetEnabled() || !bc.GetManualRunning() || bc.GetTotalPorts() != 65535 || bc.GetUdpAsked() == 0 || bc.GetTargetIp() != "192.0.2.10" {
		t.Errorf("unexpected BlockCoverage: %+v", bc)
	}
}

// A device that stopped answering while every port was tried gets that again only if an administrator says so.
func TestIntegrationAllowAllPorts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24') ON CONFLICT DO NOTHING`)
	f.staffed("lan")
	f.exec(`UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`)
	f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme' AND worker_id = 'w-lan'`, f.clock.now())
	f.exec(`SELECT note_worker_blocks(nkey, true) FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan' AND revoked_at IS NULL`)
	for i, id := range []string{"plug", "printer"} {
		f.device("acme", id, "active")
		f.bind("acme", id, "lan", fmt.Sprintf("192.0.2.%d", 10+i), f.clock.now(), "", time.Time{})
		f.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'scheduled')`, id, f.clock.now().Add(time.Hour))
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.11', 'tcp', 9100, 1, 'printer', '', '', '', 'w-lan', $1, $1, $1)`, f.clock.now())
	admin, member := f.as("acme-admin").scans(), f.as("acme-member").scans()
	blocks := func(id string) *apiv1.BlockCoverage {
		t.Helper()
		scans := call(t, admin.GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: id}).GetScans()
		if len(scans) != 1 {
			t.Fatalf("%d scans", len(scans))
		}
		return scans[0].GetBlocks()
	}
	ask := func(id string) *apiv1.AllowAllPortsRequest { return &apiv1.AllowAllPortsRequest{DeviceId: id} }
	refused(t, "nothing keeps it from that", admin.AllowAllPorts, ask("plug"), connect.CodeFailedPrecondition, "nothing keeps")
	f.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, harm_count, blocked_off, blocked_reason)
		SELECT 'acme', id, 'lan', 3, true, 'harm_suspected' FROM unnest(ARRAY['plug', 'printer']) id`)
	if b := blocks("plug"); b.GetWhyNot() != "harm_suspected" || !b.GetMayAllow() {
		t.Errorf("switched off: %v", b)
	}
	refused(t, "a member", member.AllowAllPorts, ask("plug"), connect.CodePermissionDenied, "")
	call(t, admin.AllowAllPorts, ask("plug"))
	if b := blocks("plug"); b.GetWhyNot() != "" || b.GetMayAllow() {
		t.Errorf("allowed again: %v", b)
	}
	if b := blocks("printer"); b.GetWhyNot() != "printer" || b.GetMayAllow() {
		t.Errorf("a printer: %v", b)
	}
	refused(t, "a printer", admin.AllowAllPorts, ask("printer"), connect.CodeFailedPrecondition, "printers never")
}

// A controller refuses its port while somebody else is connected. It's still among the services, and the answer says why it may not be there.
func TestIntegrationBusyPorts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "plc", "active")
	f.bind("acme", "plc", "lan", "192.0.2.10", f.clock.now(), "", time.Time{})
	since, last := f.clock.now().Add(-30*time.Hour), f.clock.now().Add(-6*time.Hour)
	for _, port := range []int{80, 502} {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', '192.0.2.10', 'tcp', $1, 1, 'plc', $3, '', '', '', 'w-lan', $2, $2, $2)`, port, since, map[int]string{80: "http"}[port])
		f.exec(`INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told)
			VALUES ('acme', 'lan', '192.0.2.10', 'tcp', $1, 'plc', 'w-lan', 'x', $2, $3, true, false)`, port, since, last)
	}
	busy := call(t, f.as("acme-member").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "plc"}).GetBusyPorts()
	if len(busy) != 1 || busy[0].GetPort() != 502 || busy[0].GetIp() != "192.0.2.10" || !busy[0].GetSince().AsTime().Equal(since) || !busy[0].GetLastAt().AsTime().Equal(last) || busy[0].GetAddressSpace().GetId() != "lan" {
		t.Errorf("busy: %v", busy)
	}
}
