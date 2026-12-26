//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// scanText is what's said about scanning a range, in one line.
func scanText(p *apiv1.PortScan) string {
	out := strings.ToLower(strings.TrimPrefix(p.GetState().String(), "STATE_"))
	if w := p.GetWorker(); w != nil {
		out += " by " + w.GetName()
	}
	return out + changeText(p.GetChange())
}

func changeText(c *apiv1.GuardChange) string {
	if c == nil {
		return ""
	}
	out := fmt.Sprintf(", %s on %q: %q %q", strings.ToLower(strings.TrimPrefix(c.GetKind().String(), "KIND_")), c.GetHost(), c.GetInterface(), c.GetNetwork())
	if c.GetNoWorkerSection() {
		out += ", without a section"
	}
	if c.GetCanAllow() {
		out += ", allows"
	}
	if a := c.GetAddresses(); a != nil {
		out += fmt.Sprintf(", %s %v", a.GetAgent(), a.GetNats())
	}
	return out
}

func TestIntegrationWhetherARangeIsScanned(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	b := f.as("acme-admin")
	settings := onVLAN("east", "vlan30", "192.0.2.0/24")
	check := func(what, want string) {
		t.Helper()
		got := call(t, b.settings().CheckRange, &apiv1.CheckRangeRequest{RangeId: "", Settings: settings})
		if text := scanText(got.GetPortScan()); text != want {
			t.Errorf("%s, before it's saved: got %q, want %q", what, text, want)
		}
	}
	check("no worker", "no_worker")
	r := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: settings}).GetRange()
	if got := scanText(r.GetPortScan()); got != "no_worker" {
		t.Errorf("right after it was added: %q", got)
	}
	want := func(what, want string) {
		t.Helper()
		ranges := call(t, b.settings().GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()
		i := slices.IndexFunc(ranges, func(x *apiv1.Range) bool { return x.GetRangeId() == r.GetRangeId() })
		if got := scanText(ranges[i].GetPortScan()); got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
		got := call(t, b.settings().CheckRange, &apiv1.CheckRangeRequest{RangeId: r.GetRangeId(), Settings: settings})
		if text := scanText(got.GetPortScan()); text != want {
			t.Errorf("%s, as a change: got %q, want %q", what, text, want)
		}
	}
	f.staffed("lab")
	want("a worker for another address space", "no_worker")
	f.staffed("lan")
	want("one that has never been heard from", "worker_offline by Scanner lan")
	f.exec(`UPDATE workers SET checked_at = $1`, f.clock.now())
	want("without a guard, or with an older one", "scanned by Scanner lan")
	reach := func(only bool, open, closed string) {
		t.Helper()
		f.exec(`SELECT note_guard_reach((SELECT nkey FROM worker_keys WHERE worker_id = 'w-lan'), jsonb_build_object('host', 'scanner', 'only', $1::boolean, 'open', $2::jsonb, 'closed', $3::jsonb))`, only, open, closed)
	}
	const vlan30, wider, half, other = `[{"network": "192.0.2.0/24", "interface": "vlan30"}]`, `[{"network": "192.0.0.0/16", "interface": "eno1"}]`,
		`[{"network": "192.0.2.128/25", "interface": "eno1"}]`, `[{"network": "198.51.100.0/24", "interface": "vlan10"}]`
	reach(true, vlan30, `[]`)
	want("it's in the list", "scanned by Scanner lan")
	reach(true, wider, `[]`)
	want("a wider one is in the list", "scanned by Scanner lan")
	reach(true, other, vlan30)
	want("another VLAN is", `guarded by Scanner lan, worker_vlan on "scanner": "vlan30" "192.0.2.0/24"`)
	reach(true, other, `[]`)
	want("a network that isn't one of the VLANs", `guarded by Scanner lan, worker_routed on "scanner": "" "192.0.2.0/24"`)
	reach(true, half, `[]`)
	want("half of it", `partly by Scanner lan, worker_routed on "scanner": "" "192.0.2.0/24"`)
	reach(false, `[]`, vlan30)
	want("nothing about a worker at all", `guarded by Scanner lan, worker_vlan on "scanner": "vlan30" "192.0.2.0/24", without a section`)
	reach(false, `[]`, other)
	want("only the VLANs are closed", "scanned by Scanner lan")
	f.exec(`SELECT note_guard_reach((SELECT nkey FROM worker_keys WHERE worker_id = 'w-lan'), jsonb_build_object('host', 'scanner', 'only', false, 'open', '[]'::jsonb, 'closed', $1::jsonb, 'allows', true))`, vlan30)
	want("a guard that has the command", `guarded by Scanner lan, worker_vlan on "scanner": "vlan30" "192.0.2.0/24", without a section, allows`)
	for _, w := range call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
		if w.GetGuardCanAllow() != (w.GetWorkerId() == "w-lan") {
			t.Errorf("%s has a guard with the command: %v", w.GetName(), w.GetGuardCanAllow())
		}
	}
	// Another worker gets there.
	reach(true, other, vlan30)
	f.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w-lab', 'lan')`)
	want("a second worker", "scanned by Scanner lab")
	f.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'w-lab'`, f.clock.now().Add(-time.Hour))
	want("a second one that's offline", `guarded by Scanner lan, worker_vlan on "scanner": "vlan30" "192.0.2.0/24"`)

	f.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', NULL, '192.0.0.0/16')`)
	want("excluded", "excluded")
	f.exec(`UPDATE exclusions SET cidr = '192.0.2.7'`)
	want("one address is excluded", `guarded by Scanner lan, worker_vlan on "scanner": "vlan30" "192.0.2.0/24"`)

	// Somebody switches it off, here and for the same network at another eye.
	settings.SkipPortScan = true
	saved := call(t, b.settings().UpdateRange, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: settings}).GetRange()
	if !saved.GetSettings().GetSkipPortScan() || scanText(saved.GetPortScan()) != "off" {
		t.Errorf("switched off, it's %v", saved)
	}
	want("switched off", "off")
	settings.SkipPortScan = false
	got := call(t, b.settings().CheckRange, &apiv1.CheckRangeRequest{RangeId: r.GetRangeId(), Settings: settings})
	if text := scanText(got.GetPortScan()); !strings.HasPrefix(text, "guarded") {
		t.Errorf("before it's switched on again: %q", text)
	}
	call(t, b.settings().UpdateRange, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: settings})
	twin := onVLAN("west", "vlan30", "192.0.2.0/24")
	twin.SkipPortScan = true
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: twin})
	want("switched off at the other eye", "off")

	// A device's page says so too.
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.10", noon, "", time.Time{})
	if got := f.scansText(call(t, b.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}).GetScans()); got != "lan range_off" {
		t.Errorf("a device there: %q", got)
	}
	refused(t, "scanning it now", b.scans().ScanNow, &apiv1.ScanNowRequest{DeviceId: "dev"}, connect.CodeFailedPrecondition, "turned off for the range")
}

// The firewall guard on an eye's host doesn't know the interface of a range. The range says it, before and after it's
// saved, and the eye's page says it once.
func TestIntegrationAnInterfaceThatIsntGuarded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	text := func(iface string) string {
		return changeText(call(t, b.settings().CheckRange, &apiv1.CheckRangeRequest{Settings: onVLAN("east", iface, "192.0.2.0/24")}).GetEyeGuard())
	}
	if got := text("vlan30"); got != "" {
		t.Errorf("an eye that has said nothing yet: %q", got)
	}
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"})
	const why = "interface vlan30 isn't guarded"
	unused := ""
	hear := func(state eyev1.GuardState) {
		f.clock.advance(time.Second)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
			h.Guard.State, h.Guard.VlanInterfaces, h.Guard.ManagementInterfaces, h.Guard.CanAllow = state, []string{"vlan10"}, []string{"eno1"}, true
			h.Guard.Unused = unused
			at := func(iface string, last byte, vlan *bool) {
				h.HostAddresses = append(h.HostAddresses, &eyev1.HostAddress{Interface: iface, Ip: []byte{198, 51, 100, last}, PrefixLength: 24, Up: true, Vlan: vlan})
			}
			at("cameras", 1, new(true))
			at("eth0.31", 2, new(false))
			at("uplink", 3, new(true))
			at("old", 4, nil)
			h.DefaultGateways = []*eyev1.DefaultGateway{{Interface: "uplink", Ip: []byte{198, 51, 100, 254}}}
			for _, c := range h.GetCollectors() {
				c.State, c.Message = eyev1.CollectorState_COLLECTOR_STATE_ERROR, why
			}
		}))
	}
	hear(eyev1.GuardState_GUARD_STATE_OK)
	// Only a VLAN goes into the list whose devices can't reach the host. The eye knows which are, and an older one leaves the name.
	for iface, want := range map[string]string{
		"vlan10": "", "eno1": "", "vlan30": `, eye_vlan on "": "vlan30" "", allows`, "eth0.30": `, eye_vlan on "": "eth0.30" "", allows`,
		"eno2": `, eye_management on "": "eno2" "", allows`, "old": `, eye_management on "": "old" "", allows`,
		"cameras": `, eye_vlan on "": "cameras" "", allows`, "eth0.31": `, eye_management on "": "eth0.31" "", allows`, "uplink": `, eye_management on "": "uplink" "", allows`,
	} {
		if got := text(iface); got != want {
			t.Errorf("on %s: got %q, want %q", iface, got, want)
		}
	}
	r := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "vlan30", "192.0.2.0/24")}).GetRange()
	if got := changeText(r.GetEyeGuard()); got != `, eye_vlan on "": "vlan30" "", allows` {
		t.Errorf("once it's saved: %q", got)
	}
	settings := onVLAN("east", "vlan30", "192.0.2.0/24")
	text = func(string) string {
		return changeText(call(t, b.settings().CheckRange, &apiv1.CheckRangeRequest{RangeId: r.GetRangeId(), Settings: settings}).GetEyeGuard())
	}
	unused = "it hasn't been checked"
	hear(eyev1.GuardState_GUARD_STATE_OK)
	if !slices.Contains(b.eye("east").GetProblems(), "The firewall guard on its host goes by its settings from before, because of the new ones: it hasn't been checked") {
		t.Errorf("settings that aren't in use: %q", b.eye("east").GetProblems())
	}
	unused = ""
	hear(eyev1.GuardState_GUARD_STATE_OK)
	about := 0
	for _, p := range b.eye("east").GetProblems() {
		if strings.Contains(p, why) {
			about++
		}
	}
	if about != 1 {
		t.Errorf("the eye's page says it %d times: %q", about, b.eye("east").GetProblems())
	}
	hear(eyev1.GuardState_GUARD_STATE_FAILED)
	if got := text("vlan30"); got != "" {
		t.Errorf("with a guard that isn't in place, which has other problems: %q", got)
	}
}
