//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// What the log says about places with too many new devices, and about the message bus.
func TestIntegrationEventsAboutTrouble(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address) VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250')`)
	hq := &apiv1.Named{Id: "hq", Name: "acme HQ"}
	eye := &apiv1.Named{Id: "north", Name: "North pole"}
	for i, tt := range []struct {
		event *eventsv1.Event
		want  *apiv1.Event
	}{
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
				SiteId: "hq", EyeId: "north", EyeName: "North pole", Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}, Refused: 12,
			}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Interface: "vlan30", Refused: 12, Kind: "new_devices"}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
				SiteId: "hq", EyeId: "north", EyeName: "North pole", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES, Changes: 504000, Hosts: 254,
			}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Kind: "changes", Changes: 504000, Hosts: 254}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
				SiteId: "hq", EyeId: "north", EyeName: "North pole", Place: &eventsv1.EyeOverrun_InfrastructureDeviceId{InfrastructureDeviceId: "sw1"}, Refused: 3,
			}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Switch: &apiv1.Named{Id: "sw1", Name: "Core"}, Refused: 3, Kind: "new_devices"}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
				SiteId: "hq", EyeId: "north", EyeName: "North pole", Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"},
				Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, LoudestMac: []byte{0, 0, 0x5e, 0, 0x53, 0xb}, LoudestPercent: 97,
			}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Interface: "vlan30", Kind: "overheard", LoudestMac: "00:00:5e:00:53:0b", LoudestPercent: 97}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{SiteId: "hq", EyeId: "north", EyeName: "North pole", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT, Early: true}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Kind: "sent", Early: true}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{SiteId: "hq", EyeId: "north", EyeName: "North pole", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, Early: true, AllInterfaces: true}}},
			&apiv1.Event{Type: "eye.overrun", Site: hq, Detail: &apiv1.Event_Overrun_{Overrun: &apiv1.Event_Overrun{Eye: eye, Kind: "overheard", Early: true, AllInterfaces: true}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusFilling{BusFilling: &eventsv1.BusFilling{Stream: "OBS", Bytes: 750, MaxBytes: 1000}}},
			&apiv1.Event{Type: "bus.filling", Detail: &apiv1.Event_Bus_{Bus: &apiv1.Event_Bus{Stream: "OBS", Percent: 75}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_DiskFilling{DiskFilling: &eventsv1.DiskFilling{
				Holds: []string{"database", "messages"}, TotalBytes: 1000, FreeBytes: 80, Urgent: true, DaysLeft: proto.Uint32(2), Fastest: "history",
				LoudEyes: []*eventsv1.LoudEye{{EyeId: "e9", Name: "Ninth"}},
			}}},
			&apiv1.Event{Type: "disk.filling", Detail: &apiv1.Event_Disk_{Disk: &apiv1.Event_Disk{
				Holds: []string{"database", "messages"}, Percent: 92, Urgent: true, DaysLeft: proto.Uint32(2), Fastest: "history", LoudEyes: []*apiv1.Named{{Id: "e9", Name: "Ninth"}},
			}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_DiskFreed{DiskFreed: &eventsv1.DiskFreed{Holds: []string{"search"}, TotalBytes: 1000, FreeBytes: 600}}},
			&apiv1.Event{Type: "disk.freed", Detail: &apiv1.Event_Disk_{Disk: &apiv1.Event_Disk{Holds: []string{"search"}, Percent: 40}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_DeletionAnnounced{DeletionAnnounced: &eventsv1.DeletionAnnounced{Devices: 312, From: timestamppb.New(noon), KeptDays: 800, RandomizedDays: 450}}},
			&apiv1.Event{Type: "deletion.announced", Detail: &apiv1.Event_OldDevices_{OldDevices: &apiv1.Event_OldDevices{Devices: 312, At: timestamppb.New(noon)}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_DeletionDone{DeletionDone: &eventsv1.DeletionDone{Devices: 40, Day: timestamppb.New(noon)}}},
			&apiv1.Event{Type: "deletion.done", Detail: &apiv1.Event_OldDevices_{OldDevices: &apiv1.Event_OldDevices{Devices: 40, At: timestamppb.New(noon)}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SearchUnreliable{SearchUnreliable: &eventsv1.SearchUnreliable{Devices: 1000, Missing: 30, Old: 2, Extra: 3, Again: 1}}},
			&apiv1.Event{Type: "search.unreliable", Detail: &apiv1.Event_SearchTrouble_{SearchTrouble: &apiv1.Event_SearchTrouble{Devices: 1000, Missing: 30, Old: 2, Extra: 3, Again: 1}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SearchUnreliable{SearchUnreliable: &eventsv1.SearchUnreliable{Problem: "a test", Since: timestamppb.New(noon)}}},
			&apiv1.Event{Type: "search.unreliable", Detail: &apiv1.Event_SearchTrouble_{SearchTrouble: &apiv1.Event_SearchTrouble{Problem: "a test", Since: timestamppb.New(noon)}}},
		},
		{&eventsv1.Event{Detail: &eventsv1.Event_SearchReliable{SearchReliable: &eventsv1.SearchReliable{}}}, &apiv1.Event{Type: "search.reliable"}},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusSetAside{BusSetAside: &eventsv1.BusSetAside{Stream: "OBS", Subject: "obs.acme.hq.east.snapshot", Attempts: 3}}},
			&apiv1.Event{Type: "bus.set_aside", Detail: &apiv1.Event_Bus_{Bus: &apiv1.Event_Bus{Stream: "OBS", Subject: "obs.acme.hq.east.snapshot", Attempts: 3}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusUnguarded{BusUnguarded: &eventsv1.BusUnguarded{LastLookedAt: timestamppb.New(noon)}}},
			&apiv1.Event{Type: "bus.unguarded", Detail: &apiv1.Event_Guard_{Guard: &apiv1.Event_Guard{LastLookedAt: timestamppb.New(noon)}}},
		},
		{&eventsv1.Event{Detail: &eventsv1.Event_BusGuarded{BusGuarded: &eventsv1.BusGuarded{}}}, &apiv1.Event{Type: "bus.guarded"}},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SwitchUnread{SwitchUnread: &eventsv1.SwitchUnread{InfrastructureDeviceId: "core", Name: "Core", EyeId: "east", EyeName: "East", Why: "a test", Help: "wait", Since: timestamppb.New(noon)}}},
			&apiv1.Event{Type: "switch.unread", Detail: &apiv1.Event_Unread_{Unread: &apiv1.Event_Unread{Switch: &apiv1.Named{Id: "core", Name: "Core"}, Why: "a test", Help: "wait", Since: timestamppb.New(noon)}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SwitchReadAgain{SwitchReadAgain: &eventsv1.SwitchReadAgain{InfrastructureDeviceId: "core", Name: "Core"}}},
			&apiv1.Event{Type: "switch.read_again", Detail: &apiv1.Event_Unread_{Unread: &apiv1.Event_Unread{Switch: &apiv1.Named{Id: "core", Name: "Core"}}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_RuleFailing{RuleFailing: &eventsv1.RuleFailing{Rules: []*eventsv1.TroubledRule{{RuleId: "r1", RuleName: "Telnet", Problem: "a test", Help: "wait", Since: timestamppb.New(noon)}}}}},
			&apiv1.Event{Type: "rule.failing", Detail: &apiv1.Event_RuleTrouble_{RuleTrouble: &apiv1.Event_RuleTrouble{Rules: []*apiv1.Event_RuleTrouble_Rule{{AlertRule: &apiv1.Named{Id: "r1", Name: "Telnet"}, Problem: "a test", Help: "wait", Since: timestamppb.New(noon)}}}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_RuleWorksAgain{RuleWorksAgain: &eventsv1.RuleWorksAgain{Rules: []*eventsv1.TroubledRule{{RuleId: "r1", RuleName: "Telnet"}}}}},
			&apiv1.Event{Type: "rule.works_again", Detail: &apiv1.Event_RuleTrouble_{RuleTrouble: &apiv1.Event_RuleTrouble{Rules: []*apiv1.Event_RuleTrouble_Rule{{AlertRule: &apiv1.Named{Id: "r1", Name: "Telnet"}}}}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_WorkerUnguarded{WorkerUnguarded: &eventsv1.WorkerUnguarded{WorkerId: "w1", Name: "Scanner", Problem: "a test", Since: timestamppb.New(noon)}}},
			&apiv1.Event{Type: "worker.unguarded", Detail: &apiv1.Event_WorkerGuard_{WorkerGuard: &apiv1.Event_WorkerGuard{Worker: &apiv1.Named{Id: "w1", Name: "Scanner"}, Problem: "a test", Since: timestamppb.New(noon)}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_WorkerGuarded{WorkerGuarded: &eventsv1.WorkerGuarded{WorkerId: "w1", Name: "Scanner"}}},
			&apiv1.Event{Type: "worker.guarded", Detail: &apiv1.Event_WorkerGuard_{WorkerGuard: &apiv1.Event_WorkerGuard{Worker: &apiv1.Named{Id: "w1", Name: "Scanner"}}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
				Who: &eventsv1.BusSuspended_EyeId{EyeId: "north"}, Name: "North pole", SiteId: "hq", Until: timestamppb.New(noon), MessagesPerSecond: 60_000, BytesPerSecond: 7_500_000,
			}}},
			&apiv1.Event{Type: "bus.suspended", Site: hq, Detail: &apiv1.Event_Suspended_{Suspended: &apiv1.Event_Suspended{Eye: eye, Until: timestamppb.New(noon), MessagesPerSecond: 60_000, BytesPerSecond: 7_500_000}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
				Who: &eventsv1.BusSuspended_WorkerId{WorkerId: "w1"}, Name: "Scanner", Until: timestamppb.New(noon), MessagesPerSecond: 60_000, BytesPerSecond: 7_500_000,
			}}},
			&apiv1.Event{Type: "bus.suspended", Detail: &apiv1.Event_Suspended_{Suspended: &apiv1.Event_Suspended{Worker: &apiv1.Named{Id: "w1", Name: "Scanner"}, Until: timestamppb.New(noon), MessagesPerSecond: 60_000, BytesPerSecond: 7_500_000}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
				Who: &eventsv1.BusSuspended_WorkerId{WorkerId: "w1"}, Name: "Scanner", Until: timestamppb.New(noon), OtherName: true,
			}}},
			&apiv1.Event{Type: "bus.suspended", Detail: &apiv1.Event_Suspended_{Suspended: &apiv1.Event_Suspended{Worker: &apiv1.Named{Id: "w1", Name: "Scanner"}, Until: timestamppb.New(noon), OtherName: true}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SwitchPortErrors{SwitchPortErrors: &eventsv1.SwitchPortErrors{
				InfrastructureDeviceId: "core", Name: "Core", Total: 3, Ports: []*eventsv1.SwitchPortErrors_Port{{Port: "0/1", Errors: 900, Damaged: 800, Since: timestamppb.New(noon)}},
			}}},
			&apiv1.Event{Type: "switch.port_errors", Detail: &apiv1.Event_PortErrors_{PortErrors: &apiv1.Event_PortErrors{
				Switch: &apiv1.Named{Id: "core", Name: "Core"}, Total: 3, Ports: []*apiv1.Event_PortErrors_Port{{Port: "0/1", Errors: 900, Damaged: 800, Since: timestamppb.New(noon)}},
			}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SwitchPowerShort{SwitchPowerShort: &eventsv1.SwitchPowerShort{
				InfrastructureDeviceId: "core", Name: "Core", Units: []*eventsv1.SwitchPowerShort_Unit{{Unit: 2, UsedWatts: 700, CapacityWatts: 740}},
			}}},
			&apiv1.Event{Type: "switch.power_short", Detail: &apiv1.Event_PortPower_{PortPower: &apiv1.Event_PortPower{
				Switch: &apiv1.Named{Id: "core", Name: "Core"}, Units: []*apiv1.Event_PortPower_Unit{{Unit: 2, UsedWatts: 700, CapacityWatts: 740}},
			}}},
		},
		{
			&eventsv1.Event{Detail: &eventsv1.Event_SwitchPowerRefused{SwitchPowerRefused: &eventsv1.SwitchPowerRefused{InfrastructureDeviceId: "core", Name: "Core", Ports: []string{"0/2"}, Total: 1}}},
			&apiv1.Event{Type: "switch.power_refused", Detail: &apiv1.Event_PortPower_{PortPower: &apiv1.Event_PortPower{Switch: &apiv1.Named{Id: "core", Name: "Core"}, Ports: []string{"0/2"}, Total: 1}}},
		},
	} {
		at := noon.Add(-time.Duration(i) * time.Minute)
		id := "t" + string(rune('0'+i))
		tt.event.EventId, tt.event.OrgId, tt.event.OccurredAt = id, "acme", timestamppb.New(at)
		tt.want.EventId, tt.want.OccurredAt = id, timestamppb.New(at)
		raw, err := proto.Marshal(tt.event)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ('acme', $1, $2, $3, $4)`, id, at, wire.EventType(tt.event), raw)
		var got *apiv1.Event
		for _, e := range call(t, f.as("acme-member").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{tt.want.GetType()}}).GetEvents() {
			if e.GetEventId() == id {
				got = e
			}
		}
		if diff := cmp.Diff(tt.want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tt.want.GetType(), diff)
		}
	}
}

// An eye's page says for a while that new devices were left out, and where.
func TestIntegrationEyeWithTooManyNewDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	b := f.as("acme-admin")
	eye := f.enrolled("acme", "east")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"})
	quiet := func(h *eyev1.Heartbeat) { h.Collectors = nil }
	f.mustHear("acme", "east", beat(eye.applied(), quiet))
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address, poller_eye_id) VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250', 'east')`)
	now := f.clock.now()
	for _, p := range []struct {
		kind, eye, target string
		last              time.Duration
	}{
		{"interface", "east", "vlan30", time.Minute},
		{"interface", "east", "vlan40", 2 * time.Hour},
		{"interface", "elsewhere", "vlan50", time.Minute},
		{"switch", "", "sw1", time.Minute},
		{"switch", "", "sw2", time.Minute},
	} {
		if _, err := f.pool.Exec(t.Context(), `INSERT INTO newcomer_budgets (org_id, kind, eye_id, target, devices, addresses, capacity, filled_at, refused, refusing_since, last_refused_at)
			VALUES ('acme', $1, $2, $3, 0, 0, 500, $4, 12, $4, $4)`, p.kind, p.eye, p.target, now.Add(-p.last)); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`UPDATE newcomer_budgets SET refused_addresses = 300, refusing_addresses_since = last_refused_at, last_refused_address_at = last_refused_at WHERE target IN ('vlan30', 'vlan40', 'sw1')`)
	want := []string{
		"Too many new devices showed up on Core, so some were left out: 12 so far. Those that were known before aren't affected.",
		"Too many new devices showed up on vlan30, so some were left out: 12 so far. Those that were known before aren't affected.",
		"There was no room for all new addresses of known devices on Core: 300 were left out so far. Each turns up when it's seen again and there's room.",
		"There was no room for all new addresses of known devices on vlan30: 300 were left out so far. Each turns up when it's seen again and there's room.",
	}
	if e := b.eye("east"); !slices.Equal(e.GetProblems(), want) || e.GetState() != apiv1.EyeState_EYE_STATE_DEGRADED {
		t.Errorf("the eye is %v, with %q; want %q", e.GetState(), e.GetProblems(), want)
	}
	f.clock.advance(time.Hour)
	f.mustHear("acme", "east", beat(eye.applied(), quiet))
	if e := b.eye("east"); len(e.GetProblems()) > 0 {
		t.Errorf("an hour later it still says %q", e.GetProblems())
	}
}
