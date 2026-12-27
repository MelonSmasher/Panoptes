package outbox

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Stand-ins for the types that other areas will register.
func init() {
	wire.Register(wire.Type{Pattern: wire.EnrichJobs, Message: (*wrapperspb.StringValue)(nil)})
	wire.Register(wire.Type{
		Pattern: wire.EyeConfigs, Message: (*structpb.Struct)(nil), Older: []proto.Message{(*wrapperspb.UInt64Value)(nil)},
	})
}

func newDevice(org, device string) *eventsv1.Event {
	return &eventsv1.Event{
		OrgId: org, DeviceId: proto.String(device), OccurredAt: timestamppb.New(time.Unix(1_800_000_000, 0)),
		Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}},
	}
}

func TestBatchSubjects(t *testing.T) {
	t.Parallel()
	var b Batch
	b.Event(newDevice("acme", "dev1"))
	b.EnrichJob("acme", "lan", "dev1", wrapperspb.String("job"))
	b.IndexDevice("acme", "dev1")
	want := []struct {
		subject, typ string
		latestOnly   bool
	}{
		{"evt.acme.device.new", "panoptes.events.v1.Event", false},
		{"enrich.acme.lan.dev1", "google.protobuf.StringValue", true},
		{"idx.acme.dev1", "panoptes.events.v1.IndexTrigger", true},
	}
	if len(b.errs) > 0 || b.Len() != len(want) {
		t.Fatalf("the batch has %d messages and errors %v, want %d and none", b.Len(), b.errs, len(want))
	}
	ids := map[string]bool{}
	for i, w := range want {
		r := b.rows[i]
		if r.subject != w.subject || r.latestOnly != w.latestOnly || r.orgID != "acme" {
			t.Errorf("message %d is %q (org %q, latest only: %v), want %q (acme, %v)",
				i, r.subject, r.orgID, r.latestOnly, w.subject, w.latestOnly)
		}
		if r.typ != w.typ {
			t.Errorf("message %d has type %q, want %q", i, r.typ, w.typ)
		}
		if r.id == "" || ids[r.id] {
			t.Errorf("message %d has ID %q, want one of its own", i, r.id)
		}
		ids[r.id] = true
	}
}

func TestEventIDIsTheRowID(t *testing.T) {
	t.Parallel()
	var b Batch
	made, given := newDevice("acme", "dev1"), newDevice("acme", "dev2")
	given.EventId = "01JZZZZZZZZZZZZZZZZZZZZZZZ"
	b.Event(made)
	b.Event(given)
	if made.GetEventId() == "" {
		t.Error("the batch didn't fill in the event's ID")
	}
	for i, ev := range []*eventsv1.Event{made, given} {
		if b.rows[i].id != ev.GetEventId() {
			t.Errorf("row ID %q, event ID %q, want them equal", b.rows[i].id, ev.GetEventId())
		}
		got := new(eventsv1.Event)
		if err := proto.Unmarshal(b.rows[i].payload, got); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(got, ev) {
			t.Errorf("the payload decodes to %v, want %v", got, ev)
		}
	}
	if given.GetEventId() != "01JZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Error("the batch replaced an ID the caller had set")
	}
}

func TestIndexDeviceOncePerBatch(t *testing.T) {
	t.Parallel()
	var b Batch
	for range 3 {
		b.IndexDevice("acme", "dev1")
	}
	b.IndexDevice("acme", "dev2")
	b.IndexDevice("other", "dev1")
	if b.Len() != 3 {
		t.Errorf("the batch has %d triggers, want one for each of the 3 devices", b.Len())
	}
	got := new(eventsv1.IndexTrigger)
	if err := proto.Unmarshal(b.rows[2].payload, got); err != nil {
		t.Fatal(err)
	}
	if got.GetOrgId() != "other" || got.GetDeviceId() != "dev1" {
		t.Errorf("the trigger is for %v, want other/dev1", got)
	}
}

func TestBadMessagesFailTheBatch(t *testing.T) {
	t.Parallel()
	with := func(change func(*eventsv1.Event)) func(*Batch) {
		ev := newDevice("acme", "dev1")
		change(ev)
		return func(b *Batch) { b.Event(ev) }
	}
	job := wrapperspb.String("job")
	for what, add := range map[string]func(*Batch){
		"a nil event":                   func(b *Batch) { b.Event(nil) },
		"an event without a detail":     with(func(ev *eventsv1.Event) { ev.Detail = nil }),
		"an event without a time":       with(func(ev *eventsv1.Event) { ev.OccurredAt = nil }),
		"an event without a device":     with(func(ev *eventsv1.Event) { ev.DeviceId = nil }),
		"an event without an org":       with(func(ev *eventsv1.Event) { ev.OrgId = "" }),
		"an org with a wildcard":        with(func(ev *eventsv1.Event) { ev.OrgId = ">" }),
		"an org with a dot":             func(b *Batch) { b.IndexDevice("a.b", "dev1") },
		"a trigger without a device":    func(b *Batch) { b.IndexDevice("acme", "") },
		"a trigger for every device":    func(b *Batch) { b.IndexDevice("acme", "*") },
		"a job without a device":        func(b *Batch) { b.EnrichJob("acme", "lan", "", job) },
		"a job without address space":   func(b *Batch) { b.EnrichJob("acme", "", "dev1", job) },
		"a job of the wrong type":       func(b *Batch) { b.EnrichJob("acme", "lan", "dev1", wrapperspb.Bool(true)) },
		"a nil job":                     func(b *Batch) { b.EnrichJob("acme", "lan", "dev1", nil) },
		"a job too big for NATS":        func(b *Batch) { b.EnrichJob("acme", "lan", "dev1", wrapperspb.String(strings.Repeat("x", 1<<20))) },
		"a job that isn't valid UTF-8":  func(b *Batch) { b.EnrichJob("acme", "lan", "dev1", wrapperspb.String("\xff")) },
		"a line break in the device ID": func(b *Batch) { b.IndexDevice("acme", "dev1\n") },
	} {
		var b Batch
		b.IndexDevice("acme", "fine")
		add(&b)
		// The error comes before the transaction is touched, so there needn't be one.
		if err := b.Write(t.Context(), nil); err == nil {
			t.Errorf("%s: Write succeeded, want an error", what)
		}
	}
}

func TestRogueServerNeedsNoDevice(t *testing.T) {
	t.Parallel()
	ev := newDevice("acme", "")
	ev.DeviceId = nil
	ev.Detail = &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: &eventsv1.DhcpRogueServer{
		EyeId: "east", Interface: "vlan30",
		Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: []byte{192, 0, 2, 66}},
	}}
	var b Batch
	b.Event(ev)
	if len(b.errs) > 0 {
		t.Errorf("the batch refused it: %v", b.errs)
	}
}

func TestGatewaysNeedNoDevice(t *testing.T) {
	t.Parallel()
	gateway := &eventsv1.DeviceIpConflict_Host{Mac: []byte{0, 0, 0x5e, 0, 1, 10}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_VRRP4, Group: 10}}
	other := &eventsv1.DeviceIpConflict_Host{Mac: []byte{0, 0, 0xc, 7, 0xac, 5}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_HSRP1, Group: 5}}
	host := &eventsv1.DeviceIpConflict_Host{DeviceId: "dev1", Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}
	conflict := func(hosts ...*eventsv1.DeviceIpConflict_Host) *eventsv1.Event_DeviceIpConflict {
		return &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 1}, Hosts: hosts}}
	}
	isNew := newDevice("acme", "")
	isNew.Detail, isNew.DeviceId = &eventsv1.Event_GatewayNew{GatewayNew: &eventsv1.GatewayNew{AddressSpaceId: "lan", EyeId: "east"}}, nil
	two, one, none := newDevice("acme", ""), newDevice("acme", ""), newDevice("acme", "")
	two.DeviceId, one.DeviceId, none.DeviceId = nil, nil, nil
	two.Detail, one.Detail, none.Detail = conflict(gateway, other), conflict(gateway, host), conflict()
	for what, tt := range map[string]struct {
		ev *eventsv1.Event
		ok bool
	}{
		"a new gateway": {isNew, true}, "two gateways": {two, true}, "a gateway and a device": {one, false}, "nobody": {none, false},
	} {
		var b Batch
		if b.Event(tt.ev); (len(b.errs) == 0) != tt.ok {
			t.Errorf("%s: %v", what, b.errs)
		}
	}
}

func TestFailedNotificationNeedsNoDevice(t *testing.T) {
	t.Parallel()
	ev := newDevice("acme", "")
	ev.DeviceId = nil
	ev.Detail = &eventsv1.Event_NotificationFailed{NotificationFailed: &eventsv1.NotificationFailed{
		ChannelId: "c1", ChannelName: "On call", AlertId: "a1", Error: "it answered 500",
	}}
	var b Batch
	b.Event(ev)
	if len(b.errs) > 0 || b.rows[0].subject != "evt.acme.notification.failed" {
		t.Errorf("the batch has %v and errors %v, want it on evt.acme.notification.failed", b.rows, b.errs)
	}
	// But if it names one, the ID has to be good.
	ev.DeviceId = proto.String("a.b")
	b = Batch{}
	b.Event(ev)
	if len(b.errs) == 0 {
		t.Error("the batch took a bad device ID")
	}
}

func TestEventsAboutEyesNeedNoDevice(t *testing.T) {
	t.Parallel()
	offline, online, unapproved := newDevice("acme", ""), newDevice("acme", ""), newDevice("acme", "")
	offline.DeviceId, online.DeviceId, unapproved.DeviceId = nil, nil, nil
	offline.Detail = &eventsv1.Event_EyeOffline{EyeOffline: &eventsv1.EyeOffline{SiteId: "hq"}}
	online.Detail = &eventsv1.Event_EyeOnline{EyeOnline: &eventsv1.EyeOnline{SiteId: "hq"}}
	unapproved.Detail = &eventsv1.Event_EyeUnapproved{EyeUnapproved: &eventsv1.EyeUnapproved{SiteId: "hq", EyeId: "east"}}
	copied := newDevice("acme", "")
	copied.DeviceId, copied.Detail = nil, &eventsv1.Event_EyeCopied{EyeCopied: &eventsv1.EyeCopied{SiteId: "hq", EyeId: "east"}}
	var b Batch
	b.Event(offline)
	b.Event(online)
	b.Event(unapproved)
	b.Event(copied)
	if len(b.errs) > 0 || b.Len() != 4 || b.rows[0].subject != "evt.acme.eye.offline" || b.rows[1].subject != "evt.acme.eye.online" ||
		b.rows[2].subject != "evt.acme.eye.unapproved" || b.rows[3].subject != "evt.acme.eye.copied" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

func TestEventsAboutPlacesNeedNoDevice(t *testing.T) {
	t.Parallel()
	overrun, filling, aside, flood := newDevice("acme", ""), newDevice("acme", ""), newDevice("acme", ""), newDevice("acme", "")
	overrun.DeviceId, filling.DeviceId, aside.DeviceId, flood.DeviceId = nil, nil, nil, nil
	flood.Detail = &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{Who: &eventsv1.BusSuspended_EyeId{EyeId: "east"}}}
	aside.Detail = &eventsv1.Event_BusSetAside{BusSetAside: &eventsv1.BusSetAside{Stream: "OBS", Subject: "obs.acme.hq.east.snapshot"}}
	overrun.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{SiteId: "hq", EyeId: "east", Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}}}
	filling.Detail = &eventsv1.Event_BusFilling{BusFilling: &eventsv1.BusFilling{Stream: "OBS"}}
	var b Batch
	b.Event(overrun)
	b.Event(filling)
	b.Event(aside)
	b.Event(flood)
	if len(b.errs) > 0 || b.Len() != 4 || b.rows[3].subject != "evt.acme.bus.suspended" || b.rows[2].subject != "evt.acme.bus.set_aside" || b.rows[0].subject != "evt.acme.eye.overrun" || b.rows[1].subject != "evt.acme.bus.filling" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

func TestEventsAboutUnreadSwitchesNeedNoDevice(t *testing.T) {
	t.Parallel()
	gone, back := newDevice("acme", ""), newDevice("acme", "")
	gone.DeviceId, back.DeviceId = nil, nil
	gone.Detail = &eventsv1.Event_SwitchUnread{SwitchUnread: &eventsv1.SwitchUnread{InfrastructureDeviceId: "core", Name: "Core"}}
	back.Detail = &eventsv1.Event_SwitchReadAgain{SwitchReadAgain: &eventsv1.SwitchReadAgain{InfrastructureDeviceId: "core", Name: "Core"}}
	var b Batch
	b.Event(gone)
	b.Event(back)
	if len(b.errs) > 0 || b.Len() != 2 || b.rows[0].subject != "evt.acme.switch.unread" || b.rows[1].subject != "evt.acme.switch.read_again" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

func TestEventsAboutWorkersNeedNoDevice(t *testing.T) {
	t.Parallel()
	gone, back := newDevice("acme", ""), newDevice("acme", "")
	gone.DeviceId, back.DeviceId = nil, nil
	gone.Detail = &eventsv1.Event_WorkerUnguarded{WorkerUnguarded: &eventsv1.WorkerUnguarded{WorkerId: "w1", Name: "Scanner"}}
	back.Detail = &eventsv1.Event_WorkerGuarded{WorkerGuarded: &eventsv1.WorkerGuarded{WorkerId: "w1", Name: "Scanner"}}
	var b Batch
	b.Event(gone)
	b.Event(back)
	if len(b.errs) > 0 || b.Len() != 2 || b.rows[0].subject != "evt.acme.worker.unguarded" || b.rows[1].subject != "evt.acme.worker.guarded" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

// An eye that has stopped looking is one notice about all the devices that only it had seen.
func TestTheLastWatchNeedsNoDevice(t *testing.T) {
	t.Parallel()
	ev := newDevice("acme", "")
	ev.DeviceId = nil
	ev.Detail = &eventsv1.Event_EyeLastWatch{EyeLastWatch: &eventsv1.EyeLastWatch{SiteId: "hq", EyeId: "east", EyeName: "East", Devices: 7}}
	var b Batch
	b.Event(ev)
	if len(b.errs) > 0 || b.Len() != 1 || b.rows[0].subject != "evt.acme.eye.last_watch" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

// A rule can match several devices at once. An event about a service is always about one.
func TestRuleEventsNeedNoDevice(t *testing.T) {
	t.Parallel()
	several, one, service := newDevice("acme", ""), newDevice("acme", "dev1"), newDevice("acme", "")
	several.DeviceId, service.DeviceId = nil, nil
	several.Detail = &eventsv1.Event_RuleMatched{RuleMatched: &eventsv1.RuleMatched{RuleId: "r"}}
	one.Detail = several.GetDetail()
	service.Detail = &eventsv1.Event_ServiceUncommon{ServiceUncommon: &eventsv1.ServiceUncommon{}}
	var good, bad Batch
	good.Event(several)
	good.Event(one)
	if len(good.errs) > 0 || good.Len() != 2 || good.rows[0].subject != "evt.acme.rule.matched" {
		t.Errorf("the batch has %v and errors %v", good.rows, good.errs)
	}
	if bad.Event(service); len(bad.errs) != 1 {
		t.Errorf("an event about nobody's service: %v", bad.errs)
	}
}

func TestEmptyBatchWritesNothing(t *testing.T) {
	t.Parallel()
	var b Batch
	if err := b.Write(t.Context(), nil); err != nil {
		t.Errorf("Write: %v", err)
	}
}

func TestShard(t *testing.T) {
	t.Parallel()
	// 32-bit FNV-1a modulo 16, worked out separately. Replicas must agree on it, so a new
	// version can't quietly change it.
	for subject, want := range map[string]int16{
		"idx.acme.dev1":        12,
		"idx.acme.dev2":        5,
		"enrich.acme.lan.dev1": 15,
		"evt.acme.device.new":  6,
	} {
		if got := shard(subject); got != want {
			t.Errorf("shard(%q) = %d, want %d", subject, got, want)
		}
	}
}

func TestDisksAreNoDevices(t *testing.T) {
	t.Parallel()
	var b Batch
	now := timestamppb.Now()
	b.Event(&eventsv1.Event{OrgId: "acme", OccurredAt: now, Detail: &eventsv1.Event_DiskFilling{DiskFilling: &eventsv1.DiskFilling{Holds: []string{"database"}}}})
	b.Event(&eventsv1.Event{OrgId: "acme", OccurredAt: now, Detail: &eventsv1.Event_DiskFreed{DiskFreed: &eventsv1.DiskFreed{Holds: []string{"database"}}}})
	if len(b.errs) > 0 || b.Len() != 2 || b.rows[0].subject != "evt.acme.disk.filling" || b.rows[1].subject != "evt.acme.disk.freed" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}

func TestEyeNetworkChangesNeedNoDevice(t *testing.T) {
	t.Parallel()
	change := &eventsv1.EyeNetworkChange{EyeId: "east", SiteId: "hq"}
	away, back := newDevice("acme", ""), newDevice("acme", "")
	away.DeviceId, back.DeviceId = nil, nil
	away.Detail = &eventsv1.Event_EyeElsewhere{EyeElsewhere: change}
	back.Detail = &eventsv1.Event_EyeBack{EyeBack: change}
	var b Batch
	b.Event(away)
	b.Event(back)
	if len(b.errs) > 0 || b.Len() != 2 || b.rows[0].subject != "evt.acme.eye.elsewhere" || b.rows[1].subject != "evt.acme.eye.back" {
		t.Errorf("the batch has %v and errors %v", b.rows, b.errs)
	}
}
