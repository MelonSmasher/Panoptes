package wire

import (
	"errors"
	"regexp"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// Stand-ins for the types that other areas will register.
func init() {
	Register(Type{
		Pattern: EnrichJobs, Message: (*wrapperspb.StringValue)(nil), Older: []proto.Message{(*wrapperspb.BytesValue)(nil)},
	})
}

func newDevice(org, device string) *eventsv1.Event {
	return &eventsv1.Event{
		OrgId: org, DeviceId: proto.String(device), OccurredAt: timestamppb.Now(),
		Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}},
	}
}

func TestEventTypes(t *testing.T) {
	t.Parallel()
	// Every type, by field number. Subjects and the notifier's rules depend on these names,
	// so none may ever change.
	want := map[int]string{
		101: "device.new",
		102: "device.returned",
		103: "device.moved",
		104: "device.ip_changed",
		105: "device.stale",
		106: "device.conflict",
		107: "device.hostname_changed",
		108: "dhcp.rogue_server",
		109: "service.opened",
		110: "service.closed",
		111: "device.classified",
		112: "device.updated",
		113: "device.merged",
		114: "device.retired",
		115: "device.ip_conflict",
		116: "notification.failed",
		117: "service.cert_changed",
		118: "service.hostkey_changed",
		119: "service.cert_expiring",
		120: "service.database_open",
		121: "service.uncommon",
		122: "rule.matched",
		123: "device.vlan_changed",
		124: "device.new_on_port",
		125: "service.page_changed",
		214: "service.site_changed",
		130: "eye.offline",
		131: "eye.online",
		132: "eye.unapproved",
		133: "eye.overrun",
		146: "eye.copied",
		215: "eye.elsewhere",
		216: "eye.back",
		136: "eye.last_watch",
		143: "eye.disagreement",
		144: "switch.claims_host",
		145: "gateway.new",
		134: "bus.filling",
		138: "disk.filling",
		139: "disk.freed",
		160: "deletion.announced",
		161: "deletion.done",
		135: "bus.set_aside",
		150: "bus.suspended",
		151: "bus.unguarded",
		152: "bus.guarded",
		153: "worker.unguarded",
		154: "worker.guarded",
		155: "switch.unread",
		156: "switch.read_again",
		157: "worker.shut_out",
		158: "range.rounds_stopped",
		159: "device.rounds_off",
		190: "device.whose_changed",
		191: "gear.question",
		200: "device.single_unread",
		201: "device.single_read_again",
		202: "rule.failing",
		203: "rule.works_again",
		204: "switch.on_port",
		205: "search.unreliable",
		206: "search.reliable",
		207: "signin.guessing",
		209: "switch.power_short",
		210: "switch.power_refused",
		213: "switch.port_errors",
		140: "vuln.new",
		141: "vuln.kev",
		142: "vuln.epss",
		208: "vuln.named",
		211: "dhcp.network_full",
		212: "dhcp.network_freed",
	}
	shape := regexp.MustCompile(`^[a-z]+\.[a-z]+(_[a-z]+)*$`) // <object>.<what>
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	if fields.Len() != len(want) {
		t.Errorf("there are %d event types, and this test knows %d", fields.Len(), len(want))
	}
	for i := range fields.Len() {
		ev := &eventsv1.Event{OrgId: "acme"}
		m := ev.ProtoReflect()
		m.Set(fields.Get(i), m.NewField(fields.Get(i)))
		typ := EventType(ev)
		if typ != want[int(fields.Get(i).Number())] {
			t.Errorf("field %d has type %q, want %q", fields.Get(i).Number(), typ, want[int(fields.Get(i).Number())])
		}
		if !shape.MatchString(typ) {
			t.Errorf("type %q isn't <object>.<what>", typ)
		}
		// So it's four tokens, in the pattern and in the message's own opinion.
		if _, err := Check(EventSubject("acme", typ), ev); err != nil {
			t.Errorf("a %s event doesn't fit its own subject: %v", typ, err)
		}
	}
	for _, ev := range []*eventsv1.Event{nil, {}} {
		if got := EventType(ev); got != "" {
			t.Errorf("EventType(%v) = %q, want none", ev, got)
		}
	}
}

func TestMatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		pattern, subject string
		want             []string // nil: no match
	}{
		{Events, "evt.acme.device.ip_changed", []string{"acme", "device", "ip_changed"}},
		{Events, "evt.acme.device", nil},
		{Events, "evt.acme.device.new.x", nil},
		{Events, "evt..device.new", nil},
		{Events, "idx.acme.device.new", nil},
		{EyeConfigs, EyeConfigSubject("acme", "east"), []string{"acme", "east"}},
		{EyeConfigs, "$KV.other.acme.east", nil},
		{IndexTriggers, IndexSubject("acme", "dev1"), []string{"acme", "dev1"}},
		{EnrichJobs, EnrichSubject("acme", "lan", "dev1"), []string{"acme", "lan", "dev1"}},
		{Commands, "cmd.acme.east", []string{"acme", "east"}},
	} {
		got, ok := match(tt.pattern, tt.subject)
		if ok != (tt.want != nil) || !slices.Equal(got, tt.want) {
			t.Errorf("match(%s, %s) = %q, %v; want %q", tt.pattern, tt.subject, got, ok, tt.want)
		}
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	trigger := &eventsv1.IndexTrigger{OrgId: "acme", DeviceId: "dev1"}
	for _, tt := range []struct {
		what, subject string
		msg           proto.Message
		want          error // nil: it fits
	}{
		{"an event", "evt.acme.device.new", newDevice("acme", "dev1"), nil},
		{"a trigger", "idx.acme.dev1", trigger, nil},
		{"a job", "enrich.acme.lan.dev1", wrapperspb.String("job"), nil},
		{"a trigger among the events", "evt.acme.device.new", trigger, ErrWrongSubject},
		{"an event among the triggers", "idx.acme.dev1", newDevice("acme", "dev1"), ErrWrongSubject},
		{"an older type, which is only read", "enrich.acme.lan.dev1", wrapperspb.Bytes(nil), ErrWrongSubject},
		{"an event under another event's name", "evt.acme.device.stale", newDevice("acme", "dev1"), ErrWrongSubject},
		{"another organization's event", "evt.acme.device.new", newDevice("other", "dev1"), ErrWrongSubject},
		{"another device's trigger", "idx.acme.dev2", trigger, ErrWrongSubject},
		{"an event without a detail", "evt.acme.device.new", &eventsv1.Event{OrgId: "acme"}, ErrUnknownType},
		{"a pattern without a type", "cmd.acme.east", wrapperspb.String("scan"), ErrUnknownType},
		{"a subject that's no pattern's", "nowhere.acme", trigger, ErrUnknownType},
	} {
		name, err := Check(tt.subject, tt.msg)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.what, err, tt.want)
		}
		if err == nil && name != string(tt.msg.ProtoReflect().Descriptor().FullName()) {
			t.Errorf("%s: the type is %q", tt.what, name)
		}
	}
}

func TestNameOnAndReads(t *testing.T) {
	t.Parallel()
	if name, err := NameOn("idx.acme.dev1"); err != nil || name != "panoptes.events.v1.IndexTrigger" {
		t.Errorf("NameOn = %q, %v; want the trigger's full protobuf name", name, err)
	}
	if _, err := NameOn("nowhere.acme"); !errors.Is(err, ErrUnknownType) {
		t.Errorf("NameOn a subject without a type: %v, want ErrUnknownType", err)
	}
	for name, want := range map[string]bool{
		"google.protobuf.StringValue": true, "google.protobuf.BytesValue": true, // the current one and an older one
		"google.protobuf.Int64Value": false, "": false,
	} {
		if got := Reads("enrich.acme.lan.dev1", name); got != want {
			t.Errorf("Reads(%q) = %v, want %v", name, got, want)
		}
	}
	if Reads("nowhere.acme", "google.protobuf.StringValue") {
		t.Error("something reads a subject without a type")
	}
}

func TestRegisterPanicsOnMistakes(t *testing.T) {
	msg := (*durationpb.Duration)(nil)
	before := len(registered)
	for what, typ := range map[string]Type{
		"a second type for a pattern":  {Pattern: IndexTriggers, Message: msg},
		"a pattern inside another":     {Pattern: "evt.*.device.*", Message: msg},
		"a pattern that overlaps one":  {Pattern: "*.acme.dev1", Message: msg},
		"a pattern of any length":      {Pattern: "new.*.>", Message: msg},
		"a pattern without a wildcard": {Pattern: "new.thing", Message: msg},
		"a pattern with an empty part": {Pattern: "new..*", Message: msg},
		"no pattern":                   {Message: msg},
		"no message":                   {Pattern: "new.*"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: Register didn't panic", what)
				}
			}()
			Register(typ)
		}()
	}
	if len(registered) != before {
		t.Errorf("a refused type was registered: %v", registered[before:])
	}
}
