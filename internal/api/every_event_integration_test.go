//go:build integration

package api

import (
	"cmp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// unlisted are the types that the log doesn't offer as a filter, and why.
var unlisted = map[string]string{
	"eye.unapproved": "it's on its way into the log",
}

// The log of events and the timeline show whatever is in the database. Every type that there is
// goes through both of them here, so a new one can't break a page for everybody who has one.
func TestIntegrationEveryTypeOfEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	b := f.as("acme-admin") // nobody else gets all of them

	inTimeline := map[int64]string{} // the types that the timeline has words for, by when they happened
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range fields.Len() {
		empty, full := &eventsv1.Event{}, &eventsv1.Event{}
		empty.ProtoReflect().Set(fields.Get(i), empty.ProtoReflect().NewField(fields.Get(i)))
		full.ProtoReflect().Set(fields.Get(i), full.ProtoReflect().NewField(fields.Get(i)))
		fillIn(full.ProtoReflect().Mutable(fields.Get(i)).Message(), 0)
		typ := wire.EventType(full)
		if !slices.Contains(eventTypes, typ) && unlisted[typ] == "" {
			t.Errorf("%s isn't among eventTypes, so nobody can filter by it", typ)
		}
		at := noon.Add(-time.Duration(i) * time.Minute)
		if newTimeline().event("dev", full) != nil {
			inTimeline[at.Unix()] = typ
		}
		for id, ev := range map[string]*eventsv1.Event{typ + "-empty": empty, typ + "-full": full} {
			ev.EventId, ev.OrgId, ev.DeviceId, ev.OccurredAt = id, "acme", proto.String("dev"), timestamppb.New(at)
			raw, err := proto.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ('acme', $1, $2, $3, 'dev', $4)`, id, at, typ, raw)
		}
		resp, err := b.events().ListEvents(t.Context(), connect.NewRequest(&apiv1.ListEventsRequest{Types: []string{typ}}))
		if err != nil || len(resp.Msg.GetEvents()) != 2 {
			t.Errorf("%s: the log has %d events, %v, want 2", typ, len(resp.Msg.GetEvents()), err)
		}
	}

	req := &apiv1.ListTimelineRequest{DeviceId: "dev"}
	entries := map[int64]int{}
	for range 10 {
		page := call(t, b.devices().ListTimeline, req)
		for _, e := range page.GetEntries() {
			entries[e.GetAt().GetSeconds()]++
		}
		if req.Cursor = page.GetNextCursor(); req.GetCursor() == "" {
			break
		}
	}
	if len(entries) == 0 || req.GetCursor() != "" {
		t.Errorf("the timeline has entries at %d times, and goes on after %q", len(entries), req.GetCursor())
	}
	for at, typ := range inTimeline {
		if entries[at] != 2 {
			t.Errorf("the timeline shows %d of the 2 events %s. Does its query ask for them?", entries[at], typ)
		}
	}
	for _, e := range call(t, b.events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"device.moved", "device.vlan_changed", "device.new_on_port"}}).GetEvents() {
		m := cmp.Or(e.GetMoved(), e.GetVlanChanged(), e.GetNewOnPort())
		if m == nil || strings.HasSuffix(e.GetEventId(), "-full") && (m.GetTo().GetPort() != "x" || m.GetToVlan() != 7) {
			t.Errorf("%s says %v", e.GetEventId(), m)
		}
	}
}

// fillIn sets every field of a message to something, and one of each list.
func fillIn(m protoreflect.Message, depth int) {
	if depth > 6 {
		return
	}
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		switch {
		case f.IsMap(), f.ContainingOneof() != nil && !f.HasOptionalKeyword() && m.WhichOneof(f.ContainingOneof()) != nil:
			continue
		case f.IsList():
			list := m.Mutable(f).List()
			if f.Message() != nil {
				fillIn(list.AppendMutable().Message(), depth+1)
			} else {
				list.Append(something(f))
			}
		case f.Message() != nil:
			fillIn(m.Mutable(f).Message(), depth+1)
		default:
			m.Set(f, something(f))
		}
	}
}

func something(f protoreflect.FieldDescriptor) protoreflect.Value {
	switch f.Kind() {
	case protoreflect.StringKind:
		return protoreflect.ValueOfString("x")
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte{192, 0, 2, 1})
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true)
	case protoreflect.EnumKind:
		return protoreflect.ValueOfEnum(1)
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(7)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(7)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(7)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(7)
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(0.5)
	default:
		return protoreflect.ValueOfFloat64(0.5)
	}
}
