package api

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// The web app has words for everything that the contract lets a timeline say. If nothing here ever
// says it, they're never seen.
func TestEveryKindOfTimelineEntry(t *testing.T) {
	t.Parallel()
	what := (&apiv1.TimelineEntry{}).ProtoReflect().Descriptor().Oneofs().ByName("what")
	never := map[protoreflect.Name]bool{}
	for i := range what.Fields().Len() {
		never[what.Fields().Get(i).Name()] = true
	}
	said := func(e *apiv1.TimelineEntry) {
		if field := e.ProtoReflect().WhichOneof(what); field != nil {
			delete(never, field.Name())
		}
	}
	details := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range details.Len() {
		ev := &eventsv1.Event{}
		ev.ProtoReflect().Set(details.Get(i), ev.ProtoReflect().NewField(details.Get(i)))
		if e := newTimeline().event("dev", ev); e != nil {
			said(e)
		}
	}
	for _, kind := range []string{"gained", "lost", "started", "ended", "edited", "decided", "found"} {
		e, err := newTimeline().change(kind, []byte("{}"))
		if err != nil {
			t.Fatal(err)
		}
		said(e)
	}
	for name := range never {
		t.Errorf("nothing becomes the entry %s", name)
	}
}
