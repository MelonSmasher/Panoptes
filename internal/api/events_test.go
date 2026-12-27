package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

func TestWhyQuiet(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		event *eventsv1.Event
		want  apiv1.EventReason
	}{
		{&eventsv1.Event{}, apiv1.EventReason_EVENT_REASON_UNSPECIFIED},
		{&eventsv1.Event{NewData: true}, apiv1.EventReason_EVENT_REASON_UNSPECIFIED}, // people could hear of it
		{&eventsv1.Event{Baseline: true}, apiv1.EventReason_EVENT_REASON_FIRST_LOOK},
		{&eventsv1.Event{Baseline: true, Visitor: true}, apiv1.EventReason_EVENT_REASON_VISITOR},
		{&eventsv1.Event{Baseline: true, FirstScan: true}, apiv1.EventReason_EVENT_REASON_FIRST_SCAN},
		{&eventsv1.Event{Baseline: true, NewData: true}, apiv1.EventReason_EVENT_REASON_NEW_DATA},
		{&eventsv1.Event{Baseline: true, Update: true}, apiv1.EventReason_EVENT_REASON_UPDATE},
		{&eventsv1.Event{Baseline: true, NewRules: true}, apiv1.EventReason_EVENT_REASON_NEW_RULES},
		{&eventsv1.Event{Baseline: true, QuietBecause: eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN}, apiv1.EventReason_EVENT_REASON_ONLY_SIGNED_IN},
		{&eventsv1.Event{Baseline: true, QuietBecause: eventsv1.QuietReason_QUIET_REASON_OTHER_SITE}, apiv1.EventReason_EVENT_REASON_OTHER_SITE},
		{&eventsv1.Event{Baseline: true, QuietBecause: eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE}, apiv1.EventReason_EVENT_REASON_ONLY_POSSIBLE},
	} {
		if got := whyQuiet(tt.event); got != tt.want {
			t.Errorf("%v is quiet because of %v, want %v", tt.event, got, tt.want)
		}
	}
	for n, name := range eventsv1.QuietReason_name {
		if _, ok := eventReasons[eventsv1.QuietReason(n)]; !ok {
			t.Errorf("Monitor has no word for %s", name)
		}
	}
}

func TestEyeNetworkChangeDescription(t *testing.T) {
	t.Parallel()
	change := &eventsv1.EyeNetworkChange{EyeId: "east", Name: "East", SiteId: "hq"}
	for _, ev := range []*eventsv1.Event{
		{Detail: &eventsv1.Event_EyeElsewhere{EyeElsewhere: change}},
		{Detail: &eventsv1.Event_EyeBack{EyeBack: change}},
	} {
		var log eventLog
		var e apiv1.Event
		log.describe(&e, ev)
		eyes := e.GetEyes().GetEyes()
		if len(eyes) != 1 || eyes[0].GetId() != "east" || eyes[0].GetName() != "East" || len(log.placed) != 1 || log.placed[0].siteID != "hq" {
			t.Errorf("wrong eye or site for %T: %v, %v", ev.GetDetail(), &e, log.placed)
		}
	}
}
