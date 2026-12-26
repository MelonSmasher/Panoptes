package outbox

import (
	"testing"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

func TestWhyQuiet(t *testing.T) {
	t.Parallel()
	const signedIn, site = eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE
	for what, tc := range map[string]struct {
		ev     *eventsv1.Event
		want   eventsv1.QuietReason
		nobody bool
	}{
		"news":                             {&eventsv1.Event{}, 0, false},
		"news, whatever it says":           {&eventsv1.Event{QuietBecause: signedIn, Visitor: true}, 0, false},
		"a new network":                    {&eventsv1.Event{Baseline: true}, eventsv1.QuietReason_QUIET_REASON_NEW_COVERAGE, false},
		"a visitor":                        {&eventsv1.Event{Baseline: true, Visitor: true}, eventsv1.QuietReason_QUIET_REASON_VISITOR, true},
		"an update":                        {&eventsv1.Event{Baseline: true, Update: true}, eventsv1.QuietReason_QUIET_REASON_UPDATE, true},
		"a first scan":                     {&eventsv1.Event{Baseline: true, FirstScan: true}, eventsv1.QuietReason_QUIET_REASON_FIRST_SCAN, false},
		"new data":                         {&eventsv1.Event{Baseline: true, NewData: true}, eventsv1.QuietReason_QUIET_REASON_NEW_DATA, false},
		"new rules":                        {&eventsv1.Event{Baseline: true, NewRules: true}, eventsv1.QuietReason_QUIET_REASON_NEW_RULES, false},
		"it only signed in":                {&eventsv1.Event{Baseline: true, QuietBecause: signedIn}, signedIn, true},
		"another site":                     {&eventsv1.Event{Baseline: true, QuietBecause: site}, site, false},
		"one that this version can't know": {&eventsv1.Event{Baseline: true, QuietBecause: 99}, 99, false},
	} {
		if got := WhyQuiet(tc.ev); got != tc.want || ForNobody(tc.ev) != tc.nobody {
			t.Errorf("%s: %v, for nobody: %t", what, got, ForNobody(tc.ev))
		}
	}
	ev := &eventsv1.Event{Baseline: true, FirstScan: true, Update: true, NewData: true, NewRules: true, Visitor: true}
	if Quieten(ev, signedIn); WhyQuiet(ev) != signedIn || ev.GetFirstScan() || ev.GetUpdate() || ev.GetNewData() || ev.GetNewRules() || ev.GetVisitor() {
		t.Errorf("there's more than one reason in %v", ev)
	}
}
