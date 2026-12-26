package outbox

import eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"

// WhyQuiet returns why nobody is told of an event at once, or QUIET_REASON_UNSPECIFIED if it's news. The older reasons have flags of
// their own, and events are kept for years.
func WhyQuiet(ev *eventsv1.Event) eventsv1.QuietReason {
	switch {
	case !ev.GetBaseline():
		return eventsv1.QuietReason_QUIET_REASON_UNSPECIFIED
	case ev.GetVisitor():
		return eventsv1.QuietReason_QUIET_REASON_VISITOR
	case ev.GetQuietBecause() != eventsv1.QuietReason_QUIET_REASON_UNSPECIFIED:
		return ev.GetQuietBecause()
	case ev.GetUpdate():
		return eventsv1.QuietReason_QUIET_REASON_UPDATE
	case ev.GetFirstScan():
		return eventsv1.QuietReason_QUIET_REASON_FIRST_SCAN
	case ev.GetNewData():
		return eventsv1.QuietReason_QUIET_REASON_NEW_DATA
	case ev.GetNewRules():
		return eventsv1.QuietReason_QUIET_REASON_NEW_RULES
	}
	return eventsv1.QuietReason_QUIET_REASON_NEW_COVERAGE
}

// Quieten marks an event as no news, for one reason alone.
func Quieten(ev *eventsv1.Event, because eventsv1.QuietReason) {
	ev.Baseline, ev.QuietBecause = true, because
	ev.Visitor, ev.Update, ev.FirstScan, ev.NewData, ev.NewRules = false, false, false, false, false
}

// ForNobody reports whether nobody is ever told of an event, not in a digest either. It's only in Monitor.
func ForNobody(ev *eventsv1.Event) bool {
	switch WhyQuiet(ev) {
	case eventsv1.QuietReason_QUIET_REASON_VISITOR, eventsv1.QuietReason_QUIET_REASON_UPDATE, eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN:
		return true
	}
	return false
}
