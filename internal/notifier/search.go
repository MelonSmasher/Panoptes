package notifier

import (
	"fmt"
	"strings"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutSearch describes searches that don't work, or an index that had devices wrong.
func aboutSearch(ev *eventsv1.SearchUnreliable, what *alert.Event) {
	fact := func(label, value string) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(value)})
	}
	what.Details["state"] = "search_unreliable"
	if ev.GetProblem() != "" {
		since := ev.GetSince().AsTime().UTC()
		what.Title = alert.Say("Searches don't work")
		fact("Why", ev.GetProblem())
		fact("Since", since.Format("2006-01-02 15:04 MST"))
		fact("What's at stake", "alert rules that go by a search find nothing. Everything else goes on")
		fact("What to do", "ask whoever runs Panoptes to run the doctor")
		what.Details["problem"], what.Details["since"] = ev.GetProblem(), since
		return
	}
	were := func(n int64, what string) string {
		if n == 1 {
			return "1 was " + what
		}
		return fmt.Sprintf("%d were %s", n, what)
	}
	var wrong []string
	if n := ev.GetMissing(); n > 0 {
		wrong = append(wrong, were(n, "missing"))
	}
	if n := ev.GetOld(); n > 0 {
		wrong = append(wrong, were(n, "out of date"))
	}
	var says []string
	if len(wrong) > 0 {
		says = append(says, fmt.Sprintf("of %d devices, %s", ev.GetDevices(), strings.Join(wrong, " and ")))
	}
	switch n := ev.GetExtra(); {
	case n == 1:
		says = append(says, "1 was still in it although it's gone")
	case n > 1:
		says = append(says, fmt.Sprintf("%d were still in it although they're gone", n))
	}
	what.Title = alert.Say("The search had many devices wrong")
	todo := "nothing now, it's being put right. If it happens again, ask whoever runs Panoptes to run the doctor"
	if ev.GetAgain() > 0 {
		what.Title = alert.Say("The search has the same devices wrong again")
		todo = "ask whoever runs Panoptes to look at the log of the role indexer, and to report this as a mistake in Panoptes"
	}
	fact("What was wrong", strings.Join(says, ". "))
	if n := ev.GetAgain(); n > 0 {
		fact("Not for the first time", fmt.Sprintf("%d of them had been put right a day before", n))
	}
	fact("What's at stake", "searches and alert rules may have missed them, or found them as they once were")
	fact("What to do", todo)
	for name, n := range map[string]int64{"devices": ev.GetDevices(), "missing": ev.GetMissing(), "old": ev.GetOld(), "extra": ev.GetExtra(), "again": ev.GetAgain()} {
		what.Details[name] = n
	}
}
