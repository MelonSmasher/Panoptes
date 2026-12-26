package notifier

import (
	"fmt"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutDeletion says that old devices will be deleted by themselves, while something can still be done about it.
func (n *Notifier) aboutDeletion(ev *eventsv1.DeletionAnnounced, what *alert.Event) {
	from := ev.GetFrom().AsTime().UTC() // nobody hears of this while it's off
	what.Title = alert.Say(fmt.Sprintf("%s will be deleted for good from %s on", oldDevices(ev.GetDevices()), from.Format(time.DateOnly)))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Why", Value: alert.Say(fmt.Sprintf("automatic deletion is on, and nobody has seen them for %d days, or for %d if their MAC address is randomized", ev.GetKeptDays(), ev.GetRandomizedDays()))},
		alert.Fact{Label: "To keep one", Value: alert.Say("give it a name, a tag or a note, or mark it as known. It also stays if it's seen again until then")},
		alert.Fact{Label: "To stop it", Value: alert.Say(`docs/operations.md, "Deleting devices", has the command`)},
	)
	if n := ev.GetWaiting(); n > 0 {
		what.Facts = append(what.Facts, alert.Fact{Label: "Not among them", Value: alert.Say(fmt.Sprintf("%s in networks that nobody is looking at now", oldDevices(n)))})
		what.Details["waiting"] = n
	}
	what.Details["state"], what.Details["devices"], what.Details["from"] = "deletion_announced", ev.GetDevices(), from
	what.Details["kept_days"], what.Details["randomized_days"] = ev.GetKeptDays(), ev.GetRandomizedDays()
	n.toOldDevices(what)
}

// aboutDeleted says how many went on a day.
func (n *Notifier) aboutDeleted(ev *eventsv1.DeletionDone, what *alert.Event) {
	day := ev.GetDay().AsTime().UTC().Format(time.DateOnly)
	verb := "were"
	if ev.GetDevices() == 1 {
		verb = "was"
	}
	what.Title = alert.Say(fmt.Sprintf("%s %s deleted on %s", oldDevices(ev.GetDevices()), verb, day))
	what.Facts = append(what.Facts, alert.Fact{Label: "If something is missing", Value: alert.Say("only a backup from before that still has it")})
	what.Details["state"], what.Details["devices"], what.Details["day"] = "deletion_done", ev.GetDevices(), day
	n.toOldDevices(what)
}

func (n *Notifier) toOldDevices(what *alert.Event) {
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/old-devices"
	}
}

func oldDevices(n uint64) string {
	if n == 1 {
		return "1 old device"
	}
	return fmt.Sprintf("%d old devices", n)
}
