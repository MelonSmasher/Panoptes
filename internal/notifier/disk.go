package notifier

import (
	"fmt"
	"slices"
	"strings"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// diskParts are what can be on a disk, and what can grow on it.
var diskParts = map[string]string{
	"database": "the database", "history": "the history in the database", "messages": "messages on their way",
	"search": "the search index", "pictures": "screenshots",
}

func diskPart(part string) string {
	if s := diskParts[part]; s != "" {
		return s
	}
	return part
}

// remedies are what helps against each part that grows.
var remedies = map[string]string{
	"history":  "keep a shorter history (PANOPTES_HISTORY_KEPT), or get a larger disk",
	"database": "get a larger disk. The doctor says which tables are the largest",
	"messages": "run the doctor: whoever should read them can't keep up, or has stopped",
	"search":   "get a larger disk. The search index can be built again at any time",
	"pictures": "turn screenshots off, or get a larger disk",
}

func bytesOf(n uint64) string {
	v, unit := float64(n)/(1<<20), "MB"
	for _, larger := range []string{"GB", "TB"} {
		if v < 1024 {
			break
		}
		v, unit = v/1024, larger
	}
	if v < 10 {
		return fmt.Sprintf("%.1f %s", v, unit)
	}
	return fmt.Sprintf("%.0f %s", v, unit)
}

// roomOn says what's on a disk, and how much room there is.
func roomOn(holds []string, total, free uint64, what *alert.Event) {
	on := ""
	for i, h := range holds {
		switch {
		case i == 0:
		case i == len(holds)-1:
			on += ", and "
		default:
			on += ", "
		}
		on += diskPart(h)
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What's on it", Value: alert.Say(on)},
		alert.Fact{Label: "Free", Value: alert.Say(bytesOf(free) + " of " + bytesOf(total))},
	)
	what.Details["holds"], what.Details["total_bytes"], what.Details["free_bytes"] = holds, total, free
}

// onceFull is what somebody has to know of NATS before its disk is full. After that, no alert gets out
// before it's restarted.
const onceFull = "NATS stops storing messages, and alerts stop too. It needs a restart after there's room again. " +
	"With the Compose files of Panoptes, that happens by itself within ten minutes of having 1 GB free"

// aboutDisk describes a disk that's filling up.
func aboutDisk(ev *eventsv1.DiskFilling, what *alert.Event) {
	title := fmt.Sprintf("the disk is %d%% full", 100-int(100*float64(ev.GetFreeBytes())/float64(max(ev.GetTotalBytes(), 1))))
	if ev.DaysLeft != nil {
		what.Details["days_left"] = ev.GetDaysLeft()
		// Whichever is worse is the news.
		if days := ev.GetDaysLeft(); days < 3 || !ev.GetUrgent() && days < 14 {
			title = fmt.Sprintf("the disk will be full in %d days", days)
			switch days {
			case 0:
				title = "the disk will be full within a day"
			case 1:
				title = "the disk will be full in a day"
			}
		}
	}
	if ev.GetUrgent() {
		title = "Urgent: " + title
	} else {
		title = strings.ToUpper(title[:1]) + title[1:]
	}
	what.Title = alert.Say(title)
	roomOn(ev.GetHolds(), ev.GetTotalBytes(), ev.GetFreeBytes(), what)
	grows, todo := "nothing of Panoptes", "see what else is on that disk, or get a larger one"
	if part := ev.GetFastest(); part != "" {
		grows = fmt.Sprintf("%s, by %s a day", diskPart(part), bytesOf(ev.GetFastestBytesPerDay()))
		if r := remedies[part]; r != "" {
			todo = r
		}
		what.Details["fastest"], what.Details["fastest_bytes_per_day"] = part, ev.GetFastestBytesPerDay()
	}
	what.Facts = append(what.Facts, alert.Fact{Label: "Growing fastest", Value: alert.Say(grows)})
	if loud := ev.GetLoudEyes(); len(loud) > 0 {
		var names alert.Text
		var eyes []map[string]any
		for i, e := range loud {
			if i > 0 {
				names = append(names, alert.Say(", ")...)
			}
			names = append(names, alert.Say(alert.From(e.GetName()))...)
			eyes = append(eyes, map[string]any{"id": e.GetEyeId(), "name": e.GetName()})
		}
		what.Facts = append(what.Facts, alert.Fact{
			Label: "Sending far more than eyes usually do",
			Value: join(names, ". Check that nobody else has got hold of it, and revoke it if you aren't sure"),
		})
		what.Details["eyes"] = eyes
	}
	what.Facts = append(what.Facts, alert.Fact{Label: "What to do", Value: alert.Say(todo)})
	if ev.GetUrgent() && slices.Contains(ev.GetHolds(), "messages") {
		what.Facts = append(what.Facts, alert.Fact{Label: "Once it's full", Value: alert.Say(onceFull)})
	}
	what.Details["state"], what.Details["urgent"] = "disk_filling", ev.GetUrgent()
}

// aboutRoom describes a disk that isn't filling up any more.
func aboutRoom(ev *eventsv1.DiskFreed, what *alert.Event) {
	what.Title = alert.Say("There's enough room on the disk again")
	roomOn(ev.GetHolds(), ev.GetTotalBytes(), ev.GetFreeBytes(), what)
	if slices.Contains(ev.GetHolds(), "messages") {
		what.Facts = append(what.Facts, alert.Fact{Label: "If it was full", Value: alert.Say("run the doctor. It says whether NATS stores messages again, or has to be restarted")})
	}
	what.Details["state"] = "disk_freed"
}
