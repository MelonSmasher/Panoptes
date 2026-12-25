package notifier

import (
	"context"
	"fmt"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// unwatched reports whether a device is stale only because nobody looks for it any more. That's told
// once for all of an eye's devices (see aboutLastWatch), and not for each of them.
func unwatched(ev *eventsv1.Event) bool {
	return len(ev.GetDeviceStale().GetUnwatchedByEyeIds()) > 0
}

// aboutLastWatch describes an eye that's gone for good from somewhere, and that nobody has taken over
// from.
func (n *Notifier) aboutLastWatch(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeLastWatch, what *alert.Event) error {
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
	if err != nil {
		return err
	}
	at := ev.GetLeftAt().AsTime().UTC()
	since := " " + at.Format("2006-01-02 15:04 MST")
	happened, state := "its ranges there, or the switches that it read, were taken from it at"+since, "unassigned"
	switch ev.GetReason() {
	case eventsv1.EyeLastWatch_REASON_REVOKED:
		happened, state = "it was revoked at"+since, "revoked"
	case eventsv1.EyeLastWatch_REASON_SILENT:
		happened, state = "it hasn't been heard for so long that it isn't waited for any more, as of"+since, "silent"
	}
	devices := "1 device that only it had seen is stale now. Nobody can tell whether it's still there"
	if ev.GetDevices() != 1 {
		devices = fmt.Sprintf("%d devices that only it had seen are stale now. Nobody can tell whether they're still there, and there's no alert for each of them", ev.GetDevices())
	}
	what.Site = &site
	what.Title = alert.Say("Nobody watches the network of this eye any more: ", alert.From(ev.GetEyeName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(happened)},
		alert.Fact{Label: "Devices", Value: alert.Say(devices)},
		alert.Fact{Label: "What to do", Value: alert.Say("to go on watching there, give its networks to another eye")},
	)
	what.Details["state"], what.Details["reason"], what.Details["left_at"], what.Details["devices"] = "last_watch", state, at, ev.GetDevices()
	what.Details["eyes"] = []map[string]any{{"id": ev.GetEyeId(), "name": ev.GetEyeName()}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/eyes/" + ev.GetEyeId()
	}
	return nil
}
