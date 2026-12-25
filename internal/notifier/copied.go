package notifier

import (
	"context"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutCopied describes an eye whose keys two machines use. Somebody has copied the machine, or stolen the
// keys. Either way, one of the two doesn't hear what it has to leave alone.
func (n *Notifier) aboutCopied(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeCopied, what *alert.Event) error {
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
	if err != nil {
		return err
	}
	what.Site = &site
	what.Title = alert.Say("Two machines use the keys of an eye: ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts, alert.Fact{Label: "Eye", Value: alert.Say(alert.From(ev.GetName()))})
	started := []time.Time{}
	for _, at := range ev.GetStartedAt() {
		started = append(started, at.AsTime().UTC())
	}
	if len(started) == 2 {
		const minute = "2006-01-02 15:04 MST"
		what.Facts = append(what.Facts, alert.Fact{Label: "Running since", Value: alert.Say(started[0].Format(minute), ", and the other one ", started[1].Format(minute))})
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say("somebody has copied the machine, or stolen its keys. Only one of the two hears of each change, so the other may send something to a device that you've excluded")},
		alert.Fact{Label: "What to do", Value: alert.Say("make a token for this eye, and enroll the right machine again with it. That shuts out the other one. If that one is meant to be an eye too, enroll it with a token for a new eye")},
	)
	what.Details["state"], what.Details["started_at"] = "copied", started
	what.Details["eyes"] = []map[string]any{{"id": ev.GetEyeId(), "name": ev.GetName()}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/eyes/" + ev.GetEyeId()
	}
	return nil
}
