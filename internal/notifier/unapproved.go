package notifier

import (
	"context"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutUnapproved describes an eye that got new keys without an administrator's token. That's
// either somebody's mistake in the database or an attack, so it says what to do.
func (n *Notifier) aboutUnapproved(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeUnapproved, what *alert.Event) error {
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
	if err != nil {
		return err
	}
	at := ev.GetEnrolledAt().AsTime().UTC()
	what.Site = &site
	what.Title = alert.Say("Eye enrolled again without permission: ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Eye", Value: alert.Say(alert.From(ev.GetName()), ", with new keys since "+at.Format("2006-01-02 15:04 MST"))},
		alert.Fact{Label: "What happened", Value: alert.Say("nobody had made a token for that, so whoever has the keys gets no credentials of switches")},
		alert.Fact{Label: "What to do", Value: alert.Say("revoke the eye, find out who can write to the database, and then enroll it with a new token")},
	)
	what.Details["state"], what.Details["enrolled_at"] = "unapproved", at
	what.Details["eyes"] = []map[string]any{{"id": ev.GetEyeId(), "name": ev.GetName()}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/eyes/" + ev.GetEyeId()
	}
	return nil
}
