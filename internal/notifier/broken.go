package notifier

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// brokenAgain is how long the other channels hear no more of one that's broken.
const brokenAgain = 24 * time.Hour

// others returns who hears that a channel is broken: every other one that wants to know of trouble. If
// they've heard of it today, or if there's nobody, it returns nil. That way, channels that are all broken
// don't go on telling each other.
func (n *Notifier) others(ctx context.Context, tx pgx.Tx, orgID string, f *eventsv1.NotificationFailed, subs []*subscriber) ([]*subscriber, error) {
	subs = slices.DeleteFunc(subs, func(s *subscriber) bool { return s.channel.ID == f.GetChannelId() || !s.wants(nil) })
	if len(subs) == 0 {
		return nil, nil
	}
	now := n.cfg.Now()
	tag, err := tx.Exec(ctx, `UPDATE notification_channel_health SET told_at = $3 WHERE org_id = $1 AND channel_id = $2 AND (told_at IS NULL OR told_at <= $4 OR told_at > $3)`, // later than now: the clock was ahead
		orgID, f.GetChannelId(), now, now.Add(-brokenAgain))
	if err != nil {
		return nil, fmt.Errorf("notifier: noting that a channel is broken: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}
	return subs, nil
}

// aboutBroken describes a channel that an alert was given up for.
func (n *Notifier) aboutBroken(f *eventsv1.NotificationFailed, what *alert.Event) {
	what.Title = alert.Say("Alerts don't get through: ", alert.From(f.GetChannelName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Channel", Value: alert.Say(alert.From(f.GetChannelName()))},
		alert.Fact{Label: "Problem", Value: alert.Say(f.GetError())}, // which is in our own words
		alert.Fact{Label: "What's lost", Value: alert.Say("nobody got an alert that was meant for this channel, and it isn't tried again by itself. It's under Monitor, Sent")},
		alert.Fact{Label: "What to do", Value: alert.Say("correct the channel, and send a test through it. You hear of this once a day for as long as alerts are lost")},
	)
	what.Details["state"], what.Details["channel"] = "channel_failing", alert.Ref{ID: f.GetChannelId(), Name: f.GetChannelName()}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/monitor/channels"
	}
}
