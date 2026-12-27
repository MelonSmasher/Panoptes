package notifier

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

// ConsumerName is the durable consumer on relay.StreamEvents that every notifier shares.
const ConsumerName = "notifier"

const (
	// ackWait is how long NATS waits before it hands an event to somebody else.
	ackWait = 2 * time.Minute
	// batch is how many events to ask for at a time.
	batch = 100
	// idle is how long to wait for one before asking again.
	idle = 30 * time.Second
	// eventTimeout is how long an event may take.
	eventTimeout = 20 * time.Second
	// tries is how often an event is tried that fails because of what's in it. One that fails for any
	// other reason is tried until it works, or until the stream forgets it after a week.
	tries = 10
)

// consume handles events as they come.
func (n *Notifier) consume(ctx context.Context) {
	var c jetstream.Consumer
	failures, phase := 0, startup.Begin()
	for ctx.Err() == nil {
		var err error
		if c == nil {
			c, err = n.consumer(ctx)
		}
		if err == nil {
			var msgs []jetstream.Msg
			if msgs, err = fetch(ctx, c); err != nil {
				c = nil // it may have been deleted
			}
			for _, msg := range msgs {
				if ctx.Err() != nil {
					_ = msg.Nak()
					continue
				}
				if e := n.take(ctx, msg); e != nil {
					err = e
				}
			}
		}
		if err == nil {
			failures = 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		failures++
		wait := backoff(failures, time.Second, 30*time.Second)
		n.log.Log(ctx, phase.Level(), "events are held up; they wait in NATS", "error", err, "retry_in", wait)
		pause(ctx, wait)
	}
}

// consumer looks up the consumer. Whoever is allowed to makes it, if it's not there: with
// authentication on, that's the relay and not the notifier.
func (n *Notifier) consumer(ctx context.Context) (jetstream.Consumer, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := n.js.Consumer(ctx, relay.StreamEvents, ConsumerName)
	if errors.Is(err, jetstream.ErrConsumerNotFound) {
		c, err = n.js.CreateConsumer(ctx, relay.StreamEvents, jetstream.ConsumerConfig{
			Durable:     ConsumerName,
			Description: "Alerts people to events",
			AckPolicy:   jetstream.AckExplicitPolicy,
			AckWait:     ackWait,
			MaxDeliver:  -1,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("notifier: consumer %s of stream %s: %w", ConsumerName, relay.StreamEvents, err)
	}
	return c, nil
}

// fetch waits for an event, and returns it with the others that are ready.
func fetch(ctx context.Context, c jetstream.Consumer) ([]jetstream.Msg, error) {
	waiting, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	first, err := c.Next(jetstream.FetchContext(waiting))
	switch {
	case errors.Is(err, nats.ErrTimeout), errors.Is(err, jetstream.ErrNoMessages), errors.Is(err, context.DeadlineExceeded):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("notifier: waiting for events: %w", err)
	}
	msgs := []jetstream.Msg{first}
	// If this fails, there's still the first one. The others come again.
	if more, err := c.FetchNoWait(batch - 1); err == nil {
		for msg := range more.Messages() {
			msgs = append(msgs, msg)
		}
	}
	return msgs, nil
}

// take handles one event, unless it keeps bringing down this program.
func (n *Notifier) take(ctx context.Context, msg jetstream.Msg) error {
	end, ok, err := n.aside.Begin(ctx, msg)
	if err != nil {
		_ = msg.NakWithDelay(holdFor)
		return err
	}
	defer end()
	if !ok {
		return nil
	}
	return n.handle(ctx, msg)
}

// handle deals with one event, and acknowledges it. The error is why it has to come again.
func (n *Notifier) handle(ctx context.Context, msg jetstream.Msg) error {
	m, ok := n.events.Open(msg)
	if !ok {
		return nil
	}
	ev := m.Body.(*eventsv1.Event)
	working, cancel := context.WithTimeout(ctx, eventTimeout)
	defer cancel()
	err := n.event(working, ev)
	if errors.Is(err, errHeld) {
		_ = msg.NakWithDelay(holdFor)
		return nil
	}
	if err == nil {
		_ = msg.Ack() // if this gets lost, the event comes again, and changes nothing
		return nil
	}
	if ctx.Err() != nil {
		_ = msg.Nak()
		return err
	}
	var delivered uint64
	if meta, e := msg.Metadata(); e == nil {
		delivered = meta.NumDelivered
	}
	if delivered >= tries && aside.ItsOwnFault(err) {
		n.log.ErrorContext(ctx, "an event can't be turned into alerts", "event", ev.GetEventId(), "subject", msg.Subject(), "error", err)
		if err = n.aside.Put(ctx, msg); err == nil {
			return nil // and people are told
		}
	}
	_ = msg.NakWithDelay(backoff(int(min(delivered, 64)), time.Second, time.Minute)) //nolint:gosec // it's small
	return err
}

// deleted locks devices so that nobody deletes them until the transaction ends, and returns those that somebody has deleted
// already.
func deleted(ctx context.Context, tx pgx.Tx, orgID string, ids ...string) (map[string]bool, error) {
	gone, err := deletion.Held(ctx, tx, orgID, ids)
	if err != nil {
		return nil, fmt.Errorf("notifier: looking for deleted devices: %w", err)
	}
	return gone, nil
}

// event turns an event into alerts, or adds it to digests. Doing it again changes nothing.
func (n *Notifier) event(ctx context.Context, ev *eventsv1.Event) error {
	trigger := triggerOf(ev)
	if trigger == "" || outbox.ForNobody(ev) {
		return nil
	}
	orgID := ev.GetOrgId()
	return pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
		if ev.DeviceId != nil {
			// Nobody is told about a device that somebody has deleted since. The lock keeps anybody from doing that before the
			// alert is written, which they have to find.
			if gone, err := deleted(ctx, tx, orgID, ev.GetDeviceId()); err != nil || len(gone) > 0 {
				return err
			}
		}
		if len(troubledRules(ev)) > 0 {
			return n.tellOfRules(ctx, tx, ev)
		}
		subs, err := subscribers(ctx, tx, orgID, trigger)
		if s := ev.GetSwitchOnPort(); err == nil && s != nil {
			subs, err = withWatchers(ctx, tx, orgID, s, subs)
		}
		if f := ev.GetNotificationFailed(); err == nil && f != nil {
			subs, err = n.others(ctx, tx, orgID, f, subs)
		}
		if err != nil || len(subs) == 0 {
			return err
		}
		what, randomized, err := n.describe(ctx, tx, ev, trigger)
		if err != nil {
			return err
		}
		told, err := n.toldOtherwise(ctx, tx, orgID, what)
		if err != nil {
			return err
		}
		var watched map[string]bool
		if channel.HasPorts(trigger) {
			at := ev.GetDeviceNewOnPort().GetLocation()
			if watched, err = channel.Watched(ctx, tx, orgID, trigger, channel.Port{SwitchID: at.GetSwitchDeviceId(), Name: at.GetPort()}); err != nil {
				return err
			}
		}
		for _, sub := range subs {
			switch {
			case !sub.wants(what.Site), told[sub.channel.ID],
				channel.HasPorts(trigger) && !watched[sub.channel.ID],
				ev.GetDeviceMoved().GetRoamed() && !sub.roaming:
				continue
			}
			seen, stormy, err := n.recent(ctx, tx, orgID, sub.channel.ID, what)
			if err != nil {
				return err
			}
			reason := ""
			switch {
			case seen:
				continue
			case randomized && channel.HasRandomized(trigger) && sub.randomized == channel.Ignored:
				continue
			case ev.GetBaseline():
				reason = quietly(ev)
			case randomized && channel.HasRandomized(trigger) && sub.randomized == channel.InDigest:
				reason = alert.Randomized
			case stormy:
				reason = alert.Storm
			}
			if reason != "" {
				err = n.addToDigest(ctx, tx, orgID, sub.channel.ID, reason, what)
			} else {
				err = channel.Queue(ctx, tx, orgID, &alert.Alert{
					ID: what.ID, Type: alert.Single, CreatedAt: n.cfg.Now().UTC(), Title: what.Title, Event: what,
				}, sub.channel)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// quietly returns which digest an event goes into that isn't news by itself.
func quietly(ev *eventsv1.Event) string {
	switch outbox.WhyQuiet(ev) {
	case eventsv1.QuietReason_QUIET_REASON_FIRST_SCAN:
		return alert.FirstScan
	case eventsv1.QuietReason_QUIET_REASON_NEW_DATA:
		return alert.NewData
	case eventsv1.QuietReason_QUIET_REASON_NEW_RULES:
		return alert.NewRules
	case eventsv1.QuietReason_QUIET_REASON_OTHER_SITE:
		return alert.OtherSite
	case eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE:
		return alert.OnlyPossible
	}
	return alert.Baseline
}

// toldOtherwise returns the channels that needn't be told that a device is gone, because they
// hear that its eyes are offline.
func (n *Notifier) toldOtherwise(ctx context.Context, tx pgx.Tx, orgID string, what *alert.Event) (map[string]bool, error) {
	told := map[string]bool{}
	if what.Trigger != alert.DeviceGone {
		return told, nil
	}
	sites, err := n.unseen(ctx, tx, orgID, what)
	if err != nil || len(sites) == 0 {
		return told, err
	}
	subs, err := subscribers(ctx, tx, orgID, alert.EyeOffline)
	if err != nil {
		return nil, err
	}
	for _, sub := range subs {
		told[sub.channel.ID] = slices.ContainsFunc(sites, func(site alert.Ref) bool { return sub.wants(&site) })
	}
	return told, nil
}

// urgent are the triggers that can mean that somebody is interfering with the network. A notice ahead
// of time isn't, whatever it's about, and neither are new addresses of devices that are known.
var urgent = map[alert.Trigger]bool{alert.IPConflict: true, alert.RogueDHCP: true, alert.EyeOffline: true, alert.HostkeyChanged: true, alert.Guessing: true}

func isUrgent(what *alert.Event) bool {
	early, _ := what.Details["early"].(bool)
	return urgent[what.Trigger] && !early && what.Details["state"] != stateNewAddresses
}

// recent reports whether a channel has had this event already, in whatever way, and whether
// it has had so many alerts for the same trigger lately that the next one goes into a summary.
// Those that went into one count too: it's over when there are few again, and not merely when
// few were sent.
func (n *Notifier) recent(ctx context.Context, q db.Querier, orgID, channelID string, what *alert.Event) (seen, stormy bool, err error) {
	most := n.cfg.StormAlerts
	if isUrgent(what) {
		most = n.cfg.StormUrgent
	}
	var count int
	now := n.cfg.Now()
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM alert_deliveries WHERE org_id = $1 AND alert_id = $3 AND channel_id = $2)
				OR EXISTS (SELECT 1 FROM alert_digest_items WHERE org_id = $1 AND channel_id = $2 AND event_id = $3),
			(SELECT count(*) FROM alerts a WHERE a.org_id = $1 AND a.trigger = $4 AND a.created_at > $5 AND a.created_at <= $6
				AND EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.org_id = a.org_id AND d.alert_id = a.alert_id AND d.channel_id = $2))
			+ (SELECT count(*) FROM alert_digest_items
				WHERE org_id = $1 AND channel_id = $2 AND trigger = $4 AND added_at > $5 AND added_at <= $6 AND reason = 'storm')`,
		orgID, channelID, what.ID, what.Trigger, now.Add(-n.cfg.StormWindow), now.Add(skew)).Scan(&seen, &count); err != nil {
		return false, false, fmt.Errorf("notifier: counting a channel's alerts: %w", err)
	}
	return seen, count >= most, nil
}

// subscriber is a channel that wants the alerts of a trigger.
type subscriber struct {
	channel    *channel.Channel
	allSites   bool
	sites      []string
	randomized channel.Randomized
	roaming    bool
}

func (s *subscriber) wants(site *alert.Ref) bool {
	return s.allSites || site != nil && slices.Contains(s.sites, site.ID)
}

// withWatchers adds those who want to know of new devices on a port, if there's another switch now. Whoever is behind that
// isn't on the port, so they wouldn't hear of anybody there any more.
func withWatchers(ctx context.Context, tx pgx.Tx, orgID string, s *eventsv1.SwitchOnPort, subs []*subscriber) ([]*subscriber, error) {
	at := channel.Port{SwitchID: s.GetLocation().GetSwitchDeviceId(), Name: s.GetLocation().GetPort()}
	watched, err := channel.Watched(ctx, tx, orgID, alert.NewOnPort, at)
	if err != nil || len(watched) == 0 {
		return subs, err
	}
	others, err := subscribers(ctx, tx, orgID, alert.NewOnPort)
	if err != nil {
		return nil, err
	}
	for _, o := range others {
		i := slices.IndexFunc(subs, func(s *subscriber) bool { return s.channel.ID == o.channel.ID })
		switch {
		case !watched[o.channel.ID]:
		case i < 0:
			subs = append(subs, o)
		default: // it's one message for a channel, for the sites of both
			subs[i].allSites, subs[i].sites = subs[i].allSites || o.allSites, slices.Concat(subs[i].sites, o.sites)
		}
	}
	return subs, nil
}

func subscribers(ctx context.Context, tx pgx.Tx, orgID string, trigger alert.Trigger) ([]*subscriber, error) {
	subs, channels, err := channel.Subscribed(ctx, tx, orgID, trigger)
	if err != nil {
		return nil, err
	}
	var list []*subscriber
	for i, s := range subs {
		list = append(list, &subscriber{channel: channels[i], allSites: s.AllSites, sites: s.Sites, randomized: s.Randomized, roaming: s.Roaming})
	}
	return list, nil
}
