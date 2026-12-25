package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/roles"
)

const secretsSetting = roles.EnvPrefix + secrets.Setting

const (
	// atOnce is how many channels one notifier delivers to at the same time. Each one gets its
	// alerts one after another.
	atOnce = 16
	// perChannel is how many deliveries are claimed for a channel at a time.
	perChannel = 5
	// lease is how long a claim lasts. It's more than perChannel deliveries can take.
	lease = 8 * time.Minute
	// sendTimeout is how long one delivery may take.
	sendTimeout = 75 * time.Second
	// recordTimeout is how long the database has to take the result, and recordFor how long that's tried
	// while the database can't.
	recordTimeout = 10 * time.Second
	recordFor     = time.Minute
	// enough is how much of a lease has to be left for one more delivery, whatever goes wrong with it.
	enough = sendTimeout + recordFor + recordTimeout
	// farOff is more than anything ever waits. Whatever is to be done later than that was written while
	// the clock was wrong.
	farOff = 3 * time.Hour
)

// job is a delivery that this notifier has claimed.
type job struct {
	OrgID, ChannelID, AlertID, Target string
	Kind                              channel.Kind
	AttemptID                         string
	Attempts                          int
	QueuedAt                          time.Time
	Content                           []byte
}

// deliver makes deliveries as they're due.
func (n *Notifier) deliver(ctx context.Context) {
	busy := map[string]bool{} // channels
	done := make(chan string)
	finish := func(id string) { delete(busy, id) }
	failures := 0
	for {
		var jobs map[string][]job
		var err error
		if ctx.Err() == nil && len(busy) < atOnce {
			jobs, err = n.claim(ctx, busy)
		}
		for id, list := range jobs {
			busy[id] = true
			go func() {
				n.work(ctx, list)
				done <- id
			}()
		}
		if ctx.Err() != nil {
			for len(busy) > 0 {
				finish(<-done)
			}
			return
		}
		wait := n.cfg.Poll
		if failures++; err == nil {
			failures = 0
		} else {
			wait = backoff(failures, time.Second, 30*time.Second)
			n.log.WarnContext(ctx, "couldn't look for deliveries", "error", err, "retry_in", wait)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-t.C:
		case id := <-done:
			finish(id) // there may be more for it
		}
		t.Stop()
	}
}

// claim takes on deliveries that are due, for channels that aren't busy. While it works on
// them, no other notifier will. If it dies, they're free again once the lease is up.
func (n *Notifier) claim(ctx context.Context, busy map[string]bool) (map[string][]job, error) {
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	not, kinds := []string{}, []string{}
	for id := range busy {
		not = append(not, id)
	}
	for kind := range n.senders {
		// Only one notifier has the bot, and the others leave Matrix to it.
		if kind != channel.Matrix || n.cfg.Matrix == nil || n.cfg.Matrix.Holding() {
			kinds = append(kinds, string(kind))
		}
	}
	now := n.cfg.Now()
	rows, err := n.pool.Query(ctx, `
		WITH due AS ( -- the ones that have waited the longest
			SELECT c.org_id, c.channel_id, c.kind FROM notification_channels c
			CROSS JOIN LATERAL (SELECT min(d.next_at) AS since FROM alert_deliveries d
				WHERE d.org_id = c.org_id AND d.channel_id = c.channel_id AND d.state = 'waiting' AND (d.next_at <= $3 OR d.next_at > $8)) f
			WHERE c.kind = ANY ($1) AND c.channel_id <> ALL ($2) AND f.since IS NOT NULL
			ORDER BY f.since, c.channel_id LIMIT $4
		), picked AS (
			SELECT due.kind, p.* FROM due CROSS JOIN LATERAL (
				SELECT d.org_id, d.channel_id, d.alert_id, d.target FROM alert_deliveries d
				WHERE d.org_id = due.org_id AND d.channel_id = due.channel_id AND d.state = 'waiting' AND (d.next_at <= $3 OR d.next_at > $8)
				ORDER BY d.created_at, d.alert_id, d.target LIMIT $5 FOR UPDATE SKIP LOCKED) p
		)
		UPDATE alert_deliveries d SET attempts = d.attempts + 1, attempt_id = $6, next_at = $7, queued_at = least(d.queued_at, $3)
		FROM picked p JOIN alerts a USING (org_id, alert_id)
		WHERE (d.org_id, d.alert_id, d.channel_id, d.target) = (p.org_id, p.alert_id, p.channel_id, p.target)
		RETURNING d.org_id, d.channel_id, d.alert_id, d.target, p.kind, d.attempt_id, d.attempts, d.queued_at, a.content`,
		kinds, not, now, atOnce-len(busy), perChannel, db.NewID(), now.Add(lease), now.Add(farOff))
	if err != nil {
		return nil, fmt.Errorf("notifier: claiming deliveries: %w", err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[job])
	if err != nil {
		return nil, fmt.Errorf("notifier: claiming deliveries: %w", err)
	}
	jobs := map[string][]job{}
	for _, j := range list {
		jobs[j.ChannelID] = append(jobs[j.ChannelID], j)
	}
	for _, list := range jobs {
		slices.SortFunc(list, func(a, b job) int { return a.QueuedAt.Compare(b.QueuedAt) })
	}
	return jobs, nil
}

// work makes the deliveries of one channel, one after another.
func (n *Notifier) work(ctx context.Context, jobs []job) {
	started := time.Now()
	for i, j := range jobs {
		// Once the lease is over, another notifier may be at it.
		if ctx.Err() != nil || time.Since(started) > lease-enough {
			n.record(ctx, "letting go of deliveries", func(ctx context.Context) error { return n.release(ctx, jobs[i:], n.cfg.Now()) })
			return
		}
		again := n.attempt(ctx, j)
		if again.IsZero() {
			continue
		}
		// The channel can't be reached, so the others would only fail in the same way.
		n.record(ctx, "putting deliveries off", func(ctx context.Context) error {
			return errors.Join(n.release(ctx, jobs[i+1:], again), n.putOff(ctx, j.OrgID, j.ChannelID, again))
		})
		return
	}
}

// record writes something down that mustn't be lost because the notifier is shutting down, or because
// the database is away for a moment. If it's lost all the same, the delivery is made again once the
// lease is up.
func (n *Notifier) record(ctx context.Context, doing string, do func(context.Context) error) {
	once := func() error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
		defer cancel()
		return do(ctx)
	}
	until := time.Now().Add(recordFor)
	err := once()
	for wait := 200 * time.Millisecond; err != nil && ctx.Err() == nil && time.Now().Add(wait).Before(until); wait = min(2*wait, 5*time.Second) {
		pause(ctx, wait)
		err = once()
	}
	if err != nil {
		n.log.ErrorContext(ctx, "couldn't write down what became of a delivery, so it may be made twice", "doing", doing, "error", err)
	}
}

// release gives deliveries back that weren't tried.
func (n *Notifier) release(ctx context.Context, jobs []job, until time.Time) error {
	if len(jobs) == 0 {
		return nil
	}
	var alerts, targets []string
	for _, j := range jobs {
		alerts, targets = append(alerts, j.AlertID), append(targets, j.Target)
	}
	if _, err := n.pool.Exec(ctx, `
		UPDATE alert_deliveries d SET attempts = d.attempts - 1, attempt_id = NULL, next_at = $6
		FROM unnest($4::text[], $5::text[]) j (alert_id, target)
		WHERE d.org_id = $1 AND d.channel_id = $2 AND d.attempt_id = $3 AND d.state = 'waiting' AND (d.alert_id, d.target) = (j.alert_id, j.target)`,
		jobs[0].OrgID, jobs[0].ChannelID, jobs[0].AttemptID, alerts, targets, until); err != nil {
		return fmt.Errorf("notifier: releasing deliveries: %w", err)
	}
	return nil
}

// putOff has everything else that waits for a channel wait a bit longer. Test messages are
// still tried: they're how somebody finds out whether it works again.
func (n *Notifier) putOff(ctx context.Context, orgID, channelID string, until time.Time) error {
	if _, err := n.pool.Exec(ctx, `
		UPDATE alert_deliveries d SET next_at = $3 FROM alerts a
		WHERE d.org_id = $1 AND d.channel_id = $2 AND d.state = 'waiting' AND d.attempt_id IS NULL AND d.next_at < $3
			AND (a.org_id, a.alert_id) = (d.org_id, d.alert_id) AND a.type <> 'test'`, orgID, channelID, until); err != nil {
		return fmt.Errorf("notifier: putting deliveries off: %w", err)
	}
	return nil
}

// attempt makes one delivery and records how it went. If the channel as a whole can't be
// reached, it returns when to try again.
func (n *Notifier) attempt(ctx context.Context, j job) (again time.Time) {
	var a alert.Alert
	if err := json.Unmarshal(j.Content, &a); err != nil {
		n.finish(ctx, j, &a, "", 0, &outbound.Failure{Reason: "the alert can't be read", Permanent: true, Err: err})
		return time.Time{}
	}
	c, err := n.channels.Get(ctx, j.OrgID, j.ChannelID)
	if err == nil && (!c.Enabled && a.Type != alert.Test || c.HasTarget(j.Target) != nil) {
		err = channel.ErrNotFound
	}
	switch {
	case errors.Is(err, channel.ErrNotFound):
		n.record(ctx, "cancelling a delivery", func(ctx context.Context) error {
			_, err := n.settle(ctx, n.pool, j, channel.Cancelled, nil, 0, "")
			return err
		})
		return time.Time{}
	case err != nil:
		if ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't read a channel", "channel", j.ChannelID, "error", err)
		}
		return n.finish(ctx, j, &a, "", 0, &outbound.Failure{Reason: "the channel's settings couldn't be read", Down: true, Err: err})
	}

	secret, err := n.channels.Secret(c)
	if err != nil {
		return n.finish(ctx, j, &a, c.Name, 0, &outbound.Failure{
			Reason: "the channel's secret can't be opened, because " + secretsSetting + " is missing or has changed", Permanent: true, Err: err,
		})
	}
	sending, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	code, err := send(sending, n.senders[j.Kind], c, secret, j.Target, &a)
	if err != nil && ctx.Err() != nil {
		// It was cut short. Somebody else, or the next start, does it again right away.
		n.record(ctx, "letting go of a delivery", func(ctx context.Context) error { return n.release(ctx, []job{j}, n.cfg.Now()) })
		return time.Time{}
	}
	return n.finish(ctx, j, &a, c.Name, code, outbound.Failed(err))
}

// send makes a delivery. If that hits a mistake of ours, it's this alert that fails, and not the whole
// process with everything else in it. That would only happen again, too, once the lease is up.
func send(ctx context.Context, by sender, c *channel.Channel, secret, target string, a *alert.Alert) (code int, err error) {
	defer func() {
		if p := recover(); p != nil {
			code, err = 0, &outbound.Failure{
				Reason: "Panoptes made a mistake with this alert, and the log says which", Permanent: true, Err: fmt.Errorf("panic: %v\n%s", p, debug.Stack()),
			}
		}
	}()
	return by(ctx, c, secret, target, a)
}

// finish records how an attempt went. A nil failure means that it worked.
func (n *Notifier) finish(ctx context.Context, j job, a *alert.Alert, channelName string, code int, f *outbound.Failure) (again time.Time) {
	now := n.cfg.Now()
	log := n.log.With("alert", j.AlertID, "channel", j.ChannelID, "attempt", j.Attempts)
	if f == nil {
		log.InfoContext(ctx, "delivered an alert", "type", a.Type)
		n.record(ctx, "recording a delivery", func(ctx context.Context) error {
			return pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
				if _, err := n.settle(ctx, tx, j, channel.Delivered, nil, code, ""); err != nil {
					return err
				}
				// If it was broken until now, what else waits for it can go too, and not only when its own
				// wait is over. That can be an hour. A server that wants to be left alone is another matter.
				if _, err := tx.Exec(ctx, `
					UPDATE alert_deliveries d SET next_at = $4 FROM notification_channel_health h
					WHERE d.org_id = $1 AND d.channel_id = $2 AND d.target = $3 AND d.state = 'waiting' AND d.attempt_id IS NULL AND d.next_at > $4
						AND d.status_code IS DISTINCT FROM 429 AND h.org_id = d.org_id AND h.channel_id = d.channel_id AND h.failing_since IS NOT NULL`,
					j.OrgID, j.ChannelID, j.Target, now); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO notification_channel_health (org_id, channel_id, last_delivered_at) VALUES ($1, $2, $3)
					ON CONFLICT (org_id, channel_id) DO UPDATE SET last_delivered_at = excluded.last_delivered_at, failing_since = NULL`,
					j.OrgID, j.ChannelID, now)
				return err
			})
		})
		return time.Time{}
	}

	next := now.Add(max(f.RetryAfter, spread(backoff(j.Attempts, n.cfg.RetryMin, n.cfg.RetryMax))))
	if f.RetryAfter > n.cfg.RetryMax {
		next = now.Add(n.cfg.RetryMax)
	}
	// Whoever sends a test message is waiting for the answer.
	giveUp := f.Permanent || a.Type == alert.Test || next.Sub(j.QueuedAt) > n.cfg.GiveUp
	log.WarnContext(ctx, "couldn't deliver an alert", "type", a.Type, "reason", f.Reason, "error", f.Err, "gave_up", giveUp)
	n.record(ctx, "recording a failure", func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
			state, at := channel.Waiting, &next
			if giveUp {
				state, at = channel.Failed, nil
			}
			mine, err := n.settle(ctx, tx, j, state, at, f.Code, f.Reason)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO notification_channel_health AS h (org_id, channel_id, failing_since, last_failed_at, last_error) VALUES ($1, $2, $3, $3, $4)
				ON CONFLICT (org_id, channel_id) DO UPDATE SET failing_since = coalesce(h.failing_since, excluded.failing_since),
					last_failed_at = excluded.last_failed_at, last_error = excluded.last_error`, j.OrgID, j.ChannelID, now, f.Reason); err != nil {
				return err
			}
			if !mine || !giveUp || a.Type == alert.Test {
				return nil
			}
			return logFailure(ctx, tx, j, channelName, f.Reason, now)
		})
	})
	if !f.Down || giveUp {
		return time.Time{} // it's about this delivery, and not the channel
	}
	return next
}

// spread moves a wait by up to a fifth, so that not everything comes back at the same time.
func spread(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // it needn't be hard to guess
}

// settle writes down the state of a delivery, if it's still this notifier's. next is when to
// try again, for one that's waiting.
func (n *Notifier) settle(ctx context.Context, q db.Querier, j job, state channel.State, next *time.Time, code int, reason string) (mine bool, err error) {
	var finished *time.Time
	if state != channel.Waiting {
		now := n.cfg.Now()
		finished = &now
	}
	tag, err := q.Exec(ctx, `
		UPDATE alert_deliveries SET state = $6, next_at = $7, attempt_id = NULL, status_code = nullif($8, 0), last_error = $9, finished_at = $10
		WHERE org_id = $1 AND alert_id = $2 AND channel_id = $3 AND target = $4 AND attempt_id = $5 AND state = 'waiting'`,
		j.OrgID, j.AlertID, j.ChannelID, j.Target, j.AttemptID, state, next, code, reason, finished)
	if err != nil {
		return false, fmt.Errorf("notifier: recording a delivery: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// logFailure adds an alert that nobody will get to the log of events.
func logFailure(ctx context.Context, tx pgx.Tx, j job, channelName, reason string, now time.Time) error {
	if channelName == "" {
		channelName = j.ChannelID
	}
	ev := &eventsv1.Event{
		OrgId: j.OrgID, OccurredAt: timestamppb.New(now),
		Detail: &eventsv1.Event_NotificationFailed{NotificationFailed: &eventsv1.NotificationFailed{
			ChannelId: j.ChannelID, ChannelName: channelName, AlertId: j.AlertID, Error: reason,
		}},
	}
	if err := logEvent(ctx, tx, ev); err != nil {
		return fmt.Errorf("notifier: logging a failure: %w", err)
	}
	return nil
}

// logEvent adds an event that isn't about a device to the log, and tells everyone.
func logEvent(ctx context.Context, tx pgx.Tx, ev *eventsv1.Event) error {
	var out outbox.Batch
	out.Event(ev) // this gives it its ID
	raw, err := proto.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)`,
		ev.GetOrgId(), ev.GetEventId(), ev.GetOccurredAt().AsTime(), wire.EventType(ev), raw); err != nil {
		return err
	}
	return out.Write(ctx, tx)
}
