package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// State is how far a delivery has come.
type State string

const (
	// Waiting means it's yet to be made, or to be tried again.
	Waiting State = "waiting"
	// Delivered means it arrived.
	Delivered State = "delivered"
	// Failed means the notifier has given up. Retry starts over.
	Failed State = "failed"
	// Cancelled means that the channel, or this target of it, went away first.
	Cancelled State = "cancelled"
)

// Delivery is an alert on its way to one target of a channel.
type Delivery struct {
	AlertID, ChannelID, ChannelName, Target string

	Type      alert.Type
	Title     string
	State     State
	CreatedAt time.Time
	// NextAt is when it's tried next, if it's waiting.
	NextAt     time.Time
	Attempts   int
	StatusCode int
	LastError  string
	FinishedAt time.Time
}

// Queue adds an alert, and a delivery to each of a channel's targets. If the alert is there
// already, only what's missing is added.
func Queue(ctx context.Context, q db.Querier, orgID string, a *alert.Alert, c *Channel) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("channel: writing an alert: %w", err)
	}
	var trigger *alert.Trigger
	if a.Event != nil {
		trigger = &a.Event.Trigger
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO alerts (org_id, alert_id, type, created_at, trigger, content) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
		orgID, a.ID, a.Type, a.CreatedAt, trigger, raw); err != nil {
		return fmt.Errorf("channel: storing an alert: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO alert_deliveries (org_id, alert_id, channel_id, target, created_at, queued_at, next_at)
		SELECT $1::text, $2::text, $3::text, unnest($4::text[]), $5::timestamptz, $5::timestamptz, $5::timestamptz ON CONFLICT DO NOTHING`,
		orgID, a.ID, c.ID, c.Targets(), a.CreatedAt); err != nil {
		return fmt.Errorf("channel: queueing an alert: %w", err)
	}
	return nil
}

// Test queues a test message for a channel, which needn't be enabled. It returns the message's
// ID, for Results.
func (s *Store) Test(ctx context.Context, orgID, channelID string) (alertID string, err error) {
	a := &alert.Alert{ID: db.NewID(), Type: alert.Test, CreatedAt: s.now().UTC()}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		c, err := get(ctx, tx, orgID, channelID, "FOR KEY SHARE OF c")
		if err != nil {
			return err
		}
		a.Title = alert.Say("Test message for the channel ", alert.From(c.Name))
		return Queue(ctx, tx, orgID, a, c)
	})
	return a.ID, named(err, "testing one")
}

const deliveries = `SELECT d.alert_id, d.channel_id, c.name, d.target, a.type, a.content, d.state, d.created_at, d.next_at, d.attempts,
	coalesce(d.status_code, 0), d.last_error, d.finished_at
	FROM alert_deliveries d JOIN alerts a USING (org_id, alert_id) JOIN notification_channels c USING (org_id, channel_id)`

func scanDelivery(row pgx.CollectableRow) (d Delivery, err error) {
	var raw []byte
	var next, finished *time.Time
	if err := row.Scan(&d.AlertID, &d.ChannelID, &d.ChannelName, &d.Target, &d.Type, &raw, &d.State, &d.CreatedAt, &next, &d.Attempts,
		&d.StatusCode, &d.LastError, &finished); err != nil {
		return d, err
	}
	if next != nil {
		d.NextAt = *next
	}
	if finished != nil {
		d.FinishedAt = *finished
	}
	var a alert.Alert
	if err := json.Unmarshal(raw, &a); err != nil {
		return d, fmt.Errorf("alert %s: %w", d.AlertID, err)
	}
	d.Title = a.Subject()
	return d, nil
}

// Results returns the deliveries of an alert, such as a test message.
func (s *Store) Results(ctx context.Context, orgID, alertID string) ([]Delivery, error) {
	rows, err := s.pool.Query(ctx, deliveries+` WHERE d.org_id = $1 AND d.alert_id = $2 ORDER BY c.name, d.channel_id, d.target`, orgID, alertID)
	if err != nil {
		return nil, fmt.Errorf("channel: reading deliveries: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanDelivery)
	if err != nil {
		return nil, fmt.Errorf("channel: reading deliveries: %w", err)
	}
	return list, nil
}

// Position is where a page of deliveries ended.
type Position struct {
	CreatedAt                  time.Time
	AlertID, ChannelID, Target string
}

// Position returns where to go on after this delivery.
func (d Delivery) Position() Position { return Position{d.CreatedAt, d.AlertID, d.ChannelID, d.Target} }

// Filter picks deliveries. Zero fields don't limit anything.
type Filter struct {
	States    []State
	ChannelID string
	// After goes on where a page ended.
	After *Position
	Limit int
}

// Deliveries returns the newest ones, without test messages.
func (s *Store) Deliveries(ctx context.Context, orgID string, f Filter) ([]Delivery, error) {
	var states []string
	for _, st := range f.States {
		states = append(states, string(st))
	}
	after := Position{}
	if f.After != nil {
		after = *f.After
	}
	rows, err := s.pool.Query(ctx, deliveries+`
		WHERE d.org_id = $1 AND a.type <> 'test' AND ($2::text[] IS NULL OR d.state = ANY ($2)) AND ($3 = '' OR d.channel_id = $3)
			AND (NOT $4 OR (d.created_at, d.alert_id, d.channel_id, d.target) < ($5::timestamptz, $6::text, $7::text, $8::text))
		ORDER BY d.created_at DESC, d.alert_id DESC, d.channel_id DESC, d.target DESC LIMIT $9`,
		orgID, states, f.ChannelID, f.After != nil, after.CreatedAt, after.AlertID, after.ChannelID, after.Target, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("channel: listing deliveries: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanDelivery)
	if err != nil {
		return nil, fmt.Errorf("channel: listing deliveries: %w", err)
	}
	return list, nil
}

// Retry has a delivery tried again that was given up. An empty alertID stands for all of the
// channel's.
func (s *Store) Retry(ctx context.Context, orgID, channelID, alertID, target string) (n int, err error) {
	if channelID == "" {
		return 0, ErrNoDelivery
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE alert_deliveries d SET state = 'waiting', queued_at = $5, next_at = $5, finished_at = NULL, attempt_id = NULL
		FROM notification_channels c
		WHERE d.org_id = $1 AND d.channel_id = $2 AND ($3 = '' OR (d.alert_id, d.target) = ($3, $4)) AND d.state = 'failed'
			AND (c.org_id, c.channel_id) = (d.org_id, d.channel_id) AND c.deleted_at IS NULL`,
		orgID, channelID, alertID, target, s.now())
	if err != nil {
		return 0, fmt.Errorf("channel: trying a delivery again: %w", err)
	}
	if n = int(tag.RowsAffected()); n == 0 && alertID != "" {
		return 0, ErrNoDelivery
	}
	return n, nil
}

var errNoTarget = errors.New("channel: the channel has no such target")

// HasTarget returns an error if a channel no longer delivers to a target.
func (c *Channel) HasTarget(target string) error {
	for _, t := range c.Targets() {
		if t == target {
			return nil
		}
	}
	return errNoTarget
}
