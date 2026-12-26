// Package notifier tells people what has happened on their networks.
//
// It reads events from the message bus. An event that somebody subscribed to becomes an alert,
// or waits to go out with others in a digest. Either is stored with a delivery for each place
// that it goes to, in one transaction, before the event is acknowledged. From then on, the
// database has it: deliveries are claimed there, tried, and tried again, by however many
// notifiers there are. One that can't be made is given up after a day, and stays visible as
// failed until somebody has it tried again.
//
// Alerts are delivered at least once. An alert has the same ID everywhere and every time.
//
// Besides, it listens to the eyes' heartbeats. When they stop, it's the one that makes the
// event, which then takes the same way as the others. It also runs the searches of the alert
// rules, and does the same with what they find.
//
// The packages below this one each do a part: alert has what an alert says, channel the
// settings, outbound the way out, and webhook, email, matrix and chat deliver. rules runs the rules.
package notifier

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/autotags"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/chat"
	"github.com/melonsmasher/panoptes/internal/notifier/email"
	"github.com/melonsmasher/panoptes/internal/notifier/matrix"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/results"
)

// Config tunes a notifier. Zero fields get defaults.
type Config struct {
	// PublicURL is where people find the web UI, for links in alerts. Without it, there are
	// none.
	PublicURL string
	// Keys open the channels' secrets.
	Keys *secrets.Keyring

	// Matrix is the bot that delivers there. Nil means that there's none.
	Matrix *matrix.Client
	// Rules runs the alert rules. Nil means that somebody else does.
	Rules *rules.Runner
	// Tags gives devices the tags that come by themselves. Nil means that somebody else does.
	Tags *autotags.Runner

	// BaselineQuiet is how long nothing may have come from a new site, eye or range before its
	// digest goes out. Default 45 minutes: most things are looked at every 30. It's the same for
	// first scans of new devices, and for new data about vulnerabilities.
	BaselineQuiet time.Duration
	// BaselineMost is how long that digest waits for quiet. Default 6 hours.
	BaselineMost time.Duration
	// DigestEvery is how often there's a digest about devices with random MAC addresses.
	// Default 24 hours.
	DigestEvery time.Duration
	// EyeOffline is how long an eye may be quiet before people are told. Default 10 minutes, and
	// at least MinEyeOffline.
	EyeOffline time.Duration
	// StormAlerts is how many alerts a channel gets for one trigger within StormWindow, one by
	// one. What comes on top of that goes into a summary, until there's less again. Default 10.
	StormAlerts int
	// StormUrgent is the same for address conflicts, unknown DHCP servers, eyes that go offline
	// and SSH host keys that change. Default 20.
	StormUrgent int
	// StormWindow is also the longest that something waits for a summary. Default 5 minutes.
	StormWindow time.Duration
	// Kept is how long alerts stay in the database, with what became of them. Default 90 days.
	Kept time.Duration

	// RetryMin and RetryMax bound the wait before a delivery is tried again. It doubles with
	// each attempt. Defaults 15 s and 1 hour.
	RetryMin, RetryMax time.Duration
	// GiveUp is how long a delivery is tried. Default 24 hours.
	GiveUp time.Duration
	// Poll is how often to look for deliveries. Default 1 s.
	Poll time.Duration
	// Tick is how often to look for digests that are due, and for eyes that went quiet.
	// Default 10 s.
	Tick time.Duration

	// Now is the clock. Default time.Now.
	Now func() time.Time

	// trusted is inventory.Trusted, unless a simulation says that its own time can be trusted.
	trusted func(context.Context, db.Querier, time.Time) (time.Time, error)
}

func (c Config) withDefaults() Config {
	or := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	or(&c.BaselineQuiet, 45*time.Minute)
	or(&c.BaselineMost, 6*time.Hour)
	or(&c.DigestEvery, 24*time.Hour)
	or(&c.EyeOffline, 10*time.Minute)
	or(&c.StormWindow, 5*time.Minute)
	or(&c.Kept, 90*24*time.Hour)
	or(&c.RetryMin, 15*time.Second)
	or(&c.RetryMax, time.Hour)
	or(&c.GiveUp, 24*time.Hour)
	or(&c.Poll, time.Second)
	or(&c.Tick, 10*time.Second)
	c.EyeOffline = max(c.EyeOffline, MinEyeOffline)
	if c.StormAlerts <= 0 {
		c.StormAlerts = 10
	}
	if c.StormUrgent <= 0 {
		c.StormUrgent = 20
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.trusted == nil {
		c.trusted = inventory.Trusted
	}
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	return c
}

// sender delivers an alert to one target of a channel. It returns the status of the answer.
type sender func(ctx context.Context, c *channel.Channel, secret, target string, a *alert.Alert) (code int, err error)

// Notifier is one of the central services.
type Notifier struct {
	cfg      Config
	pool     *pgxpool.Pool
	nc       *nats.Conn
	js       jetstream.JetStream
	log      *slog.Logger
	events   *wire.Consumer
	aside    *aside.Keeper
	channels *channel.Store
	senders  map[channel.Kind]sender
	ears     *ears
	rounds   *results.RoundNews
	// returned is when watchEyes, which has it to itself, first noticed that an eye is back.
	returned map[eyeKey]time.Time
}

// New returns a notifier that reaches the outside through the guard.
func New(pool *pgxpool.Pool, nc *nats.Conn, guard *outbound.Guard, cfg Config, log *slog.Logger) (*Notifier, error) {
	cfg = cfg.withDefaults()
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("notifier: %w", err)
	}
	events, err := wire.NewConsumer(wire.Events, "", log)
	if err != nil {
		return nil, fmt.Errorf("notifier: %w", err)
	}
	n := &Notifier{
		cfg: cfg, pool: pool, nc: nc, js: js, log: log, events: events, aside: aside.New(pool, relay.StreamEvents, log),
		channels: channel.NewStore(pool, cfg.Keys, cfg.Now), ears: newEars(cfg.Now()), rounds: results.NewRoundNews(pool),
	}
	hooks, mail, chats := webhook.NewSender(guard), email.NewSender(guard), chat.NewSender(guard)
	n.senders = map[channel.Kind]sender{
		channel.Webhook: func(ctx context.Context, c *channel.Channel, secret, _ string, a *alert.Alert) (int, error) {
			return hooks.Send(ctx, *c.Webhook, secret, a)
		},
		channel.Email: func(ctx context.Context, c *channel.Channel, secret, target string, a *alert.Alert) (int, error) {
			return mail.Send(ctx, *c.Email, secret, target, a)
		},
		channel.Slack: func(ctx context.Context, _ *channel.Channel, secret, _ string, a *alert.Alert) (int, error) {
			return chats.Slack(ctx, secret, a)
		},
		channel.Teams: func(ctx context.Context, _ *channel.Channel, secret, _ string, a *alert.Alert) (int, error) {
			return chats.Teams(ctx, secret, a)
		},
		channel.Matrix: func(context.Context, *channel.Channel, string, string, *alert.Alert) (int, error) {
			return 0, &outbound.Failure{Reason: "Matrix isn't set up on this server: its setting PANOPTES_MATRIX_HOMESERVER is missing", Permanent: true}
		},
	}
	if cfg.Matrix != nil {
		n.senders[channel.Matrix] = func(ctx context.Context, c *channel.Channel, _, target string, a *alert.Alert) (int, error) {
			return cfg.Matrix.Send(ctx, c, target, a)
		}
	}
	return n, nil
}

// Run works until ctx is cancelled, and then returns nil. It rides out failures of Postgres,
// NATS and the channels. Call it once.
func (n *Notifier) Run(ctx context.Context) error {
	var g errgroup.Group
	g.Go(func() error { n.consume(ctx); return nil })
	g.Go(func() error { n.deliver(ctx); return nil })
	g.Go(func() error { n.keepTime(ctx); return nil })
	g.Go(func() error { n.watchEyes(ctx); return nil })
	g.Go(func() error { n.watchRounds(ctx); return nil })
	if n.cfg.Matrix != nil {
		g.Go(func() error { return n.cfg.Matrix.Run(ctx) })
	}
	if n.cfg.Rules != nil {
		g.Go(func() error { return n.cfg.Rules.Run(ctx) })
	}
	if n.cfg.Tags != nil {
		g.Go(func() error { return n.cfg.Tags.Run(ctx) })
	}
	return g.Wait()
}

// keepTime does what isn't caused by an event: digests, telling of a restore, and tidying up.
func (n *Notifier) keepTime(ctx context.Context) {
	var resealed bool
	var tidied time.Time
	for ctx.Err() == nil {
		if !resealed {
			resealed = n.reseal(ctx)
		}
		if err := n.sendDigests(ctx); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't look after the digests", "error", err)
		}
		if err := n.tellOfRestores(ctx); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't tell of a restore", "error", err)
		}
		if err := n.tellOfClock(ctx); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't tell that nobody is sure of the date", "error", err)
		}
		if err := n.tellOfSecrets(ctx); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't tell that a client secret ends", "error", err)
		}
		if now := n.cfg.Now(); now.Sub(tidied) > time.Hour {
			if err := n.tidy(ctx); err == nil {
				tidied = now
			} else if ctx.Err() == nil {
				n.log.WarnContext(ctx, "couldn't remove old alerts", "error", err)
			}
		}
		pause(ctx, n.cfg.Tick)
	}
}

// reseal brings the channels' secrets over to the current key.
func (n *Notifier) reseal(ctx context.Context) (done bool) {
	count, failed, err := n.channels.Reseal(ctx)
	if err != nil {
		if ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't check the channels' secrets", "error", err)
		}
		return false
	}
	if count > 0 {
		n.log.InfoContext(ctx, "sealed the secrets and addresses of channels", "channels", count)
	}
	if len(failed) > 0 {
		n.log.ErrorContext(ctx, "some channels' secrets or addresses can't be opened with "+secretsSetting+"; enter them again", "channels", failed)
	}
	return true
}

// tidy removes alerts that are old enough, and what's left of the digests they were in. What's
// still on its way stays. Outages of eyes go too, but they aren't alerts: others look back at them, so
// how long they stay isn't up to the setting.
func (n *Notifier) tidy(ctx context.Context) error {
	trusted, err := n.cfg.trusted(ctx, n.pool, n.cfg.Now())
	if err != nil {
		return err
	}
	if _, err := n.pool.Exec(ctx, `DELETE FROM eye_outages WHERE ended_at < $1`, trusted.Add(-inventory.MissedKept)); err != nil {
		return fmt.Errorf("notifier: removing old outages: %w", err)
	}
	for {
		tag, err := n.pool.Exec(ctx, `
			DELETE FROM alerts WHERE (org_id, alert_id) IN (
				SELECT a.org_id, a.alert_id FROM alerts a WHERE a.created_at < $1
					AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.org_id = a.org_id AND d.alert_id = a.alert_id AND d.state = 'waiting')
				LIMIT 1000)`, n.cfg.Now().Add(-n.cfg.Kept))
		if err != nil {
			return fmt.Errorf("notifier: removing old alerts: %w", err)
		}
		if tag.RowsAffected() < 1000 {
			return nil
		}
	}
}

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// backoff is how long to wait after the nth failure in a row.
func backoff(n int, least, most time.Duration) time.Duration {
	d := least
	for ; n > 1 && d < most; n-- {
		d *= 2
	}
	return min(d, most)
}
