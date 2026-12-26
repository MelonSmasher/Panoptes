package notifier

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// doubted is a date that a person has to look at.
type doubted struct {
	Now time.Time
	// Trusted is the last day without doubt, if there was one.
	Trusted *time.Time
	// Free is how much room there is on the disk with the database, if that's known.
	Free *int64
}

// errNobody takes back that people were told, because there's no channel. Once there is one, it's told there right away.
var errNobody = errors.New("notifier: there's no channel to tell")

// tellOfClock says through every channel that somebody has to look at the date, and again each week. Until somebody has, history piles up. It
// goes by the database's clock, because that's what it's about.
func (n *Notifier) tellOfClock(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
		var d doubted
		if err := tx.QueryRow(ctx, `UPDATE clock_state SET told_at = now() WHERE watched IS NOT NULL AND person AND (told_at IS NULL OR told_at NOT BETWEEN now() - interval '7 days' AND now())
			RETURNING now(), trusted, (SELECT free_bytes FROM disk_samples WHERE 'database' = ANY (holds) ORDER BY measured_at DESC LIMIT 1)`).Scan(&d.Now, &d.Trusted, &d.Free); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		queued := 0
		rows, _ := tx.Query(ctx, "SELECT org_id FROM organizations ORDER BY 1")
		orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, org := range orgs {
			told, err := n.toEveryChannel(ctx, tx, org, func() *alert.Alert { return n.aboutClock(d) })
			if err != nil {
				return err
			}
			queued += told
		}
		if queued == 0 {
			return errNobody
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNobody) {
		return fmt.Errorf("notifier: telling of the clock: %w", err)
	}
	return nil
}

// toEveryChannel queues an alert about the installation itself for each channel that's on, whatever it's subscribed to, and returns for
// how many that was.
func (n *Notifier) toEveryChannel(ctx context.Context, tx pgx.Tx, org string, about func() *alert.Alert) (queued int, err error) {
	channels, err := n.channels.On(tx).List(ctx, org)
	if err != nil {
		return 0, err
	}
	for _, c := range channels {
		if !c.Enabled {
			continue
		}
		if err := channel.Queue(ctx, tx, org, about(), c); err != nil {
			return queued, err
		}
		queued++
	}
	return queued, nil
}

func (n *Notifier) aboutClock(d doubted) *alert.Alert {
	today := d.Now.UTC().Format(time.DateOnly)
	why, until := "it isn't known whether that's right", "no history is deleted, and the disk fills up"
	if d.Trusted != nil {
		why = "the last day without doubt was " + d.Trusted.Format(time.DateOnly) + ". Either Panoptes was off for long, or its clock has jumped"
		until = "only history that was too old by then is deleted, and the disk fills up"
	}
	room := "it isn't known"
	if d.Free != nil {
		room = bytesOf(uint64(max(*d.Free, 0))) //nolint:gosec // not negative
	}
	what := &alert.Event{
		ID: db.NewID(), Trigger: alert.EyeOffline, OccurredAt: d.Now.UTC(),
		Title: alert.Say("Is it " + today + " in UTC? Panoptes isn't sure, and somebody has to say so"),
		Facts: []alert.Fact{
			{Label: "Why", Value: alert.Say("that's the date on its server, and " + why)},
			{Label: "Until then", Value: alert.Say(until)},
			{Label: "Free on the disk with the database", Value: alert.Say(room)},
			{Label: "What to do", Value: alert.Say("look up the date in UTC on something else than this server. If this one is wrong, set the server's clock right. If it's right, say so under Settings, Old devices")},
		},
		Details: map[string]any{"state": "clock_doubted", "day": today},
	}
	if d.Trusted != nil {
		what.Details["trusted_day"] = d.Trusted.Format(time.DateOnly)
	}
	if d.Free != nil {
		what.Details["free_bytes"] = *d.Free
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/old-devices"
	}
	return &alert.Alert{ID: what.ID, Type: alert.Single, CreatedAt: n.cfg.Now().UTC(), Title: what.Title, Event: what}
}
