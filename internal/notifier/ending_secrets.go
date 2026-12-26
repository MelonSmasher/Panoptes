package notifier

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// People are told so many days before a client secret ends, and once more when it's nearly there. Entra ID's end after two years at most,
// and then nobody can sign in through it.
const firstNotice, lastNotice = 30, 7

// endingSecret is the client secret of a provider that's on.
type endingSecret struct {
	Org, Provider, Name string
	Ends                time.Time
	// Notice is which one is due: firstNotice or lastNotice.
	Notice int
}

// endingSoon are those that end soon. $1 is today, and $2 and $3 are the notices.
const endingSoon = `SELECT org_id, provider_id, name, ends, CASE WHEN ends - $1::date <= $3::integer THEN $3::integer ELSE $2::integer END AS notice
	FROM (SELECT *, nullif(config ->> 'secret_ends', '')::date AS ends FROM sign_on_providers WHERE kind = 'oidc' AND NOT from_files AND off_since IS NULL AND removed_at IS NULL) x
	WHERE ends - $1::date <= $2::integer`

// tellOfSecrets says through every channel that a client secret ends, because nothing else does before people can't sign in any more.
func (n *Notifier) tellOfSecrets(ctx context.Context) error {
	today := n.cfg.Now().UTC().Format(time.DateOnly)
	rows, _ := n.pool.Query(ctx, endingSoon+` AND (secret_told_for IS DISTINCT FROM ends OR secret_told_days > CASE WHEN ends - $1::date <= $3::integer THEN $3::integer ELSE $2::integer END)
		ORDER BY org_id, provider_id`, today, firstNotice, lastNotice)
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[endingSecret])
	if err != nil {
		return fmt.Errorf("notifier: looking for client secrets that end: %w", err)
	}
	for _, one := range due {
		if err := pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
			// Another notifier may have told of it in the meantime.
			done, err := tx.Exec(ctx, `UPDATE sign_on_providers SET secret_told_for = $3, secret_told_days = $4
				WHERE org_id = $1 AND provider_id = $2 AND (secret_told_for IS DISTINCT FROM $3 OR secret_told_days > $4)`, one.Org, one.Provider, one.Ends, one.Notice)
			if err != nil || done.RowsAffected() == 0 {
				return err
			}
			queued, err := n.toEveryChannel(ctx, tx, one.Org, func() *alert.Alert { return n.aboutSecret(one) })
			if err == nil && queued == 0 {
				return errNobody
			}
			return err
		}); err != nil && !errors.Is(err, errNobody) {
			return fmt.Errorf("notifier: telling of a client secret that ends: %w", err)
		}
	}
	return nil
}

func (n *Notifier) aboutSecret(s endingSecret) *alert.Alert {
	now, day := n.cfg.Now().UTC(), s.Ends.Format(time.DateOnly)
	verb := "ends"
	if day < now.Format(time.DateOnly) {
		verb = "ended"
	}
	what := &alert.Event{
		ID: db.NewID(), Trigger: alert.EyeOffline, OccurredAt: now,
		Title: alert.Say("The client secret of ", alert.From(s.Name), " "+verb+" on "+day),
		Facts: []alert.Fact{
			{Label: "After that", Value: alert.Say("nobody can sign in through it")},
			{Label: "What to do", Value: alert.Say("make a new one there, and enter it under Settings, Signing in")},
		},
		Details: map[string]any{"state": "secret_ends", "provider": s.Name, "day": day},
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/sign-in"
	}
	return &alert.Alert{ID: what.ID, Type: alert.Single, CreatedAt: now, Title: what.Title, Event: what}
}
